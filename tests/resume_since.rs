//! `/?since=` on the lite stream: buffered messages first, then the live feed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use certstream_server_rust::api::ServerStats;
use certstream_server_rust::config::{ConnectionLimitConfig, StreamConfig};
use certstream_server_rust::deflate::DeflateHub;
use certstream_server_rust::filter::FilterHub;
use certstream_server_rust::middleware::ConnectionLimiter;
use certstream_server_rust::models::PreSerializedMessage;
use certstream_server_rust::resume::ResumeBuffer;
use certstream_server_rust::websocket::{AppState, ConnectionCounter, handle_lite_stream};
use futures_util::StreamExt;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error, Message, Utf8Bytes};
use tokio_util::sync::CancellationToken;

async fn serve(
    resume: Option<Arc<ResumeBuffer>>,
) -> (SocketAddr, broadcast::Sender<Arc<PreSerializedMessage>>) {
    serve_until(resume, CancellationToken::new()).await
}

async fn serve_until(
    resume: Option<Arc<ResumeBuffer>>,
    shutdown: CancellationToken,
) -> (SocketAddr, broadcast::Sender<Arc<PreSerializedMessage>>) {
    let (tx, _) = broadcast::channel(64);
    let limiter = ConnectionLimiter::new(
        ConnectionLimitConfig {
            enabled: false,
            max_connections: 64,
            per_ip_limit: None,
        },
        None,
    );
    let state = Arc::new(AppState {
        shutdown,
        resume,
        tx: tx.clone(),
        connections: ConnectionCounter::new(),
        limiter,
        streams: Arc::new(StreamConfig::default()),
        stats: Arc::new(ServerStats::new()),
        filters: FilterHub::new(tx.clone()),
        deflate: DeflateHub::new(tx.clone(), 64),
    });
    let app = Router::new()
        .route("/", get(handle_lite_stream))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, tx)
}

fn lite(text: impl Into<Utf8Bytes>) -> Arc<PreSerializedMessage> {
    Arc::new(PreSerializedMessage {
        full: Utf8Bytes::from_static(""),
        lite: text.into(),
        domains_only: Utf8Bytes::from_static(""),
        v2: Utf8Bytes::from_static(""),
        leaf: None,
    })
}

async fn client(
    addr: SocketAddr,
    path: &str,
) -> impl StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}{path}"), tcp)
        .await
        .unwrap();
    ws
}

async fn next_text(
    ws: &mut (impl StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin),
) -> String {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Message::Text(t) = msg
            && !t.contains("heartbeat")
        {
            return t.to_string();
        }
    }
}

#[tokio::test]
async fn since_replays_the_buffer_before_the_live_feed() {
    let buffer = ResumeBuffer::new(30).unwrap();
    buffer.push(100.0, &Utf8Bytes::from_static("a"));
    buffer.push(101.0, &Utf8Bytes::from_static("b"));
    buffer.push(102.0, &Utf8Bytes::from_static("c"));
    let (addr, tx) = serve(Some(Arc::clone(&buffer))).await;

    let mut ws = Box::pin(client(addr, "/?since=100.5").await);
    assert_eq!(next_text(&mut ws).await, "b");
    assert_eq!(next_text(&mut ws).await, "c");
    tokio::time::sleep(Duration::from_millis(50)).await;
    tx.send(lite("live")).unwrap();
    assert_eq!(next_text(&mut ws).await, "live");
}

#[tokio::test]
async fn without_since_or_without_a_buffer_only_live_messages_arrive() {
    let buffer = ResumeBuffer::new(30).unwrap();
    buffer.push(100.0, &Utf8Bytes::from_static("old"));
    let (addr, tx) = serve(Some(buffer)).await;
    let mut plain = Box::pin(client(addr, "/").await);

    let (off_addr, off_tx) = serve(None).await;
    let mut disabled = Box::pin(client(off_addr, "/?since=0").await);

    tokio::time::sleep(Duration::from_millis(50)).await;
    tx.send(lite("live")).unwrap();
    off_tx.send(lite("live")).unwrap();
    assert_eq!(next_text(&mut plain).await, "live");
    assert_eq!(next_text(&mut disabled).await, UNKNOWN_GAP);
    assert_eq!(next_text(&mut disabled).await, "live");
}

const UNKNOWN_GAP: &str = r#"{"message_type":"gap","dropped":null,"disconnecting":false}"#;

/// The buffer cannot count what it no longer holds, so the client only learns
/// that something is missing.
#[tokio::test]
async fn a_since_older_than_the_buffer_starts_with_a_gap() {
    let buffer = ResumeBuffer::new(30).unwrap();
    buffer.push(100.0, &Utf8Bytes::from_static("a"));
    buffer.push(101.0, &Utf8Bytes::from_static("b"));
    let (addr, tx) = serve(Some(buffer)).await;
    for (since, first) in [("99.9", UNKNOWN_GAP), ("nan", UNKNOWN_GAP), ("100", "a")] {
        let path = format!("/?since={since}");
        let mut ws = Box::pin(client(addr, &path).await);
        assert_eq!(next_text(&mut ws).await, first, "since={since}");
    }

    let (empty, _tx) = serve(ResumeBuffer::new(30)).await;
    let mut ws = Box::pin(client(empty, "/?since=100").await);
    assert_eq!(next_text(&mut ws).await, UNKNOWN_GAP);
    drop(tx);
}

/// Only clients that sent `since` know about the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_losses_are_announced_only_after_since() {
    let buffer = ResumeBuffer::new(30).unwrap();
    buffer.push(100.0, &Utf8Bytes::from_static("last seen"));
    let (addr, tx) = serve(Some(buffer)).await;
    let mut resumed = Box::pin(client(addr, "/?since=100").await);
    let mut plain = Box::pin(client(addr, "/").await);
    assert_eq!(next_text(&mut resumed).await, "last seen");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Neither client reads: the sockets fill and the 64-message channel laps.
    const SENT: usize = 300;
    for i in 0..SENT {
        tx.send(lite(large(i))).unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let (mut received, mut dropped) = (0, 0);
    loop {
        let text = next_text(&mut resumed).await;
        if text.contains("gap") {
            let gap: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(gap["disconnecting"], false);
            dropped += gap["dropped"].as_u64().unwrap() as usize;
            continue;
        }
        received += 1;
        if label(&text) == (SENT - 1).to_string() {
            break;
        }
    }
    assert!(dropped > 0);
    assert_eq!(received + dropped, SENT);

    let mut received = 0;
    loop {
        let text = next_text(&mut plain).await;
        assert!(!text.contains("gap"), "sent to a client without since");
        received += 1;
        if label(&text) == (SENT - 1).to_string() {
            break;
        }
    }
    assert!(received < SENT);
}

/// Browsers and most libraries offer compression unasked. The shared
/// compressed stream cannot be resumed, so `since` has to win over the offer.
#[tokio::test]
async fn since_replays_to_a_client_that_offers_compression() {
    let buffer = ResumeBuffer::new(30).unwrap();
    buffer.push(100.0, &Utf8Bytes::from_static("missed"));
    let (addr, _tx) = serve(Some(buffer)).await;

    let mut request = format!("ws://{addr}/?since=100")
        .into_client_request()
        .unwrap();
    let offer = "permessage-deflate; client_max_window_bits"
        .parse()
        .unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-extensions", offer);
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut ws, response) = tokio_tungstenite::client_async(request, tcp).await.unwrap();

    assert_eq!(response.headers().get("sec-websocket-extensions"), None);
    assert_eq!(next_text(&mut ws).await, "missed");
}

/// The buffer cannot tell which messages a filter would have matched. Saying
/// so beats a stream that starts without the messages the client asked for.
#[tokio::test]
async fn since_with_a_filter_is_refused() {
    let (addr, _tx) = serve(ResumeBuffer::new(30)).await;
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let url = format!("ws://{addr}/?since=100&domain=example.com");
    match tokio_tungstenite::client_async(url, tcp).await {
        Err(Error::Http(response)) => assert_eq!(response.status(), 400),
        other => panic!("expected a 400, got {other:?}"),
    }
}

/// Starts with `label`, and is large enough that a few hundred of them do not
/// fit in the socket buffers of a client that has stopped reading.
fn large(label: usize) -> Utf8Bytes {
    format!("{label} {}", "x".repeat(100_000)).into()
}

fn label(text: &str) -> &str {
    text.split(' ').next().unwrap()
}

/// Messages that expire while a slow client is still catching up are lost to
/// it, and count like any other loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_that_expire_during_the_replay_count_as_lost() {
    let buffer = ResumeBuffer::new(1).unwrap();
    // More than the socket holds, less than the buffer's byte limit.
    let payload = Utf8Bytes::from("x".repeat(20_000));
    (0..1500).for_each(|_| buffer.push(100.0, &payload));
    let (addr, _tx) = serve(Some(Arc::clone(&buffer))).await;
    let mut ws = Box::pin(client(addr, "/?since=100").await);

    next_text(&mut ws).await;
    (0..1500).for_each(|_| buffer.push(101.0, &payload));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    buffer.push(102.0, &Utf8Bytes::from_static("after the gap"));

    let last = async {
        let (mut last, mut close) = (String::new(), None);
        while let Some(Ok(msg)) = ws.next().await {
            match msg {
                Message::Text(text) => last = text.to_string(),
                Message::Close(frame) => close = frame,
                _ => {}
            }
        }
        (last, close)
    };
    let (last, close) = tokio::time::timeout(Duration::from_secs(5), last)
        .await
        .expect("a client that lost over 1000 messages is disconnected");
    let gap: serde_json::Value = serde_json::from_str(&last).expect("the last message is a gap");
    assert_eq!(gap["message_type"], "gap");
    assert_eq!(gap["disconnecting"], true);
    assert!(gap["dropped"].as_u64().unwrap() >= 1000, "{gap}");
    assert_eq!(close.map(|frame| frame.code), Some(CloseCode::Policy));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replay_hands_over_to_the_live_feed_without_repeats() {
    let buffer = ResumeBuffer::new(30).unwrap();
    (0..300).for_each(|i| buffer.push(100.0, &large(i)));
    let (addr, tx) = serve(Some(Arc::clone(&buffer))).await;
    let mut ws = Box::pin(client(addr, "/?since=100").await);

    // Published while the replay waits for the client to read.
    tokio::time::sleep(Duration::from_millis(100)).await;
    for i in 300..600 {
        buffer.push(101.0, &large(i));
        let _ = tx.send(lite(large(i)));
    }
    for expected in 0..600 {
        assert_eq!(label(&next_text(&mut ws).await), expected.to_string());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    tx.send(lite("live")).unwrap();
    assert_eq!(label(&next_text(&mut ws).await), "live");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_does_not_wait_for_the_replay() {
    let buffer = ResumeBuffer::new(30).unwrap();
    let payload = large(0);
    (0..1500).for_each(|_| buffer.push(100.0, &payload));
    let shutdown = CancellationToken::new();
    let (addr, _tx) = serve_until(Some(buffer), shutdown.clone()).await;
    let mut ws = Box::pin(client(addr, "/?since=100").await);

    next_text(&mut ws).await;
    shutdown.cancel();
    let mut replayed = 1;
    loop {
        match ws.next().await {
            Some(Ok(Message::Close(_))) => break,
            Some(Ok(Message::Text(_))) => replayed += 1,
            Some(Ok(_)) => {}
            other => panic!("expected a close frame, got {other:?}"),
        }
    }
    assert!(
        replayed < 1500,
        "the whole buffer was sent before the close"
    );
}
