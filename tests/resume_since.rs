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
use tokio_tungstenite::tungstenite::{Error, Message, Utf8Bytes};
use tokio_util::sync::CancellationToken;

async fn serve(
    resume: Option<Arc<ResumeBuffer>>,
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
        shutdown: CancellationToken::new(),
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

fn lite(text: &'static str) -> Arc<PreSerializedMessage> {
    Arc::new(PreSerializedMessage {
        full: Utf8Bytes::from_static(""),
        lite: Utf8Bytes::from_static(text),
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
    assert_eq!(next_text(&mut disabled).await, "live");
}

/// Browsers and most libraries offer compression unasked. The shared
/// compressed stream cannot be resumed, so `since` has to win over the offer.
#[tokio::test]
async fn since_replays_to_a_client_that_offers_compression() {
    let buffer = ResumeBuffer::new(30).unwrap();
    buffer.push(100.0, &Utf8Bytes::from_static("missed"));
    let (addr, _tx) = serve(Some(buffer)).await;

    let mut request = format!("ws://{addr}/?since=100").into_client_request().unwrap();
    let offer = "permessage-deflate; client_max_window_bits".parse().unwrap();
    request.headers_mut().insert("sec-websocket-extensions", offer);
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
