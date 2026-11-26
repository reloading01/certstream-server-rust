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
use tokio_tungstenite::tungstenite::{Message, Utf8Bytes};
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
        if let Message::Text(t) = msg {
            if !t.contains("heartbeat") {
                return t.to_string();
            }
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
