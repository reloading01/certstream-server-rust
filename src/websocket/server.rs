use axum::{
    extract::{ConnectInfo, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use futures_util::{SinkExt, StreamExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::broadcast;
use tokio::time::{interval, timeout};
use tokio_tungstenite::tungstenite::{
    handshake::derive_accept_key,
    protocol::{
        frame::{
            coding::{CloseCode, Data, OpCode},
            Frame,
        },
        CloseFrame, Role, WebSocketConfig,
    },
    Error as WsError, Message, Utf8Bytes,
};
use tokio_tungstenite::WebSocketStream;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info};

use crate::config::StreamConfig;
use crate::deflate::{self, DeflateHub};
use crate::filter::{Filter, FilterHub};
use crate::lag_policy::LagWindow;
use crate::middleware::{AccountLimit, ConnectionGuard, ConnectionLimiter};
use crate::models::PreSerializedMessage;
use crate::resume::ResumeBuffer;

static HEARTBEAT_JSON: &str = r#"{"message_type":"heartbeat"}"#;

/// Tells a client that sent `since` how many messages it lost, or that some may
/// be missing when they cannot be counted. Same fields as the SSE `gap` event.
fn gap_message(dropped: Option<u64>, disconnecting: bool) -> Message {
    let dropped = dropped.map_or("null".to_string(), |n| n.to_string());
    let gap = format!(
        r#"{{"message_type":"gap","dropped":{dropped},"disconnecting":{disconnecting}}}"#
    );
    Message::Text(gap.into())
}

/// Largest message or single frame a client may send. The server ignores client
/// messages, so this only bounds what an unfinished one can make it hold.
const MAX_CLIENT_MESSAGE: usize = 64 * 1024;

/// Allocated for the life of every connection; clients send little more than
/// control frames.
const READ_BUFFER_SIZE: usize = 4096;

pub struct AppState {
    pub tx: broadcast::Sender<Arc<PreSerializedMessage>>,
    pub connections: ConnectionCounter,
    pub limiter: Arc<ConnectionLimiter>,
    pub streams: Arc<StreamConfig>,
    pub stats: Arc<crate::api::ServerStats>,
    pub filters: Arc<FilterHub>,
    /// Shared-context permessage-deflate. Dormant until a client negotiates it.
    pub deflate: Arc<DeflateHub>,
    /// Cancelled when the server is asked to stop. Streams never finish on
    /// their own, so each one ends itself on this; otherwise graceful
    /// shutdown waits for the last client to leave.
    pub shutdown: CancellationToken,
    /// Replay buffer behind `/?since=` on the lite stream; `None` when disabled.
    pub resume: Option<Arc<ResumeBuffer>>,
}

/// `/?since=<seen>`: replay the lite messages a reconnecting client missed.
#[derive(Debug, Deserialize, Default)]
pub struct ResumeParams {
    #[serde(default)]
    pub since: Option<f64>,
}

/// What a streaming endpoint reads from.
///
/// The two differ in more than the channel: a filtered subscriber can also
/// lose messages *upstream*, in the dispatcher, before anything was matched
/// against its filter. Only it needs to ask about that.
pub enum Subscription {
    Firehose(broadcast::Receiver<Arc<PreSerializedMessage>>),
    Filtered(crate::filter::Subscription),
}

impl Subscription {
    pub fn into_receiver(self) -> (broadcast::Receiver<Arc<PreSerializedMessage>>, Option<crate::filter::Subscription>) {
        match self {
            Self::Firehose(rx) => (rx, None),
            Self::Filtered(mut sub) => {
                let rx = std::mem::replace(&mut sub.rx, broadcast::channel(1).1);
                (rx, Some(sub))
            }
        }
    }
}

/// Optional server-side filter, shared by every streaming endpoint.
#[derive(Debug, Deserialize, Default)]
pub struct FilterParams {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
}

impl AppState {
    /// WebSocket and SSE clients connected right now.
    pub fn open_streams(&self) -> u64 {
        self.connections.total() + crate::sse::sse_connection_count()
    }

    /// Resolve the query into a subscription: the unfiltered firehose when no
    /// filter terms were given, otherwise a seat in that filter's group.
    pub fn subscribe_filtered(
        &self,
        params: &FilterParams,
        ip: IpAddr,
    ) -> Result<Subscription, crate::filter::FilterError> {
        match Filter::parse(params.domain.as_deref(), params.issuer.as_deref())? {
            Some(filter) => self.filters.subscribe(filter, ip).map(Subscription::Filtered),
            None => Ok(Subscription::Firehose(self.tx.subscribe())),
        }
    }
}

#[derive(Default)]
pub struct ConnectionCounter {
    full: AtomicU64,
    lite: AtomicU64,
    domains: AtomicU64,
    v2: AtomicU64,
    /// Every WebSocket task, so shutdown can wait for the last frames. They
    /// outlive the HTTP connection they were upgraded from.
    pub tasks: TaskTracker,
}

impl ConnectionCounter {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn increment(&self, stream_type: StreamType) {
        match stream_type {
            StreamType::Full => self.full.fetch_add(1, Ordering::Relaxed),
            StreamType::Lite => self.lite.fetch_add(1, Ordering::Relaxed),
            StreamType::DomainsOnly => self.domains.fetch_add(1, Ordering::Relaxed),
            StreamType::V2 => self.v2.fetch_add(1, Ordering::Relaxed),
        };
        self.update_metrics();
    }

    #[inline]
    fn decrement(&self, stream_type: StreamType) {
        match stream_type {
            StreamType::Full => self.full.fetch_sub(1, Ordering::Relaxed),
            StreamType::Lite => self.lite.fetch_sub(1, Ordering::Relaxed),
            StreamType::DomainsOnly => self.domains.fetch_sub(1, Ordering::Relaxed),
            StreamType::V2 => self.v2.fetch_sub(1, Ordering::Relaxed),
        };
        self.update_metrics();
    }

    #[inline]
    fn update_metrics(&self) {
        metrics::gauge!("certstream_ws_connections_total").set(self.total() as f64);
        metrics::gauge!("certstream_ws_connections_full").set(self.full.load(Ordering::Relaxed) as f64);
        metrics::gauge!("certstream_ws_connections_lite").set(self.lite.load(Ordering::Relaxed) as f64);
        metrics::gauge!("certstream_ws_connections_domains").set(self.domains.load(Ordering::Relaxed) as f64);
        metrics::gauge!("certstream_ws_connections_v2").set(self.v2.load(Ordering::Relaxed) as f64);
    }

    pub fn total(&self) -> u64 {
        self.full.load(Ordering::Relaxed)
            + self.lite.load(Ordering::Relaxed)
            + self.domains.load(Ordering::Relaxed)
            + self.v2.load(Ordering::Relaxed)
    }
}

pub async fn handle_full_stream(
    Query(params): Query<FilterParams>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    upgrade(req, state, addr, StreamType::Full, &params)
}

pub async fn handle_lite_stream(
    Query(params): Query<FilterParams>,
    Query(resume): Query<ResumeParams>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    upgrade_with_resume(req, state, addr, StreamType::Lite, &params, resume.since)
}

pub async fn handle_domains_only(
    Query(params): Query<FilterParams>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    upgrade(req, state, addr, StreamType::DomainsOnly, &params)
}

pub async fn handle_v2_stream(
    Query(params): Query<FilterParams>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    upgrade(req, state, addr, StreamType::V2, &params)
}

/// `/latest.json` of the original certstream server: 25 lite messages, newest
/// first. Collected on request, because a standing subscriber would have every
/// certificate serialized with nobody connected.
pub async fn latest_json(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    const COUNT: usize = 25;
    const WAIT: Duration = Duration::from_secs(3);

    let mut rx = state.tx.subscribe();
    let mut messages = Vec::with_capacity(COUNT);
    let _ = timeout(WAIT, async {
        while messages.len() < COUNT {
            match rx.recv().await {
                Ok(msg) => messages.push(msg.lite.clone()),
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
    .await;
    messages.reverse();
    let messages: Vec<&str> = messages.iter().map(Utf8Bytes::as_str).collect();
    let body = format!(r#"{{"messages":[{}]}}"#, messages.join(","));
    ([(header::CONTENT_TYPE, "application/json")], body)
}

/// Checks an HTTP/1.1 WebSocket upgrade request (RFC 6455 §4.2.1) and returns
/// its `Sec-WebSocket-Key`.
fn handshake_key(req: &Request) -> Result<&HeaderValue, (StatusCode, &'static str)> {
    fn has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case(token))
    }

    if req.method() != Method::GET {
        return Err((StatusCode::METHOD_NOT_ALLOWED, "WebSocket upgrade requires GET"));
    }
    let headers = req.headers();
    if !has_token(headers, header::CONNECTION, "upgrade") {
        return Err((StatusCode::BAD_REQUEST, "Connection header did not include 'upgrade'"));
    }
    if !has_token(headers, header::UPGRADE, "websocket") {
        return Err((StatusCode::BAD_REQUEST, "`Upgrade` header did not include 'websocket'"));
    }
    if headers.get(header::SEC_WEBSOCKET_VERSION).map(HeaderValue::as_bytes) != Some(b"13") {
        return Err((StatusCode::BAD_REQUEST, "`Sec-WebSocket-Version` header did not include '13'"));
    }
    if req.extensions().get::<hyper::upgrade::OnUpgrade>().is_none() {
        return Err((StatusCode::UPGRADE_REQUIRED, "connection cannot be upgraded"));
    }
    headers
        .get(header::SEC_WEBSOCKET_KEY)
        .ok_or((StatusCode::BAD_REQUEST, "`Sec-WebSocket-Key` header missing"))
}

fn upgrade(
    req: Request,
    state: Arc<AppState>,
    addr: SocketAddr,
    stream_type: StreamType,
    params: &FilterParams,
) -> Response {
    upgrade_with_resume(req, state, addr, stream_type, params, None)
}

fn upgrade_with_resume(
    mut req: Request,
    state: Arc<AppState>,
    addr: SocketAddr,
    stream_type: StreamType,
    params: &FilterParams,
    since: Option<f64>,
) -> Response {
    let accept = match handshake_key(&req) {
        Ok(key) => derive_accept_key(key.as_bytes()),
        Err(rejection) => return rejection.into_response(),
    };
    let ip = addr.ip();
    let guard = match state.limiter.acquire(ip, AccountLimit::from_headers(req.headers())) {
        Ok(guard) => guard,
        Err(rejection) => return rejection.into_response(),
    };
    // The buffer does not know what a filter would have matched, and replayed
    // frames would desynchronise the shared deflate context.
    let resume = since.zip(state.resume.clone());
    // Without a buffer nothing can be replayed, and the client has to know.
    let mut resumed = since.map(|_| Resumed { start_missing: true });
    // Before the upgrade, so a rejected filter is an HTTP error the client
    // can read rather than an immediately-closed WebSocket.
    let feed = match state.subscribe_filtered(params, ip) {
        Ok(Subscription::Filtered(_)) if resume.is_some() => {
            return (StatusCode::BAD_REQUEST, "`since` cannot be combined with a filter")
                .into_response();
        }
        // A filtered stream is a subset of the broadcast, so it cannot share
        // the compressed one.
        Ok(Subscription::Firehose(rx))
            if resume.is_none()
                && deflate::negotiate(
                    req.headers()
                        .get_all(header::SEC_WEBSOCKET_EXTENSIONS)
                        .iter()
                        .filter_map(|v| v.to_str().ok()),
                ) =>
        {
            drop(rx);
            Feed::Deflate {
                seat: state.deflate.subscribe(stream_type.format()),
                sync: DeflateSync::Joining,
            }
        }
        Ok(sub) => {
            let (rx, filtered) = sub.into_receiver();
            // After subscribing, so nothing falls between the buffer and `rx`.
            let replay = resume.map(|(since, buffer)| {
                metrics::counter!("certstream_ws_resume_requests").increment(1);
                let (replay, start) = Replay::new(buffer, since, ip);
                resumed = Some(start);
                replay
            });
            Feed::Raw { rx, filtered, replay }
        }
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let compressed = matches!(feed, Feed::Deflate { .. });

    let on_upgrade = hyper::upgrade::on(&mut req);
    // `guard` rides into the task rather than being released at the end of
    // `handle_socket`: when the handshake never completes the task returns
    // early, and that path has to give the slot back too.
    state.connections.tasks.clone().spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let config = WebSocketConfig::default()
            .read_buffer_size(READ_BUFFER_SIZE)
            .max_message_size(Some(MAX_CLIENT_MESSAGE))
            .max_frame_size(Some(MAX_CLIENT_MESSAGE));
        let io = ClientFrames {
            io: TokioIo::new(upgraded),
            compressed,
            head: Vec::new(),
            rest: 0,
        };
        let socket = WebSocketStream::from_raw_socket(io, Role::Server, Some(config)).await;
        handle_socket(socket, feed, resumed, stream_type, state, ip, guard).await;
    });

    let mut response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept);
    if compressed {
        response = response.header(header::SEC_WEBSOCKET_EXTENSIONS, deflate::EXTENSION_RESPONSE);
    }
    response
        .body(axum::body::Body::empty())
        .expect("static upgrade response is valid")
}

#[derive(Clone, Copy)]
enum StreamType {
    Full,
    Lite,
    DomainsOnly,
    V2,
}

impl StreamType {
    fn format(self) -> deflate::Format {
        match self {
            Self::Full => deflate::Format::Full,
            Self::Lite => deflate::Format::Lite,
            Self::DomainsOnly => deflate::Format::DomainsOnly,
            Self::V2 => deflate::Format::V2,
        }
    }

    fn payload(self, msg: &PreSerializedMessage) -> &Utf8Bytes {
        match self {
            Self::Full => &msg.full,
            Self::Lite => &msg.lite,
            Self::DomainsOnly => &msg.domains_only,
            Self::V2 => &msg.v2,
        }
    }
}

/// Where a connection's messages come from.
enum Feed {
    Raw {
        rx: broadcast::Receiver<Arc<PreSerializedMessage>>,
        filtered: Option<crate::filter::Subscription>,
        /// Sent before anything is read from `rx`.
        replay: Option<Replay>,
    },
    /// The shared compressed stream.
    Deflate { seat: deflate::Seat, sync: DeflateSync },
}

/// A connection opened with `since`. Only these are sent gap messages.
struct Resumed {
    start_missing: bool,
}

/// Buffered messages still owed to a client that connected with `since`.
struct Replay {
    buffer: Arc<ResumeBuffer>,
    since: f64,
    pending: std::vec::IntoIter<Utf8Bytes>,
    last_seq: Option<u64>,
    replayed: u64,
    client_ip: IpAddr,
}

impl Replay {
    fn new(buffer: Arc<ResumeBuffer>, since: f64, client_ip: IpAddr) -> (Self, Resumed) {
        let batch = buffer.since(since);
        let resumed = Resumed { start_missing: batch.start_missing };
        let replay = Self {
            buffer,
            since,
            pending: batch.payloads.into_iter(),
            last_seq: batch.last_seq,
            replayed: 0,
            client_ip,
        };
        (replay, resumed)
    }

    /// `None` once the buffer holds nothing newer, with `rx` left at the
    /// message that follows.
    fn next(&mut self, rx: &mut broadcast::Receiver<Arc<PreSerializedMessage>>) -> Option<Step> {
        let mut lost = 0;
        if self.pending.as_slice().is_empty() {
            let last_seq = self.last_seq?;
            // Order matters: messages enter the buffer before the channel, so
            // one published in between is still in the batch or in `rx`.
            *rx = rx.resubscribe();
            let batch = self.buffer.after(last_seq);
            self.last_seq = batch.last_seq;
            self.pending = batch.payloads.into_iter();
            lost = batch.expired;
        }
        let payload = self.pending.next()?;
        self.replayed += 1;
        Some(Step { send: Some(Message::Text(payload)), lost, closed: false })
    }
}

impl Drop for Replay {
    fn drop(&mut self) {
        metrics::counter!("certstream_ws_resume_replayed").increment(self.replayed);
        info!(
            ip = %self.client_ip,
            since = self.since,
            replayed = self.replayed,
            "resumed lite stream"
        );
    }
}

/// Whether a connection can decode the next compressed message. Only a
/// compressor reset makes it able to.
enum DeflateSync {
    /// New connection. What it skips was published before it could follow.
    Joining,
    Synced,
    /// It lost messages, and skips more until the next reset. Holds how many
    /// it skipped, reported together at the reset.
    Lost(u64),
}

impl DeflateSync {
    fn skipped(&self) -> u64 {
        match self {
            Self::Lost(skipped) => *skipped,
            Self::Joining | Self::Synced => 0,
        }
    }
}

/// The outcome of waiting on a [`Feed`].
struct Step {
    send: Option<Message>,
    /// Messages this connection will never see.
    lost: u64,
    closed: bool,
}

impl Feed {
    /// Cancel-safe: the only await is the channel receive.
    async fn next(&mut self, stream_type: StreamType) -> Step {
        if let Self::Raw { rx, replay, .. } = self
            && let Some(resuming) = replay
        {
            if let Some(step) = resuming.next(rx) {
                return step;
            }
            *replay = None;
        }
        // Before waiting: the next match of a filter can be hours away.
        let lost = match self {
            Self::Raw { filtered: Some(sub), .. } => sub.upstream_gap.take(),
            Self::Raw { filtered: None, .. } => 0,
            Self::Deflate { seat, .. } => seat.upstream_gap.take(),
        };
        let mut step = Step { send: None, lost, closed: false };
        if lost > 0 {
            return step;
        }
        match self {
            Self::Raw { rx, .. } => match rx.recv().await {
                Ok(msg) => {
                    // Pre-validated Utf8Bytes: cloning is a refcount bump
                    // on the shared Bytes, no per-client copy or UTF-8 scan.
                    let text = stream_type.payload(&msg);
                    if !text.is_empty() {
                        step.send = Some(Message::Text(text.clone()));
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => step.lost = n,
                Err(broadcast::error::RecvError::Closed) => step.closed = true,
            },
            Self::Deflate { seat, sync } => match seat.rx.recv().await {
                Ok(msg) => {
                    if msg.boundary {
                        step.lost = sync.skipped();
                        *sync = DeflateSync::Synced;
                    }
                    let payload = msg.payload(stream_type.format());
                    match sync {
                        _ if payload.is_empty() => {}
                        DeflateSync::Joining => {}
                        DeflateSync::Synced => step.send = Some(compressed_text(payload.clone())),
                        DeflateSync::Lost(skipped) => *skipped += 1,
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    step.lost = n + sync.skipped();
                    *sync = DeflateSync::Lost(0);
                }
                Err(broadcast::error::RecvError::Closed) => step.closed = true,
            },
        }
        step
    }
}

/// A text frame whose payload is already permessage-deflate compressed.
fn compressed_text(payload: Bytes) -> Message {
    let mut frame = Frame::message(payload, OpCode::Data(Data::Text), true);
    frame.header_mut().rsv1 = true;
    Message::Frame(frame)
}

/// Clears the compression bit of the client's data frames, which tungstenite
/// rejects. Marked binary, a payload is never decoded, only bounded in size.
struct ClientFrames {
    io: TokioIo<hyper::upgrade::Upgraded>,
    /// Whether permessage-deflate was negotiated.
    compressed: bool,
    /// The start of a frame whose length is not known yet.
    head: Vec<u8>,
    /// What is left of the current frame after its length.
    rest: u64,
}

impl ClientFrames {
    fn clear_compression_bit(&mut self, mut bytes: &mut [u8]) {
        while !bytes.is_empty() {
            if self.rest > 0 {
                let n = self.rest.min(bytes.len() as u64);
                self.rest -= n;
                bytes = &mut bytes[n as usize..];
                continue;
            }
            if self.head.is_empty() && matches!(bytes[0] & 0x4F, 0x41 | 0x42) {
                bytes[0] = bytes[0] & 0xB0 | 0x02;
            }
            self.head.push(bytes[0]);
            bytes = &mut bytes[1..];

            let payload = match self.head[..] {
                [_, len, a, b] if len & 0x7F == 126 => u16::from_be_bytes([a, b]).into(),
                [_, len, a, b, c, d, e, f, g, h] if len & 0x7F == 127 => {
                    u64::from_be_bytes([a, b, c, d, e, f, g, h])
                }
                [_, len] if len & 0x7F < 126 => (len & 0x7F).into(),
                _ => continue,
            };
            let mask = if self.head[1] & 0x80 == 0 { 0 } else { 4 };
            self.rest = payload.saturating_add(mask);
            self.head.clear();
        }
    }
}

impl AsyncRead for ClientFrames {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if self.compressed {
            self.clear_compression_bit(&mut buf.filled_mut()[before..]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ClientFrames {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

type Socket = WebSocketStream<ClientFrames>;

async fn handle_socket(
    socket: Socket,
    mut feed: Feed,
    resumed: Option<Resumed>,
    stream_type: StreamType,
    state: Arc<AppState>,
    client_ip: IpAddr,
    _slot: ConnectionGuard,
) {
    let (mut sender, mut receiver) = socket.split();

    state.connections.increment(stream_type);
    let stream_name = match stream_type {
        StreamType::Full => "full",
        StreamType::Lite => "lite",
        StreamType::DomainsOnly => "domains",
        StreamType::V2 => "v2",
    };
    let compressed = matches!(feed, Feed::Deflate { .. });

    info!(
        stream = stream_name,
        compressed,
        total = state.connections.total(),
        ip = %client_ip,
        "WS client connected"
    );

    // Outbound bytes are accumulated per connection and pushed to the shared
    // counter in batches. Doing it per frame would turn one broadcast into one
    // atomic write per subscriber, which is the one thing the pre-serialized
    // fan-out path is built to avoid.
    let mut pending_bytes: u64 = 0;
    let mut pending_frames: u32 = 0;
    const BYTES_FLUSH_FRAMES: u32 = 256;

    let mut heartbeat_interval = interval(Duration::from_secs(30));
    let mut ping_interval = interval(Duration::from_secs(15));
    let mut last_pong = std::time::Instant::now();
    let pong_timeout = Duration::from_secs(45);

    // Outbound write deadline. A client whose TCP send buffer is full will
    // back-pressure the Sink and `sender.send().await` blocks indefinitely.
    // While blocked, this task can't drain its feed or service pongs — the
    // broadcast Receiver keeps growing (other clients lag), the FD stays
    // open, and the connection counter is poisoned. 10 s is a generous
    // upper bound: any healthy client drains tens of KB in <1 s.
    const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
    const CLOSE_WAIT: Duration = Duration::from_secs(5);
    let mut lag_window = LagWindow::new(std::time::Instant::now());

    // Helper: send with timeout. Returns false on send error OR timeout,
    // which the caller uses to break the loop.
    async fn send_with_deadline(
        sender: &mut futures_util::stream::SplitSink<Socket, Message>,
        msg: Message,
        deadline: Duration,
    ) -> bool {
        match timeout(deadline, sender.send(msg)).await {
            Ok(Ok(())) => true,
            Ok(Err(_)) => false,
            Err(_) => {
                // Write didn't complete within deadline → slow/dead client.
                metrics::counter!("certstream_ws_disconnect_write_timeout").increment(1);
                false
            }
        }
    }

    if resumed.as_ref().is_some_and(|r| r.start_missing) {
        send_with_deadline(&mut sender, gap_message(None, false), WRITE_TIMEOUT).await;
    }

    let mut close = None;
    loop {
        tokio::select! {
            biased;

            _ = state.shutdown.cancelled() => {
                close = Some((CloseCode::Away, "server shutting down"));
                break;
            }

            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Ping(data))) => {
                        if !send_with_deadline(&mut sender, Message::Pong(data), WRITE_TIMEOUT).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = std::time::Instant::now();
                    }
                    Some(Err(WsError::Capacity(_))) => {
                        close = Some((CloseCode::Size, "message too large"));
                        break;
                    }
                    Some(Ok(Message::Close(_))) => {
                        // tungstenite has queued the reply; flushing sends it.
                        let _ = timeout(WRITE_TIMEOUT, sender.flush()).await;
                        break;
                    }
                    Some(Err(_)) | None => {
                        break;
                    }
                    _ => {}
                }
            }

            _ = ping_interval.tick() => {
                if last_pong.elapsed() > pong_timeout {
                    info!(ip = %client_ip, "client pong timeout, disconnecting");
                    break;
                }
                if !send_with_deadline(&mut sender, Message::Ping(Bytes::new()), WRITE_TIMEOUT).await {
                    break;
                }
            }

            _ = heartbeat_interval.tick() => {
                // Text frame per certstream wire convention — JSON over WebSocket
                // is Text, not Binary — a client that demuxes by frame type
                // reads a Binary heartbeat as a protocol error. Sent
                // uncompressed even on a compressed connection, which RFC 7692
                // allows and which leaves the decompressor's window untouched.
                let hb = Message::Text(Utf8Bytes::from_static(HEARTBEAT_JSON));
                if !send_with_deadline(&mut sender, hb, WRITE_TIMEOUT).await {
                    break;
                }
            }

            step = feed.next(stream_type) => {
                if step.lost > 0 {
                    debug!(lagged = step.lost, ip = %client_ip, "client lagged, skipping messages");
                    metrics::counter!("certstream_ws_messages_lagged").increment(step.lost);
                    let over_budget = lag_window.record(std::time::Instant::now(), step.lost);
                    let gap = gap_message(Some(step.lost), over_budget);
                    if resumed.is_some()
                        && !send_with_deadline(&mut sender, gap, WRITE_TIMEOUT).await
                    {
                        break;
                    }
                    if over_budget {
                        info!(
                            ip = %client_ip,
                            dropped = lag_window.dropped_in_window(),
                            "client exceeded its drop budget, disconnecting"
                        );
                        metrics::counter!("certstream_ws_disconnect_lag").increment(1);
                        close = Some((CloseCode::Policy, "too many messages missed"));
                        break;
                    }
                }
                if step.closed {
                    break;
                }
                if let Some(frame) = step.send {
                    let frame_len = frame.len() as u64;
                    if !send_with_deadline(&mut sender, frame, WRITE_TIMEOUT).await {
                        break;
                    }
                    pending_bytes += frame_len;
                    pending_frames += 1;
                    if pending_frames >= BYTES_FLUSH_FRAMES {
                        flush_bytes_sent(&state, &mut pending_bytes, &mut pending_frames);
                    }
                }
            }
        }
    }

    drop(feed);
    if let Some((code, reason)) = close {
        let frame = Message::Close(Some(CloseFrame {
            code,
            reason: Utf8Bytes::from_static(reason),
        }));
        if send_with_deadline(&mut sender, frame, WRITE_TIMEOUT).await {
            // Closing with unread input resets the connection, and the client
            // then loses what it had not read yet, this frame included.
            let answered = async { while let Some(Ok(_)) = receiver.next().await {} };
            let _ = timeout(CLOSE_WAIT, answered).await;
        }
    }

    flush_bytes_sent(&state, &mut pending_bytes, &mut pending_frames);
    state.connections.decrement(stream_type);
    info!(
        stream = stream_name,
        total = state.connections.total(),
        ip = %client_ip,
        "WS client disconnected"
    );
}

/// Push a connection's accumulated outbound bytes to the shared counter.
fn flush_bytes_sent(state: &AppState, pending_bytes: &mut u64, pending_frames: &mut u32) {
    if *pending_bytes == 0 {
        return;
    }
    state
        .stats
        .bytes_sent
        .fetch_add(*pending_bytes, Ordering::Relaxed);
    metrics::counter!("certstream_bytes_sent_total", "protocol" => "websocket")
        .increment(*pending_bytes);
    *pending_bytes = 0;
    *pending_frames = 0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PreSerializedMessage;
    use std::sync::Arc;
    use tokio::sync::broadcast;

    /// Reproduces the wire-level Lagged event the handle_socket loop relies
    /// on: a sender that overruns the channel capacity while a receiver
    /// doesn't drain must surface `RecvError::Lagged(n)` (not silently drop
    /// messages, not `Closed`). This is the upstream behaviour the
    /// disconnect logic counts on; if tokio ever changed it, the disconnect
    /// path would never fire.
    #[tokio::test]
    async fn broadcast_emits_lagged_when_receiver_falls_behind() {
        let (tx, mut rx) = broadcast::channel::<Arc<PreSerializedMessage>>(4);

        let dummy = || {
            Arc::new(PreSerializedMessage {
                full: Utf8Bytes::from_static("f"),
                lite: Utf8Bytes::from_static("l"),
                domains_only: Utf8Bytes::from_static("d"),
                v2: Utf8Bytes::from_static("2"),
                leaf: None,
            })
        };

        // Push 16 messages into a 4-cap channel. The receiver never drains;
        // its next `recv().await` must therefore be Lagged.
        for _ in 0..16 {
            let _ = tx.send(dummy());
        }

        let err = rx
            .recv()
            .await
            .expect_err("receiver should report lag after overrun");
        match err {
            broadcast::error::RecvError::Lagged(n) => {
                assert!(n > 0, "Lagged(n) must report n>0; got {n}");
            }
            other => panic!("expected Lagged, got {other:?}"),
        }
    }

    /// After its own lag a compressed connection also skips what comes before
    /// the next compressor reset. Those messages are lost like the others, and
    /// are reported together rather than one by one.
    #[tokio::test]
    async fn messages_skipped_while_resyncing_are_reported_as_lost() {
        let (tx, _rx) = broadcast::channel(1024);
        let hub = DeflateHub::new(tx.clone(), 64);
        let mut feed = Feed::Deflate { seat: hub.subscribe(deflate::Format::Lite), sync: DeflateSync::Joining };
        let publish = |count: usize| {
            for _ in 0..count {
                let text = Utf8Bytes::from_static("a lite payload");
                let _ = tx.send(Arc::new(PreSerializedMessage {
                    full: text.clone(),
                    lite: text.clone(),
                    domains_only: text.clone(),
                    v2: text,
                    leaf: None,
                }));
            }
        };

        publish(1);
        assert!(feed.next(StreamType::Lite).await.send.is_some());
        // 100 through a channel of 64, all before the next reset.
        publish(100);
        let mut reported = Vec::new();
        loop {
            let step = timeout(Duration::from_secs(1), feed.next(StreamType::Lite))
                .await
                .unwrap_or_else(|_| panic!("no reset, {reported:?} reported"));
            if step.lost > 0 {
                reported.push(step.lost);
                if reported.len() == 1 {
                    publish(28);
                }
            }
            if step.send.is_some() {
                break;
            }
        }
        assert_eq!(reported, [36, deflate::EPOCH - 1 - 36]);
    }

    /// The failed-upgrade path. axum's `on_upgrade` drops the callback
    /// without calling it when the handshake never completes, so a slot
    /// released inside `handle_socket` is a slot leaked on every aborted
    /// WebSocket. Build the same callback `upgrade()` builds, drop it
    /// uninvoked, and assert the limiter got its slot back.
    #[test]
    fn dropping_the_upgrade_callback_returns_the_slot() {
        let limiter = ConnectionLimiter::new(
            crate::config::ConnectionLimitConfig {
                enabled: true,
                max_connections: 1,
                per_ip_limit: Some(1),
            },
            None,
        );
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        let guard = limiter.acquire(ip, None).expect("first slot");
        assert_eq!(limiter.current_connections(), 1);
        assert!(limiter.acquire(ip, None).is_err(), "limit of 1 must be enforced");

        // What axum does to the callback when the upgrade fails.
        let callback = move |_socket: ()| async move {
            let _slot = guard;
        };
        drop(callback);

        assert_eq!(
            limiter.current_connections(),
            0,
            "an upgrade that never ran must not hold the slot"
        );
        assert!(limiter.acquire(ip, None).is_ok(), "slot must be reusable");
    }
}
