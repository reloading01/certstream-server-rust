//! Serves the router over plain HTTP or TLS, and bounds how long and how many
//! connections a client can hold without using them.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use futures::future::BoxFuture;
use hyper_util::rt::TokioTimer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::info;

pub struct Limits {
    /// From the start of a connection to the first byte of its first response.
    pub first_response: Duration,
    /// Until the next request on a kept-alive connection has arrived. Longer
    /// than reverse proxies keep an idle one, so that they close it first.
    pub next_request: Duration,
    /// Without the client taking any part of what is being written to it.
    pub write_stall: Duration,
    /// For the requests still open when the server is asked to stop.
    pub drain: Duration,
    /// Connections open at once, whatever they are used for.
    pub connections: usize,
}

impl Limits {
    pub fn for_this_process() -> Self {
        Self {
            first_response: Duration::from_secs(30),
            next_request: Duration::from_secs(180),
            write_stall: Duration::from_secs(60),
            drain: Duration::from_secs(4),
            connections: open_file_limit().map_or(Semaphore::MAX_PERMITS, connections_within),
        }
    }
}

/// What the open file limit leaves for clients. The rest is for reading the
/// CT logs and saving the state.
fn connections_within(open_files: usize) -> usize {
    open_files - (open_files / 8).min(1024)
}

/// `None` where the system does not tell, or sets no limit.
fn open_file_limit() -> Option<usize> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))?;
    line.split_whitespace().next()?.parse().ok()
}

/// Runs until `shutdown`, then for at most `limits.drain`. `upgraded` are the
/// tasks of connections that left HTTP.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    tls: Option<RustlsConfig>,
    limits: Limits,
    upgraded: TaskTracker,
    shutdown: CancellationToken,
) -> io::Result<()> {
    info!(
        max_connections = limits.connections,
        "accepting connections"
    );
    let handle = axum_server::Handle::new();
    let mut server = axum_server::from_tcp(listener.into_std()?)?
        .handle(handle.clone())
        .acceptor(Acceptor {
            tls: tls.map(RustlsAcceptor::new),
            first_response: limits.first_response,
            write_stall: limits.write_stall,
            slots: Arc::new(Semaphore::new(limits.connections)),
        });
    let http = server.http_builder();
    http.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.next_request);
    http.http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(limits.next_request);

    let drained = tokio::spawn(async move {
        shutdown.cancelled().await;
        info!("shutting down the listener");
        handle.graceful_shutdown(Some(limits.drain));
        upgraded.close();
        let _ = tokio::time::timeout(limits.drain, upgraded.wait()).await;
    });
    server
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    let _ = drained.await;
    Ok(())
}

#[derive(Clone)]
struct Acceptor {
    tls: Option<RustlsAcceptor>,
    first_response: Duration,
    write_stall: Duration,
    slots: Arc<Semaphore>,
}

impl<S: Send + 'static> Accept<TcpStream, S> for Acceptor {
    type Stream = ClientStream;
    type Service = S;
    type Future = BoxFuture<'static, io::Result<(ClientStream, S)>>;

    fn accept(&self, tcp: TcpStream, service: S) -> Self::Future {
        let slot = Arc::clone(&self.slots).try_acquire_owned();
        let Self {
            tls,
            first_response,
            write_stall,
            ..
        } = self.clone();
        Box::pin(async move {
            let slot = slot.map_err(|_| {
                metrics::counter!("certstream_sockets_rejected").increment(1);
                io::Error::other("too many open connections")
            })?;
            let io: Box<dyn Io> = match tls {
                Some(tls) => Box::new(tls.accept(tcp, ()).await?.0),
                None => Box::new(tcp),
            };
            let stream = ClientStream {
                io,
                first_response: Some(Box::pin(tokio::time::sleep(first_response))),
                write_stall,
                stalled: None,
                _slot: slot,
            };
            Ok((stream, service))
        })
    }
}

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

struct ClientStream {
    io: Box<dyn Io>,
    /// Gone once the first response byte is written. hyper has no limit of its
    /// own for the bytes it tells HTTP/1 and HTTP/2 apart by.
    first_response: Option<Pin<Box<Sleep>>>,
    write_stall: Duration,
    /// Running while the client takes nothing of what is being written to it.
    stalled: Option<Pin<Box<Sleep>>>,
    _slot: OwnedSemaphorePermit,
}

impl ClientStream {
    fn unless_stalled<T>(
        &mut self,
        cx: &mut Context<'_>,
        write: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if write.is_ready() {
            self.stalled = None;
            return write;
        }
        let limit = self.write_stall;
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        ready!(stalled.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        if read.is_pending()
            && let Some(deadline) = &mut self.first_response
        {
            ready!(deadline.as_mut().poll(cx));
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        read
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.first_response = None;
        let write = Pin::new(&mut self.io).poll_write(cx, buf);
        self.unless_stalled(cx, write)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.first_response = None;
        let write = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.unless_stalled(cx, write)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let write = Pin::new(&mut self.io).poll_flush(cx);
        self.unless_stalled(cx, write)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let write = Pin::new(&mut self.io).poll_shutdown(cx);
        self.unless_stalled(cx, write)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes};
    use axum::extract::State;
    use axum::routing::get;
    use futures::StreamExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n";
    /// A body that never ends. `open` tells whether the server still holds it.
    async fn endless(State(open): State<Arc<AtomicBool>>) -> Body {
        struct Open(Arc<AtomicBool>);
        impl Drop for Open {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        open.store(true, Ordering::SeqCst);
        let open = Open(open);
        Body::from_stream(futures::stream::repeat_with(move || {
            let _ = &open;
            Ok::<_, io::Error>(Bytes::from_static(&[b'x'; 16 * 1024]))
        }))
    }

    const LONG: Duration = Duration::from_secs(60);
    const SHORT: Duration = Duration::from_millis(200);

    fn limits() -> Limits {
        Limits {
            first_response: LONG,
            next_request: LONG,
            write_stall: LONG,
            drain: LONG,
            connections: 100,
        }
    }

    struct Running {
        addr: SocketAddr,
        shutdown: CancellationToken,
        served: tokio::task::JoinHandle<io::Result<()>>,
        endless_open: Arc<AtomicBool>,
        upgraded: TaskTracker,
    }

    impl Running {
        async fn start(tls: Option<RustlsConfig>, limits: Limits) -> Self {
            let endless_open = Arc::new(AtomicBool::new(false));
            let endless = get(endless).with_state(Arc::clone(&endless_open));
            let app = Router::new()
                .route("/endless", endless)
                .route("/", get(|| async { "ok" }))
                .route(
                    "/ticks",
                    get(|| async {
                        let ticks = tokio_stream::wrappers::IntervalStream::new(
                            tokio::time::interval(Duration::from_millis(20)),
                        );
                        Body::from_stream(
                            ticks.map(|_| Ok::<_, io::Error>(Bytes::from_static(b"tick"))),
                        )
                    }),
                );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shutdown = CancellationToken::new();
            let upgraded = TaskTracker::new();
            let served = serve(
                listener,
                app,
                tls,
                limits,
                upgraded.clone(),
                shutdown.clone(),
            );
            Self {
                addr,
                shutdown,
                served: tokio::spawn(served),
                endless_open,
                upgraded,
            }
        }

        async fn send(&self, bytes: &[u8]) -> TcpStream {
            let mut client = TcpStream::connect(self.addr).await.unwrap();
            client.write_all(bytes).await.unwrap();
            client
        }
    }

    async fn response(client: &mut TcpStream) -> String {
        let mut buf = [0; 1024];
        let n = timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    /// Whether the server closes the connection within a few seconds.
    async fn is_closed(client: &mut TcpStream) -> bool {
        let mut rest = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut rest))
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn a_connection_without_a_whole_request_is_closed() {
        let server = Running::start(
            None,
            Limits {
                first_response: SHORT,
                ..limits()
            },
        )
        .await;
        for start in ["", "GET / HTTP/1.1\r\nHo", "PRI * HTT"] {
            let mut client = server.send(start.as_bytes()).await;
            assert!(is_closed(&mut client).await, "{start:?} stayed open");
        }
    }

    #[tokio::test]
    async fn an_idle_kept_alive_connection_is_closed() {
        let server = Running::start(
            None,
            Limits {
                next_request: SHORT,
                ..limits()
            },
        )
        .await;
        let mut client = server.send(REQUEST).await;
        assert!(response(&mut client).await.starts_with("HTTP/1.1 200"));
        assert!(is_closed(&mut client).await);
    }

    #[tokio::test]
    async fn a_silent_tls_client_is_closed_after_the_handshake() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        let tls = RustlsConfig::from_pem(cert.pem().into(), signing_key.serialize_pem().into())
            .await
            .unwrap();
        let short = Limits {
            first_response: SHORT,
            ..limits()
        };
        let server = Running::start(Some(tls), short).await;

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let addr = server.addr;
        let closed = tokio::task::spawn_blocking(move || {
            let mut tcp = std::net::TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let name = "localhost".try_into().unwrap();
            let mut tls = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
            while tls.is_handshaking() {
                tls.complete_io(&mut tcp).unwrap();
            }
            let mut rest = [0; 4096];
            loop {
                match io::Read::read(&mut tcp, &mut rest) {
                    Ok(0) => return true,
                    Ok(_) => {}
                    Err(e) => return e.kind() == io::ErrorKind::ConnectionReset,
                }
            }
        });
        assert!(closed.await.unwrap());
    }

    #[tokio::test]
    async fn a_response_in_progress_outlives_the_request_limits() {
        let short = Limits {
            first_response: SHORT,
            next_request: SHORT,
            ..limits()
        };
        let server = Running::start(None, short).await;
        let mut client = server
            .send(b"GET /ticks HTTP/1.1\r\nHost: test\r\n\r\n")
            .await;
        let start = Instant::now();
        while start.elapsed() < 5 * SHORT {
            assert!(
                !response(&mut client).await.is_empty(),
                "closed after {:?}",
                start.elapsed()
            );
        }
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_is_cut_but_a_slow_one_is_not() {
        let server = Running::start(
            None,
            Limits {
                write_stall: SHORT,
                ..limits()
            },
        )
        .await;
        let mut client = server
            .send(b"GET /endless HTTP/1.1\r\nHost: test\r\n\r\n")
            .await;
        let mut buf = vec![0; 256 * 1024];
        let start = Instant::now();
        while start.elapsed() < 5 * SHORT {
            assert_ne!(client.read(&mut buf).await.unwrap(), 0);
            tokio::time::sleep(SHORT / 10).await;
        }
        assert!(
            server.endless_open.load(Ordering::SeqCst),
            "cut while it was reading"
        );

        let cut = async {
            while server.endless_open.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(5), cut)
            .await
            .expect("still connected without reading");
    }

    #[tokio::test]
    async fn connections_over_the_limit_are_refused_until_one_closes() {
        let server = Running::start(
            None,
            Limits {
                connections: 2,
                ..limits()
            },
        )
        .await;
        let first = server.send(b"").await;
        let mut second = server.send(REQUEST).await;
        assert!(response(&mut second).await.starts_with("HTTP/1.1 200"));

        let mut third = TcpStream::connect(server.addr).await.unwrap();
        assert!(is_closed(&mut third).await);

        drop(first);
        let served = async {
            loop {
                let mut client = TcpStream::connect(server.addr).await.unwrap();
                let mut byte = [0];
                if client.write_all(REQUEST).await.is_ok()
                    && matches!(client.read(&mut byte).await, Ok(1))
                {
                    return;
                }
            }
        };
        timeout(Duration::from_secs(5), served)
            .await
            .expect("the slot never came back");
    }

    /// The process exits when `serve` returns, so what an upgraded connection
    /// still has to send needs `serve` to wait, though not without end.
    #[tokio::test]
    async fn shutdown_waits_for_upgraded_connections_up_to_the_drain_time() {
        let server = Running::start(None, limits()).await;
        let farewell = Arc::new(AtomicBool::new(false));
        let (stop, sent) = (server.shutdown.clone(), Arc::clone(&farewell));
        server.upgraded.spawn(async move {
            stop.cancelled().await;
            tokio::time::sleep(SHORT).await;
            sent.store(true, Ordering::SeqCst);
        });
        server.shutdown.cancel();
        let ended = timeout(Duration::from_secs(5), server.served).await;
        ended.expect("still serving").unwrap().unwrap();
        assert!(farewell.load(Ordering::SeqCst));

        let server = Running::start(
            None,
            Limits {
                drain: SHORT,
                ..limits()
            },
        )
        .await;
        server.upgraded.spawn(std::future::pending::<()>());
        server.shutdown.cancel();
        let ended = timeout(Duration::from_secs(5), server.served).await;
        ended.expect("still serving").unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_unfinished_request_does_not_hold_up_shutdown() {
        let server = Running::start(
            None,
            Limits {
                drain: SHORT,
                ..limits()
            },
        )
        .await;
        let mut served = server.send(REQUEST).await;
        response(&mut served).await;
        let _partial = server.send(b"GET / HTTP/1.1\r\nHo").await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        server.shutdown.cancel();
        let ended = timeout(Duration::from_secs(5), server.served).await;
        ended.expect("still serving").unwrap().unwrap();
    }

    #[test]
    fn some_open_files_are_left_for_the_server_itself() {
        assert_eq!(connections_within(1024), 896);
        assert_eq!(connections_within(1_048_576), 1_047_552);
    }
}
