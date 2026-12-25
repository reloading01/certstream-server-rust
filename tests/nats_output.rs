//! The JetStream output: real `nats::start` and real watchers, against a small
//! broker mock.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use certstream_server_rust::api::{CertificateCache, LogTracker, ServerStats};
use certstream_server_rust::config::{
    CtLogConfig, CustomCtLog, NatsConfig, StateRecovery, StaticCtLog, StreamConfig,
};
use certstream_server_rust::ct::static_ct::{IssuerCache, run_static_ct_watcher};
use certstream_server_rust::ct::watcher::run_watcher_with_cache;
use certstream_server_rust::ct::{CtLog, WatcherContext};
use certstream_server_rust::dedup::DedupFilter;
use certstream_server_rust::filter::FilterHub;
use certstream_server_rust::models::PreSerializedMessage;
use certstream_server_rust::nats::{self, NatsSink};
use certstream_server_rust::state::StateManager;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Speaks the part of the NATS client protocol JetStream publishing uses.
#[derive(Default)]
struct Broker {
    max_payload: usize,
    streams: Mutex<HashMap<String, Value>>,
    /// (message id, subject, payload) in the order they were stored.
    stored: Mutex<Vec<(String, String, Vec<u8>)>>,
    ids: Mutex<HashSet<String>>,
    /// Swallow publishes: neither store nor answer them.
    hold: AtomicBool,
    /// Answer publishes with a store error that is not one of its limits.
    store_closed: AtomicBool,
    ack_delay_ms: AtomicU64,
    connections: Mutex<Vec<TcpStream>>,
}

fn subject_matches(pattern: &str, subject: &str) -> bool {
    let (mut p, mut s) = (pattern.split('.'), subject.split('.'));
    loop {
        match (p.next(), s.next()) {
            (Some(">"), Some(_)) => return true,
            (Some("*"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

const NO_RESPONDERS: Option<Value> = None;

impl Broker {
    fn start(max_payload: usize) -> (Arc<Self>, NatsConfig) {
        let broker = Arc::new(Self {
            max_payload,
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = NatsConfig {
            enabled: true,
            url: format!("nats://{}", listener.local_addr().unwrap()),
            ..NatsConfig::default()
        };
        let accept = Arc::clone(&broker);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                accept.connections.lock().push(conn.try_clone().unwrap());
                let broker = Arc::clone(&accept);
                std::thread::spawn(move || broker.serve(conn));
            }
        });
        (broker, config)
    }

    fn add_stream(&self, name: &str, config: Value) {
        let mut full = json!({"name": name, "subjects": ["certstream.>"], "retention": "interest",
            "discard": "new", "max_bytes": 8_589_934_592i64, "duplicate_window": 900_000_000_000u64,
            "max_consumers": -1, "max_msgs": -1, "max_age": 0, "storage": "file", "num_replicas": 1});
        full.as_object_mut()
            .unwrap()
            .extend(config.as_object().unwrap().clone());
        self.streams.lock().insert(name.into(), full);
    }

    fn drop_connections(&self) {
        for conn in self.connections.lock().drain(..) {
            let _ = conn.shutdown(Shutdown::Both);
        }
    }

    fn info(&self, config: &Value) -> Value {
        let ts = "2026-01-01T00:00:00Z";
        let n = self.stored.lock().len();
        json!({"type": "io.nats.jetstream.api.v1.stream_info_response", "config": config, "created": ts,
            "state": {"messages": n, "bytes": 0, "first_seq": 1, "first_ts": ts,
                      "last_seq": n, "last_ts": ts, "consumer_count": 0}})
    }

    /// The answer to one request, or `None` when it is swallowed.
    fn handle(&self, subject: &str, msg_id: &str, payload: Vec<u8>) -> Option<Option<Value>> {
        if let Some(name) = subject.strip_prefix("$JS.API.STREAM.INFO.") {
            return Some(Some(match self.streams.lock().get(name) {
                Some(config) => self.info(config),
                None => {
                    json!({"error": {"code": 404, "err_code": 10059, "description": "stream not found"}})
                }
            }));
        }
        if let Some(name) = subject.strip_prefix("$JS.API.STREAM.CREATE.") {
            let config: Value = serde_json::from_slice(&payload).unwrap();
            self.streams.lock().insert(name.into(), config.clone());
            return Some(Some(self.info(&config)));
        }
        let streams = self.streams.lock();
        let Some((name, config)) = streams.iter().find(|(_, c)| {
            let subjects = c["subjects"].as_array().unwrap();
            subjects
                .iter()
                .any(|p| subject_matches(p.as_str().unwrap(), subject))
        }) else {
            return Some(NO_RESPONDERS);
        };
        if self.hold.load(SeqCst) {
            return None;
        }
        if self.store_closed.load(SeqCst) {
            return Some(Some(json!({"error": {"code": 503, "err_code": 10077,
                "description": "store is closed"}})));
        }
        let mut stored = self.stored.lock();
        let used: usize = stored.iter().map(|(_, _, payload)| payload.len()).sum();
        if (used + payload.len()) as i64 > config["max_bytes"].as_i64().unwrap() {
            return Some(Some(json!({"error": {"code": 503, "err_code": 10077,
                "description": "maximum bytes exceeded"}})));
        }
        let duplicate = !self.ids.lock().insert(msg_id.into());
        if !duplicate {
            stored.push((msg_id.into(), subject.into(), payload));
        }
        Some(Some(
            json!({"stream": name, "seq": stored.len(), "duplicate": duplicate}),
        ))
    }

    fn serve(self: Arc<Self>, conn: TcpStream) {
        conn.set_nodelay(true).unwrap();
        let mut out = conn.try_clone().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<(Instant, String)>();
        std::thread::spawn(move || {
            for (due, frame) in rx {
                std::thread::sleep(due.saturating_duration_since(Instant::now()));
                if out.write_all(frame.as_bytes()).is_err() {
                    break;
                }
            }
        });
        let info = json!({"server_id": "MOCK", "server_name": "mock", "version": "2.12.0", "go": "go",
            "host": "127.0.0.1", "port": 4222, "headers": true, "proto": 1,
            "max_payload": self.max_payload, "jetstream": true, "client_id": 1});
        let _ = tx.send((Instant::now(), format!("INFO {info}\r\n")));

        let mut subs: Vec<(String, String)> = Vec::new();
        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["PING"] => drop(tx.send((Instant::now(), "PONG\r\n".into()))),
                ["SUB", subject, .., sid] => subs.push((subject.to_string(), sid.to_string())),
                [verb @ ("PUB" | "HPUB"), subject, reply, sizes @ ..] => {
                    let total: usize = sizes.last().unwrap().parse().unwrap();
                    let headers_len = if *verb == "HPUB" {
                        sizes[0].parse().unwrap()
                    } else {
                        0
                    };
                    let mut body = vec![0; total + 2];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    body.truncate(total);
                    let payload = body.split_off(headers_len);
                    let headers = String::from_utf8(body).unwrap();
                    let msg_id = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("Nats-Msg-Id: "));
                    let sid = subs
                        .iter()
                        .find(|(p, _)| subject_matches(p, reply))
                        .map(|s| &s.1);
                    let delay = Duration::from_millis(self.ack_delay_ms.load(SeqCst));
                    let frame = match (self.handle(subject, msg_id.unwrap_or(""), payload), sid) {
                        (None, _) | (_, None) => continue,
                        (Some(Some(answer)), Some(sid)) => {
                            let answer = answer.to_string();
                            format!("MSG {reply} {sid} {}\r\n{answer}\r\n", answer.len())
                        }
                        (Some(NO_RESPONDERS), Some(sid)) => {
                            format!("HMSG {reply} {sid} 16 16\r\nNATS/1.0 503\r\n\r\n\r\n")
                        }
                    };
                    let _ = tx.send((Instant::now() + delay, frame));
                }
                _ => {}
            }
        }
    }

    fn stored_ids(&self) -> Vec<String> {
        self.stored
            .lock()
            .iter()
            .map(|(id, _, _)| id.clone())
            .collect()
    }
}

/// A CT log serving the same certificates over RFC 6962 and static-CT.
#[derive(Clone)]
struct FakeCt {
    certs: Arc<Vec<Vec<u8>>>,
    tree_size: Arc<AtomicU64>,
    origin: String,
}

fn u24(n: usize) -> [u8; 3] {
    let b = (n as u32).to_be_bytes();
    [b[1], b[2], b[3]]
}

async fn sth(State(ct): State<FakeCt>) -> Json<Value> {
    Json(json!({"tree_size": ct.tree_size.load(SeqCst)}))
}

async fn entries(State(ct): State<FakeCt>, Query(r): Query<HashMap<String, usize>>) -> Json<Value> {
    let list: Vec<Value> = ct.certs[r["start"]..=r["end"]]
        .iter()
        .map(|der| {
            let mut leaf = vec![0, 0];
            leaf.extend(1_760_000_000_000u64.to_be_bytes());
            leaf.extend([0, 0]);
            leaf.extend(u24(der.len()));
            leaf.extend(der);
            leaf.extend([0, 0]);
            json!({"leaf_input": STANDARD.encode(leaf), "extra_data": STANDARD.encode([0, 0, 0])})
        })
        .collect();
    Json(json!({"entries": list}))
}

async fn checkpoint(State(ct): State<FakeCt>) -> String {
    format!(
        "{}\n{}\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n\u{2014} fake sig\n",
        ct.origin,
        ct.tree_size.load(SeqCst)
    )
}

async fn data_tile(State(ct): State<FakeCt>, Path(path): Path<String>) -> Vec<u8> {
    let tile: usize = path.parse().unwrap();
    let mut out = Vec::new();
    for der in &ct.certs[tile * 256..(tile + 1) * 256] {
        out.extend(1_760_000_000_000u64.to_be_bytes());
        out.extend([0, 0]);
        out.extend(u24(der.len()));
        out.extend(der);
        out.extend([0, 0, 0, 0]);
    }
    out
}

/// Serve `n` distinct certificates; returns the log's URL.
async fn fake_ct(n: usize) -> String {
    growing_ct(n, n).await.0
}

/// A log of `n` certificates that starts with `size` of them published.
async fn growing_ct(n: usize, size: usize) -> (String, Arc<AtomicU64>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let certs = (0..n)
        .map(|i| {
            let params = rcgen::CertificateParams::new(vec![format!("h{i}.example")]).unwrap();
            params.self_signed(&key).unwrap().der().to_vec()
        })
        .collect();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap().to_string();
    let url = format!("http://{origin}");
    let tree_size = Arc::new(AtomicU64::new(size as u64));
    let app = Router::new()
        .route("/ct/v1/get-sth", get(sth))
        .route("/ct/v1/get-entries", get(entries))
        .route("/checkpoint", get(checkpoint))
        .route("/tile/data/{*path}", get(data_tile))
        .with_state(FakeCt {
            certs: Arc::new(certs),
            tree_size: Arc::clone(&tree_size),
            origin,
        });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, tree_size)
}

/// One watcher reading a log from index 0, wired to the sink as `main.rs` does.
struct Watch {
    live: broadcast::Receiver<Arc<PreSerializedMessage>>,
    seen: usize,
    task: JoinHandle<()>,
}

impl Watch {
    fn start(
        url: &str,
        state: &Arc<StateManager>,
        sink: &NatsSink,
        streams: StreamConfig,
        static_ct: bool,
    ) -> Self {
        let (tx, live) = broadcast::channel(16_384);
        let ctx = WatcherContext {
            client: reqwest::Client::new(),
            tx: tx.clone(),
            config: Arc::new(CtLogConfig {
                batch_size: 128,
                poll_interval_ms: 50,
                ..CtLogConfig::default()
            }),
            state_manager: Arc::clone(state),
            cache: Arc::new(CertificateCache::new(16)),
            stats: Arc::new(ServerStats::new()),
            tracker: Arc::new(LogTracker::new()),
            shutdown: CancellationToken::new(),
            dedup: Arc::new(DedupFilter::new()),
            rate_limiter: None,
            streams: Arc::new(streams),
            filters: FilterHub::new(tx),
            nats: Some(sink.clone()),
            issuer_cache: Arc::new(IssuerCache::new()),
            resume: None,
        };
        let task = if static_ct {
            let log: StaticCtLog =
                serde_json::from_value(json!({"name": "fake log", "url": url})).unwrap();
            tokio::spawn(run_static_ct_watcher(log.into(), ctx))
        } else {
            let log: CustomCtLog =
                serde_json::from_value(json!({"name": "fake log", "url": url})).unwrap();
            tokio::spawn(run_watcher_with_cache(CtLog::from(log), ctx))
        };
        Self {
            live,
            seen: 0,
            task,
        }
    }

    /// Live messages broadcast so far.
    fn live(&mut self) -> usize {
        while self.live.try_recv().is_ok() {
            self.seen += 1;
        }
        self.seen
    }
}

fn state_from_zero(url: &str, head: usize, sink: &NatsSink) -> Arc<StateManager> {
    let state = StateManager::new(None, StateRecovery::default()).unwrap();
    state.update_index(url, 0, head as u64);
    state.gate_saves_on_acks(sink.acks.clone());
    state
}

async fn until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while !done() {
        if Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    true
}

const SOON: Duration = Duration::from_secs(10);

#[tokio::test]
async fn a_watcher_stopped_while_publishing_leaves_no_hole() {
    let (broker, config) = Broker::start(1 << 20);
    let url = fake_ct(1_024).await;
    let config = NatsConfig {
        queue_depth: 10,
        publish_timeout_secs: 1,
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let state = state_from_zero(&url, 1_024, &sink);
    broker.hold.store(true, SeqCst);
    let watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    watch.task.abort();
    let _ = watch.task.await;

    broker.hold.store(false, SeqCst);
    let watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
    until(SOON, || sink.acks.acked_index(&url) == Some(1_024)).await;
    assert_eq!(
        (sink.acks.acked_index(&url), broker.stored_ids().len()),
        (Some(1_024), 1_024)
    );
    watch.task.abort();
}

#[tokio::test]
async fn extensions_are_filled_in_when_only_v2_or_nats_reads_them() {
    let url = fake_ct(256).await;
    for (static_ct, v2) in [(false, true), (false, false), (true, true), (true, false)] {
        let (broker, config) = Broker::start(1 << 20);
        let sink = nats::start(&config, CancellationToken::new())
            .await
            .unwrap();
        let state = state_from_zero(&url, 256, &sink);
        let streams = StreamConfig {
            full: false,
            lite: false,
            domains_only: !v2,
            v2,
        };
        let mut watch = Watch::start(&url, &state, &sink, streams, static_ct);
        assert!(until(SOON, || sink.acks.acked_index(&url) == Some(256)).await);
        let san = |message: &[u8]| {
            let message: Value = serde_json::from_slice(message).unwrap();
            message["data"]["cert"]["extensions"]["subjectAltName"].clone()
        };
        assert_eq!(
            san(&broker.stored.lock()[0].2),
            "DNS:h0.example",
            "nats, static={static_ct} v2={v2}"
        );
        if v2 {
            assert_eq!(
                san(watch.live.try_recv().unwrap().v2.as_bytes()),
                "DNS:h0.example",
                "static={static_ct}"
            );
        }
        watch.task.abort();
    }
}
