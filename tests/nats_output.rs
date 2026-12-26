//! The JetStream output: real `nats::start` and real watchers, against a small
//! broker mock in the normal suite and against a real nats-server in the
//! `#[ignore]`d tests, which read its address from `NATS_URL`.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use async_nats::jetstream;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use certstream_server_rust::api::{CertificateCache, LogTracker, ServerStats};
use certstream_server_rust::config::{
    CtLogConfig, CustomCtLog, NatsConfig, NatsOnFull, NatsRetention, StateRecovery, StaticCtLog,
    StreamConfig,
};
use certstream_server_rust::ct::static_ct::{IssuerCache, run_static_ct_watcher};
use certstream_server_rust::ct::watcher::run_watcher_with_cache;
use certstream_server_rust::ct::{CtLog, WatcherContext};
use certstream_server_rust::dedup::DedupFilter;
use certstream_server_rust::filter::FilterHub;
use certstream_server_rust::models::PreSerializedMessage;
use certstream_server_rust::nats::{self, NatsSink, Record};
use certstream_server_rust::state::StateManager;
use futures::StreamExt as _;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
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
    store_error: Mutex<Option<Value>>,
    ack_delay_ms: AtomicU64,
    /// Refuse a CONNECT that does not carry this user and password.
    login: Mutex<Option<(&'static str, &'static str)>>,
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
        if let Some(error) = &*self.store_error.lock() {
            return Some(Some(json!({"error": error})));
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
                ["CONNECT", ..] => {
                    let options: Value =
                        serde_json::from_str(line.strip_prefix("CONNECT ").unwrap()).unwrap();
                    if let Some((user, pass)) = *self.login.lock()
                        && (options["user"] != user || options["pass"] != pass)
                    {
                        let refusal = "-ERR 'Authorization Violation'\r\n".into();
                        let _ = tx.send((Instant::now(), refusal));
                        return;
                    }
                }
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

fn certificates(n: usize) -> Vec<Vec<u8>> {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = |i| {
        let params = rcgen::CertificateParams::new(vec![format!("h{i}.example")]).unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    };
    (0..n).map(certificate).collect()
}

/// A log of `n` certificates that starts with `size` of them published.
async fn growing_ct(n: usize, size: usize) -> (String, Arc<AtomicU64>) {
    serve_ct(certificates(n), size).await
}

async fn serve_ct(certs: Vec<Vec<u8>>, size: usize) -> (String, Arc<AtomicU64>) {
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

/// Logs and metrics of the code running on this thread's runtime.
struct Observed {
    log: Arc<Mutex<Vec<u8>>>,
    metrics: PrometheusHandle,
    _guards: (
        tracing::subscriber::DefaultGuard,
        metrics::LocalRecorderGuard<'static>,
    ),
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn observe() -> Observed {
    let log = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&log);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter("certstream_server_rust::nats=info")
        .with_writer(move || LogWriter(Arc::clone(&writer)))
        .finish();
    let recorder = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
    Observed {
        log,
        metrics: recorder.handle(),
        _guards: (
            tracing::subscriber::set_default(subscriber),
            metrics::set_default_local_recorder(recorder),
        ),
    }
}

impl Observed {
    fn lines(&self, level: &str) -> Vec<String> {
        let text = String::from_utf8(self.log.lock().clone()).unwrap();
        text.lines()
            .filter(|l| l.contains(level))
            .map(String::from)
            .collect()
    }

    fn counter(&self, name: &str) -> u64 {
        let text = self.metrics.render();
        let value = text
            .lines()
            .find_map(|l| l.strip_prefix(name)?.trim().parse().ok());
        value.unwrap_or(0)
    }
}

const LOG: &str = "https://log.example";

fn record(index: u64, payload: usize) -> Record {
    Record {
        log_url: Arc::from(LOG),
        msg_id: format!("log:{index}"),
        index,
        subject: "certstream.custom.fake-log".into(),
        payload: bytes::Bytes::from(vec![b'x'; payload]),
    }
}

fn ids(range: std::ops::Range<u64>) -> Vec<String> {
    range.map(|i| format!("log:{i}")).collect()
}

#[tokio::test]
async fn records_are_published_under_the_configured_prefix() {
    let url = fake_ct(512).await;
    for (static_ct, subject) in [
        (false, "ct.custom.fake-log"),
        (true, "ct.static-ct.fake-log"),
    ] {
        let (broker, config) = Broker::start(1 << 20);
        let config = NatsConfig {
            subject_prefix: "ct".into(),
            queue_depth: 50,
            ..config
        };
        let sink = nats::start(&config, CancellationToken::new())
            .await
            .unwrap();
        let state = state_from_zero(&url, 512, &sink);
        let watch = Watch::start(&url, &state, &sink, StreamConfig::default(), static_ct);
        until(SOON, || sink.acks.acked_index(&url) == Some(512)).await;
        let subjects: HashSet<String> = broker.stored.lock().iter().map(|s| s.1.clone()).collect();
        assert_eq!(
            (broker.stored_ids().len(), subjects),
            (512, HashSet::from([subject.to_string()]))
        );
        watch.task.abort();
    }
}

/// A stream made while records still went to `certstream.>` whatever the prefix said.
#[tokio::test]
async fn a_stream_that_only_captures_the_default_prefix_keeps_receiving() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    broker.add_stream("CERTSTREAM", json!({}));
    let url = fake_ct(128).await;
    let config = NatsConfig {
        subject_prefix: "ct".into(),
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let state = state_from_zero(&url, 128, &sink);
    let watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
    assert!(until(SOON, || sink.acks.acked_index(&url) == Some(128)).await);
    assert_eq!(broker.stored_ids().len(), 128);
    assert_eq!(broker.stored.lock()[0].1, "certstream.custom.fake-log");
    let warnings = seen.lines("WARN");
    assert!(warnings.iter().any(|l| l.contains("ct.>")), "{warnings:?}");
    watch.task.abort();
}

#[tokio::test]
async fn a_stream_that_captures_other_logs_only_costs_the_records_not_the_feed() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    broker.add_stream("CERTSTREAM", json!({"subjects": ["ct.google.>"]}));
    // Somebody else's stream: nothing may land here either.
    broker.add_stream("OTHER", json!({"subjects": ["ct.custom.>"]}));
    let url = fake_ct(512).await;
    let config = NatsConfig {
        subject_prefix: "ct".into(),
        queue_depth: 50,
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let state = state_from_zero(&url, 512, &sink);
    let mut watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
    until(SOON, || sink.acks.acked_index(&url) == Some(512)).await;
    assert_eq!((watch.live(), broker.stored_ids().len()), (512, 0));
    assert_eq!(sink.acks.acked_index(&url), Some(512));
    assert_eq!(seen.counter("certstream_nats_dropped_total"), 512);
    let errors = seen.lines("ERROR");
    assert!(
        errors.iter().any(|l| l.contains("ct.google.>")),
        "{errors:?}"
    );
    watch.task.abort();
}

#[tokio::test]
async fn a_broker_with_a_login_takes_records_before_and_after_a_reconnect() {
    let (broker, config) = Broker::start(1 << 20);
    *broker.login.lock() = Some(("ct", "p:@ss, word"));
    let with = |username: Option<&str>, password: Option<&str>| NatsConfig {
        username: username.map(Into::into),
        password: password.map(Into::into),
        ..config.clone()
    };
    for refused in [with(None, None), with(Some("ct"), Some("other"))] {
        let error = match nats::start(&refused, CancellationToken::new()).await {
            Ok(_) => panic!("started"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("authorization violation"), "{error}");
    }

    let config = with(Some("ct"), Some("p:@ss, word"));
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    assert!(sink.publish(record(0, 100)).await);
    assert!(until(SOON, || sink.acks.acked_index(LOG) == Some(1)).await);
    broker.drop_connections();
    assert!(sink.publish(record(1, 100)).await);
    assert!(until(SOON, || sink.acks.acked_index(LOG) == Some(2)).await);
    assert_eq!(broker.stored_ids(), ids(0..2));
}

/// The position would move past every record without one being stored.
#[tokio::test]
async fn a_stream_that_captures_none_of_the_subjects_stops_the_start() {
    let (broker, config) = Broker::start(1 << 20);
    broker.add_stream(
        "CERTSTREAM",
        json!({"subjects": ["orders.>", "*.eu.>", "ct.prod", "ct.prod.*", "ct.prod.a.b.c"]}),
    );
    let config = NatsConfig {
        subject_prefix: "ct.prod".into(),
        ..config
    };
    let error = match nats::start(&config, CancellationToken::new()).await {
        Ok(_) => panic!("started"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("orders.>") && error.contains("ct.prod.>"),
        "{error}"
    );
}

#[tokio::test]
async fn an_existing_stream_is_reported_with_its_own_settings() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    let existing = json!({"discard": "old", "retention": "limits", "max_bytes": 1_000_000,
        "duplicate_window": 120_000_000_000u64});
    broker.add_stream("CERTSTREAM", existing);
    let before = broker.streams.lock()["CERTSTREAM"].clone();
    nats::start(&config, CancellationToken::new())
        .await
        .unwrap();

    let enabled = seen.lines("INFO").join("\n");
    assert!(enabled.contains("max_bytes=1000000"), "{enabled}");
    assert!(enabled.contains("duplicate_window_secs=120"), "{enabled}");
    let warnings = seen.lines("WARN").join("\n");
    for setting in ["max_bytes", "duplicate_window_secs", "discard", "retention"] {
        assert!(warnings.contains(setting), "{setting} not in {warnings}");
    }
    assert_eq!(
        broker.streams.lock()["CERTSTREAM"],
        before,
        "somebody else's stream was changed"
    );
}

#[tokio::test]
async fn a_new_stream_keeps_its_records_and_refuses_when_full() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let created = broker.streams.lock()["CERTSTREAM"].clone();
    assert_eq!(
        (&created["retention"], &created["discard"]),
        (&json!("limits"), &json!("new"))
    );
    let warnings = seen.lines("WARN");
    assert!(
        warnings.len() == 1 && warnings[0].contains("once the stream is full"),
        "{warnings:?}"
    );
}

#[tokio::test]
async fn an_interest_stream_is_created_and_warns_until_it_has_a_consumer() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    let config = NatsConfig {
        retention: NatsRetention::Interest,
        ..config
    };
    nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let created = broker.streams.lock()["CERTSTREAM"].clone();
    assert_eq!(
        (&created["retention"], &created["discard"]),
        (&json!("interest"), &json!("new"))
    );
    let warnings = seen.lines("WARN");
    assert!(
        warnings.len() == 1 && warnings[0].contains("no consumer"),
        "{warnings:?}"
    );
}

#[tokio::test]
async fn a_stream_with_another_retention_is_reported_and_left_alone() {
    for (configured, existing) in [
        (NatsRetention::Interest, "limits"),
        (NatsRetention::Limits, "interest"),
        (NatsRetention::Limits, "workqueue"),
    ] {
        let seen = observe();
        let (broker, config) = Broker::start(1 << 20);
        broker.add_stream("CERTSTREAM", json!({"retention": existing}));
        let before = broker.streams.lock()["CERTSTREAM"].clone();
        let config = NatsConfig {
            retention: configured,
            ..config
        };
        nats::start(&config, CancellationToken::new())
            .await
            .unwrap();
        let warnings = seen.lines("WARN").join("\n");
        let expected = format!("retention is {existing}, not ");
        assert!(warnings.contains(&expected), "{expected}: {warnings}");
        assert_eq!(broker.streams.lock()["CERTSTREAM"], before);
    }
}

#[tokio::test]
async fn a_full_stream_does_not_stop_reading_or_the_live_stream() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    let url = fake_ct(1_024).await;
    let config = NatsConfig {
        max_bytes: 100_000,
        queue_depth: 50,
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let state = state_from_zero(&url, 1_024, &sink);
    let mut watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
    until(SOON, || sink.acks.acked_index(&url) == Some(1_024)).await;

    let stored = broker.stored_ids().len();
    assert!(stored > 0 && stored < 1_024, "stored {stored}");
    assert_eq!(
        (watch.live(), sink.acks.acked_index(&url)),
        (1_024, Some(1_024))
    );
    assert_eq!(
        seen.counter("certstream_nats_dropped_total"),
        1_024 - stored as u64
    );
    let errors = seen.lines("ERROR");
    assert!(
        errors.len() == 1 && errors[0].contains("maximum bytes exceeded"),
        "{errors:?}"
    );
    watch.task.abort();
}

#[tokio::test]
async fn a_record_dropped_from_a_full_queue_does_not_pin_the_position() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    broker.hold.store(true, SeqCst);
    let config = NatsConfig {
        on_full: NatsOnFull::Drop,
        queue_depth: 4,
        publish_timeout_secs: 1,
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    for i in 0..1_000 {
        sink.publish(record(i, 100)).await;
    }
    until(SOON, || sink.acks.acked_index(LOG) == Some(1_000)).await;
    assert_eq!(
        (sink.acks.acked_index(LOG), sink.acks.pending()),
        (Some(1_000), 0)
    );
    assert_eq!(seen.counter("certstream_nats_dropped_total"), 1_000);
    let errors = seen.lines("ERROR");
    assert!(!errors.is_empty() && errors.len() < 5, "{errors:?}");
}

/// Nothing took these records, so a restart has to read them again.
#[tokio::test]
async fn a_record_refused_by_a_stopped_publisher_stays_unsettled() {
    for on_full in [NatsOnFull::Block, NatsOnFull::Drop] {
        let (_broker, config) = Broker::start(1 << 20);
        let cancel = CancellationToken::new();
        let config = NatsConfig { on_full, ..config };
        let sink = nats::start(&config, cancel.clone()).await.unwrap();
        sink.acks.resume_at(LOG, 0);
        cancel.cancel();
        let mut index = 0;
        while sink.publish(record(index, 100)).await {
            index += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(sink.acks.pending(), 0, "record {index} was settled");
    }
}

#[tokio::test]
async fn a_slow_ack_does_not_limit_the_rate_and_order_is_kept() {
    let (broker, config) = Broker::start(1 << 20);
    broker.ack_delay_ms.store(5, SeqCst);
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    let started = Instant::now();
    for i in 0..2_000 {
        sink.publish(record(i, 100)).await;
    }
    assert!(
        until(Duration::from_secs(20), || sink.acks.acked_index(LOG)
            == Some(2_000))
        .await
    );
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(4),
        "2000 records with 5 ms acks took {took:?}"
    );
    assert_eq!(broker.stored_ids(), ids(0..2_000));
}

#[tokio::test]
async fn an_unanswering_broker_is_retried_in_order_without_a_line_per_record() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    broker.hold.store(true, SeqCst);
    let config = NatsConfig {
        publish_timeout_secs: 1,
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    for i in 0..500 {
        sink.publish(record(i, 100)).await;
    }
    assert!(
        until(SOON, || seen
            .lines("WARN")
            .iter()
            .filter(|l| l.contains("attempt="))
            .count()
            >= 2)
        .await
    );
    assert_eq!(sink.acks.acked_index(LOG), Some(0));
    broker.hold.store(false, SeqCst);
    assert!(until(SOON, || sink.acks.acked_index(LOG) == Some(500)).await);
    assert_eq!(broker.stored_ids(), ids(0..500));
    let retries = seen
        .lines("WARN")
        .iter()
        .filter(|l| l.contains("attempt="))
        .count();
    assert!(retries < 6, "{retries} lines");
    assert_eq!(seen.counter("certstream_nats_dropped_total"), 0);
}

/// The same error code as a full stream, from a server that is going down.
#[tokio::test]
async fn a_store_error_that_is_not_a_limit_is_retried() {
    let (broker, config) = Broker::start(1 << 20);
    *broker.store_error.lock() =
        Some(json!({"code": 503, "err_code": 10077, "description": "store is closed"}));
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    for i in 0..10 {
        sink.publish(record(i, 100)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    *broker.store_error.lock() = None;
    assert!(until(SOON, || sink.acks.acked_index(LOG) == Some(10)).await);
    assert_eq!(broker.stored_ids(), ids(0..10));
}

/// A stream cannot be unsealed, so waiting would hold the feed up for good.
#[tokio::test]
async fn a_sealed_stream_costs_the_records_not_the_feed() {
    let (broker, config) = Broker::start(1 << 20);
    *broker.store_error.lock() = Some(json!({"code": 400, "err_code": 10109,
        "description": "invalid operation on sealed stream"}));
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    for i in 0..10 {
        sink.publish(record(i, 100)).await;
    }
    assert!(until(SOON, || sink.acks.acked_index(LOG) == Some(10)).await);
}

#[tokio::test]
async fn losses_right_before_the_shutdown_are_logged_too() {
    let seen = observe();
    let (broker, config) = Broker::start(1 << 20);
    *broker.store_error.lock() =
        Some(json!({"code": 503, "err_code": 10077, "description": "maximum bytes exceeded"}));
    let cancel = CancellationToken::new();
    let sink = nats::start(&config, cancel.clone()).await.unwrap();
    sink.acks.resume_at(LOG, 0);
    sink.publish(record(0, 100)).await;
    assert!(until(SOON, || !seen.lines("ERROR").is_empty()).await);
    for i in 1..50 {
        sink.publish(record(i, 100)).await;
    }
    assert!(until(SOON, || sink.acks.acked_index(LOG) == Some(50)).await);
    cancel.cancel();

    let logged = || -> u64 {
        let lost = |line: &String| {
            line.split_once("lost=")?
                .1
                .split(' ')
                .next()?
                .parse::<u64>()
                .ok()
        };
        seen.lines("ERROR").iter().filter_map(lost).sum()
    };
    assert!(until(SOON, || logged() == 50).await, "{}", logged());
}

/// Acknowledgements in flight are lost with the connection; waiting out
/// `publish_timeout_secs` for them would hold the live stream up as long.
#[tokio::test]
async fn records_in_flight_when_the_connection_drops_are_sent_again_on_reconnect() {
    let (broker, config) = Broker::start(1 << 20);
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    broker.hold.store(true, SeqCst);
    for i in 0..100 {
        sink.publish(record(i, 100)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    broker.hold.store(false, SeqCst);
    broker.drop_connections();
    let stored = until(Duration::from_secs(4), || {
        sink.acks.acked_index(LOG) == Some(100)
    })
    .await;
    assert!(stored, "acked {:?}", sink.acks.acked_index(LOG));
    assert_eq!(broker.stored_ids(), ids(0..100));
}

#[tokio::test]
async fn a_record_over_max_payload_is_given_up_on() {
    let seen = observe();
    let (broker, config) = Broker::start(1_000);
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    for i in 0..5 {
        sink.publish(record(i, if i == 2 { 2_000 } else { 100 }))
            .await;
    }
    until(Duration::from_secs(4), || {
        sink.acks.acked_index(LOG) == Some(5)
    })
    .await;
    assert_eq!(sink.acks.acked_index(LOG), Some(5));
    assert_eq!(broker.stored_ids(), ["log:0", "log:1", "log:3", "log:4"]);
    assert_eq!(seen.counter("certstream_nats_dropped_total"), 1);
    let errors = seen.lines("ERROR");
    assert!(
        errors.len() == 1 && errors[0].contains("log:2"),
        "{errors:?}"
    );
}

#[tokio::test]
async fn an_ack_is_waited_for_as_long_as_configured() {
    let (broker, config) = Broker::start(1 << 20);
    let config = NatsConfig {
        on_full: NatsOnFull::Drop,
        publish_timeout_secs: 30,
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    broker.hold.store(true, SeqCst);
    sink.publish(record(0, 100)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    while sink.acks.acked_index(LOG) == Some(0) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let waited = started.elapsed().as_secs_f64();
    assert!(
        (29.0..31.0).contains(&waited),
        "gave up after {waited:.1} s"
    );
}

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

/// The live streams drop a certificate that was seen before, the stream keeps
/// one record per log entry, and an entry nobody can read holds nothing back.
#[tokio::test]
async fn every_readable_entry_is_stored_also_a_known_certificate() {
    let mut certs = certificates(128);
    certs[5] = vec![1; 4];
    certs.extend(certs.clone());
    let (url, _) = serve_ct(certs, 256).await;
    for static_ct in [false, true] {
        let (broker, config) = Broker::start(1 << 20);
        let sink = nats::start(&config, CancellationToken::new())
            .await
            .unwrap();
        let state = state_from_zero(&url, 256, &sink);
        let mut watch = Watch::start(&url, &state, &sink, StreamConfig::default(), static_ct);
        until(SOON, || sink.acks.acked_index(&url) == Some(256)).await;
        assert_eq!(
            (
                sink.acks.acked_index(&url),
                broker.stored_ids().len(),
                watch.live()
            ),
            (Some(256), 254, 127),
            "static={static_ct}"
        );
        watch.task.abort();
    }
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

/// A stream of its own on the server at `NATS_URL`.
async fn real(name: &str) -> (jetstream::Context, NatsConfig) {
    let url = std::env::var("NATS_URL").expect("NATS_URL names a nats-server started with -js");
    let context = jetstream::new(async_nats::connect(&url).await.unwrap());
    let _ = context.delete_stream(name).await;
    let config = NatsConfig {
        enabled: true,
        url,
        stream: name.into(),
        subject_prefix: name.to_lowercase(),
        ..NatsConfig::default()
    };
    (context, config)
}

/// Create a durable consumer and acknowledge everything it is sent; returns
/// the ids in delivery order.
async fn consume(context: &jetstream::Context, stream: &str) -> Arc<Mutex<Vec<String>>> {
    let durable = jetstream::consumer::pull::Config {
        durable_name: Some("reader".into()),
        max_ack_pending: 10_000,
        ..Default::default()
    };
    let consumer = context
        .create_consumer_on_stream(durable, stream)
        .await
        .unwrap();
    let mut messages = consumer.messages().await.unwrap();
    let ids: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&ids);
    tokio::spawn(async move {
        while let Some(message) = messages.next().await {
            let Ok(message) = message else { continue };
            let id = message
                .headers
                .as_ref()
                .unwrap()
                .get("Nats-Msg-Id")
                .unwrap();
            seen.lock().push(id.to_string());
            let _ = message.ack().await;
        }
    });
    ids
}

async fn stream_state(context: &jetstream::Context, stream: &str) -> jetstream::stream::State {
    context
        .get_stream(stream)
        .await
        .unwrap()
        .cached_info()
        .state
        .clone()
}

/// Forwards to `NATS_URL`, holding every byte back `one_way` in each direction.
async fn delayed(one_way: Duration) -> String {
    let server = std::env::var("NATS_URL").unwrap().replace("nats://", "");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("nats://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let upstream = tokio::net::TcpStream::connect(&server).await.unwrap();
            client.set_nodelay(true).unwrap();
            upstream.set_nodelay(true).unwrap();
            let (client_read, client_write) = client.into_split();
            let (server_read, server_write) = upstream.into_split();
            for (mut from, mut to) in [(client_read, server_write), (server_read, client_write)] {
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                tokio::spawn(async move {
                    let mut buf = vec![0; 64 * 1024];
                    while let Ok(n @ 1..) = from.read(&mut buf).await {
                        let _ = tx.send((Instant::now() + one_way, buf[..n].to_vec()));
                    }
                });
                tokio::spawn(async move {
                    while let Some((due, bytes)) = rx.recv().await {
                        // Even a zero sleep costs a timer tick, once per chunk.
                        if due > Instant::now() {
                            tokio::time::sleep_until(due.into()).await;
                        }
                        if to.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    url
}

fn real_record(prefix: &str, index: u64) -> Record {
    Record {
        subject: format!("{prefix}.custom.fake-log"),
        ..record(index, 1_800)
    }
}

/// The server is often started before anything reads the stream; what is
/// published until then has to be there for the first consumer.
#[tokio::test]
#[ignore = "needs NATS_URL"]
async fn real_records_published_before_the_first_consumer_reach_it() {
    let (context, config) = real("EARLY").await;
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    for i in 0..1_000 {
        sink.publish(real_record("early", i)).await;
    }
    assert!(until(SOON, || sink.acks.acked_index(LOG) == Some(1_000)).await);
    let read = consume(&context, "EARLY").await;
    until(Duration::from_secs(5), || read.lock().len() == 1_000).await;
    println!(
        "published 1000 without a consumer, the first consumer read {}",
        read.lock().len()
    );
    assert!(
        *read.lock() == ids(0..1_000),
        "records are missing or out of order"
    );
}

#[tokio::test]
#[ignore = "needs NATS_URL"]
async fn real_custom_prefix_is_stored() {
    let (context, config) = real("PREFIX").await;
    let url = fake_ct(1_024).await;
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let state = state_from_zero(&url, 1_024, &sink);
    let mut watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
    until(SOON, || sink.acks.acked_index(&url) == Some(1_024)).await;
    let stored = stream_state(&context, "PREFIX").await.messages;
    println!(
        "stored {stored}, live {}, acked {:?}",
        watch.live(),
        sink.acks.acked_index(&url)
    );
    assert_eq!(stored, 1_024);
}

#[tokio::test]
#[ignore = "needs NATS_URL"]
async fn real_full_stream_keeps_the_feed_running() {
    let seen = observe();
    let (context, config) = real("FULL").await;
    let url = fake_ct(4_096).await;
    let config = NatsConfig {
        max_bytes: 1_000_000,
        queue_depth: 100,
        subject_prefix: "certstream".into(),
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let state = state_from_zero(&url, 4_096, &sink);
    let mut watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
    until(SOON, || sink.acks.acked_index(&url) == Some(4_096)).await;
    let stored = stream_state(&context, "FULL").await.messages;
    let dropped = seen.counter("certstream_nats_dropped_total");
    println!(
        "stored {stored}, live {}, acked {:?}, certstream_nats_dropped_total {dropped}",
        watch.live(),
        sink.acks.acked_index(&url)
    );
    println!("{}", seen.lines("ERROR").join("\n"));
    assert_eq!(
        (watch.live(), sink.acks.acked_index(&url)),
        (4_096, Some(4_096))
    );
    assert_eq!(stored + dropped, 4_096);
    assert!(dropped > 0 && seen.lines("ERROR").len() == 1);
}

/// Under `retention: interest`, acknowledged records make room.
#[tokio::test]
#[ignore = "needs NATS_URL"]
async fn real_interest_stream_with_a_keeping_up_consumer_never_fills() {
    let seen = observe();
    let (context, config) = real("INTEREST").await;
    let config = NatsConfig {
        max_bytes: 4_000_000,
        retention: NatsRetention::Interest,
        ..config
    };
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    let read = consume(&context, "INTEREST").await;
    sink.acks.resume_at(LOG, 0);
    // About 38 MB through a 4 MB stream, at the documented 2,000 records a second.
    let started = Instant::now();
    for i in 0..20_000 {
        sink.publish(real_record("interest", i)).await;
        if i % 20 == 0 {
            let due = Duration::from_millis(i / 2);
            tokio::time::sleep(due.saturating_sub(started.elapsed())).await;
        }
    }
    until(SOON, || read.lock().len() == 20_000).await;
    let dropped = seen.counter("certstream_nats_dropped_total");
    println!(
        "published 20000, consumer read {}, dropped {dropped}",
        read.lock().len()
    );
    assert_eq!((dropped, read.lock().len()), (0, 20_000));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs NATS_URL"]
async fn real_publish_rate_by_round_trip() {
    for rtt_ms in [0u64, 1, 5] {
        let (context, config) = real("RATE").await;
        let config = match rtt_ms {
            0 => config,
            ms => NatsConfig {
                url: delayed(Duration::from_micros(ms * 500)).await,
                ..config
            },
        };
        let probe = jetstream::new(async_nats::connect(&config.url).await.unwrap());
        let started = Instant::now();
        for _ in 0..50 {
            probe.query_account().await.unwrap();
        }
        let rtt = started.elapsed().as_secs_f64() * 1e3 / 50.0;
        let sink = nats::start(&config, CancellationToken::new())
            .await
            .unwrap();
        sink.acks.resume_at(LOG, 0);
        let feeder = sink.clone();
        let feed = tokio::spawn(async move {
            let mut index = 0;
            while feeder.publish(real_record("rate", index)).await {
                index += 1;
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (started, from) = (Instant::now(), sink.acks.acked_index(LOG).unwrap());
        tokio::time::sleep(Duration::from_secs(4)).await;
        let stored = sink.acks.acked_index(LOG).unwrap() - from;
        println!(
            "added rtt {rtt_ms} ms, measured {rtt:.2} ms: {:.0} records/s",
            stored as f64 / started.elapsed().as_secs_f64()
        );
        feed.abort();
        context.delete_stream("RATE").await.unwrap();
    }
}

/// `NATS_RESTART` is the shell command that restarts the server.
#[tokio::test]
#[ignore = "needs NATS_URL and NATS_RESTART"]
async fn real_broker_restart_loses_and_repeats_nothing() {
    let restart = std::env::var("NATS_RESTART").expect("NATS_RESTART");
    let seen = observe();
    let (context, config) = real("RESTART").await;
    let sink = nats::start(&config, CancellationToken::new())
        .await
        .unwrap();
    sink.acks.resume_at(LOG, 0);
    let started = Instant::now();
    let restarted = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        let at = Instant::now();
        assert!(
            std::process::Command::new("sh")
                .args(["-c", &restart])
                .status()
                .unwrap()
                .success()
        );
        at.elapsed()
    });
    let mut longest_wait = Duration::ZERO;
    for i in 0..20_000 {
        let at = Instant::now();
        assert!(sink.publish(real_record("restart", i)).await);
        longest_wait = longest_wait.max(at.elapsed());
        if i % 20 == 0 {
            let due = Duration::from_millis(i / 2);
            tokio::time::sleep(due.saturating_sub(started.elapsed())).await;
        }
    }
    let done = until(Duration::from_secs(60), || {
        sink.acks.acked_index(LOG) == Some(20_000)
    })
    .await;
    println!(
        "restart command took {:?}; all acked: {done} after {:?}; longest wait for the queue {longest_wait:?}",
        restarted.join().unwrap(),
        started.elapsed()
    );
    println!(
        "{}\n{}",
        seen.lines("WARN").join("\n"),
        seen.lines("ERROR").join("\n")
    );
    let read = consume(&context, "RESTART").await;
    until(Duration::from_secs(20), || read.lock().len() >= 20_000).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let read = read.lock().clone();
    let distinct: HashSet<&String> = read.iter().collect();
    println!(
        "in the stream: {} records, {} distinct, in log order: {}",
        read.len(),
        distinct.len(),
        read == ids(0..20_000)
    );
    assert_eq!((read.len(), distinct.len()), (20_000, 20_000));
}

/// Stopped in the middle of a log and started again from the state file, with
/// the pieces put together and taken down as `main.rs` does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs NATS_URL"]
async fn real_restart_resumes_at_the_stored_position() {
    let (context, config) = real("RESUME").await;
    let (url, tree_size) = growing_ct(12_000, 1_000).await;
    let path = format!("{}/nats_resume.json", env!("CARGO_TARGET_TMPDIR"));
    let _ = std::fs::remove_file(&path);
    let saved = || -> u64 {
        let state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        state["logs"][&url]["current_index"].as_u64().unwrap()
    };

    for (from, to) in [(1_000, 6_000), (6_000, 12_000)] {
        let cancel = CancellationToken::new();
        let state = StateManager::new(Some(path.clone()), StateRecovery::default()).unwrap();
        state
            .clone()
            .start_periodic_save(Duration::from_millis(200), cancel.clone());
        let sink = nats::start(&config, cancel.clone()).await.unwrap();
        state.gate_saves_on_acks(sink.acks.clone());
        let watch = Watch::start(&url, &state, &sink, StreamConfig::default(), false);
        for size in (from..=to).step_by(100) {
            tree_size.store(size, SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if to == 12_000 {
            assert!(until(SOON, || sink.acks.acked_index(&url) == Some(to)).await);
        }
        cancel.cancel();
        watch.task.abort();
        tokio::time::sleep(Duration::from_millis(100)).await;
        state.save_if_dirty().await;
        let stored = stream_state(&context, "RESUME").await.messages;
        println!(
            "stopped at a head of {to}: stored {stored}, saved position {}",
            saved()
        );
        assert!(saved() > 0 && saved() <= stored);
    }

    let read = consume(&context, "RESUME").await;
    until(SOON, || read.lock().len() == 12_000).await;
    let distinct = read.lock().iter().collect::<HashSet<_>>().len();
    println!(
        "in the stream: {} records, {distinct} distinct",
        read.lock().len()
    );
    assert_eq!((read.lock().len(), distinct), (12_000, 12_000));
}
