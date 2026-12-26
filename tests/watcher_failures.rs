//! Both watchers against a log that misbehaves, over a real socket and on a clock
//! that runs about 150 times as fast, so a wait of minutes takes a second.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::Response;
use certstream_server_rust::api::{CertificateCache, LogStatus, LogTracker, ServerStats};
use certstream_server_rust::config::{
    CtLogConfig, CustomCtLog, MerkleVerification, NamesTiles, StateRecovery, StaticCtLog,
    StreamConfig,
};
use certstream_server_rust::ct::static_ct::{IssuerCache, fetch_issuer, run_static_ct_watcher};
use certstream_server_rust::ct::watcher::run_watcher_with_cache;
use certstream_server_rust::ct::{CtLog, ParseOptions, WatcherContext};
use certstream_server_rust::dedup::DedupFilter;
use certstream_server_rust::filter::FilterHub;
use certstream_server_rust::state::StateManager;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: bytes::Bytes,
    delay: Duration,
}

impl Reply {
    fn ok(body: impl Into<bytes::Bytes>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::ok("")
        }
    }

    fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn after(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

/// Answers a request, given the seconds since the log started and its path.
type Script = dyn Fn(f64, &str) -> Reply + Send + Sync;

#[derive(Clone)]
struct FakeLog {
    host: String,
    started: Instant,
    script: Arc<Script>,
    requests: Arc<Mutex<Vec<(f64, String)>>>,
}

impl FakeLog {
    /// `script` gets the host the log listens on, which is its origin.
    async fn start<S>(script: impl FnOnce(String) -> S) -> Self
    where
        S: Fn(f64, &str) -> Reply + Send + Sync + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let log = Self {
            script: Arc::new(script(host.clone())),
            host,
            started: Instant::now(),
            requests: Arc::default(),
        };
        let app = Router::new().fallback(answer).with_state(log.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        log
    }

    fn url(&self) -> String {
        format!("http://{}", self.host)
    }

    /// When each request whose path contains `part` came in, in seconds.
    fn times(&self, part: &str) -> Vec<f64> {
        let requests = self.requests.lock();
        requests
            .iter()
            .filter(|(_, path)| path.contains(part))
            .map(|(at, _)| *at)
            .collect()
    }

    /// Longest time the log was left alone up to `until`.
    fn longest_pause(&self, until: f64) -> f64 {
        let mut times = self.times("");
        times.push(until);
        times.windows(2).map(|w| w[1] - w[0]).fold(0.0, f64::max)
    }
}

async fn answer(State(log): State<FakeLog>, request: Request) -> Response<Body> {
    let path = request.uri().path_and_query().unwrap().to_string();
    let at = log.started.elapsed().as_secs_f64();
    let reply = (log.script)(at, &path);
    log.requests.lock().push((at, path));
    tokio::time::sleep(reply.delay).await;
    let mut response = Response::builder().status(reply.status);
    for (name, value) in reply.headers {
        response = response.header(name, value);
    }
    response.body(Body::from(reply.body)).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Rfc6962,
    StaticCt,
}

impl Kind {
    fn head_path(self) -> &'static str {
        match self {
            Self::Rfc6962 => "/ct/v1/get-sth",
            Self::StaticCt => "/checkpoint",
        }
    }

    fn head(self, host: &str, tree_size: u64) -> Reply {
        match self {
            Self::Rfc6962 => Reply::ok(format!("{{\"tree_size\":{tree_size}}}")),
            Self::StaticCt => Reply::ok(checkpoint(host, tree_size)),
        }
    }
}

fn checkpoint(host: &str, tree_size: u64) -> String {
    format!(
        "{host}\n{tree_size}\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— {host} AAAAAAAA\n"
    )
}

/// `count` x509 entries with an unparseable certificate of `cert_len` bytes.
fn data_tile(count: usize, cert_len: usize) -> Vec<u8> {
    data_tile_with_chain(count, cert_len, &[])
}

fn data_tile_with_chain(count: usize, cert_len: usize, chain: &[[u8; 32]]) -> Vec<u8> {
    let mut tile = Vec::new();
    for _ in 0..count {
        tile.extend_from_slice(&[0; 10]);
        tile.extend_from_slice(&(cert_len as u32).to_be_bytes()[1..]);
        tile.resize(tile.len() + cert_len, 1);
        tile.extend_from_slice(&[0; 2]);
        tile.extend_from_slice(&(chain.len() as u16 * 32).to_be_bytes());
        tile.extend_from_slice(chain.as_flattened());
    }
    tile
}

/// First and last index a get-entries path asks for.
fn range(path: &str) -> (u64, u64) {
    let query = path.split_once("start=").unwrap().1;
    let (start, end) = query.split_once("&end=").unwrap();
    (start.parse().unwrap(), end.parse().unwrap())
}

/// Every entry a get-entries path asks for, and how many they are.
fn entries(path: &str, leaf_input: &str) -> (u64, Reply) {
    let (start, end) = range(path);
    let count = end - start + 1;
    let entry = format!("{{\"leaf_input\":\"{leaf_input}\",\"extra_data\":\"\"}}");
    let list = vec![entry; count as usize].join(",");
    (count, Reply::ok(format!("{{\"entries\":[{list}]}}")))
}

struct Watch {
    url: String,
    state: Arc<StateManager>,
    tracker: Arc<LogTracker>,
}

impl Watch {
    /// Watch `log`, resuming from `saved` if there is a saved position.
    fn start(kind: Kind, log: &FakeLog, saved: Option<u64>, config: CtLogConfig) -> Self {
        Self::start_with(kind, log, saved, config, serde_json::json!({}))
    }

    fn start_with(
        kind: Kind,
        log: &FakeLog,
        saved: Option<u64>,
        config: CtLogConfig,
        static_fields: serde_json::Value,
    ) -> Self {
        let url = log.url();
        let state = StateManager::new(None, StateRecovery::default()).unwrap();
        if let Some(index) = saved {
            state.update_index(&url, index, index);
        }
        let tracker = Arc::new(LogTracker::new());
        tracker.register("fake log".into(), url.clone(), "fake".into());
        let (tx, _) = broadcast::channel(16);
        let ctx = WatcherContext {
            client: reqwest::Client::new(),
            tx: tx.clone(),
            config: Arc::new(config),
            state_manager: state.clone(),
            cache: Arc::new(CertificateCache::new(16)),
            stats: Arc::new(ServerStats::new()),
            tracker: tracker.clone(),
            shutdown: CancellationToken::new(),
            dedup: Arc::new(DedupFilter::new()),
            rate_limiter: None,
            streams: Arc::new(StreamConfig::default()),
            filters: FilterHub::new(tx),
            nats: None,
            issuer_cache: Arc::new(IssuerCache::new()),
            resume: None,
        };
        match kind {
            Kind::Rfc6962 => {
                let log = CtLog::from(CustomCtLog {
                    name: "fake log".into(),
                    url: url.clone(),
                    expected_log_id: None,
                    batch_size: None,
                    poll_interval_ms: None,
                });
                tokio::spawn(run_watcher_with_cache(log, ctx));
            }
            Kind::StaticCt => {
                let mut log = serde_json::json!({ "name": "fake log", "url": url });
                log.as_object_mut()
                    .unwrap()
                    .extend(static_fields.as_object().unwrap().clone());
                let log: StaticCtLog = serde_json::from_value(log).unwrap();
                tokio::spawn(run_static_ct_watcher(log.into(), ctx));
            }
        }
        Self {
            url,
            state,
            tracker,
        }
    }

    fn status(&self) -> LogStatus {
        self.tracker.get_all().remove(0)
    }

    fn index(&self) -> u64 {
        self.state.get_index(&self.url).unwrap_or(0)
    }

    /// Seconds until the watcher has read up to `index`, `limit` at most.
    async fn reaches(&self, index: u64, limit: u64) -> f64 {
        let started = Instant::now();
        while self.index() < index {
            assert!(
                started.elapsed() < Duration::from_secs(limit),
                "stuck at {} of {index}",
                self.index()
            );
            tick().await;
        }
        started.elapsed().as_secs_f64()
    }
}

impl Watch {
    /// Runs until the first failed request.
    async fn fails(&self) {
        let started = Instant::now();
        while self.status().total_errors == 0 {
            assert!(
                started.elapsed() < Duration::from_secs(300),
                "nothing failed"
            );
            tick().await;
        }
    }
}

const TICK: Duration = Duration::from_millis(100);

/// Moves the paused clock by one tick. The runtime would skip to the next timer
/// as soon as it is idle, which it also is while a response is on its way.
async fn tick() {
    std::thread::sleep(Duration::from_micros(500));
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(TICK).await;
}

async fn secs(secs: u64) {
    for _ in 0..secs * 10 {
        tick().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_log_that_stops_answering_turns_unhealthy() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = FakeLog::start(|host| {
            move |at, _: &str| match at {
                ..5.0 => kind.head(&host, 1024),
                _ => Reply::status(503),
            }
        })
        .await;
        let watch = Watch::start(kind, &log, Some(1024), CtLogConfig::default());
        secs(4).await;
        assert_eq!(watch.status().status, "healthy", "{kind:?}");
        assert_eq!(watch.status().tree_size, 1024, "{kind:?}");
        assert!(watch.status().last_success.is_some(), "{kind:?}");

        secs(56).await;
        assert_eq!(watch.status().status, "unhealthy", "{kind:?}");
        assert_eq!(watch.status().total_errors, 5, "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_log_that_was_never_read_is_unhealthy() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = FakeLog::start(|_| |_, _: &str| Reply::status(503)).await;
        let watch = Watch::start(kind, &log, None, CtLogConfig::default());
        secs(20).await;
        assert_eq!(watch.status().status, "unhealthy", "{kind:?}");
        assert_eq!(watch.status().last_success, None, "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn failures_spread_over_an_idle_log_do_not_add_up() {
    for (kind, fields) in [
        (Kind::Rfc6962, serde_json::json!({})),
        (
            Kind::StaticCt,
            serde_json::json!({ "tree_size_source": "get_sth" }),
        ),
    ] {
        let polls = AtomicU32::new(0);
        let log = FakeLog::start(|host| {
            move |_, _: &str| match polls.fetch_add(1, Ordering::Relaxed) % 5 {
                4 => Reply::status(500),
                _ => Kind::Rfc6962.head(&host, 1024),
            }
        })
        .await;
        let config = CtLogConfig::default();
        let watch = Watch::start_with(kind, &log, Some(1024), config, fields);
        secs(300).await;
        let pause = log.longest_pause(300.0);
        assert!(pause < 20.0, "{kind:?} not asked for {pause:.0} s");
        assert_eq!(watch.status().status, "healthy", "{kind:?}");
    }
}

/// A head that answers says nothing about the entries behind it.
#[tokio::test(start_paused = true)]
async fn a_log_whose_entries_always_fail_is_asked_less_and_less() {
    for (kind, part) in [(Kind::Rfc6962, "get-entries"), (Kind::StaticCt, "/tile/")] {
        let log = FakeLog::start(|host| {
            move |_, path: &str| match path {
                _ if path == kind.head_path() => kind.head(&host, 100_000),
                _ => Reply::status(500),
            }
        })
        .await;
        let config = CtLogConfig {
            fetch_concurrency: 1,
            ..CtLogConfig::default()
        };
        let watch = Watch::start(kind, &log, Some(0), config);
        secs(600).await;
        let failed = log.times(part);
        assert!(failed.len() <= 10, "{kind:?}: asked at {failed:.0?}");
        assert_eq!(watch.status().status, "unhealthy", "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_short_outage_is_not_waited_out_twice() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = FakeLog::start(|host| {
            move |at, path: &str| match path {
                _ if at < 32.0 => Reply::status(503),
                _ if path == kind.head_path() => {
                    kind.head(&host, if at < 64.0 { 1280 } else { 1536 })
                }
                _ if kind == Kind::StaticCt => Reply::ok(data_tile(256, 4)),
                _ => entries(path, "AAAA").1,
            }
        })
        .await;
        let watch = Watch::start(kind, &log, Some(1024), CtLogConfig::default());
        let read_after = watch.reaches(1280, 200).await;
        assert!(read_after < 64.0, "{kind:?}: read after {read_after:.0} s");
        let next = watch.reaches(1536, 200).await;
        assert!(next < 6.0, "{kind:?}: next read {next:.0} s later");
    }
}

#[tokio::test(start_paused = true)]
async fn a_dead_log_is_probed_every_two_minutes() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = FakeLog::start(|_| |_, _: &str| Reply::status(503)).await;
        let _watch = Watch::start(kind, &log, Some(1024), CtLogConfig::default());
        secs(600).await;
        let asked = log.times("");
        assert!(
            asked[6..].windows(2).all(|w| w[1] - w[0] >= 119.0),
            "{kind:?}: {asked:.0?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn retry_after_is_kept_when_entries_are_refused() {
    for (kind, part) in [(Kind::Rfc6962, "get-entries"), (Kind::StaticCt, "/tile/")] {
        let log = FakeLog::start(|host| {
            move |at, path: &str| match path {
                _ if path == kind.head_path() => kind.head(&host, 256),
                _ if at < 1.0 => Reply::status(429).header("retry-after", "50"),
                _ if kind == Kind::StaticCt => Reply::ok(data_tile(256, 4)),
                _ => entries(path, "AAAA").1,
            }
        })
        .await;
        let config = CtLogConfig {
            fetch_concurrency: 1,
            ..CtLogConfig::default()
        };
        let watch = Watch::start(kind, &log, Some(0), config);
        watch.reaches(256, 100).await;
        let asked = log.times(part);
        assert!(asked[1] - asked[0] >= 49.0, "{kind:?}: {asked:.0?}");
    }
}

#[tokio::test(start_paused = true)]
async fn retry_after_is_kept_while_looking_for_the_start() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = FakeLog::start(|host| {
            move |at, _: &str| match at {
                ..119.0 => Reply::status(429).header("retry-after", "120"),
                _ => kind.head(&host, 0),
            }
        })
        .await;
        let _watch = Watch::start(kind, &log, None, CtLogConfig::default());
        secs(130).await;
        let asked = log.times("");
        assert!(asked[1] >= 119.0, "{kind:?}: {asked:.0?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_error_page_that_parses_is_not_a_head() {
    let log = FakeLog::start(|host| {
        move |at, path: &str| match path {
            _ if at < 1.0 => Reply {
                status: 503,
                ..Kind::Rfc6962.head(&host, 1_000_000)
            },
            "/ct/v1/get-sth" => Kind::Rfc6962.head(&host, 500),
            _ => entries(path, "AAAA").1,
        }
    })
    .await;
    let watch = Watch::start(Kind::Rfc6962, &log, None, CtLogConfig::default());
    watch.reaches(500, 10).await;
}

#[tokio::test(start_paused = true)]
async fn a_range_too_slow_for_the_timeout_is_asked_for_in_smaller_parts() {
    let log = FakeLog::start(|host| {
        move |_, path: &str| match path {
            "/ct/v1/get-sth" => Kind::Rfc6962.head(&host, 4096),
            _ => {
                let (count, reply) = entries(path, "AAAA");
                reply.after(Duration::from_millis(100) * count as u32)
            }
        }
    })
    .await;
    let watch = Watch::start(Kind::Rfc6962, &log, Some(0), CtLogConfig::default());
    watch.reaches(4096, 1200).await;
}

/// The log grows by 300 entries a second and drops every 25th request.
#[tokio::test(start_paused = true)]
async fn timeouts_that_are_not_about_the_size_do_not_shrink_the_requests() {
    let log = FakeLog::start(|host| {
        let asked = AtomicU64::new(1);
        move |at, path: &str| match path {
            "/ct/v1/get-sth" => Kind::Rfc6962.head(&host, 300 * at as u64),
            _ => {
                let (_, reply) = entries(path, "AAAA");
                let hangs = asked.fetch_add(1, SeqCst).is_multiple_of(25);
                reply.after(Duration::from_secs(if hangs { 3600 } else { 0 }))
            }
        }
    })
    .await;
    let watch = Watch::start(Kind::Rfc6962, &log, Some(0), CtLogConfig::default());
    secs(1800).await;
    let behind = 300 * 1800 - watch.index();
    assert!(behind < 300 * 120, "{behind} entries behind");
}

#[tokio::test(start_paused = true)]
async fn full_verification_still_reads_a_log_without_checkpoints() {
    let log = FakeLog::start(|host| {
        move |_, path: &str| match path {
            "/ct/v1/get-sth" => Kind::Rfc6962.head(&host, 512),
            _ if path.starts_with("/tile/data/") => Reply::ok(data_tile(256, 4)),
            _ => Reply::status(404),
        }
    })
    .await;
    let watch = Watch::start_with(
        Kind::StaticCt,
        &log,
        Some(0),
        CtLogConfig {
            merkle_verification: MerkleVerification::Full,
            ..CtLogConfig::default()
        },
        serde_json::json!({ "tree_size_source": "get_sth" }),
    );
    watch.reaches(512, 10).await;
}

#[tokio::test(start_paused = true)]
async fn a_deleted_partial_tile_is_looked_up_under_a_new_head() {
    let log = FakeLog::start(|host| {
        move |at, path: &str| match path {
            "/checkpoint" => Kind::StaticCt.head(&host, if at < 1.0 { 356 } else { 512 }),
            "/tile/data/001" => Reply::ok(data_tile(256, 4)),
            _ => Reply::status(404),
        }
    })
    .await;
    let config = CtLogConfig {
        partial_tile_wait_secs: 0,
        ..CtLogConfig::default()
    };
    let watch = Watch::start(Kind::StaticCt, &log, Some(256), config);
    watch.reaches(512, 10).await;
}

/// Serves `size` entries to either kind of watcher, and one head of a billion
/// entries within the first second.
async fn log_with_one_wrong_head(kind: Kind, size: fn(f64) -> u64) -> FakeLog {
    FakeLog::start(|host| {
        move |at, path: &str| {
            if path == kind.head_path() {
                return kind.head(&host, if at < 1.0 { 1_000_000_000 } else { size(at) });
            }
            match path.strip_prefix("/tile/data/") {
                Some(tile) => match tile.parse::<u64>() {
                    Ok(tile) if (tile + 1) * 256 <= size(at) => Reply::ok(data_tile(256, 4)),
                    _ => Reply::status(404),
                },
                None if range(path).0 < size(at) => entries(path, "AAAA").1,
                None => Reply::status(400),
            }
        }
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn one_wrong_head_does_not_stop_a_log() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = log_with_one_wrong_head(kind, |at| if at < 90.0 { 1024 } else { 1536 }).await;
        let watch = Watch::start(kind, &log, Some(512), CtLogConfig::default());
        watch.reaches(1536, 600).await;
        assert_eq!(watch.index(), 1536, "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_wrong_first_head_does_not_stop_a_consistency_check() {
    let size = |at| if at < 90.0 { 1024 } else { 1536 };
    let log = log_with_one_wrong_head(Kind::StaticCt, size).await;
    let config = CtLogConfig {
        merkle_verification: MerkleVerification::Consistency,
        ..CtLogConfig::default()
    };
    let watch = Watch::start(Kind::StaticCt, &log, Some(512), config);
    watch.reaches(1536, 600).await;
}

#[tokio::test(start_paused = true)]
async fn a_start_taken_from_a_wrong_head_is_corrected() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = log_with_one_wrong_head(kind, |_| 1024).await;
        let watch = Watch::start(kind, &log, None, CtLogConfig::default());
        watch.reaches(1024, 600).await;
        assert_eq!(watch.index(), 1024, "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_log_that_shrank_below_the_position_is_not_a_success() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = FakeLog::start(|host| move |_, _: &str| kind.head(&host, 1024)).await;
        let watch = Watch::start(kind, &log, Some(100_000), CtLogConfig::default());
        secs(60).await;
        assert_eq!(watch.status().last_success, None, "{kind:?}");
        assert_eq!(watch.index(), 100_000, "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_tile_that_never_decodes_turns_the_log_unhealthy() {
    let log = FakeLog::start(|host| {
        move |_, path: &str| match path {
            "/checkpoint" => Kind::StaticCt.head(&host, 2560),
            "/tile/data/002" => Reply::ok(vec![0xff; 5000]),
            _ => Reply::ok(data_tile(256, 4)),
        }
    })
    .await;
    let watch = Watch::start(Kind::StaticCt, &log, Some(0), CtLogConfig::default());
    secs(60).await;
    assert_eq!(watch.index(), 512);
    assert_eq!(watch.status().status, "unhealthy");
}

#[tokio::test(start_paused = true)]
async fn an_unusable_names_tile_falls_back_to_the_data_tiles() {
    let names = "{\"Timestamp\":1,\"DNS\":[\"a.example\"]}\n".repeat(256);
    // Status and body from the given names tile on. A page in place of a later
    // tile is left out: that is a failed read, not a tile the log does not have.
    for (status, body, from) in [
        (404, "", 0),
        (404, "", 3),
        (403, "", 0),
        (403, "", 3),
        (410, "", 0),
        (400, "", 0),
        (401, "", 0),
        (500, "", 0),
        (503, "", 0),
        (200, "<html>no such object</html>", 0),
    ] {
        let names = names.clone();
        let log = FakeLog::start(|host| {
            move |_, path: &str| match path.strip_prefix("/tile/names/") {
                Some(tile) if tile.parse::<u64>().unwrap() < from => Reply::ok(names.clone()),
                Some(_) => Reply {
                    status,
                    ..Reply::ok(body)
                },
                None if path == "/checkpoint" => Kind::StaticCt.head(&host, 2560),
                None => Reply::ok(data_tile(256, 4)),
            }
        })
        .await;
        let config = CtLogConfig {
            names_tiles: NamesTiles::Prefer,
            ..CtLogConfig::default()
        };
        let watch = Watch::start(Kind::StaticCt, &log, Some(0), config);
        watch.reaches(2560, 60).await;
    }
}

/// `body` compressed the way a log's CDN would send it.
fn gzipped(body: Vec<u8>) -> Reply {
    use std::io::Write as _;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&body).unwrap();
    Reply::ok(gzip.finish().unwrap()).header("content-encoding", "gzip")
}

#[tokio::test(start_paused = true)]
async fn a_compressed_tile_is_held_to_the_size_limit() {
    let log = FakeLog::start(|host| {
        move |_, path: &str| match path {
            "/checkpoint" => Kind::StaticCt.head(&host, 256),
            _ => gzipped(data_tile(256, 80_000)),
        }
    })
    .await;
    let config = CtLogConfig {
        request_timeout_secs: 3600,
        ..CtLogConfig::default()
    };
    let watch = Watch::start(Kind::StaticCt, &log, Some(0), config);
    watch.fails().await;
    assert_eq!(watch.index(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_oversized_entries_response_is_asked_for_in_smaller_parts() {
    let leaf = "A".repeat(40_000);
    let log = FakeLog::start(|host| {
        move |_, path: &str| match path {
            "/ct/v1/get-sth" => Kind::Rfc6962.head(&host, 1024),
            _ => gzipped(entries(path, &leaf).1.body.to_vec()),
        }
    })
    .await;
    let config = CtLogConfig {
        fetch_concurrency: 1,
        request_timeout_secs: 3600,
        ..CtLogConfig::default()
    };
    let watch = Watch::start(Kind::Rfc6962, &log, Some(0), config);
    watch.reaches(1024, 1200).await;
    assert_eq!(watch.status().total_errors, 1);
    assert_eq!(log.times("end=511").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_oversized_head_is_rejected() {
    for kind in [Kind::Rfc6962, Kind::StaticCt] {
        let log = FakeLog::start(|host| {
            move |_, _: &str| {
                let mut head = kind.head(&host, 0).body.to_vec();
                head.resize(8 * 1024 * 1024, b'\n');
                gzipped(head)
            }
        })
        .await;
        let config = CtLogConfig {
            request_timeout_secs: 3600,
            ..CtLogConfig::default()
        };
        let watch = Watch::start(kind, &log, Some(0), config);
        watch.fails().await;
        assert_eq!(watch.status().last_success, None, "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_issuer_that_hangs_does_not_hold_a_tile_for_the_request_timeout() {
    let log = FakeLog::start(|host| {
        move |_, path: &str| match path {
            "/checkpoint" => Kind::StaticCt.head(&host, 1024),
            _ if path.starts_with("/issuer/") => Reply::ok("").after(Duration::from_secs(3600)),
            _ => Reply::ok(data_tile_with_chain(256, 4, &[[7; 32]])),
        }
    })
    .await;
    let watch = Watch::start(Kind::StaticCt, &log, Some(0), CtLogConfig::default());
    let read_after = watch.reaches(1024, 300).await;
    assert!(read_after < 10.0, "4 tiles took {read_after:.0} s");
    assert_eq!(log.times("/issuer/").len(), 1);
}

fn self_signed(name: &str) -> Vec<u8> {
    let cert = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    cert.cert.der().to_vec()
}

#[tokio::test(start_paused = true)]
async fn a_body_that_is_not_the_issuer_asked_for_is_not_kept() {
    let issuer = self_signed("issuer.example");
    let fingerprint: [u8; 32] = Sha256::digest(&issuer).into();
    let options = ParseOptions {
        include_der: false,
        parse_extensions: false,
    };
    for wrong in [b"<html>busy</html>".to_vec(), self_signed("other.example")] {
        let good = issuer.clone();
        let broken = FakeLog::start(|_| {
            move |at, _: &str| {
                Reply::ok(if at < 30.0 {
                    wrong.clone()
                } else {
                    good.clone()
                })
            }
        })
        .await;
        let good = issuer.clone();
        let sound = FakeLog::start(|_| move |_, _: &str| Reply::ok(good.clone())).await;
        let client = reqwest::Client::new();
        let timeout = Duration::from_secs(30);
        let fetch = async |log: &FakeLog, cache: &IssuerCache| {
            let url = log.url();
            tokio::select! {
                issuer = fetch_issuer(&client, &url, &fingerprint, cache, &None, timeout, options) => issuer,
                () = secs(3600) => panic!("no answer"),
            }
        };

        let shared = IssuerCache::new();
        assert!(fetch(&broken, &shared).await.is_none());
        assert!(
            fetch(&sound, &shared).await.is_some(),
            "kept for another log"
        );

        let cache = IssuerCache::new();
        assert!(fetch(&broken, &cache).await.is_none());
        assert!(fetch(&broken, &cache).await.is_none());
        assert_eq!(broken.times("/issuer/").len(), 2, "asked again at once");
        secs(61).await;
        assert!(
            fetch(&broken, &cache).await.is_some(),
            "kept after a minute"
        );
    }
}
