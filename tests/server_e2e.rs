//! End-to-end integration test: spawn the server binary in dry-run mode
//! (so it doesn't actually hit Google's CT list), hit /health and /metrics,
//! and tear down. Validates the wiring from `Config::load → Router → Axum`
//! that unit tests can't reach.
//!
//! Uses `reqwest` async (already a runtime dep) to avoid pulling in a new
//! blocking HTTP client.

use std::collections::HashMap;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_certstream-server-rust");

/// A directory holding only an empty config file, so the server under test
/// reads neither the checkout's `config.yaml` nor its state file.
fn empty_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certstream-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    dir
}

/// An unused port below the ephemeral range, where no other connection takes
/// it meanwhile. Not found by binding it: on macOS a server that another test
/// starts at that moment inherits the socket and keeps the port.
fn pick_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let n = std::process::id() * 32 + NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 10_000 + (n % 20_000) as u16;
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            return port;
        }
    }
}

struct ServerHandle(Child);
impl Drop for ServerHandle {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_until_healthy(client: &reqwest::Client, port: u16, deadline: Duration) -> bool {
    let start = Instant::now();
    let url = format!("http://127.0.0.1:{port}/health");
    while start.elapsed() < deadline {
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
async fn server_serves_health_and_metrics() {
    let dir = empty_dir("e2e");
    let port = pick_port();
    let child = Command::new(BIN)
        .current_dir(&dir)
        .env("CERTSTREAM_HOST", "127.0.0.1")
        .env("CERTSTREAM_PORT", port.to_string())
        .env("CERTSTREAM_LOG_LEVEL", "warn")
        .env("CERTSTREAM_CONFIG", dir.join("config.yaml"))
        .arg("--dry-run")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    let _guard = ServerHandle(child);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    assert!(
        wait_until_healthy(&client, port, Duration::from_secs(15)).await,
        "server never became healthy on port {port}"
    );

    // /health is bare-OK
    let resp = client
        .get(format!("http://127.0.0.1:{port}/health"))
        .send()
        .await
        .expect("/health");
    assert_eq!(resp.status(), 200);

    // /metrics returns prometheus text and includes counters we pre-initialised
    let resp = client
        .get(format!("http://127.0.0.1:{port}/metrics"))
        .send()
        .await
        .expect("/metrics");
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.expect("read metrics");
    for needle in [
        "certstream_worker_panics",
        "certstream_duplicates_filtered",
        "certstream_connection_limit_rejected",
    ] {
        assert!(
            body.contains(needle),
            "/metrics missing `{needle}` — counter pre-init regressed?"
        );
    }

    // /health/deep returns JSON with `status` field
    let resp = client
        .get(format!("http://127.0.0.1:{port}/health/deep"))
        .send()
        .await
        .expect("/health/deep");
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("\"status\""));

    // Unknown route returns the 404 JSON we ship
    let resp = client
        .get(format!("http://127.0.0.1:{port}/this-does-not-exist"))
        .send()
        .await
        .expect("404");
    assert_eq!(resp.status(), 404);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A dry-run server configured by `dir/config.yaml` and `env`, on a port of
/// its own.
struct Server {
    child: ServerHandle,
    client: reqwest::Client,
    base: String,
}

impl Server {
    async fn start(dir: &Path, env: &[(&str, &str)]) -> Self {
        let port = pick_port();
        let child = Command::new(BIN)
            .current_dir(dir)
            .env("CERTSTREAM_CONFIG", dir.join("config.yaml"))
            .env("CERTSTREAM_HOST", "127.0.0.1")
            .env("CERTSTREAM_PORT", port.to_string())
            .envs(env.iter().copied())
            .arg("--dry-run")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");
        let child = ServerHandle(child);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert!(wait_until_healthy(&client, port, Duration::from_secs(15)).await);
        let base = format!("http://127.0.0.1:{port}");
        Self {
            child,
            client,
            base,
        }
    }

    async fn stats(&self, token: Option<&str>) -> u16 {
        let mut request = self.client.get(format!("{}/api/stats", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.expect("/api/stats").status().as_u16()
    }

    /// Writes the config file and waits until the server has applied it.
    async fn reload(&self, dir: &Path, yaml: &str) {
        let before = self.reloads().await;
        std::fs::write(dir.join("config.yaml"), yaml).unwrap();
        let start = Instant::now();
        while self.reloads().await == before {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "never reloaded: {yaml}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn reloads(&self) -> Option<String> {
        let metrics = self
            .client
            .get(format!("{}/metrics", self.base))
            .send()
            .await;
        let body = metrics
            .expect("/metrics")
            .text()
            .await
            .expect("read metrics");
        body.lines()
            .find(|line| line.starts_with("certstream_config_reloads "))
            .map(str::to_string)
    }
}

const RELOADING: &str = "hot_reload: {enabled: true}\nprotocols: {api: true}\n";

/// An edit to anything else in the file must not undo auth that came from the
/// environment.
#[tokio::test]
async fn a_reload_keeps_what_the_environment_set() {
    let dir = empty_dir("reload-env");
    let yaml = format!("{RELOADING}auth: {{enabled: false, tokens: [from-yaml]}}\n");
    std::fs::write(dir.join("config.yaml"), &yaml).unwrap();
    let env = [
        ("CERTSTREAM_AUTH_ENABLED", "true"),
        ("CERTSTREAM_AUTH_TOKENS", "from-env"),
    ];
    let server = Server::start(&dir, &env).await;

    for edit in 0..2 {
        assert_eq!(server.stats(None).await, 401);
        assert_eq!(server.stats(Some("from-yaml")).await, 401);
        assert_eq!(server.stats(Some("from-env")).await, 200);
        server.reload(&dir, &format!("{yaml}# edit {edit}\n")).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_separate_watch_file_applies_from_the_start() {
    let dir = empty_dir("watch-file");
    let watched = dir.join("access.yaml");
    std::fs::write(&watched, "auth: {enabled: true, tokens: [watched]}\n").unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "hot_reload: {{enabled: true, watch_path: {:?}}}\nprotocols: {{api: true}}\n",
            watched
        ),
    )
    .unwrap();

    let server = Server::start(&dir, &[]).await;
    assert_eq!(server.stats(None).await, 401);
    assert_eq!(server.stats(Some("watched")).await, 200);

    let validates = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_certstream-server-rust"))
            .current_dir(&dir)
            .env("CERTSTREAM_CONFIG", dir.join("config.yaml"))
            .arg("--validate-config")
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(validates());
    std::fs::write(&watched, "auth: {enabled: true, tokens: []}\n").unwrap();
    assert!(!validates());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `connection_limit` is off here, and so counts nothing.
#[tokio::test]
async fn both_status_pages_count_the_open_streams() {
    let dir = empty_dir("open-streams");
    let yaml = "protocols: {api: true, sse: true}\nstreams: {v2: true}\n";
    std::fs::write(dir.join("config.yaml"), yaml).unwrap();
    let server = Server::start(&dir, &[]).await;
    let addr = server.base.strip_prefix("http://").unwrap();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (_lite, _) = tokio_tungstenite::client_async(format!("ws://{addr}/"), tcp)
        .await
        .unwrap();
    let _sse = server
        .client
        .get(format!("{}/sse", server.base))
        .send()
        .await;

    let page = async |path: &str| {
        let response = server.client.get(format!("{}{path}", server.base));
        response.send().await.unwrap().text().await.unwrap()
    };
    let start = Instant::now();
    loop {
        let deep: serde_json::Value = serde_json::from_str(&page("/health/deep").await).unwrap();
        let stats: serde_json::Value = serde_json::from_str(&page("/api/stats").await).unwrap();
        let counts = (&deep["active_connections"], &stats["connections"]["total"]);
        if counts == (&2.into(), &2.into()) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "{counts:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every default install shares one User-Agent, and with it one quota at some
/// logs. The proxy that nothing listens on keeps this test off the network.
#[test]
fn a_missing_user_agent_is_warned_about_once() {
    for (name, user_agent, warnings) in [
        ("ua-unset", None, 1),
        ("ua-blank", Some(" "), 1),
        ("ua-set", Some("example-monitor/1.0"), 0),
    ] {
        let dir = empty_dir(name);
        let mut command = Command::new(BIN);
        command
            .current_dir(&dir)
            .env("CERTSTREAM_CONFIG", dir.join("config.yaml"))
            .env("CERTSTREAM_HOST", "127.0.0.1")
            .env("CERTSTREAM_PORT", pick_port().to_string())
            .env("HTTPS_PROXY", "http://127.0.0.1:9");
        if let Some(user_agent) = user_agent {
            command.env("CERTSTREAM_USER_AGENT", user_agent);
        }
        let output = command.output().unwrap();
        let log = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert_eq!(output.status.code(), Some(1), "has no log to watch: {log}");
        let lines = log
            .lines()
            .filter(|line| line.contains("user_agent is not set"));
        assert_eq!(lines.count(), warnings, "{name}: {log}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The process may only exit once every client has its Close frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(unix)]
async fn a_stopping_server_sends_every_websocket_client_a_close() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = empty_dir("ws-close");
    let mut server = Server::start(&dir, &[]).await;
    let addr = server.base.strip_prefix("http://").unwrap().to_string();
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut clients = Vec::new();
    for _ in 0..200 {
        let mut client = tokio::net::TcpStream::connect(&addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut first = [0; 12];
        client.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"HTTP/1.1 101");
        clients.push(client);
    }

    signal("-TERM", server.child.0.id());

    let going_away = 1001u16.to_be_bytes();
    let mut closed = 0;
    for client in &mut clients {
        let mut received = Vec::new();
        let read = client.read_to_end(&mut received);
        let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
        closed += received
            .windows(4)
            .filter(|w| w[0] == 0x88 && w[2..] == going_away)
            .count();
    }
    assert_eq!(closed, clients.len());
    assert_eq!(server.child.0.wait().unwrap().code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An RFC 6962 log of `size` entries on localhost. Requests from `hangs_at` on
/// get no answer.
#[derive(Clone)]
struct FakeLog {
    url: String,
    entry: Value,
    size: u64,
    hangs_at: u64,
    /// One past the last index asked for.
    asked: Arc<AtomicU64>,
}

impl FakeLog {
    async fn start(size: u64, hangs_at: u64) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["a.example".into()]).unwrap();
        let der = cert.cert.der();
        let mut leaf = vec![0, 0];
        leaf.extend(1_760_000_000_000u64.to_be_bytes());
        leaf.extend([0, 0]);
        leaf.extend(&(der.len() as u32).to_be_bytes()[1..]);
        leaf.extend(der.iter());
        leaf.extend([0, 0]);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let log = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            entry: json!({"leaf_input": STANDARD.encode(leaf), "extra_data": "AAAA"}),
            size,
            hangs_at,
            asked: Arc::default(),
        };
        let app = Router::new()
            .route("/ct/v1/get-sth", get(Self::sth))
            .route("/ct/v1/get-entries", get(Self::entries))
            .with_state(log.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        log
    }

    async fn sth(State(log): State<Self>) -> Json<Value> {
        Json(json!({"tree_size": log.size}))
    }

    async fn entries(
        State(log): State<Self>,
        Query(range): Query<HashMap<String, u64>>,
    ) -> Json<Value> {
        let (start, end) = (range["start"], range["end"]);
        log.asked.fetch_max(end + 1, Ordering::SeqCst);
        if start >= log.hangs_at {
            std::future::pending::<()>().await;
        }
        Json(json!({"entries": vec![&log.entry; (end + 1 - start) as usize]}))
    }

    async fn is_asked_past(&self, index: u64) {
        let start = Instant::now();
        while self.asked.load(Ordering::SeqCst) <= index {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "never asked past {index}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The server binary, reading only this log. The CT log lists are behind a
    /// proxy that is not there.
    fn reader(&self, dir: &Path) -> Command {
        let yaml = format!(
            "custom_logs: [{{name: fake, url: '{}', batch_size: 10, poll_interval_ms: 100}}]\n\
             ct_log: {{batch_size: 10, state_file: state.json}}\n",
            self.url
        );
        std::fs::write(dir.join("config.yaml"), yaml).unwrap();
        let mut command = Command::new(BIN);
        command
            .current_dir(dir)
            .env("CERTSTREAM_CONFIG", dir.join("config.yaml"))
            .env("HTTPS_PROXY", "http://127.0.0.1:1");
        command
    }

    fn backfill(&self, dir: &Path, end: u64) -> Child {
        self.reader(dir)
            .args(["--backfill", "--log", &self.url, "--start", "0", "--end"])
            .arg(end.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

/// The index of each record, given a backfill's whole output.
fn indexes(stdout: &[u8]) -> Vec<u64> {
    let text = std::str::from_utf8(stdout).unwrap();
    let index = |line| {
        let record: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
        record["data"]["entry"]["index"].as_u64().unwrap()
    };
    text.lines().map(index).collect()
}

#[cfg(unix)]
fn signal(name: &str, pid: u32) {
    let sent = Command::new("kill").args([name, &pid.to_string()]).status();
    assert!(sent.unwrap().success());
}

/// The log lines go to stderr, where they cannot end up between two records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backfill_writes_only_records_to_stdout() {
    let dir = empty_dir("backfill-stdout");
    let log = FakeLog::start(30, u64::MAX).await;
    let backfill = log.backfill(&dir, 29);
    let output = tokio::task::spawn_blocking(|| backfill.wait_with_output().unwrap());
    let output = output.await.unwrap();
    assert_eq!(indexes(&output.stdout), Vec::from_iter(0..30));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("backfill starting"), "{stderr}");
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
async fn a_stopped_backfill_keeps_what_it_read() {
    let dir = empty_dir("backfill-stop");
    let log = FakeLog::start(100, 20).await;
    let backfill = log.backfill(&dir, 49);
    let pid = backfill.id();
    let output = tokio::task::spawn_blocking(|| backfill.wait_with_output().unwrap());
    log.is_asked_past(20).await;
    signal("-TERM", pid);
    let Ok(output) = tokio::time::timeout(Duration::from_secs(10), output).await else {
        signal("-KILL", pid);
        panic!("still running 10 s after SIGTERM");
    };
    let output = output.unwrap();
    assert_eq!(indexes(&output.stdout), Vec::from_iter(0..20));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("missing entries: 20-49"), "{stderr}");
    assert_eq!(output.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A server stopped before its first periodic save has the position only in
/// memory, and the next start would read those entries again or skip past them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
async fn a_stopped_server_leaves_its_exact_position_in_the_state_file() {
    let dir = empty_dir("state-on-exit");
    let log = FakeLog::start(30, u64::MAX).await;
    let port = pick_port();
    let child = log
        .reader(&dir)
        .env("CERTSTREAM_HOST", "127.0.0.1")
        .env("CERTSTREAM_PORT", port.to_string())
        .env("CERTSTREAM_API_ENABLED", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = ServerHandle(child);
    let client = reqwest::Client::new();
    assert!(wait_until_healthy(&client, port, Duration::from_secs(15)).await);

    let start = Instant::now();
    loop {
        let url = format!("http://127.0.0.1:{port}/api/logs");
        let body = client.get(url).send().await.unwrap().text().await.unwrap();
        let logs: Value = serde_json::from_str(&body).unwrap();
        if logs["logs"][0]["current_index"] == 30 {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "{body}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    signal("-TERM", server.0.id());
    assert_eq!(server.0.wait().unwrap().code(), Some(0));

    let saved = std::fs::read_to_string(dir.join("state.json")).unwrap();
    let saved: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(saved["logs"][&log.url]["current_index"], 30, "{saved}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The new file is written next to the old one, and must not replace it when
/// the disk had no room for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
async fn a_full_disk_leaves_the_last_saved_position() {
    let dir = empty_dir("state-disk-full");
    let log = FakeLog::start(30, u64::MAX).await;
    let state = json!({"version": 1, "logs": {
        &log.url: {"current_index": 5, "tree_size": 5, "last_success": 1}
    }});
    std::fs::write(dir.join("state.json"), state.to_string()).unwrap();
    log.reader(&dir);
    let child = Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\"", BIN])
        .current_dir(&dir)
        .env("CERTSTREAM_CONFIG", dir.join("config.yaml"))
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("CERTSTREAM_HOST", "127.0.0.1")
        .env("CERTSTREAM_PORT", pick_port().to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = ServerHandle(child);
    log.is_asked_past(29).await;
    signal("-TERM", server.0.id());
    server.0.wait().unwrap();

    let saved = std::fs::read_to_string(dir.join("state.json")).unwrap();
    assert_eq!(saved, state.to_string());
    let _ = std::fs::remove_dir_all(&dir);
}
