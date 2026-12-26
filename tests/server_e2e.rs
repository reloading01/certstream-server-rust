//! End-to-end integration test: spawn the server binary in dry-run mode
//! (so it doesn't actually hit Google's CT list), hit /health and /metrics,
//! and tear down. Validates the wiring from `Config::load → Router → Axum`
//! that unit tests can't reach.
//!
//! Uses `reqwest` async (already a runtime dep) to avoid pulling in a new
//! blocking HTTP client.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_certstream-server-rust");

/// A directory holding only an empty config file, so the server under test
/// reads neither the checkout's `config.yaml` nor its state file.
fn empty_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certstream-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    dir
}

/// Pick an unused TCP port by binding ephemeral and immediately releasing.
/// Not race-free vs other processes but adequate for a one-shot test.
fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    l.local_addr().unwrap().port()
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
    _child: ServerHandle,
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
            _child: child,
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
    let _ = std::fs::remove_dir_all(&dir);
}
