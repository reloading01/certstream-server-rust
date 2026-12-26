//! Integration tests for fix #9: server startup failure paths must log
//! and exit gracefully, never panic-unwind to a useless backtrace.
//!
//! These tests spawn the server binary with deliberately bad config and
//! assert: (a) it exits non-zero, (b) it does NOT produce "panicked at"
//! in stderr (which would indicate `.expect()` blew up).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_certstream-server-rust");

/// A directory holding only an empty config file.
fn empty_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certstream-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    dir
}

/// The server run from `dir`, so it reads neither the checkout's
/// `config.yaml` nor its state file.
fn server(dir: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(dir)
        .env("CERTSTREAM_CONFIG", dir.join("config.yaml"))
        .env("CERTSTREAM_HOST", "127.0.0.1")
        .env("CERTSTREAM_LOG_LEVEL", "error");
    command
}

/// TLS cert path that doesn't exist → must log + graceful exit, no panic.
#[test]
fn bad_tls_cert_path_no_panic() {
    let dir = empty_dir("bad-tls");

    let out = server(&dir)
        .env("CERTSTREAM_PORT", "0") // OS-assigned, irrelevant since TLS fails first
        .env("CERTSTREAM_TLS_CERT", "/this/does/not/exist/cert.pem")
        .env("CERTSTREAM_TLS_KEY", "/this/does/not/exist/key.pem")
        .arg("--dry-run")
        .output()
        .expect("spawn");

    // Wait briefly — server should give up immediately on missing TLS files,
    // not hang forever.
    // (Command::output() blocks until child exits.)
    let _ = std::fs::remove_dir_all(&dir);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{stderr}");
    assert!(
        !stderr.contains("panicked at"),
        "bad TLS path must not panic. stderr:\n{stderr}"
    );
    // Should log a structured error about TLS loading.
    assert!(
        stderr.to_lowercase().contains("tls") || stderr.contains("/this/does/not/exist"),
        "expected TLS error in stderr, got:\n{stderr}"
    );
}

/// The files exist, so only loading them shows that they hold no certificate.
#[test]
fn an_unusable_tls_certificate_fails_the_start() {
    let dir = empty_dir("broken-tls");
    let pem = dir.join("broken.pem");
    std::fs::write(&pem, "not a certificate").unwrap();

    let out = server(&dir)
        .env("CERTSTREAM_PORT", "1") // never bound
        .env("CERTSTREAM_TLS_CERT", &pem)
        .env("CERTSTREAM_TLS_KEY", &pem)
        .arg("--dry-run")
        .output()
        .expect("spawn");
    let _ = std::fs::remove_dir_all(&dir);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{stderr}");
    assert!(stderr.contains("broken.pem"), "stderr:\n{stderr}");
}

/// Bind to a port that's already taken → log + graceful exit.
#[test]
fn occupied_port_no_panic() {
    let dir = empty_dir("occupied-port");

    // Hold a port open in this test process.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let port = listener.local_addr().unwrap().port();
    // Keep listener alive across the spawn so the bind conflict is real.

    let mut child = server(&dir)
        .env("CERTSTREAM_PORT", port.to_string())
        .arg("--dry-run")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn");

    // Server tries to bind, fails, should exit within ~2 seconds. If it
    // panics, we'd see "panicked at" in stderr; either way the process
    // terminates. If it hangs (regression), we kill it after 5 s.
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None => {
                if start.elapsed() > Duration::from_secs(5) {
                    let _ = child.kill();
                    panic!("server did not exit on bind failure within 5 s — regression");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };

    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);

    let mut stderr = String::new();
    if let Some(mut s) = child.stderr.take() {
        use std::io::Read;
        let _ = s.read_to_string(&mut stderr);
    }

    assert!(
        !stderr.contains("panicked at"),
        "bind failure must not panic. stderr:\n{stderr}"
    );
    assert_eq!(status.code(), Some(1), "stderr:\n{stderr}");
}

/// A signal that arrives while the catalogs do not answer. Every request goes
/// to a proxy that accepts connections and says nothing.
#[test]
#[cfg(unix)]
fn a_signal_during_discovery_stops_the_server() {
    let dir = empty_dir("stop-in-discovery");
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());

    let mut child = server(&dir)
        .env("CERTSTREAM_PORT", "1")
        .env("ALL_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("HTTP_PROXY", &proxy_url)
        .env("NO_PROXY", "")
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn");
    // The first catalog request shows that discovery is waiting.
    let _request = proxy.accept().unwrap();
    let pid = child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );

    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break Some(status);
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = std::fs::remove_dir_all(&dir);
    let status = status.expect("still running 5 s after SIGTERM");
    assert_eq!(status.code(), Some(0));
}

/// `--validate-config` output, stdout and stderr together, and the exit code.
fn validate(dir: &Path, env: &[(&str, &str)]) -> (Option<i32>, String) {
    let out = server(dir)
        .env_remove("CERTSTREAM_HOST")
        .envs(env.iter().copied())
        .arg("--validate-config")
        .output()
        .expect("spawn");
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

/// Starting on the defaults would drop the auth and limits the file sets.
#[test]
fn an_unusable_config_file_stops_the_server() {
    let dir = empty_dir("unusable-cfg");
    let secured = "auth: {enabled: true, tokens: [s3cret]}\n";
    std::fs::write(dir.join("syntax.yaml"), "this: is: not: valid: yaml: ::").unwrap();
    std::fs::write(
        dir.join("type.yaml"),
        format!("{secured}buffer_size: many\n"),
    )
    .unwrap();
    std::fs::write(dir.join("bytes.yaml"), b"auth: {tokens: [\xff]}\n").unwrap();
    std::fs::create_dir(dir.join("directory.yaml")).unwrap();

    for name in [
        "syntax.yaml",
        "type.yaml",
        "bytes.yaml",
        "directory.yaml",
        "missing.yaml",
    ] {
        let path = dir.join(name);
        let (code, text) = validate(&dir, &[("CERTSTREAM_CONFIG", path.to_str().unwrap())]);
        assert_eq!(code, Some(1), "{name}: {text}");
        assert!(
            text.contains(name),
            "{name} is not named as the cause: {text}"
        );
    }

    let out = server(&dir)
        .env("CERTSTREAM_CONFIG", dir.join("type.yaml"))
        .arg("--dry-run")
        .output()
        .expect("spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("buffer_size") && !stderr.contains("panicked at"),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without `CERTSTREAM_CONFIG` a missing file means defaults, and so does the
/// directory Docker creates for a bind mount whose source does not exist. A
/// file that is there still has to be readable.
#[test]
fn the_default_config_path_may_be_absent_but_not_unusable() {
    let dir = empty_dir("default-cfg");
    let path = dir.join("config.yaml");
    let run = || {
        let out = server(&dir)
            .env_remove("CERTSTREAM_CONFIG")
            .arg("--validate-config")
            .output()
            .expect("spawn");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    std::fs::write(&path, "buffer_size: many\n").unwrap();
    let (code, stderr) = run();
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("config.yaml"), "{stderr}");

    std::fs::write(&path, b"auth: {tokens: [\xff]}\n").unwrap();
    assert_eq!(run().0, Some(1));

    std::fs::remove_file(&path).unwrap();
    assert_eq!(run().0, Some(0));

    std::fs::create_dir(&path).unwrap();
    let (code, stderr) = run();
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("config.yaml: is a directory"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn environment_values_are_understood_or_reported() {
    let dir = empty_dir("env-values");
    std::fs::write(
        dir.join("config.yaml"),
        "host: 127.0.0.1\nport: 9090\nauth: {tokens: [s3cret]}\n\
         connection_limit: {enabled: true, per_ip_limit: 5}\n",
    )
    .unwrap();

    for (name, value, line) in [
        ("CERTSTREAM_AUTH_ENABLED", "1", "Auth enabled: true"),
        ("CERTSTREAM_AUTH_ENABLED", "True", "Auth enabled: true"),
        ("CERTSTREAM_AUTH_ENABLED", "YES", "Auth enabled: true"),
        (
            "CERTSTREAM_RATE_LIMIT_ENABLED",
            " on ",
            "Rate limit enabled: true",
        ),
        (
            "CERTSTREAM_CONNECTION_LIMIT_ENABLED",
            "0",
            "Connection limit enabled: false",
        ),
        (
            "CERTSTREAM_CONNECTION_LIMIT_ENABLED",
            "Off",
            "Connection limit enabled: false",
        ),
        ("CERTSTREAM_HOST", "0.0.0.0", "Host: 0.0.0.0"),
        ("CERTSTREAM_HOST", "localhost", "Host: 127.0.0.1"),
        ("CERTSTREAM_HOST", "", "Host: 127.0.0.1"),
        ("CERTSTREAM_PORT", "", "Port: 9090"),
    ] {
        let (code, text) = validate(&dir, &[(name, value)]);
        assert_eq!(code, Some(0), "{name}={value}: {text}");
        assert!(text.contains(line), "{name}={value}: {text}");
        assert!(!text.contains("WARNING"), "{name}={value}: {text}");
    }

    for (name, value) in [
        ("CERTSTREAM_AUTH_ENABLED", "ture"),
        ("CERTSTREAM_RATE_LIMIT_ENABLED", "maybe"),
        ("CERTSTREAM_CONNECTION_LIMIT_PER_IP_LIMIT", "50x"),
        ("CERTSTREAM_CONNECTION_LIMIT_MAX_CONNECTIONS", "many"),
        ("CERTSTREAM_HOST", "my-host"),
        ("CERTSTREAM_PORT", "80a80"),
        ("CERTSTREAM_BUFFER_SIZE", "10k"),
        ("CERTSTREAM_CT_LOG_STATE_RECOVERY", "never"),
        ("CERTSTREAM_CT_LOG_OPERATOR_RATE_LIMITS", "digicert=fast"),
    ] {
        let (code, text) = validate(&dir, &[(name, value)]);
        assert_eq!(code, Some(1), "{name}={value}: {text}");
        assert!(
            text.contains(name) && text.contains(value),
            "{name}={value}: {text}"
        );
    }

    // What Kubernetes sets for a Service named `certstream`.
    let (code, text) = validate(&dir, &[("CERTSTREAM_PORT", "tcp://10.96.0.7:8080")]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("Port: 9090"), "{text}");

    std::fs::write(dir.join("config.yaml"), "host: my-host\n").unwrap();
    let (code, text) = validate(&dir, &[]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("my-host"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn misspelled_settings_are_reported() {
    let dir = empty_dir("unknown-keys");
    let config = dir.join("config.yaml");
    for (yaml, key) in [
        ("conection_limit: {enabled: true}\n", "conection_limit"),
        ("auth: {enable: true, tokens: [s3cret]}\n", "auth.enable"),
        (
            "static_logs:\n  - {name: A, url: 'https://a.example', opertor: x}\n",
            "static_logs[0].opertor",
        ),
        // A removed key stays a warning, so an old file keeps working.
        ("ct_logs_url: 'https://example.com'\n", "ct_logs_url"),
    ] {
        std::fs::write(&config, yaml).unwrap();
        let (code, text) = validate(&dir, &[]);
        assert_eq!(code, Some(0), "{yaml}: {text}");
        assert!(
            text.contains(&format!("WARNING: {key}: ")),
            "{yaml}: {text}"
        );
    }

    std::fs::write(&config, "rate_limit: {free_burst: 3}\nauth: {tokens: []}\n").unwrap();
    let (_, text) = validate(&dir, &[]);
    assert!(
        !text.contains("WARNING"),
        "known keys and aliases must be silent: {text}"
    );

    let (code, text) = validate(&dir, &[("CERTSTREAM_AUTH_ENABLE", "true")]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("WARNING: CERTSTREAM_AUTH_ENABLE: "), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_argument_is_reported() {
    let dir = empty_dir("unknown-args");
    for args in [
        &["--config", "secure.yaml", "--validate-config"][..],
        &["--validate-config", "--dryrun"][..],
    ] {
        let out = server(&dir).args(args).output().expect("spawn");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {stderr}");
        for arg in args.iter().filter(|arg| **arg != "--validate-config") {
            assert!(
                stderr.contains(&format!("WARNING: {arg}: ")),
                "{args:?}: {stderr}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `ct_log.state_recovery: fail` must refuse to start on a state file it
/// cannot parse, rather than silently re-reading every log from the head.
#[test]
fn corrupt_state_file_exits_under_fail_recovery() {
    let dir = empty_dir("bad-state");

    let state = dir.join("state.json");
    std::fs::write(&state, "{ this is not json").unwrap();

    // A real port: state recovery runs after config validation, and port 0
    // fails validation first.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let out = server(&dir)
        .env("CERTSTREAM_PORT", port.to_string())
        .env("CERTSTREAM_CT_LOG_STATE_FILE", state.to_str().unwrap())
        .env("CERTSTREAM_CT_LOG_STATE_RECOVERY", "fail")
        .arg("--dry-run")
        .output()
        .expect("spawn");

    let stderr = String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !stderr.contains("panicked at"),
        "state recovery failure must not panic. stderr:\n{stderr}"
    );
    assert!(!out.status.success(), "fail recovery must exit non-zero");
    assert!(
        stderr.contains("State recovery failed"),
        "expected the state recovery message, got:\n{stderr}"
    );
}

/// The default policy is unchanged: the same corrupt file is a warning, and
/// the server boots.
#[test]
fn corrupt_state_file_boots_under_fresh_recovery() {
    let dir = empty_dir("bad-state-fresh");

    let state = dir.join("state.json");
    std::fs::write(&state, "{ this is not json").unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let mut child = server(&dir)
        .env("CERTSTREAM_PORT", port.to_string())
        .env("CERTSTREAM_CT_LOG_STATE_FILE", state.to_str().unwrap())
        .arg("--dry-run")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn");

    std::thread::sleep(Duration::from_secs(2));
    let still_running = child.try_wait().expect("try_wait").is_none();
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked at"),
        "default recovery must not panic. stderr:\n{stderr}"
    );
    assert!(
        still_running,
        "default recovery must boot through a corrupt state file. stderr:\n{stderr}"
    );
}

/// v1.6.0 compiled a second rustls crypto provider into the binary (ring, by way
/// of the NATS client), and from then on enabling TLS panicked at startup:
/// rustls will not pick a default when it finds two. Every other test here
/// uses plain HTTP, which never touched a provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_server_starts_and_completes_a_handshake() {
    let dir = empty_dir("tls-boot");
    // The client side needs a provider too, for the same reason.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test ca");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &rcgen::Issuer::new(ca_params, ca_key))
        .unwrap();

    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, leaf.pem()).unwrap();
    std::fs::write(&key, leaf_key.serialize_pem()).unwrap();

    // Below the ephemeral range, where no connection takes it meanwhile.
    let port = 10_000 + (std::process::id() % 20_000) as u16;
    let mut child = server(&dir)
        .env("CERTSTREAM_PORT", port.to_string())
        .env("CERTSTREAM_TLS_CERT", &cert)
        .env("CERTSTREAM_TLS_KEY", &key)
        .arg("--dry-run")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn");

    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca.pem().as_bytes()).unwrap())
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let start = std::time::Instant::now();
    let mut served = false;
    while start.elapsed() < Duration::from_secs(40) {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut stderr = String::new();
            if let Some(mut s) = child.stderr.take() {
                use std::io::Read;
                let _ = s.read_to_string(&mut stderr);
            }
            panic!("the server exited ({status}) instead of serving TLS. stderr:\n{stderr}");
        }
        if let Ok(resp) = client
            .get(format!("https://localhost:{port}/health"))
            .send()
            .await
            && resp.status().is_success()
        {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(served, "no TLS handshake succeeded within 40 s");
}
