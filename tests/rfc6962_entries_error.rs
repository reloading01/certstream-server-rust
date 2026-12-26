//! An RFC 6962 log read over a real socket: every entry is published once under
//! its own index, and a get-entries range below the STH that is rejected once is
//! requested again, not skipped.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use certstream_server_rust::api::{CertificateCache, LogTracker, ServerStats};
use certstream_server_rust::config::{CtLogConfig, CustomCtLog, StateRecovery, StreamConfig};
use certstream_server_rust::ct::static_ct::IssuerCache;
use certstream_server_rust::ct::watcher::run_watcher_with_cache;
use certstream_server_rust::ct::{CtLog, WatcherContext};
use certstream_server_rust::dedup::DedupFilter;
use certstream_server_rust::filter::FilterHub;
use certstream_server_rust::models::PreSerializedMessage;
use certstream_server_rust::state::StateManager;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

type Requests = Arc<Mutex<Vec<(u64, u64)>>>;

#[derive(Deserialize)]
struct Range {
    start: u64,
    end: u64,
}

async fn get_sth(State(requests): State<Requests>) -> Json<Value> {
    let grown = !requests.lock().is_empty();
    Json(json!({ "tree_size": 1024 + u64::from(grown) }))
}

async fn get_entries(
    State(requests): State<Requests>,
    Query(range): Query<Range>,
) -> (StatusCode, Json<Value>) {
    let mut requests = requests.lock();
    requests.push((range.start, range.end));
    if requests.len() == 1 {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "temporary failure" })),
        )
    } else {
        (StatusCode::OK, Json(json!({ "entries": [] })))
    }
}

fn context(
    tx: broadcast::Sender<Arc<PreSerializedMessage>>,
    state_manager: Arc<StateManager>,
    shutdown: CancellationToken,
    batch_size: u64,
) -> WatcherContext {
    WatcherContext {
        client: reqwest::Client::new(),
        tx: tx.clone(),
        config: Arc::new(CtLogConfig {
            batch_size,
            fetch_concurrency: 1,
            poll_interval_ms: 100,
            max_catchup_lag_entries: 0,
            max_catchup_lag_secs: 0,
            ..CtLogConfig::default()
        }),
        state_manager,
        cache: Arc::new(CertificateCache::new(16)),
        stats: Arc::new(ServerStats::new()),
        tracker: Arc::new(LogTracker::new()),
        shutdown,
        dedup: Arc::new(DedupFilter::new()),
        rate_limiter: None,
        streams: Arc::new(StreamConfig::default()),
        filters: FilterHub::new(tx),
        nats: None,
        issuer_cache: Arc::new(IssuerCache::new()),
        resume: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_range_below_the_head_is_requested_again() {
    let requests = Requests::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/ct/v1/get-sth", get(get_sth))
        .route("/ct/v1/get-entries", get(get_entries))
        .with_state(requests.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let log = CtLog::from(CustomCtLog {
        name: "fake rfc6962 log".into(),
        url: format!("http://{addr}"),
        expected_log_id: None,
        batch_size: None,
        poll_interval_ms: None,
    });

    let (tx, _) = broadcast::channel(16);
    let shutdown = CancellationToken::new();
    let state = StateManager::new(None, StateRecovery::default()).unwrap();
    let ctx = context(tx, state, shutdown.clone(), 1024);
    let watcher = tokio::spawn(run_watcher_with_cache(log, ctx));

    let deadline = Instant::now() + Duration::from_secs(15);
    while requests.lock().len() < 2 {
        assert!(
            Instant::now() < deadline,
            "no retry; requests: {:?}",
            requests.lock()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    shutdown.cancel();
    watcher.await.unwrap();

    let requests = requests.lock();
    assert_eq!(requests[0].0, 24);
    assert_eq!(
        requests[1].0, requests[0].0,
        "rejected range was skipped: {requests:?}"
    );
}

/// 40 entries in pages of 16, read from a saved position of 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_entry_is_published_under_its_index_and_the_position_follows() {
    let key = rcgen::KeyPair::generate().unwrap();
    let leaves: Vec<Value> = (0..40)
        .map(|i| {
            let params = rcgen::CertificateParams::new(vec![format!("h{i}.example")]).unwrap();
            let cert = params.self_signed(&key).unwrap();
            let mut leaf = vec![0, 0];
            leaf.extend(1_760_000_000_000u64.to_be_bytes());
            leaf.extend([0, 0]);
            leaf.extend(&(cert.der().len() as u32).to_be_bytes()[1..]);
            leaf.extend(cert.der().iter());
            leaf.extend([0, 0]);
            json!({ "leaf_input": STANDARD.encode(leaf), "extra_data": "AAAA" })
        })
        .collect();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let page = move |Query(range): Query<Range>| async move {
        Json(json!({ "entries": leaves[range.start as usize..=range.end as usize] }))
    };
    let app = Router::new()
        .route(
            "/ct/v1/get-sth",
            get(|| async { Json(json!({ "tree_size": 40 })) }),
        )
        .route("/ct/v1/get-entries", get(page));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let log = CtLog::from(CustomCtLog {
        name: "fake rfc6962 log".into(),
        url: url.clone(),
        expected_log_id: None,
        batch_size: None,
        poll_interval_ms: None,
    });
    let (tx, mut published) = broadcast::channel(64);
    let shutdown = CancellationToken::new();
    let state = StateManager::new(None, StateRecovery::default()).unwrap();
    state.update_index(&url, 3, 40);
    let ctx = context(tx, state.clone(), shutdown.clone(), 16);
    let watcher = tokio::spawn(run_watcher_with_cache(log, ctx));

    let mut seen = Vec::new();
    while seen.len() < 37 {
        let message = tokio::time::timeout(Duration::from_secs(15), published.recv()).await;
        let message = message.expect("no more messages").unwrap();
        let message: Value = serde_json::from_str(&message.full).unwrap();
        let data = &message["data"];
        let san = data["leaf_cert"]["all_domains"].as_array().unwrap().last();
        let name = san.unwrap().as_str().unwrap();
        seen.push((data["cert_index"].as_u64().unwrap(), name.to_string()));
    }
    let expected: Vec<_> = (3..40).map(|i| (i, format!("h{i}.example"))).collect();
    assert_eq!(seen, expected);

    let deadline = Instant::now() + Duration::from_secs(15);
    while state.get_index(&url) != Some(40) {
        assert!(
            Instant::now() < deadline,
            "position: {:?}",
            state.get_index(&url)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    shutdown.cancel();
    watcher.await.unwrap();
    assert_eq!(state.get_index(&url), Some(40));
    assert!(
        published.try_recv().is_err(),
        "an entry was published twice"
    );
}
