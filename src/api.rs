use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use dashmap::DashMap;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::ct::static_ct::tile_url;
use crate::ct::watcher::{HealthStatus, LogHealth};
use crate::models::{LeafCert, Subject};

/// Uppercases and strips separators over bytes rather than chars: hashes are
/// ASCII hex, and `char::to_uppercase` yields an iterator per character.
#[inline]
fn normalize_hash(hash: &str) -> String {
    hash.bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .map(|b| b.to_ascii_uppercase() as char)
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsResponse {
    pub uptime_seconds: u64,
    pub connections: ConnectionStats,
    pub throughput: ThroughputStats,
    pub memory: MemoryStats,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionStats {
    pub total: u64,
    pub websocket: u64,
    pub sse: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThroughputStats {
    pub messages_sent: u64,
    pub certificates_processed: u64,
    /// Bytes actually written to subscribers. Sums the one format each
    /// subscriber asked for, so it tracks outbound bandwidth.
    pub bytes_sent: u64,
    /// Bytes produced by serialization, counted once per certificate across
    /// every enabled stream format. Exceeds `bytes_sent` whenever a format is
    /// enabled but nobody is subscribed to it, which is the signal to disable
    /// that format.
    pub bytes_serialized: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryStats {
    pub cache_entries: usize,
    pub cache_capacity: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogStatus {
    pub name: String,
    pub url: String,
    pub operator: String,
    pub status: String,
    pub current_index: u64,
    pub tree_size: u64,
    pub total_errors: u64,
    pub last_success: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogsResponse {
    pub total_logs: usize,
    pub healthy: usize,
    pub degraded: usize,
    pub unhealthy: usize,
    pub logs: Vec<LogStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertDetail {
    pub fingerprint: String,
    pub sha1: String,
    pub sha256: String,
    pub serial_number: String,
    pub subject: Subject,
    pub issuer: Subject,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub all_domains: Vec<String>,
    pub signature_algorithm: String,
    pub seen: f64,
    pub source: String,
    pub cert_index: u64,
    pub cert_link: String,
}

/// Shares the `Arc<LeafCert>` and `Arc<Source>` the broadcast message already
/// holds, so caching a certificate for `/api/cert` costs two refcount bumps
/// rather than a copy of its fields.
pub struct CachedCert {
    pub leaf: Arc<LeafCert>,
    pub seen: f64,
    pub source: Arc<crate::models::Source>,
    pub cert_index: u64,
}

impl CachedCert {
    /// The link the streams carry for this entry. Static-CT logs serve no
    /// `get-entries`, so theirs is the data tile that holds it.
    fn cert_link(&self) -> String {
        if self.source.log_type == "static_ct" {
            return tile_url(&self.source.url, 0, self.cert_index / 256, 0);
        }
        format!(
            "{}/ct/v1/get-entries?start={index}&end={index}",
            self.source.url,
            index = self.cert_index
        )
    }
}

pub struct CertificateCache {
    entries: RwLock<VecDeque<Arc<CachedCert>>>,
    hash_index: DashMap<String, Arc<CachedCert>>,
    capacity: usize,
}

impl CertificateCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: RwLock::new(VecDeque::with_capacity(capacity)),
            hash_index: DashMap::with_capacity(capacity * 3),
            capacity,
        }
    }

    pub fn push(&self, cert: CachedCert) {
        if self.capacity == 0 {
            return;
        }
        let cert = Arc::new(cert);

        // Indexed before it enters the queue, so a lookup never misses a
        // certificate that is already queued.
        self.hash_index
            .insert(normalize_hash(&cert.leaf.sha256), Arc::clone(&cert));
        self.hash_index
            .insert(normalize_hash(&cert.leaf.sha1), Arc::clone(&cert));
        self.hash_index
            .insert(normalize_hash(&cert.leaf.fingerprint), Arc::clone(&cert));

        // Lock only the VecDeque for queue management, not for hash_index operations.
        let evicted = {
            let mut entries = self.entries.write();
            let evicted = if entries.len() >= self.capacity {
                entries.pop_front()
            } else {
                None
            };
            entries.push_back(Arc::clone(&cert));
            evicted
        };

        // Removed after the VecDeque lock is released, and only if the index
        // still points at the evicted Arc. The same certificate can be
        // re-broadcast and re-indexed while an older copy is still queued;
        // removing unconditionally would drop the newer copy's index entry and
        // make /api/cert/{hash} return 404 for a certificate still held.
        if let Some(old) = evicted {
            for key in [
                normalize_hash(&old.leaf.sha256),
                normalize_hash(&old.leaf.sha1),
                normalize_hash(&old.leaf.fingerprint),
            ] {
                self.hash_index
                    .remove_if(&key, |_, current| Arc::ptr_eq(current, &old));
            }
        }
    }

    #[inline]
    pub fn get_by_hash(&self, hash: &str) -> Option<Arc<CachedCert>> {
        let key = normalize_hash(hash);
        self.hash_index.get(&key).map(|r| Arc::clone(r.value()))
    }

    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

pub struct LogTracker {
    /// Keyed by the normalised log URL. DashMap sharding replaces the single
    /// RwLock<Vec<…>>, giving O(1) updates with no global write-lock contention.
    logs: DashMap<String, TrackedLog>,
}

/// A log nothing was read from for this long is unhealthy even without a run
/// of failures: a 429 is not counted as one.
const SILENT_AFTER_SECS: i64 = 15 * 60;

pub struct TrackedLog {
    pub name: String,
    pub url: String,
    pub operator: String,
    pub current_index: u64,
    pub tree_size: u64,
    /// The running watcher's own state, read when it is asked for.
    health: Arc<LogHealth>,
    /// Last success of the watchers that ran before this one.
    earlier_success: Option<i64>,
    registered_at: i64,
    silent_after_secs: i64,
}

impl TrackedLog {
    fn last_success(&self) -> Option<i64> {
        self.health.last_success().or(self.earlier_success)
    }

    fn status_at(&self, now: i64) -> HealthStatus {
        if now - self.last_success().unwrap_or(self.registered_at) > self.silent_after_secs {
            HealthStatus::Unhealthy
        } else {
            self.health.status()
        }
    }
}

fn lag_gauge(log: &str) -> metrics::Gauge {
    metrics::gauge!("certstream_ct_log_lag_entries", "log" => log.to_string())
}

/// Unix time of the last answer from a log, 0 while there was none.
fn last_success_gauge(log: &str) -> metrics::Gauge {
    metrics::gauge!("certstream_ct_log_last_success_timestamp_seconds", "log" => log.to_string())
}

impl Default for LogTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LogTracker {
    pub fn new() -> Self {
        Self {
            logs: DashMap::new(),
        }
    }

    pub fn register(&self, name: String, url: String, operator: String) {
        last_success_gauge(&name).set(0.0);
        self.logs.insert(
            url.clone(),
            TrackedLog {
                name,
                url,
                operator,
                current_index: 0,
                tree_size: 0,
                health: Arc::new(LogHealth::new()),
                earlier_success: None,
                registered_at: chrono::Utc::now().timestamp(),
                silent_after_secs: SILENT_AFTER_SECS,
            },
        );
    }

    /// Hand over a watcher's health once it knows whether it can read its log.
    /// A caught-up watcher asks its log every four poll intervals at the slowest.
    pub fn attach_health(&self, url: &str, health: Arc<LogHealth>, poll_interval: Duration) {
        if let Some(mut entry) = self.logs.get_mut(url) {
            entry.earlier_success = entry.last_success();
            entry.health = health;
            entry.silent_after_secs = SILENT_AFTER_SECS.max(poll_interval.as_secs() as i64 * 8);
        }
    }

    /// Drop a log the server has stopped watching, so `/api/logs` and the
    /// health rollup stop counting a watcher that no longer exists.
    ///
    /// The exporter cannot delete a series. NaN matches no alert on the age of
    /// the last answer; a lag of 0 leaves sums over all logs usable.
    pub fn deregister(&self, url: &str) {
        let Some((_, log)) = self.logs.remove(url) else {
            return;
        };
        // A log that moved is watched under the same name at its new address.
        if !self.logs.iter().any(|other| other.name == log.name) {
            last_success_gauge(&log.name).set(f64::NAN);
            crate::ct::ingest_delay_gauge(&log.name).set(f64::NAN);
            lag_gauge(&log.name).set(0.0);
        }
    }

    pub fn update(&self, url: &str, current_index: u64, tree_size: u64) {
        if let Some(mut entry) = self.logs.get_mut(url) {
            entry.current_index = current_index;
            entry.tree_size = tree_size;

            // How far behind the log's head we are. `status` only answers
            // "are requests succeeding", so a log can sit healthy while
            // falling further behind every poll: on a two-hour run 19 of 45
            // logs were healthy and more than 5K entries behind, one of them
            // by 1.3M. Called once per poll per log, so the label clone is
            // ~45/s in the worst case.
            let lag = tree_size.saturating_sub(current_index);
            lag_gauge(&entry.name).set(lag as f64);
            last_success_gauge(&entry.name).set(entry.last_success().unwrap_or(0) as f64);
        }
    }

    pub fn get_all(&self) -> Vec<LogStatus> {
        let now = chrono::Utc::now().timestamp();
        self.logs
            .iter()
            .map(|entry| {
                let l = entry.value();
                LogStatus {
                    name: l.name.clone(),
                    url: l.url.clone(),
                    operator: l.operator.clone(),
                    status: match l.status_at(now) {
                        HealthStatus::Healthy => "healthy".to_string(),
                        HealthStatus::Degraded => "degraded".to_string(),
                        HealthStatus::Unhealthy => "unhealthy".to_string(),
                    },
                    current_index: l.current_index,
                    tree_size: l.tree_size,
                    total_errors: l.health.total_errors(),
                    last_success: l.last_success(),
                }
            })
            .collect()
    }

    pub fn count_by_status(&self) -> (usize, usize, usize) {
        let mut healthy = 0usize;
        let mut degraded = 0usize;
        let mut unhealthy = 0usize;
        let now = chrono::Utc::now().timestamp();
        for entry in self.logs.iter() {
            match entry.status_at(now) {
                HealthStatus::Healthy => healthy += 1,
                HealthStatus::Degraded => degraded += 1,
                HealthStatus::Unhealthy => unhealthy += 1,
            }
        }
        (healthy, degraded, unhealthy)
    }
}

pub struct ServerStats {
    pub start_time: Instant,
    pub messages_sent: AtomicU64,
    pub certificates_processed: AtomicU64,
    /// Written by the WebSocket and SSE senders, which batch their local
    /// counts before touching this so a fan-out to many subscribers does not
    /// turn one broadcast into one atomic per subscriber.
    pub bytes_sent: AtomicU64,
    pub bytes_serialized: AtomicU64,
}

impl Default for ServerStats {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerStats {
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            messages_sent: AtomicU64::new(0),
            certificates_processed: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_serialized: AtomicU64::new(0),
        }
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }
}

pub struct ApiState {
    pub stats: Arc<ServerStats>,
    pub cache: Arc<CertificateCache>,
    pub log_tracker: Arc<LogTracker>,
    pub ws_state: Arc<crate::websocket::AppState>,
}

pub async fn handle_stats(State(state): State<Arc<ApiState>>) -> Json<StatsResponse> {
    Json(StatsResponse {
        uptime_seconds: state.stats.uptime_seconds(),
        connections: ConnectionStats {
            total: state.ws_state.open_streams(),
            websocket: state.ws_state.connections.total(),
            sse: crate::sse::sse_connection_count(),
        },
        throughput: ThroughputStats {
            messages_sent: state.stats.messages_sent.load(Ordering::Relaxed),
            certificates_processed: state.stats.certificates_processed.load(Ordering::Relaxed),
            bytes_sent: state.stats.bytes_sent.load(Ordering::Relaxed),
            bytes_serialized: state.stats.bytes_serialized.load(Ordering::Relaxed),
        },
        memory: MemoryStats {
            cache_entries: state.cache.len(),
            cache_capacity: state.cache.capacity(),
        },
    })
}

pub async fn handle_logs(State(state): State<Arc<ApiState>>) -> Json<LogsResponse> {
    let logs = state.log_tracker.get_all();
    let (healthy, degraded, unhealthy) = state.log_tracker.count_by_status();
    Json(LogsResponse {
        total_logs: logs.len(),
        healthy,
        degraded,
        unhealthy,
        logs,
    })
}

pub async fn handle_cert(
    State(state): State<Arc<ApiState>>,
    Path(hash): Path<String>,
) -> impl IntoResponse {
    match state.cache.get_by_hash(&hash) {
        Some(cert) => {
            let cert_link = cert.cert_link();
            Json(CertDetail {
                fingerprint: cert.leaf.fingerprint.to_string(),
                sha1: cert.leaf.sha1.clone(),
                sha256: cert.leaf.sha256.clone(),
                serial_number: cert.leaf.serial_number.clone(),
                subject: cert.leaf.subject.clone(),
                issuer: cert.leaf.issuer.clone(),
                not_before: cert.leaf.not_before,
                not_after: cert.leaf.not_after,
                is_ca: cert.leaf.is_ca,
                all_domains: cert.leaf.all_domains.to_vec(),
                signature_algorithm: cert.leaf.signature_algorithm.to_string(),
                seen: cert.seen,
                source: cert.source.name.to_string(),
                cert_index: cert.cert_index,
                cert_link,
            })
            .into_response()
        }
        None => (StatusCode::NOT_FOUND, "Certificate not found").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::watcher::HealthStatus;
    use crate::models::{Extensions, LeafCert};
    use std::borrow::Cow;

    fn make_cert(sha256: &str, sha1: &str, fingerprint: &str) -> CachedCert {
        CachedCert {
            leaf: Arc::new(LeafCert {
                fingerprint: Arc::from(fingerprint),
                sha1: sha1.to_string(),
                sha256: sha256.to_string(),
                sha256_raw: [0u8; 32],
                serial_number: "00".to_string(),
                subject: Subject {
                    cn: Some("example.com".to_string()),
                    ..Subject::default()
                },
                issuer: Subject {
                    cn: Some("Test CA".to_string()),
                    ..Subject::default()
                },
                not_before: 0,
                not_after: 1_000_000,
                is_ca: false,
                all_domains: smallvec::smallvec!["example.com".to_string()],
                signature_algorithm: Cow::Borrowed("SHA256withRSA"),
                as_der: None,
                extensions: Extensions::default(),
            }),
            seen: 1.0,
            source: Arc::new(crate::models::Source {
                log_id: None,
                operator: Arc::from("Test"),
                log_type: "rfc6962",
                name: Arc::from("test-log"),
                url: Arc::from("https://ct.test/log"),
            }),
            cert_index: 42,
        }
    }

    #[test]
    fn normalize_hash_lowercase_hex_to_uppercase() {
        let cache = CertificateCache::new(8);
        let cert = make_cert("aabbccdd", "11223344", "deadbeef");
        cache.push(cert);

        // Lookup with lowercase — should still find via normalized uppercase
        let found = cache.get_by_hash("aabbccdd");
        assert!(found.is_some(), "lowercase lookup should succeed");
        assert_eq!(found.unwrap().leaf.sha256, "aabbccdd");
    }

    #[test]
    fn normalize_hash_strips_colons() {
        let cache = CertificateCache::new(8);
        let cert = make_cert("AA:BB:CC:DD", "11:22:33:44", "DE:AD:BE:EF");
        cache.push(cert);

        // Lookup using colons should match
        let found = cache.get_by_hash("AA:BB:CC:DD");
        assert!(found.is_some(), "colon-separated lookup should succeed");

        // Lookup without colons should also match
        let found2 = cache.get_by_hash("AABBCCDD");
        assert!(
            found2.is_some(),
            "plain hex lookup should succeed after colon normalization"
        );
    }

    #[test]
    fn normalize_hash_mixed_case() {
        let cache = CertificateCache::new(8);
        let cert = make_cert("AaBbCcDd", "1a2B3c4D", "dEaDbEeF");
        cache.push(cert);

        // Lookup with different casing should still resolve
        let found = cache.get_by_hash("aabbccdd");
        assert!(found.is_some(), "mixed case lookup should succeed");

        let found2 = cache.get_by_hash("AABBCCDD");
        assert!(
            found2.is_some(),
            "uppercase lookup for mixed-case stored hash should succeed"
        );
    }

    #[test]
    fn cert_link_points_at_what_the_log_type_serves() {
        let link = |log_type, cert_index| {
            let mut cert = make_cert("AA", "BB", "CC");
            Arc::get_mut(&mut cert.source).unwrap().log_type = log_type;
            cert.cert_index = cert_index;
            cert.cert_link()
        };
        assert_eq!(
            link("rfc6962", 265),
            "https://ct.test/log/ct/v1/get-entries?start=265&end=265"
        );
        assert_eq!(link("static_ct", 255), "https://ct.test/log/tile/data/000");
        assert_eq!(link("static_ct", 256), "https://ct.test/log/tile/data/001");
        assert_eq!(
            link("static_ct", 316_049_408),
            "https://ct.test/log/tile/data/x001/x234/568"
        );
    }

    #[test]
    fn cache_new_is_empty() {
        let cache = CertificateCache::new(16);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn cache_push_increments_len() {
        let cache = CertificateCache::new(16);
        cache.push(make_cert("AA", "BB", "CC"));
        assert_eq!(cache.len(), 1);
        cache.push(make_cert("DD", "EE", "FF"));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn cache_get_by_sha256() {
        let cache = CertificateCache::new(16);
        cache.push(make_cert("ABCD1234", "FFFF0000", "12345678"));

        let found = cache.get_by_hash("ABCD1234");
        assert!(found.is_some());
        assert_eq!(found.unwrap().leaf.sha256, "ABCD1234");
    }

    #[test]
    fn cache_get_by_sha1() {
        let cache = CertificateCache::new(16);
        cache.push(make_cert("ABCD1234", "FFFF0000", "12345678"));

        let found = cache.get_by_hash("FFFF0000");
        assert!(found.is_some());
        assert_eq!(found.unwrap().leaf.sha1, "FFFF0000");
    }

    #[test]
    fn cache_get_by_fingerprint() {
        let cache = CertificateCache::new(16);
        cache.push(make_cert("ABCD1234", "FFFF0000", "12345678"));

        let found = cache.get_by_hash("12345678");
        assert!(found.is_some());
        assert_eq!(&*found.unwrap().leaf.fingerprint, "12345678");
    }

    #[test]
    fn cache_eviction_when_capacity_exceeded() {
        let cache = CertificateCache::new(2);
        cache.push(make_cert("AAAA", "BBBB", "CCCC")); // entry 1
        cache.push(make_cert("DDDD", "EEEE", "FFFF")); // entry 2
        assert_eq!(cache.len(), 2);

        // Pushing a third entry should evict the oldest (entry 1)
        cache.push(make_cert("1111", "2222", "3333"));
        assert_eq!(cache.len(), 2, "len should stay at capacity after eviction");

        // The evicted cert should no longer be findable by any of its hashes
        assert!(
            cache.get_by_hash("AAAA").is_none(),
            "evicted sha256 should be gone"
        );
        assert!(
            cache.get_by_hash("BBBB").is_none(),
            "evicted sha1 should be gone"
        );
        assert!(
            cache.get_by_hash("CCCC").is_none(),
            "evicted fingerprint should be gone"
        );

        // The remaining certs should still be findable
        assert!(
            cache.get_by_hash("DDDD").is_some(),
            "second entry should remain"
        );
        assert!(
            cache.get_by_hash("1111").is_some(),
            "third entry should remain"
        );
    }

    #[test]
    fn cache_eviction_old_cert_not_findable() {
        let cache = CertificateCache::new(1);
        cache.push(make_cert("FIRST", "F1", "FP1"));
        assert!(cache.get_by_hash("FIRST").is_some());

        cache.push(make_cert("SECOND", "S1", "SP1"));
        assert!(
            cache.get_by_hash("FIRST").is_none(),
            "old cert must not be findable after eviction"
        );
        assert!(
            cache.get_by_hash("SECOND").is_some(),
            "new cert must be findable"
        );
    }

    #[test]
    fn a_cache_without_capacity_stores_nothing() {
        let cache = CertificateCache::new(0);
        cache.push(make_cert("AAAA", "BBBB", "CCCC"));
        assert_eq!(cache.len(), 0);
        assert!(cache.get_by_hash("AAAA").is_none());
    }

    #[test]
    fn cache_capacity_returns_correct_value() {
        let cache = CertificateCache::new(42);
        assert_eq!(cache.capacity(), 42);

        let cache2 = CertificateCache::new(1000);
        assert_eq!(cache2.capacity(), 1000);
    }

    #[test]
    fn log_tracker_new_is_empty() {
        let tracker = LogTracker::new();
        let all = tracker.get_all();
        assert!(all.is_empty());
        let (h, d, u) = tracker.count_by_status();
        assert_eq!((h, d, u), (0, 0, 0));
    }

    #[test]
    fn log_tracker_register_adds_log_with_healthy_status() {
        let tracker = LogTracker::new();
        tracker.register(
            "Test Log".to_string(),
            "https://ct.test/log".to_string(),
            "Test Operator".to_string(),
        );

        let all = tracker.get_all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "Test Log");
        assert_eq!(all[0].url, "https://ct.test/log");
        assert_eq!(all[0].operator, "Test Operator");
        assert_eq!(all[0].status, "healthy");
        assert_eq!(all[0].current_index, 0);
        assert_eq!(all[0].tree_size, 0);
        assert_eq!(all[0].total_errors, 0);
        assert!(all[0].last_success.is_none());
    }

    #[test]
    fn log_tracker_reads_the_state_its_watcher_holds() {
        let tracker = LogTracker::new();
        tracker.register(
            "Log A".to_string(),
            "https://ct.test/a".to_string(),
            "Op A".to_string(),
        );

        let health = Arc::new(LogHealth::new());
        tracker.attach_health(
            "https://ct.test/a",
            Arc::clone(&health),
            Duration::from_secs(1),
        );
        tracker.update("https://ct.test/a", 500, 1000);
        let log = tracker.get_all().remove(0);
        assert_eq!((log.current_index, log.tree_size), (500, 1000));
        assert_eq!(
            log.last_success, None,
            "a position is not an answer from the log"
        );

        health.record_success(1);
        let last_success = tracker.get_all()[0].last_success;
        assert!(last_success.is_some());
        for _ in 0..3 {
            health.record_failure(6);
        }
        let log = tracker.get_all().remove(0);
        assert_eq!((log.status.as_str(), log.total_errors), ("degraded", 3));

        tracker.attach_health("https://ct.test/a", failed(4), Duration::from_secs(1));
        let log = tracker.get_all().remove(0);
        assert_eq!(log.status, "unhealthy");
        assert_eq!(
            log.last_success, last_success,
            "kept when the watcher is started again"
        );
    }

    /// Health of a watcher after `failures` failures, of which 2 degrade it and 4 are fatal.
    fn failed(failures: u32) -> Arc<LogHealth> {
        let health = LogHealth::new();
        for _ in 0..failures {
            health.record_failure(4);
        }
        Arc::new(health)
    }

    #[test]
    fn the_gauges_follow_the_last_answer_and_end_with_the_log() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let gauge = |metric: &str, log: &str| {
            let series = format!("{metric}{{log=\"{log}\"}} ");
            let page = recorder.handle().render();
            page.lines()
                .find_map(|line| line.strip_prefix(&series))
                .unwrap_or_else(|| panic!("no {series}in {page}"))
                .parse::<f64>()
                .unwrap()
        };
        const LAST_SUCCESS: &str = "certstream_ct_log_last_success_timestamp_seconds";
        const LAG: &str = "certstream_ct_log_lag_entries";

        metrics::with_local_recorder(&recorder, || {
            let tracker = LogTracker::new();
            let register = |name: &str, url: &str| {
                tracker.register(name.to_string(), url.to_string(), "op".to_string())
            };
            register("A", "https://a");
            register("B", "https://b");
            assert_eq!(gauge(LAST_SUCCESS, "A"), 0.0);

            let health = Arc::new(LogHealth::new());
            tracker.attach_health("https://a", Arc::clone(&health), Duration::ZERO);
            health.record_failure(4);
            tracker.update("https://a", 5, 10);
            assert_eq!(gauge(LAST_SUCCESS, "A"), 0.0, "a failure is not an answer");

            let before = chrono::Utc::now().timestamp() as f64;
            health.record_success(1);
            tracker.update("https://a", 10, 10);
            let answered = gauge(LAST_SUCCESS, "A");
            assert!(answered >= before);

            // Started again, and failing since.
            tracker.attach_health("https://a", failed(4), Duration::ZERO);
            tracker.update("https://a", 10, 10);
            assert_eq!(gauge(LAST_SUCCESS, "A"), answered);

            // The log moves: both addresses carry the same name for a moment.
            register("A", "https://a2");
            tracker.deregister("https://a");
            assert_eq!(gauge(LAST_SUCCESS, "A"), 0.0);

            tracker.update("https://a2", 3, 10);
            assert_eq!(gauge(LAG, "A"), 7.0);
            crate::ct::ingest_delay_gauge("A").set(90.0);
            tracker.deregister("https://a2");
            assert!(gauge(LAST_SUCCESS, "A").is_nan());
            assert_eq!(gauge(LAG, "A"), 0.0);
            assert!(gauge("certstream_ct_log_ingest_delay_seconds", "A").is_nan());
            assert_eq!(gauge(LAST_SUCCESS, "B"), 0.0);
        });
    }

    #[test]
    fn a_log_silent_for_too_long_is_unhealthy_without_a_failure() {
        let tracker = LogTracker::new();
        tracker.register("A".to_string(), "https://a".to_string(), "op".to_string());
        let start = tracker.logs.get("https://a").unwrap().registered_at;
        let status_after = |secs| {
            let log = tracker.logs.get("https://a").unwrap();
            log.status_at(start + secs)
        };
        assert_eq!(status_after(SILENT_AFTER_SECS), HealthStatus::Healthy);
        assert_eq!(status_after(SILENT_AFTER_SECS + 1), HealthStatus::Unhealthy);

        // A log asked once an hour is not silent between two questions.
        tracker.attach_health("https://a", failed(0), Duration::from_secs(3600));
        assert_eq!(status_after(4 * 3600), HealthStatus::Healthy);
        assert_eq!(status_after(9 * 3600), HealthStatus::Unhealthy);
    }

    #[test]
    fn log_tracker_get_all_returns_correct_status_strings() {
        let tracker = LogTracker::new();
        tracker.register("H".to_string(), "https://h".to_string(), "op".to_string());
        tracker.register("D".to_string(), "https://d".to_string(), "op".to_string());
        tracker.register("U".to_string(), "https://u".to_string(), "op".to_string());

        tracker.attach_health("https://d", failed(2), Duration::ZERO);
        tracker.attach_health("https://u", failed(4), Duration::ZERO);

        let all = tracker.get_all();
        let mut statuses: Vec<&str> = all.iter().map(|l| l.status.as_str()).collect();
        statuses.sort(); // DashMap iteration order is not guaranteed
        assert_eq!(statuses, vec!["degraded", "healthy", "unhealthy"]);
    }

    #[test]
    fn log_tracker_count_by_status() {
        let tracker = LogTracker::new();
        tracker.register("H1".to_string(), "https://h1".to_string(), "op".to_string());
        tracker.register("H2".to_string(), "https://h2".to_string(), "op".to_string());
        tracker.register("D1".to_string(), "https://d1".to_string(), "op".to_string());
        tracker.register("U1".to_string(), "https://u1".to_string(), "op".to_string());
        tracker.register("U2".to_string(), "https://u2".to_string(), "op".to_string());

        tracker.attach_health("https://d1", failed(2), Duration::ZERO);
        tracker.attach_health("https://u1", failed(4), Duration::ZERO);
        tracker.attach_health("https://u2", failed(4), Duration::ZERO);

        let (h, d, u) = tracker.count_by_status();
        assert_eq!(h, 2, "should have 2 healthy logs");
        assert_eq!(d, 1, "should have 1 degraded log");
        assert_eq!(u, 2, "should have 2 unhealthy logs");
    }

    #[test]
    fn server_stats_new_initializes_all_counters_to_zero() {
        let stats = ServerStats::new();
        assert_eq!(stats.messages_sent.load(Ordering::Relaxed), 0);
        assert_eq!(stats.certificates_processed.load(Ordering::Relaxed), 0);
        assert_eq!(stats.bytes_sent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn server_stats_uptime_seconds_returns_reasonable_value() {
        let stats = ServerStats::new();
        let uptime = stats.uptime_seconds();
        assert!(
            uptime < 2,
            "uptime should be less than 2 seconds right after creation, got {uptime}"
        );
    }
}
