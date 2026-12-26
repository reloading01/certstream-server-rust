pub mod catalog;
mod log_list;
pub mod merkle;
pub mod names_tiles;
mod normalize;
mod parser;
pub mod static_ct;
pub mod watcher;

pub use log_list::*;
pub use normalize::normalize_operator;
pub use parser::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Per-operator rate limiter to avoid hitting CT log rate limits.
///
/// Token bucket: refilled at `1 / interval` Hz, holding at most `burst`
/// tokens, so up to `burst` requests may start back-to-back, which is what
/// lets a watcher pipeline `fetch_concurrency` get-entries/tile fetches.
///
/// The interval is not fixed. It starts at the configured floor, the fastest
/// the operator is asked, and follows what the operator says: when a quarter
/// of its answers are 429 it slows by a quarter, up to a ceiling, and a quiet
/// stretch speeds it up again by a tenth at a time. An operator that serves
/// heavy monitoring traffic is then read at full speed, and one that rate
/// limits is slowed to what it tolerates without a number having to be
/// guessed for every operator in advance.
pub type OperatorRateLimiter = Arc<OperatorLimiter>;

/// The slowest an operator is ever slowed to.
const SLOWEST_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
/// Requests between judgements of how many were refused, and the share of
/// refusals at which the interval is slowed.
const JUDGE_EVERY: u32 = 20;
const SLOW_DOWN_AT_PERCENT: u32 = 25;
/// Answers older than this no longer count towards the next judgement.
const JUDGE_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);
/// A burst of 429s from requests already in flight is one signal, not many.
const BACKOFF_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);
/// How long without a 429 before the interval starts coming down, and how
/// often it steps down after that.
const RECOVERY_QUIET: std::time::Duration = std::time::Duration::from_secs(5);
const RECOVERY_STEP: std::time::Duration = std::time::Duration::from_secs(1);

pub struct OperatorLimiter {
    state: tokio::sync::Mutex<BucketState>,
    /// Fastest and slowest interval, in microseconds. Equal for a fixed limiter.
    floor_us: u64,
    ceiling_us: u64,
    /// Interval in force, between the two.
    interval_us: AtomicU64,
    burst: f64,
    /// Operator key for the interval gauge; empty for no gauge.
    name: String,
    /// get-entries and tile requests started for the operator.
    requests: metrics::Counter,
    adapt: parking_lot::Mutex<Adapt>,
}

struct BucketState {
    tokens: f64,
    last_refill: tokio::time::Instant,
}

#[derive(Default)]
struct Adapt {
    requests: u32,
    limited: u32,
    window_start: Option<tokio::time::Instant>,
    last_limited: Option<tokio::time::Instant>,
    last_backoff: Option<tokio::time::Instant>,
    last_step: Option<tokio::time::Instant>,
}

impl OperatorLimiter {
    /// A limiter whose interval never changes.
    #[cfg(test)]
    pub fn with_burst(min_interval: std::time::Duration, burst: u32) -> Self {
        Self::build(String::new(), min_interval, min_interval, burst)
    }

    /// A limiter that starts at `floor` and slows down when the operator
    /// answers 429.
    pub fn adaptive(name: String, floor: std::time::Duration, burst: u32) -> Self {
        let limiter = Self::build(name, floor, floor.max(SLOWEST_INTERVAL), burst);
        limiter.publish(limiter.floor_us);
        limiter
    }

    fn build(
        name: String,
        floor: std::time::Duration,
        ceiling: std::time::Duration,
        burst: u32,
    ) -> Self {
        let floor_us = floor.as_micros() as u64;
        Self {
            // Seed with a full bucket so startup doesn't serialize the first
            // burst of requests (parity with the old "first tick is free").
            state: tokio::sync::Mutex::new(BucketState {
                tokens: burst.max(1) as f64,
                last_refill: tokio::time::Instant::now(),
            }),
            floor_us,
            ceiling_us: ceiling.as_micros() as u64,
            interval_us: AtomicU64::new(floor_us),
            burst: burst.max(1) as f64,
            requests: if name.is_empty() {
                metrics::Counter::noop()
            } else {
                metrics::counter!("certstream_operator_requests_total", "operator" => name.clone())
            },
            name,
            adapt: parking_lot::Mutex::new(Adapt::default()),
        }
    }

    pub async fn tick(&self) {
        loop {
            let interval_us = self.interval_us.load(Ordering::Relaxed);
            if interval_us == 0 {
                self.requests.increment(1);
                return;
            }
            let interval = std::time::Duration::from_micros(interval_us);
            let wait = {
                let mut s = self.state.lock().await;
                let now = tokio::time::Instant::now();
                let refill =
                    now.duration_since(s.last_refill).as_secs_f64() / interval.as_secs_f64();
                s.tokens = (s.tokens + refill).min(self.burst);
                s.last_refill = now;
                if s.tokens >= 1.0 {
                    // Deduct and return without awaiting — a caller cancelled
                    // mid-`tick` can never leak a token.
                    s.tokens -= 1.0;
                    self.requests.increment(1);
                    return;
                }
                interval.mul_f64(1.0 - s.tokens)
            };
            // Sleep outside the lock so other operators'/watchers' callers
            // aren't serialized behind our wait, then re-check.
            tokio::time::sleep(wait).await;
        }
    }

    /// The operator answered 429: slow down.
    pub fn on_rate_limited(&self) {
        self.observe(true);
    }

    /// A request went through: speed up again once it has been quiet for a while.
    pub fn on_success(&self) {
        self.observe(false);
        self.recover_at(tokio::time::Instant::now());
    }

    /// Operators answer a fraction of requests with 429 whatever the pace, so
    /// one answer is not a reason to slow down. Every `JUDGE_EVERY` requests
    /// the interval is slowed if `SLOW_DOWN_AT_PERCENT` or more of them were refused.
    fn observe(&self, limited: bool) {
        if self.floor_us == self.ceiling_us {
            return;
        }
        let heavy = {
            let now = tokio::time::Instant::now();
            let mut adapt = self.adapt.lock();
            if adapt
                .window_start
                .is_none_or(|t| now.duration_since(t) > JUDGE_WITHIN)
            {
                adapt.window_start = Some(now);
                adapt.requests = 0;
                adapt.limited = 0;
            }
            adapt.requests += 1;
            if limited {
                adapt.limited += 1;
                adapt.last_limited = Some(now);
            }
            if adapt.requests < JUDGE_EVERY {
                return;
            }
            let heavy = adapt.limited * 100 >= adapt.requests * SLOW_DOWN_AT_PERCENT;
            adapt.window_start = None;
            heavy
        };
        if heavy {
            self.back_off_at(tokio::time::Instant::now());
        }
    }

    fn back_off_at(&self, now: tokio::time::Instant) {
        if self.floor_us == self.ceiling_us {
            return;
        }
        let mut adapt = self.adapt.lock();
        let current = self.interval_us.load(Ordering::Relaxed);
        let window = BACKOFF_WINDOW.max(std::time::Duration::from_micros(current));
        if adapt
            .last_backoff
            .is_some_and(|t| now.duration_since(t) < window)
        {
            return;
        }
        adapt.last_backoff = Some(now);
        self.publish((current + current / 4).min(self.ceiling_us));
    }

    fn recover_at(&self, now: tokio::time::Instant) {
        let current = self.interval_us.load(Ordering::Relaxed);
        if current <= self.floor_us {
            return;
        }
        let mut adapt = self.adapt.lock();
        let quiet = [adapt.last_backoff, adapt.last_limited]
            .into_iter()
            .flatten()
            .all(|t| now.duration_since(t) >= RECOVERY_QUIET);
        let due = adapt
            .last_step
            .is_none_or(|t| now.duration_since(t) >= RECOVERY_STEP);
        if quiet && due {
            adapt.last_step = Some(now);
            self.publish((current - current / 10).max(self.floor_us));
        }
    }

    fn publish(&self, interval_us: u64) {
        self.interval_us.store(interval_us, Ordering::Relaxed);
        if !self.name.is_empty() {
            metrics::gauge!("certstream_operator_request_interval_ms", "operator" => self.name.clone())
                .set(interval_us as f64 / 1000.0);
        }
    }
}

/// Tells the operator's limiter what a request got back; a watcher without a
/// limiter (a log configured by hand) has nothing to tell.
pub(crate) fn note_rate_limited(limiter: &Option<OperatorRateLimiter>) {
    if let Some(limiter) = limiter {
        limiter.on_rate_limited();
    }
}

pub(crate) fn note_success(limiter: &Option<OperatorRateLimiter>) {
    if let Some(limiter) = limiter {
        limiter.on_success();
    }
}

/// How often a long drain stops to ask the log for its head again, so lag and
/// the amount left to read are measured against the current tree size.
pub(crate) const HEAD_REFRESH_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Wait before a caught-up watcher asks for the head again: the poll interval,
/// doubled for each poll that found the head unmoved, up to `ceiling`.
pub(crate) fn idle_poll_delay(
    poll_interval: std::time::Duration,
    unchanged_polls: u32,
    ceiling: std::time::Duration,
) -> std::time::Duration {
    (poll_interval * (1 << unchanged_polls.min(10))).min(ceiling.max(poll_interval))
}

/// Idle polling of a static-CT checkpoint slows to this, and no further.
pub(crate) const STATIC_CT_IDLE_CEILING: std::time::Duration = std::time::Duration::from_secs(15);

#[cfg(test)]
mod idle_poll_tests {
    use super::idle_poll_delay;
    use std::time::Duration;

    fn delays(base: u64, ceiling: u64) -> Vec<u64> {
        (0..7)
            .map(|n| {
                idle_poll_delay(
                    Duration::from_millis(base),
                    n,
                    Duration::from_millis(ceiling),
                )
                .as_millis() as u64
            })
            .collect()
    }

    #[test]
    fn delay_doubles_per_unchanged_poll_up_to_the_ceiling() {
        assert_eq!(
            delays(1000, 4000),
            [1000, 2000, 4000, 4000, 4000, 4000, 4000]
        );
        assert_eq!(
            delays(1000, 15_000),
            [1000, 2000, 4000, 8000, 15_000, 15_000, 15_000]
        );
    }

    #[test]
    fn a_poll_interval_above_the_ceiling_is_never_shortened() {
        assert_eq!(delays(20_000, 15_000), [20_000; 7]);
    }
}

/// Where to jump a watcher that is too far behind its log, if it is; 0 turns a
/// limit off. `delay_secs` is the age of the newest entry read, if any, and a
/// jump never moves backwards.
pub(crate) fn catch_up_target(
    max_entries: u64,
    max_secs: u64,
    current_index: u64,
    tree_size: u64,
    resume_at: u64,
    delay_secs: Option<f64>,
) -> Option<u64> {
    let too_many = max_entries > 0 && tree_size.saturating_sub(current_index) > max_entries;
    let too_old = max_secs > 0 && delay_secs.is_some_and(|d| d > max_secs as f64);
    ((too_many || too_old) && resume_at > current_index).then_some(resume_at)
}

/// Delay to hold against `max_catchup_lag_secs`: the age of the newest entry
/// read, capped by how long the watcher has been behind. A log that publishes
/// its head late makes every entry old before it can be read.
pub(crate) fn catch_up_delay(
    now_secs: f64,
    newest_read: Option<f64>,
    behind_since: Option<f64>,
) -> Option<f64> {
    let entry_age = now_secs - newest_read?;
    Some(entry_age.min(now_secs - behind_since?))
}

/// Report entries a watcher skipped to get back to the head of its log.
pub(crate) fn note_skipped(log_name: &str, source_id: &str, from: u64, to: u64) {
    tracing::warn!(
        log = %log_name,
        from,
        to,
        skipped = to - from,
        "too far behind the log head; skipping ahead"
    );
    metrics::counter!(
        "certstream_ct_log_skipped_entries_total",
        "log" => log_name.to_string(),
        "source_id" => source_id.to_string()
    )
    .increment(to - from);
}

#[cfg(test)]
mod catch_up_tests {
    use super::catch_up_target;

    #[test]
    fn off_by_default() {
        assert_eq!(
            catch_up_target(0, 0, 0, 10_000_000, 9_999_000, Some(86_400.0)),
            None
        );
    }

    #[test]
    fn too_many_entries_behind_jumps_to_the_resume_point() {
        assert_eq!(
            catch_up_target(100_000, 0, 1_000, 500_000, 499_000, None),
            Some(499_000)
        );
        assert_eq!(
            catch_up_target(100_000, 0, 400_000, 500_000, 499_000, None),
            None
        );
        assert_eq!(
            catch_up_target(100_000, 0, 400_000, 500_001, 499_001, None),
            Some(499_001)
        );
    }

    #[test]
    fn too_old_jumps_only_once_an_entry_has_been_read() {
        assert_eq!(
            catch_up_target(0, 900, 1_000, 500_000, 499_000, Some(901.0)),
            Some(499_000)
        );
        assert_eq!(
            catch_up_target(0, 900, 1_000, 500_000, 499_000, Some(900.0)),
            None
        );
        assert_eq!(catch_up_target(0, 900, 1_000, 500_000, 499_000, None), None);
    }

    #[test]
    fn a_late_head_does_not_age_the_entries_behind_it() {
        use super::catch_up_delay;
        // Newest entry read is 3,000 s old, but the watcher fell behind 120 s ago.
        assert_eq!(
            catch_up_delay(10_000.0, Some(7_000.0), Some(9_880.0)),
            Some(120.0)
        );
        // Never caught up: the entry age is the smaller of the two.
        assert_eq!(
            catch_up_delay(10_000.0, Some(9_500.0), Some(100.0)),
            Some(500.0)
        );
        assert_eq!(catch_up_delay(10_000.0, None, Some(100.0)), None);
        assert_eq!(catch_up_delay(10_000.0, Some(9_500.0), None), None);
    }

    #[test]
    fn a_jump_never_moves_backwards() {
        // Old only because the head is: 300 entries to read, nothing to skip.
        assert_eq!(
            catch_up_target(0, 900, 499_700, 500_000, 499_000, Some(5_000.0)),
            None
        );
        assert_eq!(
            catch_up_target(10_000, 0, 495_000, 500_000, 499_000, None),
            None
        );
    }
}

/// Outcome of one pipelined get-entries/tile fetch. The body is downloaded
/// inside the concurrent stage so network transfer overlaps across the
/// `buffered(fetch_concurrency)` window; the sequential processing stage only
/// sees finished results.
pub(crate) enum FetchOutcome {
    /// 2xx with the full body.
    Body(bytes::Bytes),
    /// Non-success HTTP status; for 429 the second field carries the
    /// canonicalized Retry-After backoff in ms.
    Http(reqwest::StatusCode, Option<u64>),
    Net(FetchError),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FetchError {
    #[error(transparent)]
    Request(#[from] reqwest::Error),
    #[error("response body is larger than {0} bytes")]
    TooLarge(usize),
}

impl FetchError {
    /// Whether the log answers but not with this much in one response.
    pub(crate) fn asked_too_much(&self) -> bool {
        match self {
            Self::Request(e) => e.is_timeout() && !e.is_connect(),
            Self::TooLarge(_) => true,
        }
    }
}

/// Limit for everything but tiles and get-entries: heads, hash tiles, issuers.
pub(crate) const MAX_SMALL_BODY_BYTES: usize = 1024 * 1024;

/// Reads a body up to `limit` bytes, counted after `Content-Encoding` is
/// undone, so a small response cannot expand past it.
pub(crate) async fn read_body(
    mut resp: reqwest::Response,
    limit: usize,
) -> Result<bytes::Bytes, FetchError> {
    let expected = resp.content_length().unwrap_or(0).min(limit as u64);
    let mut body = bytes::BytesMut::with_capacity(expected as usize);
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > limit {
            tracing::warn!(url = %resp.url(), limit, "response body too large; rejecting it");
            return Err(FetchError::TooLarge(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

use crate::api::{CachedCert, CertificateCache, LogTracker, ServerStats};
use crate::config::{CtLogConfig, StreamConfig};
use crate::dedup::DedupFilter;
use crate::models::{CertificateMessage, LeafCert, PreSerializedMessage, Source};
use crate::state::StateManager;
use static_ct::IssuerCache;

/// Shared context for CT log watcher tasks.
#[derive(Clone)]
pub struct WatcherContext {
    pub client: reqwest::Client,
    pub tx: broadcast::Sender<Arc<PreSerializedMessage>>,
    pub config: Arc<CtLogConfig>,
    pub state_manager: Arc<StateManager>,
    pub cache: Arc<CertificateCache>,
    pub stats: Arc<ServerStats>,
    pub tracker: Arc<LogTracker>,
    pub shutdown: CancellationToken,
    pub dedup: Arc<DedupFilter>,
    pub rate_limiter: Option<OperatorRateLimiter>,
    pub streams: Arc<StreamConfig>,
    /// Server-side subscription filters. The watcher only consults
    /// [`FilterHub::active`], to decide whether the broadcast payload has to
    /// carry the parsed leaf for matching.
    pub filters: Arc<crate::filter::FilterHub>,
    /// Durable output. `None` unless `nats.enabled`.
    pub nats: Option<crate::nats::NatsSink>,
    /// One issuer-DER cache for every static-CT watcher. A cache per watcher
    /// would hold the same multi-KB issuer DERs once per log; sharing it also
    /// lets distinct logs amortise fetches for the roots they have in common
    /// (Let's Encrypt R10, ISRG X1, …).
    pub issuer_cache: Arc<IssuerCache>,
    /// Replay buffer behind `/?since=`. `None` unless `CERTSTREAM_RESUME_SECONDS` > 0.
    pub resume: Option<Arc<crate::resume::ResumeBuffer>>,
}

/// Builds the cache entry from the `Arc`s the message already holds, so it
/// shares the leaf and source rather than copying their fields.
pub fn build_cached_cert(
    leaf: Arc<LeafCert>,
    seen: f64,
    source: Arc<Source>,
    cert_index: u64,
) -> CachedCert {
    CachedCert {
        leaf,
        seen,
        source,
        cert_index,
    }
}

/// One log's counters, registered once so the hot loop does not allocate their
/// labels per certificate.
#[derive(Clone)]
pub struct LogCounters {
    /// New certificates, after deduplication, whether or not anyone listens.
    processed: metrics::Counter,
    /// Certificates sent to at least one subscriber.
    sent: metrics::Counter,
}

impl LogCounters {
    pub fn new(log: &str, source_id: &str) -> Self {
        let counter = |name: &'static str| {
            let labels = [
                ("log", log.to_string()),
                ("source_id", source_id.to_string()),
            ];
            metrics::counter!(name, &labels)
        };
        Self {
            processed: counter("certstream_certificates_processed_total"),
            sent: counter("certstream_messages_sent"),
        }
    }
}

pub(crate) fn ingest_delay_gauge(log: &str) -> metrics::Gauge {
    metrics::gauge!("certstream_ct_log_ingest_delay_seconds", "log" => log.to_string())
}

/// How far behind wall-clock the newest entry a watcher just ingested is.
///
/// `certstream_ct_log_lag_entries` answers "how many records behind the head
/// am I"; this answers "how old is what I just delivered". A watcher sitting a
/// constant 200 entries behind a busy log and one sitting 200 entries behind an
/// idle log are indistinguishable in entry count and nothing alike here, and
/// only the second number tells a consumer how current its view of the CT
/// ecosystem is.
///
/// Called once per ingested batch, not once per certificate: the value is the
/// newest entry in the batch, which is the freshest thing the watcher has.
pub fn record_ingest_delay(log_name: &str, newest_submission_secs: f64, now_secs: f64) {
    // 0.0 is "no usable timestamp" (a leaf we could not date); a submission
    // slightly ahead of our clock is skew, not negative delay.
    if newest_submission_secs <= 0.0 {
        return;
    }
    ingest_delay_gauge(log_name).set((now_secs - newest_submission_secs).max(0.0));
}

/// Publish an entry read from a names tile.
///
/// Separate from [`broadcast_cert`] because there is no certificate: no
/// hashes for the cache or for cross-log dedup, and nothing to build the
/// full, lite or v2 payloads from. The message type says so — a consumer must
/// never have to guess whether the names it received were checked against a
/// signed tree.
pub fn broadcast_names(
    entry: &crate::ct::names_tiles::NamesEntry,
    tx: &broadcast::Sender<Arc<PreSerializedMessage>>,
    stats: &ServerStats,
    counters: &LogCounters,
) {
    stats.certificates_processed.fetch_add(1, Ordering::Relaxed);
    counters.processed.increment(1);
    if tx.receiver_count() == 0 {
        return;
    }

    #[derive(serde::Serialize)]
    struct UnauthenticatedNames<'a> {
        message_type: &'a str,
        data: &'a crate::models::DomainList,
    }

    let Some(payload) = crate::models::serialize_utf8(
        &UnauthenticatedNames {
            message_type: "dns_entries_unauthenticated",
            data: &entry.domains,
        },
        512,
    ) else {
        return;
    };

    let size = payload.len();
    let _ = tx.send(Arc::new(PreSerializedMessage {
        full: tokio_tungstenite::tungstenite::Utf8Bytes::from_static(""),
        lite: tokio_tungstenite::tungstenite::Utf8Bytes::from_static(""),
        domains_only: payload,
        v2: tokio_tungstenite::tungstenite::Utf8Bytes::from_static(""),
        leaf: None,
    }));
    stats.messages_sent.fetch_add(1, Ordering::Relaxed);
    stats
        .bytes_serialized
        .fetch_add(size as u64, Ordering::Relaxed);
    metrics::counter!("certstream_bytes_serialized_total").increment(size as u64);
    counters.sent.increment(1);
}

/// Everything a broadcast needs beyond the message itself. Resolved once per
/// batch rather than threaded through as six separate arguments.
pub struct BroadcastTargets<'a> {
    pub tx: &'a broadcast::Sender<Arc<PreSerializedMessage>>,
    pub cache: &'a CertificateCache,
    pub stats: &'a ServerStats,
    pub counters: &'a LogCounters,
    pub streams: &'a StreamConfig,
    /// Whether a server-side filter exists and so the payload must keep the
    /// parsed leaf for matching.
    pub retain_leaf: bool,
    pub resume: Option<&'a crate::resume::ResumeBuffer>,
}

/// Serializes a certificate and sends it to every subscriber. Without one, only
/// the cache and the counters are updated.
pub fn broadcast_cert(msg: CertificateMessage, cached: CachedCert, to: &BroadcastTargets<'_>) {
    let BroadcastTargets {
        tx,
        cache,
        stats,
        counters,
        streams,
        retain_leaf,
        resume,
    } = *to;

    cache.push(cached);
    stats.certificates_processed.fetch_add(1, Ordering::Relaxed);
    counters.processed.increment(1);

    // No live subscribers? Skip the serialise round-trip — it can be ~1-3 KB
    // of JSON per cert × tens of thousands per second × three formats. The
    // resume buffer still needs the payload: a disconnected client is exactly
    // the moment there may be no subscriber.
    if tx.receiver_count() == 0 && resume.is_none() {
        return;
    }

    let seen = msg.data.seen;
    if let Some(serialized) = msg.pre_serialize(streams, retain_leaf) {
        if let Some(buffer) = resume {
            buffer.push(seen, &serialized.lite);
        }
        // This is what serialization produced, not what went out on the wire.
        // A single domains-only subscriber still pays for `full` and `lite`
        // being serialized when those formats are enabled, and the gap between
        // this counter and `bytes_sent` is exactly that waste: measured at
        // 26.8 GB serialized against 555 MB actually sent over two hours with
        // one domains-only subscriber and all three formats enabled.
        let serialized_size = serialized.full.len()
            + serialized.lite.len()
            + serialized.domains_only.len()
            + serialized.v2.len();
        if tx.send(serialized).is_ok() {
            stats.messages_sent.fetch_add(1, Ordering::Relaxed);
            counters.sent.increment(1);
        }
        stats
            .bytes_serialized
            .fetch_add(serialized_size as u64, Ordering::Relaxed);
        metrics::counter!("certstream_bytes_serialized_total").increment(serialized_size as u64);
    }
}

#[cfg(test)]
mod broadcast_tests {
    use super::*;
    use crate::models::{CertificateData, CertificateMessage, LeafCert, Source, Subject};
    use std::borrow::Cow;
    use std::sync::Arc;
    use std::time::Instant;

    fn make_leaf() -> Arc<LeafCert> {
        Arc::new(LeafCert {
            subject: Subject::default(),
            issuer: Subject::default(),
            extensions: Default::default(),
            not_before: 0,
            not_after: 0,
            serial_number: String::new(),
            fingerprint: Arc::from(""),
            sha1: String::new(),
            sha256: String::new(),
            signature_algorithm: Cow::Borrowed("test"),
            is_ca: false,
            all_domains: smallvec::SmallVec::new(),
            as_der: None,
            sha256_raw: [0u8; 32],
        })
    }

    fn dummy_msg() -> CertificateMessage {
        CertificateMessage {
            message_type: Cow::Borrowed("certificate_update"),
            data: CertificateData {
                verification: Default::default(),
                update_type: Cow::Borrowed("X509LogEntry"),
                leaf_cert: make_leaf(),
                chain: None,
                cert_index: 0,
                cert_link: String::new(),
                seen: 0.0,
                submission_timestamp: 0.0,
                source: Arc::new(Source {
                    log_id: None,
                    operator: Arc::from("Test"),
                    log_type: "rfc6962",
                    name: Arc::from("t"),
                    url: Arc::from("u"),
                }),
            },
        }
    }

    fn dummy_cached() -> CachedCert {
        let source = Arc::new(Source {
            log_id: None,
            operator: Arc::from("Test"),
            log_type: "rfc6962",
            name: Arc::from("t"),
            url: Arc::from("u"),
        });
        build_cached_cert(make_leaf(), 0.0, source, 0)
    }

    /// Regression for #13: with **no** subscribers, broadcast_cert must skip
    /// serialisation entirely. A long-lived placeholder receiver would pin
    /// receiver_count at 1, so this guard never fired and idle servers
    /// burned CPU on serialise. The fix removed the placeholder.
    #[test]
    fn receiver_count_guard_skips_serialise_when_no_subs() {
        let (tx, _) = broadcast::channel::<Arc<PreSerializedMessage>>(16);
        // Drop the placeholder receiver immediately — mirrors v1.5.0 main.
        // (we use `_` so the binding is discarded right away)
        assert_eq!(
            tx.receiver_count(),
            0,
            "no live receivers expected — if this asserts, a placeholder is leaking"
        );

        let stats = Arc::new(ServerStats::new());
        let cache = Arc::new(CertificateCache::new(10));
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let counters = metrics::with_local_recorder(&recorder, || LogCounters::new("t", "id"));
        let streams = StreamConfig::default();

        let before_msgs = stats.messages_sent.load(Ordering::Relaxed);
        let before_proc = stats.certificates_processed.load(Ordering::Relaxed);

        broadcast_cert(
            dummy_msg(),
            dummy_cached(),
            &BroadcastTargets {
                tx: &tx,
                cache: &cache,
                stats: &stats,
                counters: &counters,
                streams: &streams,
                retain_leaf: false,
                resume: None,
            },
        );

        // certificates_processed still increments (REST cache stays warm).
        assert_eq!(
            stats.certificates_processed.load(Ordering::Relaxed) - before_proc,
            1,
            "certificates_processed must still increment"
        );
        // messages_sent must NOT increment — that's the guard.
        assert_eq!(
            stats.messages_sent.load(Ordering::Relaxed) - before_msgs,
            0,
            "messages_sent must stay at 0 when no subscribers"
        );
        let page = recorder.handle().render();
        let labels = r#"{log="t",source_id="id"}"#;
        for series in [
            format!("certstream_certificates_processed_total{labels} 1"),
            format!("certstream_messages_sent{labels} 0"),
        ] {
            assert!(page.lines().any(|line| line == series), "{series}: {page}");
        }
    }

    /// The resume buffer makes every message get serialized, client or not.
    #[test]
    fn a_message_only_kept_for_resuming_is_not_sent() {
        let (tx, _) = broadcast::channel::<Arc<PreSerializedMessage>>(16);
        let stats = ServerStats::new();
        broadcast_cert(
            dummy_msg(),
            dummy_cached(),
            &BroadcastTargets {
                tx: &tx,
                cache: &CertificateCache::new(10),
                stats: &stats,
                counters: &LogCounters::new("t", "id"),
                streams: &StreamConfig::default(),
                retain_leaf: false,
                resume: crate::resume::ResumeBuffer::new(60).as_deref(),
            },
        );
        assert!(stats.bytes_serialized.load(Ordering::Relaxed) > 0);
        assert_eq!(stats.messages_sent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_names_entry_counts_without_a_client() {
        let (tx, _) = broadcast::channel::<Arc<PreSerializedMessage>>(16);
        let stats = ServerStats::new();
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let counters = metrics::with_local_recorder(&recorder, || LogCounters::new("t", "id"));
        let tile = bytes::Bytes::from_static(br#"{"Timestamp":1,"DNS":["a.example"]}"#);
        let entry = names_tiles::parse_names_tile(tile).remove(0).unwrap();
        broadcast_names(&entry, &tx, &stats, &counters);
        assert_eq!(stats.certificates_processed.load(Ordering::Relaxed), 1);
        assert_eq!(stats.messages_sent.load(Ordering::Relaxed), 0);
        let page = recorder.handle().render();
        assert!(
            page.contains(r#"_processed_total{log="t",source_id="id"} 1"#),
            "{page}"
        );
    }

    #[test]
    fn the_v2_payload_counts_as_serialized() {
        let (tx, mut rx) = broadcast::channel::<Arc<PreSerializedMessage>>(16);
        let stats = ServerStats::new();
        broadcast_cert(
            dummy_msg(),
            dummy_cached(),
            &BroadcastTargets {
                tx: &tx,
                cache: &CertificateCache::new(10),
                stats: &stats,
                counters: &LogCounters::new("t", "id"),
                streams: &StreamConfig {
                    full: false,
                    lite: false,
                    domains_only: false,
                    v2: true,
                },
                retain_leaf: false,
                resume: None,
            },
        );
        let v2 = rx.try_recv().unwrap().v2.len() as u64;
        assert!(v2 > 0);
        assert_eq!(stats.bytes_serialized.load(Ordering::Relaxed), v2);
    }

    /// With a live subscriber, broadcast_cert must serialise and increment.
    #[test]
    fn broadcast_cert_increments_when_subscribed() {
        let (tx, _rx) = broadcast::channel::<Arc<PreSerializedMessage>>(16);
        assert_eq!(tx.receiver_count(), 1);

        let stats = Arc::new(ServerStats::new());
        let cache = Arc::new(CertificateCache::new(10));
        let counters = LogCounters::new("t", "id");
        let streams = StreamConfig::default();

        let before = stats.messages_sent.load(Ordering::Relaxed);
        broadcast_cert(
            dummy_msg(),
            dummy_cached(),
            &BroadcastTargets {
                tx: &tx,
                cache: &cache,
                stats: &stats,
                counters: &counters,
                streams: &streams,
                retain_leaf: false,
                resume: None,
            },
        );
        assert_eq!(
            stats.messages_sent.load(Ordering::Relaxed) - before,
            1,
            "messages_sent must increment when a subscriber is alive"
        );

        // And drain so we don't deadlock the channel.
        let _ = _rx;
        let _wall_time = Instant::now();
    }

    fn adaptive(floor_ms: u64) -> OperatorLimiter {
        OperatorLimiter::adaptive(String::new(), std::time::Duration::from_millis(floor_ms), 1)
    }

    fn interval_ms(l: &OperatorLimiter) -> u64 {
        l.interval_us.load(Ordering::Relaxed) / 1000
    }

    #[test]
    fn a_429_slows_the_interval_by_a_quarter_once_per_window() {
        let l = adaptive(100);
        let t0 = tokio::time::Instant::now();
        assert_eq!(interval_ms(&l), 100);

        l.back_off_at(t0);
        assert_eq!(interval_ms(&l), 125);
        // Requests already in flight answer 429 too: one signal, not three.
        l.back_off_at(t0 + std::time::Duration::from_millis(200));
        l.back_off_at(t0 + std::time::Duration::from_millis(900));
        assert_eq!(interval_ms(&l), 125);

        l.back_off_at(t0 + std::time::Duration::from_secs(2));
        assert_eq!(interval_ms(&l), 156);
    }

    #[test]
    fn the_interval_stops_at_the_ceiling() {
        let l = adaptive(500);
        let mut t = tokio::time::Instant::now();
        for _ in 0..10 {
            l.back_off_at(t);
            t += std::time::Duration::from_secs(10);
        }
        assert_eq!(
            l.interval_us.load(Ordering::Relaxed),
            SLOWEST_INTERVAL.as_micros() as u64
        );
    }

    #[test]
    fn the_interval_comes_back_down_after_a_quiet_stretch_and_stops_at_the_floor() {
        let l = adaptive(100);
        let t0 = tokio::time::Instant::now();
        l.back_off_at(t0);
        l.back_off_at(t0 + std::time::Duration::from_secs(2));
        l.back_off_at(t0 + std::time::Duration::from_secs(4));
        assert_eq!(interval_ms(&l), 195);

        // Not quiet long enough yet.
        l.recover_at(t0 + std::time::Duration::from_secs(6));
        assert_eq!(interval_ms(&l), 195);

        // Quiet: a tenth faster each step, no more often than every step.
        let mut t = t0 + std::time::Duration::from_secs(10);
        l.recover_at(t);
        assert_eq!(interval_ms(&l), 175);
        l.recover_at(t + std::time::Duration::from_millis(500));
        assert_eq!(
            interval_ms(&l),
            175,
            "a step is not repeated inside RECOVERY_STEP"
        );

        for _ in 0..80 {
            t += RECOVERY_STEP;
            l.recover_at(t);
        }
        assert_eq!(interval_ms(&l), 100, "recovery must stop at the floor");
    }

    #[test]
    fn an_occasional_429_does_not_slow_the_interval_but_a_run_of_them_does() {
        let l = adaptive(100);
        for _ in 0..5 {
            for _ in 0..JUDGE_EVERY - 2 {
                l.observe(false);
            }
            l.observe(true);
            l.observe(false);
        }
        assert_eq!(interval_ms(&l), 100, "1 in 20 refused is normal");

        for _ in 0..JUDGE_EVERY {
            l.observe(true);
        }
        assert_eq!(interval_ms(&l), 125);
    }

    #[test]
    fn a_fixed_limiter_never_adapts() {
        let l = OperatorLimiter::with_burst(std::time::Duration::from_millis(200), 1);
        l.back_off_at(tokio::time::Instant::now());
        assert_eq!(interval_ms(&l), 200);
    }

    /// Burst semantics: a bucket of N allows N immediate ticks, then the
    /// (N+1)th must wait ~min_interval. Long-run rate is unchanged.
    #[tokio::test(start_paused = true)]
    async fn operator_limiter_burst_allows_n_then_throttles() {
        let limiter = OperatorLimiter::with_burst(std::time::Duration::from_millis(100), 3);
        assert_eq!(tick_waits_ms(&limiter, 5).await, [0, 0, 0, 100, 100]);
    }

    #[tokio::test(start_paused = true)]
    async fn operator_limiter_enforces_min_interval() {
        let limiter = OperatorLimiter::with_burst(std::time::Duration::from_millis(100), 1);
        assert_eq!(tick_waits_ms(&limiter, 3).await, [0, 100, 100]);
    }

    /// How long each of `ticks` ticks in a row waited, on a paused clock.
    async fn tick_waits_ms(limiter: &OperatorLimiter, ticks: usize) -> Vec<u128> {
        let mut waits = Vec::new();
        for _ in 0..ticks {
            let start = tokio::time::Instant::now();
            limiter.tick().await;
            waits.push(start.elapsed().as_millis());
        }
        waits
    }
}
