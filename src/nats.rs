//! Optional durable output to NATS JetStream.
//!
//! The use this exists for: "I took my analysis service down for ten minutes;
//! when it comes back it should carry on from where it stopped." A WebSocket
//! subscriber cannot do that — a stream it is not connected to is a stream it
//! misses. A JetStream consumer can.
//!
//! Publishing alone would buy little, so three things go with it:
//!
//! * **The saved position follows acknowledgements, not reads.** A watcher
//!   that has read to entry N but had only entries up to M acknowledged
//!   persists M, so a restart re-reads `M..N` rather than skipping it.
//!   [`AckTracker`] keeps those two positions apart, and advances only over a
//!   contiguous prefix — an index that produced no record has to be settled
//!   explicitly or it pins the position where it is.
//!
//! * **Republished records carry a stable identity.** The `Nats-Msg-Id` is
//!   `<log_id>:<index>`, the same address the v2 output uses, so a re-read
//!   after a restart is deduplicated by the server inside its duplicate
//!   window instead of appearing twice.
//!
//! * **A full stream costs records, not the feed.** The stream is created with
//!   `discard: new`, so it refuses new records rather than deleting ones a
//!   stopped consumer had not read. A refused record is given up on in either
//!   `on_full` mode and shows in the log and in
//!   `certstream_nats_dropped_total`. By default records stay after they are
//!   acknowledged, so the stream does fill up unless something else trims it;
//!   under `retention: interest` the server deletes them.
//!
//! * **A broker that does not answer is waited for or not.** Under `block` a
//!   record is retried until the server answers, and the queue behind it
//!   pushes back on ingest; under `drop` it is given up on.
//!
//! What this does **not** provide: delivery is at-least-once within the
//! server's own reading, not exactly-once end to end. A record the output
//! gave up on is gone, and cross-log duplicates of one certificate are
//! published as the separate log records they are.

use std::collections::{HashMap, VecDeque};
use std::error::Error as _;
use std::sync::Arc;
use std::time::Duration;

use async_nats::jetstream::{
    self, ErrorCode,
    context::{PublishError, PublishErrorKind},
    stream::{DiscardPolicy, RetentionPolicy},
};
use futures::FutureExt as _;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{NatsConfig, NatsOnFull, NatsRetention};
use crate::ct::static_ct::subject_token;

/// One record on its way to JetStream.
pub struct Record {
    /// Log the entry came from, as a state-file key.
    pub log_url: Arc<str>,
    /// Stable identity: `<log_id>:<index>`, or `<url>:<index>` for a log
    /// whose list entry carries no id.
    pub msg_id: String,
    /// Where in the log this entry sits. Drives the acknowledged position.
    pub index: u64,
    pub subject: String,
    pub payload: bytes::Bytes,
}

/// Per-log gap between what has been read and what JetStream has confirmed.
///
/// The saved position must be the *contiguous* acknowledged prefix, not the
/// highest acknowledged index: acknowledgements can land out of order, and
/// persisting a high index with a hole below it would skip the hole forever.
#[derive(Default)]
pub struct AckTracker {
    logs: Mutex<HashMap<Arc<str>, LogAcks>>,
}

#[derive(Default)]
struct LogAcks {
    /// Everything strictly below this is acknowledged.
    contiguous: u64,
    /// Acknowledged indexes at or above `contiguous`, waiting on the gap
    /// below them to close.
    ahead: std::collections::BTreeSet<u64>,
    /// Ranges the watcher chose never to read, as start -> end (exclusive),
    /// waiting for the prefix to reach their start.
    skipped: std::collections::BTreeMap<u64, u64>,
    started: bool,
}

impl LogAcks {
    fn advance(&mut self) {
        loop {
            if self.ahead.remove(&self.contiguous) {
                self.contiguous += 1;
            } else if let Some(end) = self.skipped.remove(&self.contiguous) {
                self.contiguous = end;
            } else {
                break;
            }
        }
    }
}

impl AckTracker {
    /// Anchor a log's acknowledged position, from the state file at startup
    /// or from a watcher's starting index the first time it reads a log with
    /// no saved position.
    ///
    /// Without an anchor the contiguous prefix would start at 0 while the
    /// watcher publishes from the log's head, so nothing would ever close the
    /// gap and every save would write index 0 — rewinding the log to the
    /// beginning on the next restart. Only the first anchor counts; a later
    /// call cannot move a log that is already running.
    pub fn resume_at(&self, log_url: &str, index: u64) {
        let mut logs = self.logs.lock();
        let entry = logs.entry(Arc::from(log_url)).or_default();
        if !entry.started {
            entry.contiguous = index;
            entry.started = true;
        }
    }

    /// The URL serves another log from here on, with indexes of its own.
    pub fn forget(&self, log_url: &str) {
        self.logs.lock().remove(log_url);
    }

    /// An index JetStream has stored.
    pub fn record_ack(&self, log_url: &Arc<str>, index: u64) {
        self.settle(log_url, index);
    }

    /// An index that will never be published, and so must not hold the
    /// position back.
    ///
    /// A watcher does not publish every index it reads: an entry it cannot
    /// parse produces no record. Without this the contiguous prefix would stop
    /// at the first such index forever, pinning the saved position and letting
    /// every later acknowledgement pile up unresolved.
    pub fn record_skipped(&self, log_url: &Arc<str>, index: u64) {
        self.settle(log_url, index);
    }

    fn settle(&self, log_url: &Arc<str>, index: u64) {
        let mut logs = self.logs.lock();
        let entry = logs.entry(Arc::clone(log_url)).or_default();
        entry.started = true;

        if index < entry.contiguous {
            return;
        }
        entry.ahead.insert(index);
        entry.advance();
    }

    /// Indexes `from..to` a catch-up jump skipped, never to be published. The
    /// prefix passes them only once everything below `from` is acknowledged.
    pub fn record_skipped_range(&self, log_url: &Arc<str>, from: u64, to: u64) {
        let mut logs = self.logs.lock();
        let entry = logs.entry(Arc::clone(log_url)).or_default();
        entry.started = true;

        if to <= entry.contiguous {
            return;
        }
        entry.skipped.insert(from.max(entry.contiguous), to);
        entry.advance();
    }

    /// The position it is safe to persist for this log.
    pub fn acked_index(&self, log_url: &str) -> Option<u64> {
        let logs = self.logs.lock();
        logs.get(log_url)
            .filter(|acks| acks.started)
            .map(|acks| acks.contiguous)
    }

    pub fn pending(&self) -> usize {
        self.logs.lock().values().map(|a| a.ahead.len()).sum()
    }
}

/// Least time between two log lines about lost records.
const LOSS_LOG_EVERY: Duration = Duration::from_secs(10);

/// Records the output gave up on, counted and logged in one place.
struct Losses {
    acks: Arc<AckTracker>,
    /// Losses not in the log yet, with the id and reason of the last one.
    unreported: Mutex<(u64, String, String)>,
    wake: Notify,
}

impl Losses {
    /// The index has to settle too, or it pins the saved position at a record
    /// that is never going to be stored.
    fn give_up(&self, record: &Record, reason: String) {
        self.acks.record_skipped(&record.log_url, record.index);
        metrics::counter!("certstream_nats_dropped_total").increment(1);
        let mut unreported = self.unreported.lock();
        *unreported = (unreported.0 + 1, record.msg_id.clone(), reason);
        self.wake.notify_one();
    }

    async fn report(&self, cancel: CancellationToken) {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = self.wake.notified() => {}
            }
            let stopping = cancel.is_cancelled();
            let (lost, last_msg_id, reason) = std::mem::take(&mut *self.unreported.lock());
            if lost > 0 {
                error!(
                    lost,
                    last_msg_id,
                    reason,
                    "records lost to the NATS output; they will not be sent again"
                );
            }
            if stopping {
                return;
            }
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::time::sleep(LOSS_LOG_EVERY) => {}
            }
        }
    }
}

/// Handle the watchers hold. Cheap to clone; the work happens in the
/// publisher task.
#[derive(Clone)]
pub struct NatsSink {
    tx: mpsc::Sender<Record>,
    on_full: NatsOnFull,
    subject_prefix: Arc<str>,
    losses: Arc<Losses>,
    pub acks: Arc<AckTracker>,
}

impl NatsSink {
    /// `<prefix>.<operator>.<log>`, the subject one log's records go to.
    pub fn subject(&self, operator: &str, log: &str) -> String {
        format!(
            "{}.{}.{}",
            self.subject_prefix,
            subject_token(operator),
            subject_token(log)
        )
    }

    /// Queue a record. Returns false when the record was dropped rather than
    /// queued, which only happens under `on_full: drop`.
    ///
    /// Under `block` this waits for room. That back-pressure is the point: the
    /// publisher retries the records at the head of the queue until the server
    /// answers, so a queue that fills is ingest being told to slow down
    /// rather than records being lost.
    pub async fn publish(&self, record: Record) -> bool {
        match self.on_full {
            NatsOnFull::Block => self.tx.send(record).await.is_ok(),
            NatsOnFull::Drop => match self.tx.try_send(record) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(record)) => {
                    self.losses
                        .give_up(&record, "publish queue full".to_string());
                    false
                }
                // Not settled: nothing took the record, so a restart has to
                // read it again.
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            },
        }
    }
}

/// Connect, ensure the stream exists, and start the publisher task.
pub async fn start(
    config: &NatsConfig,
    cancel: CancellationToken,
) -> Result<NatsSink, async_nats::Error> {
    let (connection, connected) = watch::channel(true);
    let mut options = async_nats::ConnectOptions::new()
        .name(concat!(
            "certstream-server-rust/",
            env!("CARGO_PKG_VERSION")
        ))
        .event_callback(move |event| {
            let up = match event {
                async_nats::Event::Connected => true,
                async_nats::Event::Disconnected => false,
                _ => return std::future::ready(()),
            };
            if connection.send_if_modified(|was| std::mem::replace(was, up) != up) {
                if up {
                    info!("NATS connection restored");
                } else {
                    warn!("NATS connection lost; records wait for it to come back");
                }
            }
            std::future::ready(())
        });
    if let (Some(username), Some(password)) = (&config.username, &config.password) {
        options = options.user_and_password(username.clone(), password.clone());
    }
    let client = options.connect(&config.url).await?;
    let mut context = jetstream::new(client);

    let stream_config = jetstream::stream::Config {
        name: config.stream.clone(),
        subjects: vec![format!("{}.>", config.subject_prefix)],
        max_bytes: config.max_bytes,
        // A full stream has to refuse the write so the publisher finds out, not
        // delete records a stopped consumer had not read yet.
        discard: DiscardPolicy::New,
        retention: retention_policy(config),
        duplicate_window: Duration::from_secs(config.duplicate_window_secs),
        ..Default::default()
    };
    let stream = context.get_or_create_stream(stream_config).await?;
    // The client gives up on an ack after its own timeout, 5 seconds unless set.
    context.set_timeout(Duration::from_secs(config.publish_timeout_secs));
    let info = stream.cached_info();
    report_stream(info, config);

    let subjects = info.config.subjects.clone();
    let covers = |prefix: &str| captures(&subjects, &format!("{prefix}.*.*"));
    let subject_prefix = if !covers(&config.subject_prefix) && covers(FORMER_PREFIX) {
        warn!(
            stream = %config.stream,
            ?subjects,
            "records go to {FORMER_PREFIX}.> because the stream does not capture {0}.>; add {0}.> to its subjects and restart to move them",
            config.subject_prefix
        );
        FORMER_PREFIX
    } else {
        config.subject_prefix.as_str()
    };

    if !subjects.iter().any(|s| overlaps(s, subject_prefix)) {
        return Err(format!(
            "stream {} captures {subjects:?} and would store nothing from {subject_prefix}.>; add that to its subjects or set nats.stream to the stream that has it",
            config.stream
        )
        .into());
    }

    let (tx, rx) = mpsc::channel(config.queue_depth);
    // Zero is a real answer here, so it has to show before the first loss.
    metrics::counter!("certstream_nats_dropped_total").increment(0);
    let acks = Arc::new(AckTracker::default());
    let losses = Arc::new(Losses {
        acks: Arc::clone(&acks),
        unreported: Mutex::default(),
        wake: Notify::new(),
    });
    let (reporter, stop) = (Arc::clone(&losses), cancel.clone());
    tokio::spawn(async move { reporter.report(stop).await });
    let publisher = Publisher {
        context,
        connected,
        subjects,
        losses: Arc::clone(&losses),
        on_full: config.on_full,
        timeout: Duration::from_secs(config.publish_timeout_secs),
        window: VecDeque::with_capacity(MAX_IN_FLIGHT),
    };
    tokio::spawn(publisher.run(rx, cancel));

    Ok(NatsSink {
        tx,
        on_full: config.on_full,
        subject_prefix: Arc::from(subject_prefix),
        losses,
        acks,
    })
}

/// Where records went before `subject_prefix` was honoured. A stream that
/// captures only this keeps receiving them.
const FORMER_PREFIX: &str = "certstream";

/// Whether `pattern` captures any `<prefix>.<operator>.<log>`.
fn overlaps(pattern: &str, prefix: &str) -> bool {
    let mut tokens = prefix.split('.').map(Some).chain([None, None]);
    for token in pattern.split('.') {
        match (token, tokens.next()) {
            (_, None) => return false,
            (">", _) => return true,
            ("*", _) | (_, Some(None)) => {}
            (literal, Some(token)) if token == Some(literal) => {}
            _ => return false,
        }
    }
    tokens.next().is_none()
}

/// Whether a stream with these subjects stores what is published to `subject`.
/// A `*` in `subject` stands for any token, so only a wildcard captures it.
fn captures(subjects: &[String], subject: &str) -> bool {
    subjects.iter().any(|pattern| {
        let mut tokens = subject.split('.');
        for token in pattern.split('.') {
            match (token, tokens.next()) {
                (">", Some(_)) => return true,
                ("*", Some(_)) => {}
                (literal, Some(token)) if literal == token => {}
                _ => return false,
            }
        }
        tokens.next().is_none()
    })
}

fn retention_policy(config: &NatsConfig) -> RetentionPolicy {
    match config.retention {
        NatsRetention::Limits => RetentionPolicy::Limits,
        NatsRetention::Interest => RetentionPolicy::Interest,
    }
}

/// Log what the stream is really set to. One that already existed keeps its
/// own settings, whatever the config says.
fn report_stream(info: &jetstream::stream::Info, config: &NatsConfig) {
    let actual = &info.config;
    let duplicate_window_secs = actual.duplicate_window.as_secs();
    info!(
        stream = %actual.name,
        subjects = ?actual.subjects,
        max_bytes = actual.max_bytes,
        duplicate_window_secs,
        discard = ?actual.discard,
        retention = ?actual.retention,
        messages = info.state.messages,
        consumers = info.state.consumer_count,
        "NATS JetStream output enabled"
    );

    let mut differences = Vec::new();
    // The server reports "no limit" as -1 however it was asked for.
    if actual.max_bytes != config.max_bytes && (actual.max_bytes > 0 || config.max_bytes > 0) {
        differences.push(format!(
            "max_bytes is {}, not {}",
            actual.max_bytes, config.max_bytes
        ));
    }
    if duplicate_window_secs != config.duplicate_window_secs {
        differences.push(format!(
            "duplicate_window_secs is {duplicate_window_secs}, not {}",
            config.duplicate_window_secs
        ));
    }
    if actual.retention != retention_policy(config) {
        differences.push(format!(
            "retention is {}, not {}",
            format!("{:?}", actual.retention).to_lowercase(),
            format!("{:?}", config.retention).to_lowercase()
        ));
    }
    if actual.discard == DiscardPolicy::Old {
        differences
            .push("discard is old, so a full stream deletes records nobody has read".to_string());
    }
    if !differences.is_empty() {
        warn!(
            stream = %actual.name,
            "the stream keeps the settings it was created with: {}",
            differences.join("; ")
        );
    }
    if actual.retention == RetentionPolicy::Limits && actual.max_age.is_zero() {
        warn!(
            stream = %actual.name,
            "retention is limits: acknowledged records stay, and once the stream is full new ones are lost; nats.retention: interest creates a stream that deletes them"
        );
    }
    if actual.retention != RetentionPolicy::Limits && info.state.consumer_count == 0 {
        warn!(
            stream = %actual.name,
            "the stream has no consumer; records published before one is created are not kept"
        );
    }
}

/// Records sent and not answered yet.
const MAX_IN_FLIGHT: usize = 256;

type Answer = Result<(), Unstored>;

struct Publisher {
    context: jetstream::Context,
    connected: watch::Receiver<bool>,
    subjects: Vec<String>,
    losses: Arc<Losses>,
    on_full: NatsOnFull,
    timeout: Duration,
    /// Records awaiting an answer, in the order they were queued. Sent one
    /// after another, so a log's records are stored in log order.
    window: VecDeque<(Record, BoxFuture<'static, Answer>)>,
}

impl Publisher {
    async fn run(mut self, mut rx: mpsc::Receiver<Record>, cancel: CancellationToken) {
        let mut attempt: u32 = 0;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                Ok(()) = self.connected.changed() => {
                    // The answers in flight went down with the old connection.
                    if *self.connected.borrow() {
                        self.resend().await;
                    }
                }
                answer = std::future::poll_fn(|cx| self.window[0].1.poll_unpin(cx)),
                    if !self.window.is_empty() =>
                {
                    let reason = match answer {
                        Err(Unstored::Failed(reason)) if self.on_full == NatsOnFull::Block => reason,
                        answer => {
                            if answer.is_ok() {
                                attempt = 0;
                            }
                            if let Some((record, _)) = self.window.pop_front() {
                                self.settle(&record, answer);
                            }
                            continue;
                        }
                    };

                    // The queue behind these fills and pushes back on ingest;
                    // giving up would lose records to a broker that is only away.
                    metrics::counter!("certstream_nats_publish_failures_total").increment(1);
                    attempt = attempt.saturating_add(1);
                    let backoff = retry_delay(attempt);
                    warn!(
                        unanswered = self.window.len(),
                        first_msg_id = %self.window[0].0.msg_id,
                        reason,
                        attempt,
                        retry_in_ms = backoff.as_millis() as u64,
                        "JetStream did not store the records; retrying"
                    );
                    self.window[0].1 = std::future::pending().boxed();
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = self.connected.changed() => {}
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    self.resend().await;
                }
                Some(record) = rx.recv(), if self.window.len() < MAX_IN_FLIGHT => {
                    // Checked here and not left to the server, which would hand
                    // the record to any other stream that listens on the subject.
                    if captures(&self.subjects, &record.subject) {
                        let answer = self.send(&record).await;
                        self.window.push_back((record, answer));
                    } else {
                        let reason = format!(
                            "the stream captures {:?}, not {}",
                            self.subjects, record.subject
                        );
                        self.losses.give_up(&record, reason);
                    }
                }
            }
        }
        info!(
            pending = self.losses.acks.pending(),
            "NATS publisher stopped"
        );
    }

    /// Send every record in the window again, in order, except those whose
    /// answer has already arrived.
    async fn resend(&mut self) {
        for (record, mut answer) in std::mem::take(&mut self.window) {
            // Unconstrained: a spent task budget reads as "no answer yet".
            match tokio::task::unconstrained(&mut answer).now_or_never() {
                None | Some(Err(Unstored::Failed(_))) => {
                    let answer = self.send(&record).await;
                    self.window.push_back((record, answer));
                }
                Some(answer) => self.settle(&record, answer),
            }
        }
    }

    fn settle(&self, record: &Record, answer: Answer) {
        match answer {
            Ok(()) => {
                self.losses.acks.record_ack(&record.log_url, record.index);
                metrics::counter!("certstream_nats_published_total").increment(1);
            }
            Err(Unstored::Refused(reason) | Unstored::Failed(reason)) => {
                metrics::counter!("certstream_nats_publish_failures_total").increment(1);
                self.losses.give_up(record, reason);
            }
        }
    }

    /// Send a record; the future is the server saying it stored it.
    async fn send(&mut self, record: &Record) -> BoxFuture<'static, Answer> {
        let deadline = Instant::now() + self.timeout;
        // The client would keep it and send it after reconnecting, ahead of
        // the records `resend` starts with.
        if !*self.connected.borrow() {
            return async move {
                tokio::time::sleep_until(deadline).await;
                Err(Unstored::Failed("not connected".to_string()))
            }
            .boxed();
        }
        let mut headers = async_nats::HeaderMap::new();
        // Stable across republishes, so a re-read after a restart is the same
        // message to the server rather than a second one.
        headers.insert("Nats-Msg-Id", record.msg_id.as_str());
        let sent = self
            .context
            .publish_with_headers(record.subject.clone(), headers, record.payload.clone())
            .await;
        async move {
            match tokio::time::timeout_at(deadline, sent?.into_future()).await {
                Ok(answer) => Ok(answer.map(|_| ())?),
                Err(_) => Err(Unstored::Failed("ack timed out".to_string())),
            }
        }
        .boxed()
    }
}

/// Why a record is not in the stream.
enum Unstored {
    /// The server will not take it: there is no room, or it is too large.
    Refused(String),
    /// No answer, or one that says nothing about the record itself.
    Failed(String),
}

impl From<PublishError> for Unstored {
    fn from(error: PublishError) -> Self {
        let reason = error.to_string();
        let answer = error
            .source()
            .and_then(|source| source.downcast_ref::<jetstream::Error>())
            .map(jetstream::Error::error_code);
        let refused = match answer {
            // Also covers a store that is closing or broken; only running
            // into one of the stream's limits reads "maximum ... exceeded".
            Some(ErrorCode::STREAM_STORE_FAILED) => reason.contains("maximum"),
            Some(
                ErrorCode::STREAM_MESSAGE_EXCEEDS_MAXIMUM
                | ErrorCode::INSUFFICIENT_RESOURCES
                | ErrorCode::ACCOUNT_RESOURCES_EXCEEDED
                | ErrorCode::STREAM_SEALED,
            ) => true,
            _ => error.kind() == PublishErrorKind::MaxPayloadExceeded,
        };
        if refused {
            Self::Refused(reason)
        } else {
            Self::Failed(reason)
        }
    }
}

/// Exponential backoff, capped. A broker outage lasts minutes, not
/// milliseconds, and retrying faster than that only burns the connection.
fn retry_delay(attempt: u32) -> Duration {
    const BASE_MS: u64 = 250;
    const MAX_MS: u64 = 30_000;
    Duration::from_millis(BASE_MS.saturating_mul(1 << attempt.min(7)).min(MAX_MS))
}

/// Log an unrecoverable startup problem in the same shape as the rest of the
/// server's fatal paths.
pub fn report_start_failure(e: &async_nats::Error) {
    error!(error = %e, "could not start the NATS JetStream output");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracker_with(url: &str, resume: u64) -> (AckTracker, Arc<str>) {
        let tracker = AckTracker::default();
        tracker.resume_at(url, resume);
        (tracker, Arc::from(url))
    }

    /// The property the whole module exists for: what gets saved is what was
    /// acknowledged, not what was read.
    #[test]
    fn the_acked_position_is_the_contiguous_prefix() {
        let (tracker, url) = tracker_with("https://log.example", 0);

        for index in 0..5 {
            tracker.record_ack(&url, index);
        }
        assert_eq!(tracker.acked_index("https://log.example"), Some(5));
    }

    /// Acks land out of order. Persisting the highest one would step over the
    /// hole below it, and the hole would never be re-read.
    #[test]
    fn a_hole_holds_the_position_back_until_it_closes() {
        let (tracker, url) = tracker_with("https://log.example", 0);

        tracker.record_ack(&url, 0);
        tracker.record_ack(&url, 1);
        tracker.record_ack(&url, 3);
        tracker.record_ack(&url, 4);
        assert_eq!(
            tracker.acked_index("https://log.example"),
            Some(2),
            "entry 2 is unacknowledged; the position must not pass it"
        );
        assert_eq!(tracker.pending(), 2);

        tracker.record_ack(&url, 2);
        assert_eq!(tracker.acked_index("https://log.example"), Some(5));
        assert_eq!(tracker.pending(), 0);
    }

    /// Without the anchor, a log read from its head would never close the gap
    /// down to zero, and every save would write index 0.
    #[test]
    fn a_resumed_log_starts_from_its_saved_position() {
        let (tracker, url) = tracker_with("https://log.example", 1_000);
        assert_eq!(tracker.acked_index("https://log.example"), Some(1000));

        tracker.record_ack(&url, 1000);
        tracker.record_ack(&url, 1001);
        assert_eq!(tracker.acked_index("https://log.example"), Some(1002));

        // A late ack from below the resume point changes nothing.
        tracker.record_ack(&url, 12);
        assert_eq!(tracker.acked_index("https://log.example"), Some(1002));
    }

    #[test]
    fn resuming_twice_does_not_move_a_log_that_is_already_running() {
        let (tracker, url) = tracker_with("https://log.example", 100);
        tracker.record_ack(&url, 100);
        tracker.resume_at("https://log.example", 5);
        assert_eq!(tracker.acked_index("https://log.example"), Some(101));
    }

    #[test]
    fn a_log_with_no_acks_and_no_resume_has_no_position() {
        let tracker = AckTracker::default();
        assert_eq!(tracker.acked_index("https://never-seen.example"), None);
    }

    /// A watcher starting a log with no saved position anchors at its own
    /// starting index. Acknowledging from there must advance the position
    /// rather than leave it pinned at zero.
    #[test]
    fn a_log_read_from_its_head_advances_from_that_head() {
        let head = 45_949_247;
        let (tracker, url) = tracker_with("https://fresh.example", head);

        for offset in 0..3 {
            tracker.record_ack(&url, head + offset);
        }
        assert_eq!(tracker.acked_index("https://fresh.example"), Some(head + 3));
    }

    /// The gap the live dedup and parse failures leave. A watcher does not
    /// publish every index it reads; if an unpublished index never settles,
    /// the position stops there and every later acknowledgement accumulates.
    #[test]
    fn an_index_that_is_never_published_does_not_pin_the_position() {
        let (tracker, url) = tracker_with("https://log.example", 100);

        tracker.record_ack(&url, 100);
        // 101 produced no record at all.
        tracker.record_skipped(&url, 101);
        for index in 102..1102 {
            tracker.record_ack(&url, index);
        }

        assert_eq!(
            tracker.acked_index("https://log.example"),
            Some(1102),
            "a settled skip must let the prefix close over it"
        );
        assert_eq!(
            tracker.pending(),
            0,
            "nothing should be left waiting behind the skip"
        );
    }

    /// Without the skip, this is exactly the failure: the position sticks and
    /// the later acknowledgements are retained indefinitely.
    #[test]
    fn an_unsettled_index_is_what_pins_the_position() {
        let (tracker, url) = tracker_with("https://log.example", 100);

        tracker.record_ack(&url, 100);
        for index in 102..1102 {
            tracker.record_ack(&url, index);
        }

        assert_eq!(tracker.acked_index("https://log.example"), Some(101));
        assert_eq!(tracker.pending(), 1000);
    }

    #[test]
    fn retry_backoff_grows_and_is_capped() {
        assert!(retry_delay(1) < retry_delay(4));
        assert_eq!(retry_delay(20), retry_delay(30), "must reach a ceiling");
        assert!(retry_delay(30) <= Duration::from_secs(30));
    }

    /// With everything before it acknowledged, the position moves over a skipped range at once.
    #[test]
    fn a_skipped_range_closes_when_nothing_is_pending_below_it() {
        let (tracker, url) = tracker_with("https://log.example", 100);
        for index in 100..110 {
            tracker.record_ack(&url, index);
        }

        tracker.record_skipped_range(&url, 110, 5_000);
        assert_eq!(tracker.acked_index("https://log.example"), Some(5_000));

        tracker.record_ack(&url, 5_000);
        assert_eq!(tracker.acked_index("https://log.example"), Some(5_001));
    }

    /// Records read before the jump may still be in flight: the position stays
    /// below them, so a restart re-reads them, and passes the range once stored.
    #[test]
    fn a_skipped_range_waits_for_unacknowledged_records_below_it() {
        let (tracker, url) = tracker_with("https://log.example", 100);
        tracker.record_ack(&url, 100);
        tracker.record_ack(&url, 102);

        tracker.record_skipped_range(&url, 103, 5_000);
        tracker.record_ack(&url, 5_000);
        assert_eq!(
            tracker.acked_index("https://log.example"),
            Some(101),
            "entry 101 is unacknowledged; the position must not pass it"
        );

        tracker.record_ack(&url, 101);
        assert_eq!(tracker.acked_index("https://log.example"), Some(5_001));
        assert_eq!(tracker.pending(), 0);
    }

    #[test]
    fn a_skipped_range_already_behind_the_position_changes_nothing() {
        let (tracker, url) = tracker_with("https://log.example", 100);
        tracker.record_skipped_range(&url, 50, 100);
        assert_eq!(tracker.acked_index("https://log.example"), Some(100));
    }

    /// Logs must not share a position.
    #[test]
    fn positions_are_tracked_per_log() {
        let tracker = AckTracker::default();
        tracker.resume_at("https://a.example", 0);
        tracker.resume_at("https://b.example", 0);
        let a: Arc<str> = Arc::from("https://a.example");
        let b: Arc<str> = Arc::from("https://b.example");

        tracker.record_ack(&a, 0);
        tracker.record_ack(&a, 1);
        tracker.record_ack(&b, 0);

        assert_eq!(tracker.acked_index("https://a.example"), Some(2));
        assert_eq!(tracker.acked_index("https://b.example"), Some(1));
    }
}
