//! Replay buffer for `/?since=<seen>` on the lite stream.
//!
//! A client that reconnects after a drop asks for every message whose `seen` is at
//! least `since`; the buffer keeps the last `CERTSTREAM_RESUME_SECONDS` of lite
//! payloads for that, 64 MiB at most. Off (and free) when the setting is 0.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio_tungstenite::tungstenite::Utf8Bytes;

/// Payload bytes kept at most, however long the window is.
const MAX_BYTES: usize = 64 * 1024 * 1024;

pub struct ResumeBuffer {
    retain: Duration,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    next_seq: u64,
    bytes: usize,
    /// Latest `seen` among the entries dropped so far.
    newest_dropped: Option<(f64, Instant)>,
    entries: VecDeque<Entry>,
}

struct Entry {
    /// Orders entries within this process only.
    seq: u64,
    /// When the entry arrived; `seen` is wall-clock time and can jump.
    at: Instant,
    seen: f64,
    payload: Utf8Bytes,
}

/// Most payloads handed out at once. A client that reads slowly keeps its batch
/// in memory after the buffer has dropped it.
const BATCH: usize = 64;

/// Payloads to send and the sequence number of the last one, for [`ResumeBuffer::after`].
pub struct Batch {
    pub payloads: Vec<Utf8Bytes>,
    pub last_seq: Option<u64>,
    /// The buffer does not reach back to `since`, so messages from before this
    /// batch may be missing.
    pub start_missing: bool,
    /// Entries that expired between the requested position and this batch.
    pub expired: u64,
}

impl ResumeBuffer {
    /// `None` when `retain_secs` is 0, so callers keep the pre-resume behaviour.
    pub fn new(retain_secs: u64) -> Option<Arc<Self>> {
        (retain_secs > 0).then(|| {
            Arc::new(Self {
                retain: Duration::from_secs(retain_secs),
                inner: Mutex::new(Inner::default()),
            })
        })
    }

    /// Records one lite payload.
    pub fn push(&self, seen: f64, lite: &Utf8Bytes) {
        self.push_at(Instant::now(), seen, lite);
    }

    fn push_at(&self, now: Instant, seen: f64, lite: &Utf8Bytes) {
        if lite.is_empty() {
            return;
        }
        // A copy, because serialization leaves up to twice the length allocated.
        let payload = Utf8Bytes::from(lite.as_str());
        let mut inner = self.inner.lock();
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.bytes += payload.len();
        inner.entries.push_back(Entry {
            seq,
            at: now,
            seen,
            payload,
        });
        while let Some(oldest) = inner.entries.front()
            && (inner.bytes > MAX_BYTES || now.duration_since(oldest.at) > self.retain)
        {
            let (len, seen) = (oldest.payload.len(), oldest.seen);
            inner.bytes -= len;
            // Stamps are out of order by seconds at most. One that stays the
            // newest for longer came from a clock that ran ahead.
            inner.newest_dropped = match inner.newest_dropped {
                Some((newest, at)) if newest > seen && now - at <= self.retain => {
                    Some((newest, at))
                }
                _ => Some((seen, now)),
            };
            inner.entries.pop_front();
        }
        metrics::gauge!("certstream_ws_resume_buffer_bytes").set(inner.bytes as f64);
    }

    /// The first batch from the first entry with `seen >= since` on. Later
    /// entries are included whatever their stamp: `seen` is only roughly
    /// ordered, and a client that got the first one did not get those.
    pub fn since(&self, since: f64) -> Batch {
        let inner = self.inner.lock();
        let first = inner.entries.iter().position(|entry| entry.seen >= since);
        let mut batch = inner.batch(first.unwrap_or(inner.entries.len()));
        let oldest = inner.entries.front();
        batch.start_missing = !oldest.is_some_and(|entry| entry.seen <= since)
            || inner.newest_dropped.is_some_and(|(seen, _)| since <= seen);
        batch
    }

    /// The batch published after the entry numbered `seq`.
    pub fn after(&self, seq: u64) -> Batch {
        let inner = self.inner.lock();
        let first = inner.entries.partition_point(|entry| entry.seq <= seq);
        let mut batch = inner.batch(first);
        batch.expired = inner
            .entries
            .get(first)
            .map_or(0, |entry| entry.seq - seq - 1);
        batch
    }
}

impl Inner {
    fn batch(&self, first: usize) -> Batch {
        let entries = self.entries.iter().skip(first).take(BATCH);
        Batch {
            last_seq: entries.clone().last().map(|entry| entry.seq),
            payloads: entries.map(|entry| entry.payload.clone()).collect(),
            start_missing: false,
            expired: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &'static str) -> Utf8Bytes {
        Utf8Bytes::from_static(s)
    }

    #[test]
    fn zero_seconds_disables_the_buffer() {
        assert!(ResumeBuffer::new(0).is_none());
    }

    #[test]
    fn keeps_the_retention_window_and_replays_from_since() {
        let start = Instant::now();
        let at = |seen: f64| start + Duration::from_secs_f64(seen - 100.0);
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push_at(at(100.0), 100.0, &text("a"));
        buf.push_at(at(104.0), 104.0, &text("b"));
        buf.push_at(at(105.0), 105.0, &text("c"));
        buf.push_at(at(112.0), 112.0, &text("d"));
        // "a" arrived more than 10 s before "d" and is gone.
        assert_eq!(
            buf.since(0.0).payloads,
            vec![text("b"), text("c"), text("d")]
        );
        let batch = buf.since(104.5);
        assert_eq!(batch.payloads, vec![text("c"), text("d")]);
        assert!(buf.since(113.0).payloads.is_empty());
        assert!(buf.after(batch.last_seq.unwrap()).payloads.is_empty());
        buf.push_at(at(112.0), 111.0, &text("e"));
        assert_eq!(buf.after(batch.last_seq.unwrap()).payloads, vec![text("e")]);
    }

    /// Watchers stamp and publish concurrently, so a message can follow one
    /// with a later stamp. Whoever got that one has not got this one.
    #[test]
    fn since_includes_what_was_published_later_but_stamped_earlier() {
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push(100.001, &text("already delivered"));
        buf.push(100.005, &text("last one delivered"));
        buf.push(100.003, &text("missed"));
        assert_eq!(
            buf.since(100.005).payloads,
            vec![text("last one delivered"), text("missed")]
        );
    }

    /// `seen` is wall-clock time. Setting the clock back must not make the
    /// entries stamped before it outlive the window.
    #[test]
    fn a_clock_set_back_does_not_stop_eviction() {
        let start = Instant::now();
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push_at(start, 1000.0, &text("before the step"));
        for second in 1..=20 {
            let now = start + Duration::from_secs(second);
            buf.push_at(now, 400.0 + second as f64, &text("after the step"));
        }
        assert_eq!(buf.since(0.0).payloads.len(), 11);
    }

    #[test]
    fn long_replays_come_in_batches_that_report_what_expired() {
        let start = Instant::now();
        let buf = ResumeBuffer::new(10).unwrap();
        for _ in 0..BATCH + 5 {
            buf.push_at(start, 100.0, &text("old"));
        }
        let first = buf.since(0.0);
        assert_eq!((first.payloads.len(), first.expired), (BATCH, 0));

        let rest = buf.after(first.last_seq.unwrap());
        assert_eq!((rest.payloads.len(), rest.expired), (5, 0));

        buf.push_at(start + Duration::from_secs(11), 111.0, &text("new"));
        let rest = buf.after(first.last_seq.unwrap());
        assert_eq!((rest.payloads, rest.expired), (vec![text("new")], 5));
    }

    #[test]
    fn memory_is_capped_whatever_the_window() {
        let buf = ResumeBuffer::new(3600).unwrap();
        for i in 0..70 {
            buf.push(100.0 + f64::from(i), &"x".repeat(1 << 20).into());
        }
        assert_eq!(buf.inner.lock().entries.len(), 64);
        // The oldest six went first.
        assert!(buf.since(105.0).start_missing);
        assert!(!buf.since(106.0).start_missing);
    }

    /// `seen` has millisecond resolution, so the message a client saw last can
    /// share its stamp with messages that are already gone.
    #[test]
    fn dropped_messages_count_as_missing_when_their_stamp_is_still_buffered() {
        let buf = ResumeBuffer::new(3600).unwrap();
        for _ in 0..70 {
            buf.push(100.0, &"x".repeat(1 << 20).into());
        }
        assert!(buf.since(100.0).start_missing);

        // The clock is set back while messages are being dropped.
        let start = Instant::now();
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push_at(start, 1000.0, &text("gone"));
        buf.push_at(start + Duration::from_secs(11), 400.0, &text("kept"));
        assert!(buf.since(1000.0).start_missing);
        assert!(!buf.since(1000.1).start_missing);
    }

    #[test]
    fn a_stamp_from_a_clock_that_ran_ahead_is_forgotten() {
        let start = Instant::now();
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push_at(start, 9_000.0, &text("ahead"));
        for second in 1..40 {
            let seen = 100.0 + second as f64;
            buf.push_at(start + Duration::from_secs(second), seen, &text("a"));
        }
        assert!(!buf.since(135.0).start_missing);
        assert!(buf.since(120.0).start_missing);
    }

    #[test]
    fn empty_payloads_are_not_kept() {
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push(1.0, &text(""));
        assert!(buf.since(0.0).payloads.is_empty());
    }
}
