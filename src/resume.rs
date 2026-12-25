//! Replay buffer for `/?since=<seen>` on the lite stream.
//!
//! A client that reconnects after a drop asks for every message whose `seen` is at
//! least `since`; the buffer keeps the last `CERTSTREAM_RESUME_SECONDS` of lite
//! payloads for that. Off (and free) when the setting is 0.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio_tungstenite::tungstenite::Utf8Bytes;

pub struct ResumeBuffer {
    retain: Duration,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    next_seq: u64,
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

/// Payloads to send and the sequence number of the last one, for [`ResumeBuffer::after`].
pub struct Batch {
    pub payloads: Vec<Utf8Bytes>,
    pub last_seq: Option<u64>,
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
        let mut inner = self.inner.lock();
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.entries.push_back(Entry {
            seq,
            at: now,
            seen,
            payload: lite.clone(),
        });
        while inner
            .entries
            .front()
            .is_some_and(|entry| now.duration_since(entry.at) > self.retain)
        {
            inner.entries.pop_front();
        }
    }

    fn collect(&self, keep: impl Fn(u64, f64) -> bool) -> Batch {
        let inner = self.inner.lock();
        let mut payloads = Vec::new();
        let mut last_seq = None;
        for entry in &inner.entries {
            if keep(entry.seq, entry.seen) {
                payloads.push(entry.payload.clone());
                last_seq = Some(entry.seq);
            }
        }
        Batch { payloads, last_seq }
    }

    /// Payloads with `seen >= since`, in publish order.
    pub fn since(&self, since: f64) -> Batch {
        self.collect(|_, seen| seen >= since)
    }

    /// Payloads published after the one numbered `seq`.
    pub fn after(&self, seq: u64) -> Batch {
        self.collect(|s, _| s > seq)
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
    fn empty_payloads_are_not_kept() {
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push(1.0, &text(""));
        assert!(buf.since(0.0).payloads.is_empty());
    }
}
