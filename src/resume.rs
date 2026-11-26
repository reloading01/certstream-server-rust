//! Replay buffer for `/?since=<seen>` on the lite stream.
//!
//! A client that reconnects after a drop asks for every message whose `seen` is at
//! least `since`; the buffer keeps the last `CERTSTREAM_RESUME_SECONDS` of lite
//! payloads for that. Off (and free) when the setting is 0.

use std::collections::VecDeque;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio_tungstenite::tungstenite::Utf8Bytes;

pub struct ResumeBuffer {
    retain_secs: f64,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    next_seq: u64,
    /// `(seq, seen, payload)`; `seq` orders entries within this process only.
    entries: VecDeque<(u64, f64, Utf8Bytes)>,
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
                retain_secs: retain_secs as f64,
                inner: Mutex::new(Inner::default()),
            })
        })
    }

    /// Records one lite payload. Messages are published from many log watchers at
    /// once, so `seen` is only roughly ordered; eviction goes by the newest value.
    pub fn push(&self, seen: f64, lite: &Utf8Bytes) {
        if lite.is_empty() {
            return;
        }
        let mut inner = self.inner.lock();
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.entries.push_back((seq, seen, lite.clone()));
        let newest = inner
            .entries
            .iter()
            .rev()
            .take(64)
            .fold(seen, |m, (_, s, _)| m.max(*s));
        while inner
            .entries
            .front()
            .is_some_and(|(_, s, _)| *s < newest - self.retain_secs)
        {
            inner.entries.pop_front();
        }
    }

    fn collect(&self, keep: impl Fn(u64, f64) -> bool) -> Batch {
        let inner = self.inner.lock();
        let mut payloads = Vec::new();
        let mut last_seq = None;
        for (seq, seen, payload) in &inner.entries {
            if keep(*seq, *seen) {
                payloads.push(payload.clone());
                last_seq = Some(*seq);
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
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push(100.0, &text("a"));
        buf.push(105.0, &text("b"));
        buf.push(104.0, &text("c"));
        buf.push(112.0, &text("d"));
        // 100.0 is older than 112 - 10 and is gone; 104 and 105 stay.
        assert_eq!(
            buf.since(0.0).payloads,
            vec![text("b"), text("c"), text("d")]
        );
        let batch = buf.since(104.5);
        assert_eq!(batch.payloads, vec![text("b"), text("d")]);
        assert!(buf.since(113.0).payloads.is_empty());
        assert!(buf.after(batch.last_seq.unwrap()).payloads.is_empty());
        buf.push(111.0, &text("e"));
        assert_eq!(buf.after(batch.last_seq.unwrap()).payloads, vec![text("e")]);
    }

    #[test]
    fn empty_payloads_are_not_kept() {
        let buf = ResumeBuffer::new(10).unwrap();
        buf.push(1.0, &text(""));
        assert!(buf.since(0.0).payloads.is_empty());
    }
}
