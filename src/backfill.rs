//! Re-read a fixed index range from one CT log and write it out as JSONL.
//!
//! Deliberately not the live watcher: the range is fixed, cut only at the size
//! the log has when the job starts, so the job is finite, and it never touches the
//! live state file — a backfill must not move the position the streaming
//! server is holding.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::{CtLogConfig, TreeSizeSource};
use crate::ct::static_ct::{decompress_tile, parse_checkpoint, parse_tile_leaves, tile_url};
use crate::ct::{CtLog, FetchError, LogType, parse_leaf_input_with_options, read_body};
use crate::models::{CertificateData, CertificateMessage, Source, Verification, VerificationState};

/// Entries per static-CT data tile, fixed by the spec.
const TILE_WIDTH: u64 = 256;

/// Limit for one response, after decompression.
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

const MAX_RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

/// Windows that may fail one after the other when the log's size is unknown.
const FAILURES_PAST_THE_END: u32 = 10;

/// Answers in a row after which a page size cut down earlier is doubled.
const GROW_AFTER_PAGES: u32 = 16;

pub struct BackfillRequest {
    pub start: u64,
    /// Inclusive.
    pub end: u64,
    /// `None` writes to stdout.
    pub out: Option<PathBuf>,
}

pub struct BackfillReport {
    pub requested: u64,
    pub written: u64,
    pub unparseable: u64,
    pub fetch_failures: u64,
    /// Inclusive index ranges that were asked for and not read.
    pub missing: Vec<(u64, u64)>,
}

impl BackfillReport {
    fn miss(&mut self, start: u64, end: u64) {
        match self.missing.last_mut() {
            Some(last) if last.1 + 1 == start => last.1 = end,
            _ => self.missing.push((start, end)),
        }
    }
}

/// Pick the one log the request names. Ambiguity is an error rather than a
/// guess: replaying the wrong log's index range produces plausible, wrong
/// output. Of several entries for one log the last is used, so locally
/// configured logs belong after the catalog's.
pub fn resolve_target(logs: &[CtLog], want: &str) -> Result<CtLog, String> {
    let needle = want.trim().trim_end_matches('/').to_lowercase();

    let mut matches: Vec<&CtLog> = Vec::new();
    for hit in logs.iter().filter(|l| {
        l.normalized_url().to_lowercase().trim_end_matches('/') == needle
            || l.log_id.as_deref().is_some_and(|id| id == want)
            || l.description.to_lowercase().contains(&needle)
    }) {
        let same_log = |l: &&CtLog| {
            l.normalized_url() == hit.normalized_url()
                || l.log_id
                    .as_deref()
                    .is_some_and(|id| !id.is_empty() && hit.log_id.as_deref() == Some(id))
        };
        let used = logs.iter().rfind(same_log).unwrap_or(hit);
        if !matches.iter().any(|m| std::ptr::eq(*m, used)) {
            matches.push(used);
        }
    }

    match matches.as_slice() {
        [] => Err(format!("no CT log matches `{want}`")),
        [one] => Ok((*one).clone()),
        many => Err(format!(
            "`{want}` matches {} logs: {}",
            many.len(),
            many.iter()
                .map(|l| l.description.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

pub async fn run(
    mut req: BackfillRequest,
    log: CtLog,
    config: &CtLogConfig,
    client: &reqwest::Client,
    cancel: &CancellationToken,
) -> Result<BackfillReport, String> {
    if req.end < req.start {
        return Err(format!("end ({}) is before start ({})", req.end, req.start));
    }

    let base_url = log.normalized_url();
    let source = Arc::new(Source {
        name: Arc::from(log.description.as_str()),
        url: Arc::from(base_url.as_str()),
        log_id: log.log_id.as_deref().map(Arc::from),
        operator: Arc::from(log.operator_name()),
        log_type: match log.log_type {
            LogType::Rfc6962 => "rfc6962",
            LogType::StaticCt => "static_ct",
        },
    });

    let mut out: Box<dyn AsyncWrite> = match &req.out {
        Some(path) => Box::new(BufWriter::new(
            tokio::fs::File::create(path)
                .await
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?,
        )),
        None => Box::new(BufWriter::new(tokio::io::stdout())),
    };

    // The batch job honours the same per-operator floor as the watchers. A
    // backfill is not a reason to spend someone else's request budget faster
    // than the streaming server would.
    let operator = crate::ct::normalize_operator(&log.operator);
    let pace = Duration::from_millis(crate::ct::operator_interval_ms(config, &operator));
    let mut fetcher = Fetcher {
        client,
        config,
        pace,
        size_known: false,
        cancel,
    };

    info!(
        log = %log.description,
        start = req.start,
        end = req.end,
        "backfill starting"
    );

    let mut report = BackfillReport {
        requested: (req.end - req.start).saturating_add(1),
        written: 0,
        unparseable: 0,
        fetch_failures: 0,
        missing: Vec::new(),
    };

    let tree_size = match fetcher.tree_size(&log, &base_url).await {
        Ok(size) => Some(size),
        Err(e) => {
            warn!(error = %e.reason, "log size unknown; reading the range as if it were all there");
            None
        }
    };
    fetcher.size_known = tree_size.is_some();
    fetcher.pause(pace).await;

    let asked_end = req.end;
    let head = tree_size.unwrap_or(u64::MAX);
    if head > req.start {
        req.end = asked_end.min(head - 1);
        match log.log_type {
            LogType::Rfc6962 => {
                backfill_rfc6962(&req, &base_url, &source, &fetcher, &mut out, &mut report).await?
            }
            LogType::StaticCt => {
                // Only a tree size a checkpoint was published for has a partial tile.
                let signed_size =
                    tree_size.filter(|_| log.tree_size_source == TreeSizeSource::Checkpoint);
                backfill_static_ct(
                    &req,
                    signed_size,
                    &base_url,
                    &source,
                    &fetcher,
                    &mut out,
                    &mut report,
                )
                .await?
            }
        }
    }
    if head <= asked_end {
        warn!(
            tree_size = head,
            "the log ends before the requested range does"
        );
        report.miss(head.max(req.start), asked_end);
    }

    unless_stuck(cancel, out.flush_all()).await?;
    Ok(report)
}

/// Minimal object-safe writer so the two protocol paths share one sink.
trait AsyncWrite: Send {
    fn write_line<'a>(
        &'a mut self,
        line: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>>;
    fn flush_all(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + '_>>;
}

impl<W: tokio::io::AsyncWrite + Unpin + Send> AsyncWrite for BufWriter<W> {
    fn write_line<'a>(
        &'a mut self,
        line: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.write_all(line).await?;
            self.write_all(b"\n").await
        })
    }

    fn flush_all(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + '_>> {
        Box::pin(async move { self.flush().await })
    }
}

struct FetchFailure {
    reason: String,
    asked_too_much: bool,
    retry_after: Duration,
}

impl From<String> for FetchFailure {
    fn from(reason: String) -> Self {
        Self {
            reason,
            asked_too_much: false,
            retry_after: Duration::ZERO,
        }
    }
}

impl From<FetchError> for FetchFailure {
    fn from(e: FetchError) -> Self {
        Self {
            asked_too_much: e.asked_too_much(),
            ..e.to_string().into()
        }
    }
}

struct Fetcher<'a> {
    client: &'a reqwest::Client,
    config: &'a CtLogConfig,
    pace: Duration,
    /// Otherwise a range may reach far past the log's end, and only failures tell.
    size_known: bool,
    /// Cuts every request and wait short. What was read by then is still written.
    cancel: &'a CancellationToken,
}

impl Fetcher<'_> {
    fn gives_up(&self, failed_in_a_row: u32) -> bool {
        !self.size_known && failed_in_a_row >= FAILURES_PAST_THE_END
    }

    async fn pause(&self, wait: Duration) {
        let _ = tokio::time::timeout(wait, self.cancel.cancelled()).await;
    }

    /// GET `url` and `parse` its body, trying again as `ct_log.retry_*` says. A
    /// body `parse` rejects is a failed attempt too: proxies answer 200 with HTML.
    async fn get<T>(
        &self,
        url: &str,
        parse: impl Fn(Bytes) -> Result<T, String>,
    ) -> Result<T, FetchFailure> {
        let mut delay = Duration::from_millis(self.config.retry_initial_delay_ms);
        let max_delay = Duration::from_millis(self.config.retry_max_delay_ms);
        let mut attempts_left = self.config.retry_max_attempts.max(1);
        loop {
            let body = tokio::select! {
                body = self.body(url) => body,
                _ = self.cancel.cancelled() => Err("interrupted".to_string().into()),
            };
            let parsed = body.and_then(|body| Ok(parse(body)?));
            attempts_left -= 1;
            match parsed {
                Err(failure) if attempts_left > 0 && !self.cancel.is_cancelled() => {
                    debug!(url = %url, error = %failure.reason, "request failed; trying again");
                    let wait = delay.max(failure.retry_after).max(self.pace);
                    self.pause(wait).await;
                    delay = (delay * 2).min(max_delay);
                }
                done => return done,
            }
        }
    }

    async fn tree_size(&self, log: &CtLog, base_url: &str) -> Result<u64, FetchFailure> {
        #[derive(serde::Deserialize)]
        struct Sth {
            tree_size: u64,
        }

        if log.log_type == LogType::StaticCt && log.tree_size_source == TreeSizeSource::Checkpoint {
            let host = base_url
                .split_once("://")
                .map_or(base_url, |(_, host)| host);
            let origin = log.log_origin.as_deref().unwrap_or(host);
            return self
                .get(&format!("{base_url}/checkpoint"), |body| {
                    parse_checkpoint(&String::from_utf8_lossy(&body), origin)
                        .map(|checkpoint| checkpoint.tree_size)
                        .ok_or_else(|| "unusable checkpoint".to_string())
                })
                .await;
        }
        self.get(&format!("{base_url}/ct/v1/get-sth"), |body| {
            serde_json::from_slice::<Sth>(&body)
                .map(|sth| sth.tree_size)
                .map_err(|e| format!("malformed get-sth response: {e}"))
        })
        .await
    }

    async fn body(&self, url: &str) -> Result<Bytes, FetchFailure> {
        let timeout = Duration::from_secs(self.config.request_timeout_secs);
        let request = self.client.get(url).timeout(timeout);
        let resp = request.send().await.map_err(FetchError::from)?;
        let status = resp.status();
        if !status.is_success() {
            let retry_after = resp.headers().get("retry-after");
            let secs = retry_after.and_then(|v| v.to_str().ok()?.trim().parse().ok());
            return Err(FetchFailure {
                retry_after: Duration::from_secs(secs.unwrap_or(0)).min(MAX_RETRY_AFTER),
                ..format!("HTTP {status}").into()
            });
        }
        Ok(read_body(resp, MAX_BODY_BYTES).await?)
    }
}

/// Every backfilled record carries the same honest verification state: this
/// tool reads entries back, it does not prove them.
fn backfill_verification(log_type: LogType) -> Verification {
    Verification {
        checkpoint_signature: match log_type {
            LogType::Rfc6962 => VerificationState::NotApplicable,
            LogType::StaticCt => VerificationState::Unverified,
        },
        inclusion: VerificationState::Unverified,
    }
}

async fn backfill_rfc6962(
    req: &BackfillRequest,
    base_url: &str,
    source: &Arc<Source>,
    fetcher: &Fetcher<'_>,
    out: &mut Box<dyn AsyncWrite>,
    report: &mut BackfillReport,
) -> Result<(), String> {
    #[derive(serde::Deserialize)]
    struct Entry {
        leaf_input: String,
        extra_data: String,
    }
    #[derive(serde::Deserialize)]
    struct Entries {
        entries: Vec<Entry>,
    }

    let verification = backfill_verification(LogType::Rfc6962);
    let max_batch = fetcher.config.batch_size.max(1);
    let mut batch = max_batch;
    let mut full_pages = 0;
    let mut failed_in_a_row = 0;
    let mut index = req.start;

    while index <= req.end && !fetcher.cancel.is_cancelled() {
        let last = index.saturating_add(batch - 1).min(req.end);
        let url = format!("{base_url}/ct/v1/get-entries?start={index}&end={last}");

        let fetched = fetcher.get(&url, |body| {
            match serde_json::from_slice::<Entries>(&body) {
                Ok(page) if page.entries.is_empty() && fetcher.size_known => {
                    Err("log returned no entries".to_string())
                }
                Ok(page) => Ok(page.entries),
                Err(e) => Err(format!("malformed get-entries response: {e}")),
            }
        });
        let entries = match fetched.await {
            Ok(entries) if entries.is_empty() => {
                warn!(index, "log returned no entries; stopping");
                break;
            }
            Ok(entries) => entries,
            Err(_) if fetcher.cancel.is_cancelled() => break,
            Err(e) if e.asked_too_much && last > index => {
                batch = (last - index).div_ceil(2);
                full_pages = 0;
                debug!(url = %url, error = %e.reason, batch, "asking for fewer entries at once");
                fetcher.pause(fetcher.pace).await;
                continue;
            }
            Err(e) => {
                warn!(url = %url, error = %e.reason, "get-entries failed; skipping window");
                report.fetch_failures += 1;
                report.miss(index, last);
                index = last.saturating_add(1);
                failed_in_a_row += 1;
                if fetcher.gives_up(failed_in_a_row) {
                    break;
                }
                fetcher.pause(fetcher.pace).await;
                continue;
            }
        };

        for (offset, entry) in entries.iter().enumerate() {
            let cert_index = index + offset as u64;
            if cert_index > req.end {
                break;
            }
            match parse_leaf_input_with_options(
                &entry.leaf_input,
                &entry.extra_data,
                Default::default(),
            ) {
                Some(parsed) => {
                    let msg = CertificateMessage {
                        message_type: std::borrow::Cow::Borrowed("certificate_update"),
                        data: CertificateData {
                            update_type: parsed.update_type,
                            leaf_cert: Arc::new(parsed.leaf_cert),
                            chain: None,
                            cert_index,
                            cert_link: format!(
                                "{base_url}/ct/v1/get-entries?start={cert_index}&end={cert_index}"
                            ),
                            seen: now_secs(),
                            submission_timestamp: parsed.submission_timestamp,
                            source: Arc::clone(source),
                            verification,
                        },
                    };
                    write_record(out, &msg, report, fetcher.cancel).await?;
                }
                None => report.unparseable += 1,
            }
        }

        failed_in_a_row = 0;
        full_pages += 1;
        if full_pages == GROW_AFTER_PAGES {
            full_pages = 0;
            batch = (batch * 2).min(max_batch);
        }
        index += entries.len() as u64;
        fetcher.pause(fetcher.pace).await;
    }
    if index <= req.end {
        report.miss(index, req.end);
    }
    Ok(())
}

async fn backfill_static_ct(
    req: &BackfillRequest,
    signed_size: Option<u64>,
    base_url: &str,
    source: &Arc<Source>,
    fetcher: &Fetcher<'_>,
    out: &mut Box<dyn AsyncWrite>,
    report: &mut BackfillReport,
) -> Result<(), String> {
    let verification = backfill_verification(LogType::StaticCt);
    let mut tile_index = req.start / TILE_WIDTH;
    let last_tile = req.end / TILE_WIDTH;
    let mut failed_in_a_row = 0;

    while tile_index <= last_tile && !fetcher.cancel.is_cancelled() {
        let url = tile_url(base_url, 0, tile_index, 0);
        let tile_start = tile_index * TILE_WIDTH;
        let first = req.start.max(tile_start);
        let last = req.end.min(tile_start + TILE_WIDTH - 1);

        let expected = (last - tile_start + 1) as usize;
        let parse = |body: Bytes| {
            let leaves = parse_tile_leaves(Bytes::from(decompress_tile(&body).into_owned()));
            if (expected..=TILE_WIDTH as usize).contains(&leaves.len()) {
                Ok(leaves)
            } else {
                let found = leaves.len();
                Err(format!(
                    "tile holds {found} readable entries, expected {expected}"
                ))
            }
        };
        let width = match signed_size {
            Some(size) if size / TILE_WIDTH == tile_index => size % TILE_WIDTH,
            _ => 0,
        };
        let mut fetched = fetcher
            .get(&tile_url(base_url, 0, tile_index, width), parse)
            .await;
        // A log may drop the partial tile once the full one is there.
        if width > 0 && fetched.is_err() {
            fetched = fetcher.get(&url, parse).await;
        }
        let leaves = match fetched {
            Ok(leaves) => leaves,
            Err(_) if fetcher.cancel.is_cancelled() => break,
            Err(e) => {
                warn!(url = %url, error = %e.reason, "tile fetch failed; skipping tile");
                report.fetch_failures += 1;
                report.miss(first, last);
                tile_index += 1;
                failed_in_a_row += 1;
                if fetcher.gives_up(failed_in_a_row) {
                    break;
                }
                fetcher.pause(fetcher.pace).await;
                continue;
            }
        };

        for (offset, leaf) in leaves.into_iter().enumerate() {
            let cert_index = tile_start + offset as u64;
            if cert_index < req.start {
                continue;
            }
            if cert_index > req.end {
                break;
            }
            match crate::ct::parse_certificate_with_options(&leaf.cert_der, Default::default()) {
                Some(parsed) => {
                    let msg = CertificateMessage {
                        message_type: std::borrow::Cow::Borrowed("certificate_update"),
                        data: CertificateData {
                            update_type: std::borrow::Cow::Borrowed(if leaf.is_precert {
                                "PrecertLogEntry"
                            } else {
                                "X509LogEntry"
                            }),
                            leaf_cert: Arc::new(parsed),
                            // Issuers live behind a second endpoint; a range
                            // replay does not chase them.
                            chain: None,
                            cert_index,
                            cert_link: url.clone(),
                            seen: now_secs(),
                            submission_timestamp: leaf.submission_timestamp as f64 / 1000.0,
                            source: Arc::clone(source),
                            verification,
                        },
                    };
                    write_record(out, &msg, report, fetcher.cancel).await?;
                }
                None => report.unparseable += 1,
            }
        }

        failed_in_a_row = 0;
        tile_index += 1;
        fetcher.pause(fetcher.pace).await;
    }
    if tile_index <= last_tile {
        report.miss(req.start.max(tile_index * TILE_WIDTH), req.end);
    }
    Ok(())
}

async fn write_record(
    out: &mut Box<dyn AsyncWrite>,
    msg: &CertificateMessage,
    report: &mut BackfillReport,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let line = msg.to_v2_json().map_err(|e| e.to_string())?;
    unless_stuck(cancel, out.write_line(line.as_bytes())).await?;
    report.written += 1;
    Ok(())
}

/// A write that nobody reads must not outlive the signal to stop for long.
async fn unless_stuck(
    cancel: &CancellationToken,
    write: impl Future<Output = std::io::Result<()>>,
) -> Result<(), String> {
    let stuck = async {
        cancel.cancelled().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    tokio::select! {
        written = write => written.map_err(|e| e.to_string()),
        () = stuck => Err("interrupted while nothing reads the output".to_string()),
    }
}

fn now_secs() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CustomCtLog;

    fn log(name: &str, url: &str) -> CtLog {
        CtLog::from(CustomCtLog {
            name: name.to_string(),
            url: url.to_string(),
            expected_log_id: None,
            batch_size: None,
            poll_interval_ms: None,
        })
    }

    #[test]
    fn a_target_resolves_by_url_or_name() {
        let logs = vec![
            log("Argon 2026h1", "https://ct.example.com/argon2026h1/"),
            log("Nimbus 2026", "https://ct.other.com/nimbus2026/"),
        ];

        assert_eq!(
            resolve_target(&logs, "https://ct.example.com/argon2026h1")
                .unwrap()
                .description,
            "Argon 2026h1"
        );
        assert_eq!(
            resolve_target(&logs, "nimbus").unwrap().description,
            "Nimbus 2026"
        );
    }

    /// Replaying the wrong log's index range yields plausible, wrong output,
    /// so an ambiguous name has to stop the job rather than pick one.
    #[test]
    fn an_ambiguous_target_is_an_error() {
        let logs = vec![
            log("Argon 2026h1", "https://ct.example.com/argon2026h1/"),
            log("Argon 2026h2", "https://ct.example.com/argon2026h2/"),
        ];
        let err = resolve_target(&logs, "argon").unwrap_err();
        assert!(err.contains("matches 2 logs"), "{err}");
        assert!(resolve_target(&logs, "xenon").is_err());
    }

    /// A log in the catalog and in `static_logs` is one log, read as configured.
    #[test]
    fn a_configured_log_stands_for_its_catalog_entry() {
        let mut listed = log("Argon 2026h1", "https://ct.example.com/argon2026h1/");
        listed.log_id = Some("id-argon".into());
        let mut by_id = static_log("https://mirror.example.com/argon");
        by_id.log_id = Some("id-argon".into());
        let by_url = static_log("https://ct.example.com/argon2026h1");
        let other = log("Argon 2026h2", "https://ct.example.com/argon2026h2/");

        for configured in [by_id, by_url] {
            let logs = [listed.clone(), other.clone(), configured.clone()];
            for want in [
                listed.url.as_str(),
                "id-argon",
                "Argon 2026h1",
                "tiled",
                &configured.url,
            ] {
                let found = resolve_target(&logs, want).unwrap_or_else(|e| panic!("{e}"));
                assert_eq!(found.url, configured.url, "{want}");
                assert_eq!(found.log_type, LogType::StaticCt);
            }
            assert!(resolve_target(&logs, "argon").is_err());
        }
    }

    #[tokio::test]
    async fn an_inverted_range_is_rejected_before_any_request() {
        let target = log("Argon", "https://ct.example.com/argon/");
        let Err(err) = run(
            BackfillRequest {
                start: 100,
                end: 50,
                out: None,
            },
            target,
            &CtLogConfig::default(),
            &reqwest::Client::new(),
            &CancellationToken::new(),
        )
        .await
        else {
            panic!("an inverted range must be rejected");
        };
        assert!(err.contains("before start"), "{err}");
    }

    type Reply = (u16, Vec<u8>);

    /// A log on localhost. `reply` gets a request's path with its query, and how
    /// many times that path was asked for before.
    struct FakeLog {
        url: String,
        requests: Arc<parking_lot::Mutex<Vec<String>>>,
    }

    impl FakeLog {
        async fn start(reply: impl Fn(&str, usize) -> Reply + Send + Sync + 'static) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let requests: Arc<parking_lot::Mutex<Vec<String>>> = Arc::default();
            let seen = requests.clone();
            let reply = Arc::new(reply);
            let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
                let path = request.uri().path_and_query().unwrap().to_string();
                let before = {
                    let mut seen = seen.lock();
                    seen.push(path.clone());
                    seen.iter().filter(|p| **p == path).count() - 1
                };
                let (status, body) = reply(&path, before);
                let gzipped = body.starts_with(&[0x1f, 0x8b]) && !path.starts_with("/tile");
                async move {
                    let mut response = axum::http::Response::builder().status(status);
                    if gzipped {
                        response = response.header("content-encoding", "gzip");
                    }
                    if status == 429 {
                        response = response.header("retry-after", "1");
                    }
                    response.body(axum::body::Body::from(body)).unwrap()
                }
            });
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self { url, requests }
        }

        fn asked(&self, path: &str) -> usize {
            self.requests.lock().iter().filter(|p| *p == path).count()
        }
    }

    fn cert() -> Vec<u8> {
        let cert = rcgen::generate_simple_self_signed(vec!["a.example".into()]).unwrap();
        cert.cert.der().to_vec()
    }

    fn timestamped_entry(cert: &[u8]) -> Vec<u8> {
        let mut entry = 1_760_000_000_000u64.to_be_bytes().to_vec();
        entry.extend([0, 0]);
        entry.extend(&(cert.len() as u32).to_be_bytes()[1..]);
        entry.extend(cert);
        entry.extend([0, 0]);
        entry
    }

    /// The get-entries answer to `path` from a log of `size` entries.
    fn entries(path: &str, cert: &[u8], size: u64) -> Reply {
        use base64::Engine;
        let query = path.split_once("start=").unwrap().1;
        let (start, end) = query.split_once("&end=").unwrap();
        let (start, end): (u64, u64) = (start.parse().unwrap(), end.parse().unwrap());
        let mut leaf = vec![0, 0];
        leaf.extend(timestamped_entry(cert));
        let entry = serde_json::json!({
            "leaf_input": base64::engine::general_purpose::STANDARD.encode(leaf),
            "extra_data": "AAAA",
        });
        let count = (end + 1).min(size).saturating_sub(start) as usize;
        let body = serde_json::json!({ "entries": vec![entry; count] });
        (200, body.to_string().into_bytes())
    }

    fn tile(cert: &[u8], count: usize) -> Reply {
        let mut leaf = timestamped_entry(cert);
        leaf.extend([0, 0]);
        (200, leaf.repeat(count))
    }

    fn sth(size: u64) -> Reply {
        (200, format!("{{\"tree_size\":{size}}}").into_bytes())
    }

    fn static_log(url: &str) -> CtLog {
        let log = serde_json::json!({"name": "tiled", "url": url});
        serde_json::from_value::<crate::config::StaticCtLog>(log)
            .unwrap()
            .into()
    }

    fn quick() -> CtLogConfig {
        CtLogConfig {
            batch_size: 100,
            default_operator_rate_limit_ms: 1,
            retry_initial_delay_ms: 1,
            ..CtLogConfig::default()
        }
    }

    /// Runs a backfill of `start..=end`. Returns its result and the indexes in
    /// the file it wrote.
    async fn replay(
        log: CtLog,
        (start, end): (u64, u64),
        config: &CtLogConfig,
    ) -> (Result<BackfillReport, String>, Vec<u64>) {
        replay_until(log, (start, end), config, &CancellationToken::new()).await
    }

    async fn replay_until(
        log: CtLog,
        (start, end): (u64, u64),
        config: &CtLogConfig,
        cancel: &CancellationToken,
    ) -> (Result<BackfillReport, String>, Vec<u64>) {
        static FILES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = FILES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("certstream-backfill-{}-{n}.jsonl", std::process::id());
        let out = std::env::temp_dir().join(name);
        let request = BackfillRequest {
            start,
            end,
            out: Some(out.clone()),
        };
        let report = run(request, log, config, &reqwest::Client::new(), cancel).await;
        let lines = std::fs::read_to_string(&out).unwrap();
        std::fs::remove_file(&out).unwrap();
        let indexes = lines
            .lines()
            .map(|line| {
                let record: serde_json::Value = serde_json::from_str(line).unwrap();
                record["data"]["entry"]["index"].as_u64().unwrap()
            })
            .collect();
        (report, indexes)
    }

    #[tokio::test]
    async fn a_request_that_fails_once_is_repeated() {
        let html = || (200, b"<html>busy</html>".to_vec());
        for failure in [(503, vec![]), (429, vec![]), html()] {
            let der = cert();
            let first = failure.clone();
            let server = FakeLog::start(move |path, before| match path {
                "/ct/v1/get-sth" => sth(400),
                "/ct/v1/get-entries?start=100&end=199" if before == 0 => first.clone(),
                _ => entries(path, &der, 400),
            })
            .await;
            let started = std::time::Instant::now();
            let (report, written) = replay(log("rfc", &server.url), (0, 399), &quick()).await;
            assert_eq!(written, Vec::from_iter(0..400), "{failure:?}");
            assert_eq!(report.unwrap().fetch_failures, 0);
            if failure.0 == 429 {
                assert!(started.elapsed() >= Duration::from_secs(1), "Retry-After");
            }

            let der = cert();
            let first = failure.clone();
            let server = FakeLog::start(move |path, before| match path {
                "/tile/data/001" if before == 0 => first.clone(),
                _ => tile(&der, 256),
            })
            .await;
            let (report, written) = replay(static_log(&server.url), (0, 767), &quick()).await;
            assert_eq!(written, Vec::from_iter(0..768), "{failure:?}");
            assert_eq!(report.unwrap().fetch_failures, 0);
        }
    }

    /// Whatever one window answers with, the ones after it are read.
    #[tokio::test]
    async fn a_window_that_keeps_failing_is_skipped_after_the_configured_attempts() {
        for failure in [(500, vec![]), (200, b"<html>".to_vec())] {
            let der = cert();
            let reply = failure.clone();
            let server = FakeLog::start(move |path, _| match path {
                "/ct/v1/get-sth" => sth(400),
                "/ct/v1/get-entries?start=100&end=199" => reply.clone(),
                _ => entries(path, &der, 400),
            })
            .await;
            let (report, written) = replay(log("rfc", &server.url), (0, 399), &quick()).await;
            assert_eq!(written, Vec::from_iter((0..100).chain(200..400)));
            let report = report.unwrap();
            assert_eq!(report.fetch_failures, 1, "{failure:?}");
            assert_eq!(report.missing, [(100, 199)]);
            assert_eq!(server.asked("/ct/v1/get-entries?start=100&end=199"), 3);
        }
    }

    #[tokio::test]
    async fn records_read_before_the_log_runs_out_are_written() {
        let der = cert();
        let server = FakeLog::start(move |path, _| match path {
            "/ct/v1/get-sth" => (404, vec![]),
            _ => entries(path, &der, 150),
        })
        .await;
        let (report, written) = replay(log("rfc", &server.url), (0, 399), &quick()).await;
        assert_eq!(written, Vec::from_iter(0..150));
        assert_eq!(report.unwrap().missing, [(150, 399)]);
    }

    fn gzip(body: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(body).unwrap();
        encoder.finish().unwrap()
    }

    /// A page past the size limit is asked for in smaller parts, not lost.
    #[tokio::test]
    async fn an_oversized_page_is_not_read_whole() {
        let der = cert();
        let server = FakeLog::start(move |path, _| {
            if path == "/ct/v1/get-sth" {
                return sth(100);
            }
            let (status, mut body) = entries(path, &der, 100);
            if path.ends_with("start=0&end=99") {
                body.resize(MAX_BODY_BYTES + 1, b' ');
                body = gzip(&body);
            }
            (status, body)
        })
        .await;
        let (report, written) = replay(log("rfc", &server.url), (0, 99), &quick()).await;
        assert_eq!(written, Vec::from_iter(0..100));
        assert_eq!(report.unwrap().fetch_failures, 0);
        assert_eq!(server.asked("/ct/v1/get-entries?start=0&end=49"), 1);
    }

    #[tokio::test]
    async fn pages_grow_back_after_the_log_was_slow() {
        let der = cert();
        let too_big = gzip(&vec![b' '; MAX_BODY_BYTES + 1]);
        let fake = FakeLog::start(move |path, _| match path {
            "/ct/v1/get-sth" => sth(3_000),
            "/ct/v1/get-entries?start=0&end=99" | "/ct/v1/get-entries?start=0&end=49" => {
                (200, too_big.clone())
            }
            _ => entries(path, &der, 3_000),
        })
        .await;
        let (report, indexes) = replay(log("Fake", &fake.url), (0, 2_999), &quick()).await;
        assert!(report.unwrap().missing.is_empty());
        assert_eq!(indexes, (0..3_000).collect::<Vec<_>>());
        let requests = fake.requests.lock().len();
        assert!(requests < 60, "{requests} requests");
    }

    #[tokio::test]
    async fn one_empty_answer_does_not_end_the_job() {
        let der = cert();
        let fake = FakeLog::start(move |path, before| match path {
            "/ct/v1/get-sth" => sth(300),
            "/ct/v1/get-entries?start=100&end=199" if before == 0 => entries(path, &der, 0),
            _ => entries(path, &der, 300),
        })
        .await;
        let (report, indexes) = replay(log("Fake", &fake.url), (0, 299), &quick()).await;
        assert!(report.unwrap().missing.is_empty());
        assert_eq!(indexes.len(), 300);
    }

    /// Nothing tells how far such a log goes, so the range could be endless.
    #[tokio::test]
    async fn a_log_that_never_answers_is_given_up_on() {
        let fake = FakeLog::start(|_, _| (503, Vec::new())).await;
        for log in [log("Fake", &fake.url), static_log(&fake.url)] {
            let (report, indexes) = replay(log, (300, u64::MAX - 1), &quick()).await;
            assert_eq!(report.unwrap().missing, [(300, u64::MAX - 1)]);
            assert!(indexes.is_empty());
        }
    }

    /// A reader that keeps the pipe open without reading must not make the
    /// job deaf to a signal.
    #[tokio::test(start_paused = true)]
    async fn a_stopped_job_does_not_wait_for_a_reader_that_is_stuck() {
        let (writer, _reader) = tokio::io::duplex(16);
        let mut out: Box<dyn AsyncWrite> = Box::new(BufWriter::with_capacity(1, writer));
        let cancel = CancellationToken::new();
        cancel.cancel();
        let write = unless_stuck(&cancel, out.write_line(&[b'x'; 64]));
        let write = tokio::time::timeout(Duration::from_secs(60), write);
        assert!(write.await.expect("still waiting").is_err());
    }

    fn checkpoint(origin: &str, size: u64) -> Reply {
        let note = format!("{origin}\n{size}\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n");
        (200, note.into_bytes())
    }

    /// 700 entries leave 188 in the last tile, which has an address of its own
    /// until it fills up.
    #[tokio::test]
    async fn the_last_partial_tile_is_read() {
        for (filled_up, addressed_as) in [(false, "/tile/data/002.p/188"), (true, "/tile/data/002")]
        {
            let der = cert();
            let server = FakeLog::start(move |path, _| match path {
                "/checkpoint" => checkpoint("log.example/a", 700),
                "/tile/data/000" | "/tile/data/001" => tile(&der, 256),
                "/tile/data/002.p/188" if !filled_up => tile(&der, 188),
                "/tile/data/002" if filled_up => tile(&der, 256),
                _ => (404, vec![]),
            })
            .await;
            let mut log = static_log(&server.url);
            log.log_origin = Some("log.example/a".into());
            let (report, written) = replay(log, (0, 699), &quick()).await;
            assert_eq!(written, Vec::from_iter(0..700));
            assert_eq!(report.unwrap().missing, []);
            assert_eq!(server.asked(addressed_as), 1);
        }
    }

    #[tokio::test]
    async fn entries_the_log_does_not_have_yet_are_missing_and_not_asked_for() {
        let der = cert();
        let server = FakeLog::start(move |path, _| match path {
            "/ct/v1/get-sth" => sth(150),
            _ if path.contains("&end=149") => entries(path, &der, 150),
            _ => (400, vec![]),
        })
        .await;
        for (range, expected) in [((120, 399), 120..150), ((150, 399), 0..0)] {
            let (report, written) = replay(log("rfc", &server.url), range, &quick()).await;
            assert_eq!(written, Vec::from_iter(expected));
            assert_eq!(report.unwrap().missing, [(150, 399)]);
        }
        assert_eq!(server.requests.lock().len(), 3);
    }

    /// Such a log publishes no checkpoint and no partial tiles.
    #[tokio::test]
    async fn a_get_sth_log_is_read_up_to_its_last_full_tile() {
        let der = cert();
        let server = FakeLog::start(move |path, _| match path {
            "/ct/v1/get-sth" => sth(700),
            "/tile/data/000" | "/tile/data/001" => tile(&der, 256),
            _ => (404, vec![]),
        })
        .await;
        let mut log = static_log(&server.url);
        log.tree_size_source = TreeSizeSource::GetSth;
        let (report, written) = replay(log, (300, 999), &quick()).await;
        assert_eq!(written, Vec::from_iter(300..512));
        assert_eq!(report.unwrap().missing, [(512, 999)]);
        let requests = server.requests.lock();
        assert!(
            !requests
                .iter()
                .any(|p| p.contains(".p/") || p.ends_with("/003"))
        );
    }

    #[tokio::test]
    async fn a_short_tile_is_missing() {
        let der = cert();
        let server = FakeLog::start(move |path, _| match path {
            "/tile/data/001" => tile(&der, 40),
            "/checkpoint" => (404, vec![]),
            _ => tile(&der, 256),
        })
        .await;
        let (report, written) = replay(static_log(&server.url), (10, 767), &quick()).await;
        assert_eq!(written, Vec::from_iter((10..256).chain(512..768)));
        assert_eq!(report.unwrap().missing, [(256, 511)]);
    }

    /// The log fails the request that is under way when the job is stopped, and
    /// the wait before the next attempt would be a minute.
    #[tokio::test]
    async fn a_stopped_job_reports_the_rest_as_missing() {
        let config = CtLogConfig {
            retry_initial_delay_ms: 60_000,
            retry_max_delay_ms: 60_000,
            ..quick()
        };
        for tiled in [false, true] {
            let cancel = CancellationToken::new();
            let (der, stop) = (cert(), cancel.clone());
            let server = FakeLog::start(move |path, _| match path {
                "/checkpoint" | "/ct/v1/get-sth" if !tiled => sth(1000),
                "/checkpoint" => checkpoint("log.example/a", 1000),
                "/tile/data/001" | "/ct/v1/get-entries?start=256&end=355" => {
                    stop.cancel();
                    (503, vec![])
                }
                _ if tiled => tile(&der, 256),
                _ => entries(path, &der, 1000),
            })
            .await;
            let (log, start) = if tiled {
                let mut log = static_log(&server.url);
                log.log_origin = Some("log.example/a".into());
                (log, 0)
            } else {
                (log("rfc", &server.url), 156)
            };
            let job = replay_until(log, (start, 999), &config, &cancel);
            let job = tokio::time::timeout(Duration::from_secs(10), job).await;
            let (report, written) = job.expect("still running");
            assert_eq!(written, Vec::from_iter(start..256), "tiled: {tiled}");
            assert_eq!(report.unwrap().missing, [(256, 999)]);
        }
    }
}
