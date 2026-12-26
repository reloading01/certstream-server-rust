use serde::Deserialize;
use serde_yaml::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::str::FromStr;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

/// Applies `CERTSTREAM_*` variables over the YAML values and collects what was
/// wrong with either.
struct EnvOverrides {
    vars: BTreeMap<String, String>,
    read: BTreeSet<&'static str>,
    errors: Vec<ConfigValidationError>,
    warnings: Vec<ConfigValidationError>,
}

/// Lists with a default, documented as emptied by a blank variable.
const BLANK_EMPTIES: [&str; 2] = [
    "CERTSTREAM_CT_LOG_FORCE_HTTP1_OPERATORS",
    "CERTSTREAM_CT_LOG_OPERATOR_RATE_LIMITS",
];

impl EnvOverrides {
    fn from_process() -> Self {
        Self::new(env::vars_os().map(|(name, value)| {
            (
                name.to_string_lossy().into_owned(),
                value.to_string_lossy().into_owned(),
            )
        }))
    }

    fn new(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            vars: vars
                .into_iter()
                // An undefined `${VAR}` in a compose file arrives blank.
                .filter(|(name, value)| {
                    name.starts_with("CERTSTREAM_")
                        && (!value.trim().is_empty() || BLANK_EMPTIES.contains(&name.as_str()))
                })
                .map(|(name, value)| (name, value.trim().to_string()))
                .collect(),
            read: BTreeSet::new(),
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn text(&mut self, name: &'static str) -> Option<String> {
        self.read.insert(name);
        self.vars.get(name).cloned()
    }

    fn set_with<T>(
        &mut self,
        field: &mut T,
        name: &'static str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) {
        let Some(raw) = self.text(name) else { return };
        match parse(&raw) {
            Some(value) => *field = value,
            None => self.errors.push(ConfigValidationError {
                field: name.to_string(),
                message: format!("`{raw}` is not a valid value"),
            }),
        }
    }

    fn set<T: FromStr>(&mut self, field: &mut T, name: &'static str) {
        self.set_with(field, name, |v| v.parse().ok());
    }

    fn set_some<T: FromStr>(&mut self, field: &mut Option<T>, name: &'static str) {
        self.set_with(field, name, |v| v.parse().ok().map(Some));
    }

    fn set_flag(&mut self, field: &mut bool, name: &'static str) {
        self.set_with(field, name, |v| match v.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        });
    }

    fn set_list(&mut self, field: &mut Vec<String>, name: &'static str) {
        self.set_with(field, name, |v| Some(parse_operator_list(v)));
    }

    fn warn(&mut self, field: &str, message: &str) {
        self.warnings.push(ConfigValidationError {
            field: field.to_string(),
            message: message.to_string(),
        });
    }

    fn set_access(
        &mut self,
        connection_limit: &mut ConnectionLimitConfig,
        rate_limit: &mut RateLimitConfig,
        auth: &mut AuthConfig,
    ) {
        self.set_flag(
            &mut connection_limit.enabled,
            "CERTSTREAM_CONNECTION_LIMIT_ENABLED",
        );
        self.set(
            &mut connection_limit.max_connections,
            "CERTSTREAM_CONNECTION_LIMIT_MAX_CONNECTIONS",
        );
        self.set_some(
            &mut connection_limit.per_ip_limit,
            "CERTSTREAM_CONNECTION_LIMIT_PER_IP_LIMIT",
        );
        self.set_flag(&mut rate_limit.enabled, "CERTSTREAM_RATE_LIMIT_ENABLED");
        self.set_flag(&mut auth.enabled, "CERTSTREAM_AUTH_ENABLED");
        self.set_list(&mut auth.tokens, "CERTSTREAM_AUTH_TOKENS");
        self.set(&mut auth.header_name, "CERTSTREAM_AUTH_HEADER_NAME");
        // Compose list syntax and `--env-file` pass quotes through.
        auth.tokens
            .retain(|token| !token.trim().trim_matches(['"', '\'']).is_empty());
    }

    /// Call after every setting has been read.
    fn warn_unknown(&mut self) {
        let unknown: Vec<String> = self
            .vars
            .keys()
            .filter(|name| !self.read.contains(name.as_str()))
            .cloned()
            .collect();
        for name in unknown {
            self.warn(&name, "unknown variable, ignored");
        }
    }
}

/// Finishes sections read by a hot reload the way startup does: environment
/// first, then validation. Returns what makes them unusable.
pub fn resolve_access(
    connection_limit: &mut ConnectionLimitConfig,
    rate_limit: &mut RateLimitConfig,
    auth: &mut AuthConfig,
) -> Vec<ConfigValidationError> {
    let mut env = EnvOverrides::from_process();
    env.set_access(connection_limit, rate_limit, auth);
    env.errors
        .extend(check_access(connection_limit, rate_limit, auth));
    env.errors
}

fn check_access(
    connection_limit: &ConnectionLimitConfig,
    rate_limit: &RateLimitConfig,
    auth: &AuthConfig,
) -> Vec<ConfigValidationError> {
    let mut errors = Vec::new();
    if auth.enabled && auth.tokens.is_empty() {
        errors.push(ConfigValidationError {
            field: "auth.tokens".to_string(),
            message: "Auth is enabled but no token is set, so every request would be refused"
                .to_string(),
        });
    }

    if auth.enabled && axum::http::HeaderName::try_from(&auth.header_name).is_err() {
        errors.push(ConfigValidationError {
            field: "auth.header_name".to_string(),
            message: format!("`{}` is not a valid HTTP header name", auth.header_name),
        });
    }

    if connection_limit.enabled && connection_limit.max_connections == 0 {
        errors.push(ConfigValidationError {
            field: "connection_limit.max_connections".to_string(),
            message: "Max connections must be greater than 0 when enabled".to_string(),
        });
    }

    if rate_limit.enabled {
        if rate_limit.refill_rate.is_nan() || rate_limit.refill_rate <= 0.0 {
            errors.push(ConfigValidationError {
                field: "rate_limit.refill_rate".to_string(),
                message: "Refill rate must be positive".to_string(),
            });
        }
        for (field, value) in [
            ("rate_limit.max_tokens", rate_limit.max_tokens),
            ("rate_limit.burst", rate_limit.burst),
        ] {
            if value.is_nan() {
                errors.push(ConfigValidationError {
                    field: field.to_string(),
                    message: "Must be a number".to_string(),
                });
            }
        }
    }
    errors
}

/// A word the filter does not know as a level is taken for a module name, so a
/// misspelled level parses and then hides every line.
fn is_log_filter(filter: &str) -> bool {
    let bare: Vec<&str> = filter
        .split(',')
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.contains(['=', '[']))
        .collect();
    let known =
        |d: &&str| d.parse::<LevelFilter>().is_ok() || d.starts_with("certstream_server_rust");
    EnvFilter::try_new(filter).is_ok() && (bare.is_empty() || bare.iter().any(known))
}

fn parse_host(raw: &str) -> Option<IpAddr> {
    if raw.eq_ignore_ascii_case("localhost") {
        return Some(Ipv4Addr::LOCALHOST.into());
    }
    raw.parse().ok()
}

/// The YAML keys `T` accepts, aliases included, as its derived `Deserialize`
/// declares them.
fn known_keys<'de, T: Deserialize<'de>>() -> &'static [&'static str] {
    struct KeyProbe<'a>(&'a mut &'static [&'static str]);

    impl<'de> serde::Deserializer<'de> for KeyProbe<'_> {
        type Error = serde::de::value::Error;

        fn deserialize_struct<V: serde::de::Visitor<'de>>(
            self,
            _name: &'static str,
            fields: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = fields;
            self.deserialize_any(visitor)
        }

        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            _visitor: V,
        ) -> Result<V::Value, Self::Error> {
            Err(serde::de::Error::custom("only the field names are wanted"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes
            byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }

    let mut keys: &'static [&'static str] = &[];
    let _ = T::deserialize(KeyProbe(&mut keys));
    keys
}

type KnownKeys = fn() -> &'static [&'static str];

const SECTIONS: [(&str, KnownKeys); 10] = [
    ("protocols", known_keys::<ProtocolConfig>),
    ("ct_log", known_keys::<CtLogConfig>),
    ("connection_limit", known_keys::<ConnectionLimitConfig>),
    ("rate_limit", known_keys::<RateLimitConfig>),
    ("api", known_keys::<ApiConfig>),
    ("auth", known_keys::<AuthConfig>),
    ("hot_reload", known_keys::<HotReloadConfig>),
    ("nats", known_keys::<NatsConfig>),
    ("streams", known_keys::<StreamConfig>),
    ("dedup", known_keys::<DedupConfig>),
];

/// Paths of the keys in a config file that no setting reads.
pub fn unknown_yaml_keys(content: &str) -> Vec<String> {
    fn check(section: &Value, path: &str, known: &[&str], unknown: &mut Vec<String>) {
        for key in section.as_mapping().into_iter().flat_map(|m| m.keys()) {
            let name = key.as_str().unwrap_or("(not a string)");
            if !known.contains(&name) {
                unknown.push(format!("{path}{name}"));
            }
        }
    }

    let doc: Value = serde_yaml::from_str(content).unwrap_or_default();
    let mut unknown = Vec::new();
    check(&doc, "", known_keys::<YamlConfig>(), &mut unknown);
    for (section, known) in SECTIONS {
        if let Some(value) = doc.get(section) {
            check(value, &format!("{section}."), known(), &mut unknown);
        }
    }
    for (list, known) in [
        ("custom_logs", known_keys::<CustomCtLog>()),
        ("static_logs", known_keys::<StaticCtLog>()),
    ] {
        let logs = doc.get(list).and_then(Value::as_sequence);
        for (i, log) in logs.into_iter().flatten().enumerate() {
            check(log, &format!("{list}[{i}]."), known, &mut unknown);
        }
    }
    unknown
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustomCtLog {
    pub name: String,
    pub url: String,
    /// Optional operator-declared base64-encoded CT log ID for runtime
    /// identity, metrics, and duplicate-log detection.
    #[serde(default)]
    pub expected_log_id: Option<String>,
    /// Optional per-log overrides; absent entries inherit the global CT log
    /// batch size and poll interval.
    #[serde(default)]
    pub batch_size: Option<u64>,
    #[serde(default)]
    pub poll_interval_ms: Option<u64>,
}

/// Where a static-CT watcher reads the tree head from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeSizeSource {
    /// The signed `/checkpoint` endpoint, as static-ct-api specifies.
    #[default]
    Checkpoint,
    /// RFC 6962 `/ct/v1/get-sth`. For logs that serve tile data but answer
    /// `/checkpoint` with a 404: TrustAsia's log2026a, log2026b and hetu2027
    /// do this, and their `get-entries` is slow enough (25-31s for 256 entries
    /// against under a second from a warm tile) that reading tiles is worth
    /// giving up the checkpoint for.
    ///
    /// Nothing about such a log is cryptographically verifiable on our side:
    /// there is no signed head to check the tiles against. Only use this for
    /// logs whose operator has said they serve tiles deliberately.
    GetSth,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StaticCtLog {
    pub name: String,
    pub url: String,
    /// Override the expected checkpoint origin for logs where the fetch URL (e.g. `mon.*`)
    /// differs from the origin embedded in the checkpoint (e.g. `log.*`).
    /// When absent, the origin is derived from the URL by stripping the scheme and trailing slash.
    #[serde(default)]
    pub log_origin: Option<String>,
    /// Optional expected base64-encoded CT log ID for override validation.
    #[serde(default)]
    pub expected_log_id: Option<String>,
    /// Optional base64-encoded SubjectPublicKeyInfo (DER) of the log's public
    /// key, used to verify checkpoint signatures. When absent, checkpoints from
    /// this log cannot be cryptographically verified (treated as unverifiable).
    #[serde(default)]
    pub key: Option<String>,
    /// Optional per-log overrides; absent entries inherit the global CT log
    /// batch size and poll interval.
    #[serde(default)]
    pub batch_size: Option<u64>,
    #[serde(default)]
    pub poll_interval_ms: Option<u64>,
    /// Where to read the tree head from. Defaults to the signed checkpoint.
    #[serde(default)]
    pub tree_size_source: TreeSizeSource,
    /// Operator this log belongs to. Rate limits are keyed by operator name,
    /// so getting this right is what keeps several logs from one operator in
    /// the same bucket (and out of everyone else's). When omitted, an entry
    /// that replaces a discovered log inherits that log's operator; otherwise
    /// it falls back to a generic name.
    #[serde(default)]
    pub operator: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProtocolConfig {
    #[serde(default = "default_true")]
    pub websocket: bool,
    #[serde(default)]
    pub sse: bool,
    #[serde(default = "default_true")]
    pub metrics: bool,
    #[serde(default = "default_true")]
    pub health: bool,
    #[serde(default = "default_true")]
    pub example_json: bool,
    #[serde(default)]
    pub api: bool,
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        Self {
            websocket: true,
            sse: false,
            metrics: true,
            health: true,
            example_json: true,
            api: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CtLogConfig {
    /// Static-CT checkpoint signature verification policy. `warn` (default)
    /// verifies the log signature and logs/counts failures but always accepts
    /// the checkpoint; `enforce` additionally rejects checkpoints whose
    /// signature is present but fails verification. Checkpoints that cannot be
    /// verified at all (no usable P-256 key) are accepted in both modes.
    /// Override with `CERTSTREAM_STATIC_CT_CHECKPOINT_SIGNATURE`.
    #[serde(default)]
    pub checkpoint_signature_mode: CheckpointSignatureMode,
    #[serde(default = "default_retry_max_attempts")]
    pub retry_max_attempts: u32,
    #[serde(default = "default_retry_initial_delay_ms")]
    pub retry_initial_delay_ms: u64,
    #[serde(default = "default_retry_max_delay_ms")]
    pub retry_max_delay_ms: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_health_check_interval_secs")]
    pub health_check_interval_secs: u64,
    #[serde(default = "default_state_file")]
    pub state_file: Option<String>,
    /// What to do when `state_file` exists but cannot be read or parsed.
    /// `fresh` (default) warns and restarts every watcher from the log head;
    /// `fail` refuses to start, so an operator who cares about continuity is
    /// told the saved position is gone instead of silently re-reading from
    /// the head. A missing state file is a first run, not a corrupt one, and
    /// starts fresh under both settings.
    /// Override with `CERTSTREAM_CT_LOG_STATE_RECOVERY`.
    #[serde(default)]
    pub state_recovery: StateRecovery,
    #[serde(default = "default_batch_size")]
    pub batch_size: u64,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Number of get-entries windows / tiles fetched concurrently per watcher
    /// during catch-up. The per-operator token bucket allows a burst of this
    /// size, so the long-run request rate still honours the operator rate
    /// limit — concurrency only pipelines the latency. 1 = sequential.
    #[serde(default = "default_fetch_concurrency")]
    pub fetch_concurrency: u32,
    /// Seconds a caught-up static-CT watcher waits before fetching the newest
    /// partial tile, hoping it fills first: a full tile is fetched once and
    /// cacheable, while each width of a partial tile is a new uncached URL. The
    /// last 0-255 entries are delivered up to this long (plus one idle poll)
    /// later. `0` fetches partial tiles at once.
    /// Override with `CERTSTREAM_CT_LOG_PARTIAL_TILE_WAIT_SECS`.
    #[serde(default = "default_partial_tile_wait_secs")]
    pub partial_tile_wait_secs: u64,
    /// Bound on how far a watcher may stay behind its log's head, in entries.
    /// A watcher further behind at a head refresh skips ahead to near the head
    /// instead of reading the gap, and the skipped entries are counted in
    /// `certstream_ct_log_skipped_entries_total`. `0` never skips; otherwise at
    /// least 10,000.
    /// Override with `CERTSTREAM_CT_LOG_MAX_CATCHUP_LAG_ENTRIES`.
    #[serde(default)]
    pub max_catchup_lag_entries: u64,
    /// The same bound in seconds: the age of the newest entry the watcher has
    /// read. It includes the age of the log's tree head (a minute or two for
    /// most RFC 6962 logs), so the minimum is 300. `0` never skips.
    /// Override with `CERTSTREAM_CT_LOG_MAX_CATCHUP_LAG_SECS`.
    #[serde(default)]
    pub max_catchup_lag_secs: u64,
    /// Number of leaves a fresh static-CT watcher starts behind the current checkpoint head.
    /// The default preserves the existing head-256 behavior while making the overlap tunable.
    #[serde(default = "default_start_overlap_leaves")]
    pub start_overlap_leaves: u64,
    /// How often the CT log list is re-fetched while the server runs, so a
    /// log added to the catalog is picked up without a restart. `0` disables
    /// refresh entirely, leaving discovery to happen once at boot.
    /// Override with `CERTSTREAM_CT_LOG_REFRESH_INTERVAL_SECS`.
    #[serde(default = "default_log_refresh_interval_secs")]
    pub log_refresh_interval_secs: u64,
    /// What a refresh does with a running watcher whose log the catalog no
    /// longer lists. Never applies to logs from `custom_logs` / `static_logs`:
    /// those come from this server's own config, so a catalog that stops
    /// listing them says nothing about them.
    /// Override with `CERTSTREAM_CT_LOG_REMOVED_POLICY`.
    #[serde(default)]
    pub removed_log_policy: RemovedLogPolicy,
    /// Merkle verification against a static-CT log's own hash tiles. The
    /// checkpoint signature says the log signed *some* tree; these say
    /// whether that tree contains what was just read, and whether it extends
    /// the tree seen a moment ago. Extra fetches and CPU, so opt-in.
    /// Override with `CERTSTREAM_STATIC_CT_MERKLE_VERIFICATION`.
    #[serde(default)]
    pub merkle_verification: MerkleVerification,
    /// Read names from a static-CT log's optional names-tiles extension
    /// instead of parsing its data tiles. Far cheaper for a
    /// domains-only deployment, and unauthenticated — see [`NamesTiles`].
    /// Override with `CERTSTREAM_STATIC_CT_NAMES_TILES`.
    #[serde(default)]
    pub names_tiles: NamesTiles,
    /// Master switch for the legacy RFC 6962 watcher pool. When `false`, the
    /// Google v3 log list (and any `custom_logs`) are skipped at startup.
    /// Override with `CERTSTREAM_RFC6962_ENABLED`.
    #[serde(default = "default_true")]
    pub rfc6962_enabled: bool,
    /// Master switch for the static-CT (Sunlight / static-ct-api) watchers.
    /// When `false`, both `static_logs` and any tiled logs discovered via the
    /// log list are skipped at startup.
    /// Override with `CERTSTREAM_STATIC_CT_ENABLED`.
    #[serde(default = "default_true")]
    pub static_ct_enabled: bool,
    /// Per-operator outbound rate-limit floor in milliseconds for any operator
    /// not listed in `operator_rate_limits`.
    #[serde(default = "default_operator_rate_limit_ms")]
    pub default_operator_rate_limit_ms: u64,
    /// Per-operator overrides. Keys are canonicalized at use, so a YAML key like
    /// "digicert" matches the catalog-emitted operator regardless of case,
    /// whitespace, or punctuation. Empty map means every operator uses the default.
    /// The default holds Cloudflare to 125 ms: it blocks an IP for a minute
    /// after 100 requests in 10 seconds.
    #[serde(default = "default_operator_rate_limits")]
    pub operator_rate_limits: std::collections::HashMap<String, u64>,
    /// HTTP User-Agent for outbound requests. Some CT log operators (e.g.
    /// Geomys) apply a more generous rate limit tier to clients that include
    /// a contact email. Unset or blank falls back to the compiled-in
    /// `certstream-server-rust/{VERSION} (+https://github.com/reloading01/certstream-server-rust)`; read this through
    /// [`CtLogConfig::user_agent_override`] rather than directly.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Operators whose watchers fetch over a dedicated HTTP/1.1-only client.
    /// DigiCert throttles per TCP connection rather than per IP; under HTTP/2
    /// reqwest multiplexes every request for a host onto one connection, so
    /// that per-connection quota becomes a whole-process quota. Microsec resets
    /// HTTP/2 streams under concurrent tile fetches. HTTP/1.1 spreads the same
    /// request rate — still capped by the per-operator limiter — over one
    /// connection per in-flight fetch. Names are canonicalized with the same
    /// rules as `operator_rate_limits`.
    #[serde(default = "default_force_http1_operators")]
    pub force_http1_operators: Vec<String>,
    /// Operators whose catalog logs are never monitored. Names are
    /// canonicalized like `operator_rate_limits` keys. Logs configured by hand
    /// in `static_logs` or `custom_logs` are not affected.
    #[serde(default)]
    pub excluded_operators: Vec<String>,
    /// Individual catalog logs that are never monitored, by monitoring URL as
    /// `/api/logs` shows it. Excluded logs are not contacted at all.
    #[serde(default)]
    pub excluded_logs: Vec<String>,
    /// Per-catalog-source runtime-authority overrides. Keys are the catalog
    /// registry source names (`google_v3_usable`, `google_v3_all`, `apple`).
    /// An override can only grant authority to a source that currently verifies;
    /// it cannot promote an unverified source. Unknown keys are ignored.
    #[serde(default)]
    pub catalog_authority_overrides: std::collections::HashMap<String, bool>,
}

/// Whether to collect names from a log's names-tiles extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NamesTiles {
    /// Always read data tiles. Default.
    #[default]
    Off,
    /// Read names tiles from logs that serve them, and data tiles from logs
    /// that do not.
    ///
    /// Names tiles are unauthenticated: the extension states they cannot be
    /// checked for inclusion in a signed tree head. Entries read this way are
    /// published as `dns_entries_unauthenticated` so a consumer can tell them
    /// apart, and this mode is only valid when `domains_only` is the sole
    /// enabled stream — there is no certificate to build the others from.
    Prefer,
}

impl std::str::FromStr for NamesTiles {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "prefer" => Ok(Self::Prefer),
            _ => Err(()),
        }
    }
}

/// How much of a static-CT log's tree to verify while reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MerkleVerification {
    /// Trust the checkpoint signature and read. Default, and what every
    /// release before 1.6 did.
    #[default]
    Off,
    /// Prove each new checkpoint extends the previous one. A handful of extra
    /// hash-tile fetches per checkpoint; catches a log that rewrites history.
    Consistency,
    /// Consistency, plus proof that every ingested entry is in the signed
    /// tree. Costs hash-tile fetches and hashing proportional to ingest.
    Full,
}

impl MerkleVerification {
    pub fn checks_consistency(self) -> bool {
        matches!(self, Self::Consistency | Self::Full)
    }

    pub fn checks_inclusion(self) -> bool {
        matches!(self, Self::Full)
    }
}

impl std::str::FromStr for MerkleVerification {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "consistency" => Ok(Self::Consistency),
            "full" => Ok(Self::Full),
            _ => Err(()),
        }
    }
}

/// What a log-list refresh does with a watcher whose log was delisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemovedLogPolicy {
    /// Stop the watcher. Default: a delisted log is retired or rejected, and
    /// polling it spends operator request budget on a tree that no longer
    /// grows. The saved position is kept, so a log that reappears resumes
    /// where it stopped rather than replaying.
    #[default]
    Stop,
    /// Leave it running. For deployments that would rather keep reading a
    /// delisted log than trust the catalog's removal.
    Keep,
}

impl std::str::FromStr for RemovedLogPolicy {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stop" => Ok(Self::Stop),
            "keep" => Ok(Self::Keep),
            _ => Err(()),
        }
    }
}

/// What to do with a state file that exists but cannot be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StateRecovery {
    /// Warn and start from the log head. Default.
    #[default]
    Fresh,
    /// Refuse to start. For deployments where re-reading from the head is
    /// worse than not running.
    Fail,
}

impl std::str::FromStr for StateRecovery {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fresh" => Ok(Self::Fresh),
            "fail" => Ok(Self::Fail),
            _ => Err(()),
        }
    }
}

/// Verification policy for static-CT checkpoint signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckpointSignatureMode {
    /// Verify the log signature and log/count failures, but always accept the
    /// checkpoint (never blocks ingest). Default.
    #[default]
    Warn,
    /// Reject checkpoints whose signature is present but fails verification.
    /// Checkpoints that cannot be verified at all (no usable key) are still
    /// accepted — inability to verify is not proof of forgery.
    Enforce,
}

impl std::str::FromStr for CheckpointSignatureMode {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "warn" => Ok(Self::Warn),
            "enforce" => Ok(Self::Enforce),
            _ => Err(()),
        }
    }
}

impl CtLogConfig {
    /// The configured User-Agent with surrounding whitespace trimmed, or
    /// `None` when unset or blank. A blank value is treated as unset because
    /// `CERTSTREAM_USER_AGENT=` in a compose file or `.env` reads back as an
    /// empty string, and an empty `User-Agent:` header is exactly the opposite
    /// of what an operator setting this is asking for.
    pub fn user_agent_override(&self) -> Option<&str> {
        self.user_agent
            .as_deref()
            .map(str::trim)
            .filter(|ua| !ua.is_empty())
    }
}

impl Default for CtLogConfig {
    fn default() -> Self {
        Self {
            checkpoint_signature_mode: CheckpointSignatureMode::default(),
            retry_max_attempts: default_retry_max_attempts(),
            retry_initial_delay_ms: default_retry_initial_delay_ms(),
            retry_max_delay_ms: default_retry_max_delay_ms(),
            request_timeout_secs: default_request_timeout_secs(),
            healthy_threshold: default_healthy_threshold(),
            unhealthy_threshold: default_unhealthy_threshold(),
            health_check_interval_secs: default_health_check_interval_secs(),
            state_file: default_state_file(),
            state_recovery: StateRecovery::default(),
            merkle_verification: MerkleVerification::default(),
            names_tiles: NamesTiles::default(),
            log_refresh_interval_secs: default_log_refresh_interval_secs(),
            removed_log_policy: RemovedLogPolicy::default(),
            batch_size: default_batch_size(),
            poll_interval_ms: default_poll_interval_ms(),
            fetch_concurrency: default_fetch_concurrency(),
            partial_tile_wait_secs: default_partial_tile_wait_secs(),
            max_catchup_lag_entries: 0,
            max_catchup_lag_secs: 0,
            start_overlap_leaves: default_start_overlap_leaves(),
            rfc6962_enabled: true,
            static_ct_enabled: true,
            default_operator_rate_limit_ms: default_operator_rate_limit_ms(),
            operator_rate_limits: default_operator_rate_limits(),
            user_agent: None,
            force_http1_operators: default_force_http1_operators(),
            excluded_operators: Vec::new(),
            excluded_logs: Vec::new(),
            catalog_authority_overrides: std::collections::HashMap::new(),
        }
    }
}

pub const MAX_START_OVERLAP_LEAVES: u64 = 100_000;
pub const MAX_PARTIAL_TILE_WAIT_SECS: u64 = 600;
pub const MIN_CATCHUP_LAG_ENTRIES: u64 = 10_000;
pub const MIN_CATCHUP_LAG_SECS: u64 = 300;
/// An idle log is asked for its head this often at most; the head request does
/// not go through the operator rate limit.
const MIN_POLL_INTERVAL_MS: u64 = 100;

/// Split a comma-separated env value into operator names, dropping blanks so
/// `"digicert,"` and `"digicert, ,geomys"` behave like the obvious YAML list.
fn parse_operator_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse `"trustasia=10,digicert=40"` into operator floors in milliseconds.
/// `None` when an entry has no positive number.
fn parse_operator_rate_limits(raw: &str) -> Option<std::collections::HashMap<String, u64>> {
    parse_operator_list(raw)
        .iter()
        .map(|pair| {
            let (name, ms) = pair.split_once('=')?;
            let ms: u64 = ms.trim().parse().ok().filter(|ms| *ms > 0)?;
            Some((name.trim().to_string(), ms))
        })
        .collect()
}

fn default_operator_rate_limit_ms() -> u64 {
    25
}
pub fn default_operator_rate_limits() -> std::collections::HashMap<String, u64> {
    std::collections::HashMap::from([("cloudflare".to_string(), 125)])
}

fn default_retry_max_attempts() -> u32 {
    3
}
fn default_retry_initial_delay_ms() -> u64 {
    1000
}
fn default_retry_max_delay_ms() -> u64 {
    30000
}
fn default_request_timeout_secs() -> u64 {
    30
}
fn default_healthy_threshold() -> u32 {
    2
}
fn default_unhealthy_threshold() -> u32 {
    5
}
fn default_health_check_interval_secs() -> u64 {
    60
}
fn default_batch_size() -> u64 {
    // RFC 6962 servers clamp get-entries responses to their own maximum and
    // returning fewer entries than requested is spec-legal, so asking for
    // 1024 is safe everywhere; logs that allow it deliver 4× more entries
    // per (rate-limited) request than the old 256 default. The watcher
    // adapts its window to whatever the server actually returns.
    1024
}
fn default_poll_interval_ms() -> u64 {
    1000
}
fn default_fetch_concurrency() -> u32 {
    4
}
pub fn default_force_http1_operators() -> Vec<String> {
    vec!["digicert".to_string(), "microsec".to_string()]
}
fn default_partial_tile_wait_secs() -> u64 {
    60
}
fn default_start_overlap_leaves() -> u64 {
    256
}
fn default_log_refresh_interval_secs() -> u64 {
    // Log lists change on the scale of weeks. Hourly is frequent enough that
    // a new log is picked up the same day and rare enough that the catalog
    // fetch is nothing next to the ingest traffic.
    3600
}
fn default_state_file() -> Option<String> {
    Some("certstream_state.json".to_string())
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConnectionLimitConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    #[serde(default)]
    pub per_ip_limit: Option<u32>,
}

impl Default for ConnectionLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_connections: default_max_connections(),
            per_ip_limit: None,
        }
    }
}

fn default_max_connections() -> u32 {
    10000
}

/// Per-IP rate limit. Single tier — no premium/standard split. Auth and
/// rate-limit are independent concerns: auth gates *who* can talk to the
/// server, rate limit gates *how often* per source IP.
#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_tokens", alias = "free_max_tokens")]
    pub max_tokens: f64,
    #[serde(default = "default_refill_rate", alias = "free_refill_rate")]
    pub refill_rate: f64,
    #[serde(default = "default_burst", alias = "free_burst")]
    pub burst: f64,
    #[serde(default = "default_window_seconds")]
    pub window_seconds: u64,
    #[serde(default = "default_window_max_requests")]
    pub window_max_requests: u32,
    #[serde(default = "default_burst_window_seconds")]
    pub burst_window_seconds: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_tokens: default_max_tokens(),
            refill_rate: default_refill_rate(),
            burst: default_burst(),
            window_seconds: default_window_seconds(),
            window_max_requests: default_window_max_requests(),
            burst_window_seconds: default_burst_window_seconds(),
        }
    }
}

fn default_max_tokens() -> f64 {
    100.0
}
fn default_refill_rate() -> f64 {
    10.0
}
fn default_burst() -> f64 {
    20.0
}
fn default_window_seconds() -> u64 {
    60
}
fn default_window_max_requests() -> u32 {
    1000
}
fn default_burst_window_seconds() -> u64 {
    10
}

#[derive(Debug, Clone, Deserialize)]
pub struct DedupConfig {
    #[serde(default = "default_dedup_capacity")]
    pub capacity: usize,
    #[serde(default = "default_dedup_ttl_secs")]
    pub ttl_secs: u64,
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            capacity: default_dedup_capacity(),
            ttl_secs: default_dedup_ttl_secs(),
        }
    }
}

fn default_dedup_capacity() -> usize {
    // Reset from 1M (v1.4) to 200K in 1.5.0 after the memory audit.
    // See dedup.rs::DEFAULT_CAPACITY for the rationale; in short, the
    // 1M cap cost ~38 MiB of resident memory for a window that the
    // working set never needed.
    200_000
}
fn default_dedup_ttl_secs() -> u64 {
    900
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiConfig {
    #[serde(default = "default_cache_capacity")]
    pub cache_capacity: usize,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            cache_capacity: default_cache_capacity(),
        }
    }
}

fn default_cache_capacity() -> usize {
    // Dropped from 10K to 1K in 1.5.0. The /api/cert/{hash} endpoint is a
    // niche operator lookup, not a hot path — 10K cache entries at ~1.5 KB
    // each is ~15 MiB of memory mostly serving requests that never come.
    // Operators with heavier REST traffic can bump via `CERTSTREAM_API_*`
    // / YAML `api.cache_capacity`.
    1_000
}

/// Bearer-token auth. Single flat token list — no premium/standard tiering.
/// Rate limiting is enforced separately, per source IP, and does not look at
/// the bearer at all.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_tokens")]
    pub tokens: Vec<String>,
    #[serde(default = "default_header_name")]
    pub header_name: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tokens: Vec::new(),
            header_name: default_header_name(),
        }
    }
}

/// Skips `null` entries, which would otherwise read as the token "null", and
/// keeps the offending value, possibly a token, out of the error.
fn deserialize_tokens<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Option::<Vec<Option<String>>>::deserialize(d)
        .map(|tokens| tokens.into_iter().flatten().flatten().collect())
        .map_err(|_| serde::de::Error::custom("tokens must be a list of strings"))
}

fn default_header_name() -> String {
    "Authorization".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct StreamConfig {
    #[serde(default = "default_true")]
    pub full: bool,
    #[serde(default = "default_true")]
    pub lite: bool,
    #[serde(default = "default_true")]
    pub domains_only: bool,
    /// Version 2 of the wire format: the same certificate with an explicit
    /// source address (`log_id` + entry index), entry type, observation time,
    /// and what was actually verified. Off by default — it is a fourth
    /// serialization of every certificate, and a deployment that nobody
    /// consumes it from should not pay for it.
    #[serde(default)]
    pub v2: bool,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            full: true,
            lite: true,
            domains_only: true,
            v2: false,
        }
    }
}

/// What to do while the broker does not answer. A record the server refuses,
/// because the stream is full, is given up on in either mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NatsOnFull {
    /// Retry until it does. The saved position stays behind the record, and
    /// once the queue is full, ingest and the live stream wait too.
    #[default]
    Block,
    /// Give up on the record and keep reading. For a deployment that would
    /// rather have a live stream with holes than a stalled one.
    Drop,
}

impl std::str::FromStr for NatsOnFull {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(Self::Block),
            "drop" => Ok(Self::Drop),
            _ => Err(()),
        }
    }
}

/// When the server deletes a stored record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NatsRetention {
    /// Never, so the stream fills up to `max_bytes`.
    #[default]
    Limits,
    /// Once every consumer has acknowledged it. A record published while the
    /// stream has no consumer is not kept at all.
    Interest,
}

impl std::str::FromStr for NatsRetention {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "limits" => Ok(Self::Limits),
            "interest" => Ok(Self::Interest),
            _ => Err(()),
        }
    }
}

/// Optional durable output to NATS JetStream.
#[derive(Debug, Clone, Deserialize)]
pub struct NatsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_nats_url")]
    pub url: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_nats_stream")]
    pub stream: String,
    /// Records are published to `<prefix>.<operator>.<log>`, so a consumer can
    /// subscribe to one operator or one log instead of the whole feed.
    #[serde(default = "default_nats_subject_prefix")]
    pub subject_prefix: String,
    /// Stream size cap. Reaching it rejects publishes rather than deleting the
    /// oldest records — see [`NatsOnFull`].
    #[serde(default = "default_nats_max_bytes")]
    pub max_bytes: i64,
    /// Only used when the stream is created; one that exists keeps its own.
    #[serde(default)]
    pub retention: NatsRetention,
    /// How long the server remembers a `Nats-Msg-Id`. A restart that re-reads
    /// entries republishes them with the same id; inside this window the
    /// server recognises them and stores one copy. Set it wider than the
    /// longest restart you expect to survive without duplicates.
    #[serde(default = "default_nats_duplicate_window_secs")]
    pub duplicate_window_secs: u64,
    #[serde(default = "default_nats_publish_timeout_secs")]
    pub publish_timeout_secs: u64,
    /// Records queued between the watchers and the publisher. Deep enough to
    /// absorb a slow ack, shallow enough that back-pressure reaches ingest
    /// before memory does.
    #[serde(default = "default_nats_queue_depth")]
    pub queue_depth: usize,
    #[serde(default)]
    pub on_full: NatsOnFull,
}

impl Default for NatsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: default_nats_url(),
            username: None,
            password: None,
            stream: default_nats_stream(),
            subject_prefix: default_nats_subject_prefix(),
            max_bytes: default_nats_max_bytes(),
            retention: NatsRetention::default(),
            duplicate_window_secs: default_nats_duplicate_window_secs(),
            publish_timeout_secs: default_nats_publish_timeout_secs(),
            queue_depth: default_nats_queue_depth(),
            on_full: NatsOnFull::default(),
        }
    }
}

fn default_nats_url() -> String {
    "nats://127.0.0.1:4222".to_string()
}
fn default_nats_stream() -> String {
    "CERTSTREAM".to_string()
}
fn default_nats_subject_prefix() -> String {
    "certstream".to_string()
}
fn default_nats_max_bytes() -> i64 {
    // 8 GiB. Explicit rather than unlimited: "unlimited" means the disk
    // decides what happens when the stream fills, and it decides badly.
    8 * 1024 * 1024 * 1024
}
fn default_nats_duplicate_window_secs() -> u64 {
    // Wider than JetStream's 2-minute default: a restart that re-reads a
    // batch should still be deduplicated after a slow redeploy.
    900
}
fn default_nats_publish_timeout_secs() -> u64 {
    30
}
fn default_nats_queue_depth() -> usize {
    10_000
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HotReloadConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub watch_path: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone)]
pub struct Config {
    pub host: IpAddr,
    pub port: u16,
    pub log_level: String,
    pub buffer_size: usize,
    /// Seconds of lite payloads kept for `/?since=` replay, 64 MiB at most; 0
    /// turns it off.
    pub resume_seconds: u64,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub custom_logs: Vec<CustomCtLog>,
    pub static_logs: Vec<StaticCtLog>,
    pub protocols: ProtocolConfig,
    pub ct_log: CtLogConfig,
    pub connection_limit: ConnectionLimitConfig,
    /// Proxies, as IP addresses or CIDR ranges, whose `X-Forwarded-For` and
    /// `X-Real-IP` headers are believed when working out a client's address.
    /// Empty means the TCP peer is always the client.
    pub trusted_proxies: Vec<String>,
    pub rate_limit: RateLimitConfig,
    pub api: ApiConfig,
    pub auth: AuthConfig,
    pub hot_reload: HotReloadConfig,
    pub nats: NatsConfig,
    pub streams: StreamConfig,
    pub dedup: DedupConfig,
    pub config_path: Option<String>,
    /// What was wrong with the sources this was loaded from; `validate`
    /// reports the errors.
    pub load_errors: Vec<ConfigValidationError>,
    pub load_warnings: Vec<ConfigValidationError>,
}

#[derive(Debug, Deserialize, Default)]
struct YamlConfig {
    host: Option<String>,
    port: Option<u16>,
    log_level: Option<String>,
    buffer_size: Option<usize>,
    resume_seconds: Option<u64>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    #[serde(default)]
    custom_logs: Vec<CustomCtLog>,
    #[serde(default)]
    static_logs: Vec<StaticCtLog>,
    #[serde(default)]
    protocols: Option<ProtocolConfig>,
    #[serde(default)]
    ct_log: Option<CtLogConfig>,
    #[serde(default)]
    connection_limit: Option<ConnectionLimitConfig>,
    #[serde(default)]
    trusted_proxies: Vec<String>,
    #[serde(default)]
    rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    api: Option<ApiConfig>,
    #[serde(default)]
    auth: Option<AuthConfig>,
    #[serde(default)]
    hot_reload: Option<HotReloadConfig>,
    nats: Option<NatsConfig>,
    #[serde(default)]
    streams: Option<StreamConfig>,
    #[serde(default)]
    dedup: Option<DedupConfig>,
}

#[derive(Debug, Clone)]
pub struct ConfigValidationError {
    pub field: String,
    pub message: String,
}

impl Config {
    pub fn load() -> Self {
        Self::load_from(EnvOverrides::from_process())
    }

    /// Reads `yaml` with nothing in the environment.
    #[cfg(test)]
    pub fn from_yaml(yaml: &str) -> Self {
        Self::resolve(
            serde_yaml::from_str(yaml).unwrap(),
            None,
            EnvOverrides::new([]),
        )
    }

    fn load_from(mut env: EnvOverrides) -> Self {
        let (yaml_config, config_path) = Self::load_yaml(&mut env);
        Self::resolve(yaml_config, config_path, env)
    }

    fn resolve(
        yaml_config: YamlConfig,
        config_path: Option<String>,
        mut env: EnvOverrides,
    ) -> Self {
        let mut host = Ipv4Addr::UNSPECIFIED.into();
        if let Some(raw) = yaml_config.host.filter(|raw| !raw.trim().is_empty()) {
            match parse_host(&raw) {
                Some(parsed) => host = parsed,
                None => env.errors.push(ConfigValidationError {
                    field: "host".to_string(),
                    message: format!("`{raw}` is not an IP address"),
                }),
            }
        }
        env.set_with(&mut host, "CERTSTREAM_HOST", parse_host);

        let yaml_port = yaml_config.port.unwrap_or(8080);
        let mut port = yaml_port;
        env.set_with(&mut port, "CERTSTREAM_PORT", |v| {
            // Kubernetes sets this form itself for a Service named `certstream`.
            if v.starts_with("tcp://") {
                return Some(yaml_port);
            }
            v.parse().ok()
        });

        let mut log_level = yaml_config
            .log_level
            .filter(|level| !level.trim().is_empty())
            .unwrap_or_else(|| "info".to_string());
        env.set(&mut log_level, "CERTSTREAM_LOG_LEVEL");
        // The filter reads a space as part of the level's name.
        let log_level = log_level
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(",");

        let mut buffer_size = yaml_config.buffer_size.unwrap_or(1000);
        env.set(&mut buffer_size, "CERTSTREAM_BUFFER_SIZE");

        let mut resume_seconds = yaml_config.resume_seconds.unwrap_or(0);
        env.set(&mut resume_seconds, "CERTSTREAM_RESUME_SECONDS");

        // CT log sources are provided by the code-owned signed-catalog registry.

        let mut tls_cert = yaml_config.tls_cert;
        env.set_some(&mut tls_cert, "CERTSTREAM_TLS_CERT");
        let mut tls_key = yaml_config.tls_key;
        env.set_some(&mut tls_key, "CERTSTREAM_TLS_KEY");

        let mut protocols = yaml_config.protocols.unwrap_or_default();
        env.set_flag(&mut protocols.websocket, "CERTSTREAM_WS_ENABLED");
        env.set_flag(&mut protocols.sse, "CERTSTREAM_SSE_ENABLED");
        env.set_flag(&mut protocols.metrics, "CERTSTREAM_METRICS_ENABLED");
        env.set_flag(&mut protocols.health, "CERTSTREAM_HEALTH_ENABLED");
        env.set_flag(
            &mut protocols.example_json,
            "CERTSTREAM_EXAMPLE_JSON_ENABLED",
        );
        env.set_flag(&mut protocols.api, "CERTSTREAM_API_ENABLED");

        let mut ct_log = yaml_config.ct_log.unwrap_or_default();
        env.set(
            &mut ct_log.retry_max_attempts,
            "CERTSTREAM_CT_LOG_RETRY_MAX_ATTEMPTS",
        );
        env.set(
            &mut ct_log.retry_initial_delay_ms,
            "CERTSTREAM_CT_LOG_RETRY_INITIAL_DELAY_MS",
        );
        env.set(
            &mut ct_log.retry_max_delay_ms,
            "CERTSTREAM_CT_LOG_RETRY_MAX_DELAY_MS",
        );
        env.set(
            &mut ct_log.request_timeout_secs,
            "CERTSTREAM_CT_LOG_REQUEST_TIMEOUT_SECS",
        );
        env.set(
            &mut ct_log.unhealthy_threshold,
            "CERTSTREAM_CT_LOG_UNHEALTHY_THRESHOLD",
        );
        env.set(
            &mut ct_log.healthy_threshold,
            "CERTSTREAM_CT_LOG_HEALTHY_THRESHOLD",
        );
        env.set(
            &mut ct_log.health_check_interval_secs,
            "CERTSTREAM_CT_LOG_HEALTH_CHECK_INTERVAL_SECS",
        );
        env.set_some(&mut ct_log.state_file, "CERTSTREAM_CT_LOG_STATE_FILE");
        env.set(
            &mut ct_log.state_recovery,
            "CERTSTREAM_CT_LOG_STATE_RECOVERY",
        );
        env.set(
            &mut ct_log.log_refresh_interval_secs,
            "CERTSTREAM_CT_LOG_REFRESH_INTERVAL_SECS",
        );
        env.set(
            &mut ct_log.removed_log_policy,
            "CERTSTREAM_CT_LOG_REMOVED_POLICY",
        );
        env.set(
            &mut ct_log.merkle_verification,
            "CERTSTREAM_STATIC_CT_MERKLE_VERIFICATION",
        );
        env.set(&mut ct_log.names_tiles, "CERTSTREAM_STATIC_CT_NAMES_TILES");
        env.set(&mut ct_log.batch_size, "CERTSTREAM_CT_LOG_BATCH_SIZE");
        env.set(
            &mut ct_log.poll_interval_ms,
            "CERTSTREAM_CT_LOG_POLL_INTERVAL_MS",
        );
        env.set(
            &mut ct_log.fetch_concurrency,
            "CERTSTREAM_CT_LOG_FETCH_CONCURRENCY",
        );
        env.set(
            &mut ct_log.partial_tile_wait_secs,
            "CERTSTREAM_CT_LOG_PARTIAL_TILE_WAIT_SECS",
        );
        env.set(
            &mut ct_log.max_catchup_lag_entries,
            "CERTSTREAM_CT_LOG_MAX_CATCHUP_LAG_ENTRIES",
        );
        env.set(
            &mut ct_log.max_catchup_lag_secs,
            "CERTSTREAM_CT_LOG_MAX_CATCHUP_LAG_SECS",
        );
        env.set(
            &mut ct_log.start_overlap_leaves,
            "CERTSTREAM_CT_LOG_START_OVERLAP_LEAVES",
        );
        env.set_flag(&mut ct_log.rfc6962_enabled, "CERTSTREAM_RFC6962_ENABLED");
        env.set_flag(
            &mut ct_log.static_ct_enabled,
            "CERTSTREAM_STATIC_CT_ENABLED",
        );
        env.set(
            &mut ct_log.checkpoint_signature_mode,
            "CERTSTREAM_STATIC_CT_CHECKPOINT_SIGNATURE",
        );
        env.set_some(&mut ct_log.user_agent, "CERTSTREAM_USER_AGENT");
        env.set_list(
            &mut ct_log.force_http1_operators,
            "CERTSTREAM_CT_LOG_FORCE_HTTP1_OPERATORS",
        );
        env.set_with(
            &mut ct_log.operator_rate_limits,
            "CERTSTREAM_CT_LOG_OPERATOR_RATE_LIMITS",
            parse_operator_rate_limits,
        );
        env.set_list(
            &mut ct_log.excluded_operators,
            "CERTSTREAM_CT_LOG_EXCLUDED_OPERATORS",
        );
        env.set_list(&mut ct_log.excluded_logs, "CERTSTREAM_CT_LOG_EXCLUDED_LOGS");

        let mut custom_logs = yaml_config.custom_logs;
        let mut static_logs = yaml_config.static_logs;
        let per_log = custom_logs
            .iter_mut()
            .map(|log| ("custom_logs.poll_interval_ms", &mut log.poll_interval_ms))
            .chain(
                static_logs
                    .iter_mut()
                    .map(|log| ("static_logs.poll_interval_ms", &mut log.poll_interval_ms)),
            )
            .filter_map(|(field, ms)| Some((field, ms.as_mut()?)));
        for (field, ms) in
            per_log.chain([("ct_log.poll_interval_ms", &mut ct_log.poll_interval_ms)])
        {
            if *ms < MIN_POLL_INTERVAL_MS {
                env.warn(
                    field,
                    &format!("{ms} is below the minimum, using {MIN_POLL_INTERVAL_MS}"),
                );
                *ms = MIN_POLL_INTERVAL_MS;
            }
        }

        let mut connection_limit = yaml_config.connection_limit.unwrap_or_default();

        let mut trusted_proxies = yaml_config.trusted_proxies;
        env.set_list(&mut trusted_proxies, "CERTSTREAM_TRUSTED_PROXIES");

        let mut rate_limit = yaml_config.rate_limit.unwrap_or_default();

        let api = yaml_config.api.unwrap_or_default();

        let mut auth = yaml_config.auth.unwrap_or_default();
        env.set_access(&mut connection_limit, &mut rate_limit, &mut auth);

        let mut hot_reload = yaml_config.hot_reload.unwrap_or_default();
        env.set_flag(&mut hot_reload.enabled, "CERTSTREAM_HOT_RELOAD_ENABLED");
        env.set_some(
            &mut hot_reload.watch_path,
            "CERTSTREAM_HOT_RELOAD_WATCH_PATH",
        );

        let mut dedup = yaml_config.dedup.unwrap_or_default();
        env.set(&mut dedup.capacity, "CERTSTREAM_DEDUP_CAPACITY");
        env.set(&mut dedup.ttl_secs, "CERTSTREAM_DEDUP_TTL_SECS");

        let mut streams = yaml_config.streams.unwrap_or_default();
        env.set_flag(&mut streams.full, "CERTSTREAM_STREAM_FULL_ENABLED");
        env.set_flag(&mut streams.lite, "CERTSTREAM_STREAM_LITE_ENABLED");
        env.set_flag(
            &mut streams.domains_only,
            "CERTSTREAM_STREAM_DOMAINS_ONLY_ENABLED",
        );
        env.set_flag(&mut streams.v2, "CERTSTREAM_STREAM_V2_ENABLED");

        let mut nats = yaml_config.nats.unwrap_or_default();
        env.set_flag(&mut nats.enabled, "CERTSTREAM_NATS_ENABLED");
        env.set(&mut nats.url, "CERTSTREAM_NATS_URL");
        env.set_some(&mut nats.username, "CERTSTREAM_NATS_USERNAME");
        env.set_some(&mut nats.password, "CERTSTREAM_NATS_PASSWORD");
        env.set(&mut nats.stream, "CERTSTREAM_NATS_STREAM");
        env.set(&mut nats.subject_prefix, "CERTSTREAM_NATS_SUBJECT_PREFIX");
        env.set(&mut nats.max_bytes, "CERTSTREAM_NATS_MAX_BYTES");
        env.set(&mut nats.retention, "CERTSTREAM_NATS_RETENTION");
        env.set(&mut nats.on_full, "CERTSTREAM_NATS_ON_FULL");

        env.warn_unknown();

        Self {
            host,
            port,
            log_level,
            buffer_size,
            resume_seconds,
            tls_cert,
            tls_key,
            custom_logs,
            static_logs,
            protocols,
            ct_log,
            connection_limit,
            trusted_proxies,
            rate_limit,
            api,
            auth,
            hot_reload,
            nats,
            streams,
            dedup,
            config_path,
            load_errors: env.errors,
            load_warnings: env.warnings,
        }
    }

    pub fn validate(&self) -> Result<(), Vec<ConfigValidationError>> {
        let mut errors = self.load_errors.clone();

        if let Err(message) = crate::middleware::TrustedProxies::parse(&self.trusted_proxies) {
            errors.push(ConfigValidationError {
                field: "trusted_proxies".to_string(),
                message,
            });
        }

        if self.port == 0 {
            errors.push(ConfigValidationError {
                field: "port".to_string(),
                message: "Port must be greater than 0".to_string(),
            });
        }

        if self.buffer_size == 0 {
            errors.push(ConfigValidationError {
                field: "buffer_size".to_string(),
                message: "Buffer size must be greater than 0".to_string(),
            });
        }

        if !is_log_filter(&self.log_level) {
            errors.push(ConfigValidationError {
                field: "log_level".to_string(),
                message: format!(
                    "`{}` is not a log level; use error, warn, info, debug, trace or off",
                    self.log_level
                ),
            });
        }

        for (field, is_zero) in [
            (
                "ct_log.request_timeout_secs",
                self.ct_log.request_timeout_secs == 0,
            ),
            (
                "ct_log.health_check_interval_secs",
                self.ct_log.health_check_interval_secs == 0,
            ),
            (
                "nats.queue_depth",
                self.nats.enabled && self.nats.queue_depth == 0,
            ),
            (
                "nats.publish_timeout_secs",
                self.nats.enabled && self.nats.publish_timeout_secs == 0,
            ),
        ] {
            if is_zero {
                errors.push(ConfigValidationError {
                    field: field.to_string(),
                    message: "Must be greater than 0".to_string(),
                });
            }
        }

        // A names tile carries names, not a certificate. There is nothing to
        // build the full, lite or v2 payloads from, so asking for both is a
        // configuration that cannot be satisfied rather than one to satisfy
        // partially.
        if self.ct_log.names_tiles == NamesTiles::Prefer {
            if self.streams.full || self.streams.lite || self.streams.v2 {
                errors.push(ConfigValidationError {
                    field: "ct_log.names_tiles".to_string(),
                    message:
                        "`prefer` needs domains_only to be the only enabled stream; names tiles \
                         carry no certificate to build the full, lite or v2 payloads from"
                            .to_string(),
                });
            }
            // The durable output publishes v2 records, which a names entry
            // cannot produce. Accepting both would run a server that reports
            // JetStream as enabled while every names-serving log silently
            // published nothing and never advanced its saved position.
            if self.nats.enabled {
                errors.push(ConfigValidationError {
                    field: "ct_log.names_tiles".to_string(),
                    message: "`prefer` cannot be combined with nats.enabled; names tiles carry no \
                              certificate, so there is no durable record to publish"
                        .to_string(),
                });
            }
        }

        for (field, path, other) in [
            ("tls_cert", &self.tls_cert, &self.tls_key),
            ("tls_key", &self.tls_key, &self.tls_cert),
        ] {
            let message = match path {
                Some(path) if !Path::new(path).exists() => format!("TLS file not found: {path}"),
                None if other.is_some() => {
                    "TLS needs both tls_cert and tls_key, and this one is not set".to_string()
                }
                _ => continue,
            };
            errors.push(ConfigValidationError {
                field: field.to_string(),
                message,
            });
        }

        errors.extend(check_access(
            &self.connection_limit,
            &self.rate_limit,
            &self.auth,
        ));

        if self.ct_log.start_overlap_leaves > MAX_START_OVERLAP_LEAVES {
            errors.push(ConfigValidationError {
                field: "ct_log.start_overlap_leaves".to_string(),
                message: format!(
                    "Start overlap must be at most {} leaves",
                    MAX_START_OVERLAP_LEAVES
                ),
            });
        }

        if self.ct_log.partial_tile_wait_secs > MAX_PARTIAL_TILE_WAIT_SECS {
            errors.push(ConfigValidationError {
                field: "ct_log.partial_tile_wait_secs".to_string(),
                message: format!(
                    "Partial tile wait must be at most {} seconds",
                    MAX_PARTIAL_TILE_WAIT_SECS
                ),
            });
        }

        let lag_entries = self.ct_log.max_catchup_lag_entries;
        if lag_entries != 0 && lag_entries < MIN_CATCHUP_LAG_ENTRIES {
            errors.push(ConfigValidationError {
                field: "ct_log.max_catchup_lag_entries".to_string(),
                message: format!(
                    "Catch-up lag limit must be 0 (off) or at least {} entries",
                    MIN_CATCHUP_LAG_ENTRIES
                ),
            });
        }
        let lag_secs = self.ct_log.max_catchup_lag_secs;
        if lag_secs != 0 && lag_secs < MIN_CATCHUP_LAG_SECS {
            errors.push(ConfigValidationError {
                field: "ct_log.max_catchup_lag_secs".to_string(),
                message: format!(
                    "Catch-up lag limit must be 0 (off) or at least {} seconds",
                    MIN_CATCHUP_LAG_SECS
                ),
            });
        }

        if self.ct_log.fetch_concurrency == 0 || self.ct_log.fetch_concurrency > 16 {
            errors.push(ConfigValidationError {
                field: "ct_log.fetch_concurrency".to_string(),
                message: "Fetch concurrency must be between 1 and 16".to_string(),
            });
        }
        let is_token = |token: &str| {
            !token.is_empty() && !token.contains(|c: char| c.is_whitespace() || "*>".contains(c))
        };
        if self.nats.enabled && !self.nats.subject_prefix.split('.').all(is_token) {
            errors.push(ConfigValidationError {
                field: "nats.subject_prefix".to_string(),
                message: "Must be words separated by single dots, without spaces, `*` or `>`"
                    .to_string(),
            });
        }
        if self.nats.enabled && self.nats.username.is_some() != self.nats.password.is_some() {
            errors.push(ConfigValidationError {
                field: "nats.username".to_string(),
                message: "Must be set together with nats.password".to_string(),
            });
        }

        if let Some(ua) = self.ct_log.user_agent_override()
            && reqwest::header::HeaderValue::try_from(ua).is_err()
        {
            errors.push(ConfigValidationError {
                field: "ct_log.user_agent".to_string(),
                message: "User-Agent must be a valid HTTP header value".to_string(),
            });
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Reads `CERTSTREAM_CONFIG`, or else the first default path that exists. An
    /// unusable file is an error: the defaults have no auth and no limits.
    fn load_yaml(env: &mut EnvOverrides) -> (YamlConfig, Option<String>) {
        let explicit = env.text("CERTSTREAM_CONFIG");
        let candidates = match &explicit {
            Some(path) => vec![path.as_str()],
            None => vec!["config.yaml", "config.yml", "/etc/certstream/config.yaml"],
        };

        for path in candidates {
            let parsed = match fs::read_to_string(path) {
                Ok(content) => {
                    for key in unknown_yaml_keys(&content) {
                        env.warn(&key, "unknown setting, ignored");
                    }
                    serde_yaml::from_str(&content).map_err(|e| e.to_string())
                }
                Err(e) if explicit.is_none() => match e.kind() {
                    ErrorKind::NotFound | ErrorKind::NotADirectory => continue,
                    ErrorKind::IsADirectory => {
                        env.warn(
                            path,
                            "is a directory, skipped. Docker creates one when the file \
                             named in a bind mount does not exist",
                        );
                        continue;
                    }
                    _ => Err(e.to_string()),
                },
                Err(e) => Err(e.to_string()),
            };
            let config = parsed.unwrap_or_else(|message| {
                env.errors.push(ConfigValidationError {
                    field: path.to_string(),
                    message,
                });
                YamlConfig::default()
            });
            return (config, Some(path.to_string()));
        }

        (YamlConfig::default(), None)
    }

    pub fn has_tls(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        Config {
            host: "0.0.0.0".parse().unwrap(),
            port: 8080,
            log_level: "info".to_string(),
            buffer_size: 1000,
            resume_seconds: 0,
            tls_cert: None,
            tls_key: None,
            custom_logs: vec![],
            static_logs: vec![],
            protocols: ProtocolConfig::default(),
            ct_log: CtLogConfig::default(),
            connection_limit: ConnectionLimitConfig::default(),
            trusted_proxies: Vec::new(),
            rate_limit: RateLimitConfig::default(),
            api: ApiConfig::default(),
            auth: AuthConfig::default(),
            hot_reload: HotReloadConfig::default(),
            nats: NatsConfig::default(),
            streams: StreamConfig::default(),
            dedup: DedupConfig::default(),
            config_path: None,
            load_errors: Vec::new(),
            load_warnings: Vec::new(),
        }
    }

    /// Loads `yaml` as the config file with only `vars` in the environment.
    fn load_with(name: &str, yaml: &str, vars: &[(&str, &str)]) -> Config {
        let path = env::temp_dir().join(format!("certstream-{name}-{}.yaml", std::process::id()));
        fs::write(&path, yaml).unwrap();
        let file = ("CERTSTREAM_CONFIG", path.to_str().unwrap());
        let config = Config::load_from(EnvOverrides::new(
            vars.iter()
                .chain([&file])
                .map(|(name, value)| (name.to_string(), value.to_string())),
        ));
        fs::remove_file(&path).unwrap();
        config
    }

    #[test]
    fn environment_wins_over_yaml_and_blank_leaves_it_alone() {
        let yaml = "host: 127.0.0.1\nport: 9090\nbuffer_size: 77\ntls_cert: a.pem\n\
                    protocols: {metrics: true, sse: true}\ntrusted_proxies: [10.0.0.1]\n\
                    connection_limit: {enabled: true, per_ip_limit: 5}\n\
                    auth: {enabled: true, tokens: [from-yaml]}\n";
        let vars = [
            ("CERTSTREAM_HOST", "127.0.0.2"),
            ("CERTSTREAM_PORT", "9091"),
            ("CERTSTREAM_BUFFER_SIZE", "78"),
            ("CERTSTREAM_TLS_CERT", "b.pem"),
            ("CERTSTREAM_METRICS_ENABLED", "false"),
            ("CERTSTREAM_TRUSTED_PROXIES", "10.0.0.2, 10.0.0.3"),
            ("CERTSTREAM_CONNECTION_LIMIT_PER_IP_LIMIT", "6"),
            ("CERTSTREAM_AUTH_TOKENS", "from-env"),
        ];
        let seen = |c: &Config| {
            format!(
                "{} {} {} {:?} {} {} {:?} {} {:?} {} {:?}",
                c.host,
                c.port,
                c.buffer_size,
                c.tls_cert,
                c.protocols.metrics,
                c.protocols.sse,
                c.trusted_proxies,
                c.connection_limit.enabled,
                c.connection_limit.per_ip_limit,
                c.auth.enabled,
                c.auth.tokens,
            )
        };

        assert_eq!(
            seen(&load_with("env-wins", yaml, &vars)),
            r#"127.0.0.2 9091 78 Some("b.pem") false true ["10.0.0.2", "10.0.0.3"] true Some(6) true ["from-env"]"#
        );
        let blank = vars.map(|(name, _)| (name, " "));
        assert_eq!(
            seen(&load_with("env-blank", yaml, &blank)),
            r#"127.0.0.1 9090 77 Some("a.pem") true true ["10.0.0.1"] true Some(5) true ["from-yaml"]"#
        );
    }

    #[test]
    fn a_blank_variable_empties_the_lists_documented_to_allow_it() {
        let blank = BLANK_EMPTIES.map(|name| (name, ""));
        let ct_log = load_with("blank-lists", "", &blank).ct_log;
        assert!(ct_log.force_http1_operators.is_empty());
        assert!(ct_log.operator_rate_limits.is_empty());
    }

    #[test]
    fn a_token_of_the_wrong_type_is_not_repeated_in_the_error() {
        let error = serde_yaml::from_str::<AuthConfig>("tokens: s3cret").unwrap_err();
        assert!(!error.to_string().contains("s3cret"), "{error}");
    }

    #[test]
    fn nats_retention_is_read_from_yaml_and_the_environment() {
        assert_eq!(
            Config::from_yaml("{}").nats.retention,
            NatsRetention::Limits
        );
        let yaml = "nats: {retention: interest}\n";
        assert_eq!(
            Config::from_yaml(yaml).nats.retention,
            NatsRetention::Interest
        );
        let env = |value| {
            load_with(
                "nats-retention",
                yaml,
                &[("CERTSTREAM_NATS_RETENTION", value)],
            )
        };
        assert_eq!(env("limits").nats.retention, NatsRetention::Limits);
        for config in [
            env("workqueue"),
            load_with("nats-retention-bad", "nats: {retention: workqueue}\n", &[]),
        ] {
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn nats_credentials_come_in_pairs_from_yaml_and_the_environment() {
        let login = |yaml: &str, env: &[(&'static str, &str)]| {
            let config = load_with("nats-login", yaml, env);
            let valid = config.validate().is_ok();
            (config.nats.username, config.nats.password, valid)
        };
        let some = |s: &str| Some(s.to_string());
        let user = ("CERTSTREAM_NATS_USERNAME", "env-user");
        let password = ("CERTSTREAM_NATS_PASSWORD", "env, pass:@");

        // Only digits, the way a generated password can be written unquoted.
        let both = "nats: {enabled: true, username: ct, password: 0123}\n";
        assert_eq!(login(both, &[]), (some("ct"), some("0123"), true));
        assert_eq!(
            login(both, &[user, password]),
            (some("env-user"), some("env, pass:@"), true)
        );

        let user_only = "nats: {enabled: true, username: ct}\n";
        assert_eq!(login(user_only, &[]), (some("ct"), None, false));
        assert_eq!(
            login(user_only, &[password]),
            (some("ct"), some("env, pass:@"), true)
        );
        assert_eq!(
            login("nats: {enabled: true}\n", &[password]),
            (None, some("env, pass:@"), false)
        );
        assert_eq!(login("nats: {enabled: true}\n", &[]), (None, None, true));
    }

    #[test]
    fn blank_tokens_are_dropped_from_every_source() {
        let yaml = "auth: {enabled: true, tokens: [s3cret, '', ' ', null, ~]}\n";
        assert_eq!(load_with("blank-yaml", yaml, &[]).auth.tokens, ["s3cret"]);
        let env = [("CERTSTREAM_AUTH_TOKENS", "a, ,b,")];
        assert_eq!(load_with("blank-env", yaml, &env).auth.tokens, ["a", "b"]);

        for (yaml, tokens) in [
            ("auth: {enabled: true}\n", ""),
            ("auth: {enabled: true, tokens: ['']}\n", ""),
            ("auth: {enabled: true, tokens: [s3cret]}\n", ","),
            ("auth: {enabled: true, tokens: [s3cret]}\n", "\"\""),
        ] {
            let config = load_with("no-token", yaml, &[("CERTSTREAM_AUTH_TOKENS", tokens)]);
            let errors = config.validate().unwrap_err();
            assert!(errors.iter().any(|e| e.field == "auth.tokens"), "{yaml}");
        }
    }

    #[test]
    fn test_default_state_file() {
        let val = default_state_file();
        assert_eq!(val, Some("certstream_state.json".to_string()));
    }

    #[test]
    fn test_ct_log_config_defaults() {
        let config = CtLogConfig::default();
        assert_eq!(config.retry_max_attempts, 3);
        assert_eq!(config.retry_initial_delay_ms, 1000);
        assert_eq!(config.retry_max_delay_ms, 30000);
        assert_eq!(config.request_timeout_secs, 30);
        assert_eq!(config.healthy_threshold, 2);
        assert_eq!(config.unhealthy_threshold, 5);
        assert_eq!(config.health_check_interval_secs, 60);
        assert_eq!(config.state_file, Some("certstream_state.json".to_string()));
        assert_eq!(config.batch_size, 1024);
        assert_eq!(config.poll_interval_ms, 1000);
        assert_eq!(config.fetch_concurrency, 4);
        assert_eq!(config.partial_tile_wait_secs, 60);
        assert_eq!(config.max_catchup_lag_entries, 0);
        assert_eq!(config.max_catchup_lag_secs, 0);
        assert_eq!(config.start_overlap_leaves, 256);
        assert!(config.rfc6962_enabled);
        assert!(config.static_ct_enabled);
        assert!(config.user_agent.is_none());
    }

    #[test]
    fn test_ct_log_config_deserialize_user_agent() {
        let yaml = r#"
user_agent: "certstream-server-rust/1.5.3 (contact@example.com)"
"#;
        let config: CtLogConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            config.user_agent.as_deref(),
            Some("certstream-server-rust/1.5.3 (contact@example.com)")
        );
    }

    #[test]
    fn test_blank_user_agent_falls_back_to_default() {
        // `CERTSTREAM_USER_AGENT=` in a compose file reads back as Ok(""), and
        // an empty User-Agent header is worse than the default one.
        for blank in ["", "   ", "\t"] {
            let config = CtLogConfig {
                user_agent: Some(blank.to_string()),
                ..CtLogConfig::default()
            };
            assert_eq!(config.user_agent_override(), None, "blank: {blank:?}");
        }
    }

    #[test]
    fn test_user_agent_override_is_trimmed() {
        let config = CtLogConfig {
            user_agent: Some("  certstream/1.0 (me@example.com)  ".to_string()),
            ..CtLogConfig::default()
        };
        assert_eq!(
            config.user_agent_override(),
            Some("certstream/1.0 (me@example.com)")
        );
    }

    #[test]
    fn test_validate_blank_user_agent_is_not_an_error() {
        let config = Config {
            ct_log: CtLogConfig {
                user_agent: Some("  ".to_string()),
                ..CtLogConfig::default()
            },
            ..test_config()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_parse_operator_rate_limits_accepts_only_positive_numbers() {
        let parsed = parse_operator_rate_limits("TrustAsia=10, digicert = 40,").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["TrustAsia"], 10);
        assert_eq!(parsed["digicert"], 40);
        for bad in ["geomys=0", "bad", "x=y", "digicert=40,x=y"] {
            assert!(parse_operator_rate_limits(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn test_ct_log_config_deserialize_operator_rate_limits() {
        let config: CtLogConfig = serde_yaml::from_str("batch_size: 256").unwrap();
        assert_eq!(config.operator_rate_limits, default_operator_rate_limits());
        assert_eq!(config.operator_rate_limits["cloudflare"], 125);

        let config: CtLogConfig = serde_yaml::from_str("operator_rate_limits: {}").unwrap();
        assert!(config.operator_rate_limits.is_empty());
        let config: CtLogConfig =
            serde_yaml::from_str("operator_rate_limits:\n  geomys: 1000").unwrap();
        assert_eq!(config.operator_rate_limits.len(), 1);
    }

    #[test]
    fn test_parse_operator_list_drops_blanks_and_trims() {
        assert_eq!(
            parse_operator_list("DigiCert, Geomys"),
            vec!["DigiCert".to_string(), "Geomys".to_string()]
        );
        assert_eq!(
            parse_operator_list("digicert,, ,geomys,"),
            vec!["digicert".to_string(), "geomys".to_string()]
        );
        assert!(parse_operator_list("").is_empty());
        assert!(parse_operator_list("  ,  ").is_empty());
    }

    #[test]
    fn test_ct_log_config_deserialize_force_http1_operators() {
        let yaml = r#"
force_http1_operators:
  - DigiCert
  - Geomys
"#;
        let config: CtLogConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.force_http1_operators, vec!["DigiCert", "Geomys"]);

        let config: CtLogConfig = serde_yaml::from_str("force_http1_operators: []").unwrap();
        assert!(config.force_http1_operators.is_empty());
        let config: CtLogConfig = serde_yaml::from_str("batch_size: 256").unwrap();
        assert_eq!(config.force_http1_operators, vec!["digicert", "microsec"]);
    }

    #[test]
    fn test_validate_user_agent_invalid_header() {
        let config = Config {
            ct_log: CtLogConfig {
                user_agent: Some("bad\nuser-agent".to_string()),
                ..CtLogConfig::default()
            },
            ..test_config()
        };
        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "ct_log.user_agent"));
    }

    #[test]
    fn test_ct_log_config_disable_flags() {
        let yaml = r#"
rfc6962_enabled: false
static_ct_enabled: false
"#;
        let config: CtLogConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(!config.rfc6962_enabled);
        assert!(!config.static_ct_enabled);
    }

    #[test]
    fn test_static_log_tree_size_source_parses_and_defaults() {
        let yaml = r#"
name: "TrustAsia log2026a"
url: "https://ct2026-a.trustasia.com/log2026a"
tree_size_source: get_sth
"#;
        let log: StaticCtLog = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(log.tree_size_source, TreeSizeSource::GetSth);

        // Omitting it must keep the signed-checkpoint path: opting out of
        // verification has to be written down explicitly.
        let yaml = r#"
name: "LE Sycamore"
url: "https://mon.sycamore.ct.letsencrypt.org/2026h1/"
"#;
        let log: StaticCtLog = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(log.tree_size_source, TreeSizeSource::Checkpoint);
    }

    #[test]
    fn test_protocol_config_defaults() {
        let config = ProtocolConfig::default();
        assert!(config.websocket);
        assert!(!config.sse);
        assert!(config.metrics);
        assert!(config.health);
        assert!(config.example_json);
        assert!(!config.api);
    }

    #[test]
    fn test_protocol_config_yaml_omitting_sse_keeps_it_disabled() {
        // SSE is opt-in, like the REST API. A `protocols:` block that omits
        // `sse` goes through the serde field default rather than
        // `ProtocolConfig::default()`; the two are separate code paths, and
        // the docs claimed SSE was on by default while both of them said
        // otherwise, so pin the behaviour here.
        let yaml = "websocket: true\napi: true\n";
        let config: ProtocolConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(!config.sse);
        assert!(config.api);
    }

    #[test]
    fn test_connection_limit_config_defaults() {
        let config = ConnectionLimitConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.max_connections, 10000);
        assert!(config.per_ip_limit.is_none());
    }

    #[test]
    fn test_auth_config_defaults() {
        let config = AuthConfig::default();
        assert!(!config.enabled);
        assert!(config.tokens.is_empty());
        assert_eq!(config.header_name, "Authorization");
    }

    #[test]
    fn test_static_ct_log_deserialize() {
        let yaml = r#"
name: "Test Log"
url: "https://test.example.com/log/"
"#;
        let log: StaticCtLog = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(log.name, "Test Log");
        assert_eq!(log.url, "https://test.example.com/log/");
        assert!(log.expected_log_id.is_none());
        assert!(log.batch_size.is_none());
        assert!(log.poll_interval_ms.is_none());
    }

    #[test]
    fn test_custom_ct_log_deserialize() {
        let yaml = r#"
name: "Custom Log"
url: "https://custom.example.com/ct"
"#;
        let log: CustomCtLog = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(log.name, "Custom Log");
        assert_eq!(log.url, "https://custom.example.com/ct");
        assert!(log.expected_log_id.is_none());
        assert!(log.batch_size.is_none());
        assert!(log.poll_interval_ms.is_none());
    }

    #[test]
    fn test_custom_ct_log_deserialize_overrides() {
        let yaml = r#"
name: "Custom Log"
url: "https://custom.example.com/ct"
expected_log_id: "custom-log-id"
batch_size: 128
poll_interval_ms: 2500
"#;
        let log: CustomCtLog = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(log.expected_log_id.as_deref(), Some("custom-log-id"));
        assert_eq!(log.batch_size, Some(128));
        assert_eq!(log.poll_interval_ms, Some(2500));
    }

    #[test]
    fn test_static_ct_log_deserialize_overrides() {
        let yaml = r#"
name: "Static Log"
url: "https://static.example.com/log/"
log_origin: "static.example.com/log"
expected_log_id: "static-log-id"
batch_size: 64
poll_interval_ms: 3000
"#;
        let log: StaticCtLog = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(log.log_origin.as_deref(), Some("static.example.com/log"));
        assert_eq!(log.expected_log_id.as_deref(), Some("static-log-id"));
        assert_eq!(log.batch_size, Some(64));
        assert_eq!(log.poll_interval_ms, Some(3000));
    }

    #[test]
    fn test_yaml_config_with_static_logs() {
        let yaml = r#"
host: "127.0.0.1"
port: 9090
static_logs:
  - name: "Log A"
    url: "https://a.example.com/"
  - name: "Log B"
    url: "https://b.example.com/"
"#;
        let config: YamlConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.static_logs.len(), 2);
        assert_eq!(config.static_logs[0].name, "Log A");
        assert_eq!(config.static_logs[1].name, "Log B");
    }

    #[test]
    fn test_yaml_config_empty_static_logs() {
        let yaml = r#"
host: "127.0.0.1"
port: 9090
"#;
        let config: YamlConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.static_logs.is_empty());
    }

    #[test]
    fn test_has_tls_both_set() {
        let config = Config {
            tls_cert: Some("cert.pem".to_string()),
            tls_key: Some("key.pem".to_string()),
            ..test_config()
        };
        assert!(config.has_tls());
    }

    #[test]
    fn test_has_tls_none() {
        assert!(!test_config().has_tls());
    }

    #[test]
    fn test_has_tls_partial() {
        let config = Config {
            tls_cert: Some("cert.pem".to_string()),
            ..test_config()
        };
        assert!(!config.has_tls());
    }

    #[test]
    fn a_nats_prefix_that_makes_a_bad_subject_is_refused() {
        for (prefix, valid) in [
            ("certstream", true),
            ("ct.prod-1", true),
            ("", false),
            ("certstream.", false),
            (".ct", false),
            ("ct..prod", false),
            ("certstream.>", false),
            ("certstream.*", false),
            ("ct prod", false),
        ] {
            let yaml = format!("nats: {{enabled: true, subject_prefix: '{prefix}'}}");
            let errors = Config::from_yaml(&yaml)
                .validate()
                .err()
                .unwrap_or_default();
            assert_eq!(
                errors.iter().all(|e| e.field != "nats.subject_prefix"),
                valid,
                "{prefix}: {errors:?}"
            );
        }
    }

    #[test]
    fn numbers_that_break_the_server_are_refused() {
        for (yaml, field) in [
            (
                "ct_log: {request_timeout_secs: 0}",
                "ct_log.request_timeout_secs",
            ),
            (
                "ct_log: {health_check_interval_secs: 0}",
                "ct_log.health_check_interval_secs",
            ),
            ("nats: {enabled: true, queue_depth: 0}", "nats.queue_depth"),
            (
                "nats: {enabled: true, publish_timeout_secs: 0}",
                "nats.publish_timeout_secs",
            ),
            (
                "rate_limit: {enabled: true, refill_rate: .nan}",
                "rate_limit.refill_rate",
            ),
            (
                "rate_limit: {enabled: true, max_tokens: .nan}",
                "rate_limit.max_tokens",
            ),
            (
                "rate_limit: {enabled: true, burst: .nan}",
                "rate_limit.burst",
            ),
        ] {
            let errors = Config::from_yaml(yaml).validate().err().unwrap_or_default();
            assert!(
                errors.iter().any(|e| e.field == field),
                "{yaml}: {errors:?}"
            );
        }
        for fine in [
            "nats: {enabled: false, queue_depth: 0}",
            "rate_limit: {enabled: false, refill_rate: .nan}",
            // Written to switch the token bucket off and keep the window.
            "rate_limit: {enabled: true, max_tokens: .inf}",
        ] {
            assert!(Config::from_yaml(fine).validate().is_ok(), "{fine}");
        }
    }

    #[test]
    fn a_zero_poll_interval_is_raised_to_the_minimum() {
        let log = "{name: A, url: 'https://a.example', poll_interval_ms: 0}";
        let config = Config::from_yaml(&format!(
            "ct_log: {{poll_interval_ms: 0}}\ncustom_logs: [{log}]\nstatic_logs: [{log}]\n"
        ));
        assert_eq!(config.ct_log.poll_interval_ms, 100);
        assert_eq!(config.custom_logs[0].poll_interval_ms, Some(100));
        assert_eq!(config.static_logs[0].poll_interval_ms, Some(100));
        assert_eq!(config.load_warnings.len(), 3);
        assert!(config.validate().is_ok());

        let kept = Config::from_yaml("ct_log: {poll_interval_ms: 250}");
        assert_eq!(kept.ct_log.poll_interval_ms, 250);
        assert!(kept.load_warnings.is_empty());
    }

    #[test]
    fn a_log_level_that_would_silence_the_log_is_refused() {
        for bad in ["inf", "warning", "debgu", "info,hyper=loud"] {
            let config = Config {
                log_level: bad.to_string(),
                ..test_config()
            };
            let errors = config.validate().err().unwrap_or_default();
            assert!(errors.iter().any(|e| e.field == "log_level"), "{bad}");
        }
        for good in [
            "INFO",
            "off",
            "certstream_server_rust=debug,info",
            "warn,certstream_server_rust::ct=trace",
            "certstream_server_rust",
        ] {
            let config = Config {
                log_level: good.to_string(),
                ..test_config()
            };
            assert!(config.validate().is_ok(), "{good}");
        }
        assert_eq!(Config::from_yaml("log_level: ''").log_level, "info");
        let spaced = Config::from_yaml("log_level: 'info , hyper=warn '");
        assert_eq!(spaced.log_level, "info,hyper=warn");
    }

    /// Copying the example must not change what the server does.
    #[test]
    fn the_example_config_lists_every_setting_at_its_default() {
        let example = include_str!("../config.example.yaml");
        assert_eq!(unknown_yaml_keys(example), Vec::<String>::new());

        let sections = |c: &Config| {
            [
                format!("{} {} {}", c.host, c.port, c.log_level),
                format!("{} {}", c.buffer_size, c.resume_seconds),
                format!("{:?} {:?}", c.tls_cert, c.tls_key),
                format!("{:?} {:?}", c.custom_logs, c.static_logs),
                format!("{:?}", c.protocols),
                format!("{:?}", c.ct_log),
                format!("{:?} {:?}", c.connection_limit, c.trusted_proxies),
                format!("{:?}", c.rate_limit),
                format!("{:?}", c.api),
                format!("{:?}", c.auth),
                format!("{:?}", c.hot_reload),
                format!("{:?}", c.nats),
                format!("{:?}", c.streams),
                format!("{:?}", c.dedup),
            ]
        };
        assert_eq!(
            sections(&Config::from_yaml(example)),
            sections(&Config::from_yaml("{}"))
        );

        let doc: Value = serde_yaml::from_str(example).unwrap();
        for (section, known) in SECTIONS {
            for key in known().iter().filter(|key| !key.starts_with("free_")) {
                assert!(
                    doc[section].get(key).is_some(),
                    "{section}.{key} is not in the example"
                );
            }
        }
    }

    #[test]
    fn half_a_tls_pair_is_refused() {
        // Both name a file that exists, so only the missing half is wrong.
        let file = Some("Cargo.toml".to_string());
        for (tls_cert, tls_key, missing) in [
            (file.clone(), None, "tls_key"),
            (None, file.clone(), "tls_cert"),
        ] {
            let config = Config {
                tls_cert,
                tls_key,
                ..test_config()
            };
            let errors = config.validate().unwrap_err();
            assert!(errors.iter().any(|e| e.field == missing), "{errors:?}");
        }
        let both = Config {
            tls_cert: file.clone(),
            tls_key: file,
            ..test_config()
        };
        assert!(both.validate().is_ok());
    }

    #[test]
    fn test_validate_valid_config() {
        assert!(test_config().validate().is_ok());
    }

    #[test]
    fn test_validate_zero_port() {
        let config = Config {
            port: 0,
            ..test_config()
        };
        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "port"));
    }

    #[test]
    fn test_validate_zero_buffer_size() {
        let config = Config {
            buffer_size: 0,
            ..test_config()
        };
        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "buffer_size"));
    }

    #[test]
    fn test_rate_limit_config_defaults() {
        let config = RateLimitConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.max_tokens, 100.0);
        assert_eq!(config.refill_rate, 10.0);
        assert_eq!(config.burst, 20.0);
        assert_eq!(config.window_seconds, 60);
        assert_eq!(config.window_max_requests, 1000);
    }

    #[test]
    fn test_rate_limit_config_back_compat_aliases() {
        // Legacy YAML using `free_*` keys must still parse so v1.4 configs
        // don't break on upgrade.
        let yaml = "enabled: true\nfree_max_tokens: 42\nfree_refill_rate: 7\nfree_burst: 3\n";
        let cfg: RateLimitConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.max_tokens, 42.0);
        assert_eq!(cfg.refill_rate, 7.0);
        assert_eq!(cfg.burst, 3.0);
    }

    #[test]
    fn test_ct_log_config_deserialize_with_state_file() {
        let yaml = r#"
retry_max_attempts: 5
state_file: "my_state.json"
batch_size: 512
start_overlap_leaves: 1024
"#;
        let config: CtLogConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.retry_max_attempts, 5);
        assert_eq!(config.state_file, Some("my_state.json".to_string()));
        assert_eq!(config.batch_size, 512);
        assert_eq!(config.start_overlap_leaves, 1024);
        assert_eq!(config.retry_initial_delay_ms, 1000);
    }

    fn names_mode(nats_enabled: bool, streams: StreamConfig) -> Config {
        Config {
            ct_log: CtLogConfig {
                names_tiles: NamesTiles::Prefer,
                ..CtLogConfig::default()
            },
            nats: NatsConfig {
                enabled: nats_enabled,
                ..NatsConfig::default()
            },
            streams,
            ..test_config()
        }
    }

    fn domains_only() -> StreamConfig {
        StreamConfig {
            full: false,
            lite: false,
            domains_only: true,
            v2: false,
        }
    }

    /// A names tile carries no certificate, so the durable output has no v2
    /// record to publish. Accepting the pair would run a server that reports
    /// JetStream as enabled while names-serving logs published nothing.
    #[test]
    fn names_tiles_cannot_be_combined_with_the_durable_output() {
        let Err(errors) = names_mode(true, domains_only()).validate() else {
            panic!("names_tiles + nats must not validate");
        };
        assert!(
            errors
                .iter()
                .any(|e| e.field == "ct_log.names_tiles" && e.message.contains("nats.enabled")),
            "{errors:?}"
        );

        assert!(names_mode(false, domains_only()).validate().is_ok());
    }

    #[test]
    fn names_tiles_requires_domains_only_to_be_the_sole_stream() {
        for streams in [
            StreamConfig {
                full: true,
                ..domains_only()
            },
            StreamConfig {
                lite: true,
                ..domains_only()
            },
            StreamConfig {
                v2: true,
                ..domains_only()
            },
        ] {
            assert!(
                names_mode(false, streams).validate().is_err(),
                "names tiles cannot feed the certificate streams"
            );
        }
    }

    #[test]
    fn test_validate_start_overlap_leaves_bound() {
        let config = Config {
            ct_log: CtLogConfig {
                start_overlap_leaves: MAX_START_OVERLAP_LEAVES + 1,
                ..CtLogConfig::default()
            },
            ..test_config()
        };
        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.field == "ct_log.start_overlap_leaves")
        );
    }

    #[test]
    fn test_validate_partial_tile_wait_bound() {
        let at = |secs| Config {
            ct_log: CtLogConfig {
                partial_tile_wait_secs: secs,
                ..CtLogConfig::default()
            },
            ..test_config()
        };
        assert!(at(0).validate().is_ok());
        assert!(at(MAX_PARTIAL_TILE_WAIT_SECS).validate().is_ok());
        let errors = at(MAX_PARTIAL_TILE_WAIT_SECS + 1).validate().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.field == "ct_log.partial_tile_wait_secs")
        );
    }

    #[test]
    fn test_validate_catchup_lag_minimums() {
        let with = |entries, secs| Config {
            ct_log: CtLogConfig {
                max_catchup_lag_entries: entries,
                max_catchup_lag_secs: secs,
                ..CtLogConfig::default()
            },
            ..test_config()
        };
        assert!(with(0, 0).validate().is_ok());
        assert!(
            with(MIN_CATCHUP_LAG_ENTRIES, MIN_CATCHUP_LAG_SECS)
                .validate()
                .is_ok()
        );
        let errors = with(MIN_CATCHUP_LAG_ENTRIES - 1, MIN_CATCHUP_LAG_SECS - 1)
            .validate()
            .unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.field == "ct_log.max_catchup_lag_entries")
        );
        assert!(
            errors
                .iter()
                .any(|e| e.field == "ct_log.max_catchup_lag_secs")
        );
    }

    #[test]
    fn test_stream_config_defaults() {
        let config = StreamConfig::default();
        assert!(config.full);
        assert!(config.lite);
        assert!(config.domains_only);
    }

    #[test]
    fn test_stream_config_deserialize_partial() {
        let yaml = r#"
full: false
"#;
        let config: StreamConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(!config.full);
        assert!(config.lite);
        assert!(config.domains_only);
    }

    #[test]
    fn test_stream_config_deserialize_all_disabled() {
        let yaml = r#"
full: false
lite: false
domains_only: false
"#;
        let config: StreamConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(!config.full);
        assert!(!config.lite);
        assert!(!config.domains_only);
    }

    #[test]
    fn test_yaml_config_with_streams() {
        let yaml = r#"
host: "127.0.0.1"
port: 9090
streams:
  full: false
  lite: true
  domains_only: true
"#;
        let config: YamlConfig = serde_yaml::from_str(yaml).unwrap();
        let streams = config.streams.unwrap();
        assert!(!streams.full);
        assert!(streams.lite);
        assert!(streams.domains_only);
    }
}
