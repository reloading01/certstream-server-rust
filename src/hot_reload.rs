use arc_swap::ArcSwap;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{
    AuthConfig, Config, ConnectionLimitConfig, RateLimitConfig, resolve_access, unknown_yaml_keys,
};

#[derive(Debug, Clone)]
pub struct HotReloadableConfig {
    pub connection_limit: ConnectionLimitConfig,
    pub rate_limit: RateLimitConfig,
    pub auth: AuthConfig,
}

impl From<&Config> for HotReloadableConfig {
    fn from(config: &Config) -> Self {
        Self {
            connection_limit: config.connection_limit.clone(),
            rate_limit: config.rate_limit.clone(),
            auth: config.auth.clone(),
        }
    }
}

/// The file's content, and what it makes of `current`.
pub fn load_file(
    path: &str,
    current: &HotReloadableConfig,
) -> Result<(String, HotReloadableConfig), String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the hot reload file {path}: {e}"))?;
    let loaded = load_hot_reloadable_config(&content, current)
        .ok_or_else(|| format!("the hot reload file {path} is not valid"))?;
    Ok((content, loaded))
}

pub struct HotReloadManager {
    config: ArcSwap<HotReloadableConfig>,
}

impl HotReloadManager {
    pub fn new(initial: HotReloadableConfig) -> Arc<Self> {
        Arc::new(Self {
            config: ArcSwap::new(Arc::new(initial)),
        })
    }

    pub fn get(&self) -> Arc<HotReloadableConfig> {
        self.config.load_full()
    }

    pub fn update(&self, new_config: HotReloadableConfig) {
        self.config.store(Arc::new(new_config));
        info!("hot reload: configuration updated");
        metrics::counter!("certstream_config_reloads").increment(1);
    }

    /// Applies the file, then again whenever its content changes. A change
    /// counts once two looks in a row agree, so a half-written file does not.
    pub fn start_watching(
        self: Arc<Self>,
        config_path: Option<String>,
        every: Duration,
        cancel: CancellationToken,
    ) -> Result<(), String> {
        let Some(path) = config_path else {
            info!("hot reload: no config file specified, disabled");
            return Ok(());
        };

        let (content, initial) = load_file(&path, &self.get())?;
        self.config.store(Arc::new(initial));
        let mut applied = Some(content);
        info!(path = %path, "hot reload: watching config file for changes");

        tokio::spawn(async move {
            let mut last_seen = applied.clone();
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        info!("hot reload: shutdown signal received, stopping watcher");
                        break;
                    }
                    _ = tick.tick() => {}
                }
                let now = tokio::fs::read_to_string(&path).await.ok();
                if now == last_seen && now != applied {
                    match &now {
                        Some(content) => {
                            info!("hot reload: config file changed, reloading...");
                            if let Some(new) = load_hot_reloadable_config(content, &self.get()) {
                                self.update(new);
                            }
                        }
                        None => warn!(
                            path = %path,
                            "hot reload: config file cannot be read, keeping the current configuration"
                        ),
                    }
                    applied = now.clone();
                }
                last_seen = now;
            }
        });
        Ok(())
    }
}

/// Load a partial config from YAML, falling back to the CURRENT in-memory
/// hot-reloadable state for any section that's absent or unparseable.
///
/// Security-critical: an absent section keeps its *current* state rather than
/// falling back to its default. `AuthConfig::default()` is `enabled = false`,
/// so a deployment that turns auth on through the environment
/// (`CERTSTREAM_AUTH_ENABLED=true`) and has no explicit `auth:` block would
/// otherwise lose authentication on the first edit to the config file.
fn load_hot_reloadable_config(
    content: &str,
    current: &HotReloadableConfig,
) -> Option<HotReloadableConfig> {
    use serde::Deserialize;
    use serde_yaml::Value;

    #[derive(Deserialize, Default)]
    struct PartialConfig {
        #[serde(default)]
        connection_limit: Option<ConnectionLimitConfig>,
        #[serde(default)]
        rate_limit: Option<RateLimitConfig>,
        #[serde(default)]
        auth: Option<AuthConfig>,
    }

    match serde_yaml::from_str::<PartialConfig>(content) {
        Ok(cfg) => {
            for key in unknown_yaml_keys(content) {
                warn!(setting = %key, "hot reload: unknown setting, ignored");
            }
            let mut config = HotReloadableConfig {
                // Missing section → keep current. NEVER fall back to
                // Default::default() (which would disable auth/rate-limit).
                connection_limit: cfg
                    .connection_limit
                    .unwrap_or_else(|| current.connection_limit.clone()),
                rate_limit: cfg.rate_limit.unwrap_or_else(|| current.rate_limit.clone()),
                auth: cfg.auth.unwrap_or_else(|| current.auth.clone()),
            };
            // A section that only sets a limit or the tokens must not switch
            // off what was on.
            let yaml = serde_yaml::from_str::<Value>(content).unwrap_or_default();
            let unwritten = |section: &str, key: &str| yaml[section][key].is_null();
            if unwritten("connection_limit", "enabled") {
                config.connection_limit.enabled = current.connection_limit.enabled;
            }
            if unwritten("rate_limit", "enabled") {
                config.rate_limit.enabled = current.rate_limit.enabled;
            }
            if unwritten("auth", "enabled") {
                config.auth.enabled = current.auth.enabled;
            }
            if unwritten("auth", "header_name") {
                config.auth.header_name = current.auth.header_name.clone();
            }
            let errors = resolve_access(
                &mut config.connection_limit,
                &mut config.rate_limit,
                &mut config.auth,
            );
            if !errors.is_empty() {
                for e in errors {
                    error!(setting = %e.field, error = %e.message, "hot reload: file rejected, keeping the current configuration");
                }
                return None;
            }
            info!(
                connection_limit_enabled = config.connection_limit.enabled,
                rate_limit_enabled = config.rate_limit.enabled,
                auth_enabled = config.auth.enabled,
                "hot reload: loaded new configuration"
            );
            Some(config)
        }
        Err(e) => {
            error!(error = %e, "hot reload: failed to parse config file");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_default_config() -> HotReloadableConfig {
        HotReloadableConfig {
            connection_limit: ConnectionLimitConfig::default(),
            rate_limit: RateLimitConfig::default(),
            auth: AuthConfig::default(),
        }
    }

    #[test]
    fn test_new_returns_initial_config() {
        let initial = make_default_config();
        let manager = HotReloadManager::new(initial);
        let config = manager.get();
        assert!(!config.connection_limit.enabled);
        assert!(!config.rate_limit.enabled);
        assert!(!config.auth.enabled);
    }

    #[test]
    fn test_update_changes_config() {
        let initial = make_default_config();
        let manager = HotReloadManager::new(initial);

        let mut updated = make_default_config();
        updated.connection_limit.enabled = true;
        updated.auth.enabled = true;
        manager.update(updated);

        let config = manager.get();
        assert!(config.connection_limit.enabled);
        assert!(config.auth.enabled);
    }

    #[test]
    fn test_load_valid_yaml() {
        let yaml = r#"
connection_limit:
  enabled: true
  max_connections: 500
rate_limit:
  enabled: false
auth:
  enabled: true
  tokens:
    - "test-token-123"
"#;
        let result = load_hot_reloadable_config(yaml, &make_default_config());
        assert!(result.is_some());
        let config = result.unwrap();
        assert!(config.connection_limit.enabled);
        assert_eq!(config.connection_limit.max_connections, 500);
        assert!(!config.rate_limit.enabled);
        assert!(config.auth.enabled);
    }

    #[test]
    fn test_load_invalid_yaml() {
        let result = load_hot_reloadable_config(":::not: [valid yaml", &make_default_config());
        assert!(result.is_none());
    }

    #[test]
    fn tokens_alone_leave_auth_as_it_was() {
        for enabled in [true, false] {
            let mut current = make_default_config();
            current.auth.enabled = enabled;
            current.auth.tokens = vec!["old".to_string()];
            let load = |yaml: &str| load_hot_reloadable_config(yaml, &current).unwrap().auth;
            let auth = load("auth: {tokens: [new]}\n");
            assert_eq!(
                (auth.enabled, auth.tokens),
                (enabled, vec!["new".to_string()])
            );
            assert!(!load("auth: {enabled: false, tokens: [new]}\n").enabled);
        }
    }

    #[test]
    fn a_section_without_its_switch_does_not_turn_it_off() {
        let mut current = make_default_config();
        current.connection_limit.enabled = true;
        current.rate_limit.enabled = true;
        current.auth.header_name = "X-Key".to_string();
        let load = |yaml: &str| load_hot_reloadable_config(yaml, &current).unwrap();
        let config = load(
            "connection_limit: {per_ip_limit: 1}\nrate_limit: {max_tokens: 3}\nauth: {tokens: [a]}\n",
        );
        assert!(config.connection_limit.enabled);
        assert_eq!(config.connection_limit.per_ip_limit, Some(1));
        assert!(config.rate_limit.enabled);
        assert_eq!(config.rate_limit.max_tokens, 3.0);
        assert_eq!(config.auth.header_name, "X-Key");

        let off = load("connection_limit: {enabled: false}\nrate_limit: {enabled: false}\n");
        assert!(!off.connection_limit.enabled && !off.rate_limit.enabled);
    }

    #[test]
    fn values_startup_would_refuse_keep_the_current_config() {
        for yaml in [
            "connection_limit: {enabled: true, max_connections: 0}\n",
            "rate_limit: {enabled: true, refill_rate: -1}\n",
            "auth: {enabled: true}\n",
            "auth: {enabled: true, tokens: [a], header_name: 'X Token'}\n",
        ] {
            let loaded = load_hot_reloadable_config(yaml, &make_default_config());
            assert!(loaded.is_none(), "{yaml}");
        }
    }

    /// Editors, `sed -i` and ConfigMaps put a new file under the name, and the
    /// name may be missing for a moment.
    #[tokio::test]
    async fn every_change_is_applied_however_the_file_is_written() {
        let named = |name: &str| {
            std::env::temp_dir().join(format!("certstream-{name}-{}.yaml", std::process::id()))
        };
        let path = named("watched");
        let limit =
            |max: u32| format!("connection_limit: {{enabled: true, max_connections: {max}}}\n");
        std::fs::write(&path, limit(1)).unwrap();
        let manager = HotReloadManager::new(make_default_config());
        let cancel = CancellationToken::new();
        manager
            .clone()
            .start_watching(
                path.to_str().map(str::to_string),
                Duration::from_millis(5),
                cancel.clone(),
            )
            .unwrap();
        assert_eq!(manager.get().connection_limit.max_connections, 1);

        for max in 2..6 {
            if max % 2 == 0 {
                let new = named("watched-new");
                std::fs::write(&new, limit(max)).unwrap();
                std::fs::rename(&new, &path).unwrap();
            } else {
                std::fs::remove_file(&path).unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                std::fs::write(&path, limit(max)).unwrap();
            }
            let applied = tokio::time::timeout(Duration::from_secs(5), async {
                while manager.get().connection_limit.max_connections != max {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            assert!(applied.await.is_ok(), "change {max} was not applied");
        }

        cancel.cancel();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn test_load_empty_yaml_keeps_current() {
        // An empty YAML must not read as all-defaults, which
        // SILENTLY DISABLED auth/rate-limit even if they were on at startup.
        // Now an empty (or partial) YAML must preserve the current state.
        let mut current = make_default_config();
        current.auth.enabled = true;
        current.auth.tokens = vec!["startup-token".into()];
        current.rate_limit.enabled = true;

        let result = load_hot_reloadable_config("", &current);
        assert!(result.is_some());
        let cfg = result.unwrap();
        assert!(cfg.auth.enabled, "auth must NOT be silently disabled");
        assert_eq!(cfg.auth.tokens, vec!["startup-token".to_string()]);
        assert!(
            cfg.rate_limit.enabled,
            "rate-limit must NOT be silently disabled"
        );
    }

    #[test]
    fn test_partial_yaml_only_overrides_specified_sections() {
        // YAML that only sets connection_limit must not touch auth/rate_limit.
        let yaml = "connection_limit:\n  enabled: true\n  max_connections: 42\n";

        let mut current = make_default_config();
        current.auth.enabled = true;
        current.auth.tokens = vec!["startup-token".into()];
        current.rate_limit.enabled = true;

        let result = load_hot_reloadable_config(yaml, &current).unwrap();
        assert!(result.connection_limit.enabled);
        assert_eq!(result.connection_limit.max_connections, 42);
        assert!(result.auth.enabled, "auth must be preserved");
        assert!(result.rate_limit.enabled, "rate_limit must be preserved");
    }
}
