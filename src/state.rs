use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::StateRecovery;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LogState {
    pub current_index: u64,
    pub tree_size: u64,
    pub last_success: i64,
    /// Key hash of the log, which survives a change of its address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StateFile {
    version: u32,
    logs: std::collections::HashMap<String, LogState>,
}

/// A state file that exists but could not be turned into positions.
///
/// Carried out of `StateManager::new` rather than logged and swallowed so the
/// `state_recovery: fail` policy has something to refuse to start on.
#[derive(Debug, thiserror::Error)]
#[error("state file {path} is unusable: {source}")]
pub struct StateLoadError {
    pub path: String,
    #[source]
    pub source: StateLoadCause,
}

#[derive(Debug, thiserror::Error)]
pub enum StateLoadCause {
    #[error("read failed: {0}")]
    Read(#[from] std::io::Error),
    #[error("parse failed: {0}")]
    Parse(#[from] serde_json::Error),
}

pub struct StateManager {
    file_path: Option<String>,
    states: DashMap<String, LogState>,
    /// The key hash behind each URL, also of logs that have no record yet.
    log_ids: DashMap<String, String>,
    /// Position and tree size of logs, by id, whose URL now serves another log.
    displaced: DashMap<String, (u64, u64)>,
    dirty: AtomicBool,
    /// Held for a whole save. The last save before exit has to wait for one in
    /// progress, which the runtime would otherwise drop between two steps.
    saving: tokio::sync::Mutex<()>,
    /// When set, the position written to disk is the one a durable output has
    /// acknowledged, not the one the watcher has read. Saving the read
    /// position with a durable sink configured would let a restart skip
    /// entries that were read but never stored.
    ack_gate: arc_swap::ArcSwapOption<crate::nats::AckTracker>,
}

impl StateManager {
    /// Load the saved positions, applying `recovery` to a state file that is
    /// present but unusable. A missing file is a first run under either
    /// policy and is never an error.
    pub fn new(
        file_path: Option<String>,
        recovery: StateRecovery,
    ) -> Result<Arc<Self>, StateLoadError> {
        let manager = Arc::new(Self {
            file_path: file_path.clone(),
            states: DashMap::new(),
            log_ids: DashMap::new(),
            displaced: DashMap::new(),
            dirty: AtomicBool::new(false),
            saving: tokio::sync::Mutex::new(()),
            ack_gate: arc_swap::ArcSwapOption::empty(),
        });

        if let Some(ref path) = file_path
            && let Err(e) = manager.load_from_file(path)
        {
            match recovery {
                StateRecovery::Fail => return Err(e),
                StateRecovery::Fresh => {
                    warn!(
                        path = %path,
                        error = %e.source,
                        "state file unusable, starting from the log head \
                         (set ct_log.state_recovery: fail to refuse instead)"
                    );
                }
            }
        }

        Ok(manager)
    }

    fn load_from_file(&self, path: &str) -> Result<(), StateLoadError> {
        let fail = |source: StateLoadCause| StateLoadError {
            path: path.to_string(),
            source,
        };

        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                debug!(path = %path, "state file does not exist, starting fresh");
                return Ok(());
            }
            Err(e) => return Err(fail(e.into())),
        };
        let state_file = serde_json::from_str::<StateFile>(&content).map_err(|e| fail(e.into()))?;

        for (log_url, state) in state_file.logs {
            if let Some(log_id) = &state.log_id {
                self.log_ids.insert(log_url.clone(), log_id.clone());
            }
            self.states.insert(log_url, state);
        }
        info!(
            path = %path,
            logs = self.states.len(),
            "loaded state from file"
        );
        Ok(())
    }

    /// Persist acknowledged positions instead of read positions, and seed the
    /// tracker from what is already on disk — anything saved was acknowledged
    /// before it was written, so that is where each log's acknowledged prefix
    /// resumes.
    pub fn gate_saves_on_acks(&self, acks: Arc<crate::nats::AckTracker>) {
        for entry in self.states.iter() {
            acks.resume_at(entry.key(), entry.value().current_index);
        }
        self.ack_gate.store(Some(acks));
    }

    /// What to write for this log: the read position normally, and the
    /// acknowledged prefix when a durable output is gating saves.
    fn savable_index(&self, log_url: &str, read_index: u64) -> u64 {
        match self.ack_gate.load().as_ref() {
            Some(acks) => acks
                .acked_index(log_url)
                .map_or(read_index, |acked| acked.min(read_index)),
            None => read_index,
        }
    }

    /// Where a watcher starts reading: the position a save would write, so one
    /// started again in this process re-reads what the last one never queued.
    /// One that stopped before its first update left only the acknowledged one.
    pub fn get_index(&self, log_url: &str) -> Option<u64> {
        match self.states.get(log_url) {
            Some(s) => Some(self.savable_index(log_url, s.current_index)),
            None => self.ack_gate.load().as_ref()?.acked_index(log_url),
        }
    }

    /// Last persisted tree_size for this log, used by static-CT watchers to
    /// re-seed their rollback high-water across restarts.
    pub fn get_tree_size(&self, log_url: &str) -> Option<u64> {
        self.states.get(log_url).map(|s| s.tree_size)
    }

    /// Tie a URL to its log. Positions are keyed by URL, so a log listed under
    /// a new one takes over the furthest position saved under its others.
    pub fn identify(&self, log_url: &str, log_id: &str) {
        let position = |url: &str| {
            let index = self.get_index(url)?;
            Some((index, self.get_tree_size(url).unwrap_or(index)))
        };
        let before = self.log_ids.insert(log_url.to_string(), log_id.to_string());
        if let Some(other) = before.filter(|before| before != log_id) {
            if let Some(position) = position(log_url) {
                self.displaced.insert(other, position);
            }
            self.states.remove(log_url);
            if let Some(acks) = self.ack_gate.load().as_ref() {
                acks.forget(log_url);
            }
        }
        let moved = self
            .log_ids
            .iter()
            .filter(|entry| entry.value() == log_id && entry.key() != log_url)
            .filter_map(|entry| position(entry.key()))
            .chain(self.displaced.get(log_id).map(|entry| *entry))
            .max();
        if let Some((index, tree_size)) = moved
            && self.get_index(log_url) < Some(index)
        {
            self.update_index(log_url, index, tree_size);
            info!(log = %log_url, index, "resuming at the position saved under the log's other address");
        }
    }

    pub fn update_index(&self, log_url: &str, index: u64, tree_size: u64) {
        let now = chrono::Utc::now().timestamp();
        self.states.insert(
            log_url.to_string(),
            LogState {
                current_index: index,
                tree_size,
                last_success: now,
                // `save_to_file` fills it in from `log_ids`.
                log_id: None,
            },
        );
        self.dirty.store(true, Ordering::Relaxed);
    }

    pub async fn save_if_dirty(&self) {
        let _saving = self.saving.lock().await;
        // Clear the dirty flag *before* snapshotting so that any concurrent
        // update_index call during the save re-marks dirty and gets caught
        // by the next tick. If we cleared after the snapshot (the previous
        // behaviour), an update that landed between snapshot and clear would
        // be silently dropped from the next save's trigger.
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return;
        }

        if let Some(ref path) = self.file_path
            && !self.save_to_file(path).await
        {
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// Write `data` to `path` and call `sync_all()` before returning, so the
    /// bytes reach durable storage before the caller renames the file.
    async fn write_and_sync(path: &str, data: &[u8]) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .await?;
        file.write_all(data).await?;
        // `sync_all` drops the error of a write still under way.
        file.flush().await?;
        file.sync_all().await?;
        Ok(())
    }

    /// Returns true once the file holds every read position. False after a
    /// failed write, or while acknowledgements hold a position back.
    async fn save_to_file(&self, path: &str) -> bool {
        let mut logs = std::collections::HashMap::new();
        let mut held_back = false;
        for entry in self.states.iter() {
            let mut state = entry.value().clone();
            let read_index = state.current_index;
            state.current_index = self.savable_index(entry.key(), read_index);
            held_back |= state.current_index < read_index;
            state.log_id = self.log_ids.get(entry.key()).map(|id| id.clone());
            logs.insert(entry.key().clone(), state);
        }

        let state_file = StateFile { version: 1, logs };

        let content = match serde_json::to_string(&state_file) {
            Ok(c) => c,
            Err(e) => {
                error!(error = %e, "failed to serialize state");
                return false;
            }
        };

        let tmp_path = format!("{}.tmp", path);
        if let Err(e) = Self::write_and_sync(&tmp_path, content.as_bytes()).await {
            error!(tmp_path = %tmp_path, error = %e, "failed to write temp state file");
            return false;
        }

        match tokio::fs::rename(&tmp_path, path).await {
            Ok(_) => {
                debug!(path = %path, "saved state to file");
                !held_back
            }
            Err(e) => {
                error!(path = %path, error = %e, "failed to rename state file");
                let _ = tokio::fs::remove_file(&tmp_path).await;
                false
            }
        }
    }

    pub fn start_periodic_save(self: Arc<Self>, interval: Duration, cancel: CancellationToken) {
        let manager = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        info!("periodic save task stopping");
                        manager.save_if_dirty().await;
                        break;
                    }
                    _ = tick.tick() => {
                        manager.save_if_dirty().await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_state_path(name: &str) -> String {
        let file = format!("certstream_test_state_{name}_{}.json", std::process::id());
        std::env::temp_dir().join(file).display().to_string()
    }

    fn cleanup_file(path: &str) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(format!("{}.tmp", path));
    }

    #[test]
    fn test_new_without_file() {
        let manager = StateManager::new(None, StateRecovery::Fresh).unwrap();
        assert!(manager.get_index("some_log").is_none());
    }

    #[test]
    fn test_new_with_nonexistent_file() {
        let path = temp_state_path("nonexistent");
        cleanup_file(&path);
        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        assert!(manager.get_index("some_log").is_none());
        cleanup_file(&path);
    }

    #[test]
    fn test_update_and_get_index() {
        let manager = StateManager::new(None, StateRecovery::Fresh).unwrap();
        assert!(manager.get_index("log1").is_none());

        manager.update_index("log1", 100, 500);
        assert_eq!(manager.get_index("log1"), Some(100));

        manager.update_index("log1", 200, 600);
        assert_eq!(manager.get_index("log1"), Some(200));

        manager.update_index("log2", 50, 300);
        assert_eq!(manager.get_index("log2"), Some(50));
        assert_eq!(manager.get_index("log1"), Some(200));
    }

    #[test]
    fn test_dirty_flag() {
        let manager = StateManager::new(None, StateRecovery::Fresh).unwrap();
        assert!(!manager.dirty.load(Ordering::Relaxed));

        manager.update_index("log1", 100, 500);
        // After update, should be dirty
        assert!(manager.dirty.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_save_and_load_roundtrip() {
        let path = temp_state_path("roundtrip");
        cleanup_file(&path);

        // Create manager, add data, save
        {
            let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
            manager.update_index("https://log1.example.com", 100, 500);
            manager.update_index("https://log2.example.com", 200, 600);
            manager.save_if_dirty().await;
        }

        // Load into new manager
        {
            let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
            assert_eq!(manager.get_index("https://log1.example.com"), Some(100));
            assert_eq!(manager.get_index("https://log2.example.com"), Some(200));
        }

        cleanup_file(&path);
    }

    #[tokio::test]
    async fn test_save_if_dirty_skips_when_clean() {
        let path = temp_state_path("clean_skip");
        cleanup_file(&path);

        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        manager.save_if_dirty().await;
        assert!(!std::path::Path::new(&path).exists());

        cleanup_file(&path);
    }

    #[tokio::test]
    async fn test_save_clears_dirty_flag() {
        let path = temp_state_path("dirty_clear");
        cleanup_file(&path);

        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        manager.update_index("log1", 100, 500);
        assert!(manager.dirty.load(Ordering::Relaxed));

        manager.save_if_dirty().await;
        assert!(!manager.dirty.load(Ordering::Relaxed));

        cleanup_file(&path);
    }

    #[test]
    fn test_load_corrupt_file() {
        let path = temp_state_path("corrupt");
        cleanup_file(&path);
        fs::write(&path, "not valid json").unwrap();

        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        // Should start fresh, no crash
        assert!(manager.get_index("anything").is_none());

        cleanup_file(&path);
    }

    /// `state_recovery: fail` exists so a deployment that cares about
    /// continuity is told the saved position is gone instead of silently
    /// re-reading from the head.
    #[test]
    fn corrupt_file_is_an_error_under_fail_recovery() {
        let path = temp_state_path("corrupt_fail");
        cleanup_file(&path);
        fs::write(&path, "not valid json").unwrap();

        let Err(err) = StateManager::new(Some(path.clone()), StateRecovery::Fail) else {
            panic!("fail policy must refuse a corrupt state file");
        };
        assert_eq!(err.path, path);
        assert!(matches!(err.source, StateLoadCause::Parse(_)));

        cleanup_file(&path);
    }

    /// A first run has no state file. That is not corruption, and `fail` must
    /// not turn a fresh install into a startup failure.
    #[test]
    fn missing_file_is_not_a_failure_under_fail_recovery() {
        let path = temp_state_path("missing_fail");
        cleanup_file(&path);

        let Ok(manager) = StateManager::new(Some(path.clone()), StateRecovery::Fail) else {
            panic!("a missing state file is a first run, not an error");
        };
        assert!(manager.get_index("anything").is_none());

        cleanup_file(&path);
    }

    /// An unreadable (as opposed to unparseable) file takes the same path.
    #[test]
    #[cfg(unix)]
    fn unreadable_file_is_an_error_under_fail_recovery() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_state_path("unreadable_fail");
        cleanup_file(&path);
        fs::write(&path, "{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();

        // Running as root defeats the permission bits; skip rather than fail.
        if fs::read_to_string(&path).is_ok() {
            cleanup_file(&path);
            return;
        }

        let Err(err) = StateManager::new(Some(path.clone()), StateRecovery::Fail) else {
            panic!("fail policy must refuse an unreadable state file");
        };
        assert!(matches!(err.source, StateLoadCause::Read(_)));

        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
        cleanup_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn a_file_in_an_unreadable_directory_is_not_a_first_run() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_state_path("unreadable_dir");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let path = format!("{dir}/state.json");
        fs::write(&path, "{}").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_to_string(&path).is_ok();
        let loaded = StateManager::new(Some(path), StateRecovery::Fail);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        // Running as root defeats the permission bits.
        assert!(readable || loaded.is_err());
    }

    #[test]
    fn test_load_valid_state_file() {
        let path = temp_state_path("valid_load");
        cleanup_file(&path);

        let content = r#"{
            "version": 1,
            "logs": {
                "https://ct.example.com": {
                    "current_index": 42,
                    "tree_size": 1000,
                    "last_success": 1700000000
                }
            }
        }"#;
        fs::write(&path, content).unwrap();

        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        assert_eq!(manager.get_index("https://ct.example.com"), Some(42));

        cleanup_file(&path);
    }

    #[tokio::test]
    async fn test_periodic_save_stops_on_cancel() {
        let path = temp_state_path("periodic_cancel");
        cleanup_file(&path);

        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        manager.update_index("log1", 100, 500);

        let cancel = CancellationToken::new();
        manager
            .clone()
            .start_periodic_save(Duration::from_millis(50), cancel.clone());

        // Let it run a bit
        tokio::time::sleep(Duration::from_millis(100)).await;

        cancel.cancel();

        // State should have been saved (either periodic or shutdown flush)
        let saved = async {
            while !std::path::Path::new(&path).exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), saved)
            .await
            .expect("state file was not written");

        cleanup_file(&path);
    }

    /// After a catch-up jump the file still holds the acknowledged position,
    /// and moves over the skipped range once the records before it are stored.
    #[tokio::test]
    async fn test_saved_position_follows_acks_across_a_jump() {
        let path = temp_state_path("jump_acks");
        cleanup_file(&path);
        let url = "https://jump.example";
        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        let acks = Arc::new(crate::nats::AckTracker::default());
        manager.gate_saves_on_acks(Arc::clone(&acks));
        acks.resume_at(url, 100);
        let key: Arc<str> = Arc::from(url);
        let saved = || -> u64 {
            let content = fs::read_to_string(&path).unwrap();
            let state: StateFile = serde_json::from_str(&content).unwrap();
            state.logs[url].current_index
        };

        acks.record_ack(&key, 100);
        acks.record_skipped_range(&key, 102, 9_000);
        manager.update_index(url, 9_000, 9_500);
        manager.save_if_dirty().await;
        assert_eq!(saved(), 101, "record 101 is not stored yet");

        assert_eq!(
            manager.get_index(url),
            Some(101),
            "a watcher starting now has to read it"
        );

        acks.record_ack(&key, 101);
        manager.update_index(url, 9_000, 9_500);
        manager.save_if_dirty().await;
        assert_eq!(saved(), 9_000);

        cleanup_file(&path);
    }

    /// Acknowledgements arrive after the read they belong to. When no log reads
    /// anything more, nothing else asks for the save that records them.
    #[tokio::test]
    async fn acks_after_the_last_read_are_saved() {
        let path = temp_state_path("late_acks");
        cleanup_file(&path);
        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        let acks = Arc::new(crate::nats::AckTracker::default());
        manager.gate_saves_on_acks(Arc::clone(&acks));
        acks.resume_at("log1", 100);
        manager.update_index("log1", 102, 500);
        manager.save_if_dirty().await;

        let key: Arc<str> = Arc::from("log1");
        acks.record_ack(&key, 100);
        acks.record_ack(&key, 101);
        manager.save_if_dirty().await;
        let reloaded = StateManager::new(Some(path.clone()), StateRecovery::Fail).unwrap();
        assert_eq!(reloaded.get_index("log1"), Some(102));

        fs::remove_file(&path).unwrap();
        manager.save_if_dirty().await;
        assert!(
            !std::path::Path::new(&path).exists(),
            "nothing is left to save"
        );
        cleanup_file(&path);
    }

    /// A log's first watcher anchors the acknowledged position at the head. If
    /// it stops before its first batch, the next one has to start there too.
    #[test]
    fn a_log_without_a_record_resumes_at_its_acknowledged_position() {
        let manager = StateManager::new(None, StateRecovery::Fresh).unwrap();
        let acks = Arc::new(crate::nats::AckTracker::default());
        manager.gate_saves_on_acks(Arc::clone(&acks));
        assert_eq!(manager.get_index("log1"), None);

        acks.resume_at("log1", 2_000);
        assert_eq!(manager.get_index("log1"), Some(2_000));
    }

    #[tokio::test]
    async fn a_log_keeps_its_position_when_its_address_changes_between_runs() {
        let path = temp_state_path("moved_log");
        cleanup_file(&path);
        let first = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        first.identify("https://old.example", "id-a");
        first.identify("https://other.example", "id-b");
        first.update_index("https://old.example", 5_000, 6_000);
        first.update_index("https://other.example", 9_000, 9_000);
        first.save_if_dirty().await;

        let second = StateManager::new(Some(path.clone()), StateRecovery::Fail).unwrap();
        second.identify("https://new.example", "id-a");
        assert_eq!(second.get_index("https://new.example"), Some(5_000));
        assert_eq!(second.get_tree_size("https://new.example"), Some(6_000));

        // Moving back finds the older record of the first address.
        second.update_index("https://new.example", 7_000, 7_500);
        second.identify("https://old.example", "id-a");
        assert_eq!(second.get_index("https://old.example"), Some(7_000));
        // A record that is ahead stays.
        second.update_index("https://old.example", 7_100, 7_500);
        second.identify("https://old.example", "id-a");
        assert_eq!(second.get_index("https://old.example"), Some(7_100));

        second.identify("https://unseen.example", "id-c");
        assert_eq!(second.get_index("https://unseen.example"), None);
        cleanup_file(&path);
    }

    #[test]
    fn a_log_does_not_inherit_the_position_of_the_one_before_it_at_its_address() {
        for gated in [false, true] {
            let manager = StateManager::new(None, StateRecovery::Fresh).unwrap();
            manager.identify("https://a.example", "id-x");
            manager.update_index("https://a.example", 1_000, 1_200);
            if gated {
                manager.gate_saves_on_acks(Arc::default());
            }

            manager.identify("https://a.example", "id-y");
            assert_eq!(manager.get_index("https://a.example"), None);
            assert_eq!(manager.get_tree_size("https://a.example"), None);

            manager.identify("https://b.example", "id-x");
            assert_eq!(manager.get_index("https://b.example"), Some(1_000));
            assert_eq!(manager.get_tree_size("https://b.example"), Some(1_200));
        }
    }

    /// An older release has to be able to read the file after a downgrade.
    #[tokio::test]
    async fn log_ids_do_not_break_older_state_files_or_releases() {
        #[derive(Deserialize)]
        struct OldLogState {
            current_index: u64,
        }
        #[derive(Deserialize)]
        struct OldStateFile {
            logs: std::collections::HashMap<String, OldLogState>,
        }
        let path = temp_state_path("old_reader");
        cleanup_file(&path);
        // Written by a release that did not record ids; this log stays silent.
        let content = r#"{"version":1,"logs":{"https://log.example":
            {"current_index":42,"tree_size":50,"last_success":1700000000}}}"#;
        fs::write(&path, content).unwrap();
        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fail).unwrap();
        manager.identify("https://log.example", "id-a");
        manager.update_index("https://plain.example", 7, 8);
        manager.save_if_dirty().await;

        let content = fs::read_to_string(&path).unwrap();
        let old: OldStateFile = serde_json::from_str(&content).unwrap();
        assert_eq!(old.logs["https://log.example"].current_index, 42);
        let raw: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(raw["logs"]["https://log.example"]["log_id"], "id-a");
        assert!(raw["logs"]["https://plain.example"].get("log_id").is_none());
        cleanup_file(&path);
    }

    #[test]
    fn test_multiple_logs_state() {
        let manager = StateManager::new(None, StateRecovery::Fresh).unwrap();

        for i in 0..10 {
            manager.update_index(&format!("log_{}", i), i * 100, i * 1000);
        }

        for i in 0..10 {
            assert_eq!(manager.get_index(&format!("log_{}", i)), Some(i * 100));
        }
    }

    /// The rollback guard's `high_water_tree_size` is re-seeded from the state
    /// file on restart. Starting it at zero instead would let a shrunken tree
    /// through on the first poll after every restart.
    #[test]
    fn test_get_tree_size_after_reload() {
        let path = temp_state_path("tree_size_reload");
        cleanup_file(&path);

        // First "process": write a tree_size for a log.
        {
            let mgr = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
            mgr.update_index("https://static.example.com", 1000, 12_345_678);
            // Manually serialize since save_if_dirty is async
            let mut logs = std::collections::HashMap::new();
            for entry in mgr.states.iter() {
                logs.insert(entry.key().clone(), entry.value().clone());
            }
            let sf = StateFile { version: 1, logs };
            fs::write(&path, serde_json::to_string(&sf).unwrap()).unwrap();
        }

        // Second "process": load the same file, assert get_tree_size returns it.
        {
            let mgr = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
            assert_eq!(
                mgr.get_tree_size("https://static.example.com"),
                Some(12_345_678),
                "high_water must be reloadable across restart"
            );
            assert_eq!(mgr.get_index("https://static.example.com"), Some(1000),);
            // Unknown logs return None (not 0!) so the watcher falls back to fresh start.
            assert_eq!(mgr.get_tree_size("https://unknown.example.com"), None);
        }

        cleanup_file(&path);
    }

    #[tokio::test]
    async fn test_atomic_write_no_partial_file() {
        let path = temp_state_path("atomic");
        cleanup_file(&path);

        let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
        manager.update_index("log1", 100, 500);
        manager.save_if_dirty().await;

        // File should exist and be valid JSON
        let content = fs::read_to_string(&path).unwrap();
        let state: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(state["version"], 1);
        assert!(state["logs"]["log1"]["current_index"].as_u64() == Some(100));

        // Temp file should not exist
        assert!(!std::path::Path::new(&format!("{}.tmp", path)).exists());

        cleanup_file(&path);
    }

    /// What `main` does on a signal: the periodic task and the last save run at
    /// once, and the runtime goes away as soon as the last save returns.
    #[test]
    fn the_last_save_before_exit_reaches_the_file() {
        let path = temp_state_path("exit_save");
        cleanup_file(&path);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let manager = StateManager::new(Some(path.clone()), StateRecovery::Fresh).unwrap();
            let cancel = CancellationToken::new();
            manager
                .clone()
                .start_periodic_save(Duration::from_secs(30), cancel.clone());
            tokio::task::yield_now().await;
            manager.update_index("log1", 700, 900);
            cancel.cancel();
            // Lets the periodic task take the dirty flag first.
            tokio::task::yield_now().await;
            manager.save_if_dirty().await;
        });
        drop(runtime);

        let reloaded = StateManager::new(Some(path.clone()), StateRecovery::Fail).unwrap();
        assert_eq!(reloaded.get_index("log1"), Some(700));
        cleanup_file(&path);
    }
}
