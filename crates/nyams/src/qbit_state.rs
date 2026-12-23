//! Persisted qBittorrent reconcile state (`qbit-state.json`, 0600,
//! atomic tmp+rename, best-effort). Two jobs, both avoiding a
//! harmful/useless write on every `nyams start`:
//!
//! - Login cooldown: rejected/banned logins recorded by credential
//!   fingerprint (URL+user+password, SHA-512; file is 0600 next to
//!   `.env`). Same credentials don't log in again during cooldown —
//!   repeated starts must not turn a wrong password into an IP ban.
//!   Changed credentials/URL bypass it; a proven login clears it;
//!   deleting the file is the manual escape hatch.
//! - Applied-client fingerprints: Servarr masks stored secrets in
//!   GETs (`********`), so the planner would PUT (and re-test the
//!   login) every start. The fingerprint of the last desired object
//!   written/seen-correct lets it skip that PUT when only the masked
//!   secret is unverifiable; any desired-field change forces a write.
//!
//! Missing/corrupt state = empty: worst case one extra login/PUT,
//! never a wedged start.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Rejected-credential cooldown (qBittorrent bans after ~5 failed
/// logins; one attempt per start reaches that in five starts).
pub(crate) const REJECTED_COOLDOWN_SECS: u64 = 15 * 60;
/// Ban cooldown (qBittorrent's default ban is one hour; retrying
/// inside it proves nothing and can re-trigger it).
pub(crate) const BANNED_COOLDOWN_SECS: u64 = 60 * 60;
const MAX_LOGIN_RECORDS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoginFailureKind {
    Rejected,
    Banned,
}

impl LoginFailureKind {
    pub(crate) fn cooldown_secs(self) -> u64 {
        match self {
            LoginFailureKind::Rejected => REJECTED_COOLDOWN_SECS,
            LoginFailureKind::Banned => BANNED_COOLDOWN_SECS,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            LoginFailureKind::Rejected => "rejected",
            LoginFailureKind::Banned => "banned",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "rejected" => Some(LoginFailureKind::Rejected),
            "banned" => Some(LoginFailureKind::Banned),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct LoginRecord {
    fingerprint: String,
    verify_base: String,
    kind: LoginFailureKind,
    at_unix: u64,
}

pub(crate) struct QbitState {
    path: PathBuf,
    logins: Vec<LoginRecord>,
    applied: BTreeMap<String, String>,
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn state_path(install_dir: &Path) -> PathBuf {
    install_dir.join("qbit-state.json")
}

impl QbitState {
    /// Load state; missing/corrupt = empty, expired/future-dated
    /// records pruned.
    pub(crate) fn load(install_dir: &Path) -> Self {
        Self::load_at(install_dir, now_unix())
    }

    fn load_at(install_dir: &Path, now: u64) -> Self {
        let path = state_path(install_dir);
        let mut state = QbitState {
            path,
            logins: Vec::new(),
            applied: BTreeMap::new(),
        };
        let Ok(text) = std::fs::read_to_string(&state.path) else {
            return state;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            return state;
        };
        if let Some(records) = value.get("loginFailures").and_then(|v| v.as_array()) {
            for record in records {
                let (Some(fingerprint), Some(verify_base), Some(kind), Some(at_unix)) = (
                    record.get("fingerprint").and_then(|v| v.as_str()),
                    record.get("verifyBase").and_then(|v| v.as_str()),
                    record
                        .get("kind")
                        .and_then(|v| v.as_str())
                        .and_then(LoginFailureKind::parse),
                    record.get("atUnix").and_then(|v| v.as_u64()),
                ) else {
                    continue;
                };
                if !fingerprint.is_empty() {
                    state.logins.push(LoginRecord {
                        fingerprint: fingerprint.to_string(),
                        verify_base: verify_base.to_string(),
                        kind,
                        at_unix,
                    });
                }
            }
        }
        if let Some(applied) = value.get("appliedClients").and_then(|v| v.as_object()) {
            for (key, fingerprint) in applied {
                if let Some(fingerprint) = fingerprint.as_str() {
                    if !fingerprint.is_empty() {
                        state.applied.insert(key.clone(), fingerprint.to_string());
                    }
                }
            }
        }
        state.prune(now);
        state
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn prune(&mut self, now: u64) {
        self.logins.retain(|record| {
            // Future-dated beyond clock skew: do not let a moved
            // clock wedge logins for the whole cooldown.
            record.at_unix <= now.saturating_add(300)
                && now.saturating_sub(record.at_unix) < record.kind.cooldown_secs()
        });
        if self.logins.len() > MAX_LOGIN_RECORDS {
            let excess = self.logins.len() - MAX_LOGIN_RECORDS;
            self.logins.drain(..excess);
        }
    }

    pub(crate) fn cooldown_remaining(
        &self,
        fingerprint: &str,
        now: u64,
    ) -> Option<(LoginFailureKind, u64)> {
        let record = self
            .logins
            .iter()
            .filter(|r| r.fingerprint == fingerprint)
            .max_by_key(|r| r.at_unix)?;
        if record.at_unix > now.saturating_add(300) {
            return None;
        }
        let elapsed = now.saturating_sub(record.at_unix);
        let cooldown = record.kind.cooldown_secs();
        if elapsed < cooldown {
            Some((record.kind, cooldown - elapsed))
        } else {
            None
        }
    }

    pub(crate) fn record_failure(
        &mut self,
        fingerprint: &str,
        verify_base: &str,
        kind: LoginFailureKind,
        now: u64,
    ) {
        self.logins.retain(|r| r.fingerprint != fingerprint);
        self.logins.push(LoginRecord {
            fingerprint: fingerprint.to_string(),
            verify_base: verify_base.to_string(),
            kind,
            at_unix: now,
        });
        self.prune(now);
        self.save();
    }

    /// A proven login clears all failure records for that qBittorrent.
    pub(crate) fn clear_logins_for(&mut self, verify_base: &str) {
        let before = self.logins.len();
        self.logins.retain(|r| r.verify_base != verify_base);
        if self.logins.len() != before {
            self.save();
        }
    }

    pub(crate) fn applied_fingerprint(&self, key: &str) -> Option<&str> {
        self.applied.get(key).map(String::as_str)
    }

    /// Remember the last-written desired-object fingerprint under `key`.
    pub(crate) fn record_applied(&mut self, key: &str, fingerprint: &str) {
        if self.applied.get(key).map(String::as_str) != Some(fingerprint) {
            self.applied
                .insert(key.to_string(), fingerprint.to_string());
            self.save();
        }
    }

    /// Atomic best-effort persist (0600, never through a symlink);
    /// failure loses memory only, never fails the start.
    fn save(&self) {
        let Some(parent) = self.path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return;
        }
        let value = serde_json::json!({
            "version": 1,
            "loginFailures": self.logins.iter().map(|r| serde_json::json!({
                "fingerprint": r.fingerprint,
                "verifyBase": r.verify_base,
                "kind": r.kind.as_str(),
                "atUnix": r.at_unix,
            })).collect::<Vec<_>>(),
            "appliedClients": self.applied,
        });
        let Ok(text) = serde_json::to_string(&value) else {
            return;
        };
        let tmp = parent.join(format!(".qbit-state.json.tmp-{}", std::process::id()));
        let write = (|| -> std::io::Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })();
        if write.is_err() || std::fs::rename(&tmp, &self.path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp_dir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-qbit-state-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn failure_cooldown_persists_expires_and_clears() {
        let dir = tmp_dir("cooldown");
        let now = 1_700_000_000;
        let mut state = QbitState::load_at(&dir, now);
        assert!(state.cooldown_remaining("fp-env", now).is_none());

        state.record_failure(
            "fp-env",
            "http://127.0.0.1:8080",
            LoginFailureKind::Rejected,
            now,
        );
        let state = QbitState::load_at(&dir, now + 60);
        let (kind, remaining) = state.cooldown_remaining("fp-env", now + 60).unwrap();
        assert_eq!(kind, LoginFailureKind::Rejected);
        assert_eq!(remaining, REJECTED_COOLDOWN_SECS - 60);
        assert!(state.cooldown_remaining("fp-fixed", now + 60).is_none());
        let state = QbitState::load_at(&dir, now + REJECTED_COOLDOWN_SECS);
        assert!(
            state
                .cooldown_remaining("fp-env", now + REJECTED_COOLDOWN_SECS)
                .is_none()
        );

        // Ban records use the longer cooldown and survive a
        // rejected record for another candidate; a proven login
        // clears both for that qBittorrent only.
        let mut state = QbitState::load_at(&dir, now);
        state.record_failure(
            "fp-env",
            "http://127.0.0.1:8080",
            LoginFailureKind::Banned,
            now,
        );
        state.record_failure(
            "fp-candidate",
            "http://127.0.0.1:8080",
            LoginFailureKind::Rejected,
            now,
        );
        state.record_failure(
            "fp-other",
            "http://nas.local:8080",
            LoginFailureKind::Rejected,
            now,
        );
        let (kind, remaining) = state
            .cooldown_remaining("fp-env", now + REJECTED_COOLDOWN_SECS)
            .unwrap();
        assert_eq!(kind, LoginFailureKind::Banned);
        assert_eq!(remaining, BANNED_COOLDOWN_SECS - REJECTED_COOLDOWN_SECS);
        state.clear_logins_for("http://127.0.0.1:8080");
        let state = QbitState::load_at(&dir, now + 60);
        assert!(state.cooldown_remaining("fp-env", now + 60).is_none());
        assert!(state.cooldown_remaining("fp-candidate", now + 60).is_none());
        assert!(state.cooldown_remaining("fp-other", now + 60).is_some());

        // 0600: fingerprints sit next to .env, same exposure class.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(state_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_future_state_never_wedges_logins() {
        let dir = tmp_dir("corrupt");
        std::fs::write(state_path(&dir), "not json").unwrap();
        let state = QbitState::load_at(&dir, 1_700_000_000);
        assert!(state.cooldown_remaining("fp", 1_700_000_000).is_none());
        assert!(state.applied_fingerprint("download-client:Sonarr").is_none());

        // Clock moved backwards after recording: ignore, don't wedge.
        let mut state = QbitState::load_at(&dir, 1_700_000_000);
        state.record_failure(
            "fp",
            "http://127.0.0.1:8080",
            LoginFailureKind::Banned,
            1_700_000_000,
        );
        assert!(state.cooldown_remaining("fp", 1_600_000_000).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn applied_fingerprints_persist_per_key() {
        let dir = tmp_dir("applied");
        let mut state = QbitState::load_at(&dir, 1_700_000_000);
        state.record_applied("download-client:Sonarr", "fp-1");
        state.record_applied("prowlarr-app:Sonarr", "fp-2");
        let state = QbitState::load_at(&dir, 1_700_000_000);
        assert_eq!(
            state.applied_fingerprint("download-client:Sonarr"),
            Some("fp-1")
        );
        assert_eq!(state.applied_fingerprint("prowlarr-app:Sonarr"), Some("fp-2"));
        assert!(state.applied_fingerprint("download-client:Radarr").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
