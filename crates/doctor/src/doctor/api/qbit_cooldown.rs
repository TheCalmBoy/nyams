use super::qbit_target::{authority, QbitTarget};
use super::super::{Ctx, Outcome};
use nyams_arr::serde_json::{self, json, Value};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
mod tests;

/// Cooldown shared with reconcile via `qbit-state.json`: rejected 15m /
/// banned 60m. Doctor must respect/record it or repeated runs walk
/// into the ban. Matched by `verifyBase` (no fingerprint here) —
/// conservative: any recent failure suppresses login even if password
/// was fixed; `nyams start` still retries on credential change.
/// Doctor records as `doctor:<verifyBase>`; reconcile honours its ban.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QbitCooldownKind {
    Rejected,
    Banned,
}

impl QbitCooldownKind {
    fn as_str(self) -> &'static str {
        match self {
            QbitCooldownKind::Rejected => "rejected",
            QbitCooldownKind::Banned => "banned",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "rejected" => Some(QbitCooldownKind::Rejected),
            "banned" => Some(QbitCooldownKind::Banned),
            _ => None,
        }
    }
    fn cooldown_secs(self) -> u64 {
        match self {
            QbitCooldownKind::Rejected => 15 * 60,
            QbitCooldownKind::Banned => 60 * 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QbitCooldown {
    pub kind: QbitCooldownKind,
    pub remaining_secs: u64,
    pub verify_base: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `verifyBase` spellings reconcile may have recorded for this target.
pub fn qbit_verify_bases(ctx: &Ctx, target: &QbitTarget) -> Vec<String> {
    let scheme = if target.use_ssl { "https" } else { "http" };
    let base = |host: &str| {
        if target.url_base.is_empty() {
            format!("{scheme}://{}", authority(host, target.port))
        } else {
            format!(
                "{scheme}://{}/{}",
                authority(host, target.port),
                target.url_base
            )
        }
    };
    let mut bases = vec![base(&target.probe_host), base(&target.entered_host)];
    if target.this_machine || target.entered_private_ip {
        bases.push(base("127.0.0.1"));
    }
    if let Some(url) = ctx.get("QBITTORRENT_EXTERNAL_URL") {
        let url = url.trim().trim_end_matches('/');
        if !url.is_empty() {
            bases.push(url.to_string());
        }
    }
    bases.sort();
    bases.dedup();
    bases
}

/// Active cooldown in state text. Corrupt = empty (never wedge/false
/// cooldown); future-dated/expired records do not suppress.
pub fn qbit_cooldown_in_state(
    text: &str,
    bases: &[String],
    now: u64,
) -> Option<QbitCooldown> {
    let value: Value = serde_json::from_str(text).ok()?;
    let records = value.get("loginFailures")?.as_array()?;
    let mut best: Option<QbitCooldown> = None;
    for record in records {
        let (Some(verify_base), Some(kind), Some(at_unix)) = (
            record.get("verifyBase").and_then(Value::as_str),
            record
                .get("kind")
                .and_then(Value::as_str)
                .and_then(QbitCooldownKind::parse),
            record.get("atUnix").and_then(Value::as_u64),
        ) else {
            continue;
        };
        if !bases.iter().any(|b| b == verify_base) {
            continue;
        }
        if at_unix > now.saturating_add(300) {
            continue;
        }
        let elapsed = now.saturating_sub(at_unix);
        let cooldown = kind.cooldown_secs();
        if elapsed >= cooldown {
            continue;
        }
        let candidate = QbitCooldown {
            kind,
            remaining_secs: cooldown - elapsed,
            verify_base: verify_base.to_string(),
        };
        if best
            .as_ref()
            .map_or(true, |b| candidate.remaining_secs > b.remaining_secs)
        {
            best = Some(candidate);
        }
    }
    best
}

/// State text with doctor's record added, preserving other keys as
/// JSON. `None` = do not write (corrupt shape, or already covered —
/// never clobber reconcile's state).
pub fn qbit_state_with_doctor_record(
    text: Option<&str>,
    verify_base: &str,
    kind: QbitCooldownKind,
    now: u64,
) -> Option<String> {
    if let Some(existing) = text {
        if qbit_cooldown_in_state(existing, &[verify_base.to_string()], now).is_some() {
            return None;
        }
    }
    let record = json!({
        "fingerprint": format!("doctor:{verify_base}"),
        "verifyBase": verify_base,
        "kind": kind.as_str(),
        "atUnix": now,
    });
    let Some(existing) = text.filter(|t| !t.trim().is_empty()) else {
        return Some(
            json!({"version": 1, "loginFailures": [record], "appliedClients": {}})
                .to_string(),
        );
    };
    let mut value: Value = serde_json::from_str(existing).ok()?;
    let object = value.as_object_mut()?;
    match object.get_mut("loginFailures") {
        Some(Value::Array(records)) => records.push(record),
        Some(_) => return None,
        None => {
            object.insert("loginFailures".to_string(), Value::Array(vec![record]));
        }
    }
    Some(value.to_string())
}

fn qbit_state_path(ctx: &Ctx) -> Option<std::path::PathBuf> {
    if ctx.install_dir.as_os_str().is_empty() || !ctx.install_dir.is_dir() {
        return None;
    }
    Some(ctx.install_dir.join("qbit-state.json"))
}

pub(super) fn qbit_cooldown(ctx: &Ctx, target: &QbitTarget) -> Option<QbitCooldown> {
    let path = qbit_state_path(ctx)?;
    let text = std::fs::read_to_string(path).ok()?;
    qbit_cooldown_in_state(&text, &qbit_verify_bases(ctx, target), now_unix())
}

/// Record rejected/banned login. Best-effort atomic tmp+rename, 0600,
/// never through a symlink, never creates the install dir.
pub(super) fn record_qbit_cooldown(ctx: &Ctx, target: &QbitTarget, kind: QbitCooldownKind) {
    let Some(path) = qbit_state_path(ctx) else {
        return;
    };
    if std::fs::symlink_metadata(&path)
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return;
    }
    let existing = std::fs::read_to_string(&path).ok();
    let bases = qbit_verify_bases(ctx, target);
    // Record under the exact probe-host base when present.
    let scheme = if target.use_ssl { "https" } else { "http" };
    let probe_base = if target.url_base.is_empty() {
        format!("{scheme}://{}", target.probe_authority())
    } else {
        format!("{scheme}://{}/{}", target.probe_authority(), target.url_base)
    };
    let verify_base = if bases.iter().any(|b| b == &probe_base) {
        probe_base
    } else {
        bases.into_iter().next().unwrap_or(probe_base)
    };
    let Some(updated) =
        qbit_state_with_doctor_record(existing.as_deref(), &verify_base, kind, now_unix())
    else {
        return;
    };
    let tmp = ctx
        .install_dir
        .join(format!(".qbit-state.json.tmp-{}", std::process::id()));
    let write = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(updated.as_bytes())?;
        file.sync_all()
    })();
    if write.is_err() || std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Failure to record from a finished outcome, if login/ban just failed.
pub(super) fn doctor_login_failure_kind(outcome: &Outcome) -> Option<QbitCooldownKind> {
    if outcome.detail.contains("login failed (Fails.)")
        || outcome.detail.contains("login failed (HTTP 401)")
    {
        Some(QbitCooldownKind::Rejected)
    } else if outcome.detail.contains("this IP is banned") {
        Some(QbitCooldownKind::Banned)
    } else {
        None
    }
}
