//! Persistent operation records + append-only audit log + pure
//! plan/diff preview (P0 trust core: Komodo/Arcane operations model,
//! Profilarr/comquad plan-before-apply, clean-room).
//!
//! Records live in `<install>/operations.json` (0600, atomic rename,
//! last [`MAX_OPERATIONS`]); every transition also appends one JSON
//! line to `<install>/operations-audit.log` (0600, append-only).
//! Persistence is best-effort like `jobs`: a failed write keeps an
//! in-memory copy and never fails the operation it describes.
//! `jobs.json` stays the human Activity ring; this is the record
//! cancel/retry/state read. Statuses: queued/running/completed/
//! failed/cancelled. A dashboard restart repairs still-queued/
//! running records to failed ("interrupted") — never stale-running.
//!
//! Retry replays the stored action descriptor (`kind`/`service`/
//! `enabled` only). Confirm-gated actions (destroy/restore/
//! podman-migrate) and config saves (body may carry secrets) store
//! no replayable descriptor: retry refuses honestly and names the
//! fresh confirmation / re-submit needed. Confirmations and secret
//! values are never persisted here; error/detail text is redacted.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_OPERATIONS: usize = 200;
const MAX_FILE_BYTES: u64 = 512 * 1024;
const MAX_LABEL_CHARS: usize = 200;
const MAX_DETAIL_CHARS: usize = 2_000;
/// Audit rotation guard: past this, the log is renamed to `.1`
/// (one generation kept) so a chatty failure cannot fill the disk.
/// Append-only within a generation; rotation is itself audited in
/// the fresh file.
const MAX_AUDIT_BYTES: u64 = 2 * 1024 * 1024;

pub const QUEUED: &str = "queued";
pub const RUNNING: &str = "running";
pub const COMPLETED: &str = "completed";
pub const FAILED: &str = "failed";
pub const CANCELLED: &str = "cancelled";

#[derive(Debug, Clone, PartialEq)]
pub struct Operation {
    pub id: u64,
    pub label: String,
    pub status: String,
    /// Replayable action descriptor, or `None` (config save /
    /// confirm-gated / internal). Never contains confirm/secrets.
    pub action: Option<Value>,
    pub queued_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub detail: String,
    pub error: Option<String>,
    pub attempt: u32,
    pub retry_of: Option<u64>,
}

impl Operation {
    pub fn can_cancel(&self) -> bool {
        self.status == QUEUED
    }
    pub fn can_retry(&self) -> bool {
        matches!(self.status.as_str(), FAILED | CANCELLED) && retry_action(self).is_ok()
    }
    /// API/state shape. `when`/`detail` keep the Activity-row
    /// contract the UI already renders from `jobs`.
    pub fn to_value(&self) -> Value {
        json!({
            "id": format!("op-{}", self.id),
            "operationId": self.id,
            "label": self.label,
            "status": self.status,
            "when": match self.status.as_str() {
                QUEUED => "queued".to_string(),
                RUNNING => "now".to_string(),
                _ => display_ts(self.finished_at.unwrap_or(self.queued_at)),
            },
            "detail": if self.status == FAILED {
                self.error.clone().unwrap_or_else(|| self.detail.clone())
            } else { self.detail.clone() },
            "error": self.error,
            "action": self.action,
            "queuedAt": self.queued_at,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "attempt": self.attempt,
            "retryOf": self.retry_of,
            "canCancel": self.can_cancel(),
            "canRetry": self.can_retry(),
        })
    }
    fn from_value(v: &Value) -> Option<Operation> {
        let o = v.as_object()?;
        let status = o.get("status")?.as_str()?;
        if !matches!(status, QUEUED | RUNNING | COMPLETED | FAILED | CANCELLED) {
            return None;
        }
        Some(Operation {
            id: o.get("operationId").or_else(|| o.get("id"))?.as_u64()?,
            label: truncate(o.get("label")?.as_str()?, MAX_LABEL_CHARS),
            status: status.to_string(),
            action: o.get("action").filter(|a| a.is_object()).cloned(),
            queued_at: o.get("queuedAt").and_then(Value::as_u64).unwrap_or(0),
            started_at: o.get("startedAt").and_then(Value::as_u64),
            finished_at: o.get("finishedAt").and_then(Value::as_u64),
            detail: truncate(
                o.get("detail").and_then(Value::as_str).unwrap_or_default(),
                MAX_DETAIL_CHARS,
            ),
            error: o
                .get("error")
                .and_then(Value::as_str)
                .map(|e| truncate(e, MAX_DETAIL_CHARS)),
            attempt: o
                .get("attempt")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .clamp(1, 1_000) as u32,
            retry_of: o.get("retryOf").and_then(Value::as_u64),
        })
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `YYYY-MM-DD HH:MM UTC`, std-only (same civil-from-days as jobs).
fn display_ts(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let (hh, mm) = (rem / 3_600, (rem % 3_600) / 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC")
}

fn truncate(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// True for env/field names whose values must never be shown.
pub fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    [
        "PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY",
        "PRIVATE", "CREDENTIAL", "_KEY", "AUTH",
    ]
    .iter()
    .any(|m| k.contains(m))
}

/// Mask secret-looking assignments / URL userinfo in free text
/// before it is persisted or shown. Best-effort defence in depth:
/// descriptors never carry secrets, but error text might quote one.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(|c: char| c.is_whitespace() || c == ',') {
        let trimmed = token.trim_end_matches(|c: char| c.is_whitespace() || c == ',');
        let suffix = &token[trimmed.len()..];
        out.push_str(&redact_token(trimmed));
        out.push_str(suffix);
    }
    out
}

fn redact_token(token: &str) -> String {
    // URL userinfo: scheme://user:pass@host -> scheme://***@host
    if let Some((scheme, rest)) = token.split_once("://") {
        if let Some((userinfo, host)) = rest.split_once('@') {
            if userinfo.contains(':') {
                return format!("{scheme}://***@{host}");
            }
        }
    }
    // KEY=value / "key": "value" / key: value for secret keys.
    for sep in ['=', ':'] {
        if let Some((key, value)) = token.split_once(sep) {
            let key_clean = key.trim_matches(|c| c == '"' || c == '\'' || c == '{');
            if !value.is_empty() && is_secret_key(key_clean) {
                return format!("{key}{sep}***");
            }
        }
    }
    token.to_string()
}

// ---- store -----------------------------------------------------------

static STORE_LOCK: Mutex<()> = Mutex::new(());
static MEMORY: Mutex<Option<(PathBuf, Vec<Operation>)>> = Mutex::new(None);

fn store_path(dir: &Path) -> PathBuf {
    dir.join("operations.json")
}
fn audit_path(dir: &Path) -> PathBuf {
    dir.join("operations-audit.log")
}

fn memory_for(dir: &Path) -> Vec<Operation> {
    match MEMORY.lock() {
        Ok(mem) => match &*mem {
            Some((d, ops)) if d == dir => ops.clone(),
            _ => Vec::new(),
        },
        Err(_) => Vec::new(),
    }
}

fn read_disk(dir: &Path) -> Vec<Operation> {
    let Ok(file) = std::fs::File::open(store_path(dir)) else {
        return Vec::new();
    };
    let mut text = String::new();
    if file.take(MAX_FILE_BYTES + 1).read_to_string(&mut text).is_err()
        || text.len() as u64 > MAX_FILE_BYTES
    {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let start = items.len().saturating_sub(MAX_OPERATIONS);
    items[start..]
        .iter()
        .filter_map(Operation::from_value)
        .collect()
}

fn load(dir: &Path) -> Vec<Operation> {
    let disk = read_disk(dir);
    if disk.is_empty() {
        memory_for(dir)
    } else {
        disk
    }
}

/// Atomic 0600 persist (O_EXCL unique temp, symlink never followed).
fn write_disk(dir: &Path, ops: &[Operation]) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let values: Vec<Value> = ops.iter().map(Operation::to_value).collect();
    let Ok(text) = serde_json::to_string(&values) else {
        return;
    };
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".operations.json.tmp-{}-{seq}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return,
        };
        if file.write_all(text.as_bytes()).is_err() || file.sync_all().is_err() {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        drop(file);
        if std::fs::rename(&tmp, store_path(dir)).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        return;
    }
}

fn save(dir: &Path, ops: &mut Vec<Operation>) {
    if ops.len() > MAX_OPERATIONS {
        ops.drain(..ops.len() - MAX_OPERATIONS);
    }
    write_disk(dir, ops);
    if let Ok(mut mem) = MEMORY.lock() {
        *mem = Some((dir.to_path_buf(), ops.clone()));
    }
}

/// Append one audit line. Best-effort: returns whether it landed.
pub fn audit(dir: &Path, op: &Operation, event: &str) -> bool {
    let _ = std::fs::create_dir_all(dir);
    let path = audit_path(dir);
    let mut rotated = false;
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_AUDIT_BYTES) {
        rotated = std::fs::rename(&path, dir.join("operations-audit.log.1")).is_ok();
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let Ok(mut file) = opts.open(&path) else {
        return false;
    };
    if rotated {
        let line = json!({"ts": now_secs(), "event": "audit-rotated",
                          "detail": "previous log kept as operations-audit.log.1"});
        let _ = writeln!(file, "{line}");
    }
    let line = json!({
        "ts": now_secs(), "operationId": op.id, "event": event,
        "label": op.label, "status": op.status, "attempt": op.attempt,
        "retryOf": op.retry_of,
        "error": op.error.as_deref().map(redact),
    });
    writeln!(file, "{line}").is_ok() && file.sync_all().is_ok()
}

/// Create a queued record (id allocated from the persisted ring, so
/// ids survive restarts and never collide with history).
pub fn create(
    dir: &Path,
    label: &str,
    action: Option<Value>,
    retry_of: Option<u64>,
    attempt: u32,
) -> Operation {
    let _guard = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut ops = load(dir);
    let id = ops.iter().map(|o| o.id).max().unwrap_or(0) + 1;
    let op = Operation {
        id,
        label: truncate(label, MAX_LABEL_CHARS),
        status: QUEUED.into(),
        action,
        queued_at: now_secs(),
        started_at: None,
        finished_at: None,
        detail: String::new(),
        error: None,
        attempt: attempt.max(1),
        retry_of,
    };
    ops.push(op.clone());
    save(dir, &mut ops);
    audit(dir, &op, "queued");
    op
}

/// Transition one record; unknown id is a no-op returning `None`.
/// `detail`/`error` are redacted + capped before persisting.
pub fn transition(
    dir: &Path,
    id: u64,
    status: &str,
    detail: &str,
    error: Option<&str>,
) -> Option<Operation> {
    let _guard = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut ops = load(dir);
    let op = ops.iter_mut().find(|o| o.id == id)?;
    op.status = status.to_string();
    match status {
        RUNNING => {
            op.started_at = Some(now_secs());
            op.detail = "operation in progress".into();
        }
        COMPLETED | FAILED | CANCELLED => {
            op.finished_at = Some(now_secs());
            if op.started_at.is_none() && status != CANCELLED {
                op.started_at = Some(op.queued_at);
            }
        }
        _ => {}
    }
    if !detail.is_empty() {
        op.detail = truncate(&redact(detail), MAX_DETAIL_CHARS);
    }
    op.error = error.map(|e| truncate(&redact(e), MAX_DETAIL_CHARS));
    let op = op.clone();
    save(dir, &mut ops);
    audit(dir, &op, status);
    Some(op)
}

pub fn get(dir: &Path, id: u64) -> Option<Operation> {
    load(dir).into_iter().find(|o| o.id == id)
}

/// Newest-first records.
pub fn list(dir: &Path) -> Vec<Operation> {
    let mut ops = load(dir);
    ops.reverse();
    ops
}

/// Dashboard-start repair: records left queued/running by a dead
/// process become failed/interrupted (Arcane). Call only after the
/// dashboard has successfully bound its port, so a second dashboard
/// that fails to bind never touches the live one's records.
pub fn repair_interrupted(dir: &Path) -> usize {
    let stale: Vec<u64> = load(dir)
        .iter()
        .filter(|o| matches!(o.status.as_str(), QUEUED | RUNNING))
        .map(|o| o.id)
        .collect();
    for id in &stale {
        transition(
            dir,
            *id,
            FAILED,
            "interrupted by dashboard restart; nothing was resumed automatically — retry if still wanted",
            Some("interrupted by dashboard restart"),
        );
    }
    stale.len()
}

/// The replayable action for a retry, or an honest refusal.
/// Confirm-gated kinds are refused even if a descriptor somehow
/// exists: a retry click is not a typed confirmation.
pub fn retry_action(op: &Operation) -> Result<Value, String> {
    if !matches!(op.status.as_str(), FAILED | CANCELLED) {
        return Err(format!(
            "operation {} is {}; only failed or cancelled operations can be retried",
            op.id, op.status
        ));
    }
    let Some(action) = &op.action else {
        return Err(format!(
            "\"{}\" cannot be retried automatically: it needs fresh input \
             (a typed confirmation or the original form). Re-run it from \
             the dashboard instead.",
            op.label
        ));
    };
    let kind = action.get("kind").and_then(Value::as_str).unwrap_or("");
    if matches!(kind, "destroy" | "restore" | "podman-migrate") {
        return Err(format!(
            "\"{}\" needs its typed confirmation again; retry never \
             replays a confirmation. Re-run it from the dashboard.",
            op.label
        ));
    }
    if kind.is_empty() {
        return Err(format!("\"{}\" has no replayable action recorded", op.label));
    }
    Ok(action.clone())
}

// ---- plan / diff preview (pure) --------------------------------------

fn parse_env(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ => line,
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if key.is_empty() {
                continue;
            }
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(value);
            out.insert(key.to_string(), value.to_string());
        }
    }
    out
}

fn shown_value(key: &str, value: Option<&String>) -> Value {
    match value {
        None => Value::Null,
        Some(v) if is_secret_key(key) => {
            json!(if v.is_empty() { "(empty)" } else { "***" })
        }
        Some(v) => json!(redact(v)),
    }
}

/// Service blocks from generated compose YAML: `services:` at
/// column 0, names at indent 2, fields at indent 4. Tolerant of
/// hand edits; anything unparseable just yields fewer services and
/// the whole-file `changed` flag still tells the truth.
fn compose_services(text: &str) -> BTreeMap<String, (String, BTreeMap<String, String>)> {
    let mut out: BTreeMap<String, (String, BTreeMap<String, String>)> = BTreeMap::new();
    let mut in_services = false;
    let mut current: Option<String> = None;
    let mut current_field: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) && !line.trim().is_empty() {
            in_services = line.trim_end() == "services:";
            current = None;
            current_field = None;
            continue;
        }
        if !in_services {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indent == 2 && trimmed.ends_with(':') && !trimmed.starts_with('-') {
            let name = trimmed.trim_end_matches(':').trim().to_string();
            current_field = None;
            if !name.is_empty() {
                out.entry(name.clone()).or_default();
                current = Some(name);
            }
            continue;
        }
        if let Some(name) = &current {
            let entry = out.entry(name.clone()).or_default();
            entry.0.push_str(line);
            entry.0.push('\n');
            if indent == 4 {
                if let Some((field, _)) = trimmed.split_once(':') {
                    let field = field.trim().to_string();
                    if !field.is_empty() && !field.starts_with('-') {
                        entry.1.entry(field.clone()).or_default();
                        current_field = Some(field);
                    }
                }
            }
            if let Some(field) = &current_field {
                if let Some(block) = entry.1.get_mut(field) {
                    block.push_str(line);
                    block.push('\n');
                }
            }
        }
    }
    out
}

/// Pure diff: desired (rendered from config, in memory) vs actual
/// files on disk. Mutates nothing. Secrets are redacted; changed
/// compose services name the differing top-level fields only, never
/// raw lines (environment blocks can carry credentials).
pub fn plan_diff(
    desired_env: &str,
    actual_env: Option<&str>,
    desired_compose: &str,
    actual_compose: Option<&str>,
    mut warnings: Vec<String>,
) -> Value {
    let desired = parse_env(desired_env);
    let actual = actual_env.map(parse_env).unwrap_or_default();
    if actual_env.is_none() {
        warnings.push(".env does not exist yet; Apply/start will create it".into());
    }
    let mut env_changes: Vec<Value> = Vec::new();
    for (key, want) in &desired {
        match actual.get(key) {
            None => env_changes.push(json!({
                "key": key, "change": "added",
                "from": Value::Null, "to": shown_value(key, Some(want)),
            })),
            Some(have) if have != want => env_changes.push(json!({
                "key": key, "change": "changed",
                "from": shown_value(key, Some(have)),
                "to": shown_value(key, Some(want)),
            })),
            _ => {}
        }
    }
    for key in actual.keys() {
        if !desired.contains_key(key) {
            env_changes.push(json!({
                "key": key, "change": "removed",
                "from": shown_value(key, actual.get(key)), "to": Value::Null,
            }));
        }
    }
    env_changes.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));

    let want_svcs = compose_services(desired_compose);
    let have_svcs = actual_compose.map(compose_services).unwrap_or_default();
    if actual_compose.is_none() {
        warnings
            .push("podman-compose.yml does not exist yet; Apply/start will create it".into());
    }
    let added: Vec<&String> = want_svcs.keys().filter(|n| !have_svcs.contains_key(*n)).collect();
    let removed: Vec<&String> = have_svcs.keys().filter(|n| !want_svcs.contains_key(*n)).collect();
    let mut changed: Vec<Value> = Vec::new();
    for (name, (want_block, want_fields)) in &want_svcs {
        if let Some((have_block, have_fields)) = have_svcs.get(name) {
            if want_block != have_block {
                let mut fields: Vec<&String> = want_fields
                    .iter()
                    .filter(|(f, v)| have_fields.get(*f) != Some(*v))
                    .map(|(f, _)| f)
                    .chain(have_fields.keys().filter(|f| !want_fields.contains_key(*f)))
                    .collect();
                fields.sort();
                fields.dedup();
                changed.push(json!({"name": name, "fields": fields}));
            }
        }
    }
    let compose_changed = actual_compose != Some(desired_compose);
    if compose_changed && added.is_empty() && removed.is_empty() && changed.is_empty() {
        warnings.push(
            "podman-compose.yml differs outside service blocks (hand edit or \
             generator change); Apply/start regenerates the whole file"
                .into(),
        );
    }
    let env_changed = !env_changes.is_empty();
    let mut summary = Map::new();
    summary.insert("envKeysChanged".into(), json!(env_changes.len()));
    summary.insert("servicesAdded".into(), json!(added.len()));
    summary.insert("servicesRemoved".into(), json!(removed.len()));
    summary.insert("servicesChanged".into(), json!(changed.len()));
    json!({
        "ok": true,
        "mutates": false,
        "inSync": !env_changed && !compose_changed,
        "summary": summary,
        "env": {"changed": env_changed, "changes": env_changes},
        "compose": {
            "changed": compose_changed,
            "servicesAdded": added,
            "servicesRemoved": removed,
            "servicesChanged": changed,
        },
        "warnings": warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static SEQ: AtomicUsize = AtomicUsize::new(0);
    fn tmp(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-operations-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lifecycle_persists_with_timestamps_and_audit() {
        let dir = tmp("lifecycle");
        let op = create(
            &dir,
            "Enable ferrofin",
            Some(json!({"kind": "toggle", "service": "ferrofin", "enabled": true})),
            None,
            1,
        );
        assert_eq!(op.status, QUEUED);
        assert!(op.queued_at > 0 && op.can_cancel() && !op.can_retry());
        transition(&dir, op.id, RUNNING, "", None).unwrap();
        let done = transition(&dir, op.id, COMPLETED, "ferrofin enabled", None).unwrap();
        assert!(done.started_at.is_some() && done.finished_at.is_some());
        assert_eq!(done.error, None);
        // Reload from disk (fresh read path), newest first.
        let listed = list(&dir);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, COMPLETED);
        assert_eq!(listed[0].to_value()["canRetry"], false);
        let audit = std::fs::read_to_string(audit_path(&dir)).unwrap();
        let events: Vec<&str> = audit
            .lines()
            .map(|l| {
                if l.contains("\"queued\"") { "queued" }
                else if l.contains("\"running\"") { "running" }
                else { "completed" }
            })
            .collect();
        assert_eq!(events, vec!["queued", "running", "completed"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in [store_path(&dir), audit_path(&dir)] {
                assert_eq!(
                    std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{f:?} must be 0600"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failure_records_redacted_error_and_retry_rules() {
        let dir = tmp("retry");
        let op = create(
            &dir,
            "Start sonarr",
            Some(json!({"kind": "start", "service": "sonarr"})),
            None,
            1,
        );
        let failed = transition(
            &dir,
            op.id,
            FAILED,
            "",
            Some("SONARR_API_KEY=supersecretvalue failed via http://user:hunter2@127.0.0.1:8989"),
        )
        .unwrap();
        let err = failed.error.clone().unwrap();
        assert!(!err.contains("supersecretvalue") && !err.contains("hunter2"), "{err}");
        assert!(failed.can_retry());
        assert_eq!(retry_action(&failed).unwrap()["kind"], "start");

        // Confirm-gated and descriptor-less ops refuse honestly.
        let destroy = create(
            &dir,
            "Destroy sonarr",
            Some(json!({"kind": "destroy", "service": "sonarr"})),
            None,
            1,
        );
        let destroy = transition(&dir, destroy.id, FAILED, "", Some("boom")).unwrap();
        assert!(!destroy.can_retry());
        assert!(retry_action(&destroy).unwrap_err().contains("typed confirmation"));
        let save = create(&dir, "Save configuration", None, None, 1);
        let save = transition(&dir, save.id, CANCELLED, "cancelled while queued", None).unwrap();
        assert!(retry_action(&save).unwrap_err().contains("fresh input"));
        // Running/completed are not retryable.
        let running = create(&dir, "Update stack", Some(json!({"kind": "update"})), None, 1);
        let running = transition(&dir, running.id, RUNNING, "", None).unwrap();
        assert!(retry_action(&running).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_repair_and_id_continuity() {
        let dir = tmp("repair");
        let a = create(&dir, "Enable holyarrs", None, None, 1);
        let b = create(&dir, "Make ferrofin primary", None, None, 1);
        transition(&dir, b.id, RUNNING, "", None);
        let c = create(&dir, "Back up now", None, None, 1);
        transition(&dir, c.id, COMPLETED, "done", None);
        assert_eq!(repair_interrupted(&dir), 2);
        assert_eq!(get(&dir, a.id).unwrap().status, FAILED);
        assert!(get(&dir, a.id).unwrap().error.unwrap().contains("interrupted"));
        assert_eq!(get(&dir, c.id).unwrap().status, COMPLETED);
        // Next id continues past history, never reuses.
        let d = create(&dir, "Start stack", None, Some(a.id), 2);
        assert!(d.id > c.id && d.retry_of == Some(a.id) && d.attempt == 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_store_is_empty_not_fatal() {
        let dir = tmp("corrupt");
        std::fs::write(store_path(&dir), "not json {{{").unwrap();
        assert!(read_disk(&dir).is_empty());
        let op = create(&dir, "Start stack", None, None, 1);
        assert_eq!(get(&dir, op.id).unwrap().label, "Start stack");
        let _ = std::fs::remove_dir_all(&dir);
    }

    const COMPOSE_A: &str = "services:\n  ferrofin:\n    image: ghcr.io/example/ferrofin:latest\n    ports:\n      - \"127.0.0.1:8097:8096\"\n  holyarrs:\n    image: docker.io/holyarrs/holyarrs:latest\nnetworks:\n  nyams:\n    name: nyams\n";
    const COMPOSE_B: &str = "services:\n  ferrofin:\n    image: ghcr.io/example/ferrofin:latest\n    ports:\n      - \"0.0.0.0:8097:8096\"\n  sonarr:\n    image: docker.io/linuxserver/sonarr:latest\nnetworks:\n  nyams:\n    name: nyams\n";

    #[test]
    fn plan_diff_env_and_compose_redacted() {
        let desired_env = "PRIMARY_MEDIA_SERVER=ferrofin\nPRIMARY_ARR_STACK=holyarrs\nSONARR_API_KEY=newsecretvalue\nLAN_SERVICES=ferrofin,seerr\n";
        let actual_env = "PRIMARY_MEDIA_SERVER=jellyfin\nSONARR_API_KEY=oldsecretvalue\nLEGACY_KEY=gone\nLAN_SERVICES=ferrofin,seerr\n";
        let plan = plan_diff(
            desired_env,
            Some(actual_env),
            COMPOSE_A,
            Some(COMPOSE_B),
            vec!["trial stack".into()],
        );
        assert_eq!(plan["mutates"], false);
        assert_eq!(plan["inSync"], false);
        let text = plan.to_string();
        assert!(!text.contains("newsecretvalue") && !text.contains("oldsecretvalue"), "{text}");
        let changes = plan["env"]["changes"].as_array().unwrap();
        let by_key = |k: &str| changes.iter().find(|c| c["key"] == k).unwrap().clone();
        assert_eq!(by_key("PRIMARY_MEDIA_SERVER")["change"], "changed");
        assert_eq!(by_key("PRIMARY_MEDIA_SERVER")["from"], "jellyfin");
        assert_eq!(by_key("PRIMARY_MEDIA_SERVER")["to"], "ferrofin");
        assert_eq!(by_key("PRIMARY_ARR_STACK")["change"], "added");
        assert_eq!(by_key("LEGACY_KEY")["change"], "removed");
        assert_eq!(by_key("SONARR_API_KEY")["to"], "***");
        assert!(changes.iter().all(|c| c["key"] != "LAN_SERVICES"));
        assert_eq!(plan["compose"]["servicesAdded"], json!(["holyarrs"]));
        assert_eq!(plan["compose"]["servicesRemoved"], json!(["sonarr"]));
        assert_eq!(
            plan["compose"]["servicesChanged"],
            json!([{"name": "ferrofin", "fields": ["ports"]}])
        );
        assert_eq!(plan["warnings"][0], "trial stack");
    }

    #[test]
    fn plan_diff_in_sync_and_missing_files() {
        let plan = plan_diff("A=1\n", Some("A=1\n"), COMPOSE_A, Some(COMPOSE_A), vec![]);
        assert_eq!(plan["inSync"], true);
        assert_eq!(plan["summary"]["envKeysChanged"], 0);
        let fresh = plan_diff("A=1\n", None, COMPOSE_A, None, vec![]);
        assert_eq!(fresh["inSync"], false);
        assert_eq!(fresh["compose"]["servicesAdded"], json!(["ferrofin", "holyarrs"]));
        assert!(fresh["warnings"].as_array().unwrap().len() >= 2);
    }
}
