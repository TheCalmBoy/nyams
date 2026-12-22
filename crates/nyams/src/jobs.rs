//! Recent-activity ring: the last [`MAX_JOBS`] operations nyams ran
//! (update, backup, configure, service actions), shown in the dashboard
//! Activity view. Persisted best-effort to `jobs.json` in the install
//! dir so a CLI run is visible to a separately-running dashboard and
//! history survives restarts; if the file cannot be written the
//! in-memory ring still serves this process. A corrupt/unreadable
//! `jobs.json` is treated as empty history, never as a fatal error —
//! losing activity history must not break the operation being recorded.
//!
//! [`list`]/[`record`] take no `App` (dashboard handler signature), so
//! they resolve the install dir the same way `App::load` starts:
//! `$NYAMS_INSTALL_DIR`, else `~/.config/nyams`. Callers that already
//! have an `App` (whose dir may come from `INSTALL_DIRECTORY` in `.env`)
//! should use [`record_in`]/[`list_in`] with `app.install_dir` so the
//! record lands where that install actually lives.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Ring capacity: newest 50 operations kept, older ones dropped.
pub const MAX_JOBS: usize = 50;

/// Detail is an error/summary string, not a log dump: cap it so one
/// chatty failure cannot bloat `jobs.json` or the Activity page.
const MAX_DETAIL_CHARS: usize = 2_000;
const MAX_LABEL_CHARS: usize = 200;

/// One recorded operation. `when` is a display string
/// (`YYYY-MM-DD HH:MM UTC`) because that is all the dashboard renders;
/// ordering comes from ring position / `id`, not from parsing it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: u64,
    pub label: String,
    /// Caller vocabulary, e.g. `succeeded` / `failed` / `running`.
    pub status: String,
    pub when: String,
    pub detail: String,
}

impl Job {
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "label": self.label,
            "status": self.status,
            "when": self.when,
            "detail": self.detail,
        })
    }

    fn from_value(v: &serde_json::Value) -> Option<Job> {
        let obj = v.as_object()?;
        Some(Job {
            id: obj.get("id")?.as_u64()?,
            label: obj.get("label")?.as_str()?.to_owned(),
            status: obj.get("status")?.as_str()?.to_owned(),
            when: obj.get("when")?.as_str()?.to_owned(),
            detail: obj
                .get("detail")
                .and_then(|d| d.as_str())
                .unwrap_or_default()
                .to_owned(),
        })
    }
}

/// In-process fallback ring (oldest first) plus the install dir it
/// belongs to, used when `jobs.json` cannot be read/written. Also the
/// merge base for `record_in` so a failed persist does not lose
/// earlier entries from this process. Dir-scoped so records never
/// leak across installs in one process.
static MEMORY: Mutex<Option<(PathBuf, Vec<Job>)>> = Mutex::new(None);

fn memory_for(install_dir: &Path) -> Vec<Job> {
    match MEMORY.lock() {
        Ok(mem) => match &*mem {
            Some((dir, jobs)) if dir == install_dir => jobs.clone(),
            _ => Vec::new(),
        },
        Err(_) => Vec::new(),
    }
}

fn default_install_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("NYAMS_INSTALL_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    home.join(".config/nyams")
}

fn jobs_path(install_dir: &Path) -> PathBuf {
    install_dir.join("jobs.json")
}

/// Read the persisted ring. Missing/corrupt/wrong-shape = empty vec.
fn read_disk(install_dir: &Path) -> Vec<Job> {
    let Ok(text) = std::fs::read_to_string(jobs_path(install_dir)) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let mut jobs: Vec<Job> = items.iter().filter_map(Job::from_value).collect();
    trim(&mut jobs);
    jobs
}

/// Atomic best-effort persist: write a temp file in the same dir, then
/// rename over `jobs.json`, so a crash mid-write cannot truncate the
/// history. `0600` on unix (details can contain paths/errors).
fn write_disk(install_dir: &Path, jobs: &[Job]) {
    if std::fs::create_dir_all(install_dir).is_err() {
        return;
    }
    let values: Vec<serde_json::Value> = jobs.iter().map(Job::to_value).collect();
    let Ok(text) = serde_json::to_string(&values) else {
        return;
    };
    let tmp = install_dir.join(format!(".jobs.json.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, text).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if std::fs::rename(&tmp, jobs_path(install_dir)).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn trim(jobs: &mut Vec<Job>) {
    if jobs.len() > MAX_JOBS {
        jobs.drain(..jobs.len() - MAX_JOBS);
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// `YYYY-MM-DD HH:MM UTC` from the system clock, std-only
/// (civil-from-days; no chrono for one timestamp).
fn now_display() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let (hh, mm) = (rem / 3_600, (rem % 3_600) / 60);
    // Howard Hinnant's civil_from_days, epoch shifted to 0000-03-01.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC")
}

/// Record one finished/started operation in `install_dir`'s ring.
/// Best-effort and infallible by design: recording must never fail the
/// operation it describes. Merges with whatever is on disk first, so a
/// CLI process and the dashboard do not clobber each other's history
/// (last writer still wins a simultaneous race; acceptable for an
/// activity feed, and the rename keeps the file itself uncorrupted).
pub fn record_in(install_dir: &Path, label: &str, status: &str, detail: &str) {
    let mut jobs = read_disk(install_dir);
    if jobs.is_empty() {
        jobs = memory_for(install_dir);
    }
    let next_id = jobs.iter().map(|j| j.id).max().unwrap_or(0) + 1;
    let status = truncate_chars(status, MAX_LABEL_CHARS);
    jobs.push(Job {
        id: next_id,
        label: truncate_chars(label, MAX_LABEL_CHARS),
        status: if status.is_empty() { "unknown".into() } else { status },
        when: now_display(),
        detail: truncate_chars(detail, MAX_DETAIL_CHARS),
    });
    trim(&mut jobs);
    write_disk(install_dir, &jobs);
    if let Ok(mut mem) = MEMORY.lock() {
        *mem = Some((install_dir.to_path_buf(), jobs));
    }
}

/// Record into the default install dir (`$NYAMS_INSTALL_DIR` or
/// `~/.config/nyams`). Prefer [`record_in`] when an `App` is at hand.
pub fn record(label: &str, status: &str, detail: &str) {
    record_in(&default_install_dir(), label, status, detail);
}

/// Newest-first jobs from `install_dir` as dashboard-ready JSON objects
/// (`{id,label,status,when,detail}`). Disk wins when present (it sees
/// other processes' records); the in-memory ring is the fallback.
pub fn list_in(install_dir: &Path) -> Vec<serde_json::Value> {
    let mut jobs = read_disk(install_dir);
    if jobs.is_empty() {
        jobs = memory_for(install_dir);
    }
    jobs.iter().rev().map(Job::to_value).collect()
}

/// Newest-first jobs from the default install dir. See [`list_in`].
pub fn list() -> Vec<serde_json::Value> {
    list_in(&default_install_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nyams-jobs-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ring_caps_at_50_newest_first_and_persists() {
        let dir = temp_dir("ring");
        for i in 0..55 {
            record_in(&dir, &format!("op {i}"), "succeeded", "ok");
        }
        let jobs = list_in(&dir);
        assert_eq!(jobs.len(), MAX_JOBS);
        assert_eq!(jobs[0]["label"], "op 54");
        assert_eq!(jobs[MAX_JOBS - 1]["label"], "op 5");
        assert!(jobs[0]["id"].as_u64().unwrap() > jobs[1]["id"].as_u64().unwrap());
        assert!(jobs[0]["when"].as_str().unwrap().ends_with("UTC"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_file_is_empty_history_not_an_error() {
        let dir = temp_dir("corrupt");
        std::fs::write(jobs_path(&dir), "not json {{{").unwrap();
        // Disk unreadable-as-history: falls back to memory, must not panic.
        let _ = list_in(&dir);
        record_in(&dir, "after corrupt", "failed", "boom");
        let jobs = read_disk(&dir);
        assert_eq!(jobs.last().unwrap().label, "after corrupt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detail_is_capped() {
        let dir = temp_dir("cap");
        record_in(&dir, "big", "failed", &"x".repeat(10_000));
        let jobs = read_disk(&dir);
        assert!(jobs.last().unwrap().detail.chars().count() <= MAX_DETAIL_CHARS + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
