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

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Ring capacity: newest 50 operations kept, older ones dropped.
pub const MAX_JOBS: usize = 50;

/// Detail is an error/summary string, not a log dump: cap it so one
/// chatty failure cannot bloat `jobs.json` or the Activity page.
const MAX_DETAIL_CHARS: usize = 2_000;
const MAX_LABEL_CHARS: usize = 200;
const MAX_WHEN_CHARS: usize = 64;
/// Hard cap on `jobs.json` reads: 50 jobs x capped fields is ~120 KiB
/// worst case, so 256 KiB is generous. A bloated/restored/hostile file
/// is treated as empty history instead of being slurped + parsed in
/// full on every dashboard poll.
const MAX_JOBS_FILE_BYTES: u64 = 256 * 1024;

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
        // Cap every field on read too: a legacy/crafted file must not
        // serve a multi-MB label/detail verbatim forever just because
        // the write-side caps did not exist when it was written.
        Some(Job {
            id: obj.get("id")?.as_u64()?,
            label: truncate_chars(obj.get("label")?.as_str()?, MAX_LABEL_CHARS),
            status: truncate_chars(obj.get("status")?.as_str()?, MAX_LABEL_CHARS),
            when: truncate_chars(obj.get("when")?.as_str()?, MAX_WHEN_CHARS),
            detail: truncate_chars(
                obj.get("detail").and_then(|d| d.as_str()).unwrap_or_default(),
                MAX_DETAIL_CHARS,
            ),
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

/// Read the persisted ring. Missing/corrupt/wrong-shape/oversize =
/// empty vec. The read is byte-capped (`take(cap + 1)`): never slurp
/// an unbounded file on the poll path.
fn read_disk(install_dir: &Path) -> Vec<Job> {
    let Ok(file) = std::fs::File::open(jobs_path(install_dir)) else {
        return Vec::new();
    };
    let mut text = String::new();
    if file
        .take(MAX_JOBS_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .is_err()
        || text.len() as u64 > MAX_JOBS_FILE_BYTES
    {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    // Only the newest MAX_JOBS entries can survive the trim; do not
    // clone/convert the rest of a long legacy array.
    let start = items.len().saturating_sub(MAX_JOBS);
    let mut jobs: Vec<Job> = items[start..].iter().filter_map(Job::from_value).collect();
    trim(&mut jobs);
    jobs
}

/// Atomic best-effort persist: write a temp file in the same dir, then
/// rename over `jobs.json`, so a crash mid-write cannot truncate the
/// history. The temp file is created `O_EXCL` (`create_new`) under a
/// unique name at mode 0600 *before* any bytes land: a pre-planted
/// symlink at a predictable tmp path is never followed/truncated, and
/// there is no world-readable window (details can contain paths/errors).
fn write_disk(install_dir: &Path, jobs: &[Job]) {
    if std::fs::create_dir_all(install_dir).is_err() {
        return;
    }
    let values: Vec<serde_json::Value> = jobs.iter().map(Job::to_value).collect();
    let Ok(text) = serde_json::to_string(&values) else {
        return;
    };
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = install_dir.join(format!(
            ".jobs.json.tmp-{}-{seq}",
            std::process::id()
        ));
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
        if std::fs::rename(&tmp, jobs_path(install_dir)).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        // Best-effort directory fsync so the rename itself is durable.
        #[cfg(unix)]
        if let Ok(dir) = std::fs::File::open(install_dir) {
            let _ = dir.sync_all();
        }
        return;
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
/// (in-process writers are serialized by a lock; a simultaneous
/// cross-process writer can still win last, acceptable for an
/// activity feed, and the rename keeps the file itself uncorrupted).
pub fn record_in(install_dir: &Path, label: &str, status: &str, detail: &str) {
    // Serialize the whole read-modify-write in-process: parallel
    // dashboard jobs / CLI threads must not lose each other's entries
    // (or race the temp file). Cross-process writers can still race
    // last-writer-wins; the rename keeps the file itself uncorrupted.
    static RECORD_LOCK: Mutex<()> = Mutex::new(());
    let _guard = RECORD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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

    #[test]
    fn oversize_file_is_empty_and_legacy_fields_capped_on_read() {
        let dir = temp_dir("oversize");
        // Valid JSON but over the byte cap: refused wholesale, no slurp.
        let big = format!("[{}]", " ".repeat((MAX_JOBS_FILE_BYTES + 10) as usize));
        std::fs::write(jobs_path(&dir), big).unwrap();
        assert!(read_disk(&dir).is_empty());
        // Legacy uncapped fields are truncated on read, not served raw.
        let legacy = serde_json::json!([{
            "id": 7,
            "label": "l".repeat(5_000),
            "status": "s".repeat(5_000),
            "when": "w".repeat(5_000),
            "detail": "d".repeat(50_000),
        }]);
        std::fs::write(jobs_path(&dir), legacy.to_string()).unwrap();
        let jobs = read_disk(&dir);
        assert_eq!(jobs.len(), 1);
        assert!(jobs[0].label.chars().count() <= MAX_LABEL_CHARS + 1);
        assert!(jobs[0].status.chars().count() <= MAX_LABEL_CHARS + 1);
        assert!(jobs[0].when.chars().count() <= MAX_WHEN_CHARS + 1);
        assert!(jobs[0].detail.chars().count() <= MAX_DETAIL_CHARS + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_records_lose_nothing_and_tmp_symlink_not_followed() {
        let dir = temp_dir("concurrent");
        // Pre-planted symlink at the old predictable tmp name: the
        // O_EXCL unique-name writer must never truncate its target.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(
            &victim,
            dir.join(format!(".jobs.json.tmp-{}", std::process::id())),
        );
        let handles: Vec<_> = (0..20)
            .map(|i| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    record_in(&dir, &format!("job {i}"), "succeeded", "ok")
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let jobs = read_disk(&dir);
        assert_eq!(jobs.len(), 20, "serialized record_in must keep every entry");
        let mut ids: Vec<u64> = jobs.iter().map(|j| j.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 20, "ids must be unique under concurrency");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(jobs_path(&dir)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "jobs.json must be 0600");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
