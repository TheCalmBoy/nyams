//! Inter-process single-mutator lock: `<install>/.nyams.lock`, held
//! with `flock(2)` for the whole duration of a mutating operation.
//!
//! The dashboard's job gate (`dashboard_api::JOB_GATE`) only excludes
//! dashboard-vs-dashboard. Without this, a CLI `nyams start|update|
//! backup|destroy` racing a dashboard job (or two CLIs) interleaves
//! on the same `.env`/compose/containers. Every mutating *entry
//! point* — CLI dispatch in `app.rs`, dashboard action jobs and
//! config saves in `dashboard_api.rs` — acquires this lock first and
//! holds the guard until the operation (and its job record) is done.
//! Read-only entry points (status, logs, doctor without `--fix`,
//! state, config GET, backup list/verify) never take it: they must
//! stay usable while a long update runs.
//!
//! Rules that keep this sound:
//! - Acquire ONLY at entry points. `flock` locks are per
//!   open-file-description, so a second acquire in the same process
//!   conflicts with the first — internal helpers (`stack::*`,
//!   `configure::save_json`, `autostart::ensure_dashboard`, …) must
//!   never re-acquire, or the operation deadlocks against itself
//!   (here: fails fast against itself).
//! - Fail fast, never queue. A second mutator gets a clear "another
//!   operation is running" error (CLI exit 1, dashboard 409) instead
//!   of silently waiting minutes behind an update and then running
//!   against state the user no longer expects. The one exception is
//!   the dashboard's first-run admin-password save in
//!   `dashboard_api::serve`, which waits briefly
//!   ([`InstallLock::acquire_wait`]): `nyams start` holds the lock
//!   while it spawns/restarts the dashboard, and that dashboard must
//!   not die for arriving during its own parent operation.
//! - The lock file is never deleted on release. Unlinking it would
//!   let a newcomer create and lock a *different* inode while an
//!   existing holder still holds the unlinked one — two holders.
//!   An empty-ish `.nyams.lock` left in the install dir is the
//!   correct steady state (excluded from backups).
//! - The fd is `O_CLOEXEC` (std default, set explicitly): children
//!   spawned while the lock is held — podman/compose trees, the
//!   detached dashboard — must not inherit a copy of the fd, or the
//!   lock would outlive the operation in a long-lived child.
//! - Restore swaps the install dir by rename, which would move the
//!   locked inode aside and leave the new install dir lockable by a
//!   concurrent mutator mid-restore. `backup_ops::restore` therefore
//!   also locks the staging dir's `.nyams.lock` *before* the swap,
//!   so the inode that lands at `<install>/.nyams.lock` is already
//!   held. Destroy deletes the install dir under the lock; a process
//!   arriving after the deletion recreates an empty install dir and
//!   locks that — by then it is a new install, not this one.
//!
//! No new dependency: the workspace is deliberately std-only here,
//! and `flock`/`kill`-style libc calls are already linked into every
//! Rust binary, so they are declared directly (the same approach
//! `nyams-podman` uses for `killpg`). Non-unix builds get a no-op
//! guard so the crate still compiles; nyams targets Linux/Podman.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Lock file name inside the install dir. Backup creation excludes
/// it; restore pre-locks the staging copy (see module docs).
pub const LOCK_FILE_NAME: &str = ".nyams.lock";

/// Why acquiring failed: another mutator holds it (retry later), or
/// the lock file itself could not be opened/locked (fix the cause).
/// Dashboard maps `Busy` to 409 and `Io` to 500.
#[derive(Debug)]
pub enum LockError {
    Busy(String),
    Io(String),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Busy(msg) | LockError::Io(msg) => write!(f, "{msg}"),
        }
    }
}

/// RAII guard: the flock is held until this is dropped (including
/// panic unwind), then released. The file itself stays behind.
#[derive(Debug)]
pub struct InstallLock {
    // Held purely for the flock on its open file description.
    _file: Option<File>,
    #[allow(dead_code)] // kept for Debug / future diagnostics
    path: PathBuf,
}

impl InstallLock {
    pub fn lock_path(install_dir: &Path) -> PathBuf {
        install_dir.join(LOCK_FILE_NAME)
    }

    /// Try to become the single mutator for `install_dir`, failing
    /// fast with [`LockError::Busy`] naming the holder when another
    /// CLI/dashboard operation is in flight. `label` is written into
    /// the lock file so the *next* contender can name this operation.
    pub fn try_acquire(install_dir: &Path, label: &str) -> Result<InstallLock, LockError> {
        // The install dir may not exist yet (first `nyams start`,
        // restore onto a fresh machine): the lock file needs a home.
        // A dir we create gets the install dir's usual 0700 (it will
        // hold .env secrets); an existing dir's mode is left alone.
        let created = !install_dir.exists();
        std::fs::create_dir_all(install_dir).map_err(|e| {
            LockError::Io(format!(
                "cannot create install directory {}: {e}",
                install_dir.display()
            ))
        })?;
        if created {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    install_dir,
                    std::fs::Permissions::from_mode(0o700),
                );
            }
        }

        let path = Self::lock_path(install_dir);
        let mut file = open_lock_file(&path)?;
        match flock_exclusive_nb(&file) {
            Ok(()) => {
                write_holder(&mut file, label);
                Ok(InstallLock {
                    _file: Some(file),
                    path,
                })
            }
            Err(e) if is_would_block(&e) => Err(LockError::Busy(busy_message(
                install_dir,
                read_holder(&mut file).as_deref(),
            ))),
            Err(e) => Err(LockError::Io(format!(
                "cannot lock {}: {e}",
                path.display()
            ))),
        }
    }

    /// Like [`InstallLock::try_acquire`], but wait up to `timeout`
    /// for the current holder to finish. Only for the dashboard
    /// first-run password save (see module docs) — user-facing
    /// mutating operations fail fast instead of queueing.
    pub fn acquire_wait(
        install_dir: &Path,
        label: &str,
        timeout: Duration,
    ) -> Result<InstallLock, LockError> {
        let deadline = Instant::now() + timeout;
        loop {
            match Self::try_acquire(install_dir, label) {
                Err(LockError::Busy(_)) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                other => return other,
            }
        }
    }
}

impl Drop for InstallLock {
    fn drop(&mut self) {
        // Closing the fd releases the flock; unlock explicitly first
        // so the release is obvious and ordered before any later
        // same-process acquire. Never unlink the file (module docs).
        #[cfg(unix)]
        if let Some(file) = &self._file {
            flock_unlock(file);
        }
    }
}

fn open_lock_file(path: &Path) -> Result<File, LockError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW: a symlinked .nyams.lock must never redirect
        // our truncate/write into .env or anything else.
        // O_NONBLOCK: a FIFO planted at this path must fail, not
        // hang the operation on open. O_CLOEXEC: see module docs.
        // (Linux values; std already sets O_CLOEXEC, explicit here
        // because the invariant matters.)
        const O_NONBLOCK: i32 = 0o4000;
        const O_NOFOLLOW: i32 = 0o400_000;
        const O_CLOEXEC: i32 = 0o2_000_000;
        opts.mode(0o600)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    }
    opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(40) {
            // ELOOP: the O_NOFOLLOW refusal above.
            return LockError::Io(format!(
                "{} is a symlink; refusing to use it as the nyams lock file \
                 (remove it and try again)",
                path.display()
            ));
        }
        LockError::Io(format!(
            "cannot open lock file {}: {e}",
            path.display()
        ))
    })
}

/// Record `pid\nlabel\nepoch\n` for the next contender's message.
/// Best effort: the lock is held whether or not this write lands.
fn write_holder(file: &mut File, label: &str) {
    let label: String = label
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(120)
        .collect();
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(0));
    let _ = write!(file, "{}\n{label}\n{epoch}\n", std::process::id());
}

/// Holder description for a busy message, from the lock file the
/// current holder wrote. Stale content (a previous holder that has
/// since released, read in the instant before the new holder
/// rewrites it) is filtered by pid liveness where possible.
fn read_holder(file: &mut File) -> Option<String> {
    let mut text = String::new();
    file.seek(SeekFrom::Start(0)).ok()?;
    // Bounded: this file is ours and tiny; a hostile pre-planted
    // giant file must not be slurped into an error message.
    file.take(512).read_to_string(&mut text).ok()?;
    let mut lines = text.lines();
    let pid: u32 = lines.next()?.trim().parse().ok()?;
    let label = lines.next()?.trim();
    if label.is_empty() || pid == 0 {
        return None;
    }
    #[cfg(unix)]
    if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
        // Holder pid is gone: this is a previous holder's leftover
        // text, not the operation actually holding the lock.
        return None;
    }
    Some(format!("{label}, pid {pid}"))
}

fn busy_message(install_dir: &Path, holder: Option<&str>) -> String {
    match holder {
        Some(holder) => format!(
            "another nyams operation is already running ({holder}); \
             wait for it to finish, then try again"
        ),
        None => format!(
            "another nyams operation is already running on {}; \
             wait for it to finish, then try again",
            install_dir.display()
        ),
    }
}

fn is_would_block(e: &std::io::Error) -> bool {
    // EWOULDBLOCK == EAGAIN == 11 on Linux.
    e.raw_os_error() == Some(11) || e.kind() == std::io::ErrorKind::WouldBlock
}

#[cfg(unix)]
fn flock_exclusive_nb(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // LOCK_EX | LOCK_NB. Declared directly: no libc crate in the
    // workspace, and libc is linked into every Rust binary anyway.
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    loop {
        // SAFETY: fd is a live open file description owned by
        // `file` for the whole call; flock only reads the ints.
        if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(not(unix))]
fn flock_exclusive_nb(_file: &File) -> std::io::Result<()> {
    // No flock without unix: guard is a no-op (module docs).
    Ok(())
}

#[cfg(unix)]
fn flock_unlock(file: &File) {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_UN: i32 = 8;
    // SAFETY: as in flock_exclusive_nb; result ignored because
    // closing the fd right after releases the lock regardless.
    unsafe {
        flock(file.as_raw_fd(), LOCK_UN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-lock-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // flock conflicts are per open-file-description, so a second
    // acquire in this same process exercises exactly the mechanism
    // that excludes a second process (unlike POSIX fcntl locks,
    // which would merge within a process and hide the bug).
    #[test]
    fn second_mutator_fails_fast_naming_the_holder_then_release_frees_it() {
        let dir = tmp("contend");
        let guard = InstallLock::try_acquire(&dir, "nyams update").unwrap();
        match InstallLock::try_acquire(&dir, "nyams start") {
            Err(LockError::Busy(msg)) => {
                assert!(msg.contains("nyams update"), "{msg}");
                assert!(
                    msg.contains(&format!("pid {}", std::process::id())),
                    "{msg}"
                );
            }
            other => panic!("expected Busy, got {other:?}"),
        }
        drop(guard);
        // Released: the next mutator acquires, and the lock file is
        // still there (never unlinked — see module docs).
        let guard = InstallLock::try_acquire(&dir, "nyams start").unwrap();
        assert!(dir.join(LOCK_FILE_NAME).is_file());
        drop(guard);
        assert!(dir.join(LOCK_FILE_NAME).is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_creates_missing_install_dir() {
        let root = tmp("fresh");
        let install = root.join("nested/nyams");
        let guard = InstallLock::try_acquire(&install, "nyams start").unwrap();
        assert!(install.join(LOCK_FILE_NAME).is_file());
        drop(guard);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lock_file_is_refused_not_followed() {
        let dir = tmp("symlink");
        let target = dir.join(".env");
        std::fs::write(&target, "SECRET=keep-me\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(LOCK_FILE_NAME)).unwrap();
        match InstallLock::try_acquire(&dir, "nyams start") {
            Err(LockError::Io(msg)) => assert!(msg.contains("symlink"), "{msg}"),
            other => panic!("expected Io symlink refusal, got {other:?}"),
        }
        // The symlink target was not truncated/written through.
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "SECRET=keep-me\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_wait_waits_for_release_and_times_out_busy() {
        let dir = tmp("wait");
        let guard = InstallLock::try_acquire(&dir, "nyams update").unwrap();
        // Still held past the deadline: Busy, not a hang.
        let start = Instant::now();
        match InstallLock::acquire_wait(&dir, "dashboard", Duration::from_millis(250)) {
            Err(LockError::Busy(_)) => {}
            other => panic!("expected Busy after wait, got {other:?}"),
        }
        assert!(start.elapsed() >= Duration::from_millis(250));
        assert!(start.elapsed() < Duration::from_secs(5));
        // Released from another thread mid-wait: acquire succeeds.
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(guard);
        });
        let guard =
            InstallLock::acquire_wait(&dir, "dashboard", Duration::from_secs(10)).unwrap();
        releaser.join().unwrap();
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn different_installs_do_not_block_each_other() {
        let a = tmp("install-a");
        let b = tmp("install-b");
        let _ga = InstallLock::try_acquire(&a, "nyams start").unwrap();
        let _gb = InstallLock::try_acquire(&b, "nyams start").unwrap();
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }
}
