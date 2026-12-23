//! Single-mutator lock `<install>/.nyams.lock` (`flock`, whole operation).
//! Dashboard job gate excludes only dashboard-vs-dashboard; without this
//! CLI/dashboard mutators interleave on `.env`/compose/containers.
//! Mutating entry points acquire first, hold till done incl. job record;
//! read-only entry points never take it (usable during long update).
//!
//! - Entry points only: flock is per open-file-description, re-acquire in
//!   same process conflicts with itself. Helpers must never re-acquire.
//! - Fail fast, never queue (CLI 1 / dashboard 409), except dashboard
//!   first-run password save waits briefly: `start` holds lock while
//!   spawning that dashboard, it must not die for arriving then.
//! - Never unlink on release: newcomer would lock a different inode while
//!   holder holds unlinked one — two holders. Leftover file is correct.
//! - `O_CLOEXEC`: spawned children must not inherit fd or lock outlives op.
//! - Restore also locks staging lock before swap (see backup_ops), so
//!   landed inode is held. Post-destroy arrival locks a new install.
//!
//! libc declared directly (no dep); non-unix no-op guard.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Backup excludes it; restore pre-locks staging copy.
pub const LOCK_FILE_NAME: &str = ".nyams.lock";

/// Busy=retry later (dashboard 409); Io=fix cause (500).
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

/// RAII: flock held till drop (incl. unwind); file stays.
#[derive(Debug)]
pub struct InstallLock {
    _file: Option<File>,
    #[allow(dead_code)] // kept for Debug / future diagnostics
    path: PathBuf,
}

impl InstallLock {
    pub fn lock_path(install_dir: &Path) -> PathBuf {
        install_dir.join(LOCK_FILE_NAME)
    }

    /// Fail fast with Busy naming holder; `label` recorded for next contender.
    pub fn try_acquire(install_dir: &Path, label: &str) -> Result<InstallLock, LockError> {
        // Created dir gets 0700 (will hold secrets); existing mode untouched.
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

    /// Wait up to timeout. Only dashboard first-run save; user mutators
    /// fail fast.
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
        // Explicit unlock before close; never unlink.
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
        // O_NOFOLLOW: symlink must not redirect write into .env.
        // O_NONBLOCK: planted FIFO fails, not hangs. O_CLOEXEC explicit.
        const O_NONBLOCK: i32 = 0o4000;
        const O_NOFOLLOW: i32 = 0o400_000;
        const O_CLOEXEC: i32 = 0o2_000_000;
        opts.mode(0o600)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(40) {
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
    })?;
    validate_lock_file(&file, path)?;
    Ok(file)
}

/// Plain singly-linked regular file only. Hard link to `.env` (planted/
/// `cp -al`/restore) would make holder truncate destroy `.env`; FIFO/
/// device likewise refused. Checked on fd, re-checked in write_holder.
fn validate_lock_file(file: &File, path: &Path) -> Result<(), LockError> {
    let md = file.metadata().map_err(|e| {
        LockError::Io(format!("cannot stat lock file {}: {e}", path.display()))
    })?;
    if !md.is_file() {
        return Err(LockError::Io(format!(
            "{} is not a regular file; refusing to use it as the nyams lock file \
             (remove it and try again)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.nlink() > 1 {
            return Err(LockError::Io(format!(
                "{} has {} hard links; refusing to use it as the nyams lock file \
                 (writing the holder record would truncate the other linked file, \
                 e.g. .env — remove the lock file and try again)",
                path.display(),
                md.nlink()
            )));
        }
        // Tighten pre-existing loose mode to 0600, after nlink check
        // (chmod on hard link changes other name too).
        if md.mode() & 0o077 != 0 {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

/// Best-effort holder record; lock held regardless.
fn write_holder(file: &mut File, label: &str) {
    // Gained hard link since open: skip record, keep flock.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match file.metadata() {
            Ok(md) if md.is_file() && md.nlink() <= 1 => {}
            _ => return,
        }
    }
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

/// Holder for busy message; stale prior-holder text filtered by pid.
fn read_holder(file: &mut File) -> Option<String> {
    let mut text = String::new();
    file.seek(SeekFrom::Start(0)).ok()?;
    // Bounded: hostile giant file not slurped into error.
    file.take(512).read_to_string(&mut text).ok()?;
    let mut lines = text.lines();
    let pid: u32 = lines.next()?.trim().parse().ok()?;
    let label = lines.next()?.trim();
    if label.is_empty() || pid == 0 {
        return None;
    }
    #[cfg(unix)]
    if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
        // Dead pid: prior holder leftover, not current holder.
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
    e.raw_os_error() == Some(11) || e.kind() == std::io::ErrorKind::WouldBlock
}

#[cfg(unix)]
fn flock_exclusive_nb(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // Declared directly: no libc crate; libc linked anyway.
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    loop {
        // SAFETY: fd live/owned for call; flock reads ints.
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
    Ok(())
}

#[cfg(unix)]
fn flock_unlock(file: &File) {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_UN: i32 = 8;
    // SAFETY: as above; close releases regardless.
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

    // Per-description flock: same-process second acquire exercises the
    // cross-process mechanism (fcntl would merge and hide bug).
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
        // Next acquires; file still there (never unlinked).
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
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "SECRET=keep-me\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hardlinked_lock_file_is_refused_not_truncated() {
        // Hard link invisible to O_NOFOLLOW; truncate would hit .env.
        let dir = tmp("hardlink");
        let env = dir.join(".env");
        std::fs::write(&env, "SECRET=keep-me\n").unwrap();
        std::fs::hard_link(&env, dir.join(LOCK_FILE_NAME)).unwrap();
        match InstallLock::try_acquire(&dir, "nyams start") {
            Err(LockError::Io(msg)) => assert!(msg.contains("hard link"), "{msg}"),
            other => panic!("expected Io hard-link refusal, got {other:?}"),
        }
        assert_eq!(std::fs::read_to_string(&env).unwrap(), "SECRET=keep-me\n");
        std::fs::remove_file(dir.join(LOCK_FILE_NAME)).unwrap();
        let guard = InstallLock::try_acquire(&dir, "nyams start").unwrap();
        drop(guard);
        assert_eq!(std::fs::read_to_string(&env).unwrap(), "SECRET=keep-me\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_lock_file_is_refused_not_written() {
        let dir = tmp("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(dir.join(LOCK_FILE_NAME))
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if made {
            match InstallLock::try_acquire(&dir, "nyams start") {
                Err(LockError::Io(msg)) => {
                    assert!(msg.contains("not a regular file"), "{msg}")
                }
                other => panic!("expected Io refusal, got {other:?}"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_wait_waits_for_release_and_times_out_busy() {
        let dir = tmp("wait");
        let guard = InstallLock::try_acquire(&dir, "nyams update").unwrap();
        let start = Instant::now();
        match InstallLock::acquire_wait(&dir, "dashboard", Duration::from_millis(250)) {
            Err(LockError::Busy(_)) => {}
            other => panic!("expected Busy after wait, got {other:?}"),
        }
        assert!(start.elapsed() >= Duration::from_millis(250));
        assert!(start.elapsed() < Duration::from_secs(5));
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
