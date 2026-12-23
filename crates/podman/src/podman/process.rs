use std::collections::VecDeque;
use std::io::Read;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::error::{Error, Result, MAX_CAPTURE_BYTES, TAIL_CHUNK_BYTES};

/// `Instant::now() + timeout` panics on absurd durations; cap at a year.
pub(super) fn deadline_after(timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(365 * 24 * 3600))
}

pub(super) enum Pipe {
    Out(std::process::ChildStdout),
    Err(std::process::ChildStderr),
}

pub(super) fn spawn(cmd: &mut Command, argv: &[String]) -> Result<Child> {
    // ETXTBSY (binary being written, e.g. package update): brief retry.
    let mut attempt = 0;
    let result = loop {
        match cmd.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 10 => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            other => break other,
        }
    };
    result.map_err(|e| {
        let program = argv.first().cloned().unwrap_or_default();
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::NotFound { program }
        } else {
            Error::Io { program, source: e }
        }
    })
}

pub(super) enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
    Io(std::io::Error),
}

/// Own process group (pgid == child pid) so timeout kills the whole tree
/// (`podman` -> `podman-compose` -> subprocesses) via one `killpg`, not
/// orphaned grandchildren still mutating. Same session/terminal (unlike
/// `setsid`); terminal Ctrl-C reaches only nyams — fine for captured runs,
/// `run_inherit` keeps the foreground group. Containers are not in this
/// group (conmon detaches): killing it kills clients, never containers.
pub fn own_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// SIGKILL the process group, falling back to `child.kill()`. Call BEFORE
/// `child.wait()`: unreaped pid cannot be recycled, so `-pid` still names
/// its group. No SIGTERM grace: timeout already expired and a TERM-ignoring
/// tree would keep mutating past the reported failure.
pub fn kill_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGKILL: i32 = 9;
        let pid = child.id();
        if pid > 1 {
            if let Ok(pid) = i32::try_from(pid) {
            // SAFETY: kill(2) with negative pid signals the group; plain ints, no
            // memory effects. ESRCH (empty group) expected, handled by fallback.
            if unsafe { kill(-pid, SIGKILL) } == 0 {
                return;
            }
            }
        }
    }
    let _ = child.kill();
}

pub(super) fn wait_with_timeout(child: &mut Child, deadline: Instant) -> WaitOutcome {
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return WaitOutcome::Exited(s),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_group(child);
                    let _ = child.wait();
                    return WaitOutcome::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return WaitOutcome::Io(e),
        }
    }
}

/// Bounded tail: last `cap` bytes as a chunk queue. Front chunks drop
/// whole (no memmove), small pushes coalesce; retained is `cap` + slack.
pub(super) struct TailBuffer {
    chunks: VecDeque<Vec<u8>>,
    len: usize,
    cap: usize,
    truncated: bool,
}

impl TailBuffer {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            len: 0,
            cap,
            truncated: false,
        }
    }

    pub(super) fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        if self.cap == 0 {
            self.truncated = true;
            return;
        }
        if chunk.len() >= self.cap {
            self.truncated |= self.len > 0 || chunk.len() > self.cap;
            self.chunks.clear();
            self.chunks
                .push_back(chunk[chunk.len() - self.cap..].to_vec());
            self.len = self.cap;
            return;
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            let space = match self.chunks.back() {
                Some(last) if last.len() < TAIL_CHUNK_BYTES => TAIL_CHUNK_BYTES - last.len(),
                _ => {
                    self.chunks
                        .push_back(Vec::with_capacity(TAIL_CHUNK_BYTES));
                    TAIL_CHUNK_BYTES
                }
            };
            let take = space.min(rest.len());
            self.chunks
                .back_mut()
                .expect("back chunk just ensured")
                .extend_from_slice(&rest[..take]);
            self.len += take;
            rest = &rest[take..];
            self.trim();
        }
    }

    fn trim(&mut self) {
        while self.len > self.cap {
            let excess = self.len - self.cap;
            self.truncated = true;
            let mut front = self
                .chunks
                .pop_front()
                .expect("len above cap implies a chunk");
            if front.len() <= excess {
                self.len -= front.len();
            } else {
                front.drain(..excess);
                self.len -= excess;
                self.chunks.push_front(front);
            }
        }
    }

    pub(super) fn into_string(self) -> (String, bool) {
        let mut buf = Vec::with_capacity(self.len);
        for chunk in &self.chunks {
            buf.extend_from_slice(chunk);
        }
        let text = match String::from_utf8(buf) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        };
        (text, self.truncated)
    }
}

/// Reader tail-caps as bytes arrive: partial output survives a grandchild
/// holding the pipe after a kill; nothing queues unboundedly.
pub(super) struct Capture {
    tail: Mutex<TailBuffer>,
    done: AtomicBool,
    abandoned: AtomicBool,
}

/// Drain the pipe fully (no full-pipe deadlock) into a bounded capture;
/// excess discarded at read time.
pub(super) fn reader_thread<R: Read + Send + 'static>(pipe: Option<R>) -> Arc<Capture> {
    let capture = Arc::new(Capture {
        tail: Mutex::new(TailBuffer::new(MAX_CAPTURE_BYTES)),
        done: AtomicBool::new(false),
        abandoned: AtomicBool::new(false),
    });
    let thread_capture = Arc::clone(&capture);
    std::thread::spawn(move || {
        if let Some(mut p) = pipe {
            let mut chunk = [0u8; TAIL_CHUNK_BYTES];
            loop {
                match p.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if thread_capture.abandoned.load(Ordering::Acquire) {
                            break;
                        }
                        let mut tail = thread_capture
                            .tail
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        // Re-check under lock: `collect` sets `abandoned` under the same lock,
                        // so no append lands after the snapshot.
                        if thread_capture.abandoned.load(Ordering::Acquire) {
                            break;
                        }
                        tail.push(&chunk[..n]);
                    }
                }
            }
        }
        thread_capture.done.store(true, Ordering::Release);
    });
    capture
}

/// Snapshot, waiting to `grace_deadline` for EOF. Pipe held past it returns
/// what was captured; reader abandoned so it stops appending.
pub(super) fn collect(capture: &Capture, grace_deadline: Instant) -> (String, bool) {
    while !capture.done.load(Ordering::Acquire) && Instant::now() < grace_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    capture.abandoned.store(true, Ordering::Release);
    let tail = {
        let mut guard = capture.tail.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut *guard, TailBuffer::new(0))
    };
    tail.into_string()
}

/// Append keeping last `cap` bytes on a char boundary; never copy more
/// than `cap`, shrink over-grown buffers: memory stays bounded.
pub fn push_tail(buf: &mut String, chunk: &str, cap: usize) {
    if cap == 0 {
        buf.clear();
        buf.shrink_to_fit();
        return;
    }
    if chunk.len() >= cap {
        let mut start = chunk.len() - cap;
        while start < chunk.len() && !chunk.is_char_boundary(start) {
            start += 1;
        }
        buf.clear();
        buf.push_str(&chunk[start..]);
    } else {
        if buf.len() + chunk.len() > cap {
            let mut cut = buf.len() + chunk.len() - cap;
            while cut < buf.len() && !buf.is_char_boundary(cut) {
                cut += 1;
            }
            buf.drain(..cut);
        }
        buf.push_str(chunk);
    }
    if buf.capacity() > cap.saturating_mul(2).max(TAIL_CHUNK_BYTES) {
        buf.shrink_to(cap);
    }
}

pub fn tail_chars(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match s.char_indices().rev().nth(max_chars - 1) {
        Some((idx, _)) if idx > 0 => &s[idx..],
        _ => s,
    }
}

#[cfg(test)]
mod tests;
