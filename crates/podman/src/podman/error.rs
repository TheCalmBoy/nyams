use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

pub const TIMEOUT_PS: Duration = Duration::from_secs(30);
pub const TIMEOUT_STOP: Duration = Duration::from_secs(300);
/// May download images.
pub const TIMEOUT_COMPOSE: Duration = Duration::from_secs(900);
pub const TIMEOUT_ACTION: Duration = Duration::from_secs(25);

/// Tail cap per captured stream, enforced as bytes arrive (plus one chunk
/// of slack), however much the child writes.
pub const MAX_CAPTURE_BYTES: usize = 1 << 20;
/// Largest streaming read forwarded at once (lossy UTF-8 can expand ~3x).
/// Longer lines arrive as fragments, so a newline-free flood cannot
/// allocate an unbounded line buffer.
pub const MAX_STREAM_CHUNK_BYTES: usize = 8192;
/// Bounded streaming queue: a slow consumer back-pressures readers (and
/// the child) instead of queueing in RAM. Worst: this x ~3 x chunk cap.
pub const STREAM_QUEUE_CHUNKS: usize = 16;
/// Tail-buffer chunk size; small reads coalesce so chunk overhead stays
/// bounded even if the child drips one byte at a time.
pub(super) const TAIL_CHUNK_BYTES: usize = 8192;
pub const MAX_JOB_OUTPUT_CHARS: usize = 12_000;

pub const PROJECT_NAME: &str = "nyams";
pub const COMPOSE_FILE: &str = "podman-compose.yml";


#[derive(Debug)]
pub enum Error {
    NotFound { program: String },
    Io { program: String, source: std::io::Error },
    /// Timeout: child killed, partial output kept.
    Timeout {
        argv: Vec<String>,
        timeout: Duration,
        stdout: String,
        stderr: String,
    },
    /// Non-zero exit, or signal (`code == None`).
    Exit {
        argv: Vec<String>,
        code: Option<i32>,
        stdout: String,
        stderr: String,
    },
    /// Flag-like/invalid names, raised *before* spawning.
    InvalidNames(Vec<String>),
    /// Direct op refused: no container carries this project's labels, so it
    /// is absent or another stack's. Never act on it.
    Unmanaged { container: String, reason: &'static str },
    ComposeMissing { path: PathBuf },
    Parse(String),
}

impl Error {
    /// stderr if non-empty, else stdout, trimmed.
    pub fn detail(&self) -> &str {
        match self {
            Error::Exit { stdout, stderr, .. } | Error::Timeout { stdout, stderr, .. } => {
                if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    stderr.trim()
                }
            }
            _ => "",
        }
    }
    pub fn is_not_found(&self) -> bool {
        matches!(self, Error::NotFound { .. })
    }
    pub fn is_pause_process_failure(&self) -> bool {
        is_pause_process_failure(self.detail())
    }
}

/// Exact rootless failure hit 2026-12-23 (`podman ps` exit 125): pause
/// process gone/corrupt, every podman command fails. Fixture: keep verbatim.
pub const PAUSE_PROCESS_FIXTURE: &str = "fatal error; invalid internal status, unable to create a new pause process: open /run/user/1000/containers/overlay-containers/<id>/userdata/conmon.pid: no such file";

/// Typed confirmation required before `podman system migrate`.
pub const PAUSE_PROCESS_CONFIRM: &str = "migrate";

/// Shared recovery wording so no surface invents its own. Migrate stops
/// ALL rootless containers + the pause process, restarts nothing, deletes
/// nothing (containers/images/volumes/media). Next podman command creates
/// a fresh pause process; `nyams start` restores this stack, others stay
/// stopped. If migrate fails the same way, podman's advice is a reboot —
/// manual, never automatic.
pub const PAUSE_PROCESS_RECOVERY: &str = "Podman's rootless pause process / runtime state is corrupt, so podman cannot list or start any container. \
Recovery is `podman system migrate`: it stops ALL of your rootless containers (not just nyams) and the pause process, \
and does not restart them; it does not delete containers, images, volumes or media. \
After it succeeds, run `nyams start` to bring the nyams stack back (any other containers stay stopped until you start them). \
Nyams never runs migrate or reboots on its own. If migrate itself fails with the same error, reboot the machine yourself, then run `nyams start`.";

/// Pause-process/corrupt-state class? Phrasings vary by version (incl.
/// [`PAUSE_PROCESS_FIXTURE`]). Deliberately narrow: generic no-such-container,
/// paused container, or permission errors must never trigger a migrate offer.
pub(super) fn contains_ci(haystack: &str, needle: &str) -> bool {
    // ASCII case-insensitive search without allocating a lowercased copy of
    // a potentially 1 MiB stderr per check.
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    !n.is_empty() && h.len() >= n.len()
        && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

pub fn is_pause_process_failure(text: &str) -> bool {
    contains_ci(text, "unable to create a new pause process")
        || contains_ci(text, "invalid internal status")
        || contains_ci(text, "resetting the pause process")
        || (contains_ci(text, "pause process")
            && (contains_ci(text, "conmon.pid") || contains_ci(text, "overlay-containers")))
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound { program } => write!(
                f,
                "{program} not found in PATH. Install Podman (and podman-compose) first."
            ),
            Error::Io { program, source } => write!(f, "could not run {program}: {source}"),
            Error::Timeout { argv, timeout, .. } => {
                write!(f, "timed out after {}s: {}", timeout.as_secs(), argv.join(" "))
            }
            Error::Exit { argv, code, .. } => match code {
                Some(c) => write!(f, "{} failed (exit {c})", argv.join(" ")),
                None => write!(f, "{} killed by signal", argv.join(" ")),
            },
            Error::InvalidNames(names) => {
                write!(f, "invalid service name(s): {}", names.join(", "))
            }
            Error::Unmanaged { container, reason } => write!(
                f,
                "refusing to act on container {container}: {reason} \
                 (not a nyams-managed container; it may belong to another stack)"
            ),
            Error::ComposeMissing { path } => write!(
                f,
                "compose file not found at {}. Please run install first.",
                path.display()
            ),
            Error::Parse(msg) => write!(f, "could not parse podman output: {msg}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests;
