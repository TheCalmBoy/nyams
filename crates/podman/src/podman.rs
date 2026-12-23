//! Podman subprocess management for NYAMS, `std::process::Command` only.
//!
//! Rust port of the subprocess surface of Python `containers.py` +
//! `management.py` (`_run`, `_run_job`, `_snapshot`, `_service_command`)
//! and the pure parsers in `parse.py`. Zero dependencies: `podman ps` /
//! `podman stats --format json` output is read by the small JSON parser
//! at the bottom of this file.
//!
//! Behaviour carried over from Python, deliberately:
//! - every invocation gets `PODMAN_COMPOSE_PROVIDER=podman-compose`;
//! - compose is always `podman compose --project-name nyams
//!   --file podman-compose.yml …` run with cwd = install dir;
//! - finite timeouts everywhere (ps 30s, stop/down 300s, up/pull 900s)
//!   so a hung podman cannot hang the CLI/dashboard forever; on expiry
//!   the child's whole process group is killed (captured/streaming
//!   children run in their own group — see [`own_process_group`]) so a
//!   timed-out `podman compose up/pull` cannot leave the podman-compose
//!   grandchild running and mutating after nyams reports failure and
//!   releases the mutator lock, and partial output is returned;
//! - service/container names are validated before spawning, so a name
//!   like `--all` can never be read as a flag by podman;
//! - `ps` is filtered to this install's compose project and the
//!   service name comes from the `io.podman.compose.service` /
//!   `com.docker.compose.service` label, falling back to container name;
//! - the default install (`~/.config/nyams`) keeps the historical
//!   project name `nyams`; any other install dir gets
//!   `nyams-<hash>` so two installs (or a user's own `nyams` compose
//!   project) never share containers/networks. Existing non-default
//!   installs migrate on `start`: their old-project containers are
//!   removed only when the `nyams.install-id` label proves ownership;
//! - direct ops (pause/unpause/rm/exec) re-verify project + service +
//!   `nyams.install-id` labels on the parsed `ps` output and act on
//!   the verified container ID, so a foreign same-named container is
//!   refused, never touched. A missing install-id is tolerated only
//!   for the default project (pre-label legacy containers); a
//!   mismatched one is always foreign.
//! - stats CPU % is podman's raw per-core figure; normalising to host
//!   capacity is the caller's job (see [`ContainerStats::cpu_percent`]).
//!
//! Unlike Python, failures are typed [`Error`]s instead of printed
//! messages / `None`, and captured output is tail-capped
//! ([`MAX_CAPTURE_BYTES`]) *as it arrives*: reader threads write into
//! a bounded tail buffer (captured runs) or a bounded queue
//! (streaming runs), never an unbounded channel drained after exit,
//! so a chatty compose run cannot OOM the dashboard. The binary path
//! is injectable ([`Podman::with_binary`]), which is how the tests
//! drive a fake podman script.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// `podman ps` / quick queries.
pub const TIMEOUT_PS: Duration = Duration::from_secs(30);
/// `stop` / `down` / recycle-remove.
pub const TIMEOUT_STOP: Duration = Duration::from_secs(300);
/// `up` / `pull` / `restart` — may download images.
pub const TIMEOUT_COMPOSE: Duration = Duration::from_secs(900);
/// Default for dashboard service actions (Python `_run` default).
pub const TIMEOUT_ACTION: Duration = Duration::from_secs(25);

/// Tail cap for captured stdout/stderr, per stream. Enforced by the
/// reader threads as bytes arrive, so retained capture memory stays
/// at this bound (plus one chunk of slack) no matter how much the
/// child writes before exiting.
pub const MAX_CAPTURE_BYTES: usize = 1 << 20;
/// Largest read a streaming reader forwards at once, in input bytes
/// (lossy UTF-8 conversion of a fragment can expand it up to ~3×).
/// A line longer than this reaches `on_line` as several fragments
/// (only the last carries the terminating `\n`), so a newline-free
/// flood cannot allocate an unbounded line buffer.
pub const MAX_STREAM_CHUNK_BYTES: usize = 8192;
/// Pieces buffered between the streaming readers and `on_line`. The
/// queue is bounded: a slow consumer back-pressures the readers —
/// and through the pipe, the child — instead of queueing output in
/// RAM. Worst case queued: this × ~3 × [`MAX_STREAM_CHUNK_BYTES`].
pub const STREAM_QUEUE_CHUNKS: usize = 16;
/// Chunk size inside a tail buffer; small pipe reads are coalesced
/// into chunks of this size so chunk-count overhead stays bounded
/// even if the child drips one byte at a time.
const TAIL_CHUNK_BYTES: usize = 8192;
/// Tail cap for streamed job output kept by the caller helper
/// (Python `_run_job` kept the last 12_000 chars).
pub const MAX_JOB_OUTPUT_CHARS: usize = 12_000;

pub const PROJECT_NAME: &str = "nyams";
pub const COMPOSE_FILE: &str = "podman-compose.yml";

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub enum Error {
    /// Binary not found in PATH (Python: "Install Podman … first").
    NotFound { program: String },
    /// Spawn/wait I/O failure other than not-found.
    Io { program: String, source: std::io::Error },
    /// Child exceeded its timeout and was killed. Partial output kept.
    Timeout {
        argv: Vec<String>,
        timeout: Duration,
        stdout: String,
        stderr: String,
    },
    /// Child ran and exited non-zero (or by signal: `code == None`).
    Exit {
        argv: Vec<String>,
        code: Option<i32>,
        stdout: String,
        stderr: String,
    },
    /// Names that could be read as flags / are otherwise invalid.
    /// Raised *before* spawning anything.
    InvalidNames(Vec<String>),
    /// Direct op (pause/unpause/rm/exec) refused: no container with
    /// that name/service carries this project's compose labels, so it
    /// is absent or belongs to another stack. Never act on it.
    Unmanaged { container: String, reason: &'static str },
    /// `podman-compose.yml` missing from the install dir.
    ComposeMissing { path: PathBuf },
    /// Podman output was not the JSON shape we asked for.
    Parse(String),
}

impl Error {
    /// stderr if non-empty, else stdout, trimmed — Python `_report_failure`.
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
    /// Rootless pause-process / corrupt-runtime-state failure class
    /// (see [`is_pause_process_failure`]).
    pub fn is_pause_process_failure(&self) -> bool {
        is_pause_process_failure(self.detail())
    }
}

/// The exact rootless failure the user hit (2026-12-23, `podman ps`
/// exit 125): the pause process that holds the rootless user
/// namespace is gone/corrupt, so *every* podman command fails before
/// it can even list containers. Cumulative fixture — keep verbatim.
pub const PAUSE_PROCESS_FIXTURE: &str = "fatal error; invalid internal status, unable to create a new pause process: open /run/user/1000/containers/overlay-containers/<id>/userdata/conmon.pid: no such file";

/// Typed confirmation the dashboard requires before it will run
/// `podman system migrate` (see [`PAUSE_PROCESS_RECOVERY`]).
pub const PAUSE_PROCESS_CONFIRM: &str = "migrate";

/// Accurate consequences of the recovery, shared by dashboard,
/// doctor and start so no surface invents its own version.
/// `podman system migrate` (podman-system-migrate(1)) stops ALL of
/// the user's running rootless containers — not just nyams — and
/// the pause process; it does not restart anything and does not
/// delete containers, images, volumes or media. A fresh pause
/// process is created by the next podman command, after which
/// `nyams start` brings the nyams stack back (other containers stay
/// stopped until their owner starts them). If migrate itself fails
/// with the same error, podman's own advice is a reboot — manual,
/// never automatic.
pub const PAUSE_PROCESS_RECOVERY: &str = "Podman's rootless pause process / runtime state is corrupt, so podman cannot list or start any container. \
Recovery is `podman system migrate`: it stops ALL of your rootless containers (not just nyams) and the pause process, \
and does not restart them; it does not delete containers, images, volumes or media. \
After it succeeds, run `nyams start` to bring the nyams stack back (any other containers stay stopped until you start them). \
Nyams never runs migrate or reboots on its own. If migrate itself fails with the same error, reboot the machine yourself, then run `nyams start`.";

/// Is this podman stderr the pause-process/corrupt-state class?
/// Podman's phrasings across versions: "fatal error, invalid
/// internal status, unable to create a new pause process: … Try
/// running \"podman system migrate\" and if that doesn't work reboot
/// to recover", the older "invalid internal status, try resetting
/// the pause process with …", and the user's conmon.pid variant
/// ([`PAUSE_PROCESS_FIXTURE`]). Deliberately narrow: a generic
/// "no such container", a paused container, or a permission error
/// is NOT this class and must never trigger a migrate offer.
pub fn is_pause_process_failure(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("unable to create a new pause process")
        || t.contains("invalid internal status")
        || t.contains("resetting the pause process")
        || (t.contains("pause process")
            && (t.contains("conmon.pid") || t.contains("overlay-containers")))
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
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

// ---------------------------------------------------------------- output

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// True if either stream was tail-truncated to [`MAX_CAPTURE_BYTES`].
    pub truncated: bool,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
    /// stdout+stderr joined the way the dashboard returns action results.
    pub fn combined_trimmed(&self) -> String {
        [self.stdout.trim(), self.stderr.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }
    fn into_result(self, argv: Vec<String>) -> Result<Output> {
        if self.success() {
            Ok(self)
        } else {
            Err(Error::Exit {
                argv,
                code: self.code,
                stdout: self.stdout,
                stderr: self.stderr,
            })
        }
    }
}

// ---------------------------------------------------------------- names

/// Python `_SERVICE_RE`: `^[A-Za-z0-9][A-Za-z0-9_.-]*$`.
pub fn valid_service_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Validate a batch; error lists every bad name (Python `valid_service_names`).
pub fn validate_service_names<S: AsRef<str>>(names: &[S]) -> Result<()> {
    let bad: Vec<String> = names
        .iter()
        .map(|n| n.as_ref())
        .filter(|n| !valid_service_name(n))
        .map(str::to_owned)
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidNames(bad))
    }
}

// ---------------------------------------------------------------- client

#[derive(Debug, Clone)]
pub struct Podman {
    binary: OsString,
    install_dir: PathBuf,
    project: String,
    /// Expected `nyams.install-id` label value. `None` only for the
    /// bare [`Podman::new`] constructor (tests/legacy callers);
    /// [`Podman::for_install`] always sets it.
    install_id: Option<String>,
}

/// Stable per-install id for the `nyams.install-id` label, derived
/// from the install path (FNV-1a 64; no fs state to lose). The one
/// derivation every crate must use — compose rendering, doctor and
/// direct-op verification all agree or containers look foreign.
pub fn install_id_for(install_dir: &Path) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in install_dir.to_string_lossy().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("nyams-{hash:016x}")
}

/// Compose project name for an install dir: `nyams` for the default
/// `~/.config/nyams` (existing containers/network keep working, no
/// migration), `nyams-<8 hex>` for any other dir so installs cannot
/// collide. Pure given `home` so it is unit-testable.
pub fn project_name_for(install_dir: &Path, home: Option<&Path>) -> String {
    if let Some(home) = home {
        let default = home.join(".config").join("nyams");
        if install_dir == default
            || (install_dir.canonicalize().ok().as_deref()
                == default.canonicalize().ok().as_deref()
                && install_dir.exists())
        {
            return PROJECT_NAME.to_owned();
        }
    }
    let id = install_id_for(install_dir);
    format!("nyams-{}", &id[id.len() - 8..])
}

impl Podman {
    /// `podman` from PATH, project `nyams`, compose file in `install_dir`.
    pub fn new(install_dir: impl Into<PathBuf>) -> Self {
        Self {
            binary: OsString::from("podman"),
            install_dir: install_dir.into(),
            project: PROJECT_NAME.to_owned(),
            install_id: None,
        }
    }
    /// The constructor real installs use: project name and expected
    /// install-id derived from the install dir (see
    /// [`project_name_for`]).
    pub fn for_install(install_dir: impl Into<PathBuf>) -> Self {
        let install_dir = install_dir.into();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Self {
            binary: OsString::from("podman"),
            project: project_name_for(&install_dir, home.as_deref()),
            install_id: Some(install_id_for(&install_dir)),
            install_dir,
        }
    }
    pub fn project_name(&self) -> &str {
        &self.project
    }
    /// The podman binary this client runs (argv[0] for callers
    /// building their own argv, e.g. doctor's ps snapshot — they
    /// must not hardcode "podman" and silently bypass injection).
    pub fn binary(&self) -> &std::ffi::OsStr {
        &self.binary
    }
    pub fn expected_install_id(&self) -> Option<&str> {
        self.install_id.as_deref()
    }
    pub fn with_install_id(mut self, install_id: impl Into<String>) -> Self {
        self.install_id = Some(install_id.into());
        self
    }
    /// Inject a binary path — tests point this at a fake podman script.
    pub fn with_binary(mut self, binary: impl Into<OsString>) -> Self {
        self.binary = binary.into();
        self
    }
    pub fn with_project(mut self, project: impl Into<String>) -> Self {
        self.project = project.into();
        self
    }
    pub fn install_dir(&self) -> &Path {
        &self.install_dir
    }
    pub fn compose_path(&self) -> PathBuf {
        self.install_dir.join(COMPOSE_FILE)
    }
    fn require_compose(&self) -> Result<()> {
        let path = self.compose_path();
        if path.exists() {
            Ok(())
        } else {
            Err(Error::ComposeMissing { path })
        }
    }

    /// `podman compose --project-name <p> --file podman-compose.yml <args…>`
    pub fn compose_command(&self, args: &[&str]) -> Vec<String> {
        let mut argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "compose".into(),
            "--project-name".into(),
            self.project.clone(),
            "--file".into(),
            COMPOSE_FILE.into(),
        ];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        argv
    }

    fn ps_argv(&self, service: Option<&str>) -> Vec<String> {
        self.ps_argv_for(&self.project.clone(), service)
    }
    fn ps_argv_for(&self, project: &str, service: Option<&str>) -> Vec<String> {
        let mut argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "ps".into(),
            "-a".into(),
            "--filter".into(),
            format!("label=io.podman.compose.project={project}"),
        ];
        if let Some(svc) = service {
            argv.push("--filter".into());
            argv.push(format!("label=io.podman.compose.service={svc}"));
        }
        argv.push("--format".into());
        argv.push("json".into());
        argv
    }

    // ------------------------------------------------------------ generic

    /// Run argv (argv[0] is the program), capturing output, killing the
    /// child after `timeout`. Non-zero exit is `Err(Error::Exit)` with
    /// output attached; use [`Podman::run_unchecked`] to inspect it.
    pub fn run(&self, argv: &[String], cwd: Option<&Path>, timeout: Duration) -> Result<Output> {
        self.run_unchecked(argv, cwd, timeout)?
            .into_result(argv.to_vec())
    }

    pub fn run_unchecked(
        &self,
        argv: &[String],
        cwd: Option<&Path>,
        timeout: Duration,
    ) -> Result<Output> {
        let mut cmd = self.command(argv, cwd);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        own_process_group(&mut cmd);
        let mut child = spawn(&mut cmd, argv)?;
        // Readers tail-cap into shared buffers as bytes arrive; there
        // is no queue for output to pile up in while we wait.
        let out_capture = reader_thread(child.stdout.take());
        let err_capture = reader_thread(child.stderr.take());
        let deadline = Instant::now() + timeout;
        let status = wait_with_timeout(&mut child, deadline);
        // Give readers a short grace period; a grandchild holding the
        // pipe open must not hang us after the child is dead.
        let grace = Instant::now() + Duration::from_millis(500);
        let (stdout, t1) = collect(&out_capture, grace);
        let (stderr, t2) = collect(&err_capture, grace);
        match status {
            WaitOutcome::Exited(s) => Ok(Output {
                code: s.code(),
                stdout,
                stderr,
                truncated: t1 || t2,
            }),
            WaitOutcome::TimedOut => Err(Error::Timeout {
                argv: argv.to_vec(),
                timeout,
                stdout,
                stderr,
            }),
            WaitOutcome::Io(e) => Err(Error::Io {
                program: argv.first().cloned().unwrap_or_default(),
                source: e,
            }),
        }
    }

    /// Run argv streaming merged stdout+stderr lines to `on_line` as they
    /// arrive (Python `_run_job`, for dashboard jobs). Returns the full
    /// tail-capped output. `timeout: None` waits forever (log follow).
    ///
    /// Memory is bounded regardless of output volume or consumer
    /// speed: lines are forwarded in pieces read at most
    /// [`MAX_STREAM_CHUNK_BYTES`] at a time (an over-long line
    /// arrives as several fragments, only the last ending in `\n`)
    /// through a queue of [`STREAM_QUEUE_CHUNKS`] pieces, so a slow
    /// `on_line` back-pressures the child through the pipe instead
    /// of queueing its output in RAM.
    pub fn run_streaming<F: FnMut(&str)>(
        &self,
        argv: &[String],
        cwd: Option<&Path>,
        timeout: Option<Duration>,
        mut on_line: F,
    ) -> Result<Output> {
        let mut cmd = self.command(argv, cwd);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        own_process_group(&mut cmd);
        let mut child = spawn(&mut cmd, argv)?;
        let (tx, rx) = mpsc::sync_channel::<String>(STREAM_QUEUE_CHUNKS);
        for pipe in [child.stdout.take().map(Pipe::Out), child.stderr.take().map(Pipe::Err)]
            .into_iter()
            .flatten()
        {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let reader: Box<dyn Read + Send> = match pipe {
                    Pipe::Out(p) => Box::new(p),
                    Pipe::Err(p) => Box::new(p),
                };
                let mut reader = BufReader::with_capacity(MAX_STREAM_CHUNK_BYTES, reader);
                loop {
                    let mut buf = Vec::new();
                    // `take` caps this piece: `read_until` stops at the
                    // limit even with no newline in sight, so `buf`
                    // can never grow past the chunk cap the way
                    // `BufRead::lines` on a newline-free flood would.
                    match reader
                        .by_ref()
                        .take(MAX_STREAM_CHUNK_BYTES as u64)
                        .read_until(b'\n', &mut buf)
                    {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let terminated = buf.last() == Some(&b'\n');
                            if terminated {
                                buf.pop();
                                if buf.last() == Some(&b'\r') {
                                    buf.pop();
                                }
                            }
                            // Lossy, like captured output: invalid UTF-8
                            // (or a multi-byte char split by a fragment
                            // boundary) becomes U+FFFD instead of
                            // killing the reader and wedging the pipe.
                            let mut piece = String::from_utf8_lossy(&buf).into_owned();
                            // Match `BufRead::lines`: a complete line —
                            // and a final unterminated one at EOF
                            // (`n` below the cap) — ends with `\n`; a
                            // full fragment of an over-long line does
                            // not, so fragments concatenate verbatim.
                            if terminated || n < MAX_STREAM_CHUNK_BYTES {
                                piece.push('\n');
                            }
                            // Blocks when the queue is full: that is
                            // the back-pressure that bounds memory.
                            // Err means the consumer went away.
                            if tx.send(piece).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        drop(tx);
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut output = TailBuffer::new(MAX_CAPTURE_BYTES);
        let mut status: Option<ExitStatus> = None;
        let mut exited_at: Option<Instant> = None;
        let mut last_chunk = Instant::now();
        loop {
            if let Some(at) = exited_at {
                // Child is dead; only drain already-queued output. A
                // grandchild holding the pipe must not hang the job.
                if at.elapsed() > Duration::from_secs(2)
                    || last_chunk.elapsed() > Duration::from_millis(500)
                {
                    break;
                }
            }
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(chunk) => {
                    last_chunk = Instant::now();
                    on_line(&chunk);
                    output.push(chunk.as_bytes());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if status.is_some() {
                        break;
                    }
                }
            }
            if status.is_none() {
                match child.try_wait() {
                    Ok(Some(s)) => {
                        status = Some(s);
                        exited_at = Some(Instant::now());
                    }
                    Ok(None) => {
                        if deadline.is_some_and(|d| Instant::now() >= d) {
                            kill_process_group(&mut child);
                            let _ = child.wait();
                            // Drain whatever is already queued (at most
                            // STREAM_QUEUE_CHUNKS pieces), briefly.
                            // Returning drops `rx`, which unblocks any
                            // reader parked on a full queue.
                            while let Ok(chunk) = rx.try_recv() {
                                on_line(&chunk);
                                output.push(chunk.as_bytes());
                            }
                            return Err(Error::Timeout {
                                argv: argv.to_vec(),
                                timeout: timeout.unwrap(),
                                stdout: output.into_string().0,
                                stderr: String::new(),
                            });
                        }
                    }
                    Err(e) => {
                        return Err(Error::Io {
                            program: argv.first().cloned().unwrap_or_default(),
                            source: e,
                        })
                    }
                }
            }
        }
        // Dropping `rx` at return unblocks readers parked on a full
        // queue (grandchild still flooding a pipe we no longer read).
        let (stdout, truncated) = output.into_string();
        let out = Output {
            code: status.and_then(|s| s.code()),
            stdout,
            stderr: String::new(),
            truncated,
        };
        out.into_result(argv.to_vec())
    }

    /// Run argv inheriting this process's stdio (interactive `logs -f`).
    /// No timeout and deliberately NO own process group: Ctrl-C must
    /// reach the child through the terminal's foreground group.
    pub fn run_inherit(&self, argv: &[String], cwd: Option<&Path>) -> Result<Output> {
        let mut cmd = self.command(argv, cwd);
        let mut child = spawn(&mut cmd, argv)?;
        let status = child.wait().map_err(|e| Error::Io {
            program: argv.first().cloned().unwrap_or_default(),
            source: e,
        })?;
        Output {
            code: status.code(),
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
        }
        .into_result(argv.to_vec())
    }

    fn command(&self, argv: &[String], cwd: Option<&Path>) -> Command {
        let mut cmd = Command::new(argv.first().map(String::as_str).unwrap_or("podman"));
        cmd.args(&argv[1.min(argv.len())..]);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        // Force the Podman Compose provider instead of Docker Compose.
        cmd.env("PODMAN_COMPOSE_PROVIDER", "podman-compose");
        cmd
    }

    // ------------------------------------------------------------ queries

    /// `podman --version` → e.g. `"5.3.1"`. Err(NotFound) if absent.
    pub fn version(&self) -> Result<String> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "--version".into(),
        ];
        let out = self.run(&argv, None, TIMEOUT_PS)?;
        Ok(parse_version(&out.stdout).unwrap_or_else(|| out.stdout.trim().to_owned()))
    }
    pub fn is_available(&self) -> bool {
        self.version().is_ok()
    }

    fn info_field(&self, template: &str) -> Result<String> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "info".into(),
            "--format".into(),
            template.into(),
        ];
        Ok(self.run(&argv, None, TIMEOUT_PS)?.stdout.trim().to_owned())
    }
    /// Doctor: `podman info --format {{.Version.Version}}`.
    pub fn info_version(&self) -> Result<String> {
        self.info_field("{{.Version.Version}}")
    }
    /// `{{.Host.Security.Rootless}}` → bool; unparseable is Parse, not false.
    pub fn is_rootless(&self) -> Result<bool> {
        match self.info_field("{{.Host.Security.Rootless}}")?.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(Error::Parse(format!("rootless: {other:?}"))),
        }
    }
    /// `podman compose version` first line (doctor).
    pub fn compose_version(&self) -> Result<String> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "compose".into(),
            "version".into(),
        ];
        let out = self.run(&argv, None, TIMEOUT_PS)?;
        Ok(out.stdout.lines().next().unwrap_or("").trim().to_owned())
    }

    /// `podman system migrate` — pause-process recovery ONLY.
    /// Stops ALL of the user's rootless containers and the pause
    /// process and restarts nothing (see [`PAUSE_PROCESS_RECOVERY`]).
    /// Callers must have explicit user confirmation and must have
    /// re-probed that podman is actually in the pause-process
    /// failure class; never call this automatically, on a timer, or
    /// as a generic "podman is broken" hammer.
    pub fn system_migrate(&self) -> Result<Output> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "system".into(),
            "migrate".into(),
        ];
        self.run(&argv, None, TIMEOUT_STOP)
    }

    /// True only for containers carrying this project's compose
    /// labels: project label == our project (either label spelling)
    /// and a compose service label. Checked client-side on the parsed
    /// `ps` output, not just via the server-side `--filter`, so a
    /// same-named foreign container can never pass by name alone.
    fn is_managed(&self, c: &ContainerStatus) -> bool {
        let project_ok = ["io.podman.compose.project", "com.docker.compose.project"]
            .iter()
            .any(|k| c.labels.get(*k).map(String::as_str) == Some(self.project.as_str()));
        if !project_ok || !c.service.as_deref().is_some_and(|s| !s.is_empty()) {
            return false;
        }
        // Install-id: a present-but-different id is another install
        // (or a foreign project squatting on the name) — never ours.
        // Absent is tolerated only for the default project, whose
        // pre-label legacy containers must keep working until the
        // next start recreates them with the label.
        match (&self.install_id, c.labels.get("nyams.install-id")) {
            (Some(expected), Some(actual)) => actual == expected,
            (Some(_), None) => self.project == PROJECT_NAME,
            (None, _) => true,
        }
    }

    /// Containers from this install's pre-suffix era: project `nyams`
    /// (the old fixed name) carrying *our* install-id. Only relevant
    /// for non-default installs; empty for the default project.
    pub fn legacy_project_containers(&self) -> Result<Vec<ContainerStatus>> {
        if self.project == PROJECT_NAME {
            return Ok(Vec::new());
        }
        let Some(expected) = &self.install_id else {
            return Ok(Vec::new());
        };
        let out = self.run(&self.ps_argv_for(PROJECT_NAME, None), None, TIMEOUT_PS)?;
        Ok(parse_ps_json(&out.stdout)?
            .into_iter()
            .filter(|c| {
                c.labels.get("nyams.install-id") == Some(expected)
                    && c.service.as_deref().is_some_and(|s| !s.is_empty())
            })
            .collect())
    }

    /// Remove those legacy containers by verified ID (migration on
    /// start/destroy). Returns the service names removed. Containers
    /// without our install-id — another install, a user's own `nyams`
    /// project — are never touched.
    pub fn remove_legacy_project_containers(&self) -> Result<Vec<String>> {
        let mut removed = Vec::new();
        for c in self.legacy_project_containers()? {
            let target = if c.id.is_empty() { c.name.clone() } else { c.id.clone() };
            let argv = vec![
                self.binary.to_string_lossy().into_owned(),
                "rm".into(),
                "--force".into(),
                "--".into(),
                target,
            ];
            self.run(&argv, Some(&self.install_dir), Duration::from_secs(60))?;
            removed.push(c.service_or_name().to_owned());
        }
        Ok(removed)
    }

    /// Resolve a container name *or* compose service name to the one
    /// managed container it denotes, verifying labels (see
    /// [`Podman::is_managed`]). Exact container-name/id match wins;
    /// otherwise a unique service-label match. `Ok(None)` = absent or
    /// foreign (a foreign container squatting on the name is
    /// indistinguishable from absent, deliberately); ambiguity is an
    /// error rather than a guess, since callers pause/remove/exec.
    fn resolve_managed(&self, container: &str) -> Result<Option<ContainerStatus>> {
        validate_service_names(&[container])?;
        let managed: Vec<ContainerStatus> = self
            .list_containers()?
            .into_iter()
            .filter(|c| self.is_managed(c))
            .collect();
        let exact: Vec<&ContainerStatus> = managed
            .iter()
            .filter(|c| c.id == container || c.names.iter().any(|n| n == container))
            .collect();
        let matches: Vec<&ContainerStatus> = if exact.is_empty() {
            managed
                .iter()
                .filter(|c| c.service.as_deref() == Some(container))
                .collect()
        } else {
            exact
        };
        match matches.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some((*one).clone())),
            _ => Err(Error::Unmanaged {
                container: container.to_owned(),
                reason: "multiple managed containers match that name/service",
            }),
        }
    }

    /// [`Podman::resolve_managed`], but absent/foreign is a refusal.
    /// Returns the target to act on: the verified container's ID (not
    /// its name), so a container swapped in between the label check
    /// and the verb cannot be acted on by mistake.
    fn verify_managed(&self, container: &str) -> Result<String> {
        match self.resolve_managed(container)? {
            Some(c) if !c.id.is_empty() => Ok(c.id),
            Some(c) => Ok(c.name),
            None => Err(Error::Unmanaged {
                container: container.to_owned(),
                reason: "no container with that name/service carries the nyams compose labels",
            }),
        }
    }

    /// Inspect NetworkMode, lowercased; Ok(None) = no *managed*
    /// container by that name/service (absent, or a foreign container
    /// squatting on the name — either way the caller falls back to
    /// bridge, as Python) or empty mode. Other failures are Err,
    /// unlike Python which hid every failure as None.
    pub fn network_mode(&self, container: &str) -> Result<Option<String>> {
        let Some(target) = self.resolve_managed(container)? else {
            return Ok(None);
        };
        let target = if target.id.is_empty() { target.name } else { target.id };
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "inspect".into(),
            "--format".into(),
            "{{.HostConfig.NetworkMode}}".into(),
            "--".into(),
            target,
        ];
        match self.run(&argv, None, Duration::from_secs(5)) {
            Ok(out) => {
                let mode = out.stdout.trim().to_ascii_lowercase();
                Ok((!mode.is_empty()).then_some(mode))
            }
            Err(e @ Error::Exit { .. }) if e.detail().to_ascii_lowercase().contains("no such") => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn is_host_network(&self, container: &str) -> Result<bool> {
        Ok(self.network_mode(container)?.as_deref() == Some("host"))
    }

    /// State of the managed container with that name/service;
    /// Ok(None) if absent/foreign. Resolved from labelled `ps` JSON
    /// — the old `name=^x$` filter interpolated the name into a regex,
    /// so a `.` in a valid name matched any character.
    pub fn container_state(&self, container: &str) -> Result<Option<ContainerState>> {
        Ok(self.resolve_managed(container)?.map(|c| c.state))
    }

    /// `podman exec <container> <argv…>` (VPN IP checks), only into a
    /// label-verified managed container. Inner argv is caller-built
    /// fixed commands only — never user input.
    pub fn exec(&self, container: &str, argv: &[&str], timeout: Duration) -> Result<Output> {
        validate_service_names(&[container])?;
        if argv.is_empty() {
            return Err(Error::InvalidNames(vec!["<empty exec argv>".into()]));
        }
        let target = self.verify_managed(container)?;
        let mut full = vec![
            self.binary.to_string_lossy().into_owned(),
            "exec".into(),
            target,
        ];
        full.extend(argv.iter().map(|a| (*a).to_owned()));
        self.run(&full, None, timeout)
    }

    /// All containers of this install (running or not), label-verified
    /// client-side: a foreign container returned by a loose server
    /// filter is not listed as ours.
    pub fn list_containers(&self) -> Result<Vec<ContainerStatus>> {
        let out = self.run(&self.ps_argv(None), None, TIMEOUT_PS)?;
        Ok(parse_ps_json(&out.stdout)?
            .into_iter()
            .filter(|c| self.is_managed(c))
            .collect())
    }

    /// Containers for one service, verified against its compose label
    /// (Python `_managed_container_names`): a container whose label
    /// disagrees is never acted on.
    pub fn managed_containers(&self, service: &str) -> Result<Vec<ContainerStatus>> {
        validate_service_names(&[service])?;
        let out = self.run(&self.ps_argv(Some(service)), None, TIMEOUT_PS)?;
        Ok(parse_ps_json(&out.stdout)?
            .into_iter()
            .filter(|c| self.is_managed(c) && c.service.as_deref() == Some(service))
            .collect())
    }

    /// `podman stats --no-stream --format json` for all containers.
    pub fn stats(&self) -> Result<Vec<ContainerStats>> {
        let argv: Vec<String> = [
            self.binary.to_string_lossy().into_owned(),
            "stats".into(),
            "--no-stream".into(),
            "--format".into(),
            "json".into(),
        ]
        .into();
        let out = self.run(&argv, None, Duration::from_secs(15))?;
        parse_stats_json(&out.stdout)
    }

    /// True if `compose ps --quiet` lists anything (Python `create_containers` check).
    pub fn containers_exist(&self) -> Result<bool> {
        self.require_compose()?;
        let argv = self.compose_command(&["ps", "--quiet"]);
        let out = self.run(&argv, Some(&self.install_dir), TIMEOUT_PS)?;
        Ok(!out.stdout.trim().is_empty())
    }

    // ------------------------------------------------------- compose ops
    // Empty `services` = whole project, mirroring the Python CLI.

    fn compose_action(
        &self,
        args: &[&str],
        services: &[&str],
        timeout: Duration,
    ) -> Result<Output> {
        self.require_compose()?;
        validate_service_names(services)?;
        let mut tail: Vec<&str> = args.to_vec();
        tail.extend_from_slice(services);
        let argv = self.compose_command(&tail);
        self.run(&argv, Some(&self.install_dir), timeout)
    }

    /// `compose up -d [--remove-orphans] [services…]`
    /// (`--remove-orphans` only on a full start, as in Python).
    pub fn up(&self, services: &[&str]) -> Result<Output> {
        let mut args = vec!["up", "-d"];
        if services.is_empty() {
            args.push("--remove-orphans");
        }
        self.compose_action(&args, services, TIMEOUT_COMPOSE)
    }
    pub fn stop(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["stop"], services, TIMEOUT_STOP)
    }
    pub fn restart(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["restart"], services, TIMEOUT_COMPOSE)
    }
    /// `compose up -d --force-recreate [--remove-orphans] [services…]`:
    /// recreate containers so a regenerated compose file (env, ports,
    /// network topology, image) actually applies. Plain
    /// `compose restart` reuses the existing containers and silently
    /// ignores every compose change, so `nyams restart` uses this.
    pub fn up_force_recreate(&self, services: &[&str]) -> Result<Output> {
        let mut args = vec!["up", "-d", "--force-recreate"];
        if services.is_empty() {
            args.push("--remove-orphans");
        }
        self.compose_action(&args, services, TIMEOUT_COMPOSE)
    }
    pub fn pull(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["pull"], services, TIMEOUT_COMPOSE)
    }
    /// `compose down [--volumes] --remove-orphans` (whole project).
    pub fn down(&self, volumes: bool) -> Result<Output> {
        let mut args = vec!["down"];
        if volumes {
            args.push("--volumes");
        }
        args.push("--remove-orphans");
        self.compose_action(&args, &[], TIMEOUT_STOP)
    }
    /// `compose rm -f [services…]` (recycle path).
    pub fn compose_rm(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["rm", "-f"], services, TIMEOUT_STOP)
    }
    /// Dashboard "remove": `compose rm --stop --force <service>`.
    pub fn compose_remove_service(&self, service: &str) -> Result<Output> {
        self.compose_action(&["rm", "--stop", "--force"], &[service], Duration::from_secs(120))
    }

    /// Captured logs: `compose logs --no-color --tail=N <service>`.
    pub fn logs(&self, service: &str, tail: u32) -> Result<Output> {
        self.require_compose()?;
        validate_service_names(&[service])?;
        let tail_arg = format!("--tail={tail}");
        let argv = self.compose_command(&["logs", "--no-color", &tail_arg, service]);
        self.run(&argv, Some(&self.install_dir), TIMEOUT_ACTION)
    }

    /// Follow logs on the terminal: `compose logs -f <service>`, inherited stdio.
    pub fn logs_follow(&self, service: &str) -> Result<Output> {
        self.require_compose()?;
        validate_service_names(&[service])?;
        let argv = self.compose_command(&["logs", "-f", service]);
        self.run_inherit(&argv, Some(&self.install_dir))
    }

    // -------------------------------------------------------- direct ops

    /// Direct (non-compose) verb on one container. The container is
    /// label-verified first ([`Podman::verify_managed`]) and addressed
    /// by its verified ID: a foreign container that happens to share
    /// a service's name (another stack, a manual `podman run --name
    /// sonarr`) is refused, never paused/removed.
    fn direct(&self, verb: &str, container: &str, extra: &[&str], timeout: Duration) -> Result<Output> {
        let target = self.verify_managed(container)?;
        let mut argv = vec![
            self.binary.to_string_lossy().into_owned(),
            verb.to_owned(),
        ];
        argv.extend(extra.iter().map(|a| (*a).to_owned()));
        argv.push("--".into());
        argv.push(target);
        self.run(&argv, Some(&self.install_dir), timeout)
    }
    /// `podman pause -- <container>`; managed containers only.
    pub fn pause(&self, container: &str) -> Result<Output> {
        self.direct("pause", container, &[], Duration::from_secs(60))
    }
    /// `podman unpause -- <container>`; managed containers only.
    pub fn unpause(&self, container: &str) -> Result<Output> {
        self.direct("unpause", container, &[], Duration::from_secs(60))
    }
    /// `podman rm --force -- <container>` (destroy/remove paths);
    /// managed containers only.
    pub fn rm_force(&self, container: &str) -> Result<Output> {
        self.direct("rm", container, &["--force"], Duration::from_secs(60))
    }
}

enum Pipe {
    Out(std::process::ChildStdout),
    Err(std::process::ChildStderr),
}

fn spawn(cmd: &mut Command, argv: &[String]) -> Result<Child> {
    // ETXTBSY: binary momentarily open for writing (package update, or a
    // just-written script). Brief retry instead of failing the action.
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

enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
    Io(std::io::Error),
}

/// Put a captured/streaming child in its own process group
/// (pgid == child pid), so a timeout can kill the whole tree —
/// `podman` → `podman-compose` → its `podman` subprocesses — with
/// one `killpg`, instead of orphaning grandchildren that keep
/// mutating after nyams reports failure. Same session/terminal as
/// the parent (unlike `setsid`); the trade-off is that terminal
/// Ctrl-C no longer reaches these children directly, only nyams —
/// acceptable for captured runs (stdin is null, output is piped),
/// and `run_inherit` keeps the foreground group for interactive use.
/// Containers themselves are not in this group (conmon detaches),
/// so killing the group kills clients, never running containers.
pub fn own_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// SIGKILL the child's whole process group, falling back to
/// `child.kill()` if the group signal fails (already gone, or a
/// child that was not spawned via [`own_process_group`]). Call
/// BEFORE `child.wait()`: while the child is unreaped its pid
/// cannot be recycled, so `-pid` still names its group and cannot
/// have been reused by an unrelated group. No SIGTERM grace: the
/// timeout already expired, and a compose tree that ignores TERM
/// would keep mutating past the reported failure — the previous
/// behaviour was SIGKILL of the direct child, this only widens it
/// to the tree that child spawned.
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
            // SAFETY: kill(2) with a negative pid signals the
            // process group; both arguments are plain ints and the
            // call has no memory effects. ESRCH (group already
            // empty) is expected and ignored via the fallback.
            if unsafe { kill(-pid, SIGKILL) } == 0 {
                return;
            }
            }
        }
    }
    let _ = child.kill();
}

fn wait_with_timeout(child: &mut Child, deadline: Instant) -> WaitOutcome {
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

/// Bounded tail capture: the last `cap` bytes pushed, held as a queue
/// of [`TAIL_CHUNK_BYTES`] chunks. Trimming drops whole front chunks
/// (no per-chunk memmove of the whole tail), and small pushes are
/// coalesced into the back chunk, so retained memory is `cap` plus a
/// couple of chunks of slack no matter how much was pushed or how
/// small the individual pushes were.
struct TailBuffer {
    chunks: VecDeque<Vec<u8>>,
    len: usize,
    cap: usize,
    truncated: bool,
}

impl TailBuffer {
    fn new(cap: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            len: 0,
            cap,
            truncated: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        if self.cap == 0 {
            self.truncated = true;
            return;
        }
        if chunk.len() >= self.cap {
            // Only the chunk's own tail survives; never copy more
            // than `cap` bytes of it.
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
            // Trim per piece, so `len` never exceeds `cap` by more
            // than one chunk even for a near-`cap` push.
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

    fn into_string(self) -> (String, bool) {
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

/// One captured stream: the reader thread tail-caps into `tail` as
/// bytes arrive, so partial output is available even if a grandchild
/// keeps the pipe open after a kill, and nothing queues unboundedly
/// while the caller waits for the child.
struct Capture {
    tail: Mutex<TailBuffer>,
    done: AtomicBool,
    abandoned: AtomicBool,
}

/// Reader thread: drains a pipe fully (no deadlock on a full pipe
/// buffer) into a bounded [`Capture`]. Excess output is discarded at
/// read time, not queued for a later trim.
fn reader_thread<R: Read + Send + 'static>(pipe: Option<R>) -> Arc<Capture> {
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
                        // Re-check under the lock: `collect` sets
                        // `abandoned` before taking the buffer under
                        // the same lock, so no append can land after
                        // the snapshot and keep memory alive.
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

/// Snapshot a capture, waiting up to `grace_deadline` for EOF. A pipe
/// still held open past the deadline (grandchild) returns what was
/// captured; the reader is abandoned so it stops appending — and
/// exits on its next read — instead of retaining the buffer.
fn collect(capture: &Capture, grace_deadline: Instant) -> (String, bool) {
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

/// Append keeping only the last `cap` bytes, on a char boundary.
/// Never copies more than `cap` bytes of `chunk`, and shrinks an
/// over-grown buffer back toward `cap`, so retained memory stays
/// bounded by `cap` even after a huge chunk.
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

/// Keep only the last [`MAX_JOB_OUTPUT_CHARS`] chars (dashboard job log).
pub fn tail_chars(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match s.char_indices().rev().nth(max_chars - 1) {
        Some((idx, _)) if idx > 0 => &s[idx..],
        _ => s,
    }
}

pub fn parse_version(stdout: &str) -> Option<String> {
    // "podman version 5.3.1" / "podman version 5.3.1-dev"
    stdout
        .split_whitespace()
        .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains('.'))
        .map(|w| w.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-').to_owned())
}

// ---------------------------------------------------------------- status

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Exited,
    Dead,
    Removing,
    Stopped,
    /// No container exists for the service (synthesised, never from podman).
    NotCreated,
    Unknown(String),
}

impl ContainerState {
    pub fn parse(state: &str, status: &str) -> Self {
        match state.trim().to_ascii_lowercase().as_str() {
            "created" | "configured" => Self::Created,
            "running" => Self::Running,
            "paused" => Self::Paused,
            "exited" => Self::Exited,
            "dead" => Self::Dead,
            "removing" => Self::Removing,
            "stopped" => Self::Stopped,
            "" => Self::from_status(status),
            other => Self::Unknown(other.to_owned()),
        }
    }
    /// Derive from human Status ("Up 2 hours", "Exited (0) 3 days ago",
    /// "Created", "Up … (Paused)") when State is absent.
    fn from_status(status: &str) -> Self {
        let s = status.trim().to_ascii_lowercase();
        if s.contains("(paused)") || s.starts_with("paused") {
            Self::Paused
        } else if s.starts_with("up") || s.starts_with("running") {
            Self::Running
        } else if s.starts_with("exited") {
            Self::Exited
        } else if s.starts_with("created") {
            Self::Created
        } else if s.starts_with("dead") {
            Self::Dead
        } else if s.starts_with("removing") {
            Self::Removing
        } else if s.is_empty() {
            Self::Unknown(String::new())
        } else {
            Self::Unknown(s)
        }
    }
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }
    pub fn as_str(&self) -> &str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Exited => "exited",
            Self::Dead => "dead",
            Self::Removing => "removing",
            Self::Stopped => "stopped",
            Self::NotCreated => "not created",
            Self::Unknown(s) => s,
        }
    }
}
impl fmt::Display for ContainerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMapping {
    pub host_ip: Option<String>,
    pub host_port: Option<u16>,
    pub container_port: Option<u16>,
    pub protocol: Option<String>,
}
impl PortMapping {
    /// "8096->8096/tcp", only for published ports (Python show_status).
    pub fn display(&self) -> Option<String> {
        let host = self.host_port.filter(|p| *p != 0)?;
        Some(format!(
            "{host}->{}/{}",
            self.container_port.map(|p| p.to_string()).unwrap_or_default(),
            self.protocol.as_deref().unwrap_or("")
        ))
    }
}

#[derive(Debug, Clone)]
pub struct ContainerStatus {
    pub id: String,
    /// First name, leading `/` stripped.
    pub name: String,
    pub names: Vec<String>,
    /// Compose service label, if present.
    pub service: Option<String>,
    pub state: ContainerState,
    /// Human status, e.g. "Up 2 hours" / "Exited (1) 5 minutes ago".
    pub status: String,
    pub image: String,
    pub ports: Vec<PortMapping>,
    pub labels: BTreeMap<String, String>,
    pub created_at: Option<String>,
}

impl ContainerStatus {
    /// Service label, else container name (Python snapshot keying).
    pub fn service_or_name(&self) -> &str {
        self.service.as_deref().unwrap_or(&self.name)
    }
    pub fn port_displays(&self) -> Vec<String> {
        self.ports.iter().filter_map(PortMapping::display).collect()
    }
}

/// One expected service merged with reality (Python summary/snapshot).
#[derive(Debug, Clone)]
pub struct ServiceStatus {
    pub service: String,
    pub state: ContainerState,
    pub container: Option<ContainerStatus>,
}

/// Merge expected services (sorted, de-duplicated) with `ps` results;
/// services with no container get [`ContainerState::NotCreated`].
pub fn merge_service_status(
    expected: &[&str],
    containers: &[ContainerStatus],
) -> Vec<ServiceStatus> {
    let mut names: Vec<&str> = expected.to_vec();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .map(|svc| {
            let container = containers
                .iter()
                .find(|c| c.service_or_name() == svc)
                .cloned();
            let state = container
                .as_ref()
                .map(|c| c.state.clone())
                .unwrap_or(ContainerState::NotCreated);
            ServiceStatus { service: svc.to_owned(), state, container }
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct ContainerStats {
    pub id: String,
    pub name: String,
    /// Raw podman CPU % — relative to ONE logical core. Divide by host
    /// CPU count for a host-capacity figure (Python `_snapshot`).
    pub cpu_percent: Option<f64>,
    pub mem_used_bytes: Option<u64>,
    pub mem_limit_bytes: Option<u64>,
    pub mem_percent: Option<f64>,
    pub net_io: String,
    pub block_io: String,
    pub pids: Option<u64>,
}

// ------------------------------------------------------------ ps parsing

/// Parse `podman ps -a --format json`. Accepts a JSON array, a single
/// object, or newline-delimited objects (podman versions differ;
/// Python `_json_lines` accepted all three, skipping bad lines in
/// NDJSON mode). Empty output → empty vec. Garbage → Err(Parse) only
/// when nothing at all could be read from non-empty input.
pub fn parse_ps_json(raw: &str) -> Result<Vec<ContainerStatus>> {
    Ok(json_objects(raw)?
        .iter()
        .map(container_from_json)
        .collect())
}

pub fn parse_stats_json(raw: &str) -> Result<Vec<ContainerStats>> {
    Ok(json_objects(raw)?.iter().map(stats_from_json).collect())
}

fn container_from_json(v: &Json) -> ContainerStatus {
    let labels: BTreeMap<String, String> = match v.get_any(&["Labels", "labels"]) {
        Some(Json::Obj(map)) => map
            .iter()
            .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_owned())))
            .collect(),
        _ => BTreeMap::new(),
    };
    let mut names: Vec<String> = Vec::new();
    match v.get_any(&["Names", "names"]) {
        Some(Json::Arr(items)) => names.extend(
            items.iter().filter_map(Json::as_str).map(|s| s.trim_start_matches('/').to_owned()),
        ),
        Some(Json::Str(s)) => names.push(s.trim_start_matches('/').to_owned()),
        _ => {}
    }
    if names.is_empty() {
        if let Some(s) = v.str_any(&["NamesStr", "Name", "name"]) {
            names.push(s.trim_start_matches('/').to_owned());
        }
    }
    let status = v.str_any(&["Status", "status"]).unwrap_or_default().to_owned();
    let state_raw = v.str_any(&["State", "state"]).unwrap_or_default();
    let ports = match v.get_any(&["Ports", "ports"]) {
        Some(Json::Arr(items)) => items.iter().filter_map(port_from_json).collect(),
        _ => Vec::new(),
    };
    ContainerStatus {
        id: v.str_any(&["Id", "ID", "id"]).unwrap_or_default().to_owned(),
        name: names.first().cloned().unwrap_or_else(|| "unknown".into()),
        names,
        service: labels
            .get("io.podman.compose.service")
            .or_else(|| labels.get("com.docker.compose.service"))
            .cloned(),
        state: ContainerState::parse(state_raw, &status),
        status,
        image: v.str_any(&["Image", "image"]).unwrap_or_default().to_owned(),
        ports,
        labels,
        created_at: v
            .str_any(&["CreatedAt", "Created", "created_at"])
            .map(str::to_owned),
    }
}

fn port_from_json(v: &Json) -> Option<PortMapping> {
    if let Some(s) = v.as_str() {
        // "0.0.0.0:8096->8096/tcp" style, just in case.
        let (host, rest) = s.split_once("->")?;
        let host_port = host.rsplit(':').next()?.parse().ok();
        let (cport, proto) = rest.split_once('/').unwrap_or((rest, ""));
        return Some(PortMapping {
            host_ip: host.rsplit_once(':').map(|(ip, _)| ip.to_owned()),
            host_port,
            container_port: cport.parse().ok(),
            protocol: (!proto.is_empty()).then(|| proto.to_owned()),
        });
    }
    Some(PortMapping {
        host_ip: v.str_any(&["host_ip", "HostIp", "HostIP"]).map(str::to_owned),
        host_port: v.u16_any(&["host_port", "HostPort", "PublishedPort"]),
        container_port: v.u16_any(&["container_port", "ContainerPort", "PrivatePort"]),
        protocol: v.str_any(&["protocol", "Protocol", "Type"]).map(str::to_owned),
    })
}

fn stats_from_json(v: &Json) -> ContainerStats {
    let mem = v.str_any(&["MemUsage", "MemUsageStr", "mem_usage"]).unwrap_or_default();
    let (used, limit) = parse_bytes_pair(mem);
    ContainerStats {
        id: v.str_any(&["Id", "ID", "id", "ContainerID"]).unwrap_or_default().to_owned(),
        name: v
            .str_any(&["Name", "name"])
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_owned(),
        cpu_percent: parse_percent_value(v.get_any(&["CPUPerc", "CPU %", "cpu_percent", "CpuPerc"])),
        mem_used_bytes: used,
        mem_limit_bytes: limit,
        mem_percent: parse_percent_value(v.get_any(&["MemPerc", "MEM %", "mem_percent"])),
        net_io: v.str_any(&["NetIO", "net_io"]).unwrap_or_default().to_owned(),
        block_io: v.str_any(&["BlockIO", "block_io"]).unwrap_or_default().to_owned(),
        pids: v.get_any(&["PIDs", "pids"]).and_then(Json::as_u64),
    }
}

// -------------------------------------------------------- scalar parsers

/// "12.34%" → 12.34. Strict full-match, like Python `_parse_percent`.
pub fn parse_percent(value: &str) -> Option<f64> {
    let s = value.trim().strip_suffix('%')?.trim();
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    s.parse().ok()
}

fn parse_percent_value(v: Option<&Json>) -> Option<f64> {
    match v {
        Some(Json::Num(n)) => Some(*n),
        Some(Json::Str(s)) => parse_percent(s).or_else(|| s.trim().parse().ok()),
        _ => None,
    }
}

/// "10.5MiB" → bytes; "1.2GB" decimal, "1.2GiB" binary, bare "512B".
/// Port of Python `_parse_used_bytes` unit handling.
pub fn parse_bytes(value: &str) -> Option<u64> {
    let s = value.trim();
    let split = s.find(|c: char| c.is_ascii_alphabetic())?;
    let (num, unit) = s.split_at(split);
    let amount: f64 = num.trim().parse().ok()?;
    if amount < 0.0 {
        return None;
    }
    let unit = unit.trim().to_ascii_uppercase();
    if unit == "B" {
        return Some(amount as u64);
    }
    let first = unit.chars().next()?;
    let exponent = "KMGTPE".find(first)? as u32 + 1;
    // Valid units: K/KB/KiB, M/MB/MiB, … (podman emits KiB/MiB/GiB).
    if !matches!(unit.len(), 1..=3) || !unit.ends_with('B') && unit.len() != 1 {
        return None;
    }
    let base: f64 = if unit.contains('I') { 1024.0 } else { 1000.0 };
    Some((amount * base.powi(exponent as i32)) as u64)
}

/// "10MiB / 2GiB" → (used, limit).
pub fn parse_bytes_pair(value: &str) -> (Option<u64>, Option<u64>) {
    match value.split_once('/') {
        Some((used, limit)) => (parse_bytes(used), parse_bytes(limit)),
        None => (parse_bytes(value), None),
    }
}

/// Used side only — Python `_parse_used_bytes`.
pub fn parse_used_bytes(value: &str) -> Option<u64> {
    parse_bytes_pair(value).0
}

// ------------------------------------------------------------- mini JSON
// Just enough JSON for podman --format json: objects, arrays, strings
// (with \u escapes incl. surrogate pairs), numbers, bool, null.
// Depth-capped so hostile/garbled output cannot overflow the stack.

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(map) => map.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn get_any(&self, keys: &[&str]) -> Option<&Json> {
        keys.iter().find_map(|k| self.get(k))
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn str_any(&self, keys: &[&str]) -> Option<&str> {
        self.get_any(keys).and_then(Json::as_str)
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) if *n >= 0.0 => Some(*n as u64),
            Json::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
    fn u16_any(&self, keys: &[&str]) -> Option<u16> {
        self.get_any(keys)
            .and_then(Json::as_u64)
            .and_then(|n| u16::try_from(n).ok())
    }
}

/// Whole-document JSON (array/object), else NDJSON lines (bad lines
/// skipped). Non-empty input yielding nothing is a Parse error —
/// Python silently returned [] here, which masked broken podman output
/// as "no containers"; callers that want leniency can map_err to vec![].
fn json_objects(raw: &str) -> Result<Vec<Json>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(value) = JsonParser::new(trimmed).parse_document() {
        return Ok(match value {
            Json::Arr(items) => items
                .into_iter()
                .filter(|i| matches!(i, Json::Obj(_)))
                .collect(),
            obj @ Json::Obj(_) => vec![obj],
            _ => Vec::new(),
        });
    }
    let values: Vec<Json> = trimmed
        .lines()
        .filter_map(|line| JsonParser::new(line.trim()).parse_document().ok())
        .filter(|v| matches!(v, Json::Obj(_)))
        .collect();
    if values.is_empty() {
        Err(Error::Parse(format!(
            "not JSON: {}",
            trimmed.chars().take(120).collect::<String>()
        )))
    } else {
        Ok(values)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self { bytes: s.as_bytes(), pos: 0 }
    }
    fn parse_document(&mut self) -> std::result::Result<Json, ()> {
        let v = self.value(0)?;
        self.ws();
        if self.pos == self.bytes.len() { Ok(v) } else { Err(()) }
    }
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> std::result::Result<u8, ()> {
        self.ws();
        self.bytes.get(self.pos).copied().ok_or(())
    }
    fn value(&mut self, depth: usize) -> std::result::Result<Json, ()> {
        if depth > 128 {
            return Err(());
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut map = Vec::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(map));
                }
                loop {
                    let key = match self.value(depth + 1)? {
                        Json::Str(s) => s,
                        _ => return Err(()),
                    };
                    if self.peek()? != b':' {
                        return Err(());
                    }
                    self.pos += 1;
                    let val = self.value(depth + 1)?;
                    map.push((key, val));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(map));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => self.number(),
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> std::result::Result<Json, ()> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(())
        }
    }
    fn number(&mut self) -> std::result::Result<Json, ()> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .map(Json::Num)
            .ok_or(())
    }
    fn string(&mut self) -> std::result::Result<String, ()> {
        // self.bytes[self.pos] == '"'
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or(())?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or(())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err(()),
                    }
                }
                _ => {
                    // Copy the full UTF-8 sequence for this lead byte.
                    let len = utf8_len(b);
                    let end = (self.pos - 1 + len).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[self.pos - 1..end]) {
                        Ok(s) => {
                            out.push_str(s);
                            self.pos = end;
                        }
                        Err(_) => return Err(()),
                    }
                }
            }
        }
    }
    fn hex4(&mut self) -> std::result::Result<u32, ()> {
        let s = self.bytes.get(self.pos..self.pos + 4).ok_or(())?;
        let n = u32::from_str_radix(std::str::from_utf8(s).map_err(|_| ())?, 16)
            .map_err(|_| ())?;
        self.pos += 4;
        Ok(n)
    }
    fn unicode_escape(&mut self) -> std::result::Result<char, ()> {
        let hi = self.hex4()?;
        if (0xD800..0xDC00).contains(&hi) {
            // High surrogate: expect \uDC00..DFFF next.
            if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                self.pos += 2;
                let lo = self.hex4()?;
                if (0xDC00..0xE000).contains(&lo) {
                    let c = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    return char::from_u32(c).ok_or(());
                }
            }
            return Ok('\u{FFFD}');
        }
        Ok(char::from_u32(hi).unwrap_or('\u{FFFD}'))
    }
}

fn utf8_len(lead: u8) -> usize {
    match lead {
        0..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const PS_JSON: &str = r#"[
      {"Id":"abc123","Names":["/nyams-jellyfin"],"Image":"docker.io/jellyfin/jellyfin:latest",
       "State":"running","Status":"Up 2 hours",
       "Labels":{"io.podman.compose.project":"nyams","com.docker.compose.service":"jellyfin"},
       "Ports":[{"host_ip":"0.0.0.0","host_port":8096,"container_port":8096,"protocol":"tcp"},
                {"host_ip":"","host_port":0,"container_port":7359,"protocol":"udp"}],
       "CreatedAt":"2026-12-22 10:00:00 +0330 +0330"},
      {"Id":"def456","Names":["nyams-sonarr"],"Image":"lscr.io/linuxserver/sonarr",
       "State":"exited","Status":"Exited (1) 5 minutes ago",
       "Labels":{"io.podman.compose.project":"nyams","io.podman.compose.service":"sonarr"},
       "Ports":[]},
      {"Id":"ghi789","NamesStr":"/orphan","State":"","Status":"Created","Labels":null,"Ports":null}
    ]"#;

    #[test]
    fn parses_ps_array() {
        let cs = parse_ps_json(PS_JSON).unwrap();
        assert_eq!(cs.len(), 3);
        assert_eq!(cs[0].name, "nyams-jellyfin");
        assert_eq!(cs[0].service.as_deref(), Some("jellyfin"));
        assert_eq!(cs[0].state, ContainerState::Running);
        assert_eq!(cs[0].port_displays(), vec!["8096->8096/tcp"]); // host_port 0 skipped
        assert_eq!(cs[1].service.as_deref(), Some("sonarr"));
        assert_eq!(cs[1].state, ContainerState::Exited);
        assert_eq!(cs[2].name, "orphan");
        assert_eq!(cs[2].service, None);
        assert_eq!(cs[2].state, ContainerState::Created); // derived from Status
        assert_eq!(cs[2].service_or_name(), "orphan");
    }

    #[test]
    fn parses_ndjson_and_empty_and_garbage() {
        let nd = "{\"Names\":[\"a\"],\"State\":\"running\",\"Status\":\"Up\"}\nnot json\n{\"Names\":[\"b\"],\"State\":\"paused\",\"Status\":\"Up (Paused)\"}\n";
        let cs = parse_ps_json(nd).unwrap();
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[1].state, ContainerState::Paused);
        assert!(parse_ps_json("").unwrap().is_empty());
        assert!(parse_ps_json("[]").unwrap().is_empty());
        assert!(parse_ps_json("Error: something broke").is_err());
        // single object, escaped + unicode label
        let one = parse_ps_json(r#"{"Names":["x"],"Labels":{"com.docker.compose.service":"aé\ud83d\ude00"}}"#).unwrap();
        assert_eq!(one[0].service.as_deref(), Some("aé😀"));
    }

    #[test]
    fn parses_stats_variants() {
        let raw = r#"[{"Id":"abc","Name":"nyams-jellyfin","CPUPerc":"12.50%","MemUsage":"512MiB / 2GiB","MemPerc":"25.00%","NetIO":"1kB / 2kB","BlockIO":"0B / 0B","PIDs":42},
                      {"name":"/nyams-sonarr","cpu_percent":3.25,"mem_usage":"1.5GB / 4GB"}]"#;
        let st = parse_stats_json(raw).unwrap();
        assert_eq!(st[0].cpu_percent, Some(12.5));
        assert_eq!(st[0].mem_used_bytes, Some(512 * 1024 * 1024));
        assert_eq!(st[0].mem_limit_bytes, Some(2 * 1024 * 1024 * 1024));
        assert_eq!(st[0].pids, Some(42));
        assert_eq!(st[1].name, "nyams-sonarr");
        assert_eq!(st[1].cpu_percent, Some(3.25));
        assert_eq!(st[1].mem_used_bytes, Some(1_500_000_000));
    }

    #[test]
    fn scalar_parsers() {
        assert_eq!(parse_percent(" 0.00% "), Some(0.0));
        assert_eq!(parse_percent("--"), None);
        assert_eq!(parse_percent("12"), None); // strict: needs %
        assert_eq!(parse_bytes("512B"), Some(512));
        assert_eq!(parse_bytes("10KiB"), Some(10240));
        assert_eq!(parse_bytes("10kB"), Some(10000));
        assert_eq!(parse_bytes("garbage"), None);
        assert_eq!(parse_used_bytes("3MiB / 1GiB"), Some(3 * 1024 * 1024));
        assert_eq!(parse_version("podman version 5.3.1\n"), Some("5.3.1".into()));
    }

    #[test]
    fn service_name_validation() {
        for ok in ["jellyfin", "my-svc_1.2", "a"] {
            assert!(valid_service_name(ok), "{ok}");
        }
        for bad in ["--all", "-d", "", "a b", "a;b", "../etc", "a/b"] {
            assert!(!valid_service_name(bad), "{bad}");
        }
        assert!(validate_service_names(&["ok", "--all"]).is_err());
    }

    #[test]
    fn merge_expected_with_reality() {
        let cs = parse_ps_json(PS_JSON).unwrap();
        let merged = merge_service_status(&["sonarr", "jellyfin", "radarr", "jellyfin"], &cs);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].service, "jellyfin");
        assert_eq!(merged[0].state, ContainerState::Running);
        assert_eq!(merged[1].state, ContainerState::NotCreated); // radarr
        assert_eq!(merged[2].state, ContainerState::Exited); // sonarr
    }

    /// Fake podman: logs argv/env/cwd, emits canned ps/stats, can fail/sleep.
    fn fake_podman(dir: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(COMPOSE_FILE), "services: {}\n").unwrap();
        let script = dir.join("podman");
        let script_body = r#"#!/bin/sh
echo "$@" >> "LOGPATH"
echo "provider=$PODMAN_COMPOSE_PROVIDER cwd=$(pwd)" >> "LOGPATH"
case "$1" in
  --version) echo "podman version 5.3.1";;
  info) case "$*" in *Rootless*) echo true;; *) echo 5.3.1;; esac;;
  inspect) case "$*" in *ghost*) echo "Error: no such object: ghost" >&2; exit 125;; *) echo host;; esac;;
  exec) echo "exec ok: $*";;
  ps) case "$*" in *"{{.State}}"*) echo running;; *) cat "PSPATH";; esac;;
  stats) echo '[{"Name":"nyams-jellyfin","CPUPerc":"1.00%","MemUsage":"10MiB / 1GiB"}]';;
  compose)
    case "$*" in
      *failme*) echo "boom on stderr" >&2; exit 3;;
      *orphanrun*) (sleep 1; echo orphan > "DIRPATH/orphan-run.txt") & echo started; sleep 30;;
      *orphanstream*) (sleep 1; echo orphan > "DIRPATH/orphan-stream.txt") & echo started; sleep 30;;
      *sleepme*) echo started; sleep 30;;
      *floodme*) head -c 3000000 /dev/zero | tr '\000' 'x'; echo; echo flood-done >&2;;
      *"ps --quiet"*) echo abc123;;
      *version*) echo "podman-compose version 1.5.0";;
      *) echo "compose ok: $*";;
    esac;;
  *) echo "direct ok: $*";;
esac
"#;
        std::fs::write(&script, script_body.replace("DIRPATH", &dir.to_string_lossy()).replace("LOGPATH", &dir.join("argv.log").to_string_lossy()).replace("PSPATH", &dir.join("ps.json").to_string_lossy())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.join("ps.json"), PS_JSON).unwrap();
        script
    }

    fn client(tag: &str) -> (Podman, PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("nyams-podman-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = fake_podman(&dir);
        let log = dir.join("argv.log");
        (Podman::new(&dir).with_binary(bin), dir, log)
    }

    #[test]
    fn subprocess_compose_env_cwd_and_argv() {
        let (pm, dir, log) = client("compose");
        let out = pm.up(&[]).unwrap();
        assert!(out.stdout.contains("compose ok"));
        pm.up(&["jellyfin"]).unwrap();
        pm.up_force_recreate(&[]).unwrap();
        pm.up_force_recreate(&["sonarr"]).unwrap();
        pm.stop(&["sonarr"]).unwrap();
        assert!(pm.containers_exist().unwrap());
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(log.contains("compose --project-name nyams --file podman-compose.yml up -d --remove-orphans"), "{log}");
        assert!(log.contains("up -d jellyfin"), "{log}"); // no --remove-orphans for partial
        // restart = recreate: regenerated compose/env/topology applies
        assert!(log.contains("up -d --force-recreate --remove-orphans"), "{log}");
        assert!(log.contains("up -d --force-recreate sonarr"), "{log}");
        assert!(!log.contains("compose --project-name nyams --file podman-compose.yml restart"), "{log}");
        assert!(log.contains("provider=podman-compose"), "{log}");
        assert!(log.contains(&format!("cwd={}", dir.display())), "{log}");
    }

    #[test]
    fn subprocess_status_stats_and_managed_filter() {
        let (pm, _dir, _log) = client("status");
        assert_eq!(pm.version().unwrap(), "5.3.1");
        let cs = pm.list_containers().unwrap();
        // The unlabelled orphan is not ours and is not listed.
        assert_eq!(cs.len(), 2);
        // fake returns all 3 for any filter; label check must narrow it
        let managed = pm.managed_containers("jellyfin").unwrap();
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].name, "nyams-jellyfin");
        let st = pm.stats().unwrap();
        assert_eq!(st[0].mem_used_bytes, Some(10 * 1024 * 1024));
    }

    #[test]
    fn subprocess_errors() {
        let (pm, dir, _log) = client("errors");
        // non-zero exit carries detail
        let err = pm.up(&["failme"]).unwrap_err();
        assert!(matches!(err, Error::Exit { code: Some(3), .. }), "{err:?}");
        assert_eq!(err.detail(), "boom on stderr");
        // invalid name rejected before spawn
        assert!(matches!(pm.up(&["--all"]).unwrap_err(), Error::InvalidNames(_)));
        assert!(matches!(pm.pause("--all").unwrap_err(), Error::InvalidNames(_)));
        // missing binary
        let missing = Podman::new(&dir).with_binary("/nonexistent/podman-xyz");
        assert!(missing.version().unwrap_err().is_not_found());
        // missing compose file
        let bare = std::env::temp_dir().join(format!("nyams-podman-bare-{}", std::process::id()));
        std::fs::create_dir_all(&bare).unwrap();
        let pm2 = Podman::new(&bare).with_binary(dir.join("podman"));
        assert!(matches!(pm2.up(&[]).unwrap_err(), Error::ComposeMissing { .. }));
    }

    #[test]
    fn subprocess_info_inspect_state_exec() {
        let (pm, _dir, log) = client("info");
        assert_eq!(pm.info_version().unwrap(), "5.3.1");
        assert!(pm.is_rootless().unwrap());
        assert!(pm.compose_version().unwrap().contains("1.5.0"));
        // "sonarr" resolves via its service label to the managed
        // container (nyams-sonarr/def456); inspect acts on the ID.
        assert_eq!(pm.network_mode("sonarr").unwrap().as_deref(), Some("host"));
        assert!(pm.is_host_network("sonarr").unwrap());
        assert_eq!(pm.network_mode("ghost").unwrap(), None);
        // Unlabelled "orphan" in ps output is foreign: invisible.
        assert_eq!(pm.network_mode("orphan").unwrap(), None);
        assert_eq!(pm.container_state("sonarr").unwrap(), Some(ContainerState::Exited));
        assert_eq!(pm.container_state("jellyfin").unwrap(), Some(ContainerState::Running));
        assert_eq!(pm.container_state("orphan").unwrap(), None);
        assert_eq!(pm.container_state("ghost").unwrap(), None);
        let out = pm.exec("sonarr", &["curl", "-s", "https://example.invalid"], Duration::from_secs(7)).unwrap();
        assert!(out.stdout.contains("exec def456 curl"), "{}", out.stdout);
        assert!(matches!(pm.exec("--all", &["id"], Duration::from_secs(1)).unwrap_err(), Error::InvalidNames(_)));
        assert!(matches!(pm.exec("sonarr", &[], Duration::from_secs(1)).unwrap_err(), Error::InvalidNames(_)));
        // Absent/foreign containers are refused, never exec'd into.
        assert!(matches!(pm.exec("qbittorrent", &["id"], Duration::from_secs(1)).unwrap_err(), Error::Unmanaged { .. }));
        assert!(matches!(pm.exec("orphan", &["id"], Duration::from_secs(1)).unwrap_err(), Error::Unmanaged { .. }));
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(log.contains("inspect --format {{.HostConfig.NetworkMode}} -- def456"), "{log}");
        assert!(!log.contains("-- ghost"), "foreign/absent must not be inspected: {log}");
        assert!(!log.contains("name=^"), "regex name filter must be gone: {log}");
    }

    #[test]
    fn direct_ops_refuse_foreign_containers() {
        let (pm, dir, log) = client("foreign");
        // A foreign stack squats on the exact name+service "sonarr"
        // (different project label), an unlabelled "lidarr" exists,
        // and the real managed container is nyams-radarr/managed1.
        // The fake returns all of them for any ps filter, so only the
        // client-side label check can tell them apart.
        std::fs::write(
            dir.join("ps.json"),
            r#"[
              {"Id":"foreign1","Names":["/sonarr"],"State":"running","Status":"Up",
               "Labels":{"io.podman.compose.project":"otherstack","io.podman.compose.service":"sonarr"}},
              {"Id":"nolabel1","Names":["/lidarr"],"State":"running","Status":"Up","Labels":null},
              {"Id":"managed1","Names":["/nyams-radarr"],"State":"running","Status":"Up",
               "Labels":{"io.podman.compose.project":"nyams","io.podman.compose.service":"radarr"}}
            ]"#,
        )
        .unwrap();
        for err in [
            pm.pause("sonarr").unwrap_err(),
            pm.unpause("sonarr").unwrap_err(),
            pm.rm_force("sonarr").unwrap_err(),
            pm.pause("lidarr").unwrap_err(),
            pm.rm_force("ghost").unwrap_err(),
        ] {
            assert!(matches!(err, Error::Unmanaged { .. }), "{err:?}");
        }
        assert!(matches!(
            pm.exec("sonarr", &["id"], Duration::from_secs(1)).unwrap_err(),
            Error::Unmanaged { .. }
        ));
        assert_eq!(pm.network_mode("sonarr").unwrap(), None);
        assert_eq!(pm.container_state("sonarr").unwrap(), None);
        // Managed container: by service name and by container name,
        // both acting on the verified ID.
        assert!(pm.pause("radarr").unwrap().stdout.contains("pause -- managed1"));
        assert!(pm.unpause("nyams-radarr").unwrap().stdout.contains("unpause -- managed1"));
        assert!(pm.rm_force("radarr").unwrap().stdout.contains("rm --force -- managed1"));
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(!log.contains("foreign1"), "foreign container was acted on: {log}");
        assert!(!log.contains("nolabel1"), "unlabelled container was acted on: {log}");
        assert!(!log.contains("-- sonarr"), "foreign name was acted on: {log}");
    }

    #[test]
    fn subprocess_timeout_kills_and_streaming() {
        let (pm, _dir, _log) = client("timeout");
        let argv = pm.compose_command(&["up", "sleepme"]);
        let start = Instant::now();
        let err = pm.run(&argv, Some(pm.install_dir()), Duration::from_millis(300)).unwrap_err();
        assert!(matches!(err, Error::Timeout { .. }), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(5), "child not killed promptly");
        if let Error::Timeout { stdout, .. } = &err {
            assert!(stdout.contains("started"), "partial output kept: {stdout}");
        }
        // streaming delivers lines and returns merged output
        let mut lines = String::new();
        let out = pm.run_streaming(&pm.compose_command(&["pull", "jellyfin"]),
            Some(pm.install_dir()), Some(Duration::from_secs(10)),
            |l| lines.push_str(l)).unwrap();
        assert!(lines.contains("compose ok"));
        assert_eq!(out.stdout, lines);
        // streaming timeout also kills
        let err = pm.run_streaming(&pm.compose_command(&["up", "sleepme"]),
            Some(pm.install_dir()), Some(Duration::from_millis(300)), |_| {}).unwrap_err();
        assert!(matches!(err, Error::Timeout { .. }));
    }


    // S1-4: a timeout must kill the whole compose tree, not just
    // the direct child. The fake spawns a grandchild that writes a
    // marker 1s later (i.e. after the 300ms timeout fires); if only
    // the child were killed, the orphan would survive and write it.
    #[cfg(unix)]
    #[test]
    fn subprocess_timeout_kills_grandchildren_not_just_child() {
        let (pm, dir, _log) = client("orphan");
        let err = pm
            .run(
                &pm.compose_command(&["up", "orphanrun"]),
                Some(pm.install_dir()),
                Duration::from_millis(300),
            )
            .unwrap_err();
        assert!(matches!(err, Error::Timeout { .. }), "{err:?}");
        let err = pm
            .run_streaming(
                &pm.compose_command(&["up", "orphanstream"]),
                Some(pm.install_dir()),
                Some(Duration::from_millis(300)),
                |_| {},
            )
            .unwrap_err();
        assert!(matches!(err, Error::Timeout { .. }), "{err:?}");
        // Past the grandchildren's 1s write deadline (both spawned
        // before their timeouts, ~600ms ago at this point).
        std::thread::sleep(Duration::from_millis(1500));
        assert!(
            !dir.join("orphan-run.txt").exists(),
            "captured-run grandchild survived the timeout kill"
        );
        assert!(
            !dir.join("orphan-stream.txt").exists(),
            "streaming-run grandchild survived the timeout kill"
        );
    }

    #[test]
    fn project_name_default_keeps_nyams_other_installs_suffixed() {
        let home = Path::new("/home/tester");
        assert_eq!(
            project_name_for(Path::new("/home/tester/.config/nyams"), Some(home)),
            "nyams",
            "default install must not migrate"
        );
        let a = project_name_for(Path::new("/srv/nyams-a"), Some(home));
        let b = project_name_for(Path::new("/srv/nyams-b"), Some(home));
        assert!(a.starts_with("nyams-") && a.len() == 14, "{a}");
        assert_ne!(a, b, "two installs must not share a project");
        assert_eq!(a, project_name_for(Path::new("/srv/nyams-a"), Some(home)), "stable");
        // No HOME: even a .config/nyams path is not provably default.
        assert_ne!(
            project_name_for(Path::new("/home/tester/.config/nyams"), None),
            "nyams"
        );
        assert_eq!(
            install_id_for(Path::new("/srv/nyams-a")),
            install_id_for(Path::new("/srv/nyams-a"))
        );
    }

    #[test]
    fn direct_ops_refuse_wrong_install_id() {
        let (pm, dir, log) = client("installid");
        // Same project+service labels, but another install's id: the
        // exact collision a second install / foreign `nyams` project
        // creates. Ours carries the expected id.
        let expected = install_id_for(&dir);
        std::fs::write(
            dir.join("ps.json"),
            format!(
                r#"[
                  {{"Id":"other1","Names":["/sonarr"],"State":"running","Status":"Up",
                   "Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"sonarr","nyams.install-id":"nyams-0000000000000000"}}}},
                  {{"Id":"ours1","Names":["/nyams-radarr"],"State":"running","Status":"Up",
                   "Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"radarr","nyams.install-id":"{expected}"}}}}
                ]"#
            ),
        )
        .unwrap();
        let pm = pm.with_install_id(expected);
        assert!(matches!(pm.pause("sonarr").unwrap_err(), Error::Unmanaged { .. }));
        assert!(matches!(pm.rm_force("sonarr").unwrap_err(), Error::Unmanaged { .. }));
        assert_eq!(pm.container_state("sonarr").unwrap(), None);
        assert_eq!(pm.list_containers().unwrap().len(), 1, "foreign install not listed");
        assert!(pm.pause("radarr").unwrap().stdout.contains("pause -- ours1"));
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(!log.contains("other1"), "other install acted on: {log}");
    }

    #[test]
    fn tail_buffer_stays_bounded() {
        // Many tiny pushes coalesce: retained bytes and chunk count
        // stay at the cap, content is exactly the tail.
        let mut tail = TailBuffer::new(2 * TAIL_CHUNK_BYTES);
        for i in 0..100_000u32 {
            tail.push(&[(b'a' + (i % 26) as u8)]);
        }
        assert_eq!(tail.len, 2 * TAIL_CHUNK_BYTES);
        assert!(tail.chunks.len() <= 4, "chunks: {}", tail.chunks.len());
        assert!(tail.truncated);
        let (text, truncated) = tail.into_string();
        assert!(truncated);
        assert_eq!(text.len(), 2 * TAIL_CHUNK_BYTES);
        // Byte i is 'a' + i % 26; the retained window starts at
        // i = 100_000 - 16_384 = 83_616 ('a') and ends at 99_999 ('d').
        assert!(text.starts_with('a'), "starts {:?}", &text[..8]);
        assert!(text.ends_with('d'), "ends {:?}", &text[text.len() - 8..]);

        // A single push larger than the cap keeps only its own tail.
        let mut tail = TailBuffer::new(4);
        tail.push(b"0123456789");
        assert_eq!(tail.into_string(), ("6789".to_owned(), true));
        // Under the cap: verbatim, not truncated.
        let mut tail = TailBuffer::new(16);
        tail.push(b"hello ");
        tail.push(b"world");
        assert_eq!(tail.into_string(), ("hello world".to_owned(), false));
    }

    #[test]
    fn push_tail_huge_chunk_bounded() {
        let mut buf = String::new();
        push_tail(&mut buf, &"x".repeat(1_000_000), 100);
        assert_eq!(buf.len(), 100);
        assert!(buf.capacity() <= 8192, "capacity {}", buf.capacity());
        // Multi-byte chars are not split at the cut.
        push_tail(&mut buf, &"é".repeat(1_000), 101);
        assert!(buf.len() <= 101);
        assert!(buf.chars().all(|c| c == 'é'));
        push_tail(&mut buf, "ignored", 0);
        assert!(buf.is_empty());
    }

    #[test]
    fn subprocess_flood_capture_is_tail_capped() {
        let (pm, _dir, _log) = client("flood");
        // 3 MB single line on stdout: capture keeps exactly the
        // 1 MiB tail instead of queueing all of it until exit.
        let out = pm
            .run(
                &pm.compose_command(&["up", "floodme"]),
                Some(pm.install_dir()),
                Duration::from_secs(30),
            )
            .unwrap();
        assert!(out.truncated);
        assert_eq!(out.stdout.len(), MAX_CAPTURE_BYTES);
        assert!(out.stdout.ends_with('\n'));
        assert!(out.stdout[..out.stdout.len() - 1].bytes().all(|b| b == b'x'));
        assert_eq!(out.stderr, "flood-done\n");

        // Streaming: the over-long line arrives as bounded fragments
        // through the bounded queue; every byte is delivered, the
        // returned output is still tail-capped.
        let mut total = 0usize;
        let mut max_piece = 0usize;
        let out = pm
            .run_streaming(
                &pm.compose_command(&["up", "floodme"]),
                Some(pm.install_dir()),
                Some(Duration::from_secs(30)),
                |piece| {
                    total += piece.len();
                    max_piece = max_piece.max(piece.len());
                },
            )
            .unwrap();
        assert_eq!(total, 3_000_001 + "flood-done\n".len());
        assert!(max_piece <= MAX_STREAM_CHUNK_BYTES + 1, "piece {max_piece}");
        assert!(out.truncated);
        assert_eq!(out.stdout.len(), MAX_CAPTURE_BYTES);
    }

    #[test]
    fn pause_process_failure_classification_exact_fixture_and_variants() {
        // The user's exact 2026-12-23 dashboard error (exit 125).
        assert!(is_pause_process_failure(PAUSE_PROCESS_FIXTURE));
        assert!(is_pause_process_failure(&format!("Error: {PAUSE_PROCESS_FIXTURE}")));
        // Podman's other phrasings of the same class.
        for variant in [
            "Error: fatal error, invalid internal status, unable to create a new pause process: cannot re-exec process to join the existing user namespace. Try running \"podman system migrate\" and if that doesn't work reboot to recover",
            "ERRO[0000] invalid internal status, try resetting the pause process with \"podman system migrate\"",
            "unable to create a new pause process: open /run/user/1000/libpod/tmp/pause.pid: no such file or directory",
        ] {
            assert!(is_pause_process_failure(variant), "{variant}");
        }
        // NOT this class: never offer migrate for these.
        for other in [
            "Error: no container with name or ID \"sonarr\" found: no such container",
            "Error: container is paused",
            "Error: pause process is running", // no corrupt-state marker
            "permission denied",
            "Error: short-name \"jellyfin\" did not resolve to an alias",
            "",
        ] {
            assert!(!is_pause_process_failure(other), "{other}");
        }
        // Guidance must state the real consequences, not "restart".
        for needle in [
            "podman system migrate",
            "ALL of your rootless containers",
            "does not restart them",
            "does not delete",
            "nyams start",
            "never runs migrate or reboots on its own",
        ] {
            assert!(PAUSE_PROCESS_RECOVERY.contains(needle), "{needle}");
        }
        // Error carries the classification from its detail.
        let err = Error::Exit {
            argv: vec!["podman".into(), "ps".into()],
            code: Some(125),
            stdout: String::new(),
            stderr: PAUSE_PROCESS_FIXTURE.to_string(),
        };
        assert!(err.is_pause_process_failure());
    }

    #[test]
    fn system_migrate_argv_is_exactly_podman_system_migrate() {
        let (pm, _dir, log) = client("migrate");
        pm.system_migrate().unwrap();
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(log.contains("system migrate"), "{log}");
        assert!(!log.contains("--new-runtime"), "{log}");
        assert!(!log.contains("reboot"), "{log}");
    }
}
