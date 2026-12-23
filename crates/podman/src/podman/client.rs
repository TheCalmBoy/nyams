use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::error::{
    Error, Result, COMPOSE_FILE, MAX_CAPTURE_BYTES, MAX_STREAM_CHUNK_BYTES, PROJECT_NAME,
    STREAM_QUEUE_CHUNKS,
};
use super::process::{
    collect, deadline_after, kill_process_group, own_process_group, reader_thread, spawn,
    wait_with_timeout, Pipe, TailBuffer, WaitOutcome,
};

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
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


/// `^[A-Za-z0-9][A-Za-z0-9_.-]*$` — first char alphanumeric, so never a flag.
pub fn valid_service_name(name: &str) -> bool {
    if name.len() > 255 {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Validate a batch; error lists every bad name.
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


#[derive(Debug, Clone)]
pub struct Podman {
    pub(super) binary: OsString,
    pub(super) install_dir: PathBuf,
    pub(super) project: String,
    /// Expected `nyams.install-id`; `None` only for bare [`Podman::new`].
    pub(super) install_id: Option<String>,
}

/// Stable per-install id from the install path (FNV-1a 64, no fs state).
/// The one derivation all crates must use, or containers look foreign.
pub fn install_id_for(install_dir: &Path) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in install_dir.to_string_lossy().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("nyams-{hash:016x}")
}

/// Project name: `nyams` for default `~/.config/nyams` (no migration),
/// `nyams-<8 hex>` otherwise so installs cannot collide.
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
    pub fn new(install_dir: impl Into<PathBuf>) -> Self {
        Self {
            binary: OsString::from("podman"),
            install_dir: install_dir.into(),
            project: PROJECT_NAME.to_owned(),
            install_id: None,
        }
    }
    /// Real-install constructor: project + install-id derived from the dir.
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
    /// Binary this client runs; callers building argv must not hardcode
    /// "podman" and bypass injection.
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
    /// Inject a binary path (tests: fake podman script).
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
    pub(super) fn require_compose(&self) -> Result<()> {
        let path = self.compose_path();
        if path.exists() {
            Ok(())
        } else {
            Err(Error::ComposeMissing { path })
        }
    }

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

    pub(super) fn ps_argv(&self, service: Option<&str>) -> Vec<String> {
        self.ps_argv_for(&self.project, service)
    }
    pub(super) fn ps_argv_for(&self, project: &str, service: Option<&str>) -> Vec<String> {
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


    /// Run argv capturing output, killing after `timeout`. Non-zero is
    /// `Err(Error::Exit)`; [`Podman::run_unchecked`] to inspect instead.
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
        Self::check_argv(argv)?;
        let mut cmd = self.command(argv, cwd);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        own_process_group(&mut cmd);
        let mut child = spawn(&mut cmd, argv)?;
        let out_capture = reader_thread(child.stdout.take());
        let err_capture = reader_thread(child.stderr.take());
        let deadline = deadline_after(timeout);
        let status = wait_with_timeout(&mut child, deadline);
        // Short reader grace: a grandchild holding the pipe must not hang us.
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

    /// Stream merged stdout+stderr lines to `on_line`; returns tail-capped
    /// output. `timeout: None` waits forever (log follow). Memory bounded
    /// regardless of volume/consumer speed: chunk-capped pieces through a
    /// bounded queue, so slow `on_line` back-pressures the child.
    pub fn run_streaming<F: FnMut(&str)>(
        &self,
        argv: &[String],
        cwd: Option<&Path>,
        timeout: Option<Duration>,
        mut on_line: F,
    ) -> Result<Output> {
        Self::check_argv(argv)?;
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
                    // `take` caps the piece even with no newline, unlike `BufRead::lines`
                    // on a newline-free flood.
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
                            // Lossy UTF-8: invalid/split sequences become U+FFFD instead of killing
                            // the reader and wedging the pipe.
                            let mut piece = String::from_utf8_lossy(&buf).into_owned();
                            // Complete/final lines end with `\n`; full fragments of an over-long
                            // line do not, so fragments concatenate verbatim.
                            if terminated || n < MAX_STREAM_CHUNK_BYTES {
                                piece.push('\n');
                            }
                            // Blocking on a full queue is the back-pressure; Err = consumer gone.
                            if tx.send(piece).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        drop(tx);
        let deadline = timeout.map(deadline_after);
        let mut output = TailBuffer::new(MAX_CAPTURE_BYTES);
        let mut status: Option<ExitStatus> = None;
        let mut exited_at: Option<Instant> = None;
        let mut last_chunk = Instant::now();
        loop {
            if let Some(at) = exited_at {
                // Child dead: drain queued output only; grandchild must not hang the job.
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
                            // Drain queued pieces briefly; returning drops `rx`, unblocking readers
                            // parked on a full queue.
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
        let (stdout, truncated) = output.into_string();
        let out = Output {
            code: status.and_then(|s| s.code()),
            stdout,
            stderr: String::new(),
            truncated,
        };
        out.into_result(argv.to_vec())
    }

    /// Inherit stdio (interactive `logs -f`). No timeout, NO own process
    /// group: Ctrl-C must reach the child via the foreground group.
    pub fn run_inherit(&self, argv: &[String], cwd: Option<&Path>) -> Result<Output> {
        Self::check_argv(argv)?;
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

    fn check_argv(argv: &[String]) -> Result<()> {
        // Empty argv must fail here, not run bare `podman` via a fallback.
        if argv.is_empty() || argv[0].is_empty() {
            return Err(Error::InvalidNames(vec!["<empty argv>".into()]));
        }
        Ok(())
    }

    fn command(&self, argv: &[String], cwd: Option<&Path>) -> Command {
        let mut cmd = Command::new(argv.first().map(String::as_str).unwrap_or("podman"));
        cmd.args(&argv[1.min(argv.len())..]);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.env("PODMAN_COMPOSE_PROVIDER", "podman-compose");
        cmd
    }
}

#[cfg(test)]
mod tests;
