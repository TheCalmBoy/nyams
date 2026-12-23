//! Dashboard autostart: systemd user unit + ensure-up on `nyams start`.
//!
//! Rust port of `src/nyams/autostart.py`. The on/off flag lives in `.env`
//! as `NYAMS_DASHBOARD_AUTOSTART` (not a config-schema key, so it rides
//! along in `Config::unknown` and survives `Config::save`). The unit runs
//! this same binary: `<current_exe> dashboard --no-browser`, capped at
//! MemoryHigh=256M/MemoryMax=2G (dashboard RSS is a few MB, but it
//! spawns podman/podman-compose children in the same cgroup — the
//! old MemoryMax=64M got the dashboard OOM-killed when a compose
//! recreate's children blew the cap), Restart=on-failure. Where there is no usable systemd
//! user manager, the dashboard is spawned detached instead — it then
//! starts on `nyams start` but not at login/boot.
//!
//! `ensure_dashboard` is best-effort by contract: it returns a message
//! for the caller to print and never fails or panics, so `nyams start`
//! can never break over the dashboard. It runs on every start/restart
//! and always leaves a dashboard running:
//! - flag unset (first start): enable autostart — install the systemd
//!   user unit, persist `NYAMS_DASHBOARD_AUTOSTART=true`, start it;
//! - flag explicitly true but the unit is gone (new machine, deleted
//!   unit): re-enable the same way;
//! - flag explicitly false: autostart stays disabled (no unit is
//!   installed or enabled, the flag is not rewritten), but the
//!   dashboard is still brought up detached for this session —
//!   `nyams start` is an explicit request for the stack, and the
//!   dashboard is its management UI. The flag controls login/boot
//!   autostart, not whether `start` leaves a dashboard behind.
//!
//! "Already running" is version-checked, never just "something
//! answered /healthz": the dashboard sends its version in the
//! `X-Nyams-Version` header (see `nyams_dashboard::VERSION_HEADER`),
//! and a dashboard reporting a different version — or no header at
//! all, i.e. a pre-handshake build still running from before a
//! package upgrade — is stale and gets restarted automatically
//! (systemd unit restart, or kill + detached respawn where there is
//! no unit). A unit that is active but not answering (hung old
//! process) is restarted too: `systemctl start` on an active unit
//! is a no-op and would leave the hung dashboard in place. Only a
//! dashboard provably belonging to this install is ever killed; a
//! stale answerer that is neither the unit nor an install-scoped
//! process (foreign service, another install) is reported as a
//! warning, never claimed as "already running" and never killed.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::App;

pub const UNIT_NAME: &str = "nyams-dashboard.service";
const FLAG_KEY: &str = "NYAMS_DASHBOARD_AUTOSTART";

/// `$XDG_CONFIG_HOME/systemd/user/nyams-dashboard.service`, else
/// `~/.config/systemd/user/nyams-dashboard.service`.
fn unit_path() -> PathBuf {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(xdg) if PathBuf::from(&xdg).is_absolute() => PathBuf::from(xdg),
        _ => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"),
    };
    base.join("systemd").join("user").join(UNIT_NAME)
}

fn dashboard_url(app: &App) -> String {
    format!("http://127.0.0.1:{}/", app.cfg.dashboard_port)
}

/// The autostart flag has three states, and unset is not the same as
/// explicitly off: unset means "never decided" (first start enables
/// autostart), explicit false means the user ran `autostart disable`
/// or set it themselves (never re-enable behind their back).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagState {
    Unset,
    Enabled,
    Disabled,
}

fn flag_state_from(raw: Option<&str>) -> FlagState {
    match raw {
        None => FlagState::Unset,
        Some(v) if parse_bool(v) => FlagState::Enabled,
        // Any present-but-not-true value is an explicit off, including
        // garbage: never treat a value the user wrote as "undecided".
        Some(_) => FlagState::Disabled,
    }
}

/// Flag from the process env if set, else from `.env` (unknown key).
fn flag_state(app: &App) -> FlagState {
    if let Ok(v) = std::env::var(FLAG_KEY) {
        return flag_state_from(Some(&v));
    }
    flag_state_from(
        app.cfg
            .unknown
            .iter()
            .rev()
            .find(|(k, _, _)| k == FLAG_KEY)
            .map(|(_, v, _)| v.as_str()),
    )
}

/// What `ensure_dashboard` should do, as a pure decision so the
/// first-start / explicit-disable rules are unit-testable without
/// systemd, a dashboard, or a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnsurePlan {
    /// Install/enable the unit, persist the flag, start the dashboard.
    EnableAutostart,
    /// Just leave a dashboard running now; touch neither unit nor flag.
    EnsureRunningOnly,
}

fn ensure_plan(state: FlagState, unit_installed: bool) -> EnsurePlan {
    match state {
        // First start: nobody has decided yet, so enable autostart —
        // the dashboard must be running after `nyams start`, and at
        // login from then on.
        FlagState::Unset => EnsurePlan::EnableAutostart,
        // Decided on, but the unit vanished: heal it.
        FlagState::Enabled if !unit_installed => EnsurePlan::EnableAutostart,
        FlagState::Enabled | FlagState::Disabled => EnsurePlan::EnsureRunningOnly,
    }
}

fn parse_bool(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "on" | "1" | "yes")
}

/// This binary's version: what a running dashboard must report in
/// its handshake header to count as current (not stale).
const CURRENT_VERSION: &str = nyams_cli::VERSION;

/// What is answering `GET /healthz` on the dashboard port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DashboardProbe {
    /// A nyams dashboard reporting exactly this binary's version.
    Current,
    /// A nyams-shaped healthz answer from a different version:
    /// `reported` is the handshake version, or `None` when the
    /// header is absent/unusable — a pre-handshake (pre-upgrade)
    /// dashboard, or a foreign service mimicking `ok`.
    Stale { reported: Option<String> },
    /// Nothing usable answered: connection refused, timeout, or a
    /// response that is not a nyams healthz at all.
    NotAnswering,
}

impl DashboardProbe {
    pub(crate) fn is_answering(&self) -> bool {
        !matches!(self, DashboardProbe::NotAnswering)
    }
}

/// Human label for a stale dashboard's reported version.
pub(crate) fn stale_version_label(reported: &Option<String>) -> String {
    match reported {
        Some(v) => format!("version {v}"),
        None => "an unknown version (no version handshake; pre-upgrade build?)".to_string(),
    }
}

/// Classify a raw /healthz response against `current`. Pure, so
/// fake/stale fixtures are unit-testable without a socket. Strict
/// where the old probe was loose: status must be exactly 200 and
/// the body exactly `ok`, so a foreign 200 page that merely
/// contains "ok" somewhere is not mistaken for our dashboard. The
/// reported version is sanitised before it can reach a terminal:
/// anything outside a version-shaped charset (or absurdly long)
/// becomes `None`, never raw bytes from whoever holds the port.
fn classify_healthz(resp: &str, current: &str) -> DashboardProbe {
    let Some((head, body)) = resp.split_once("\r\n\r\n") else {
        return DashboardProbe::NotAnswering;
    };
    let mut lines = head.split("\r\n");
    let status_ok = lines.next().is_some_and(|line| {
        let mut parts = line.split_whitespace();
        matches!(parts.next(), Some(v) if v.starts_with("HTTP/"))
            && parts.next() == Some("200")
    });
    if !status_ok || body.trim() != "ok" {
        return DashboardProbe::NotAnswering;
    }
    let reported = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case(nyams_dashboard::VERSION_HEADER)
            .then(|| value.trim().to_string())
    });
    match reported {
        Some(v) if v == current => DashboardProbe::Current,
        Some(v)
            if !v.is_empty()
                && v.len() <= 32
                && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_')) =>
        {
            DashboardProbe::Stale { reported: Some(v) }
        }
        _ => DashboardProbe::Stale { reported: None },
    }
}

/// How the dashboard is managed for this start: via the systemd
/// user unit, or detached (autostart disabled, no unit, or no
/// usable systemd user manager).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DashboardMode {
    Systemd,
    Detached,
}

/// What to do about the probed dashboard, as a pure decision so
/// the stale/unresponsive rules are unit-testable with fake
/// fixtures and no systemd, sockets, or /proc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeAction {
    /// Current version already running: leave it alone.
    AlreadyCurrent,
    /// Stale or hung dashboard is the active unit: restart it
    /// (`start` would no-op on an active unit).
    RestartUnit,
    /// Nothing answering, unit inactive: start it.
    StartUnit,
    /// The answerer/hung process is this install's but not the
    /// active unit (detached/foreground stale, or hung detached
    /// holding the port): kill it, then restart the unit.
    KillThenRestartUnit,
    /// Detached mode and this install's process is stale/hung:
    /// kill it and respawn detached from this binary.
    KillThenSpawnDetached,
    /// Nothing answering and nothing of ours holding the port:
    /// spawn detached.
    SpawnDetached,
    /// Stale answerer that is neither the active unit nor a
    /// process provably belonging to this install: warn, do not
    /// kill it, do not claim "already running", do not start a
    /// second dashboard into a bind fight with it.
    WarnStaleNotOurs,
}

fn probe_action(
    probe: &DashboardProbe,
    mode: DashboardMode,
    unit_active: bool,
    own_process_present: bool,
) -> ProbeAction {
    match (probe, mode) {
        (DashboardProbe::Current, _) => ProbeAction::AlreadyCurrent,
        (DashboardProbe::Stale { .. }, DashboardMode::Systemd) if unit_active => {
            ProbeAction::RestartUnit
        }
        (DashboardProbe::Stale { .. }, DashboardMode::Systemd) if own_process_present => {
            ProbeAction::KillThenRestartUnit
        }
        (DashboardProbe::Stale { .. }, DashboardMode::Systemd) => ProbeAction::WarnStaleNotOurs,
        (DashboardProbe::Stale { .. }, DashboardMode::Detached) if own_process_present => {
            ProbeAction::KillThenSpawnDetached
        }
        (DashboardProbe::Stale { .. }, DashboardMode::Detached) => ProbeAction::WarnStaleNotOurs,
        // Active but not answering = hung (possibly pre-upgrade)
        // unit process; only a restart displaces it.
        (DashboardProbe::NotAnswering, DashboardMode::Systemd) if unit_active => {
            ProbeAction::RestartUnit
        }
        // Hung detached/foreground process of ours holding the
        // port while the unit is inactive: starting the unit
        // would bind-fail against it, so kill first.
        (DashboardProbe::NotAnswering, DashboardMode::Systemd) if own_process_present => {
            ProbeAction::KillThenRestartUnit
        }
        (DashboardProbe::NotAnswering, DashboardMode::Systemd) => ProbeAction::StartUnit,
        (DashboardProbe::NotAnswering, DashboardMode::Detached) if own_process_present => {
            ProbeAction::KillThenSpawnDetached
        }
        (DashboardProbe::NotAnswering, DashboardMode::Detached) => ProbeAction::SpawnDetached,
    }
}

/// Persist the flag in `.env` (0600 via `Config::save`, which refuses
/// symlinks and keeps a one-time `.env.pre-rust` backup).
fn set_flag(app: &App, enabled: bool) -> Result<(), String> {
    if fs::symlink_metadata(&app.env_path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!(
            "{} is a symlink; replace it with a regular file (chmod 600) before changing autostart",
            app.env_path.display()
        ));
    }
    fs::create_dir_all(&app.install_dir)
        .map_err(|e| format!("cannot create {}: {e}", app.install_dir.display()))?;
    let mut cfg = app.cfg.clone();
    // Any .env save force-migrates legacy Watchtower off; never
    // persist WATCHTOWER_ENABLED=true back to disk.
    cfg.watchtower_enabled = false;
    let value = if enabled { "true" } else { "false" }.to_string();
    match cfg.unknown.iter_mut().find(|(k, _, _)| k == FLAG_KEY) {
        Some(entry) => entry.1 = value,
        None => cfg.unknown.push((FLAG_KEY.to_string(), value, 0)),
    }
    cfg.save(&app.env_path).map_err(|e| e.to_string().trim_end().to_string())?;
    Ok(())
}

/// Quote one systemd argument: `%` is a specifier introducer, and
/// whitespace/quotes/backslashes need double-quoting with escapes.
fn systemd_quote(arg: &str) -> Result<String, String> {
    if arg.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
        return Err(format!("path {arg:?} contains characters systemd rejects"));
    }
    let escaped = arg.replace('%', "%%");
    if escaped.chars().any(|c| c.is_whitespace() || c == '"' || c == '\\') {
        Ok(format!("\"{}\"", escaped.replace('\\', "\\\\").replace('"', "\\\"")))
    } else {
        Ok(escaped)
    }
}

fn render_unit(app: &App, exe: &str) -> Result<String, String> {
    // Pin the install dir so the service reads the same .env (port,
    // password) even when it is not the default ~/.config/nyams.
    let install = app.install_dir.to_string_lossy();
    Ok(format!(
        "[Unit]\n\
         Description=NYAMS dashboard\n\
         StartLimitIntervalSec=60\n\
         StartLimitBurst=5\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={} dashboard --no-browser\n\
         Environment=NYAMS_INSTALL_DIR={}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         MemoryHigh=256M\n\
         MemoryMax=2G\n\
         MemorySwapMax=512M\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        systemd_quote(exe)?,
        systemd_quote(&install)?,
    ))
}

/// This binary's path, for ExecStart / detached spawn.
fn current_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("could not locate the nyams executable: {e}"))?;
    if !exe.is_file() {
        return Err(format!(
            "nyams executable {} no longer exists; run this via the installed `nyams` command",
            exe.display()
        ));
    }
    Ok(exe)
}

/// Atomic write (temp file in the same directory + rename), 0644.
fn write_unit(path: &PathBuf, content: &str) -> Result<(), String> {
    let dir = path.parent().ok_or_else(|| format!("bad unit path {}", path.display()))?;
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".{UNIT_NAME}.tmp{}", std::process::id()));
    let write = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
        fs::rename(&tmp, path)
    })();
    if write.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write.map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn have_systemctl() -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join("systemctl").is_file()))
        .unwrap_or(false)
}

/// `systemctl --user <args>` with a 30s ceiling. `None` = no systemctl
/// (or it could not be run at all); `Some((ok, output))` otherwise.
fn systemctl(args: &[&str]) -> Option<(bool, String)> {
    if !have_systemctl() {
        return None;
    }
    let mut child = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                break;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Some((out.status.success(), text.trim().to_string()))
}

/// Is a dashboard (any version) answering `GET /healthz`?
/// Version-blind on purpose for disable/destroy: a stale dashboard
/// must still be stopped, not ignored because it is old.
fn probe_dashboard(app: &App) -> bool {
    probe_versioned(app).is_answering()
}

/// Version-checked probe for this install's dashboard. Probes
/// where the dashboard actually binds: a LAN-bound dashboard
/// (`NYAMS_DASHBOARD_HOST` set to a specific address) does not
/// answer on loopback, and mistaking it for hung would restart a
/// healthy dashboard on every `nyams start`. Wildcard binds are
/// probed via loopback.
fn probe_versioned(app: &App) -> DashboardProbe {
    dashboard_probe_host(&app.cfg.dashboard_host, app.cfg.dashboard_port)
}

/// Probe `host:port`, for `dashboard_api::serve`: a bind failure
/// because our own *current* dashboard already holds the port
/// (e.g. `nyams start` ensured it, then bare `nyams` tried to
/// serve in the foreground) is success, not an error — but a stale
/// dashboard holding the port is not success.
pub(crate) fn dashboard_probe_host(host: &str, port: u16) -> DashboardProbe {
    use std::net::ToSocketAddrs;
    let host = host.trim();
    let addr = match host {
        "" | "0.0.0.0" | "::" | "[::]" => SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        h if h.contains(':') && !h.starts_with('[') => {
            // Bare IPv6 literal.
            match format!("[{h}]:{port}").to_socket_addrs().ok().and_then(|mut a| a.next()) {
                Some(addr) => addr,
                None => return DashboardProbe::NotAnswering,
            }
        }
        h => match format!("{h}:{port}").to_socket_addrs().ok().and_then(|mut a| a.next()) {
            Some(addr) => addr,
            None => return DashboardProbe::NotAnswering,
        },
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(700)) else {
        return DashboardProbe::NotAnswering;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(700)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(700)));
    if stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return DashboardProbe::NotAnswering;
    }
    let mut buf = [0u8; 4096];
    let mut resp = Vec::new();
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&buf[..n]);
                if resp.len() >= buf.len() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    classify_healthz(&String::from_utf8_lossy(&resp), CURRENT_VERSION)
}

/// Poll for up to `tries` × 300ms; true once a *current-version*
/// dashboard answers. A stale dashboard still answering after a
/// restart attempt is failure, not health.
fn wait_healthy(app: &App, tries: u32) -> bool {
    for i in 0..tries {
        if probe_versioned(app) == DashboardProbe::Current {
            return true;
        }
        if i + 1 < tries {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    false
}

/// Poll for up to `tries` × 150ms; true once nothing answers
/// /healthz any more (killed stale dashboard actually gone, port
/// free for its replacement).
fn wait_not_answering(app: &App, tries: u32) -> bool {
    for i in 0..tries {
        if !probe_dashboard(app) {
            return true;
        }
        if i + 1 < tries {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    false
}

/// Is the systemd user unit currently active? An active-but-not-
/// answering unit is hung: `start` no-ops on it, `restart` is the
/// only verb that displaces it.
fn unit_active() -> bool {
    matches!(systemctl(&["is-active", UNIT_NAME]), Some((true, out)) if out.trim() == "active")
}

/// Spawn `<exe> dashboard --no-browser` detached (own process group,
/// output appended to `<install_dir>/dashboard.log`, 0600).
fn spawn_detached(app: &App) -> Result<(), String> {
    let exe = current_exe()?;
    fs::create_dir_all(&app.install_dir)
        .map_err(|e| format!("cannot create {}: {e}", app.install_dir.display()))?;
    let log_path = app.install_dir.join("dashboard.log");
    if fs::symlink_metadata(&log_path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!("{} is a symlink; refusing to write through it", log_path.display()));
    }
    let log = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&log_path)
        .map_err(|e| format!("cannot open {}: {e}", log_path.display()))?;
    let log_err = log.try_clone().map_err(|e| format!("cannot open {}: {e}", log_path.display()))?;
    Command::new(&exe)
        .args(["dashboard", "--no-browser"])
        .env("NYAMS_INSTALL_DIR", &app.install_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .process_group(0)
        .spawn()
        .map_err(|e| format!("could not start {} dashboard: {e}", exe.display()))?;
    Ok(())
}

/// SIGTERM every dashboard process provably belonging to this
/// install (see `dashboard_pids`), then wait for the port to stop
/// answering. Returns the PIDs signalled. Never touches another
/// install's or a foreign process.
fn kill_own_dashboards(app: &App) -> Vec<u32> {
    let pids = dashboard_pids(app);
    for pid in &pids {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
    if !pids.is_empty() {
        let _ = wait_not_answering(app, 20);
    }
    pids
}

/// `systemctl --user restart` the unit and wait for a
/// current-version dashboard. Err describes what is answering
/// instead (still stale / still silent), never a false success.
fn restart_unit(app: &App) -> Result<(), String> {
    match systemctl(&["restart", UNIT_NAME]) {
        Some((true, _)) if wait_healthy(app, 10) => Ok(()),
        Some((true, _)) => Err(match probe_versioned(app) {
            DashboardProbe::Stale { reported } => format!(
                "restarted {UNIT_NAME} but a stale dashboard ({}) is still answering at {}",
                stale_version_label(&reported),
                dashboard_url(app)
            ),
            _ => format!(
                "restarted {UNIT_NAME} but the dashboard is not answering yet at {} \
                 (check: systemctl --user status {UNIT_NAME})",
                dashboard_url(app)
            ),
        }),
        Some((false, out)) => Err(format!("could not restart {UNIT_NAME}: {out}")),
        None => Err("systemctl could not be run".to_string()),
    }
}

/// Spawn detached and wait for a current-version dashboard.
fn spawn_detached_current(app: &App) -> Result<(), String> {
    spawn_detached(app)?;
    if wait_healthy(app, 7) {
        Ok(())
    } else {
        Err(match probe_versioned(app) {
            DashboardProbe::Stale { reported } => format!(
                "a stale dashboard ({}) is still answering at {}",
                stale_version_label(&reported),
                dashboard_url(app)
            ),
            _ => format!(
                "dashboard started detached but is not answering yet at {} (check {})",
                dashboard_url(app),
                app.install_dir.join("dashboard.log").display()
            ),
        })
    }
}

/// Kill this install's stale/hung dashboard, then bring a current
/// one up via `mode`. If killing ours reveals a current dashboard
/// (a concurrent `nyams start` won the race), that is success.
fn kill_then_bring_up(app: &App, mode: DashboardMode) -> Result<String, String> {
    let killed = kill_own_dashboards(app);
    if probe_versioned(app) == DashboardProbe::Current {
        return Ok("already running".to_string());
    }
    if probe_dashboard(app) {
        return Err(format!(
            "a dashboard is still answering at {} after stopping this install's \
             dashboard process(es) {killed:?}; it does not belong to this install, \
             so it was left alone — stop it or change NYAMS_DASHBOARD_PORT",
            dashboard_url(app)
        ));
    }
    match mode {
        DashboardMode::Systemd => match restart_unit(app) {
            Ok(()) => Ok("restarted".to_string()),
            // Unit would not come up: still leave a current
            // dashboard behind, detached, and say so.
            Err(unit_err) => spawn_detached_current(app)
                .map(|()| format!("started detached; unit failed: {unit_err}")),
        },
        DashboardMode::Detached => {
            spawn_detached_current(app).map(|()| "started detached".to_string())
        }
    }
}

/// Act on a version-checked probe: leave a current dashboard
/// alone, restart a stale/hung one automatically, start/spawn one
/// when nothing answers, and warn (never kill, never claim
/// success) when a stale answerer is not provably ours. Ok is a
/// short note for the caller to put next to the dashboard URL.
fn act_on_probe(app: &App, probe: DashboardProbe, mode: DashboardMode) -> Result<String, String> {
    // A dashboard process of ours exists but is not answering yet:
    // it may be mid-startup (a concurrent start, just spawned).
    // Give it a brief grace period and re-probe before treating it
    // as hung and killing it.
    let probe = if probe == DashboardProbe::NotAnswering && !dashboard_pids(app).is_empty() {
        let mut probe = probe;
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(300));
            probe = probe_versioned(app);
            if probe.is_answering() {
                break;
            }
        }
        probe
    } else {
        probe
    };
    let stale_note = match &probe {
        DashboardProbe::Stale { reported } => format!(
            "restarted stale dashboard (was {}, now {CURRENT_VERSION})",
            stale_version_label(reported)
        ),
        DashboardProbe::NotAnswering => {
            "restarted unresponsive dashboard".to_string()
        }
        DashboardProbe::Current => "already running".to_string(),
    };
    let unit_is_active = mode == DashboardMode::Systemd && unit_active();
    let own_process = probe != DashboardProbe::Current && !dashboard_pids(app).is_empty();
    match probe_action(&probe, mode, unit_is_active, own_process) {
        ProbeAction::AlreadyCurrent => Ok("already running".to_string()),
        ProbeAction::RestartUnit => match restart_unit(app) {
            Ok(()) => Ok(stale_note),
            Err(restart_err) => {
                // Restarting the unit did not displace the stale/
                // hung answerer: it may be a detached/foreground
                // dashboard holding the port while the unit
                // bind-fails, or there is no user manager. Kill
                // what is provably ours and bring a current one
                // up; only if nothing of ours exists is the
                // restart error the final word.
                if dashboard_pids(app).is_empty() {
                    Err(restart_err)
                } else {
                    kill_then_bring_up(app, mode).map(|note| {
                        if note == "restarted" || note == "already running" {
                            stale_note.clone()
                        } else {
                            format!("{stale_note}; {note}")
                        }
                    })
                }
            }
        },
        ProbeAction::StartUnit => match systemctl(&["start", UNIT_NAME]) {
            Some((true, _)) if wait_healthy(app, 10) => Ok("started".to_string()),
            Some((true, _)) => Err(format!(
                "dashboard unit started but is not answering with version \
                 {CURRENT_VERSION} yet at {} (check: systemctl --user status {UNIT_NAME})",
                dashboard_url(app)
            )),
            // Unit start failed/vanished: still leave a dashboard.
            Some((false, out)) => spawn_detached_current(app)
                .map(|()| format!("started detached; unit failed: {out}")),
            None => spawn_detached_current(app).map(|()| "started detached".to_string()),
        },
        ProbeAction::KillThenRestartUnit | ProbeAction::KillThenSpawnDetached => {
            kill_then_bring_up(app, mode).map(|note| {
                if note == "restarted" || note == "started detached" {
                    stale_note.clone()
                } else if note == "already running" {
                    note
                } else {
                    format!("{stale_note}; {note}")
                }
            })
        }
        ProbeAction::SpawnDetached => {
            spawn_detached_current(app).map(|()| "started detached".to_string())
        }
        ProbeAction::WarnStaleNotOurs => {
            let reported = match &probe {
                DashboardProbe::Stale { reported } => reported.clone(),
                _ => None,
            };
            Err(format!(
                "a stale dashboard ({}) is answering at {}, but it is neither the \
                 {UNIT_NAME} unit nor a dashboard process for this install, so it \
                 was not restarted; stop it manually or change NYAMS_DASHBOARD_PORT, \
                 then run `nyams start` again",
                stale_version_label(&reported),
                dashboard_url(app)
            ))
        }
    }
}

/// Install the unit, set the flag, `daemon-reload` + `enable`, then
/// bring a current-version dashboard up (restarting a stale/hung
/// one). No usable systemd user manager is not an error: the flag
/// still makes `nyams start` bring the dashboard up detached.
pub fn enable(app: &App) -> Result<String, String> {
    let exe = current_exe()?;
    let unit = unit_path();
    if fs::symlink_metadata(&unit).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!(
            "{} is a symlink (masked or linked unit); unmask/remove it first: systemctl --user unmask nyams-dashboard",
            unit.display()
        ));
    }
    let content = render_unit(app, &exe.to_string_lossy())?;
    if fs::read_to_string(&unit).map(|old| old != content).unwrap_or(true) {
        write_unit(&unit, &content)?;
    }
    set_flag(app, true)?;

    let reload_ok = matches!(systemctl(&["daemon-reload"]), Some((true, _)));
    if !reload_ok {
        // No systemd user manager here: bring it up detached right
        // away so `enable` still leaves a running dashboard behind.
        // Version-checked: a stale detached dashboard is restarted,
        // not reported as already running.
        return Ok(match act_on_probe(app, probe_versioned(app), DashboardMode::Detached) {
            Ok(note) => format!(
                "NYAMS dashboard autostart enabled ({}).\nNo systemd user manager here: dashboard {note} at {}, and starts detached on `nyams start`, but not at login/boot.",
                unit.display(),
                dashboard_url(app)
            ),
            Err(e) => format!(
                "NYAMS dashboard autostart enabled ({}).\nNo systemd user manager here.\nWarning: {e}",
                unit.display()
            ),
        });
    }

    // Enable for login first, then act on the version-checked
    // probe: a current dashboard is left alone (no bind fight), a
    // stale one (pre-upgrade unit/detached process) is restarted
    // into this binary, a hung active unit is restarted (`enable
    // --now`/`start` would no-op on it), and nothing answering
    // gets the unit started. Autostart being enabled is success
    // even if the dashboard itself needs the warning below.
    match systemctl(&["enable", UNIT_NAME]) {
        Some((true, _)) => Ok(match act_on_probe(app, probe_versioned(app), DashboardMode::Systemd) {
            Ok(note) => format!(
                "NYAMS dashboard autostart enabled ({}).\nDashboard: {} ({}; starts at login; at boot too if linger is enabled: sudo loginctl enable-linger \"$USER\")",
                unit.display(),
                dashboard_url(app),
                note
            ),
            Err(e) => format!(
                "NYAMS dashboard autostart enabled ({}).\nWarning: {e}",
                unit.display()
            ),
        }),
        Some((false, out)) => Err(format!(
            "unit installed but systemctl failed: {out}\nCheck: systemctl --user status {UNIT_NAME}"
        )),
        None => Err(format!(
            "unit installed but systemctl could not be run\nCheck: systemctl --user status {UNIT_NAME}"
        )),
    }
}

/// `disable --now`, remove the unit, `daemon-reload`, clear the flag.
/// A detached dashboard (no-systemd fallback) has no unit to stop, so
/// it keeps running until killed; that is called out in the message.
pub fn disable(app: &App) -> Result<String, String> {
    let _ = systemctl(&["disable", "--now", UNIT_NAME]);
    let unit = unit_path();
    match fs::remove_file(&unit) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot remove {}: {e}", unit.display())),
    }
    let _ = systemctl(&["daemon-reload"]);
    set_flag(app, false)?;
    let mut msg = "NYAMS dashboard autostart disabled.".to_string();
    if probe_dashboard(app) {
        msg.push_str(&format!(
            "\nNote: a dashboard is still answering at {} (started detached, no unit to stop); it will not restart, kill it manually if you want it gone now.",
            dashboard_url(app)
        ));
    }
    Ok(msg)
}

/// Flag, unit, systemd state, and whether the dashboard answers.
pub fn status(app: &App) -> Result<String, String> {
    Ok(status_with_code(app).0)
}

/// Status text plus the exit-code verdict: `true` (exit 0) only when
/// autostart is actually enabled — flag on, unit installed, and
/// systemd reports it enabled (when systemd is present). Unset,
/// explicitly off, missing unit, or systemd-disabled all exit 1, so
/// scripts can tell. Whether the dashboard is answering right now
/// does not change the verdict; that is `nyams doctor`'s job.
pub fn status_with_code(app: &App) -> (String, bool) {
    let unit = unit_path();
    let flag = flag_state(app);
    let unit_installed = unit.exists();
    let mut lines = vec![
        format!(
            "autostart flag ({FLAG_KEY}): {}",
            match flag {
                FlagState::Enabled => "on",
                FlagState::Disabled => "off (explicit; `nyams start` still brings the dashboard up for the session)",
                FlagState::Unset => "unset (first `nyams start` enables autostart)",
            }
        ),
        format!(
            "unit: {} ({})",
            unit.display(),
            if unit_installed { "installed" } else { "not installed" }
        ),
    ];
    let mut systemd_enabled = true; // no systemd: detached fallback counts
    if have_systemctl() {
        for (label, verb) in [("enabled", "is-enabled"), ("active", "is-active")] {
            match systemctl(&[verb, UNIT_NAME]) {
                Some((_, out)) if !out.is_empty() => {
                    let state = out.lines().next().unwrap_or("");
                    if label == "enabled" {
                        systemd_enabled = state.trim() == "enabled";
                    }
                    lines.push(format!("systemd {label}: {state}"))
                }
                _ => {
                    if label == "enabled" {
                        systemd_enabled = false;
                    }
                    lines.push(format!("systemd {label}: unknown (no user manager?)"))
                }
            }
        }
    } else {
        lines.push("systemd: systemctl not found (detached fallback on `nyams start`)".to_string());
    }
    lines.push(format!(
        "dashboard: {} ({})",
        dashboard_url(app),
        match probe_versioned(app) {
            DashboardProbe::Current => {
                format!("answering /healthz, version {CURRENT_VERSION}")
            }
            DashboardProbe::Stale { reported } => format!(
                "answering /healthz but stale ({}; this binary is {CURRENT_VERSION} — \
                 `nyams start` restarts it)",
                stale_version_label(&reported)
            ),
            DashboardProbe::NotAnswering => "not answering".to_string(),
        }
    ));
    let ok = flag == FlagState::Enabled && unit_installed && systemd_enabled;
    (lines.join("\n"), ok)
}

/// Best-effort bring-up for `nyams start`/`restart`: always leaves a
/// dashboard running (see the module docs for the flag rules).
/// Rewrite the user unit when its content differs from what this
/// binary renders (limits/ExecStart/install pin drift after an
/// upgrade). Returns true when rewritten (caller restarts unit).
fn refresh_unit_if_stale(app: &App) -> bool {
    let unit = unit_path();
    if fs::symlink_metadata(&unit).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return false;
    }
    let Ok(exe) = current_exe() else { return false };
    let Ok(content) = render_unit(app, &exe.to_string_lossy()) else { return false };
    if fs::read_to_string(&unit).map(|old| old == content).unwrap_or(false) {
        return false;
    }
    if write_unit(&unit, &content).is_err() {
        return false;
    }
    let _ = systemctl(&["daemon-reload"]);
    true
}

/// Already-running probe first where the plan allows it, then the
/// systemd unit, then a detached spawn. Never fails the caller.
pub fn ensure_dashboard(app: &App) -> String {
    // Belt and braces: even a panic in here must not take `nyams start`
    // down with it.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ensure_inner(app)))
        .unwrap_or_else(|_| "Warning: dashboard autostart failed unexpectedly".to_string())
}

fn ensure_inner(app: &App) -> String {
    let state = flag_state(app);
    match ensure_plan(state, unit_path().exists()) {
        EnsurePlan::EnableAutostart => match enable(app) {
            Ok(msg) => msg,
            Err(e) => {
                // Enabling failed (masked unit, systemctl error, .env
                // not writable, …). A current dashboard must still
                // be running after this start: act on the
                // version-checked probe anyway (a stale dashboard
                // is restarted, not waved through as already
                // running) and say autostart itself needs attention.
                let mode = if unit_is_ours(app) && have_systemctl() {
                    DashboardMode::Systemd
                } else {
                    DashboardMode::Detached
                };
                match act_on_probe(app, probe_versioned(app), mode) {
                    Ok(note) => format!(
                        "NYAMS dashboard: {} ({note})\n\
                         Warning: could not enable dashboard autostart: {e}",
                        dashboard_url(app)
                    ),
                    Err(dash_err) => format!(
                        "Warning: could not enable dashboard autostart: {e}\n\
                         Warning: {dash_err}"
                    ),
                }
            }
        },
        EnsurePlan::EnsureRunningOnly => ensure_running(app, state),
    }
}

/// Bring the dashboard up for this session without changing the
/// autostart decision. Explicitly-disabled autostart never starts the
/// systemd unit (that would re-enable what the user turned off); it
/// spawns detached and says so.
fn ensure_running(app: &App, state: FlagState) -> String {
    let session_note = if state == FlagState::Disabled {
        " (autostart disabled; running for this session only)"
    } else {
        ""
    };
    // Explicitly-disabled autostart never starts/restarts the unit
    // (that would re-enable what the user turned off); a stale
    // detached dashboard is still restarted detached, so an upgrade
    // never leaves the old version serving for the session.
    let mode = if state == FlagState::Enabled && unit_is_ours(app) && have_systemctl() {
        // Heal a stale unit file (e.g. old MemoryMax=64M that OOM-
        // killed the dashboard when compose children blew the cap):
        // rewrite + daemon-reload, and restart so new limits apply
        // even when the running dashboard version is current.
        if refresh_unit_if_stale(app) {
            let _ = systemctl(&["restart", UNIT_NAME]);
        }
        DashboardMode::Systemd
    } else {
        DashboardMode::Detached
    };
    match act_on_probe(app, probe_versioned(app), mode) {
        Ok(note) => format!(
            "NYAMS dashboard: {} ({note}){session_note}",
            dashboard_url(app)
        ),
        Err(e) => format!("Warning: {e}"),
    }
}

/// Install dir pinned in the unit file, if a unit exists and pins one.
fn unit_install_dir(unit: &std::path::Path) -> Option<PathBuf> {
    let text = fs::read_to_string(unit).ok()?;
    for line in text.lines() {
        if let Some(v) = line.trim().strip_prefix("Environment=NYAMS_INSTALL_DIR=") {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() {
                return Some(PathBuf::from(v));
            }
        }
    }
    None
}

/// Does the installed unit belong to this install (pins this
/// install dir, or is an unpinned legacy unit)? The unit name is a
/// per-user singleton: a unit pinning a *different* install must
/// never be started/restarted by this one — that would disrupt the
/// other install's dashboard and still not bring ours up. Such an
/// install manages its dashboard detached instead. (No unit at
/// all is also "not ours": there is nothing to restart.)
fn unit_is_ours(app: &App) -> bool {
    let unit = unit_path();
    if !unit.exists() {
        return false;
    }
    match unit_install_dir(&unit) {
        Some(dir) => dir == app.install_dir,
        None => true,
    }
}

/// Does a /proc cmdline+environ pair describe *this* install's
/// dashboard? Pure so the matching rules are unit-testable: argv must
/// be a nyams binary running `dashboard` (or bare `nyams`, which
/// serves the dashboard in the foreground), and NYAMS_INSTALL_DIR
/// must name this install — or be unset while this is the default
/// install (a foreground `nyams` in another terminal). Another
/// install's dashboard is never matched, so destroy/stale-restart
/// cannot kill it. `dashboard` must be the subcommand (argv[1]):
/// `nyams logs dashboard` is not a dashboard process.
fn dashboard_process_matches(
    cmdline: &[String],
    environ_install_dir: Option<&str>,
    install_dir: &std::path::Path,
    is_default_install: bool,
    configured_port: u16,
) -> bool {
    // An explicit --port naming a different port is a different
    // dashboard (manual `nyams dashboard --port 9999`): never kill
    // it for the configured port's stale answerer.
    let mut args = cmdline.iter().skip(1).peekable();
    while let Some(arg) = args.next() {
        let explicit = arg
            .strip_prefix("--port=")
            .map(|v| v.to_string())
            .or_else(|| {
                if arg == "--port" {
                    args.next().cloned()
                } else {
                    None
                }
            });
        if let Some(port) = explicit {
            if port.parse::<u16>() != Ok(configured_port) {
                return false;
            }
        }
    }
    let Some(argv0) = cmdline.first() else { return false };
    let exe_name = std::path::Path::new(argv0)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !exe_name.starts_with("nyams")
        || !(cmdline.len() == 1 || cmdline.get(1).is_some_and(|a| a == "dashboard"))
    {
        return false;
    }
    match environ_install_dir {
        Some(dir) if !dir.is_empty() => {
            std::path::Path::new(dir) == install_dir
                || matches!(
                    (std::path::Path::new(dir).canonicalize(), install_dir.canonicalize()),
                    (Ok(a), Ok(b)) if a == b
                )
        }
        _ => is_default_install,
    }
}

/// PIDs of this install's dashboard processes, from /proc.
fn dashboard_pids(app: &App) -> Vec<u32> {
    let is_default = app.podman.project_name() == nyams_podman::PROJECT_NAME;
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else { return pids };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let base = entry.path();
        let Ok(cmdline) = fs::read(base.join("cmdline")) else { continue };
        let cmdline: Vec<String> = cmdline
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let environ = fs::read(base.join("environ")).unwrap_or_default();
        let env_install = environ
            .split(|b| *b == 0)
            .filter_map(|kv| std::str::from_utf8(kv).ok())
            .find_map(|kv| kv.strip_prefix("NYAMS_INSTALL_DIR="))
            .map(str::to_owned);
        if dashboard_process_matches(&cmdline, env_install.as_deref(), &app.install_dir, is_default, app.cfg.dashboard_port) {
            pids.push(pid);
        }
    }
    pids
}

/// Destroy-time teardown: stop the dashboard and remove autostart so
/// a destroyed install cannot resurrect itself (the unit would
/// restart the dashboard, which recreates the install dir and a
/// fresh password). Unlike `disable`, this never writes the flag —
/// `set_flag` recreates the install dir and `.env`, the exact
/// resurrection being prevented. A unit pinning a *different* install
/// is left alone. Err = a dashboard for this install is still
/// answering; the caller must abort destroy rather than delete files
/// under a live dashboard.
pub fn disable_for_destroy(app: &App) -> Result<String, String> {
    let unit = unit_path();
    let mut notes = Vec::new();
    let unit_is_ours = match unit_install_dir(&unit) {
        Some(dir) => dir == app.install_dir,
        None => true, // no unit, or an unpinned legacy unit
    };
    if unit_is_ours {
        let _ = systemctl(&["disable", "--now", UNIT_NAME]);
        let _ = systemctl(&["stop", UNIT_NAME]);
        match fs::remove_file(&unit) {
            Ok(()) => notes.push("dashboard autostart unit removed".to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot remove {}: {e}", unit.display())),
        }
        // Dangling enable symlink, if systemctl disable left one.
        if let Some(dir) = unit.parent() {
            let wants = dir.join("default.target.wants").join(UNIT_NAME);
            let _ = fs::remove_file(&wants);
        }
        let _ = systemctl(&["daemon-reload"]);
    } else {
        notes.push(
            "dashboard autostart unit pins a different install; left untouched".to_string(),
        );
    }
    if probe_dashboard(app) {
        // Detached/foreground dashboard: no unit to stop. SIGTERM the
        // processes that provably belong to this install.
        let pids = dashboard_pids(app);
        for pid in &pids {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
        if !pids.is_empty() {
            notes.push(format!("stopped dashboard process(es) {pids:?}"));
        }
        for _ in 0..20 {
            if !probe_dashboard(app) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        if probe_dashboard(app) && unit_is_ours {
            return Err(format!(
                "a dashboard is still answering at {} and could not be stopped; \
                 stop it (systemctl --user stop {UNIT_NAME}, or kill the `nyams dashboard` \
                 process) and re-run destroy — nothing was deleted",
                dashboard_url(app)
            ));
        }
    }
    Ok(notes.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_state_unset_is_not_disabled() {
        assert_eq!(flag_state_from(None), FlagState::Unset);
        for raw in ["true", "True", " on ", "1", "yes"] {
            assert_eq!(flag_state_from(Some(raw)), FlagState::Enabled, "{raw:?}");
        }
        // Present but not true = the user (or `autostart disable`)
        // wrote something: explicit off, never "undecided".
        for raw in ["false", "off", "0", "no", "", "banana"] {
            assert_eq!(flag_state_from(Some(raw)), FlagState::Disabled, "{raw:?}");
        }
    }

    #[test]
    fn dashboard_process_matching_is_install_scoped() {
        let install = std::path::Path::new("/srv/nyams-a");
        let cmd = vec!["/usr/bin/nyams".to_string(), "dashboard".to_string()];
        assert!(dashboard_process_matches(&cmd, Some("/srv/nyams-a"), install, false, 8765));
        assert!(!dashboard_process_matches(&cmd, Some("/srv/nyams-b"), install, false, 8765),
            "another install's dashboard must never match");
        assert!(!dashboard_process_matches(&cmd, None, install, false, 8765),
            "unset env + non-default install = not provably ours");
        assert!(dashboard_process_matches(&cmd, None, install, true, 8765),
            "unset env + default install = foreground dashboard");
        let other = vec!["/usr/bin/sonarr".to_string(), "dashboard".to_string()];
        assert!(!dashboard_process_matches(&other, Some("/srv/nyams-a"), install, false, 8765));
        let start = vec!["nyams".to_string(), "start".to_string()];
        assert!(!dashboard_process_matches(&start, Some("/srv/nyams-a"), install, false, 8765));
        // Bare `nyams` serves the dashboard in the foreground: a
        // stale bare process must be restartable too.
        let bare = vec!["/usr/bin/nyams".to_string()];
        assert!(dashboard_process_matches(&bare, Some("/srv/nyams-a"), install, false, 8765));
        // `dashboard` as a service argument is not a dashboard.
        let logs = vec!["nyams".to_string(), "logs".to_string(), "dashboard".to_string()];
        assert!(!dashboard_process_matches(&logs, Some("/srv/nyams-a"), install, false, 8765));
    }

    /// Canned /healthz response in the real dashboard's shape.
    /// `None` = a pre-handshake dashboard (before this fix): the
    /// exact stale-after-upgrade fixture.
    fn healthz_fixture(version: Option<&str>) -> String {
        let header = version
            .map(|v| format!("{}: {v}\r\n", nyams_dashboard::VERSION_HEADER))
            .unwrap_or_default();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\
             Connection: close\r\n{header}\r\nok\n"
        )
    }

    #[test]
    fn classify_healthz_current_stale_and_foreign() {
        let current = "0.2.5";
        assert_eq!(
            classify_healthz(&healthz_fixture(Some(current)), current),
            DashboardProbe::Current
        );
        // Pre-upgrade dashboard reporting its old version: stale.
        assert_eq!(
            classify_healthz(&healthz_fixture(Some("0.2.4")), current),
            DashboardProbe::Stale { reported: Some("0.2.4".to_string()) }
        );
        // Pre-handshake dashboard (no header at all): stale, the
        // first upgrade carrying this fix must still restart it.
        assert_eq!(
            classify_healthz(&healthz_fixture(None), current),
            DashboardProbe::Stale { reported: None }
        );
        // Header name is case-insensitive, value whitespace-tolerant.
        let lower = healthz_fixture(Some(current))
            .replace(nyams_dashboard::VERSION_HEADER, "x-nyams-version");
        assert_eq!(classify_healthz(&lower, current), DashboardProbe::Current);
        // A version-shaped lie with terminal escapes is never
        // echoed back: sanitised to unknown, still stale.
        assert_eq!(
            classify_healthz(&healthz_fixture(Some("0.2.4\u{1b}[31m")), current),
            DashboardProbe::Stale { reported: None }
        );
        // Foreign / broken answers are not our dashboard at all:
        // a 200 page merely containing "ok", a non-200, junk.
        for resp in [
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nokay then",
            "HTTP/1.1 503 Service Unavailable\r\n\r\nok\n",
            "hello\r\n\r\nok\n",
            "",
        ] {
            assert_eq!(
                classify_healthz(resp, current),
                DashboardProbe::NotAnswering,
                "{resp:?}"
            );
        }
    }

    #[test]
    fn probe_action_stale_and_unresponsive_matrix() {
        use DashboardMode::{Detached, Systemd};
        use ProbeAction::*;
        let stale = DashboardProbe::Stale { reported: Some("0.2.4".to_string()) };
        let silent = DashboardProbe::NotAnswering;
        // Current is always left alone, whatever manages it.
        for mode in [Systemd, Detached] {
            assert_eq!(probe_action(&DashboardProbe::Current, mode, true, true), AlreadyCurrent);
            assert_eq!(probe_action(&DashboardProbe::Current, mode, false, false), AlreadyCurrent);
        }
        // Stale unit process: restart the unit (start would no-op).
        assert_eq!(probe_action(&stale, Systemd, true, true), RestartUnit);
        assert_eq!(probe_action(&stale, Systemd, true, false), RestartUnit);
        // Stale detached/foreground process of ours, unit inactive:
        // kill it first or the unit bind-fails against it.
        assert_eq!(probe_action(&stale, Systemd, false, true), KillThenRestartUnit);
        // Stale answerer that is not provably ours: warn, never kill.
        assert_eq!(probe_action(&stale, Systemd, false, false), WarnStaleNotOurs);
        assert_eq!(probe_action(&stale, Detached, false, false), WarnStaleNotOurs);
        // Stale detached dashboard: kill + respawn from this binary.
        assert_eq!(probe_action(&stale, Detached, false, true), KillThenSpawnDetached);
        // Hung active unit (unresponsive old process): restart,
        // never the no-op `start`.
        assert_eq!(probe_action(&silent, Systemd, true, true), RestartUnit);
        // Hung detached process of ours holding the port.
        assert_eq!(probe_action(&silent, Systemd, false, true), KillThenRestartUnit);
        assert_eq!(probe_action(&silent, Detached, false, true), KillThenSpawnDetached);
        // Nothing there at all: plain start/spawn.
        assert_eq!(probe_action(&silent, Systemd, false, false), StartUnit);
        assert_eq!(probe_action(&silent, Detached, false, false), SpawnDetached);
    }

    /// One-shot fake dashboard on a loopback port answering with a
    /// canned response (`None` = accepts and closes silently, the
    /// hung-dashboard shape).
    fn fake_dashboard(response: Option<String>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                if let Some(resp) = response {
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });
        port
    }

    #[test]
    fn probe_over_socket_sees_stale_current_and_silent() {
        // Stale pre-handshake dashboard holding the port.
        let port = fake_dashboard(Some(healthz_fixture(None)));
        assert_eq!(
            dashboard_probe_host("127.0.0.1", port),
            DashboardProbe::Stale { reported: None }
        );
        // Current dashboard: this binary's own version.
        let port = fake_dashboard(Some(healthz_fixture(Some(CURRENT_VERSION))));
        assert_eq!(dashboard_probe_host("127.0.0.1", port), DashboardProbe::Current);
        // Hung dashboard: accepts, never answers healthz.
        let port = fake_dashboard(None);
        assert_eq!(dashboard_probe_host("127.0.0.1", port), DashboardProbe::NotAnswering);
        // Nothing listening at all.
        let port = fake_dashboard(Some(healthz_fixture(None)));
        std::thread::sleep(Duration::from_millis(50));
        let _ = dashboard_probe_host("127.0.0.1", port); // drain the one-shot fake
        assert_eq!(dashboard_probe_host("127.0.0.1", port), DashboardProbe::NotAnswering);
    }

    #[test]
    fn ensure_plan_first_start_enables_explicit_false_does_not() {
        // First start (unset): enable autostart, unit or no unit.
        assert_eq!(ensure_plan(FlagState::Unset, false), EnsurePlan::EnableAutostart);
        assert_eq!(ensure_plan(FlagState::Unset, true), EnsurePlan::EnableAutostart);
        // Explicit true with the unit gone: heal by re-enabling.
        assert_eq!(ensure_plan(FlagState::Enabled, false), EnsurePlan::EnableAutostart);
        // Explicit true, unit present: just ensure it is running.
        assert_eq!(ensure_plan(FlagState::Enabled, true), EnsurePlan::EnsureRunningOnly);
        // Explicit false: never enable the unit or rewrite the flag,
        // whether or not a unit file is lying around. The dashboard
        // is still ensured for the session (ensure_running).
        assert_eq!(ensure_plan(FlagState::Disabled, false), EnsurePlan::EnsureRunningOnly);
        assert_eq!(ensure_plan(FlagState::Disabled, true), EnsurePlan::EnsureRunningOnly);
    }

    #[test]
    fn unit_memory_caps_fit_compose_children() {
        // Regression: MemoryMax=64M OOM-killed dashboard when its
        // podman-compose children blew the cgroup cap.
        let dir = std::env::temp_dir().join(format!("nyams-unit-test-{}", std::process::id()));
        let ctx = nyams_config::DefaultsCtx { home: dir.clone(), uid: 1000, gid: 1000, tz: "UTC".into() };
        let app = App {
            cfg: nyams_config::Config::defaults(&ctx),
            install_dir: dir.clone(),
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::new(dir),
        };
        let unit = render_unit(&app, "/usr/bin/nyams").unwrap();
        assert!(unit.contains("MemoryHigh=256M"), "{unit}");
        assert!(unit.contains("MemoryMax=2G"), "{unit}");
        assert!(!unit.contains("MemoryMax=64M"), "{unit}");
    }
}
