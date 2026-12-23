//! Dashboard autostart: systemd user unit + ensure-up on `nyams start`.
//!
//! Rust port of `src/nyams/autostart.py`. The on/off flag lives in `.env`
//! as `NYAMS_DASHBOARD_AUTOSTART` (not a config-schema key, so it rides
//! along in `Config::unknown` and survives `Config::save`). The unit runs
//! this same binary: `<current_exe> dashboard --no-browser`, capped at
//! MemoryMax=64M, Restart=on-failure. Where there is no usable systemd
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
         MemoryMax=64M\n\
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

/// Is our dashboard answering `GET /healthz` on 127.0.0.1:<port>?
fn probe_dashboard(app: &App) -> bool {
    dashboard_answering(app.cfg.dashboard_port)
}

/// Same probe by bare port, for `dashboard_api::serve`: a bind failure
/// because our own dashboard already holds the port (e.g. `nyams start`
/// ensured it, then bare `nyams` tried to serve in the foreground) is
/// success, not an error.
pub(crate) fn dashboard_answering(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(700)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(700)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(700)));
    if stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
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
    let text = String::from_utf8_lossy(&resp);
    text.starts_with("HTTP/") && text.contains(" 200") && text.contains("ok")
}

/// Poll the probe for up to `tries` × 300ms; true once it answers.
fn wait_healthy(app: &App, tries: u32) -> bool {
    for i in 0..tries {
        if probe_dashboard(app) {
            return true;
        }
        if i + 1 < tries {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    false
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

/// Install the unit, set the flag, `daemon-reload` + `enable --now`
/// (restart instead when the unit changed, so a moved binary takes
/// effect). No usable systemd user manager is not an error: the flag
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
    let changed = fs::read_to_string(&unit).map(|old| old != content).unwrap_or(true);
    if changed {
        write_unit(&unit, &content)?;
    }
    set_flag(app, true)?;

    let reload_ok = matches!(systemctl(&["daemon-reload"]), Some((true, _)));
    if !reload_ok {
        // No systemd user manager here: start it detached right away so
        // `enable` still leaves a running dashboard behind.
        let note = if probe_dashboard(app) {
            format!("already running at {}", dashboard_url(app))
        } else {
            match spawn_detached(app) {
                Ok(()) if wait_healthy(app, 7) => format!("started detached at {}", dashboard_url(app)),
                Ok(()) => format!(
                    "started detached (not answering yet at {}; check {})",
                    dashboard_url(app),
                    app.install_dir.join("dashboard.log").display()
                ),
                Err(e) => format!("could not start it now: {e}"),
            }
        };
        return Ok(format!(
            "NYAMS dashboard autostart enabled ({}).\nNo systemd user manager here: dashboard {note}, and starts detached on `nyams start`, but not at login/boot.",
            unit.display()
        ));
    }

    // A dashboard is already answering (detached, foreground, or the
    // unit itself): enable the unit for login but do not start/restart
    // it into a bind fight with the running one.
    let already_running = probe_dashboard(app);
    let result = if already_running {
        systemctl(&["enable", UNIT_NAME])
    } else if changed {
        // enable --now would leave an already-running old unit untouched.
        match systemctl(&["enable", UNIT_NAME]) {
            Some((false, out)) => Some((false, out)),
            _ => systemctl(&["restart", UNIT_NAME]),
        }
    } else {
        systemctl(&["enable", "--now", UNIT_NAME])
    };
    match result {
        Some((true, _)) => Ok(format!(
            "NYAMS dashboard autostart enabled ({}).\nDashboard: {} ({})",
            unit.display(),
            dashboard_url(app),
            if already_running {
                "already running; the unit starts it at login"
            } else {
                "starts at login; at boot too if linger is enabled: sudo loginctl enable-linger \"$USER\""
            }
        )),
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
        if probe_dashboard(app) { "answering /healthz" } else { "not answering" }
    ));
    let ok = flag == FlagState::Enabled && unit_installed && systemd_enabled;
    (lines.join("\n"), ok)
}

/// Best-effort bring-up for `nyams start`/`restart`: always leaves a
/// dashboard running (see the module docs for the flag rules).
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
                // not writable, port already held by a detached
                // dashboard, …). The dashboard must still be running
                // after this start: fall back to probe/detached and
                // say autostart itself needs attention.
                if probe_dashboard(app) {
                    format!(
                        "NYAMS dashboard: {} (already running)\n\
                         Warning: could not enable dashboard autostart: {e}",
                        dashboard_url(app)
                    )
                } else {
                    match spawn_detached(app) {
                        Ok(()) if wait_healthy(app, 7) => format!(
                            "NYAMS dashboard: {} (started detached)\n\
                             Warning: could not enable dashboard autostart: {e}",
                            dashboard_url(app)
                        ),
                        Ok(()) => format!(
                            "NYAMS dashboard: {} (started detached, not answering yet; check {})\n\
                             Warning: could not enable dashboard autostart: {e}",
                            dashboard_url(app),
                            app.install_dir.join("dashboard.log").display()
                        ),
                        Err(spawn_err) => format!(
                            "Warning: could not enable dashboard autostart: {e}\n\
                             Warning: dashboard is not running and could not be started: {spawn_err}"
                        ),
                    }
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
    if probe_dashboard(app) {
        return format!(
            "NYAMS dashboard: {} (already running){session_note}",
            dashboard_url(app)
        );
    }
    if state == FlagState::Enabled && unit_path().exists() && have_systemctl() {
        match systemctl(&["start", UNIT_NAME]) {
            Some((true, _)) => {
                return if wait_healthy(app, 10) {
                    format!("NYAMS dashboard: {}", dashboard_url(app))
                } else {
                    format!(
                        "NYAMS dashboard: {} (not answering yet; check systemctl --user status {UNIT_NAME})",
                        dashboard_url(app)
                    )
                };
            }
            Some((false, out)) => {
                // Unit start failed: still leave a dashboard behind.
                return match spawn_detached(app) {
                    Ok(()) if wait_healthy(app, 7) => format!(
                        "NYAMS dashboard: {} (started detached; unit failed: {out})",
                        dashboard_url(app)
                    ),
                    _ => format!(
                        "Warning: could not start dashboard unit: {out}\nCheck: systemctl --user status {UNIT_NAME}"
                    ),
                };
            }
            None => {} // systemctl vanished mid-flight: detached fallback below.
        }
    }
    match spawn_detached(app) {
        Ok(()) if wait_healthy(app, 7) => {
            format!("NYAMS dashboard: {} (started detached){session_note}", dashboard_url(app))
        }
        Ok(()) => format!(
            "NYAMS dashboard: {} (started detached, not answering yet; check {}){session_note}",
            dashboard_url(app),
            app.install_dir.join("dashboard.log").display()
        ),
        Err(e) => format!("Warning: dashboard could not be started: {e}"),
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

/// Does a /proc cmdline+environ pair describe *this* install's
/// dashboard? Pure so the matching rules are unit-testable: argv must
/// be a nyams binary running `dashboard`, and NYAMS_INSTALL_DIR must
/// name this install — or be unset while this is the default install
/// (a foreground `nyams` in another terminal). Another install's
/// dashboard is never matched, so destroy cannot kill it.
fn dashboard_process_matches(
    cmdline: &[String],
    environ_install_dir: Option<&str>,
    install_dir: &std::path::Path,
    is_default_install: bool,
) -> bool {
    let Some(argv0) = cmdline.first() else { return false };
    let exe_name = std::path::Path::new(argv0)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !exe_name.starts_with("nyams") || !cmdline.iter().any(|a| a == "dashboard") {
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
        if dashboard_process_matches(&cmdline, env_install.as_deref(), &app.install_dir, is_default) {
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
        assert!(dashboard_process_matches(&cmd, Some("/srv/nyams-a"), install, false));
        assert!(!dashboard_process_matches(&cmd, Some("/srv/nyams-b"), install, false),
            "another install's dashboard must never match");
        assert!(!dashboard_process_matches(&cmd, None, install, false),
            "unset env + non-default install = not provably ours");
        assert!(dashboard_process_matches(&cmd, None, install, true),
            "unset env + default install = foreground dashboard");
        let other = vec!["/usr/bin/sonarr".to_string(), "dashboard".to_string()];
        assert!(!dashboard_process_matches(&other, Some("/srv/nyams-a"), install, false));
        let start = vec!["nyams".to_string(), "start".to_string()];
        assert!(!dashboard_process_matches(&start, Some("/srv/nyams-a"), install, false));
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
}
