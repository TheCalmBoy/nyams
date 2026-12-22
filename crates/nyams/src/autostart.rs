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
//! for the caller to print (empty = nothing to say) and never fails or
//! panics, so `nyams start` can never break over the dashboard.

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

/// Flag from the process env if set, else from `.env` (unknown key).
fn flag_enabled(app: &App) -> bool {
    if let Ok(v) = std::env::var(FLAG_KEY) {
        return parse_bool(&v);
    }
    app.cfg
        .unknown
        .iter()
        .rev()
        .find(|(k, _, _)| k == FLAG_KEY)
        .map(|(_, v, _)| parse_bool(v))
        .unwrap_or(false)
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
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, app.cfg.dashboard_port));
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

    let result = if changed {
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
            "NYAMS dashboard autostart enabled ({}).\nDashboard: {} (starts at login; at boot too if linger is enabled: sudo loginctl enable-linger \"$USER\")",
            unit.display(),
            dashboard_url(app)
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
    let unit = unit_path();
    let mut lines = vec![
        format!("autostart flag ({FLAG_KEY}): {}", if flag_enabled(app) { "on" } else { "off" }),
        format!(
            "unit: {} ({})",
            unit.display(),
            if unit.exists() { "installed" } else { "not installed" }
        ),
    ];
    if have_systemctl() {
        for (label, verb) in [("enabled", "is-enabled"), ("active", "is-active")] {
            match systemctl(&[verb, UNIT_NAME]) {
                Some((_, out)) if !out.is_empty() => {
                    lines.push(format!("systemd {label}: {}", out.lines().next().unwrap_or("")))
                }
                _ => lines.push(format!("systemd {label}: unknown (no user manager?)")),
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
    Ok(lines.join("\n"))
}

/// Best-effort bring-up for `nyams start`: no-op (empty message) when
/// autostart is off, already-running probe first, then the systemd
/// unit, then a detached spawn. Never fails the caller.
pub fn ensure_dashboard(app: &App) -> String {
    // Belt and braces: even a panic in here must not take `nyams start`
    // down with it.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ensure_inner(app)))
        .unwrap_or_else(|_| "Warning: dashboard autostart failed unexpectedly".to_string())
}

fn ensure_inner(app: &App) -> String {
    if !flag_enabled(app) {
        return String::new();
    }
    if probe_dashboard(app) {
        return format!("NYAMS dashboard: {} (already running)", dashboard_url(app));
    }
    if unit_path().exists() && have_systemctl() {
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
                return format!(
                    "Warning: could not start dashboard unit: {out}\nCheck: systemctl --user status {UNIT_NAME}"
                );
            }
            None => {} // systemctl vanished mid-flight: detached fallback below.
        }
    }
    match spawn_detached(app) {
        Ok(()) if wait_healthy(app, 7) => {
            format!("NYAMS dashboard: {} (started detached)", dashboard_url(app))
        }
        Ok(()) => format!(
            "NYAMS dashboard: {} (started detached, not answering yet; check {})",
            dashboard_url(app),
            app.install_dir.join("dashboard.log").display()
        ),
        Err(e) => format!("Warning: dashboard autostart failed: {e}"),
    }
}
