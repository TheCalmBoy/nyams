//! Dashboard autostart: systemd user unit + ensure-up on `nyams start`.
//! Flag `NYAMS_DASHBOARD_AUTOSTART` lives in `.env` via `Config::unknown`
//! (not a schema key) so it survives `Config::save`. Unit runs this binary
//! (`dashboard --no-browser`), MemoryHigh/MemoryMax/TasksMax=infinity,
//! KillMode=process, Restart=on-failure: dashboard spawns podman children
//! and the rootless pause process stays in its cgroup, so control-group
//! kill / finite MemoryMax OOM could kill pause and corrupt podman state.
//! No usable systemd user manager: spawn detached (on `start`, not login).
//!
//! `ensure_dashboard` is best-effort: returns a message, never fails or
//! panics, always leaves a dashboard running. Flag unset (first start)
//! or true with unit gone: install/enable unit, persist flag, start.
//! Flag false: never install/enable or rewrite it, but still bring the
//! dashboard up detached for this session — the flag controls login/boot
//! autostart, not whether `start` leaves its management UI behind.
//!
//! "Already running" is version-checked via `X-Nyams-Version`
//! (`nyams_dashboard::VERSION_HEADER`), never just a /healthz answer:
//! different/absent version (pre-upgrade build) is stale and restarted;
//! an active-but-silent unit is hung and restarted (`systemctl start`
//! no-ops on it). Only a dashboard provably this install's is killed; a
//! foreign stale answerer is warned about, never claimed or killed.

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

/// Unset != explicitly off: unset = never decided (first start enables);
/// explicit false = user disabled it (never re-enable behind their back).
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

/// Pure decision, unit-testable without systemd/dashboard/filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnsurePlan {
    EnableAutostart,
    EnsureRunningOnly,
}

fn ensure_plan(state: FlagState, unit_installed: bool) -> EnsurePlan {
    match state {
        FlagState::Unset => EnsurePlan::EnableAutostart,
        FlagState::Enabled if !unit_installed => EnsurePlan::EnableAutostart,
        FlagState::Enabled | FlagState::Disabled => EnsurePlan::EnsureRunningOnly,
    }
}

fn parse_bool(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "on" | "1" | "yes")
}

const CURRENT_VERSION: &str = nyams_cli::VERSION;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DashboardProbe {
    Current,
    /// Different version; `None` = header absent/unusable
    /// (pre-upgrade dashboard, or foreign service mimicking `ok`).
    Stale { reported: Option<String> },
    /// Current version, wrong bind (Settings changed): restart to apply.
    WrongBind { reported: String },
    /// Nothing usable answered (refused/timeout/not a nyams healthz).
    NotAnswering,
}

impl DashboardProbe {
    pub(crate) fn is_answering(&self) -> bool {
        !matches!(self, DashboardProbe::NotAnswering)
    }
}

pub(crate) fn stale_version_label(reported: &Option<String>) -> String {
    match reported {
        Some(v) => format!("version {v}"),
        None => "an unknown version (no version handshake; pre-upgrade build?)".to_string(),
    }
}

fn lines_bind(resp: &str) -> Option<String> {
    resp.split("\r\n").find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case(nyams_dashboard::BIND_HEADER).then(|| value.trim().to_string())
    })
}

fn bind_matches(reported: &str, desired_host: &str, desired_port: u16) -> bool {
    let norm = |h: &str| match h.trim().trim_matches(|c| c=='['||c==']') {
        // Loopback equivalence class: localhost may bind ::1.
        "localhost" | "" | "127.0.0.1" | "::1" => "loopback".to_string(),
        other => other.to_string(),
    };
    let Some((host, port)) = reported.rsplit_once(':') else { return false };
    port.parse::<u16>().ok() == Some(desired_port)
        && norm(host) == norm(desired_host)
}

/// Strict: status exactly 200, body exactly `ok` (a foreign page merely
/// containing "ok" is not ours). Reported version is sanitised to a
/// version-shaped charset before it can reach a terminal, else `None`.
fn classify_healthz(resp: &str, current: &str, desired_host: &str, desired_port: u16) -> DashboardProbe {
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
    if reported.as_deref() == Some(current) {
        let bind = lines_bind(resp);
        return match bind {
            Some(b) if bind_matches(&b, desired_host, desired_port) => DashboardProbe::Current,
            Some(b) if b.len() <= 64 && b.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.'|b':'|b'['|b']'|b'-')) => {
                DashboardProbe::WrongBind { reported: b }
            }
            // No bind header: pre-bind-handshake build. Version is
            // current only within same release line, so treat as
            // stale to pick up bind reporting + configured host.
            _ => DashboardProbe::Stale { reported: None },
        };
    }
    match reported {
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

/// Detached = autostart disabled, no unit, or no usable systemd manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DashboardMode {
    Systemd,
    Detached,
}

/// Pure decision, unit-testable without systemd/sockets//proc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeAction {
    AlreadyCurrent,
    /// Stale or hung dashboard is the active unit: restart it
    /// (`start` would no-op on an active unit).
    RestartUnit,
    StartUnit,
    /// Ours but not the active unit: kill it, then restart the unit.
    KillThenRestartUnit,
    /// Ours, stale/hung, detached mode: kill + respawn from this binary.
    KillThenSpawnDetached,
    SpawnDetached,
    /// Stale, not provably ours: warn; never kill, claim, or bind-fight it.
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
        (DashboardProbe::Stale { .. } | DashboardProbe::WrongBind { .. }, DashboardMode::Systemd) if unit_active => {
            ProbeAction::RestartUnit
        }
        (DashboardProbe::Stale { .. } | DashboardProbe::WrongBind { .. }, DashboardMode::Systemd) if own_process_present => {
            ProbeAction::KillThenRestartUnit
        }
        (DashboardProbe::Stale { .. } | DashboardProbe::WrongBind { .. }, DashboardMode::Systemd) => ProbeAction::WarnStaleNotOurs,
        (DashboardProbe::Stale { .. } | DashboardProbe::WrongBind { .. }, DashboardMode::Detached) if own_process_present => {
            ProbeAction::KillThenSpawnDetached
        }
        (DashboardProbe::Stale { .. } | DashboardProbe::WrongBind { .. }, DashboardMode::Detached) => ProbeAction::WarnStaleNotOurs,
        // Active but silent = hung; only restart displaces it.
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

/// Persist flag via `Config::save` (0600, refuses symlinks).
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
    // Pin install dir: service reads same .env even if non-default.
    let install = app.install_dir.to_string_lossy();
    // Rendered unit shadows packaged unit: keep its managed fields
    // (namespace hardening off, caps infinity — module docs).
    // ConfigurationDirectory only for default install, else stray dir.
    let config_dir = if app.install_dir.ends_with(".config/nyams") {
        "ConfigurationDirectory=nyams\nConfigurationDirectoryMode=0700\n"
    } else {
        ""
    };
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
         {config_dir}\
         NoNewPrivileges=false\n\
         PrivateTmp=false\n\
         ProtectSystem=false\n\
         KillMode=process\n\
         OOMPolicy=continue\n\
         MemoryHigh=infinity\n\
         MemoryMax=infinity\n\
         TasksMax=infinity\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        systemd_quote(exe)?,
        systemd_quote(&install)?,
    ))
}

/// Merge rendered unit into user's: heal only managed fields, preserve
/// other customisations (proxy `Environment=`, `Nice=`, `After=`, comments,
/// extra sections, removed `WantedBy`) — wholesale rewrite deleted them.
/// Managed: ExecStart/install pin repointed; namespace hardening forced
/// off, KillMode=process, OOMPolicy=continue, finite memory/task caps
/// forced to infinity (cgroup OOM/kill hits podman pause, see module docs);
/// missing managed [Service] keys added.
fn merge_unit(existing: &str, rendered: &str) -> String {
    let mut rendered_kv: Vec<(String, String)> = Vec::new();
    let mut section = "";
    for line in rendered.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = t;
            continue;
        }
        if section == "[Service]" {
            if let Some((k, v)) = t.split_once('=') {
                rendered_kv.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    let rendered_val = |key: &str| {
        rendered_kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };
    let mut out: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut seen_service_keys: Vec<String> = Vec::new();
    let mut service_end: Option<usize> = None; // insert index for missing keys
    for line in existing.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if section == "[Service]" && service_end.is_none() {
                service_end = Some(out.len());
            }
            section = t.to_string();
            out.push(line.to_string());
            continue;
        }
        if section == "[Service]" {
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                seen_service_keys.push(key.to_string());
                match key {
                    "ExecStart" => {
                        if let Some(val) = rendered_val("ExecStart") {
                            out.push(format!("ExecStart={val}"));
                            continue;
                        }
                    }
                    "Environment" if v.trim().starts_with("NYAMS_INSTALL_DIR=") => {
                        if let Some(val) = rendered_val("Environment") {
                            out.push(format!("Environment={val}"));
                            continue;
                        }
                    }
                    // Namespace hardening managed OFF: dashboard may be
                    // first podman caller; pause inherits its user/mount
                    // ns, restart deletes private tmp under surviving pause.
                    "NoNewPrivileges" | "PrivateTmp" | "ProtectSystem" => {
                        out.push(format!("{key}=false"));
                        continue;
                    }
                    "OOMPolicy" => {
                        out.push("OOMPolicy=continue".to_string());
                        continue;
                    }
                    "TasksMax" if v.trim() != "infinity" => {
                        out.push("TasksMax=infinity".to_string());
                        continue;
                    }
                    // Control-group kill hits pause/conmon in this cgroup.
                    "KillMode" => {
                        out.push("KillMode=process".to_string());
                        continue;
                    }
                    // Finite cap: cgroup OOM can kill pause. Force infinity.
                    "MemoryMax" if v.trim() != "infinity" => {
                        out.push("MemoryMax=infinity".to_string());
                        continue;
                    }
                    "MemorySwapMax" if v.trim() != "infinity" => {
                        continue; // drop: swap cap can OOM cgroup too
                    }
                    "MemoryHigh" if v.trim() != "infinity" => {
                        out.push("MemoryHigh=infinity".to_string());
                        continue;
                    }
                    _ => {}
                }
            }
        }
        out.push(line.to_string());
    }
    if section == "[Service]" && service_end.is_none() {
        service_end = Some(out.len());
    }
    // Add missing managed [Service] keys; touch nothing present.
    let mut missing: Vec<String> = Vec::new();
    for (k, v) in &rendered_kv {
        // Environment is multi-valued: the install pin counts as
        // present only if some Environment= line carries it (handled
        // above); other Environment= lines are the user's.
        let present = if k == "Environment" {
            existing.lines().any(|l| {
                l.trim().starts_with("Environment=")
                    && l.contains("NYAMS_INSTALL_DIR=")
            })
        } else {
            seen_service_keys.iter().any(|seen| seen == k)
        };
        if !present {
            missing.push(format!("{k}={v}"));
        }
    }
    if !missing.is_empty() {
        match service_end {
            Some(idx) => {
                for (i, line) in missing.into_iter().enumerate() {
                    out.insert(idx + i, line);
                }
            }
            None => {
                out.push(String::new());
                out.push("[Service]".to_string());
                out.extend(missing);
            }
        }
    }
    let mut merged = out.join("\n");
    merged.push('\n');
    merged
}

fn read_unit_capped(path: &std::path::Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(64 * 1024 + 1).read_to_string(&mut text).ok()?;
    (text.len() <= 64 * 1024).then_some(text)
}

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

/// Atomic same-dir temp+rename, 0644. Temp is unique `O_EXCL`: a planted
/// symlink at a predictable tmp path is never followed/truncated.
fn write_unit(path: &PathBuf, content: &str) -> Result<(), String> {
    let dir = path.parent().ok_or_else(|| format!("bad unit path {}", path.display()))?;
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{UNIT_NAME}.tmp{}-{seq}", std::process::id()));
        let mut f = match OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write {}: {e}", path.display())),
        };
        let write = (|| -> std::io::Result<()> {
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, path)
        })();
        if write.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        return write.map_err(|e| format!("cannot write {}: {e}", path.display()));
    }
    Err(format!("cannot write {}: temp file name collision", path.display()))
}

fn have_systemctl() -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join("systemctl").is_file()))
        .unwrap_or(false)
}

/// `systemctl --user <args>`, 30s ceiling. `None` = could not run it.
fn systemctl(args: &[&str]) -> Option<(bool, String)> {
    if !have_systemctl() {
        return None;
    }
    let mut command = Command::new("systemctl");
    command
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Own group: the 30s ceiling kills systemctl's whole tree.
    nyams_podman::own_process_group(&mut command);
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                nyams_podman::kill_process_group(&mut child);
                break;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Some((out.status.success(), text.trim().to_string()))
}

/// Any-version /healthz probe: disable/destroy must stop stale ones too.
fn probe_dashboard(app: &App) -> bool {
    probe_versioned(app).is_answering()
}

/// Version-checked probe at the configured bind: a LAN-bound dashboard
/// does not answer on loopback, and mistaking it for hung would restart
/// a healthy dashboard every `start`. Wildcard binds probe via loopback.
fn probe_versioned(app: &App) -> DashboardProbe {
    dashboard_probe_host(&app.cfg.dashboard_host, app.cfg.dashboard_port)
}

/// For `dashboard_api::serve`: our own *current* dashboard holding the
/// port is success, not a bind error; a stale holder is not.
pub(crate) fn dashboard_probe_host(host: &str, port: u16) -> DashboardProbe {
    use std::net::ToSocketAddrs;
    let host = host.trim();
    let addr = match host {
        "" | "0.0.0.0" | "::" | "[::]" => SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        h if h.contains(':') && !h.starts_with('[') => {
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
    classify_healthz(&String::from_utf8_lossy(&resp), CURRENT_VERSION, host, port)
}

/// Poll `tries`×300ms for a *current* dashboard; stale answering = failure.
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

/// Poll `tries`×150ms until /healthz stops answering (port free).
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

/// Active-but-silent = hung: `start` no-ops, only `restart` displaces it.
fn unit_active() -> bool {
    matches!(systemctl(&["is-active", UNIT_NAME]), Some((true, out)) if out.trim() == "active")
}

/// Rotate detached log to `.1` (one generation) past this size.
const DASHBOARD_LOG_MAX_BYTES: u64 = 1024 * 1024;

/// Append-open dashboard log: refuse symlinks, rotate if oversize,
/// fchmod fd to 0600 (tightens pre-existing 0644; path chmod races swap).
fn open_dashboard_log(install_dir: &std::path::Path) -> Result<fs::File, String> {
    open_dashboard_log_capped(install_dir, DASHBOARD_LOG_MAX_BYTES)
}

fn open_dashboard_log_capped(
    install_dir: &std::path::Path,
    max_bytes: u64,
) -> Result<fs::File, String> {
    let log_path = install_dir.join("dashboard.log");
    if fs::symlink_metadata(&log_path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!("{} is a symlink; refusing to write through it", log_path.display()));
    }
    if fs::metadata(&log_path).map(|m| m.len() > max_bytes).unwrap_or(false) {
        // Rename replaces a symlink itself, never target; rotation
        // failure must not block bring-up.
        let _ = fs::rename(&log_path, install_dir.join("dashboard.log.1"));
    }
    let log = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&log_path)
        .map_err(|e| format!("cannot open {}: {e}", log_path.display()))?;
    let _ = log.set_permissions(fs::Permissions::from_mode(0o600));
    Ok(log)
}

fn spawn_detached(app: &App) -> Result<(), String> {
    let exe = current_exe()?;
    fs::create_dir_all(&app.install_dir)
        .map_err(|e| format!("cannot create {}: {e}", app.install_dir.display()))?;
    let log_path = app.install_dir.join("dashboard.log");
    let log = open_dashboard_log(&app.install_dir)?;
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

/// SIGTERM this install's dashboards only; wait for port to clear.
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

/// Restart unit, wait for current dashboard; Err = still stale/silent.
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

/// Kill ours, bring current up via `mode`. A current dashboard revealed
/// by the kill (concurrent `start` won) is success.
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
            Err(unit_err) => spawn_detached_current(app)
                .map(|()| format!("started detached; unit failed: {unit_err}")),
        },
        DashboardMode::Detached => {
            spawn_detached_current(app).map(|()| "started detached".to_string())
        }
    }
}

/// Act on probe (module docs). Ok = note to print beside dashboard URL.
fn act_on_probe(app: &App, probe: DashboardProbe, mode: DashboardMode) -> Result<String, String> {
    // Ours exists but silent: may be mid-startup. Grace + re-probe
    // before treating it as hung and killing it.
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
        DashboardProbe::WrongBind { reported } => format!(
            "restarted dashboard on configured bind (was bound to {reported})"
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
                // Restart didn't displace it (detached holder bind-
                // failing the unit, or no manager): kill what's provably
                // ours; restart error is final only if nothing is ours.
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

/// Install unit, set flag, enable, bring current dashboard up. No
/// systemd manager is not an error: flag still gets detached on `start`.
pub fn enable(app: &App) -> Result<String, String> {
    let exe = current_exe()?;
    let unit = unit_path();
    if fs::symlink_metadata(&unit).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(format!(
            "{} is a symlink (masked or linked unit); unmask/remove it first: systemctl --user unmask nyams-dashboard",
            unit.display()
        ));
    }
    let rendered = render_unit(app, &exe.to_string_lossy())?;
    // Preserve user customisations: merge-heal, never wholesale-clobber.
    let content = match read_unit_capped(&unit) {
        Some(existing) => merge_unit(&existing, &rendered),
        None => rendered,
    };
    if read_unit_capped(&unit).as_deref() != Some(content.as_str()) {
        write_unit(&unit, &content)?;
    }
    set_flag(app, true)?;

    let reload_ok = matches!(systemctl(&["daemon-reload"]), Some((true, _)));
    if !reload_ok {
        // No manager: detached now, version-checked (stale restarted).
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

    // Enable for login, then probe-act (current left alone, stale/hung
    // restarted, silent started). Enabled autostart is success even if
    // the dashboard itself needs the warning below.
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

/// Disable+remove unit, clear flag. Detached dashboard keeps running
/// (no unit to stop); message says so.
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

pub fn status(app: &App) -> Result<String, String> {
    Ok(status_with_code(app).0)
}

/// Status + verdict: true only if flag on, unit installed, systemd
/// enabled (when present) — else exit 1 for scripts. Dashboard answering
/// now does not affect verdict (that's `doctor`).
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
            DashboardProbe::WrongBind { reported } => format!(
                "answering /healthz but bound to {reported}, not the configured host — `nyams start` restarts it"
            ),
            DashboardProbe::NotAnswering => "not answering".to_string(),
        }
    ));
    let ok = flag == FlagState::Enabled && unit_installed && systemd_enabled;
    (lines.join("\n"), ok)
}

/// Merge-heal unit if managed fields drifted. True = rewritten
/// (caller restarts unit).
fn refresh_unit_if_stale(app: &App) -> bool {
    let unit = unit_path();
    if fs::symlink_metadata(&unit).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return false;
    }
    let Ok(exe) = current_exe() else { return false };
    let Ok(rendered) = render_unit(app, &exe.to_string_lossy()) else { return false };
    let Some(existing) = read_unit_capped(&unit) else { return false };
    // No healing needed = not rewritten at all.
    let merged = merge_unit(&existing, &rendered);
    if merged == existing {
        return false;
    }
    if write_unit(&unit, &merged).is_err() {
        return false;
    }
    let _ = systemctl(&["daemon-reload"]);
    true
}

/// `is-enabled` state; `None` when systemctl cannot answer.
fn unit_enabled_state() -> Option<String> {
    match systemctl(&["is-enabled", UNIT_NAME]) {
        Some((_, out)) if !out.trim().is_empty() => {
            Some(out.lines().next().unwrap_or("").trim().to_string())
        }
        _ => None,
    }
}

/// Best-effort bring-up (module docs); never fails the caller.
pub fn ensure_dashboard(app: &App) -> String {
    // A panic here must not take `nyams start` down.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ensure_inner(app)))
        .unwrap_or_else(|_| "Warning: dashboard autostart failed unexpectedly".to_string())
}

fn ensure_inner(app: &App) -> String {
    let state = flag_state(app);
    match ensure_plan(state, unit_path().exists()) {
        EnsurePlan::EnableAutostart => match enable(app) {
            Ok(msg) => msg,
            Err(e) => {
                // Enabling failed: still probe-act so a current dashboard
                // runs after this start; flag autostart for attention.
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

/// Session bring-up without changing autostart decision; disabled
/// autostart spawns detached, never starts the unit.
fn ensure_running(app: &App, state: FlagState) -> String {
    let session_note = if state == FlagState::Disabled {
        " (autostart disabled; running for this session only)"
    } else {
        ""
    };
    // Disabled autostart / user-`systemctl disable`d unit (flag still
    // true) stays disabled: no heal-rewrite, no start/restart into a bind
    // fight — detached for this session, stale detached still restarted.
    // `autostart enable` re-enables.
    let unit_disabled = state == FlagState::Enabled
        && unit_is_ours(app)
        && have_systemctl()
        && unit_enabled_state().as_deref() == Some("disabled");
    let mode = if state == FlagState::Enabled && unit_is_ours(app) && have_systemctl() && !unit_disabled {
        // Heal stale unit (e.g. 64M cap OOM-killing dashboard) and restart
        // ONLY if active: restarting inactive resurrects it against a
        // detached current dashboard (bind fight/crash loop).
        if refresh_unit_if_stale(app) && unit_active() {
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

fn unit_install_dir(unit: &std::path::Path) -> Option<PathBuf> {
    let text = read_unit_capped(unit)?;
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

/// Unit belongs to this install (pins it, or unpinned legacy)? Unit name
/// is a per-user singleton: never start/restart another install's unit;
/// manage detached instead. No unit = not ours.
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

/// /proc match for *this* install's dashboard: nyams binary with
/// `dashboard` as argv[1] (or bare `nyams` foreground; `logs dashboard`
/// is not one) and NYAMS_INSTALL_DIR naming this install — or unset
/// while this is the default install. Another install never matches.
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
        // Bare `nyams` serves foreground: stale bare process restartable too.
        let bare = vec!["/usr/bin/nyams".to_string()];
        assert!(dashboard_process_matches(&bare, Some("/srv/nyams-a"), install, false, 8765));
        let logs = vec!["nyams".to_string(), "logs".to_string(), "dashboard".to_string()];
        assert!(!dashboard_process_matches(&logs, Some("/srv/nyams-a"), install, false, 8765));
    }

    /// Canned /healthz; `None` = pre-handshake (stale-after-upgrade) shape.
    fn healthz_fixture(version: Option<&str>) -> String {
        let header = version
            .map(|v| format!("{}: {v}\r\n{}: 127.0.0.1:8765\r\n",
                nyams_dashboard::VERSION_HEADER, nyams_dashboard::BIND_HEADER))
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
            classify_healthz(&healthz_fixture(Some(current)), current, "127.0.0.1", 8765),
            DashboardProbe::Current
        );
        assert_eq!(
            classify_healthz(&healthz_fixture(Some("0.2.4")), current, "127.0.0.1", 8765),
            DashboardProbe::Stale { reported: Some("0.2.4".to_string()) }
        );
        // No header: stale; first upgrade with handshake must restart it.
        assert_eq!(
            classify_healthz(&healthz_fixture(None), current, "127.0.0.1", 8765),
            DashboardProbe::Stale { reported: None }
        );
        let lower = healthz_fixture(Some(current))
            .replace(nyams_dashboard::VERSION_HEADER, "x-nyams-version");
        assert_eq!(classify_healthz(&lower, current, "127.0.0.1", 8765), DashboardProbe::Current);
        // A version-shaped lie with terminal escapes is never
        // echoed back: sanitised to unknown, still stale.
        assert_eq!(
            classify_healthz(&healthz_fixture(Some("0.2.4\u{1b}[31m")), current, "127.0.0.1", 8765),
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
                classify_healthz(resp, current, "127.0.0.1", 8765),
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
        for mode in [Systemd, Detached] {
            assert_eq!(probe_action(&DashboardProbe::Current, mode, true, true), AlreadyCurrent);
            assert_eq!(probe_action(&DashboardProbe::Current, mode, false, false), AlreadyCurrent);
        }
        assert_eq!(probe_action(&stale, Systemd, true, true), RestartUnit);
        assert_eq!(probe_action(&stale, Systemd, true, false), RestartUnit);
        // Stale detached/foreground process of ours, unit inactive:
        // kill it first or the unit bind-fails against it.
        assert_eq!(probe_action(&stale, Systemd, false, true), KillThenRestartUnit);
        assert_eq!(probe_action(&stale, Systemd, false, false), WarnStaleNotOurs);
        assert_eq!(probe_action(&stale, Detached, false, false), WarnStaleNotOurs);
        assert_eq!(probe_action(&stale, Detached, false, true), KillThenSpawnDetached);
        // Hung active unit (unresponsive old process): restart,
        // never the no-op `start`.
        assert_eq!(probe_action(&silent, Systemd, true, true), RestartUnit);
        assert_eq!(probe_action(&silent, Systemd, false, true), KillThenRestartUnit);
        assert_eq!(probe_action(&silent, Detached, false, true), KillThenSpawnDetached);
        assert_eq!(probe_action(&silent, Systemd, false, false), StartUnit);
        assert_eq!(probe_action(&silent, Detached, false, false), SpawnDetached);
    }

    /// One-shot fake dashboard; `None` = accepts, never answers (hung).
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
        let port = fake_dashboard(Some(healthz_fixture(None)));
        assert_eq!(
            dashboard_probe_host("127.0.0.1", port),
            DashboardProbe::Stale { reported: None }
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let resp = healthz_fixture(Some(CURRENT_VERSION))
            .replace("127.0.0.1:8765", &format!("127.0.0.1:{port}"));
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        assert_eq!(dashboard_probe_host("127.0.0.1", port), DashboardProbe::Current);
        assert_eq!(
            classify_healthz(&healthz_fixture(Some(CURRENT_VERSION)), CURRENT_VERSION, "0.0.0.0", 8765),
            DashboardProbe::WrongBind { reported: "127.0.0.1:8765".to_string() }
        );
        let port = fake_dashboard(None);
        assert_eq!(dashboard_probe_host("127.0.0.1", port), DashboardProbe::NotAnswering);
        let port = fake_dashboard(Some(healthz_fixture(None)));
        std::thread::sleep(Duration::from_millis(50));
        let _ = dashboard_probe_host("127.0.0.1", port); // drain the one-shot fake
        assert_eq!(dashboard_probe_host("127.0.0.1", port), DashboardProbe::NotAnswering);
    }

    #[test]
    fn ensure_plan_first_start_enables_explicit_false_does_not() {
        assert_eq!(ensure_plan(FlagState::Unset, false), EnsurePlan::EnableAutostart);
        assert_eq!(ensure_plan(FlagState::Unset, true), EnsurePlan::EnableAutostart);
        assert_eq!(ensure_plan(FlagState::Enabled, false), EnsurePlan::EnableAutostart);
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
        assert!(unit.contains("MemoryHigh=infinity"), "{unit}");
        assert!(unit.contains("MemoryMax=infinity"), "{unit}");
        assert!(unit.contains("KillMode=process"), "{unit}");
        assert!(!unit.contains("MemoryMax=64M"), "{unit}");
        // Rendered unit shadows packaged unit: must not downgrade it.
        for want in ["NoNewPrivileges=false", "PrivateTmp=false", "ProtectSystem=false", "OOMPolicy=continue", "TasksMax=infinity"] {
            assert!(unit.contains(want), "missing {want}: {unit}");
        }
    }

    #[test]
    fn merge_unit_heals_stale_fields_and_preserves_customisations() {
        let rendered = "[Unit]\nDescription=NYAMS dashboard\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n[Service]\nType=simple\nExecStart=/usr/bin/nyams dashboard --no-browser\nEnvironment=NYAMS_INSTALL_DIR=/home/u/.config/nyams\nRestart=on-failure\nRestartSec=2\nNoNewPrivileges=false\nPrivateTmp=false\nProtectSystem=false\nKillMode=process\nOOMPolicy=continue\nMemoryHigh=infinity\nMemoryMax=infinity\nTasksMax=infinity\n\n[Install]\nWantedBy=default.target\n";
        // Proxy env/Nice/After preserved; finite caps forced infinity.
        let existing = "[Unit]\nDescription=NYAMS dashboard\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=/opt/old/nyams dashboard --no-browser\nEnvironment=http_proxy=http://127.0.0.1:7897\nEnvironment=no_proxy=127.0.0.1,localhost\nEnvironment=NYAMS_INSTALL_DIR=/old/install\nNice=5\nRestart=on-failure\nKillMode=control-group\nPrivateTmp=true\nProtectSystem=full\nNoNewPrivileges=true\nOOMPolicy=stop\nTasksMax=512\nMemorySwapMax=50%\nMemoryHigh=32M\nMemoryMax=50%\n\n[Install]\nWantedBy=default.target\n";
        let merged = merge_unit(existing, rendered);
        for want in [
            "After=network-online.target",
            "Environment=http_proxy=http://127.0.0.1:7897",
            "Environment=no_proxy=127.0.0.1,localhost",
            "Nice=5",
        ] {
            assert!(merged.contains(want), "lost {want}:\n{merged}");
        }
        for want in [
            "ExecStart=/usr/bin/nyams dashboard --no-browser",
            "Environment=NYAMS_INSTALL_DIR=/home/u/.config/nyams",
            "MemoryHigh=infinity",
            "PrivateTmp=false",
            "ProtectSystem=false",
            "OOMPolicy=continue",
            "MemoryMax=infinity",
            "KillMode=process",
            "NoNewPrivileges=false",
            "TasksMax=infinity",
        ] {
            assert!(merged.contains(want), "not healed {want}:\n{merged}");
        }
        assert!(!merged.contains("/opt/old/nyams"), "{merged}");
        assert!(!merged.contains("/old/install"), "{merged}");
        assert!(!merged.contains("control-group"), "{merged}");
        assert!(!merged.contains("MemorySwapMax"), "{merged}");
        // Idempotent: merging the healed unit changes nothing, so
        // refresh_unit_if_stale will not rewrite it every start.
        assert_eq!(merge_unit(&merged, rendered), merged);
        assert_eq!(merge_unit(rendered, rendered), rendered);
        // Finite MemoryMax forced infinity; infinity kept.
        let stale = existing.replace("MemoryMax=50%", "MemoryMax=64M");
        assert!(merge_unit(&stale, rendered).contains("MemoryMax=infinity"));
        let inf = existing.replace("MemoryMax=50%", "MemoryMax=infinity");
        assert!(merge_unit(&inf, rendered).contains("MemoryMax=infinity"));
    }

    #[test]
    fn dashboard_log_rotates_and_mode_is_tightened() {
        let dir = std::env::temp_dir().join(format!("nyams-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("dashboard.log");
        fs::write(&log, "x".repeat(2048)).unwrap();
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();
        let f = open_dashboard_log_capped(&dir, 1024).unwrap();
        drop(f);
        assert_eq!(fs::metadata(dir.join("dashboard.log.1")).unwrap().len(), 2048);
        assert_eq!(fs::metadata(&log).unwrap().len(), 0);
        assert_eq!(fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
        fs::write(&log, "hello").unwrap();
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();
        let f = open_dashboard_log_capped(&dir, 1024).unwrap();
        drop(f);
        assert_eq!(fs::read_to_string(&log).unwrap(), "hello");
        assert_eq!(fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
        let victim = dir.join("victim");
        fs::write(&victim, "keep").unwrap();
        fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&victim, &log).unwrap();
        assert!(open_dashboard_log_capped(&dir, 1024).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        let _ = fs::remove_dir_all(&dir);
    }
}
