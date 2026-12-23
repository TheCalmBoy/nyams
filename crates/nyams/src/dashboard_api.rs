//! Dashboard HTTP API: wires `App` into the `nyams-dashboard` server.
//!
//! The dashboard crate owns auth/sessions/CSRF/rate-limiting and serves
//! `/`, `/login`, `/logout`, `/healthz`, and `GET /api/state` (via the
//! `state_json` closure below). Everything else lands in `route` via
//! `Config::api_handler`, already authenticated and CSRF-checked:
//!
//! - `POST /api/action` `{kind, service?, enabled?, confirm?, file?}` —
//!   start/stop/restart/toggle/backup/restore/update/configure/destroy
//!   run as background jobs (`crate::jobs`), `logs` answers
//!   synchronously. `service` omitted = whole stack (where that
//!   makes sense). `destroy` requires `confirm` typed exactly as the
//!   service name, or `"nyams"` for the whole stack. `restore`
//!   `podman-migrate` (pause-process recovery) requires
//!   `confirm: "migrate"`: it stops ALL of the user's rootless
//!   containers, so it is never a bare click and the job re-probes
//!   the failure class before running; then it starts the nyams
//!   stack again. It never reboots. `restore`
//!   requires `confirm: "restore"` and `file`: a bare backup filename
//!   (no path) resolved inside `<install>/backups/` — restoring an
//!   archive from elsewhere stays a CLI operation, so the dashboard
//!   never becomes an arbitrary-path restore oracle.
//! - `GET /api/logs?service=<name>&tail=<n>` (also `/api/logs/<name>`)
//! - `POST /api/config` — delegated to `crate::configure::save_json`.
//! - `GET /configure` — the Preact SPA (same file as `/`, returned
//!   with raw `{{NONCE}}`/`{{CSRF}}` placeholders; the dashboard
//!   crate substitutes this response's fresh nonce + session CSRF
//!   into handler HTML before sending, exactly like `/`).
//! - anything else — 404 JSON (405 JSON for a known path, wrong method).
//!
//! Long actions run on a spawned thread — at most ONE mutating job
//! (action or config save) at a time; a second gets 409 naming the
//! running job instead of interleaving on the same install/.env/
//! compose. The job gate is paired with the inter-process install
//! lock (`crate::install_lock`): a CLI operation already mutating
//! this install likewise makes the action/config save 409 (naming
//! the CLI holder) instead of racing it, and vice versa. The outcome is recorded in
//! the activity ring via `jobs::record_in` (succeeded/failed);
//! domain work is delegated to `stack` / `update` / `backup_ops` /
//! `configure::save_json`, all `-> Result<String, String>`.
//!
//! Every closure/job reloads `App` from disk: a long-running dashboard
//! must never act on stale in-memory config.

use crate::install_lock::{InstallLock, LockError};
use crate::App;
use nyams_dashboard::{Config as DashboardConfig, Dashboard};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The Preact SPA, embedded. Same file the dashboard crate serves at `/`.
const INDEX_HTML: &str = include_str!("../../../ui/dist/index.html");

const JSON: &str = "application/json";
const HTML: &str = "text/html; charset=utf-8";

/// Serve the dashboard forever (until killed / bind error).
/// `port` overrides `NYAMS_DASHBOARD_PORT`; bind host is
/// `NYAMS_DASHBOARD_HOST` from config. Generates and persists the admin
/// password on first run, printing it exactly once — and only to a
/// TTY, never into the systemd journal / detached dashboard.log.
pub fn serve(app: App, port: Option<u16>, open_browser: bool) -> Result<(), String> {
    let mut app = app;
    let _ = std::fs::create_dir_all(&app.install_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&app.install_dir, std::fs::Permissions::from_mode(0o700));
    }

    // Any .env save force-migrates legacy Watchtower off.
    app.cfg.watchtower_enabled = false;
    // First-run password generation is a mutation and takes the
    // install lock like every other mutator — but waiting briefly
    // instead of failing fast: `nyams start` holds the lock while
    // it spawns/restarts this dashboard, and the dashboard must not
    // die for arriving during its own parent operation. Only the
    // generation+save is locked, never serving itself (jobs/saves
    // lock individually). An existing password needs no lock at all.
    let needs_password =
        app.cfg.admin_password.is_empty() || app.cfg.admin_password == "changeme";
    let _password_lock = if needs_password {
        Some(
            InstallLock::acquire_wait(
                &app.install_dir,
                "dashboard first-run setup",
                Duration::from_secs(120),
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    if needs_password {
        // Another process may have generated and saved a password while
        // we waited (or since App::load): adopt the on-disk one
        // instead of overwriting it with a second generated value
        // nobody was shown.
        if let Ok(on_disk) = nyams_config::Config::load(&app.env_path) {
            if !on_disk.admin_password.is_empty()
                && on_disk.admin_password != "changeme"
            {
                app.cfg.admin_password = on_disk.admin_password;
            }
        }
    }
    let generated = app
        .cfg
        .ensure_admin_password()
        .map_err(|e| format!("cannot generate admin password: {e}"))?;
    if generated {
        // Persist before serving: a password that only exists in this
        // process would silently change on the next start.
        app.cfg.save(&app.env_path).map_err(|e| {
            format!(
                "cannot save the generated admin password to {}: {e}. \
                 Set NYAMS_ADMIN_PASSWORD in that file yourself (chmod 600), \
                 then start the dashboard again.",
                app.env_path.display()
            )
        })?;
        // Print the value ONLY to a real terminal. Under the systemd
        // unit stdout is the journal and detached mode appends to
        // dashboard.log — both persistent, so "shown only now" would
        // be false and the password would sit in a log forever.
        use std::io::IsTerminal;
        if std::io::stdout().is_terminal() {
            println!(
                "Generated NYAMS admin password (saved to {}, shown only now):\n  {}",
                app.env_path.display(),
                app.cfg.admin_password
            );
        } else {
            println!(
                "Generated NYAMS admin password and saved it to {}                  (not printed here: this output goes to the journal/log;                  read NYAMS_ADMIN_PASSWORD from that file to sign in)",
                app.env_path.display()
            );
        }
    }
    // Release before serving: this guard must not live for the
    // dashboard's lifetime, or every job/save/CLI would be busy
    // forever after a first-run password generation.
    drop(_password_lock);

    let host = app.cfg.dashboard_host.trim().to_string();
    let port = port.unwrap_or(app.cfg.dashboard_port);
    let bind = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}") // bare IPv6, e.g. ::1
    } else {
        format!("{host}:{port}")
    };
    // Bind before announcing/opening a browser: busy port is a clear
    // error, never a silently randomized port — unless the busy port
    // is our own *current-version* dashboard already answering
    // /healthz (e.g. bare `nyams` started the stack, which ensured
    // the dashboard, then tried to serve it in the foreground).
    // That is success: point the user at the running dashboard
    // instead of erroring. A stale dashboard (pre-upgrade process
    // still holding the port) is not success: say so and name the
    // restart, which `nyams start` performs automatically.
    let listener = match std::net::TcpListener::bind(&bind) {
        Ok(listener) => listener,
        Err(e) => match crate::autostart::dashboard_probe_host(&host, port) {
            crate::autostart::DashboardProbe::Current => {
                println!(
                    "NYAMS dashboard: http://127.0.0.1:{port}/ (already running; \
                     sign in with your admin password)"
                );
                if open_browser {
                    let _ = std::process::Command::new("xdg-open")
                        .arg(format!("http://127.0.0.1:{port}/"))
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn();
                }
                return Ok(());
            }
            crate::autostart::DashboardProbe::Stale { reported } => {
                return Err(format!(
                    "a stale nyams dashboard ({}) is already running on \
                     {bind} and this binary is version {}; \
                     run `nyams start` to restart it automatically \
                     (or: systemctl --user restart nyams-dashboard.service)",
                    crate::autostart::stale_version_label(&reported),
                    nyams_cli::VERSION
                ));
            }
            crate::autostart::DashboardProbe::NotAnswering => {
                return Err(format!(
                    "dashboard cannot bind {bind}: {e}. Is another nyams dashboard \
                     already running? Set NYAMS_DASHBOARD_PORT / --port to use a different port."
                ));
            }
        },
    };

    let ttl_hours = app.cfg.session_ttl_hours();
    let mut cfg = DashboardConfig::new(app.cfg.admin_password.clone());
    cfg.session_ttl = Duration::from_secs(u64::from(if ttl_hours == 0 { 24 } else { ttl_hours }) * 3600);
    // Non-loopback bind (LAN opt-in): the dashboard's Host allowlist
    // needs our own authority, or every request would 403.
    if !matches!(host.as_str(), "127.0.0.1" | "::1" | "[::1]" | "localhost") {
        cfg.extra_hosts = vec![format!("{host}:{port}"), host.clone()];
    }
    cfg.state_json = Arc::new(|fresh| match App::load() {
        Ok(app) => crate::state::state_json_fresh(&app, fresh),
        Err(e) => {
            // Never cached (rebuilt per request), stamped like a
            // fresh state body so the UI's age/cached display works
            // on this path too.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            json!({
                "error": e, "configured": false, "services": [],
                "generatedAt": now, "checkedAt": now,
                "cached": false, "ageSeconds": 0.0, "cacheAgeMs": 0,
                "attention": [{"sev": "bad", "title": "Configuration could not be loaded",
                               "detail": e, "fix": "Fix ~/.config/nyams/.env"}],
                "jobs": [], "doctor": [],
            })
            .to_string()
        }
    });
    cfg.api_handler = Arc::new(route);
    // Live rotation: the dashboard re-reads the password from .env
    // (throttled poll) and hot-swaps + revokes all sessions on
    // change, so changing NYAMS_ADMIN_PASSWORD in Settings (or by
    // hand) kills the old password/sessions immediately instead of
    // at the next restart. A load failure keeps the current
    // credential (never lock out / downgrade on a corrupt .env).
    cfg.password_source = Some(Arc::new(|| {
        App::load().ok().map(|app| app.cfg.admin_password)
    }));

    let url_host = match host.as_str() {
        "0.0.0.0" | "" => "127.0.0.1".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    };
    let url = format!("http://{url_host}:{port}/");
    println!("NYAMS dashboard: {url} (sign in with your admin password)");
    if open_browser {
        // Detached: never block serving on the browser, never fail for it.
        if let Err(e) = std::process::Command::new("xdg-open")
            .arg(&url)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            eprintln!("warning: could not open browser ({e}); open {url} yourself");
        }
    }
    Dashboard::new(cfg)
        .serve_listener(listener)
        .map_err(|e| format!("dashboard server failed: {e}"))
}

type Reply = (u16, &'static str, String);

fn err(status: u16, message: impl Into<String>) -> Reply {
    (status, JSON, json!({"ok": false, "error": message.into()}).to_string())
}

/// `path` may carry a query string (`/api/logs?service=sonarr`).
fn route(method: &str, path: &str, body: &[u8]) -> Reply {
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    };
    match (method, path) {
        ("GET" | "HEAD", "/configure") => (200, HTML, INDEX_HTML.to_string()),
        ("POST", "/api/action") => action(body),
        // Settings form round-trip: GET reads, POST saves; both return
        // configure's config_json (secrets redacted there, never here).
        ("GET" | "HEAD", "/api/config") => match App::load() {
            Ok(app) => (200, JSON, crate::configure::config_json(&app)),
            Err(e) => err(500, e),
        },
        ("POST", "/api/config") => match App::load() {
            // Same single-mutator gate as action jobs: a config save
            // must not interleave with a running start/backup/destroy
            // (or another save) on the same .env/compose.
            Ok(app) => match try_acquire_job("Save configuration", &app.install_dir) {
                Ok(_guard) => match crate::configure::save_json(&app, body) {
                    Ok(config) => (200, JSON, config),
                    Err(e) => err(422, e),
                },
                Err(b) => job_busy_reply(b),
            },
            Err(e) => err(500, e),
        },
        ("GET" | "HEAD", "/api/logs") => {
            let service = query_param(query, "service").unwrap_or_default();
            logs(&service, query_param(query, "tail").as_deref())
        }
        ("GET" | "HEAD", p) if p.starts_with("/api/logs/") => {
            logs(&url_decode(&p["/api/logs/".len()..]), query_param(query, "tail").as_deref())
        }
        (_, "/configure" | "/api/action" | "/api/config" | "/api/logs") => {
            err(405, "method not allowed")
        }
        _ => err(404, "not found"),
    }
}

fn logs(service: &str, tail: Option<&str>) -> Reply {
    if service.is_empty() {
        return err(400, "missing ?service=<name>");
    }
    if service.len() > MAX_SERVICE_NAME_LEN || !nyams_podman::valid_service_name(service) {
        return err(400, format!("invalid service name {service:?}"));
    }
    let tail: u32 = tail
        .and_then(|t| t.parse().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let app = match App::load() {
        Ok(app) => app,
        Err(e) => return err(500, e),
    };
    if let Err(reply) = require_known_service(&app, service) {
        return reply;
    }
    match crate::stack::logs(&app, service, false, tail) {
        Ok(text) => {
            // Cap like the Python dashboard: last 20k chars.
            let text: String = text.chars().skip(text.chars().count().saturating_sub(20_000)).collect();
            (200, JSON, json!({"ok": true, "service": service, "output": text}).to_string())
        }
        Err(e) => err(502, format!("could not read {service} logs: {e}")),
    }
}

/// Service names are short catalog/custom identifiers; anything
/// longer is not a service, it is .env/log bloat (toggle used to
/// write arbitrary names into CUSTOM_SERVICES_DISABLED).
const MAX_SERVICE_NAME_LEN: usize = 64;

/// Built-in catalog names the action/logs APIs accept. Custom
/// services from `custom-services.yml` are added per-install.
/// `watchtower` stays listed so its legacy container can be
/// toggled off / its logs read; it is never started again.
const BUILTIN_SERVICES: &[&str] = &[
    "jellyfin", "emby", "plex", "silo", "gluetun", "sonarr", "radarr",
    "lidarr", "prowlarr", "bazarr", "qbittorrent", "sabnzbd",
    "flaresolverr", "seerr", "unpackerr", "recyclarr", "watchtower",
];

fn is_known_service(name: &str, custom: &[String]) -> bool {
    BUILTIN_SERVICES.contains(&name) || custom.iter().any(|c| c == name)
}

/// Reject a service name that is neither built-in nor a defined
/// custom service — synchronously, before any job exists (unknown
/// names used to 202 and fail later, or worse, be persisted).
fn require_known_service(app: &App, service: &str) -> Result<(), Reply> {
    if BUILTIN_SERVICES.contains(&service) {
        return Ok(());
    }
    let custom: Vec<String> = crate::custom_services::load_custom_services(&app.install_dir)
        .map(|list| list.into_iter().map(|c| c.name).collect())
        .unwrap_or_default();
    if is_known_service(service, &custom) {
        Ok(())
    } else {
        Err(err(400, format!(
            "unknown service {service:?}: not a built-in service and not defined in custom-services.yml"
        )))
    }
}

// ---- single-mutator job gate -------------------------------------
// One mutating job (action thread or config save) at a time, ever.
// Unbounded per-action threads let destroy+restore+backup+update
// interleave on the same install/.env/compose (and multiplied
// memory: each job spawns compose/reconcile child trees). A second
// mutator gets 409 naming the running job; the UI can retry.

static JOB_GATE: Mutex<Option<String>> = Mutex::new(None);

/// RAII gate token: clears the in-process gate and releases the
/// inter-process install lock on drop, including panic unwind in
/// the job thread, so a crashed job can never wedge the dashboard
/// into permanent 409s (or hold the install against the CLI).
#[derive(Debug)]
struct JobGuard {
    _install_lock: InstallLock,
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        *JOB_GATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Why a mutator was refused: a dashboard job/save is running
/// (named), or the install lock is held/failing (a CLI operation,
/// or a lock-file problem).
#[derive(Debug)]
enum JobBusy {
    Running(String),
    Lock(LockError),
}

fn job_busy_reply(b: JobBusy) -> Reply {
    match b {
        JobBusy::Running(running) => busy(&running),
        // Busy from the file lock: same 409 contract, message names
        // the external holder. A lock-file IO failure is a 500.
        JobBusy::Lock(LockError::Busy(msg)) => (
            409,
            JSON,
            json!({"ok": false, "error": msg}).to_string(),
        ),
        JobBusy::Lock(LockError::Io(msg)) => err(500, msg),
    }
}

/// `Ok(guard)` if this caller now owns the mutator slot — both the
/// in-process gate (dashboard-vs-dashboard) and the install flock
/// (dashboard-vs-CLI, see `crate::install_lock`), acquired in that
/// order and held for the whole job/save. The file lock is taken
/// here, before any thread spawns, so a CLI-held install is a
/// synchronous 409, not a 202 whose job then fails.
fn try_acquire_job(label: &str, install_dir: &std::path::Path) -> Result<JobGuard, JobBusy> {
    {
        let mut gate = JOB_GATE.lock().unwrap_or_else(|e| e.into_inner());
        match &*gate {
            Some(running) => return Err(JobBusy::Running(running.clone())),
            None => *gate = Some(label.to_string()),
        }
    }
    match InstallLock::try_acquire(install_dir, label) {
        Ok(install_lock) => Ok(JobGuard {
            _install_lock: install_lock,
        }),
        Err(e) => {
            // Never leave the gate claimed by a job that will not run.
            *JOB_GATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
            Err(JobBusy::Lock(e))
        }
    }
}

fn busy(running: &str) -> Reply {
    (
        409,
        JSON,
        json!({
            "ok": false, "running": running,
            "error": format!(
                "another operation is already running: {running}. \
                 Wait for it to finish (see Activity), then try again."
            ),
        })
        .to_string(),
    )
}

/// Strictly-typed action payload. Every field is type-checked:
/// a present-but-wrong-type field is a 400, never silently `None`.
/// (The old `.and_then(as_str)` parsing turned
/// `{"kind":"destroy","service":123,"confirm":"nyams"}` into a
/// whole-stack destroy, and `enabled:"false"` into a toggle flip.)
struct ParsedAction {
    kind: String,
    service: Option<String>,
    enabled: Option<bool>,
    confirm: Option<String>,
    file: Option<String>,
}

fn parse_action(body: &[u8]) -> Result<ParsedAction, Reply> {
    let payload: Value = serde_json::from_slice(body)
        .map_err(|e| err(400, format!("invalid JSON: {e}")))?;
    let Some(obj) = payload.as_object() else {
        return Err(err(400, "action body must be a JSON object"));
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "kind" | "service" | "enabled" | "confirm" | "file") {
            return Err(err(400, format!("unknown action field {key:?}")));
        }
    }
    let kind = match obj.get("kind") {
        Some(Value::String(k)) => k.clone(),
        Some(_) => return Err(err(400, "\"kind\" must be a string")),
        None => return Err(err(400, "missing \"kind\"")),
    };
    // Which optional fields each kind accepts. A field that does not
    // apply to the kind is rejected, not silently ignored
    // (backup/restore/configure used to swallow `service`).
    let (service_ok, enabled_ok, confirm_ok, file_ok, service_required) = match kind.as_str() {
        "start" | "stop" | "restart" | "update" | "destroy" => (true, false, kind == "destroy", false, false),
        "toggle" | "logs" => (true, kind == "toggle", false, false, true),
        "backup" | "configure" => (false, false, false, false, false),
        "restore" => (false, false, true, true, false),
        // Pause-process recovery: confirm-only, no service scope —
        // migrate stops ALL rootless containers, so a service field
        // must never make it look scoped to one service.
        "podman-migrate" => (false, false, true, false, false),
        other => return Err(err(400, format!("unknown action kind {other:?}"))),
    };
    let string_field = |name: &str, allowed: bool| -> Result<Option<String>, Reply> {
        match obj.get(name) {
            None => Ok(None),
            Some(Value::String(v)) if allowed => Ok(Some(v.clone())),
            Some(Value::String(_)) => {
                Err(err(400, format!("{name:?} does not apply to action {kind:?}")))
            }
            Some(_) => Err(err(400, format!("{name:?} must be a string"))),
        }
    };
    let service = match string_field("service", service_ok)? {
        Some(raw) => {
            let name = raw.trim();
            if name.is_empty() {
                // Empty is not "whole stack": omitting `service` is.
                return Err(err(400, "\"service\" must not be empty; omit it for the whole stack"));
            }
            if name.len() > MAX_SERVICE_NAME_LEN || !nyams_podman::valid_service_name(name) {
                return Err(err(400, format!("invalid service name {name:?}")));
            }
            Some(name.to_string())
        }
        None if service_required => {
            return Err(err(400, format!("{kind} needs a service")));
        }
        None => None,
    };
    let enabled = match obj.get("enabled") {
        None => None,
        Some(Value::Bool(b)) if enabled_ok => Some(*b),
        Some(Value::Bool(_)) => {
            return Err(err(400, format!("\"enabled\" does not apply to action {kind:?}")));
        }
        Some(_) => return Err(err(400, "\"enabled\" must be a boolean")),
    };
    Ok(ParsedAction {
        confirm: string_field("confirm", confirm_ok)?,
        file: string_field("file", file_ok)?,
        kind,
        service,
        enabled,
    })
}

fn action(body: &[u8]) -> Reply {
    let ParsedAction { kind, service, enabled, confirm, file } = match parse_action(body) {
        Ok(parsed) => parsed,
        Err(reply) => return reply,
    };
    let target = service.clone().unwrap_or_else(|| "stack".to_string());

    // Synchronous kind first (allowlist checked inside logs()).
    if kind == "logs" {
        return logs(service.as_deref().unwrap_or_default(), None);
    }
    // Load once up front: unknown service / corrupt config is a
    // synchronous error, not a 202 whose job fails later. The job
    // itself reloads App so it never acts on stale config.
    let app = match App::load() {
        Ok(app) => app,
        Err(e) => return err(500, e),
    };
    if let Some(s) = &service {
        if let Err(reply) = require_known_service(&app, s) {
            return reply;
        }
    }
    let install_dir = app.install_dir.clone();
    // Restore: typed confirmation + bare filename only, both checked
    // before any job exists. The filename is resolved inside
    // <install>/backups/ by the job; a path here is refused, never
    // silently basename'd into a different archive than typed.
    let restore_file = if kind == "restore" {
        if confirm.as_deref() != Some("restore") {
            return err(400, "Type restore to confirm restoring a backup over the current install. Media files are never deleted.");
        }
        let file = file.as_deref().unwrap_or("").trim();
        if file.is_empty()
            || file.contains('/')
            || file.contains('\\')
            || file.contains('\0')
            || file == "."
            || file == ".."
            || !file.ends_with(".tar.gz")
        {
            return err(400, format!(
                "restore needs `file` as a bare backup filename \
                 (e.g. nyams-backup-….tar.gz) from the backups folder; \
                 got {file:?}. To restore an archive stored elsewhere, \
                 use `nyams restore <path>` in a terminal."
            ));
        }
        Some(file.to_string())
    } else {
        None
    };
    if kind == "podman-migrate" && confirm.as_deref() != Some(nyams_podman::PAUSE_PROCESS_CONFIRM) {
        // Explicit typed confirmation, checked before any job
        // exists: migrate stops every rootless container the user
        // owns, so a bare click / replayed request must not run it.
        // The job additionally re-probes the pause-process failure
        // class before running anything (stack::podman_migrate_recovery).
        return (
            400,
            JSON,
            json!({
                "ok": false, "confirm": nyams_podman::PAUSE_PROCESS_CONFIRM,
                "error": format!(
                    "Type {} to confirm repairing Podman. {}",
                    nyams_podman::PAUSE_PROCESS_CONFIRM,
                    nyams_podman::PAUSE_PROCESS_RECOVERY
                ),
            })
            .to_string(),
        );
    }
    if kind == "destroy" {
        // Typed confirmation, checked before any job exists: the
        // service name, or "nyams" for the whole stack.
        let expected = service.as_deref().unwrap_or("nyams");
        if confirm.as_deref() != Some(expected) {
            return (
                400,
                JSON,
                json!({
                    "ok": false, "confirm": expected,
                    "error": format!(
                        "Type {expected} to confirm destroying {}. \
                         Media files are never deleted.",
                        if service.is_some() { "this service's stored configuration" }
                        else { "the stack configuration and container data" }
                    ),
                })
                .to_string(),
            );
        }
    }

    let label = match kind.as_str() {
        "start" => format!("Start {target}"),
        "stop" => format!("Stop {target}"),
        "restart" => format!("Restart {target}"),
        "toggle" => format!("{} {}", if enabled == Some(false) { "Disable" } else { "Enable" }, target),
        "backup" => "Back up now".to_string(),
        "restore" => format!("Restore {}", restore_file.as_deref().unwrap_or("backup")),
        "update" => format!("Update {target}"),
        "configure" => "Apply configuration".to_string(),
        "podman-migrate" => "Repair Podman (system migrate + start stack)".to_string(),
        "destroy" => format!("Destroy {target}"),
        _ => return err(400, format!("unknown action kind {kind:?}")), // parse-checked
    };

    // Single-mutator gate + install lock BEFORE spawning: a second
    // action (or a CLI operation) while one runs is 409, never a
    // parallel thread/process on the same install.
    let guard = match try_acquire_job(&label, &install_dir) {
        Ok(guard) => guard,
        Err(b) => return job_busy_reply(b),
    };

    // Background job: bounded-stack thread + activity-ring records.
    // The dashboard handler thread must never block on podman
    // (bounded conn pool); the guard moves into the job and clears
    // the gate on completion or panic.
    let job_kind = kind.clone();
    let job_service = service.clone();
    let job_label = label.clone();
    let spawned = std::thread::Builder::new()
        .name("nyams-job".to_string())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let _guard = guard;
            let label = job_label;
            let app = match App::load() {
                Ok(app) => app,
                Err(e) => {
                    crate::jobs::record_in(&install_dir, &label, "failed", &e);
                    return;
                }
            };
            // Record only the outcome: the ring is append-only, a
            // "running" row would stay "running" forever.
            let services: Vec<String> = job_service.iter().cloned().collect();
            let result = match job_kind.as_str() {
                "start" => crate::stack::start(&app, &services),
                "stop" => crate::stack::stop(&app, &services),
                "restart" => crate::stack::restart(&app, &services),
                // enabled=None means flip the current setting.
                "toggle" => toggle(&app, job_service.as_deref().unwrap_or_default(), enabled),
                "backup" => crate::backup_ops::backup(&app, None, false, false, None),
                // Bare filename (validated above) inside <install>/backups/;
                // yes=true because the typed "restore" confirmation in the
                // request is the confirmation — there is no terminal here.
                "restore" => {
                    let file = app
                        .install_dir
                        .join("backups")
                        .join(restore_file.as_deref().unwrap_or_default());
                    crate::backup_ops::restore(&app, &file, true)
                }
                "update" => crate::update::update(&app, &services),
                // Apply saved configuration: regenerate + up + reconcile
                // (stack::start does all three).
                "configure" => crate::stack::start(&app, &[]),
                // Confirmed in the request; re-probes the failure
                // class, migrates, then starts the nyams stack.
                "podman-migrate" => crate::stack::podman_migrate_recovery(&app),
                "destroy" => destroy(&app, job_service.as_deref()),
                _ => Err("unknown action".to_string()), // checked above
            };
            // update::update records its own outcome; don't double-record.
            if job_kind != "update" {
                match result {
                    Ok(summary) => {
                        crate::jobs::record_in(&app.install_dir, &label, "succeeded", &summary)
                    }
                    Err(e) => crate::jobs::record_in(&app.install_dir, &label, "failed", &e),
                }
            }
        });
    match spawned {
        Ok(_) => (
            202,
            JSON,
            json!({"ok": true, "kind": kind, "service": service, "label": label}).to_string(),
        ),
        // Spawn failure drops the closure (and guard): gate cleared.
        Err(e) => err(500, format!("could not start job thread: {e}")),
    }
}

/// Media servers share one selection (`MEDIA_SERVICE`) plus one
/// enable flag (`MEDIA_SERVER_ENABLED`) that belongs to the
/// *selected* server only. Toggling must therefore compare service
/// identity, not just the flag: disabling a non-selected server must
/// never write the flag (that disabled the running selected server),
/// and enabling a different server must remove the old one's
/// container or it zombies on, holding its port, invisible to the
/// state catalog (which only shows the selected server).
const MEDIA_SERVICES: [&str; 4] = ["jellyfin", "emby", "plex", "silo"];

#[derive(Debug, PartialEq, Eq)]
enum MediaToggle {
    /// Select + enable this server, remove every other media
    /// container, then start it (unless external).
    Enable,
    /// This server is selected: clear the enable flag, remove it.
    DisableSelected,
    /// Another server is selected: never touch the enable flag or
    /// the selected server; only remove this server's own
    /// (zombie) containers, if any.
    DisableUnselected,
}

fn media_toggle_plan(
    service: &str,
    selected: &str,
    media_enabled: bool,
    enabled: Option<bool>,
) -> MediaToggle {
    let is_selected = service == selected;
    // A bare flip enables anything that is not the selected,
    // enabled server (switching to it), and disables the selected,
    // enabled one.
    let want = enabled.unwrap_or(!(is_selected && media_enabled));
    match (want, is_selected) {
        (true, _) => MediaToggle::Enable,
        (false, true) => MediaToggle::DisableSelected,
        (false, false) => MediaToggle::DisableUnselected,
    }
}

fn other_media_services(service: &str) -> Vec<&'static str> {
    MEDIA_SERVICES
        .into_iter()
        .filter(|s| *s != service)
        .collect()
}

/// Services riding gluetun's network namespace under this config:
/// qBittorrent always (under `USE_VPN`), Prowlarr/SABnzbd only when
/// routed. Mirrors compose rendering / `stack::vpn_tenants`, but
/// keyed on the routing flags alone — a disabled or external
/// tenant's leftover local container is still stranded in the
/// netns and must be removed, even though it is not restarted.
fn vpn_tenants(config: &Value) -> Vec<&'static str> {
    let mut tenants = vec!["qbittorrent"];
    if config["USE_PROWLARR_VPN"].as_bool() == Some(true) {
        tenants.push("prowlarr");
    }
    if config["USE_SABNZBD_VPN"].as_bool() == Some(true) {
        tenants.push("sabnzbd");
    }
    tenants
}

/// Tenants to bring back (direct, no VPN) after gluetun is
/// disabled: enabled and local. Disabled/external tenants are
/// removed but not restarted.
fn tenant_restarts(config: &Value, tenants: &[&str]) -> Vec<String> {
    tenants
        .iter()
        .filter(|service| {
            let prefix = service.to_ascii_uppercase();
            config
                .get(format!("{prefix}_ENABLED").as_str())
                .and_then(Value::as_bool)
                == Some(true)
                && config
                    .get(format!("{prefix}_MODE").as_str())
                    .and_then(Value::as_str)
                    != Some("external")
        })
        .map(|service| service.to_string())
        .collect()
}

/// Removal order when disabling gluetun: tenants first, gluetun
/// last. Removing gluetun first strands its tenants in the dead
/// network namespace (still "running", downloads broken/unrouted).
fn gluetun_disable_order<'a>(tenants: &[&'a str]) -> Vec<&'a str> {
    tenants.iter().copied().chain(["gluetun"]).collect()
}

/// Stop + remove every nyams-managed container for `service`
/// (label-verified, by ID — works whether or not the regenerated
/// compose still contains the service, and clears duplicates).
/// Already-gone is success (0 removed); any list/remove failure is
/// an `Err`, never discarded: a disable that leaves the container
/// running must not report success.
fn remove_service_containers(app: &App, service: &str) -> Result<usize, String> {
    let containers = app
        .podman
        .managed_containers(service)
        .map_err(|e| format!("could not list {service} containers to remove them: {e}"))?;
    let mut removed = 0;
    let mut errors = Vec::new();
    for container in &containers {
        let target = if container.id.is_empty() {
            container.name.as_str()
        } else {
            container.id.as_str()
        };
        match app.podman.rm_force(target) {
            Ok(_) => removed += 1,
            Err(e) => errors.push(format!("{}: {e}", container.name)),
        }
    }
    if errors.is_empty() {
        Ok(removed)
    } else {
        Err(format!(
            "could not remove {service} container(s) [{}]",
            errors.join("; ")
        ))
    }
}

fn remove_services(app: &App, services: &[&str]) -> Result<usize, String> {
    let mut removed = 0;
    for service in services {
        removed += remove_service_containers(app, service)?;
    }
    Ok(removed)
}

/// Enable/disable one service: flip its `*_ENABLED` setting through
/// `configure::save_json` (validates + regenerates compose), then
/// start it or stop/remove its container. Wiring reconcile rides
/// along with `stack::start`.
///
/// Dependents are never stranded: disabling gluetun removes its
/// netns tenants first and recreates the enabled local ones
/// without VPN; switching media server removes the old media
/// container before starting the new one; disabling a
/// non-selected media server touches neither the selected server
/// nor its enable flag. Repeating a gluetun/media/disable toggle
/// that is already in the requested config state still heals
/// containers (removes zombies, recreates stranded tenants), so a
/// retry after a partial failure converges instead of reporting a
/// false "already done".
fn toggle(app: &App, service: &str, enabled: Option<bool>) -> Result<String, String> {
    if service == "watchtower" {
        // Removed, not toggleable: saving forces WATCHTOWER_ENABLED=
        // false, regenerates compose without it, and removes the
        // legacy container. Never `stack::start` it (it is no longer
        // in compose, so that would only error).
        let saved = crate::configure::save_json(
            app,
            json!({"WATCHTOWER_ENABLED": false}).to_string().as_bytes(),
        )?;
        let note = serde_json::from_str::<Value>(&saved)
            .ok()
            .and_then(|v| v["_note"].as_str().map(str::to_string))
            .unwrap_or_default();
        return Ok(format!(
            "Watchtower is removed (it held the Podman socket) and stays disabled; \
             use Update for image updates. {note}"
        )
        .trim()
        .to_string());
    }
    let config: Value = serde_json::from_str(&crate::configure::config_json(app))
        .map_err(|e| format!("cannot read current configuration: {e}"))?;
    if let Some(error) = config["error"].as_str() {
        return Err(format!("cannot read current configuration: {error}"));
    }
    match service {
        "jellyfin" | "emby" | "plex" | "silo" => toggle_media(app, service, &config, enabled),
        "gluetun" => toggle_gluetun(app, &config, enabled),
        "sonarr" | "radarr" | "lidarr" | "prowlarr" | "bazarr" | "qbittorrent" | "sabnzbd"
        | "flaresolverr" | "seerr" | "unpackerr" | "recyclarr" => {
            // Keys are <SERVICE>_ENABLED; leak-free lookup via config_json.
            let key = format!("{}_ENABLED", service.to_ascii_uppercase());
            let current = config.get(key.as_str()).and_then(Value::as_bool).ok_or_else(|| {
                format!("{service} has no enable setting in the current configuration")
            })?;
            let external = config
                .get(format!("{}_MODE", service.to_ascii_uppercase()).as_str())
                .and_then(Value::as_str)
                == Some("external");
            toggle_with_key(app, service, &key, current, enabled, external)
        }
        custom => {
            // Custom service: CUSTOM_SERVICES_DISABLED is the switch.
            let disabled: Vec<String> = config["CUSTOM_SERVICES_DISABLED"]
                .as_str()
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            let current = !disabled.iter().any(|s| s == custom);
            let want = enabled.unwrap_or(!current);
            if want != current {
                let mut next: Vec<String> =
                    disabled.into_iter().filter(|s| s != custom).collect();
                if !want {
                    next.push(custom.to_string());
                }
                next.sort();
                let body = json!({"CUSTOM_SERVICES_DISABLED": next.join(",")}).to_string();
                crate::configure::save_json(app, body.as_bytes())?;
            }
            finish_toggle(custom, want, false)
        }
    }
}

fn toggle_media(
    app: &App,
    service: &str,
    config: &Value,
    enabled: Option<bool>,
) -> Result<String, String> {
    let selected = config["MEDIA_SERVICE"].as_str().unwrap_or("jellyfin");
    let media_enabled = config["MEDIA_SERVER_ENABLED"].as_bool().unwrap_or(true);
    let external = config["MEDIA_SERVER_MODE"].as_str() == Some("external");
    match media_toggle_plan(service, selected, media_enabled, enabled) {
        MediaToggle::Enable => {
            if !(selected == service && media_enabled) {
                // Enabling a media server selects it as MEDIA_SERVICE.
                let patch = json!({"MEDIA_SERVER_ENABLED": true, "MEDIA_SERVICE": service});
                crate::configure::save_json(app, patch.to_string().as_bytes())?;
            }
            // Reload: save_json wrote a new .env; act on the new config.
            let app = App::load()?;
            // Remove the previous media container(s) BEFORE starting:
            // jellyfin/emby share port 8096, and any leftover zombie
            // holds its port invisibly. Failure aborts the start —
            // config already switched, retrying the toggle heals.
            let removed = remove_services(&app, &other_media_services(service)).map_err(|e| {
                format!(
                    "{service} is now the selected media server, but the previous media \
                     container could not be removed, so {service} was not started (the old \
                     container may still hold its port): {e}; toggle {service} on again to retry"
                )
            })?;
            let removed_note = if removed > 0 {
                format!("Removed {removed} previous media container(s). ")
            } else {
                String::new()
            };
            if external {
                return Ok(format!(
                    "{removed_note}{service} selected as the external media server; \
                     no local container to start"
                ));
            }
            let output = crate::stack::start(&app, &[service.to_string()])
                .map_err(|e| format!("{removed_note}starting {service} failed: {e}"))?;
            Ok(format!("{removed_note}{output}"))
        }
        MediaToggle::DisableSelected => {
            if media_enabled {
                let patch = json!({"MEDIA_SERVER_ENABLED": false});
                crate::configure::save_json(app, patch.to_string().as_bytes())?;
            }
            let app = App::load()?;
            let removed = remove_service_containers(&app, service).map_err(|e| {
                format!(
                    "{service} is disabled in config, but its container could not be \
                     removed and may still be running: {e}; toggle {service} off again to retry"
                )
            })?;
            Ok(format!("{service} disabled; removed {removed} container(s)"))
        }
        MediaToggle::DisableUnselected => {
            // Never save MEDIA_SERVER_ENABLED here: the flag belongs
            // to `selected`, and writing it disabled the running
            // selected server. Only this service's own zombie
            // containers are removed.
            let removed = remove_service_containers(app, service).map_err(|e| {
                format!(
                    "{service} is not the selected media server ({selected} is) and was \
                     left untouched in config, but its container could not be removed: {e}"
                )
            })?;
            Ok(format!(
                "{service} is not the selected media server ({selected} is), so {selected} \
                 was left untouched; removed {removed} {service} container(s)"
            ))
        }
    }
}

fn toggle_gluetun(
    app: &App,
    config: &Value,
    enabled: Option<bool>,
) -> Result<String, String> {
    let current = config["USE_VPN"].as_bool().unwrap_or(false);
    let want = enabled.unwrap_or(!current);
    if want {
        if !current {
            let patch = json!({"USE_VPN": true});
            crate::configure::save_json(app, patch.to_string().as_bytes())?;
        }
        let app = App::load()?;
        // Naming gluetun makes stack::start expand to its netns
        // tenants and force-recreate them into the new namespace.
        // Runs even when already on, so a retry after a partial
        // failure cannot leave tenants running unrouted.
        let output = crate::stack::start(&app, &["gluetun".to_string()]).map_err(|e| {
            format!(
                "VPN is on in config, but starting gluetun and recreating its tenants \
                 in its network namespace failed: {e}; toggle VPN on again to retry"
            )
        })?;
        return Ok(format!("VPN enabled.\n{output}"));
    }
    // Disable: expand to dependents. Tenants are removed first and
    // gluetun last (see gluetun_disable_order); enabled local
    // tenants are then recreated without VPN. Runs even when
    // already off, healing tenants stranded by an earlier partial
    // disable instead of claiming "already disabled".
    let tenants = vpn_tenants(config);
    let restarts = tenant_restarts(config, &tenants);
    if current {
        let patch = json!({"USE_VPN": false});
        crate::configure::save_json(app, patch.to_string().as_bytes())?;
    }
    let app = App::load()?;
    let order = gluetun_disable_order(&tenants);
    let (tenant_order, gluetun_order) = order.split_at(order.len() - 1);
    remove_services(&app, tenant_order).map_err(|e| {
        format!(
            "VPN is off in config, but a VPN tenant container could not be removed, so \
             gluetun was left in place rather than stranding the tenant in a dead network \
             namespace: {e}; toggle VPN off again to retry"
        )
    })?;
    remove_services(&app, gluetun_order).map_err(|e| {
        format!(
            "VPN is off in config and its tenants were removed, but gluetun could not be \
             removed (it may still hold the tenants' ports, so they were not restarted): \
             {e}; toggle VPN off again to retry"
        )
    })?;
    if restarts.is_empty() {
        return Ok(
            "VPN disabled; gluetun and its tenant containers removed, \
             no enabled local tenants to restart"
                .to_string(),
        );
    }
    let output = crate::stack::start(&app, &restarts).map_err(|e| {
        format!(
            "VPN is off in config and gluetun was removed, but recreating {} without \
             VPN failed: {e}; toggle VPN off again to retry",
            restarts.join(", ")
        )
    })?;
    Ok(format!(
        "VPN disabled; recreated {} without VPN.\n{output}",
        restarts.join(", ")
    ))
}

fn toggle_with_key(
    app: &App,
    service: &str,
    key: &str,
    current: bool,
    enabled: Option<bool>,
    external: bool,
) -> Result<String, String> {
    let want = enabled.unwrap_or(!current);
    if want == current && want && !external {
        return Ok(format!("{service} is already enabled"));
    }
    if want != current {
        let mut patch = serde_json::Map::new();
        patch.insert(key.to_string(), json!(want));
        crate::configure::save_json(app, Value::Object(patch).to_string().as_bytes())?;
    }
    // Already-disabled still goes through finish_toggle: removing a
    // leftover container is the heal, not a false "already disabled".
    finish_toggle(service, want, external)
}

fn finish_toggle(service: &str, want: bool, external: bool) -> Result<String, String> {
    // Reload: save_json wrote a new .env; act on the new config.
    let app = App::load()?;
    if want && !external {
        return crate::stack::start(&app, &[service.to_string()]);
    }
    // Disabled, or external (no local container is ever desired):
    // remove any local container and propagate failure instead of
    // discarding it and reporting success over a running container.
    let removed = remove_service_containers(&app, service).map_err(|e| {
        format!(
            "{service} is {} in config, but its container could not be removed and may \
             still be running: {e}; toggle {service} again to retry",
            if want { "enabled (external)" } else { "disabled" }
        )
    })?;
    if want {
        Ok(format!(
            "{service} enabled (external; no local container to start); \
             removed {removed} local container(s)"
        ))
    } else {
        Ok(format!("{service} disabled; removed {removed} container(s)"))
    }
}

/// Destroy one service (disable + remove container + delete only its
/// `config/<svc>` and `data/<svc>` dirs) or the whole stack
/// (containers+volumes down, config/data dirs deleted; `.env` and
/// media are kept, so the dashboard login survives).
/// Typed confirmation is checked in `action` before this runs.
///
/// Same guards as CLI destroy, minus media deletion: ownership
/// validation, media-overlap refusal (the UI promise "media files
/// are never deleted" must hold even when MEDIA_DIRECTORY lives
/// under install/config or install/data), and verified container
/// teardown — a missing compose file or a failed service removal
/// must never become "success" with config/data deleted under a
/// running container. Every failure before the deletion step
/// deletes nothing.
fn destroy(app: &App, service: Option<&str>) -> Result<String, String> {
    match service {
        Some(service) => {
            let dirs: Vec<std::path::PathBuf> = ["config", "data"]
                .iter()
                .map(|base| app.install_dir.join(base).join(service))
                .collect();
            // Refuse before disabling anything: media overlap, or a
            // symlinked/non-directory stored-data dir we would
            // otherwise silently skip and call deleted.
            crate::destroy::ensure_media_outside_deletion(app, &dirs)?;
            for dir in &dirs {
                crate::destroy::ensure_deletable_dir(dir, "service data directory")?;
            }
            // Disable first; a toggle failure aborts with data intact
            // (its error used to be discarded here).
            toggle(app, service, Some(false)).map_err(|e| {
                format!("disabling {service} failed: {e}; its stored data was not deleted")
            })?;
            // Reload config from THIS install's .env (toggle saved
            // it), never App::load()'s env-resolved install.
            let app = reload_same_install(app).map_err(|e| {
                format!(
                    "{service} was disabled, but reloading its configuration \
                     failed: {e}; its stored data was not deleted"
                )
            })?;
            // Proof, not a discarded compose-rm result: no managed
            // container for the service may remain (a survivor is
            // removed by verified ID; still-present/unverifiable
            // refuses the deletion).
            let note = crate::destroy::ensure_service_container_gone(&app, service)?;
            let mut removed = Vec::new();
            for dir in &dirs {
                if crate::destroy::delete_dir_validated(dir, "service data directory")? {
                    removed.push(dir.display().to_string());
                }
            }
            let mut out = format!(
                "{service} destroyed; deleted {}",
                if removed.is_empty() {
                    "no stored data".to_string()
                } else {
                    removed.join(", ")
                }
            );
            if !note.is_empty() {
                out.push_str(&format!("\n{note}"));
            }
            Ok(out)
        }
        None => {
            // Same ownership guard as CLI destroy: never destroy
            // containers for an install dir that does not look like
            // a nyams install.
            crate::destroy::validate(app, false)?;
            let dirs: Vec<std::path::PathBuf> = ["config", "data"]
                .iter()
                .map(|base| app.install_dir.join(base))
                .collect();
            crate::destroy::ensure_media_outside_deletion(app, &dirs)?;
            for dir in &dirs {
                crate::destroy::ensure_deletable_dir(dir, "stack data directory")?;
            }
            // A directory named podman-compose.yml would survive the
            // remove_file below and strand a broken install; refuse
            // up front instead of discarding that failure.
            let compose = app.compose_path();
            if let Ok(md) = std::fs::symlink_metadata(&compose) {
                if md.is_dir() {
                    return Err(format!(
                        "refusing dashboard destroy: {} is a directory, not a \
                         compose file; move it aside manually first. Nothing \
                         was deleted.",
                        compose.display()
                    ));
                }
            }
            // Verified teardown: missing compose + containers still
            // running (or podman unverifiable) refuses here, with
            // config/data untouched.
            let summary = crate::destroy::verified_destroy_containers(app).map_err(|e| {
                format!("{e}\ndashboard destroy aborted; config/data were not deleted")
            })?;
            for dir in &dirs {
                crate::destroy::delete_dir_validated(dir, "stack data directory")?;
            }
            match std::fs::remove_file(&compose) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "containers and stack data deleted, but removing {} \
                         failed: {e}; delete it manually",
                        compose.display()
                    ));
                }
            }
            Ok(format!(
                "{summary}\nStack configuration and container data deleted; media and .env kept."
            ))
        }
    }
}

/// Reload `app`'s config from its own `.env`, keeping the same
/// install dir and podman client. `App::load()` resolves the
/// install from the process environment and could silently switch
/// installs mid-operation.
fn reload_same_install(app: &App) -> Result<App, String> {
    let cfg = nyams_config::Config::load(&app.env_path).map_err(|e| e.to_string())?;
    Ok(App {
        cfg,
        install_dir: app.install_dir.clone(),
        env_path: app.env_path.clone(),
        podman: app.podman.clone(),
    })
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (url_decode(k) == name).then(|| url_decode(v))
    })
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(body: &str) -> u16 {
        match parse_action(body.as_bytes()) {
            Ok(_) => 200,
            Err((code, _, _)) => code,
        }
    }

    #[test]
    fn malformed_service_is_never_the_whole_stack() {
        // The audit repro: every non-string service must 400, for
        // destroy above all — never degrade to None = whole stack.
        for body in [
            r#"{"kind":"destroy","service":123,"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":true,"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":{},"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":null,"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":"","confirm":"nyams"}"#,
            r#"{"kind":"start","service":123}"#,
            r#"{"kind":"stop","service":["sonarr"]}"#,
            r#"{"kind":"update","service":1.5}"#,
            // enabled as string used to flip instead of setting.
            r#"{"kind":"toggle","service":"sonarr","enabled":"false"}"#,
            r#"{"kind":"toggle","service":"sonarr","enabled":0}"#,
            // confirm/file type confusion.
            r#"{"kind":"destroy","service":"sonarr","confirm":123}"#,
            r#"{"kind":"restore","confirm":"restore","file":123}"#,
            // Fields that do not apply are rejected, not ignored.
            r#"{"kind":"backup","service":"sonarr"}"#,
            r#"{"kind":"configure","service":"sonarr"}"#,
            r#"{"kind":"restore","service":"sonarr","confirm":"restore","file":"x.tar.gz"}"#,
            r#"{"kind":"start","enabled":true}"#,
            r#"{"kind":"start","confirm":"nyams"}"#,
            // podman-migrate is unscoped (stops ALL rootless
            // containers): service/enabled/file must not dress it
            // up as a per-service action.
            r#"{"kind":"podman-migrate","service":"sonarr","confirm":"migrate"}"#,
            r#"{"kind":"podman-migrate","enabled":true,"confirm":"migrate"}"#,
            r#"{"kind":"podman-migrate","file":"x.tar.gz","confirm":"migrate"}"#,
            r#"{"kind":"podman-migrate","confirm":123}"#,
            r#"{"kind":"start","bogus":1}"#,
            // Missing/typed kind, non-object bodies, required service.
            r#"{"service":"sonarr"}"#,
            r#"{"kind":123}"#,
            r#"["start"]"#,
            r#""start""#,
            r#"{"kind":"toggle"}"#,
            r#"{"kind":"logs"}"#,
            r#"{"kind":"explode"}"#,
            "not json",
        ] {
            assert_eq!(status(body), 400, "{body}");
        }
        // Overlong service name: capped before it can bloat .env.
        let long = format!(r#"{{"kind":"toggle","service":"{}"}}"#, "a".repeat(65));
        assert_eq!(status(&long), 400);
    }

    #[test]
    fn well_formed_actions_still_parse() {
        let whole = parse_action(br#"{"kind":"destroy","confirm":"nyams"}"#).unwrap();
        assert_eq!(whole.service, None, "omitted service = whole stack, explicitly");
        let one = parse_action(
            br#"{"kind":"toggle","service":"sonarr","enabled":false}"#,
        )
        .unwrap();
        assert_eq!(one.service.as_deref(), Some("sonarr"));
        assert_eq!(one.enabled, Some(false));
        assert!(parse_action(br#"{"kind":"backup"}"#).is_ok());
        assert!(parse_action(
            br#"{"kind":"restore","confirm":"restore","file":"nyams-backup-1.tar.gz"}"#
        )
        .is_ok());
        // podman-migrate parses only in its confirm-only shape; the
        // confirm *value* is enforced in action() before any job.
        let migrate = parse_action(br#"{"kind":"podman-migrate","confirm":"migrate"}"#).unwrap();
        assert_eq!(migrate.service, None);
        assert_eq!(migrate.confirm.as_deref(), Some(nyams_podman::PAUSE_PROCESS_CONFIRM));
    }

    #[test]
    fn known_service_allowlist() {
        assert!(is_known_service("sonarr", &[]));
        assert!(is_known_service("watchtower", &[]));
        assert!(!is_known_service("not-a-service", &[]));
        assert!(is_known_service("mine", &["mine".to_string()]));
        assert!(!is_known_service("yours", &["mine".to_string()]));
    }

    #[test]
    fn job_gate_is_exclusive_and_clears_on_drop_and_panic() {
        // Unique install dir: the gate is process-global and the
        // file lock is real, so this test owns both for its run.
        let dir = std::env::temp_dir().join(format!(
            "nyams-job-gate-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let guard = try_acquire_job("Destroy stack", &dir).unwrap();
        match try_acquire_job("Back up now", &dir) {
            Err(JobBusy::Running(running)) => assert_eq!(running, "Destroy stack"),
            other => panic!("expected Running, got {other:?}"),
        }
        assert_eq!(busy("Destroy stack").0, 409);
        drop(guard);
        // Panic inside the job thread must not wedge the gate or
        // keep the install lock held against the CLI.
        let guard = try_acquire_job("Update stack", &dir).unwrap();
        let _ = std::thread::spawn(move || {
            let _guard = guard;
            panic!("job blew up");
        })
        .join();
        drop(try_acquire_job("Start stack", &dir).unwrap());

        // A CLI operation holding the install lock (simulated by a
        // direct flock — per-open-description, so this conflicts
        // exactly as another process would) makes a dashboard job
        // a synchronous 409 naming the holder, and the refusal
        // leaves the in-process gate unclaimed.
        let cli = InstallLock::try_acquire(&dir, "nyams update").unwrap();
        match try_acquire_job("Start stack", &dir) {
            Err(b) => {
                let (status, _, body) = job_busy_reply(b);
                assert_eq!(status, 409);
                assert!(body.contains("nyams update"), "{body}");
            }
            Ok(_) => panic!("job acquired while CLI held the install lock"),
        }
        drop(cli);
        assert!(try_acquire_job("Start stack", &dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn media_toggle_compares_service_identity() {
        use MediaToggle::*;
        // Audit repro: MEDIA_SERVICE=jellyfin (enabled), disabling
        // plex must not write MEDIA_SERVER_ENABLED — that flag is
        // jellyfin's, and writing it disabled the running server.
        assert_eq!(
            media_toggle_plan("plex", "jellyfin", true, Some(false)),
            DisableUnselected
        );
        // Same when the selected server is disabled: still not
        // plex's flag to write.
        assert_eq!(
            media_toggle_plan("plex", "jellyfin", false, Some(false)),
            DisableUnselected
        );
        // Disabling the selected server is the real disable.
        assert_eq!(
            media_toggle_plan("jellyfin", "jellyfin", true, Some(false)),
            DisableSelected
        );
        assert_eq!(
            media_toggle_plan("jellyfin", "jellyfin", false, Some(false)),
            DisableSelected
        );
        // Enabling any server selects it (switch), selected or not.
        assert_eq!(
            media_toggle_plan("plex", "jellyfin", true, Some(true)),
            Enable
        );
        assert_eq!(
            media_toggle_plan("jellyfin", "jellyfin", false, Some(true)),
            Enable
        );
        // Bare flips: selected+enabled turns off; everything else
        // turns on (switching selection where needed).
        assert_eq!(media_toggle_plan("jellyfin", "jellyfin", true, None), DisableSelected);
        assert_eq!(media_toggle_plan("jellyfin", "jellyfin", false, None), Enable);
        assert_eq!(media_toggle_plan("plex", "jellyfin", true, None), Enable);
        assert_eq!(media_toggle_plan("plex", "jellyfin", false, None), Enable);
    }

    #[test]
    fn media_switch_removes_every_other_media_container() {
        // The zombie set: enabling one server removes all others,
        // including a same-port predecessor (jellyfin/emby: 8096).
        assert_eq!(other_media_services("emby"), vec!["jellyfin", "plex", "silo"]);
        assert_eq!(other_media_services("jellyfin"), vec!["emby", "plex", "silo"]);
        for service in MEDIA_SERVICES {
            assert!(!other_media_services(service).contains(&service));
            assert_eq!(other_media_services(service).len(), MEDIA_SERVICES.len() - 1);
        }
    }

    #[test]
    fn gluetun_disable_expands_to_tenants_first() {
        // qBittorrent always rides gluetun; prowlarr/sabnzbd only
        // when routed.
        let plain = json!({"USE_PROWLARR_VPN": false, "USE_SABNZBD_VPN": false});
        assert_eq!(vpn_tenants(&plain), vec!["qbittorrent"]);
        let routed = json!({"USE_PROWLARR_VPN": true, "USE_SABNZBD_VPN": true});
        assert_eq!(vpn_tenants(&routed), vec!["qbittorrent", "prowlarr", "sabnzbd"]);
        let prowlarr_only = json!({"USE_PROWLARR_VPN": true});
        assert_eq!(vpn_tenants(&prowlarr_only), vec!["qbittorrent", "prowlarr"]);
        // Tenants are removed before gluetun, never stranded in
        // its dead network namespace.
        assert_eq!(
            gluetun_disable_order(&vpn_tenants(&routed)),
            vec!["qbittorrent", "prowlarr", "sabnzbd", "gluetun"]
        );
        assert_eq!(
            gluetun_disable_order(&vpn_tenants(&plain)),
            vec!["qbittorrent", "gluetun"]
        );
    }

    #[test]
    fn gluetun_disable_restarts_only_enabled_local_tenants() {
        let config = json!({
            "USE_PROWLARR_VPN": true,
            "USE_SABNZBD_VPN": true,
            "QBITTORRENT_ENABLED": true,
            "QBITTORRENT_MODE": "local",
            "PROWLARR_ENABLED": true,
            "PROWLARR_MODE": "external",
            "SABNZBD_ENABLED": false,
            "SABNZBD_MODE": "local",
        });
        // External prowlarr and disabled sabnzbd containers are
        // removed with the tenants but never restarted locally.
        assert_eq!(
            tenant_restarts(&config, &vpn_tenants(&config)),
            vec!["qbittorrent".to_string()]
        );
        let all_local = json!({
            "USE_PROWLARR_VPN": true,
            "USE_SABNZBD_VPN": true,
            "QBITTORRENT_ENABLED": true,
            "PROWLARR_ENABLED": true,
            "SABNZBD_ENABLED": true,
        });
        assert_eq!(
            tenant_restarts(&all_local, &vpn_tenants(&all_local)),
            vec![
                "qbittorrent".to_string(),
                "prowlarr".to_string(),
                "sabnzbd".to_string()
            ]
        );
        // Nothing enabled: gluetun disable restarts nothing.
        let none = json!({"QBITTORRENT_ENABLED": false});
        assert!(tenant_restarts(&none, &vpn_tenants(&none)).is_empty());
    }

    fn destroy_test_app(
        tag: &str,
        media_rel: &str,
        ps_json: Option<&str>,
    ) -> (App, std::path::PathBuf) {
        let root = std::env::temp_dir()
            .join(format!("nyams-dash-destroy-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let install = root.join("nyams");
        std::fs::create_dir_all(install.join("config/sonarr")).unwrap();
        std::fs::create_dir_all(install.join("data/sonarr")).unwrap();
        std::fs::write(install.join("config/sonarr/keep"), "x").unwrap();
        std::fs::write(install.join(".env"), "PUID=1000\n").unwrap();
        let media = if media_rel.is_empty() {
            root.join("media")
        } else {
            install.join(media_rel)
        };
        std::fs::create_dir_all(&media).unwrap();
        std::fs::write(media.join("movie.mkv"), "x").unwrap();
        let mut cfg =
            nyams_config::Config::defaults(&nyams_config::DefaultsCtx::detect());
        cfg.media_directory = media;
        cfg.install_directory = install.clone();
        let mut app = App {
            env_path: install.join(".env"),
            podman: nyams_podman::Podman::for_install(install.clone())
                .with_binary("/nonexistent/podman-nyams-test"),
            cfg,
            install_dir: install,
        };
        if let Some(json) = ps_json {
            // Substitute this install's project/install-id into the
            // canned ps output; legacy-project ps is empty.
            let json = json
                .replace("@PROJECT@", app.podman.project_name())
                .replace(
                    "@INSTALL_ID@",
                    &nyams_podman::install_id_for(&app.install_dir),
                );
            std::fs::write(root.join("ps.json"), json).unwrap();
            let script = root.join("podman");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\ncase \"$*\" in\n*'project=nyams '*) echo '[]' ;;\nps*) cat '{}' ;;\nesac\n",
                    root.join("ps.json").display()
                ),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            app.podman = nyams_podman::Podman::for_install(app.install_dir.clone())
                .with_binary(script);
        }
        (app, root)
    }

    const RUNNING_SONARR: &str = r#"[{"Id":"c1","Names":["/sonarr"],"State":"running","Status":"Up","Labels":{"io.podman.compose.project":"@PROJECT@","io.podman.compose.service":"sonarr","nyams.install-id":"@INSTALL_ID@"}}]"#;

    #[test]
    fn dashboard_destroy_missing_compose_running_container_deletes_nothing() {
        // S1-2 repro: `rm podman-compose.yml`, dashboard Destroy,
        // containers still up — config/data must survive.
        let (app, root) = destroy_test_app("missing-compose", "", Some(RUNNING_SONARR));
        assert!(!app.compose_path().exists());
        let err = destroy(&app, None).unwrap_err();
        assert!(err.contains("still present"), "{err}");
        assert!(app.install_dir.join("config/sonarr/keep").exists());
        assert!(app.install_dir.join("data/sonarr").exists());
        assert!(root.join("media/movie.mkv").exists());
    }

    #[test]
    fn dashboard_destroy_verified_gone_deletes_config_data_keeps_env_media() {
        let (app, root) = destroy_test_app("verified-gone", "", Some("[]"));
        let out = destroy(&app, None).unwrap();
        assert!(out.contains("media and .env kept"), "{out}");
        assert!(!app.install_dir.join("config").exists());
        assert!(!app.install_dir.join("data").exists());
        assert!(app.install_dir.join(".env").exists());
        assert!(root.join("media/movie.mkv").exists());
    }

    #[test]
    fn dashboard_destroy_media_under_config_or_data_refused() {
        // The UI promises media is never deleted; media under
        // install/config (whole) or config/<svc> (per-service)
        // must refuse before anything is touched.
        let (app, _root) = destroy_test_app("media-config", "config/media", None);
        let err = destroy(&app, None).unwrap_err();
        assert!(err.contains("media"), "{err}");
        assert!(app.install_dir.join("config/media/movie.mkv").exists());
        assert!(app.install_dir.join("config/sonarr/keep").exists());

        let (app, _root) =
            destroy_test_app("media-service", "config/sonarr/media", None);
        let err = destroy(&app, Some("sonarr")).unwrap_err();
        assert!(err.contains("media"), "{err}");
        assert!(app.install_dir.join("config/sonarr/media/movie.mkv").exists());
        assert!(app.install_dir.join("data/sonarr").exists());
    }
}
