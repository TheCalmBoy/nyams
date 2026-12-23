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
//! compose. The outcome is recorded in
//! the activity ring via `jobs::record_in` (succeeded/failed);
//! domain work is delegated to `stack` / `update` / `backup_ops` /
//! `configure::save_json`, all `-> Result<String, String>`.
//!
//! Every closure/job reloads `App` from disk: a long-running dashboard
//! must never act on stale in-memory config.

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
    cfg.state_json = Arc::new(|| match App::load() {
        Ok(app) => crate::state::state_json(&app),
        Err(e) => json!({
            "error": e, "configured": false, "services": [],
            "attention": [{"sev": "bad", "title": "Configuration could not be loaded",
                           "detail": e, "fix": "Fix ~/.config/nyams/.env"}],
            "jobs": [], "doctor": [],
        })
        .to_string(),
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
            Ok(app) => match try_acquire_job("Save configuration") {
                Ok(_guard) => match crate::configure::save_json(&app, body) {
                    Ok(config) => (200, JSON, config),
                    Err(e) => err(422, e),
                },
                Err(running) => busy(&running),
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

/// RAII gate token: clears the gate on drop, including panic unwind
/// in the job thread, so a crashed job can never wedge the dashboard
/// into permanent 409s.
#[derive(Debug)]
struct JobGuard;

impl Drop for JobGuard {
    fn drop(&mut self) {
        *JOB_GATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// `Ok(guard)` if this caller now owns the mutator slot;
/// `Err(running_label)` if another job/save is in flight.
fn try_acquire_job(label: &str) -> Result<JobGuard, String> {
    let mut gate = JOB_GATE.lock().unwrap_or_else(|e| e.into_inner());
    match &*gate {
        Some(running) => Err(running.clone()),
        None => {
            *gate = Some(label.to_string());
            Ok(JobGuard)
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
        "destroy" => format!("Destroy {target}"),
        _ => return err(400, format!("unknown action kind {kind:?}")), // parse-checked
    };

    // Single-mutator gate BEFORE spawning: a second action while one
    // runs is 409, never a parallel thread on the same install.
    let guard = match try_acquire_job(&label) {
        Ok(guard) => guard,
        Err(running) => return busy(&running),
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

/// Enable/disable one service: flip its `*_ENABLED` setting through
/// `configure::save_json` (validates + regenerates compose), then
/// start it or stop/remove its container. Wiring reconcile rides
/// along with `stack::start`.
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
    let (key, current) = match service {
        "jellyfin" | "emby" | "plex" | "silo" => (
            "MEDIA_SERVER_ENABLED",
            config["MEDIA_SERVICE"].as_str() == Some(service)
                && config["MEDIA_SERVER_ENABLED"].as_bool().unwrap_or(true),
        ),
        "gluetun" => ("USE_VPN", config["USE_VPN"].as_bool().unwrap_or(false)),
        "sonarr" | "radarr" | "lidarr" | "prowlarr" | "bazarr" | "qbittorrent" | "sabnzbd"
        | "flaresolverr" | "seerr" | "unpackerr" | "recyclarr" => {
            // Keys are <SERVICE>_ENABLED; leak-free lookup via config_json.
            let key = format!("{}_ENABLED", service.to_ascii_uppercase());
            let current = config.get(key.as_str()).and_then(Value::as_bool).ok_or_else(|| {
                format!("{service} has no enable setting in the current configuration")
            })?;
            return toggle_with_key(app, service, &key, current, enabled);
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
            if want == current {
                return Ok(format!("{custom} is already {}", if want { "enabled" } else { "disabled" }));
            }
            let mut next: Vec<String> =
                disabled.into_iter().filter(|s| s != custom).collect();
            if !want {
                next.push(custom.to_string());
            }
            next.sort();
            let body = json!({"CUSTOM_SERVICES_DISABLED": next.join(",")}).to_string();
            crate::configure::save_json(app, body.as_bytes())?;
            return finish_toggle(custom, want);
        }
    };
    toggle_with_key(app, service, key, current, enabled)
}

fn toggle_with_key(
    app: &App,
    service: &str,
    key: &str,
    current: bool,
    enabled: Option<bool>,
) -> Result<String, String> {
    let want = enabled.unwrap_or(!current);
    if want == current && key != "MEDIA_SERVER_ENABLED" {
        return Ok(format!("{service} is already {}", if want { "enabled" } else { "disabled" }));
    }
    let mut patch = serde_json::Map::new();
    patch.insert(key.to_string(), json!(want));
    if key == "MEDIA_SERVER_ENABLED" && want {
        // Enabling a media server selects it as MEDIA_SERVICE.
        patch.insert("MEDIA_SERVICE".to_string(), json!(service));
    }
    crate::configure::save_json(app, Value::Object(patch).to_string().as_bytes())?;
    finish_toggle(service, want)
}

fn finish_toggle(service: &str, want: bool) -> Result<String, String> {
    // Reload: save_json wrote a new .env; act on the new config.
    let app = App::load()?;
    if want {
        crate::stack::start(&app, &[service.to_string()])
    } else {
        // Compose no longer contains it; stop + remove the container
        // best-effort (already-gone is success).
        let _ = app.podman.compose_remove_service(service);
        Ok(format!("{service} disabled"))
    }
}

/// Destroy one service (disable + remove container + delete only its
/// `config/<svc>` and `data/<svc>` dirs) or the whole stack
/// (containers+volumes down, config/data dirs deleted; `.env` and
/// media are kept, so the dashboard login survives).
/// Typed confirmation is checked in `action` before this runs.
fn destroy(app: &App, service: Option<&str>) -> Result<String, String> {
    match service {
        Some(service) => {
            let _ = toggle(app, service, Some(false));
            let app = App::load()?;
            let _ = app.podman.compose_remove_service(service);
            let mut removed = Vec::new();
            for base in ["config", "data"] {
                let dir = app.install_dir.join(base).join(service);
                // Containment: service is name-validated, but never
                // follow a symlinked dir out of the install tree.
                if dir.is_dir() && !dir.is_symlink() {
                    std::fs::remove_dir_all(&dir)
                        .map_err(|e| format!("cannot delete {}: {e}", dir.display()))?;
                    removed.push(dir.display().to_string());
                }
            }
            Ok(format!(
                "{service} destroyed; deleted {}",
                if removed.is_empty() { "no stored data".to_string() } else { removed.join(", ") }
            ))
        }
        None => {
            // Same ownership guard as CLI destroy: never destroy
            // containers for an install dir that does not look like
            // a nyams install.
            crate::destroy::validate(app, false)?;
            let summary = crate::stack::destroy_containers(app)?;
            for base in ["config", "data"] {
                let dir = app.install_dir.join(base);
                if dir.is_dir() && !dir.is_symlink() {
                    std::fs::remove_dir_all(&dir)
                        .map_err(|e| format!("cannot delete {}: {e}", dir.display()))?;
                }
            }
            let _ = std::fs::remove_file(app.compose_path());
            Ok(format!("{summary}\nStack configuration and container data deleted; media and .env kept."))
        }
    }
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
        let guard = try_acquire_job("Destroy stack").unwrap();
        assert_eq!(try_acquire_job("Back up now").unwrap_err(), "Destroy stack");
        assert_eq!(busy("Destroy stack").0, 409);
        drop(guard);
        // Panic inside the job thread must not wedge the gate.
        let guard = try_acquire_job("Update stack").unwrap();
        let _ = std::thread::spawn(move || {
            let _guard = guard;
            panic!("job blew up");
        })
        .join();
        assert!(try_acquire_job("Start stack").is_ok());
    }
}
