//! Dashboard HTTP API: wires `App` into the `nyams-dashboard` server.
//!
//! Dashboard crate owns auth/sessions/CSRF/rate-limiting and serves `/`,
//! `/login`, `/logout`, `/healthz`, `GET /api/state`. The rest lands in
//! `route` via `Config::api_handler`, already authenticated + CSRF-checked:
//!
//! - `POST /api/action` — start/stop/restart/toggle/primary/lan/backup/
//!   restore/update/configure/destroy/podman-migrate as background jobs;
//!   `logs` synchronous. `service` omitted = whole stack where sensible.
//!   `destroy` confirm = service name or `"nyams"`; `restore` confirm =
//!   `"restore"` + bare filename resolved in `<install>/backups/` (never an
//!   arbitrary-path oracle); `podman-migrate` confirm = `"migrate"` (stops
//!   ALL rootless containers, job re-probes the failure class, never reboots).
//! - `GET /api/logs?service=<name>&tail=<n>` (also `/api/logs/<name>`).
//! - `GET|POST /api/config` via `crate::configure`, canonical enabled-set
//!   keys layered here (`MEDIA_SERVERS_ENABLED`, `PRIMARY_MEDIA_SERVER`,
//!   read-only underscore fields). Legacy `ENABLED_SERVICES` is read-migrated,
//!   never written; both spellings disagreeing is rejected, not dual-written.
//!   Media servers are a category: any subset concurrently, `primary` is the
//!   one Seerr/Bazarr follow, `lan` flips `LAN_SERVICES` membership.
//! - `GET /configure` — same SPA as `/`; dashboard crate substitutes fresh
//!   nonce + session CSRF into handler HTML before sending.
//! - Else 404 JSON (405 for known path, wrong method).
//!
//! Mutating jobs/saves go through the operations queue: exclusive
//! compose/.env mutations serialize FIFO, single-service operations
//! run in parallel across services, and the inter-process install
//! lock is held while the queue is non-empty so CLI/dashboard never
//! race. Actions queue instead of 409ing behind a running operation.
//! Every closure/job reloads `App` from disk: never act on stale config.

use crate::install_lock::{InstallLock, LockError};
use crate::App;
use nyams_dashboard::{Config as DashboardConfig, Dashboard};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const INDEX_HTML: &str = include_str!("../../../ui/dist/index.html");

const JSON: &str = "application/json";
const HTML: &str = "text/html; charset=utf-8";

/// Serve forever. Port/bind from config unless overridden. First-run admin
/// password generated+persisted, printed once and only to a TTY — never
/// into the systemd journal / detached dashboard.log.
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
    // First-run password generation takes the install lock, waiting briefly:
    // `nyams start` holds it while spawning this dashboard, which must not die
    // for arriving during its own parent operation. Only generation+save is
    // locked, never serving. Existing password needs no lock.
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
        // Adopt a password another process saved while we waited, rather than
        // overwriting it with a second value nobody was shown.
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
        // Fold legacy ENABLED_SERVICES into canonical keys before saving; an
        // invalid legacy set is preserved for the user to fix, not silently dropped.
        if let Err(e) = crate::stack::migrate_legacy_enabled_services(&mut app.cfg) {
            eprintln!("warning: legacy ENABLED_SERVICES not migrated: {e}");
        }
        // Persist before serving, or the password changes on next start.
        app.cfg.save(&app.env_path).map_err(|e| {
            format!(
                "cannot save the generated admin password to {}: {e}. \
                 Set NYAMS_ADMIN_PASSWORD in that file yourself (chmod 600), \
                 then start the dashboard again.",
                app.env_path.display()
            )
        })?;
        // Print ONLY to a terminal: journal/dashboard.log are persistent, so
        // "shown only now" would be false.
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
    // Release before serving, or every job/save/CLI is busy forever.
    drop(_password_lock);

    let host = app.cfg.dashboard_host.trim().to_string();
    let port = port.unwrap_or(app.cfg.dashboard_port);
    let bind = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}") // bare IPv6, e.g. ::1
    } else {
        format!("{host}:{port}")
    };
    // Bind before announcing: busy port is an error, never randomized — unless
    // it is our current-version dashboard on /healthz (success: point at it).
    // A stale pre-upgrade dashboard is not success; name the restart.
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
            crate::autostart::DashboardProbe::WrongBind { reported } => {
                return Err(format!(
                    "a nyams dashboard is running bound to {reported}, not {bind}; \
                     run `nyams start` to restart it on the configured bind"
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
    // Non-loopback bind: Host allowlist needs our own authority or all 403.
    if !matches!(host.as_str(), "127.0.0.1" | "::1" | "[::1]" | "localhost") {
        cfg.extra_hosts = vec![format!("{host}:{port}"), host.clone()];
        cfg.allow_private_host = matches!(host.as_str(), "0.0.0.0" | "::" | "[::]");
    }
    cfg.state_json = Arc::new(|fresh| match App::load() {
        Ok(app) => crate::state::state_json_fresh(&app, fresh),
        Err(e) => {
            // Never cached; stamped like a fresh body for the UI age display.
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
    // Re-read password from .env (throttled) and hot-swap + revoke sessions
    // on change. Load failure keeps the current credential.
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
        // Detached: never block or fail serving on the browser.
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

/// `path` may carry a query string.
fn route(method: &str, path: &str, body: &[u8]) -> Reply {
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    };
    match (method, path) {
        ("GET" | "HEAD", "/configure") => (200, HTML, INDEX_HTML.to_string()),
        ("POST", "/api/action") => action(body),
        // Secrets redacted in configure, never here.
        ("GET" | "HEAD", "/api/config") => match App::load() {
            Ok(app) => (200, JSON, config_json_with_set(&app)),
            Err(e) => err(500, e),
        },
        ("POST", "/api/config") => match App::load() {
            // Exclusive queue operation: waits its turn behind running
            // operations instead of 409ing; reloads App when it runs.
            Ok(app) => {
                let (tx, rx) = std::sync::mpsc::channel();
                let body = body.to_vec();
                let submitted = submit_op(
                    "Save configuration",
                    // Saves carry distinct bodies: never coalesce.
                    &format!("save-config-{}", {
                        static SAVE_SEQ: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    }),
                    OpScope::exclusive(),
                    &app.install_dir,
                    Box::new(move || {
                        let result = App::load()
                            .and_then(|app| save_config_with_set(&app, &body));
                        let _ = tx.send(result);
                    }),
                );
                match submitted {
                    Ok(_) => match rx.recv() {
                        Ok(Ok(config)) => (200, JSON, config),
                        Ok(Err(e)) => err(422, e),
                        Err(_) => err(500, "save operation did not complete"),
                    },
                    Err(b) => job_busy_reply(b),
                }
            }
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
            // Last 20k chars.
            let text: String = text.chars().skip(text.chars().count().saturating_sub(20_000)).collect();
            (200, JSON, json!({"ok": true, "service": service, "output": text}).to_string())
        }
        Err(e) => err(502, format!("could not read {service} logs: {e}")),
    }
}

/// Longer names are .env/log bloat, not services (toggle once persisted
/// arbitrary names into CUSTOM_SERVICES_DISABLED).
const MAX_SERVICE_NAME_LEN: usize = 64;

/// Built-in names accepted: the stack registry is the single source
/// (a stale copy here rejected holyarrs/unarr/scryer logs/manage as
/// "unknown service" while the catalog happily enabled them).
/// `gluetun`/`watchtower` stay so their containers can be toggled
/// off/logs read; watchtower is never started.
fn is_builtin_service(name: &str) -> bool {
    crate::stack::BUILTIN_SERVICES.contains(&name)
        || matches!(name, "gluetun" | "watchtower")
}

fn is_known_service(name: &str, custom: &[String]) -> bool {
    is_builtin_service(name) || custom.iter().any(|c| c == name)
}

/// Reject unknown service synchronously, before any job exists.
fn require_known_service(app: &App, service: &str) -> Result<(), Reply> {
    if is_builtin_service(service) {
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

// Operations queue: dashboard actions queue instead of 409ing behind
// a running operation (enable Ferrofin, then Make primary, just works
// in order). Scheduling rules:
// - Exclusive operations (compose/.env mutations: toggle, primary,
//   lan, configure, save, backup, restore, destroy, podman-migrate,
//   whole-stack start/stop/restart/update) run alone, FIFO. An
//   exclusive op is also a barrier: nothing queued behind it overtakes.
// - Single-service start/stop/restart/update run in parallel across
//   different services; same service serializes FIFO. Compose
//   regeneration, compose-up and reconcile serialize internally
//   (stack::compose_mutation_guard, reconcile lock), so parallel
//   service ops never interleave compose mutations.
// - The inter-process install lock is held by the queue from first
//   submission until it drains, so CLI/dashboard never race. A CLI
//   holder at submission time is still a synchronous 409 naming it
//   (queueing behind an unknown external operation would strand the
//   click); dashboard-vs-dashboard always queues.
// - Identical operations already queued coalesce into one.

/// Resource keys + exclusivity for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpScope {
    keys: BTreeSet<String>,
    exclusive: bool,
}

impl OpScope {
    fn exclusive() -> Self {
        OpScope { keys: BTreeSet::new(), exclusive: true }
    }
    fn service(name: &str) -> Self {
        OpScope {
            keys: BTreeSet::from([format!("svc:{name}")]),
            exclusive: false,
        }
    }
    fn conflicts(&self, other: &OpScope) -> bool {
        self.exclusive || other.exclusive || !self.keys.is_disjoint(&other.keys)
    }
}

/// Scope for an action kind + optional service.
fn op_scope(kind: &str, service: Option<&str>) -> OpScope {
    match (kind, service) {
        ("start" | "stop" | "restart" | "update", Some("gluetun")) => OpScope {
            // Gluetun lifecycle recreates its VPN tenants' netns.
            keys: ["gluetun", "qbittorrent", "prowlarr", "sabnzbd"]
                .iter().map(|n| format!("svc:{n}")).collect(),
            exclusive: false,
        },
        ("start" | "stop" | "restart" | "update", Some(svc @ ("qbittorrent" | "prowlarr" | "sabnzbd"))) => OpScope {
            keys: [format!("svc:{svc}"), "svc:gluetun".to_string()].into_iter().collect(),
            exclusive: false,
        },
        ("start" | "stop" | "restart" | "update", Some(svc)) => OpScope::service(svc),
        _ => OpScope::exclusive(),
    }
}

struct PendingOp {
    id: u64,
    label: String,
    dedupe_key: String,
    scope: OpScope,
    work: Box<dyn FnOnce() + Send>,
}

struct RunningOp {
    id: u64,
    label: String,
    scope: OpScope,
}

#[derive(Default)]
struct OpQueue {
    next_id: u64,
    queued: std::collections::VecDeque<PendingOp>,
    running: Vec<RunningOp>,
    install_lock: Option<InstallLock>,
}

static OP_QUEUE: Mutex<Option<OpQueue>> = Mutex::new(None);

fn op_queue() -> std::sync::MutexGuard<'static, Option<OpQueue>> {
    OP_QUEUE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why a submission was refused: only the external install lock.
#[derive(Debug)]
enum JobBusy {
    Lock(LockError),
    Full,
}

fn job_busy_reply(b: JobBusy) -> Reply {
    match b {
        // Lock-busy is a 409 naming the CLI holder; IO failure is 500.
        JobBusy::Lock(LockError::Busy(msg)) => (
            409,
            JSON,
            json!({"ok": false, "error": msg}).to_string(),
        ),
        JobBusy::Lock(LockError::Io(msg)) => err(500, msg),
        JobBusy::Full => err(429, "operations queue is full (64); wait for it to drain"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Submitted {
    id: u64,
    /// 0 = running now, n = n operations ahead of it.
    position: usize,
    deduped: bool,
    running: Vec<String>,
}

/// Queue `work`, dispatching immediately when its scope is free.
/// `dedupe_key` coalesces identical still-queued operations.
fn submit_op(
    label: &str,
    dedupe_key: &str,
    scope: OpScope,
    install_dir: &std::path::Path,
    work: Box<dyn FnOnce() + Send>,
) -> Result<Submitted, JobBusy> {
    let mut guard = op_queue();
    let queue = guard.get_or_insert_with(OpQueue::default);
    if queue.queued.len() + queue.running.len() >= 64 {
        return Err(JobBusy::Full);
    }
    if queue.install_lock.is_none() {
        // First submission owns the install lock until the queue
        // drains; a CLI holder is a synchronous 409, never queued.
        match InstallLock::try_acquire(install_dir, label) {
            Ok(lock) => queue.install_lock = Some(lock),
            Err(e) => return Err(JobBusy::Lock(e)),
        }
    }
    // Dedupe only when no conflicting op queued after the match:
    // enable -> disable -> enable must keep the last intent.
    let dedupe_at = queue.queued.iter().rposition(|op| op.dedupe_key == dedupe_key)
        .filter(|&i| !queue.queued.iter().skip(i + 1).any(|op| op.scope.conflicts(&scope)));
    if let Some(existing) = dedupe_at.and_then(|i| queue.queued.get(i)) {
        let position = queue
            .queued
            .iter()
            .position(|op| op.id == existing.id)
            .map(|i| i + queue.running.len())
            .unwrap_or(0);
        return Ok(Submitted {
            id: existing.id,
            position,
            deduped: true,
            running: queue.running.iter().map(|r| r.label.clone()).collect(),
        });
    }
    queue.next_id += 1;
    let id = queue.next_id;
    queue.queued.push_back(PendingOp {
        id,
        label: label.to_string(),
        dedupe_key: dedupe_key.to_string(),
        scope,
        work,
    });
    dispatch_locked(queue);
    let position = if queue.running.iter().any(|r| r.id == id) {
        0
    } else {
        queue
            .queued
            .iter()
            .position(|op| op.id == id)
            .map(|i| i + queue.running.len())
            .unwrap_or(0)
    };
    Ok(Submitted {
        id,
        position,
        deduped: false,
        running: queue.running.iter().map(|r| r.label.clone()).collect(),
    })
}

/// Start every queued op whose scope conflicts with nothing running
/// and nothing queued ahead of it. Caller holds the queue lock;
/// spawned threads re-acquire it only on completion.
fn dispatch_locked(queue: &mut OpQueue) {
    let mut i = 0;
    while i < queue.queued.len() {
        let blocked = queue
            .running
            .iter()
            .any(|r| r.scope.conflicts(&queue.queued[i].scope))
            || queue.queued.iter().take(i).any(|ahead| {
                ahead.scope.exclusive || ahead.scope.conflicts(&queue.queued[i].scope)
            });
        if blocked {
            i += 1;
            continue;
        }
        let op = queue.queued.remove(i).expect("index checked");
        queue.running.push(RunningOp {
            id: op.id,
            label: op.label.clone(),
            scope: op.scope.clone(),
        });
        let spawned = std::thread::Builder::new()
            .name("nyams-job".to_string())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                // Panic in a job must not wedge the queue: completion
                // (and dispatch of the next op) always runs.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(op.work));
                finish_op(op.id);
            });
        if spawned.is_err() {
            // Thread spawn failure: drop the running row and keep
            // dispatching; the op is lost but the queue is not wedged.
            queue.running.retain(|r| r.id != op.id);
        }
    }
    if queue.queued.is_empty() && queue.running.is_empty() {
        queue.install_lock = None;
    }
}

fn finish_op(id: u64) {
    let mut guard = op_queue();
    if let Some(queue) = guard.as_mut() {
        queue.running.retain(|r| r.id != id);
        dispatch_locked(queue);
    }
}

/// Queued + running operations for the Activity view (in-memory only:
/// a crashed dashboard leaves no stale "running" rows in jobs.json).
pub(crate) fn operations_snapshot() -> Vec<Value> {
    let guard = op_queue();
    let Some(queue) = guard.as_ref() else {
        return Vec::new();
    };
    let mut out: Vec<Value> = queue
        .running
        .iter()
        .map(|r| {
            json!({"id": format!("op-{}", r.id), "label": r.label,
                   "status": "running", "when": "now",
                   "detail": "operation in progress"})
        })
        .collect();
    for (i, op) in queue.queued.iter().enumerate() {
        out.push(json!({"id": format!("op-{}", op.id), "label": op.label,
                        "status": "queued", "when": "queued",
                        "detail": format!("waiting: {} operation(s) ahead", i + queue.running.len())}));
    }
    out
}

/// Strictly typed payload: wrong-type field is 400, never silently `None`
/// (that once turned a service destroy into whole-stack, `"false"` into a flip).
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
    // Fields not applying to the kind are rejected, not silently ignored.
    let (service_ok, enabled_ok, confirm_ok, file_ok, service_required) = match kind.as_str() {
        "start" | "stop" | "restart" | "update" | "destroy" => (true, false, kind == "destroy", false, false),
        // toggle/lan flip membership (`enabled` omitted = flip); primary names
        // the Seerr/Bazarr server (no `enabled`: primary implies enabled).
        "toggle" | "lan" | "primary" | "arr-primary" | "arr-trial" | "logs" => {
            (true, matches!(kind.as_str(), "toggle" | "lan"), false, false, true)
        }
        "backup" | "configure" => (false, false, false, false, false),
        "restore" => (false, false, true, true, false),
        // Confirm-only, no service scope: migrate stops ALL rootless containers,
        // a service field must not make it look scoped.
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

    if kind == "logs" {
        return logs(service.as_deref().unwrap_or_default(), None);
    }
    // Load up front: unknown service/corrupt config is synchronous, not a
    // 202 failing later. The job reloads App (no stale config).
    let app = match App::load() {
        Ok(app) => app,
        Err(e) => return err(500, e),
    };
    if matches!(kind.as_str(), "arr-primary" | "arr-trial") {
        let stack = service.as_deref().unwrap_or_default();
        if !matches!(stack, "arr" | "holyarrs" | "unarr" | "scryer") {
            return err(400, format!(
                "{stack} is not an Arr stack; expected one of: arr, holyarrs, unarr, scryer"
            ));
        }
        if kind == "arr-trial" && stack == "arr" {
            return err(400, "the original Arr stack is the fallback; use Make primary to switch back to it");
        }
    } else if let Some(s) = &service {
        if let Err(reply) = require_known_service(&app, s) {
            return reply;
        }
        // Scope errors are synchronous 400s: only media can be primary, only
        // LAN-opt-in services have a LAN bind to flip.
        if kind == "primary" && !MEDIA_SERVICES.contains(&s.as_str()) {
            return err(400, format!(
                "{s} cannot be the primary media server; expected one of: {}",
                MEDIA_SERVICES.join(", ")
            ));
        }
        if kind == "lan" && !crate::stack::LAN_OPT_IN_SERVICES.contains(&s.as_str()) {
            return err(400, format!(
                "{s} has no LAN bind to toggle; LAN access applies to: {}",
                crate::stack::LAN_OPT_IN_SERVICES.join(", ")
            ));
        }
    }
    let install_dir = app.install_dir.clone();
    // Typed confirmation + bare filename checked before any job; a path is
    // refused, never basename'd into a different archive than typed.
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
        // Typed confirmation before any job: migrate stops every rootless
        // container, so a bare click/replay must not run it. Job re-probes first.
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
        // Confirmation = service name, or "nyams" for the whole stack.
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
        "primary" => format!("Make {target} primary"),
        "arr-primary" => format!("Make {} the primary Arr stack", arr_stack_title(&target)),
        "arr-trial" => format!("Try {} side-by-side", arr_stack_title(&target)),
        "lan" => format!("LAN access {target}"),
        "backup" => "Back up now".to_string(),
        "restore" => format!("Restore {}", restore_file.as_deref().unwrap_or("backup")),
        "update" => format!("Update {target}"),
        "configure" => "Apply configuration".to_string(),
        "podman-migrate" => "Repair Podman (system migrate + start stack)".to_string(),
        "destroy" => format!("Destroy {target}"),
        _ => return err(400, format!("unknown action kind {kind:?}")), // parse-checked
    };

    // Queue instead of rejecting behind a running operation: exclusive
    // compose mutations serialize FIFO, single-service ops parallelize.
    let job_kind = kind.clone();
    let job_service = service.clone();
    let job_label = label.clone();
    let scope = op_scope(&kind, service.as_deref());
    let dedupe_key = format!(
        "{kind}:{}:{enabled:?}:{}",
        service.as_deref().unwrap_or(""),
        restore_file.as_deref().unwrap_or("")
    );
    let job_install_dir = install_dir.clone();
    let submitted = submit_op(&label, &dedupe_key, scope, &install_dir, Box::new(move || {
            let install_dir = job_install_dir;
            let label = job_label;
            let app = match App::load() {
                Ok(app) => app,
                Err(e) => {
                    crate::jobs::record_in(&install_dir, &label, "failed", &e);
                    return;
                }
            };
            // Record outcome only: a "running" row would stay running forever.
            let services: Vec<String> = job_service.iter().cloned().collect();
            let result = match job_kind.as_str() {
                "start" => crate::stack::start(&app, &services),
                "stop" => crate::stack::stop(&app, &services),
                "restart" => crate::stack::restart(&app, &services),
                // `enabled=None` flips current setting.
                "toggle" => toggle(&app, job_service.as_deref().unwrap_or_default(), enabled),
                "primary" => {
                    set_primary(&app, job_service.as_deref().unwrap_or_default())
                }
                "arr-primary" => set_arr_primary(&app, job_service.as_deref().unwrap_or_default()),
                "arr-trial" => trial_arr_stack(&app, job_service.as_deref().unwrap_or_default()),
                "lan" => toggle_lan(&app, job_service.as_deref().unwrap_or_default(), enabled),
                "backup" => crate::backup_ops::backup(&app, None, false, false, None),
                // Bare filename in `<install>/backups/`; typed "restore" is the
                // confirmation (no terminal here).
                "restore" => {
                    let file = app
                        .install_dir
                        .join("backups")
                        .join(restore_file.as_deref().unwrap_or_default());
                    crate::backup_ops::restore(&app, &file, true)
                }
                "update" => crate::update::update(&app, &services),
                // Regenerate + up + reconcile via `stack::start`.
                "configure" => crate::stack::start(&app, &[]),
                // Re-probes failure class, migrates, starts the stack.
                "podman-migrate" => crate::stack::podman_migrate_recovery(&app),
                "destroy" => destroy(&app, job_service.as_deref()),
                _ => Err("unknown action".to_string()), // checked above
            };
            // update records its own outcome; do not double-record.
            if job_kind != "update" {
                match result {
                    Ok(summary) => {
                        crate::jobs::record_in(&app.install_dir, &label, "succeeded", &summary)
                    }
                    Err(e) => crate::jobs::record_in(&app.install_dir, &label, "failed", &e),
                }
            }
    }));
    match submitted {
        Ok(sub) => (
            202,
            JSON,
            json!({"ok": true, "kind": kind, "service": service, "label": label,
                   "operationId": sub.id, "queued": sub.position > 0,
                   "position": sub.position, "deduped": sub.deduped,
                   "running": sub.running})
            .to_string(),
        ),
        Err(b) => job_busy_reply(b),
    }
}

/// Enabled-set + primary: media is a category, not a radio group. ONE
/// canonical spelling written (`MEDIA_SERVERS_ENABLED` +
/// `PRIMARY_MEDIA_SERVER` + `*_ENABLED`); `stack::enabled_set` is the single
/// resolver. Legacy `ENABLED_SERVICES` never written: read-migrated,
/// stripped on save. `MEDIA_SERVICE` is only the derived rollback mirror.
/// Toggling one service never touches another's membership/container.
const MEDIA_SERVICES: &[&str] = crate::stack::MEDIA_SERVERS;
const SET_SERVICES: &[&str] = crate::stack::BUILTIN_SERVICES;

/// Idle RAM estimate (MB) for catalog warning only; mirrored in
/// `ui/app.js` MEDIA_CATALOG — keep in sync.
fn media_ram_estimate_mb(service: &str) -> u64 {
    match service {
        "jellyfin" | "emby" => 700,
        "ferrofin" => 250,
        "plex" => 900,
        "silo" => 400,
        _ => 0,
    }
}

/// Warn at 3+ media servers or estimates over a quarter of host RAM;
/// `None` ordinarily — an always-on warning is noise.
fn media_ram_warning(services: &BTreeSet<String>, host_bytes: Option<u64>) -> Option<String> {
    let media: Vec<&str> = MEDIA_SERVICES
        .iter()
        .copied()
        .filter(|m| services.contains(*m))
        .collect();
    if media.len() < 2 {
        return None;
    }
    let est_mb: u64 = media.iter().map(|m| media_ram_estimate_mb(m)).sum();
    let over_share = host_bytes
        .filter(|h| *h > 0)
        .is_some_and(|h| est_mb * 1024 * 1024 * 4 > h);
    if media.len() < 3 && !over_share {
        return None;
    }
    let host_note = match host_bytes.filter(|h| *h > 0) {
        Some(h) => format!(
            " of {:.1} GB host RAM ({}%)",
            h as f64 / 1e9,
            est_mb * 1024 * 1024 * 100 / h
        ),
        None => String::new(),
    };
    Some(format!(
        "RAM warning: {} media servers enabled ({}) idle at roughly \
         {est_mb} MB combined{host_note}, and transcoding spikes well \
         above idle — on a small host, disable the ones you do not use.",
        media.len(),
        media.join(", ")
    ))
}

fn host_memory_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = meminfo
        .lines()
        .find(|l| l.starts_with("MemTotal:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some(kb * 1024)
}

/// Canonical catalog order for stable .env/UI rendering.
fn canonical_set(services: &BTreeSet<String>) -> Vec<String> {
    SET_SERVICES
        .iter()
        .filter(|name| services.contains(**name))
        .map(|name| name.to_string())
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct SetPlan {
    services: BTreeSet<String>,
    declared_primary: Option<String>,
    want: bool,
    changed: bool,
}

/// Toggle membership: enabling media never disables/de-primaries another;
/// first enabled becomes declared primary. Disabling the declared primary
/// re-declares the fallback in the same write (primary must be in-set);
/// data/mirror kept, re-primarying is one explicit action.
fn plan_set_toggle(
    current: &crate::stack::EnabledSet,
    service: &str,
    enabled: Option<bool>,
) -> SetPlan {
    let want = enabled.unwrap_or(!current.contains(service));
    let mut services = current.services.clone();
    if want {
        services.insert(service.to_string());
    } else {
        services.remove(service);
    }
    let mut declared_primary = current.declared_primary.clone();
    if want && MEDIA_SERVICES.contains(&service) && declared_primary.is_none() {
        declared_primary = Some(service.to_string());
    }
    if declared_primary
        .as_deref()
        .is_some_and(|declared| !services.contains(declared))
    {
        declared_primary = MEDIA_SERVICES
            .iter()
            .find(|m| services.contains(**m))
            .map(|m| m.to_string());
    }
    SetPlan {
        changed: services != current.services
            || declared_primary != current.declared_primary,
        services,
        declared_primary,
        want,
    }
}


fn arr_stack_title(stack: &str) -> &'static str {
    match stack {
        "arr" => "Original Arr",
        "holyarrs" => "HolyArrs",
        "unarr" => "Unarr",
        _ => "Scryer",
    }
}

/// Enable one Arr stack in config (never disables another: fallback
/// data and containers stay). Original Arr = its member services.
fn enable_arr_stack_patch(stack: &str) -> Value {
    match stack {
        "holyarrs" => json!({"HOLYARRS_ENABLED": true}),
        "unarr" => json!({"UNARR_ENABLED": true}),
        "scryer" => json!({"SCRYER_ENABLED": true}),
        _ => json!({
            "SONARR_ENABLED": true, "RADARR_ENABLED": true,
            "LIDARR_ENABLED": true, "PROWLARR_ENABLED": true,
            "BAZARR_ENABLED": true, "SEERR_ENABLED": true,
        }),
    }
}

fn arr_stack_services(stack: &str) -> Vec<String> {
    if stack == "arr" {
        ["sonarr", "radarr", "lidarr", "prowlarr", "bazarr", "seerr"]
            .iter().map(|s| s.to_string()).collect()
    } else {
        vec![stack.to_string()]
    }
}

/// One-click trial: enable + start side-by-side, primary untouched,
/// existing stacks and data untouched.
fn trial_arr_stack(app: &App, stack: &str) -> Result<String, String> {
    crate::configure::save_json(
        &app_migrated(app)?,
        enable_arr_stack_patch(stack).to_string().as_bytes(),
    )?;
    let app = App::load()?;
    let output = crate::stack::start(&app, &arr_stack_services(stack))?;
    Ok(format!(
        "{output}\n{} is running side-by-side as a trial. {} stays primary; \
         no existing config or data was touched. Make {} primary when ready, \
         or switch it off — its data is kept either way.",
        arr_stack_title(stack),
        arr_stack_title(&app.cfg.primary_arr_stack),
        arr_stack_title(stack),
    ))
}

/// One-click switch: enable + declare primary + start + reconcile.
/// The previous primary stays enabled as fallback with data kept;
/// switching back is the same one click.
fn set_arr_primary(app: &App, stack: &str) -> Result<String, String> {
    let previous = app.cfg.primary_arr_stack.clone();
    let mut patch = enable_arr_stack_patch(stack);
    patch["PRIMARY_ARR_STACK"] = json!(stack);
    crate::configure::save_json(&app_migrated(app)?, patch.to_string().as_bytes())?;
    let app = App::load()?;
    let output = crate::stack::start(&app, &arr_stack_services(stack))?;
    Ok(format!(
        "{output}\n{} is now the primary Arr stack; new wiring targets it. \
         {} stays enabled as fallback with its config/data kept — \
         switch back any time with Make primary on {}.",
        arr_stack_title(stack),
        arr_stack_title(&previous),
        arr_stack_title(&previous),
    ))
}

/// Declare primary, enabling if needed (Seerr/Bazarr follow a running server).
fn plan_primary(current: &crate::stack::EnabledSet, service: &str) -> SetPlan {
    let mut services = current.services.clone();
    services.insert(service.to_string());
    SetPlan {
        changed: services != current.services
            || current.declared_primary.as_deref() != Some(service),
        services,
        declared_primary: Some(service.to_string()),
        want: true,
    }
}

/// Effective primary: declared if enabled, else legacy if enabled, else
/// first enabled media server in canonical order.
fn effective_primary(
    services: &BTreeSet<String>,
    declared_primary: Option<&str>,
    legacy_selection: &str,
) -> Option<String> {
    if let Some(declared) = declared_primary {
        if services.contains(declared) {
            return Some(declared.to_string());
        }
    }
    if services.contains(legacy_selection) {
        return Some(legacy_selection.to_string());
    }
    MEDIA_SERVICES
        .iter()
        .find(|m| services.contains(**m))
        .map(|m| m.to_string())
}

/// Canonical patch, the only spelling written: media set (`none` if empty)
/// and effective primary (`none` if empty) + non-media booleans.
/// `MEDIA_SERVER_ENABLED`/`MEDIA_SERVICE` are derived mirrors, not a second set.
fn canonical_set_patch(
    services: &BTreeSet<String>,
    declared_primary: Option<&str>,
    legacy_selection: &str,
) -> Value {
    let mut patch = serde_json::Map::new();
    let effective = effective_primary(services, declared_primary, legacy_selection);
    let media_service = effective
        .clone()
        .or_else(|| declared_primary.map(str::to_string))
        .unwrap_or_else(|| legacy_selection.to_string());
    patch.insert("MEDIA_SERVICE".into(), json!(media_service));
    patch.insert(
        "MEDIA_SERVER_ENABLED".into(),
        json!(MEDIA_SERVICES.iter().any(|m| services.contains(*m))),
    );
    let media: Vec<&str> = MEDIA_SERVICES
        .iter()
        .copied()
        .filter(|m| services.contains(*m))
        .collect();
    patch.insert(
        "MEDIA_SERVERS_ENABLED".into(),
        json!(if media.is_empty() {
            "none".to_string()
        } else {
            media.join(",")
        }),
    );
    patch.insert(
        "PRIMARY_MEDIA_SERVER".into(),
        json!(effective.unwrap_or_else(|| "none".to_string())),
    );
    for service in SET_SERVICES.iter().filter(|s| !MEDIA_SERVICES.contains(s)) {
        patch.insert(
            format!("{}_ENABLED", service.to_ascii_uppercase()),
            json!(services.contains(*service)),
        );
    }
    Value::Object(patch)
}

/// Legacy key folded in memory so a save cannot write it back.
fn app_migrated(app: &App) -> Result<App, String> {
    let mut cfg = app.cfg.clone();
    crate::stack::migrate_legacy_enabled_services(&mut cfg)?;
    Ok(App {
        cfg,
        install_dir: app.install_dir.clone(),
        env_path: app.env_path.clone(),
        podman: app.podman.clone(),
    })
}

/// Planned set in canonical fields, legacy stripped — even an invalid
/// legacy set is healed by an explicit toggle/primary/save.
fn app_with_plan(app: &App, plan: &SetPlan) -> Result<App, String> {
    for service in &plan.services {
        if !SET_SERVICES.contains(&service.as_str()) {
            return Err(format!(
                "enabled set entry {service:?} is not a known built-in service"
            ));
        }
    }
    let mut cfg = app.cfg.clone();
    cfg.unknown
        .retain(|(key, _, _)| key != "ENABLED_SERVICES" && key != "PRIMARY_MEDIA_SERVER");
    let media: Vec<nyams_config::MediaServer> = MEDIA_SERVICES
        .iter()
        .filter(|m| plan.services.contains(**m))
        .filter_map(|m| nyams_config::MediaServer::from_name(m))
        .collect();
    let primary = effective_primary(
        &plan.services,
        plan.declared_primary.as_deref(),
        &app.cfg.media_service,
    )
    .and_then(|name| nyams_config::MediaServer::from_name(&name));
    cfg.set_media_servers(media, primary)?;
    cfg.media_server_enabled = MEDIA_SERVICES.iter().any(|m| plan.services.contains(*m));
    for (name, field) in [
        ("sonarr", &mut cfg.sonarr_enabled),
        ("radarr", &mut cfg.radarr_enabled),
        ("lidarr", &mut cfg.lidarr_enabled),
        ("bazarr", &mut cfg.bazarr_enabled),
        ("prowlarr", &mut cfg.prowlarr_enabled),
        ("qbittorrent", &mut cfg.qbittorrent_enabled),
        ("sabnzbd", &mut cfg.sabnzbd_enabled),
        ("flaresolverr", &mut cfg.flaresolverr_enabled),
        ("seerr", &mut cfg.seerr_enabled),
        ("unpackerr", &mut cfg.unpackerr_enabled),
        ("recyclarr", &mut cfg.recyclarr_enabled),
        ("holyarrs", &mut cfg.holyarrs_enabled),
        ("unarr", &mut cfg.unarr_enabled),
        ("scryer", &mut cfg.scryer_enabled),
    ] {
        *field = plan.services.contains(name);
    }
    Ok(App {
        cfg,
        install_dir: app.install_dir.clone(),
        env_path: app.env_path.clone(),
        podman: app.podman.clone(),
    })
}

/// Persist via `configure::save_json` with canonical patch spliced in;
/// plan re-resolved first so an invalid set writes nothing.
fn save_set(app: &App, plan: &SetPlan) -> Result<String, String> {
    let next = app_with_plan(app, plan)?;
    let resolved = crate::stack::enabled_set(&next.cfg)?;
    if resolved.services != plan.services {
        return Err(format!(
            "planned enabled set {:?} did not resolve as planned ({:?}); nothing was saved",
            canonical_set(&plan.services),
            canonical_set(&resolved.services)
        ));
    }
    let patch = canonical_set_patch(
        &plan.services,
        plan.declared_primary.as_deref(),
        &app.cfg.media_service,
    );
    crate::configure::save_json(&next, patch.to_string().as_bytes())
}

/// External services run nothing locally; for media only the external
/// primary is external, secondaries run locally.
fn service_runs_locally(app: &App, service: &str) -> bool {
    if MEDIA_SERVICES.contains(&service) {
        return match crate::stack::enabled_set(&app.cfg) {
            Ok(set) => set.local_media_servers(&app.cfg).contains(&service),
            Err(_) => false,
        };
    }
    let config: Value =
        serde_json::from_str(&crate::configure::config_json(app)).unwrap_or(Value::Null);
    config
        .get(format!("{}_MODE", service.to_ascii_uppercase()).as_str())
        .and_then(Value::as_str)
        != Some("external")
}

/// Invalid set reported in-band (`_enabled_set_error`), never a 500
/// blanking the settings form.
fn inject_set(value: &mut Value, app: &App) {
    match crate::stack::enabled_set(&app.cfg) {
        Ok(set) => {
            let media = set.media_servers();
            value["MEDIA_SERVERS_ENABLED"] = json!(if media.is_empty() {
                "none".to_string()
            } else {
                media.join(",")
            });
            value["PRIMARY_MEDIA_SERVER"] =
                json!(set.declared_primary.clone().unwrap_or_default());
            value["_primary_media_server"] = json!(set.primary_media);
            value["_legacy_enabled_services_present"] =
                json!(set.legacy_enabled_services_present);
            value["_enabled_set_warnings"] = json!(set.warnings);
        }
        Err(e) => {
            value["MEDIA_SERVERS_ENABLED"] = json!("");
            value["PRIMARY_MEDIA_SERVER"] = json!("");
            value["_primary_media_server"] = Value::Null;
            value["_legacy_enabled_services_present"] = json!(true);
            value["_enabled_set_error"] = json!(e);
        }
    }
    // Legacy spelling never emitted, even if configure still names it.
    if let Some(obj) = value.as_object_mut() {
        obj.remove("ENABLED_SERVICES");
    }
}

fn config_json_with_set(app: &App) -> String {
    let raw = crate::configure::config_json(app);
    let Ok(mut value) = serde_json::from_str::<Value>(&raw) else {
        return raw;
    };
    if value.get("error").is_some() {
        return raw;
    }
    inject_set(&mut value, app);
    value.to_string()
}

/// Parsed set change: exactly one spelling — canonical `media` (media only)
/// or legacy `full` (read-migrated, never written). `primary`: `None` keep,
/// `Some(None)` clear, `Some(Some(name))` declare.
#[derive(Debug, PartialEq, Eq)]
struct SetChange {
    media: Option<BTreeSet<String>>,
    full: Option<BTreeSet<String>>,
    primary: Option<Option<String>>,
}

/// Split submission into configure body + optional set change. Read-only
/// underscore fields stripped; unknown names error (never silently dropped
/// into a smaller set); disagreeing spellings error, never dual-write.
fn split_config_submission(
    body: &[u8],
) -> Result<(Value, Option<SetChange>), String> {
    let mut value: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
    let Some(obj) = value.as_object_mut() else {
        return Err("expected a JSON object of KEY: value settings".into());
    };
    for key in [
        "_primary_media_server",
        "_enabled_services_explicit",
        "_legacy_enabled_services_present",
        "_enabled_set_warnings",
        "_enabled_set_error",
    ] {
        obj.remove(key);
    }
    let media_raw = obj.remove("MEDIA_SERVERS_ENABLED");
    let legacy_raw = obj.remove("ENABLED_SERVICES");
    let primary_raw = obj.remove("PRIMARY_MEDIA_SERVER");
    if media_raw.is_none() && legacy_raw.is_none() && primary_raw.is_none() {
        return Ok((value, None));
    }
    let media = match &media_raw {
        None => None,
        Some(raw) => {
            let Some(raw) = raw.as_str() else {
                return Err(
                    "MEDIA_SERVERS_ENABLED must be a comma-separated string".into(),
                );
            };
            let mut set = BTreeSet::new();
            for entry in raw.split(',') {
                let name = entry.trim().to_ascii_lowercase();
                if name.is_empty() {
                    continue;
                }
                if name == "none" {
                    if raw.split(',').filter(|e| !e.trim().is_empty()).count() > 1 {
                        return Err(
                            "MEDIA_SERVERS_ENABLED=none (no media servers) \
                             cannot be combined with service names"
                                .into(),
                        );
                    }
                    continue;
                }
                if !MEDIA_SERVICES.contains(&name.as_str()) {
                    return Err(format!(
                        "MEDIA_SERVERS_ENABLED entry {entry:?} is not a media \
                         server; allowed: {} (non-media services use their \
                         *_ENABLED booleans)",
                        MEDIA_SERVICES.join(", ")
                    ));
                }
                set.insert(name);
            }
            Some(set)
        }
    };
    let full = match &legacy_raw {
        None => None,
        Some(raw) => {
            let Some(raw) = raw.as_str() else {
                return Err("ENABLED_SERVICES must be a comma-separated string".into());
            };
            Some(crate::stack::parse_legacy_enabled_services(raw).map_err(|e| {
                format!("{e} (legacy key: send MEDIA_SERVERS_ENABLED instead)")
            })?)
        }
    };
    if let (Some(media), Some(full)) = (&media, &full) {
        let legacy_media: BTreeSet<String> = full
            .iter()
            .filter(|name| MEDIA_SERVICES.contains(&name.as_str()))
            .cloned()
            .collect();
        if &legacy_media != media {
            return Err(
                "conflicting enabled sets: ENABLED_SERVICES (legacy) and \
                 MEDIA_SERVERS_ENABLED disagree on the media servers; \
                 send only MEDIA_SERVERS_ENABLED (the canonical key)"
                    .into(),
            );
        }
    }
    let primary = match &primary_raw {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(raw)) if raw.trim().is_empty() || raw.trim() == "none" => {
            Some(None)
        }
        Some(Value::String(raw)) => {
            let name = raw.trim().to_ascii_lowercase();
            if !MEDIA_SERVICES.contains(&name.as_str()) {
                return Err(format!(
                    "PRIMARY_MEDIA_SERVER={raw:?} is not a media server; \
                     expected one of: {}",
                    MEDIA_SERVICES.join(", ")
                ));
            }
            Some(Some(name))
        }
        Some(_) => return Err("PRIMARY_MEDIA_SERVER must be a string".into()),
    };
    Ok((value, Some(SetChange { media, full, primary })))
}

/// Apply set change + form in one `save_json` call: .env written once,
/// canonical spelling only.
fn save_config_with_set(app: &App, body: &[u8]) -> Result<String, String> {
    let (mut form, set_change) = split_config_submission(body)?;
    let Some(change) = set_change else {
        // Still migrate legacy in memory so this save cannot write it back.
        let migrated = app_migrated(app)?;
        let saved = crate::configure::save_json(&migrated, form.to_string().as_bytes())?;
        return Ok(inject_set_into_saved(app, saved));
    };
    let current = crate::stack::enabled_set(&app.cfg)?;
    let mut services = if let Some(full) = &change.full {
        full.clone()
    } else if let Some(media) = &change.media {
        // Canonical media set leaves non-media membership untouched.
        let mut services: BTreeSet<String> = current
            .services
            .iter()
            .filter(|name| !MEDIA_SERVICES.contains(&name.as_str()))
            .cloned()
            .collect();
        services.extend(media.iter().cloned());
        services
    } else {
        current.services.clone()
    };
    // Explicit *_ENABLED booleans adjust non-media membership instead of
    // being overwritten by the set patch.
    if let Some(form_obj) = form.as_object() {
        for service in SET_SERVICES.iter().filter(|s| !MEDIA_SERVICES.contains(s)) {
            let key = format!("{}_ENABLED", service.to_ascii_uppercase());
            match form_obj.get(&key) {
                None => {}
                Some(Value::Bool(on)) => {
                    if *on {
                        services.insert(service.to_string());
                    } else {
                        services.remove(*service);
                    }
                }
                Some(_) => return Err(format!("{key} must be a boolean")),
            }
        }
    }
    let declared_primary = match &change.primary {
        None => current.declared_primary.clone(),
        Some(primary) => primary.clone(),
    };
    // Naming a primary enables it; a primary left outside the set
    // re-declares the fallback.
    if let Some(primary) = &declared_primary {
        services.insert(primary.clone());
    }
    let declared_primary = declared_primary.filter(|p| services.contains(p)).or_else(|| {
        MEDIA_SERVICES
            .iter()
            .find(|m| services.contains(**m))
            .map(|m| m.to_string())
    });
    let plan = SetPlan {
        changed: true,
        services,
        declared_primary,
        want: true,
    };
    let next = app_with_plan(app, &plan)?;
    crate::stack::enabled_set(&next.cfg)?;
    // Canonical patch wins over stale MEDIA_SERVICE; explicit dormant
    // toggle MEDIA_SERVER_ENABLED is respected, not overwritten.
    let form_has_dormant_toggle = form
        .as_object()
        .is_some_and(|obj| obj.contains_key("MEDIA_SERVER_ENABLED"));
    if let (Some(form_obj), Value::Object(patch)) = (
        form.as_object_mut(),
        canonical_set_patch(
            &plan.services,
            plan.declared_primary.as_deref(),
            &app.cfg.media_service,
        ),
    ) {
        for (key, value) in patch {
            if key == "MEDIA_SERVER_ENABLED" && form_has_dormant_toggle {
                continue;
            }
            form_obj.insert(key, value);
        }
    }
    let saved = crate::configure::save_json(&next, form.to_string().as_bytes())?;
    Ok(inject_set_into_saved(app, saved))
}

/// Re-inject set fields from disk, so response shows what persisted.
fn inject_set_into_saved(app: &App, saved: String) -> String {
    let Ok(fresh) = App::load() else {
        return saved;
    };
    if fresh.install_dir != app.install_dir {
        return saved;
    }
    let mut value: Value = match serde_json::from_str(&saved) {
        Ok(v) => v,
        Err(_) => return saved,
    };
    inject_set(&mut value, &fresh);
    value.to_string()
}

/// LAN flip from current `LAN_SERVICES` (empty = media/Seerr defaults).
/// Test-only; live path resolves effective set first.
#[cfg(test)]
fn plan_lan_toggle(
    raw: &str,
    service: &str,
    enabled: Option<bool>,
) -> Result<(BTreeSet<String>, bool), String> {
    plan_lan_toggle_from(crate::stack::parse_lan_services(raw)?, service, enabled)
}

/// From an already-effective LAN set, so flipping one service never
/// materializes opt-ins for disabled media/Seerr.
fn plan_lan_toggle_from(
    mut lan: BTreeSet<String>,
    service: &str,
    enabled: Option<bool>,
) -> Result<(BTreeSet<String>, bool), String> {
    if !crate::stack::LAN_OPT_IN_SERVICES.contains(&service) {
        return Err(format!(
            "{service} has no LAN bind to toggle; LAN access applies to: {}",
            crate::stack::LAN_OPT_IN_SERVICES.join(", ")
        ));
    }
    let want = enabled.unwrap_or(!lan.contains(service));
    if want {
        lan.insert(service.to_string());
    } else {
        lan.remove(service);
    }
    Ok((lan, want))
}

/// Gluetun netns tenants: qBittorrent always under USE_VPN, Prowlarr/
/// SABnzbd only when routed. Keyed on routing flags alone — a disabled/
/// external tenant's leftover container is still stranded and must go.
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

/// Tenants to restart direct after gluetun off: enabled + local only.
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

/// Tenants first, gluetun last: removing gluetun first strands tenants
/// in the dead netns ("running", downloads unrouted).
fn gluetun_disable_order<'a>(tenants: &[&'a str]) -> Vec<&'a str> {
    tenants.iter().copied().chain(["gluetun"]).collect()
}

/// Stop+remove every managed container for `service` (label-verified, by
/// ID, clears duplicates). Already-gone is success; failures are Err —
/// a disable leaving it running must not report success.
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

/// Flip canonical membership, then start or stop/remove only its own
/// container; reconcile rides with `stack::start`. Dependents never
/// stranded (gluetun tenants removed first, enabled local ones recreated
/// without VPN). Media toggles independently; disabling primary keeps
/// data/choice, Seerr/Bazarr fall back. Repeating the current state
/// still heals (zombies/stranded tenants), so retries converge.
fn toggle(app: &App, service: &str, enabled: Option<bool>) -> Result<String, String> {
    if service == "watchtower" {
        // Watchtower removed, not toggleable: force off, regenerate without it,
        // remove legacy container; never `stack::start` it. Strip it from a
        // hand-written ENABLED_SERVICES (invalid, would brick set resolution).
        let mut healed = App {
            cfg: app.cfg.clone(),
            install_dir: app.install_dir.clone(),
            env_path: app.env_path.clone(),
            podman: app.podman.clone(),
        };
        for (key, value, _) in &mut healed.cfg.unknown {
            if key == "ENABLED_SERVICES" {
                *value = value
                    .split(',')
                    .map(str::trim)
                    .filter(|name| !name.eq_ignore_ascii_case("watchtower"))
                    .collect::<Vec<_>>()
                    .join(",");
            }
        }
        crate::stack::migrate_legacy_enabled_services(&mut healed.cfg)?;
        let saved = crate::configure::save_json(
            &healed,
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
        "gluetun" => toggle_gluetun(app, &config, enabled),
        builtin if SET_SERVICES.contains(&builtin) => {
            let current = crate::stack::enabled_set(&app.cfg)?;
            let plan = plan_set_toggle(&current, builtin, enabled);
            apply_set_plan(app, builtin, &plan)
        }
        custom => {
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
                crate::configure::save_json(&app_migrated(app)?, body.as_bytes())?;
            }
            finish_toggle(custom, want, false)
        }
    }
}

/// Persist, reload, start (enabled+local) or remove only its container.
/// Other services are never removed/restarted/de-primaried by one toggle.
fn apply_set_plan(app: &App, service: &str, plan: &SetPlan) -> Result<String, String> {
    // Save even if unchanged: materializes canonical keys on legacy installs
    // and regenerates compose from healed config on retry.
    save_set(app, plan)?;
    let app = App::load()?;
    let set = crate::stack::enabled_set(&app.cfg)?;
    let primary_note = if MEDIA_SERVICES.contains(&service) {
        match (&set.primary_media, plan.want) {
            (Some(primary), true) if primary == service => {
                format!(" {service} is the primary media server (Seerr/Bazarr follow it).")
            }
            (Some(primary), true) => {
                format!(" {primary} stays primary (Seerr/Bazarr follow it).")
            }
            (Some(primary), false) => format!(
                " {primary} is now primary (Seerr/Bazarr follow it); {service} \
                 keeps its data and can be re-enabled alongside it."
            ),
            (None, false) => {
                " No media server is enabled; Seerr/Bazarr have nothing to follow.".into()
            }
            (None, true) => String::new(),
        }
    } else {
        String::new()
    };
    let ram_note = if plan.want {
        media_ram_warning(&plan.services, host_memory_bytes())
            .map(|w| format!(" {w}"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    if plan.want && service_runs_locally(&app, service) {
        let output = crate::stack::start(&app, &[service.to_string()]).map_err(|e| {
            format!(
                "{service} is enabled in config, but starting it failed: {e}; \
                 toggle {service} on again to retry"
            )
        })?;
        return Ok(format!("{output}{primary_note}{ram_note}"));
    }
    let removed = remove_service_containers(&app, service).map_err(|e| {
        format!(
            "{service} is {} in config, but its container could not be removed \
             and may still be running: {e}; toggle {service} again to retry",
            if plan.want { "enabled (external)" } else { "disabled" }
        )
    })?;
    if plan.want {
        Ok(format!(
            "{service} enabled (external; no local container to start); \
             removed {removed} local container(s).{primary_note}{ram_note}"
        ))
    } else {
        Ok(format!(
            "{service} disabled; removed {removed} container(s).{primary_note}"
        ))
    }
}

/// Declare primary (enabling if needed) and heal it for Seerr/Bazarr
/// rewiring; other media keep running as secondaries.
fn set_primary(app: &App, service: &str) -> Result<String, String> {
    if !MEDIA_SERVICES.contains(&service) {
        return Err(format!(
            "{service} cannot be the primary media server; expected one of: {}",
            MEDIA_SERVICES.join(", ")
        ));
    }
    let current = crate::stack::enabled_set(&app.cfg)?;
    let plan = plan_primary(&current, service);
    apply_set_plan(app, service, &plan)
}

/// Flip LAN bind, recreate if enabled+local; disabled/external just
/// records the choice. LAN admin UIs get the plaintext warning here.
fn toggle_lan(app: &App, service: &str, enabled: Option<bool>) -> Result<String, String> {
    let current_set = crate::stack::enabled_set(&app.cfg)?;
    let effective = crate::stack::effective_lan_services(&app.cfg, &current_set)?;
    let (lan, want) = plan_lan_toggle_from(effective, service, enabled)?;
    let value = if lan.is_empty() {
        "none".to_string()
    } else {
        crate::stack::LAN_OPT_IN_SERVICES
            .iter()
            .filter(|name| lan.contains(**name))
            .copied()
            .collect::<Vec<_>>()
            .join(",")
    };
    crate::configure::save_json(
        &app_migrated(app)?,
        json!({ "LAN_SERVICES": value }).to_string().as_bytes(),
    )?;
    let admin_note = if want && crate::stack::LAN_ADMIN_SERVICES.contains(&service) {
        format!(
            " Warning: {service} is an admin UI now reachable on the LAN over \
             plaintext HTTP; anyone on the network can reach its login page."
        )
    } else {
        String::new()
    };
    let app = App::load()?;
    let set = crate::stack::enabled_set(&app.cfg)?;
    if set.contains(service) && service_runs_locally(&app, service) {
        let output = crate::stack::start(&app, &[service.to_string()]).map_err(|e| {
            format!(
                "{service} LAN access is {} in config, but recreating it on the \
                 new bind failed: {e}; toggle LAN again to retry",
                if want { "on" } else { "off" }
            )
        })?;
        Ok(format!(
            "{service} is now {}.\n{output}{admin_note}",
            if want {
                "reachable on the LAN (plaintext HTTP)"
            } else {
                "loopback-only"
            }
        ))
    } else {
        Ok(format!(
            "{service} LAN access {} saved; it applies when {service} next \
             starts (currently {}).{admin_note}",
            if want { "on" } else { "off" },
            if set.contains(service) {
                "external"
            } else {
                "disabled"
            }
        ))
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
            crate::configure::save_json(&app_migrated(app)?, patch.to_string().as_bytes())?;
        }
        let app = App::load()?;
        // Naming gluetun expands to netns tenants, force-recreated into the new
        // namespace. Runs even when already on, healing unrouted tenants.
        let output = crate::stack::start(&app, &["gluetun".to_string()]).map_err(|e| {
            format!(
                "VPN is on in config, but starting gluetun and recreating its tenants \
                 in its network namespace failed: {e}; toggle VPN on again to retry"
            )
        })?;
        return Ok(format!("VPN enabled.\n{output}"));
    }
    // Tenants first, gluetun last; enabled local tenants recreated without
    // VPN. Runs even when already off, healing stranded tenants.
    let tenants = vpn_tenants(config);
    let restarts = tenant_restarts(config, &tenants);
    if current {
        let patch = json!({"USE_VPN": false});
        crate::configure::save_json(&app_migrated(app)?, patch.to_string().as_bytes())?;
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

fn finish_toggle(service: &str, want: bool, external: bool) -> Result<String, String> {
    let app = App::load()?;
    if want && !external {
        return crate::stack::start(&app, &[service.to_string()]);
    }
    // Disabled/external: remove local container, propagate failure rather
    // than report success over a running container.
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

/// Destroy one service (container + only its config/data dirs) or whole
/// stack (down + dirs deleted; .env/media kept, login survives).
/// Confirmation checked in `action`. Guards: ownership, media-overlap
/// refusal ("media never deleted" even under install/config|data),
/// verified teardown. Failures before deletion delete nothing.
fn destroy(app: &App, service: Option<&str>) -> Result<String, String> {
    match service {
        Some(service) => {
            let dirs: Vec<std::path::PathBuf> = ["config", "data"]
                .iter()
                .map(|base| app.install_dir.join(base).join(service))
                .collect();
            // Refuse first: media overlap, or symlinked/non-directory data dir we
            // would otherwise silently skip and call deleted.
            crate::destroy::ensure_media_outside_deletion(app, &dirs)?;
            for dir in &dirs {
                crate::destroy::ensure_deletable_dir(dir, "service data directory")?;
            }
            // Disable first; toggle failure aborts with data intact.
            toggle(app, service, Some(false)).map_err(|e| {
                format!("disabling {service} failed: {e}; its stored data was not deleted")
            })?;
            // Reload THIS install's .env, never App::load()'s env-resolved install.
            let app = reload_same_install(app).map_err(|e| {
                format!(
                    "{service} was disabled, but reloading its configuration \
                     failed: {e}; its stored data was not deleted"
                )
            })?;
            // Proof no managed container remains (survivor removed by verified ID;
            // still-present/unverifiable refuses deletion).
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
            // Ownership guard: never destroy for a non-nyams-looking install dir.
            crate::destroy::validate(app, false)?;
            let dirs: Vec<std::path::PathBuf> = ["config", "data"]
                .iter()
                .map(|base| app.install_dir.join(base))
                .collect();
            crate::destroy::ensure_media_outside_deletion(app, &dirs)?;
            for dir in &dirs {
                crate::destroy::ensure_deletable_dir(dir, "stack data directory")?;
            }
            // A directory named podman-compose.yml would survive remove_file and
            // strand a broken install; refuse up front.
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
            // Missing compose + containers running/unverifiable refuses, data intact.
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

/// Reload from own `.env`, same install/podman client: `App::load()` could
/// silently switch installs mid-operation.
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
        // Every non-string service must 400, destroy above all: never None=whole stack.
        for body in [
            r#"{"kind":"destroy","service":123,"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":true,"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":{},"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":null,"confirm":"nyams"}"#,
            r#"{"kind":"destroy","service":"","confirm":"nyams"}"#,
            r#"{"kind":"start","service":123}"#,
            r#"{"kind":"stop","service":["sonarr"]}"#,
            r#"{"kind":"update","service":1.5}"#,
            r#"{"kind":"toggle","service":"sonarr","enabled":"false"}"#,
            r#"{"kind":"toggle","service":"sonarr","enabled":0}"#,
            r#"{"kind":"destroy","service":"sonarr","confirm":123}"#,
            r#"{"kind":"restore","confirm":"restore","file":123}"#,
            r#"{"kind":"backup","service":"sonarr"}"#,
            r#"{"kind":"configure","service":"sonarr"}"#,
            r#"{"kind":"restore","service":"sonarr","confirm":"restore","file":"x.tar.gz"}"#,
            r#"{"kind":"start","enabled":true}"#,
            r#"{"kind":"start","confirm":"nyams"}"#,
            // podman-migrate is unscoped: fields must not dress it as per-service.
            r#"{"kind":"podman-migrate","service":"sonarr","confirm":"migrate"}"#,
            r#"{"kind":"podman-migrate","enabled":true,"confirm":"migrate"}"#,
            r#"{"kind":"podman-migrate","file":"x.tar.gz","confirm":"migrate"}"#,
            r#"{"kind":"podman-migrate","confirm":123}"#,
            r#"{"kind":"start","bogus":1}"#,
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
        // Confirm value enforced in action(), before any job.
        let migrate = parse_action(br#"{"kind":"podman-migrate","confirm":"migrate"}"#).unwrap();
        assert_eq!(migrate.service, None);
        assert_eq!(migrate.confirm.as_deref(), Some(nyams_podman::PAUSE_PROCESS_CONFIRM));
    }

    #[test]
    fn known_service_allowlist() {
        assert!(is_known_service("sonarr", &[]));
        // Catalog alternatives must be manageable/loggable, not
        // "unknown service" (stale duplicate list regression).
        for svc in ["holyarrs", "unarr", "scryer", "ferrofin", "gluetun"] {
            assert!(is_known_service(svc, &[]), "{svc}");
        }
        assert!(is_known_service("watchtower", &[]));
        assert!(!is_known_service("not-a-service", &[]));
        assert!(is_known_service("mine", &["mine".to_string()]));
        assert!(!is_known_service("yours", &["mine".to_string()]));
    }

    #[test]
    fn operations_queue_serializes_exclusive_and_parallelizes_services() {
        // Unique dir: queue is process-global, file lock is real.
        let dir = std::env::temp_dir().join(format!(
            "nyams-op-queue-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let order = Arc::new(Mutex::new(Vec::<String>::new()));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));

        // Enable Ferrofin (exclusive) blocks on the test latch.
        let o = order.clone();
        let rx = release_rx.clone();
        let first = submit_op(
            "Enable ferrofin", "toggle:ferrofin:Some(true):",
            op_scope("toggle", Some("ferrofin")), &dir,
            Box::new(move || {
                o.lock().unwrap().push("enable-start".into());
                let _ = rx.lock().unwrap().recv();
                o.lock().unwrap().push("enable-end".into());
            }),
        ).unwrap();
        assert_eq!(first.position, 0);
        // Make primary queues behind it instead of 409ing.
        let o = order.clone();
        let second = submit_op(
            "Make ferrofin primary", "primary:ferrofin:None:",
            op_scope("primary", Some("ferrofin")), &dir,
            Box::new(move || o.lock().unwrap().push("primary".into())),
        ).unwrap();
        assert_eq!(second.position, 1);
        assert_eq!(second.running, vec!["Enable ferrofin".to_string()]);
        // Identical queued op coalesces.
        let dup = submit_op(
            "Make ferrofin primary", "primary:ferrofin:None:",
            op_scope("primary", Some("ferrofin")), &dir,
            Box::new(|| panic!("deduped op must not run")),
        ).unwrap();
        assert!(dup.deduped && dup.id == second.id);
        // Snapshot shows running + queued for Activity.
        let snap = operations_snapshot();
        assert!(snap.iter().any(|j| j["status"] == "running" && j["label"] == "Enable ferrofin"));
        assert!(snap.iter().any(|j| j["status"] == "queued" && j["label"] == "Make ferrofin primary"));
        release_tx.send(()).unwrap();
        // Wait for drain: install lock released, queue empty.
        for _ in 0..200 {
            if operations_snapshot().is_empty() { break; }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(operations_snapshot().is_empty());
        assert_eq!(
            *order.lock().unwrap(),
            vec!["enable-start", "enable-end", "primary"],
            "exclusive ops run FIFO, never overlapping"
        );

        // Independent services run in parallel; same service serializes.
        let started = Arc::new(Mutex::new(Vec::<String>::new()));
        let (rel2_tx, rel2_rx) = std::sync::mpsc::channel::<()>();
        let rel2_rx = Arc::new(Mutex::new(rel2_rx));
        for svc in ["sonarr", "radarr"] {
            let st = started.clone();
            let rx = rel2_rx.clone();
            let name = svc.to_string();
            let sub = submit_op(
                &format!("Start {svc}"), &format!("start:{svc}"),
                op_scope("start", Some(svc)), &dir,
                Box::new(move || {
                    st.lock().unwrap().push(name);
                    let _ = rx.lock().unwrap().recv();
                }),
            ).unwrap();
            assert_eq!(sub.position, 0, "{svc} should start immediately");
        }
        // Same service again: queued behind the running sonarr op.
        let sub = submit_op(
            "Restart sonarr", "restart:sonarr",
            op_scope("restart", Some("sonarr")), &dir,
            Box::new(|| {}),
        ).unwrap();
        assert_eq!(sub.position, 2);
        for _ in 0..200 {
            if started.lock().unwrap().len() == 2 { break; }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(started.lock().unwrap().len(), 2, "both services running in parallel");
        let _ = rel2_tx.send(());
        let _ = rel2_tx.send(());
        for _ in 0..200 {
            if operations_snapshot().is_empty() { break; }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(operations_snapshot().is_empty());

        // Panic in a job must not wedge the queue or hold install lock.
        submit_op("Boom", "boom", OpScope::exclusive(), &dir,
                  Box::new(|| panic!("job blew up"))).unwrap();
        for _ in 0..200 {
            if operations_snapshot().is_empty() { break; }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(operations_snapshot().is_empty());

        // CLI-held install lock: synchronous 409 naming the holder.
        let cli = InstallLock::try_acquire(&dir, "nyams update").unwrap();
        match submit_op("Start stack", "start:stack", OpScope::exclusive(), &dir, Box::new(|| {})) {
            Err(b) => {
                let (status, _, body) = job_busy_reply(b);
                assert_eq!(status, 409);
                assert!(body.contains("nyams update"), "{body}");
            }
            Ok(_) => panic!("op queued while CLI held the install lock"),
        }
        drop(cli);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn set_of(names: &[&str], declared: Option<&str>) -> crate::stack::EnabledSet {
        crate::stack::EnabledSet {
            services: names.iter().map(|n| n.to_string()).collect(),
            primary_media: effective_primary(
                &names.iter().map(|n| n.to_string()).collect(),
                declared,
                "jellyfin",
            ),
            declared_primary: declared.map(str::to_string),
            explicit: true,
            warnings: Vec::new(),
            legacy_enabled_services_present: false,
        }
    }

    #[test]
    fn media_toggle_is_set_membership_not_xor() {
        // Enabling Plex keeps Jellyfin enabled and primary.
        let current = set_of(&["jellyfin", "sonarr"], Some("jellyfin"));
        let plan = plan_set_toggle(&current, "plex", Some(true));
        assert!(plan.want && plan.changed);
        assert_eq!(canonical_set(&plan.services), vec!["jellyfin", "plex", "sonarr"]);
        assert_eq!(plan.declared_primary.as_deref(), Some("jellyfin"));

        // Disabling a secondary touches neither primary nor rest of set.
        let both = set_of(&["jellyfin", "plex", "sonarr"], Some("jellyfin"));
        let plan = plan_set_toggle(&both, "plex", Some(false));
        assert_eq!(canonical_set(&plan.services), vec!["jellyfin", "sonarr"]);
        assert_eq!(plan.declared_primary.as_deref(), Some("jellyfin"));

        // Disabling primary re-declares fallback in the same write.
        let plan = plan_set_toggle(&both, "jellyfin", Some(false));
        assert_eq!(canonical_set(&plan.services), vec!["plex", "sonarr"]);
        assert_eq!(plan.declared_primary.as_deref(), Some("plex"));
        assert_eq!(
            effective_primary(&plan.services, plan.declared_primary.as_deref(), "jellyfin")
                .as_deref(),
            Some("plex")
        );

        let none = set_of(&["sonarr"], None);
        let plan = plan_set_toggle(&none, "silo", None);
        assert_eq!(plan.declared_primary.as_deref(), Some("silo"));
        let plan = plan_set_toggle(&both, "plex", None);
        assert!(!plan.want);
        assert!(!plan.services.contains("plex"));
        let plan = plan_set_toggle(&both, "plex", Some(true));
        assert!(!plan.changed);
    }

    #[test]
    fn primary_enables_and_declares_without_disabling_others() {
        let current = set_of(&["jellyfin", "sonarr"], Some("jellyfin"));
        let plan = plan_primary(&current, "plex");
        assert_eq!(canonical_set(&plan.services), vec!["jellyfin", "plex", "sonarr"]);
        assert_eq!(plan.declared_primary.as_deref(), Some("plex"));
        let current = set_of(&["jellyfin", "plex"], Some("plex"));
        assert!(!plan_primary(&current, "plex").changed);
    }

    #[test]
    fn canonical_patch_follows_the_set() {
        let services: BTreeSet<String> =
            ["plex", "sonarr"].iter().map(|n| n.to_string()).collect();
        let patch = canonical_set_patch(&services, Some("jellyfin"), "jellyfin");
        assert!(patch.get("ENABLED_SERVICES").is_none(), "{patch}");
        assert_eq!(patch["MEDIA_SERVICE"], json!("plex"));
        assert_eq!(patch["MEDIA_SERVER_ENABLED"], json!(true));
        assert_eq!(patch["SONARR_ENABLED"], json!(true));
        assert_eq!(patch["RADARR_ENABLED"], json!(false));
        assert_eq!(patch["MEDIA_SERVERS_ENABLED"], json!("plex"));
        assert_eq!(patch["PRIMARY_MEDIA_SERVER"], json!("plex"));
        let services: BTreeSet<String> = ["sonarr"].iter().map(|n| n.to_string()).collect();
        let patch = canonical_set_patch(&services, Some("plex"), "jellyfin");
        assert_eq!(patch["MEDIA_SERVICE"], json!("plex"));
        assert_eq!(patch["MEDIA_SERVER_ENABLED"], json!(false));
        assert_eq!(patch["MEDIA_SERVERS_ENABLED"], json!("none"));
        assert_eq!(patch["PRIMARY_MEDIA_SERVER"], json!("none"));
    }

    #[test]
    fn lan_toggle_is_per_service() {
        let (lan, want) = plan_lan_toggle("", "jellyfin", None).unwrap();
        assert!(!want && !lan.contains("jellyfin") && lan.contains("seerr"));
        let (lan, want) = plan_lan_toggle("", "sonarr", Some(true)).unwrap();
        assert!(want && lan.contains("sonarr") && lan.contains("jellyfin"));
        // Explicit none differs from absent/default.
        let (lan, want) = plan_lan_toggle("none", "plex", Some(true)).unwrap();
        assert!(want && lan.len() == 1 && lan.contains("plex"));
        assert!(plan_lan_toggle("", "unpackerr", Some(true)).is_err());
        assert!(plan_lan_toggle("", "gluetun", Some(true)).is_err());
    }

    #[test]
    fn ram_warning_only_when_media_set_is_heavy() {
        let one: BTreeSet<String> = ["jellyfin"].iter().map(|n| n.to_string()).collect();
        assert!(media_ram_warning(&one, Some(4_000_000_000)).is_none());
        let two: BTreeSet<String> =
            ["jellyfin", "ferrofin"].iter().map(|n| n.to_string()).collect();
        assert!(media_ram_warning(&two, Some(12_000_000_000)).is_none());
        let warn = media_ram_warning(&two, Some(2_000_000_000)).unwrap();
        assert!(warn.contains("RAM warning") && warn.contains("950 MB"), "{warn}");
        let three: BTreeSet<String> = ["jellyfin", "plex", "silo"]
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert!(media_ram_warning(&three, None).is_some());
    }

    #[test]
    fn config_submission_splits_set_keys_strictly() {
        let (form, change) = split_config_submission(
            br#"{"TZ":"UTC","MEDIA_SERVERS_ENABLED":"jellyfin,plex","PRIMARY_MEDIA_SERVER":"plex","_primary_media_server":"jellyfin"}"#,
        )
        .unwrap();
        assert_eq!(form, json!({"TZ": "UTC"}));
        let change = change.unwrap();
        assert_eq!(
            canonical_set(change.media.as_ref().unwrap()),
            vec!["jellyfin", "plex"]
        );
        assert!(change.full.is_none());
        assert_eq!(change.primary, Some(Some("plex".to_string())));
        // MEDIA_VAAPI is a plain form key: rides through untouched.
        let (form, change) = split_config_submission(
            br#"{"MEDIA_VAAPI":"off","MEDIA_SERVERS_ENABLED":"jellyfin","PRIMARY_MEDIA_SERVER":"jellyfin"}"#,
        )
        .unwrap();
        assert_eq!(form, json!({"MEDIA_VAAPI": "off"}));
        assert!(change.is_some());
        let (form, change) =
            split_config_submission(br#"{"MEDIA_VAAPI":"on"}"#).unwrap();
        assert_eq!(form, json!({"MEDIA_VAAPI": "on"}));
        assert!(change.is_none());
        let (_, change) =
            split_config_submission(br#"{"MEDIA_SERVERS_ENABLED":"none"}"#).unwrap();
        assert!(change.unwrap().media.unwrap().is_empty());
        let (_, change) = split_config_submission(br#"{"TZ":"UTC"}"#).unwrap();
        assert!(change.is_none());
        // Legacy full set parses, read-migrated, never written back.
        let (_, change) = split_config_submission(
            br#"{"ENABLED_SERVICES":"jellyfin,plex,sonarr","PRIMARY_MEDIA_SERVER":"plex"}"#,
        )
        .unwrap();
        let change = change.unwrap();
        assert_eq!(
            canonical_set(change.full.as_ref().unwrap()),
            vec!["jellyfin", "plex", "sonarr"]
        );
        // Agreeing spellings accepted; disagreeing is a conflict, never merged.
        assert!(split_config_submission(
            br#"{"ENABLED_SERVICES":"plex,sonarr","MEDIA_SERVERS_ENABLED":"plex"}"#
        )
        .is_ok());
        let err = split_config_submission(
            br#"{"ENABLED_SERVICES":"jellyfin,sonarr","MEDIA_SERVERS_ENABLED":"plex"}"#,
        )
        .unwrap_err();
        assert!(err.contains("conflicting"), "{err}");
        for body in [
            &br#"{"ENABLED_SERVICES":"jellyfin,watchtower"}"#[..],
            br#"{"ENABLED_SERVICES":"gluetun"}"#,
            br#"{"ENABLED_SERVICES":"banana"}"#,
            br#"{"ENABLED_SERVICES":42}"#,
            br#"{"MEDIA_SERVERS_ENABLED":"sonarr"}"#,
            br#"{"MEDIA_SERVERS_ENABLED":"none,plex"}"#,
            br#"{"MEDIA_SERVERS_ENABLED":42}"#,
            br#"{"PRIMARY_MEDIA_SERVER":"sonarr"}"#,
        ] {
            assert!(split_config_submission(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn set_write_round_trips_through_config_load() {
        // Persisted .env reloads with ONE spelling, never ENABLED_SERVICES.
        let root = std::env::temp_dir()
            .join(format!("nyams-dash-set-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let install = root.join("nyams");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(root.join("media")).unwrap();
        std::fs::write(install.join(".env"), "PUID=1000\nPGID=1000\n").unwrap();
        let mut cfg =
            nyams_config::Config::defaults(&nyams_config::DefaultsCtx::detect());
        cfg.media_directory = root.join("media");
        cfg.install_directory = install.clone();
        cfg.tz = "UTC".into();
        cfg.puid = 1000;
        cfg.pgid = 1000;
        let app = App {
            env_path: install.join(".env"),
            podman: nyams_podman::Podman::for_install(install.clone())
                .with_binary("/nonexistent/podman-nyams-test"),
            cfg,
            install_dir: install.clone(),
        };
        let plan = SetPlan {
            services: ["plex", "sonarr"].iter().map(|n| n.to_string()).collect(),
            declared_primary: Some("plex".into()),
            want: true,
            changed: true,
        };
        save_set(&app, &plan).unwrap();
        let env = std::fs::read_to_string(&app.env_path).unwrap();
        assert!(!env.contains("ENABLED_SERVICES"), "{env}");
        assert!(env.contains("MEDIA_SERVERS_ENABLED="), "{env}");
        let loaded = nyams_config::Config::load(&app.env_path).unwrap();
        let set = crate::stack::enabled_set(&loaded).unwrap();
        assert_eq!(canonical_set(&set.services), vec!["plex", "sonarr"]);
        assert_eq!(set.primary_media.as_deref(), Some("plex"));

        let app2 = App { cfg: loaded, ..App {
            env_path: app.env_path.clone(),
            podman: app.podman.clone(),
            cfg: nyams_config::Config::defaults(&nyams_config::DefaultsCtx::detect()),
            install_dir: install,
        } };
        let current = crate::stack::enabled_set(&app2.cfg).unwrap();
        let plan = plan_set_toggle(&current, "plex", Some(false));
        assert_eq!(plan.declared_primary, None);
        save_set(&app2, &plan).unwrap();
        let env = std::fs::read_to_string(&app2.env_path).unwrap();
        assert!(!env.contains("ENABLED_SERVICES"), "{env}");
        let loaded = nyams_config::Config::load(&app2.env_path).unwrap();
        let set = crate::stack::enabled_set(&loaded).unwrap();
        assert_eq!(canonical_set(&set.services), vec!["sonarr"]);
        assert_eq!(set.primary_media, None);
        let _ = std::fs::remove_dir_all(&root);
    }


    #[test]
    fn config_api_canonical_only_and_legacy_submission_migrates() {
        let root = std::env::temp_dir()
            .join(format!("nyams-dash-canonical-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let install = root.join("nyams");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(root.join("media")).unwrap();
        std::fs::write(install.join(".env"), "PUID=1000\nPGID=1000\n").unwrap();
        let mut cfg =
            nyams_config::Config::defaults(&nyams_config::DefaultsCtx::detect());
        cfg.media_directory = root.join("media");
        cfg.install_directory = install.clone();
        cfg.tz = "UTC".into();
        cfg.puid = 1000;
        cfg.pgid = 1000;
        cfg.sonarr_enabled = true;
        cfg.seerr_enabled = true;
        let app = App {
            env_path: install.join(".env"),
            podman: nyams_podman::Podman::for_install(install.clone())
                .with_binary("/nonexistent/podman-nyams-test"),
            cfg,
            install_dir: install.clone(),
        };
        let body: Value = serde_json::from_str(&config_json_with_set(&app)).unwrap();
        assert_eq!(body["MEDIA_SERVERS_ENABLED"], json!("jellyfin"));
        assert_eq!(body["PRIMARY_MEDIA_SERVER"], json!("jellyfin"));
        assert_eq!(body["_primary_media_server"], json!("jellyfin"));
        assert!(body.get("ENABLED_SERVICES").is_none(), "{body}");

        // Media key leaves non-media membership untouched.
        save_config_with_set(
            &app,
            br#"{"MEDIA_SERVERS_ENABLED":"jellyfin,plex","PRIMARY_MEDIA_SERVER":"plex"}"#,
        )
        .unwrap();
        let env = std::fs::read_to_string(&app.env_path).unwrap();
        assert!(!env.contains("ENABLED_SERVICES"), "{env}");
        let loaded = nyams_config::Config::load(&app.env_path).unwrap();
        let set = crate::stack::enabled_set(&loaded).unwrap();
        assert_eq!(set.media_servers(), vec!["jellyfin", "plex"]);
        assert_eq!(set.primary_media.as_deref(), Some("plex"));
        assert!(set.contains("sonarr") && set.contains("seerr"), "{set:?}");

        // Legacy POST read-migrated, persisted canonically.
        let app2 = App {
            cfg: loaded,
            env_path: app.env_path.clone(),
            podman: app.podman.clone(),
            install_dir: install,
        };
        save_config_with_set(
            &app2,
            br#"{"ENABLED_SERVICES":"emby,radarr","PRIMARY_MEDIA_SERVER":"emby"}"#,
        )
        .unwrap();
        let env = std::fs::read_to_string(&app2.env_path).unwrap();
        assert!(!env.contains("ENABLED_SERVICES"), "{env}");
        let loaded = nyams_config::Config::load(&app2.env_path).unwrap();
        let set = crate::stack::enabled_set(&loaded).unwrap();
        assert_eq!(canonical_set(&set.services), vec!["emby", "radarr"]);
        assert_eq!(set.primary_media.as_deref(), Some("emby"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn primary_and_lan_actions_parse_strictly() {
        let ok = parse_action(br#"{"kind":"primary","service":"plex"}"#).unwrap();
        assert_eq!(ok.kind, "primary");
        assert!(parse_action(br#"{"kind":"primary","service":"plex","enabled":true}"#).is_err());
        assert!(parse_action(br#"{"kind":"primary"}"#).is_err());
        let ok = parse_action(br#"{"kind":"lan","service":"sonarr","enabled":true}"#).unwrap();
        assert_eq!(ok.enabled, Some(true));
        assert!(parse_action(br#"{"kind":"lan","service":"sonarr","enabled":"yes"}"#).is_err());
    }

    #[test]
    fn gluetun_disable_expands_to_tenants_first() {
        let plain = json!({"USE_PROWLARR_VPN": false, "USE_SABNZBD_VPN": false});
        assert_eq!(vpn_tenants(&plain), vec!["qbittorrent"]);
        let routed = json!({"USE_PROWLARR_VPN": true, "USE_SABNZBD_VPN": true});
        assert_eq!(vpn_tenants(&routed), vec!["qbittorrent", "prowlarr", "sabnzbd"]);
        let prowlarr_only = json!({"USE_PROWLARR_VPN": true});
        assert_eq!(vpn_tenants(&prowlarr_only), vec!["qbittorrent", "prowlarr"]);
        // Tenants removed before gluetun, never stranded in dead netns.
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
        // External/disabled tenants removed, never restarted locally.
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
            // Substitute project/install-id into canned ps; legacy ps is empty.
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
        // Missing compose + containers up: config/data must survive Destroy.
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
        // Media under install/config or config/<svc> must refuse before touching anything.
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
