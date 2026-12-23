//! `GET /api/state` payload for the Preact dashboard.
//!
//! Shape is a superset of the demo object in `nyams-preact-ui/app.js`
//! (lines 6-45): every demo key is emitted with the demo's name/type,
//! plus the integration aliases (`label`/`cpu`/`mem` on services,
//! `status` on doctor rows, `machine{...}`) so both consumers work.
//!
//! Contracts with sibling modules:
//! - `crate::jobs::list_in(&app.install_dir) -> Vec<serde_json::Value>`, already shaped
//!   `{id,label,status,when,detail}` (passed through untouched).
//! - `crate::doctor_ops::outcomes(&App) -> Vec<nyams_doctor::doctor::Outcome>`.
//!
//! Engine failure is data, not a crash: `engineError` carries the
//! message, local services report `state:"unknown"`, and the rest of
//! the payload (config, jobs, doctor, disk) is still real.
//! Healthy results are cached 5s behind one mutex held across the
//! build, so concurrent polls single-flight instead of stampeding
//! podman/doctor. A body with an engine error is NEVER served from
//! cache to a later poll: it reprobes, so the fix queue clears on
//! the first poll after podman recovers (reboot/migrate) instead of
//! presenting a stale "Podman is not responding" as current.
//! `generatedAt`/`checkedAt` (unix seconds, the probe time) +
//! `cacheAgeMs`/`ageSeconds`/`cached` say how old a body is and
//! whether it was served from cache. `?fresh=1` bypasses the 5s
//! TTL (see `state_json_fresh`) but is rate-limited to one build
//! per second, concurrent probes coalescing single-flight, so a
//! hammering client cannot fan out podman/doctor probes. Long
//! attention/doctor details are truncated in `detail`/
//! `label` with the full text in `detailFull` for expand-on-click.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use nyams_config::Mode;
use nyams_doctor::doctor::Status;
use nyams_podman::{ContainerState, ContainerStats, ContainerStatus};
use serde_json::{json, Value};

use crate::App;

const CACHE_TTL: Duration = Duration::from_secs(5);

/// Minimum interval between state builds a `?fresh=1` probe may
/// force. Fresh bypasses `CACHE_TTL`, not this: a fresh probe
/// inside the window is served the cached body (labelled
/// `cached: true`), so sequential hammering is capped at one
/// build/sec and concurrent probes coalesce on the cache lock
/// instead of fanning out podman/doctor work.
const FRESH_MIN_INTERVAL: Duration = Duration::from_secs(1);

struct Cached {
    key: String,
    at: Instant,
    body: String,
    engine_error: bool,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

/// Stamp how old this body is, so a cached payload can never
/// masquerade as a fresh probe. `generatedAt`/`checkedAt` are set
/// at build (probe) time; `cacheAgeMs`/`ageSeconds`/`cached` are
/// rewritten on every serve.
fn with_serve_stamp(body: &str, age: Duration, cached: bool) -> String {
    match serde_json::from_str::<Value>(body) {
        Ok(mut v) => {
            v["cacheAgeMs"] = json!(age.as_millis() as u64);
            v["ageSeconds"] = json!(age.as_millis() as f64 / 1000.0);
            v["cached"] = json!(cached);
            v.to_string()
        }
        Err(_) => body.to_string(),
    }
}

/// May this call reuse the cached body? A body built while this
/// call waited on the lock is fresher than the call, so it always
/// coalesces (single-flight, fresh probes included). An
/// engine-error body is never reused by a later poll, fresh or
/// not. Otherwise fresh probes reuse only inside
/// `FRESH_MIN_INTERVAL` (rate limit); normal polls reuse inside
/// `CACHE_TTL`.
fn reuse_cached(
    fresh: bool,
    engine_error: bool,
    age: Duration,
    built_while_waiting: bool,
) -> bool {
    if built_while_waiting {
        return true;
    }
    if engine_error {
        return false;
    }
    age < if fresh { FRESH_MIN_INTERVAL } else { CACHE_TTL }
}

/// Cached, single-flight state JSON (normal poll; see
/// `state_json_fresh`).
pub fn state_json(app: &App) -> String {
    state_json_fresh(app, false)
}

/// Cached, single-flight state JSON. The lock is held while building:
/// waiters block, then reuse the body built while they waited
/// (even an error body — it is fresher than their call). A later
/// poll never reuses an engine-error body: it reprobes podman, so
/// recovery (reboot, migrate, podman coming back) clears the fix
/// queue on the next poll instead of after a TTL. Healthy bodies
/// keep the 5s TTL, except `fresh` (the UI's `?fresh=1` probe)
/// bypasses that TTL subject to `FRESH_MIN_INTERVAL`: at most one
/// forced build per second, concurrent fresh probes coalescing
/// onto the one build, and a rate-limited fresh probe honestly
/// labelled `cached: true` with its age.
pub fn state_json_fresh(app: &App, fresh: bool) -> String {
    let call_start = Instant::now();
    let key = format!("{}|{}", app.install_dir.display(), app.env_path.display());
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_ref() {
        let built_while_waiting = c.at >= call_start;
        if c.key == key && reuse_cached(fresh, c.engine_error, c.at.elapsed(), built_while_waiting)
        {
            // Built while waiting = probed after this call arrived,
            // so it is not "cached" from the caller's viewpoint.
            return with_serve_stamp(&c.body, c.at.elapsed(), !built_while_waiting);
        }
    }
    let (body, engine_error) = build(app);
    *guard = Some(Cached {
        key,
        at: Instant::now(),
        body: body.clone(),
        engine_error,
    });
    with_serve_stamp(&body, Duration::ZERO, false)
}

// ---------------------------------------------------------------- catalog

struct Svc {
    name: String,
    label: &'static str,
    description: &'static str,
    /// Catalog web-UI port (local mode); None = background service.
    port: Option<u16>,
    enabled: bool,
    mode: Mode,
    external_url: String,
    /// Per-service "wiring inputs present" (see `configured` below).
    configured: bool,
    /// Show even when disabled (core stack); extras only when on/present.
    core: bool,
}

fn catalog(app: &App, configured: bool) -> Vec<Svc> {
    let c = &app.cfg;
    let (media_label, media_port, media_desc) = match c.media_service.as_str() {
        "silo" => ("Silo", Some(8090), "Watch movies and shows"),
        "plex" => ("Plex", Some(32400), "Watch movies and shows"),
        _ => ("Jellyfin", Some(8096), "Watch movies and shows"),
    };
    // Local Arr/Prowlarr/Bazarr need their API key before reconcile can
    // wire them; external ones need URL + key. Everything else just
    // needs a saved config (local) or a URL (external).
    let keyed = |mode: Mode, url: &str, key: &str| match mode {
        Mode::Local => configured && !key.is_empty(),
        Mode::External => !url.is_empty() && !key.is_empty(),
    };
    let plain = |mode: Mode, url: &str| match mode {
        Mode::Local => configured,
        Mode::External => !url.is_empty(),
    };
    vec![
        Svc { name: c.media_service.clone(), label: media_label, description: media_desc,
              port: media_port, enabled: c.media_server_enabled, mode: c.media_server_mode,
              external_url: c.media_server_external_url.clone(),
              configured: plain(c.media_server_mode, &c.media_server_external_url), core: true },
        Svc { name: "sonarr".into(), label: "Sonarr", description: "TV shows — search and organize",
              port: Some(8989), enabled: c.sonarr_enabled, mode: c.sonarr_mode,
              external_url: c.sonarr_external_url.clone(),
              configured: keyed(c.sonarr_mode, &c.sonarr_external_url, &c.sonarr_external_api_key), core: true },
        Svc { name: "radarr".into(), label: "Radarr", description: "Movies — search and organize",
              port: Some(7878), enabled: c.radarr_enabled, mode: c.radarr_mode,
              external_url: c.radarr_external_url.clone(),
              configured: keyed(c.radarr_mode, &c.radarr_external_url, &c.radarr_external_api_key), core: true },
        Svc { name: "lidarr".into(), label: "Lidarr", description: "Music — search and organize",
              port: Some(8686), enabled: c.lidarr_enabled, mode: c.lidarr_mode,
              external_url: c.lidarr_external_url.clone(),
              configured: keyed(c.lidarr_mode, &c.lidarr_external_url, &c.lidarr_external_api_key), core: true },
        Svc { name: "prowlarr".into(), label: "Prowlarr", description: "Indexer manager for Sonarr/Radarr",
              port: Some(9696), enabled: c.prowlarr_enabled, mode: c.prowlarr_mode,
              external_url: c.external_prowlarr_url.clone(),
              configured: keyed(c.prowlarr_mode, &c.external_prowlarr_url, &c.external_prowlarr_api_key), core: true },
        Svc { name: "qbittorrent".into(), label: "qBittorrent", description: "Torrent download client",
              port: Some(8081), enabled: c.qbittorrent_enabled, mode: c.qbittorrent_mode,
              external_url: c.qbittorrent_external_url.clone(),
              configured: plain(c.qbittorrent_mode, &c.qbittorrent_external_url), core: true },
        Svc { name: "sabnzbd".into(), label: "SABnzbd", description: "Usenet download client",
              port: Some(8080), enabled: c.sabnzbd_enabled, mode: c.sabnzbd_mode,
              external_url: c.sabnzbd_external_url.clone(),
              configured: keyed(c.sabnzbd_mode, &c.sabnzbd_external_url, &c.sabnzbd_api_key), core: false },
        Svc { name: "bazarr".into(), label: "Bazarr", description: "Subtitles for Sonarr/Radarr",
              port: Some(6767), enabled: c.bazarr_enabled, mode: c.bazarr_mode,
              external_url: c.bazarr_external_url.clone(),
              configured: keyed(c.bazarr_mode, &c.bazarr_external_url, &c.bazarr_external_api_key), core: true },
        Svc { name: "seerr".into(), label: "Seerr", description: "Request movies and shows",
              port: Some(5055), enabled: c.seerr_enabled, mode: Mode::Local,
              external_url: String::new(), configured, core: true },
        Svc { name: "flaresolverr".into(), label: "FlareSolverr", description: "Cloudflare challenge solver for indexers",
              port: Some(8191), enabled: c.flaresolverr_enabled, mode: c.flaresolverr_mode,
              external_url: c.flaresolverr_external_url.clone(),
              configured: plain(c.flaresolverr_mode, &c.flaresolverr_external_url), core: true },
        Svc { name: "unpackerr".into(), label: "Unpackerr", description: "Extracts completed downloads for Sonarr/Radarr",
              port: None, enabled: c.unpackerr_enabled, mode: Mode::Local,
              external_url: String::new(), configured, core: false },
        Svc { name: "recyclarr".into(), label: "Recyclarr", description: "Syncs TRaSH quality profiles",
              port: None, enabled: c.recyclarr_enabled, mode: Mode::Local,
              external_url: String::new(), configured, core: false },
        Svc { name: "watchtower".into(), label: "Watchtower", description: "Legacy auto-updater holding the Podman socket",
              port: None, enabled: c.watchtower_enabled, mode: Mode::Local,
              external_url: String::new(), configured, core: false },
        Svc { name: "gluetun".into(), label: "Gluetun", description: "VPN gateway for the download client",
              port: None, enabled: c.use_vpn, mode: Mode::Local,
              external_url: String::new(), configured, core: false },
    ]
}

// ---------------------------------------------------------------- helpers

fn round(v: f64, places: i32) -> Option<f64> {
    if !v.is_finite() {
        return None;
    }
    let f = 10f64.powi(places);
    Some((v * f).round() / f)
}

fn container_for<'a>(containers: &'a [ContainerStatus], service: &str) -> Option<&'a ContainerStatus> {
    containers.iter().find(|c| {
        c.service_or_name() == service || c.name == service || c.names.iter().any(|n| n == service)
    })
}

fn stats_for<'a>(
    stats: &'a [ContainerStats],
    container: &ContainerStatus,
    service: &str,
) -> Option<&'a ContainerStats> {
    stats.iter().find(|s| {
        s.name == service
            || s.name == container.name
            || container.names.iter().any(|n| n == &s.name)
            // podman stats ids may be truncated vs ps full ids.
            || (!s.id.is_empty()
                && !container.id.is_empty()
                && (container.id.starts_with(&s.id) || s.id.starts_with(&container.id)))
    })
}

/// Actual published host port for the catalog port, else catalog port.
/// qBittorrent's 6881 peer port is never the web UI.
fn published_port(container: Option<&ContainerStatus>, catalog: Option<u16>) -> Option<u16> {
    if let Some(c) = container {
        if let Some(p) = c.ports.iter().find(|p| {
            p.host_port.is_some_and(|h| h != 0 && h != 6881)
                && (catalog.is_none() || p.container_port == catalog || p.host_port == catalog)
        }) {
            return p.host_port;
        }
    }
    catalog
}

fn url_port(url: &str) -> Option<u16> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    if authority.starts_with('[') {
        return authority.split("]:").nth(1)?.parse().ok();
    }
    authority.rsplit_once(':')?.1.parse().ok()
}

/// Fix-queue rows must not dump a multi-line podman error into the
/// card (the stale-screenshot wall of text): `detail` is capped,
/// the full text rides in `detailFull` with `expandable: true` for
/// a details/expand affordance. Char-boundary safe.
const DETAIL_MAX_CHARS: usize = 240;

fn truncate_detail(detail: &str) -> (String, bool) {
    if detail.chars().count() <= DETAIL_MAX_CHARS {
        return (detail.to_string(), false);
    }
    let cut: String = detail.chars().take(DETAIL_MAX_CHARS).collect();
    (format!("{}…", cut.trim_end()), true)
}

fn attention(sev: &str, title: String, detail: String, fix: &str) -> Value {
    let (short, truncated) = truncate_detail(&detail);
    let mut item = json!({ "sev": sev, "title": title, "detail": short, "fix": fix });
    if truncated {
        item["detailFull"] = json!(detail);
        item["expandable"] = json!(true);
    }
    item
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

struct Disk {
    path: String,
    used_percent: Option<u32>,
    free_bytes: Option<u64>,
    total_bytes: Option<u64>,
}

/// `df -kP <path>` with doctor's hard timeout; media dir first,
/// install dir as fallback so a missing media mount still reports.
fn disk(app: &App) -> Disk {
    for path in [&app.cfg.media_directory, &app.install_dir] {
        let p = path.display().to_string();
        let out = nyams_doctor::doctor::host::run_timeout(
            "df",
            &["-kP", &p],
            Duration::from_secs(5),
        );
        if let Some(out) = out {
            if let Some(line) = out.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                let kb = |i: usize| cols.get(i).and_then(|v| v.parse::<u64>().ok()).map(|v| v * 1024);
                if let (Some(total), Some(free)) = (kb(1), kb(3)) {
                    let pct = cols
                        .get(4)
                        .and_then(|v| v.trim_end_matches('%').parse::<u32>().ok());
                    return Disk { path: p, used_percent: pct, free_bytes: Some(free), total_bytes: Some(total) };
                }
            }
        }
    }
    Disk {
        path: app.cfg.media_directory.display().to_string(),
        used_percent: None,
        free_bytes: None,
        total_bytes: None,
    }
}

/// Legacy wiring hints: stale Prowlarr URL overrides in .env (pasta /
/// host-loopback era) and host-mapping leftovers in the compose file.
fn stale_mapping_hints(app: &App) -> Vec<String> {
    let mut hints = Vec::new();
    for (key, url) in [
        ("SONARR_PROWLARR_URL", &app.cfg.sonarr_prowlarr_url),
        ("RADARR_PROWLARR_URL", &app.cfg.radarr_prowlarr_url),
        ("LIDARR_PROWLARR_URL", &app.cfg.lidarr_prowlarr_url),
    ] {
        let u = url.to_ascii_lowercase();
        if !u.is_empty()
            && (u.contains("host.containers.internal")
                || u.contains("127.0.0.1")
                || u.contains("localhost")
                || u.contains("pasta"))
        {
            hints.push(format!("{key}={url} points at the host, not the prowlarr service"));
        }
    }
    let compose = app.compose_path();
    if compose.metadata().is_ok_and(|m| m.len() <= 1_000_000) {
        if let Ok(raw) = std::fs::read_to_string(&compose) {
            for needle in ["host.containers.internal", "extra_hosts", "pasta"] {
                if raw.contains(needle) {
                    hints.push(format!("podman-compose.yml still contains {needle}"));
                }
            }
        }
    }
    hints
}

// ---------------------------------------------------------------- build

static DOCTOR_CACHE: Mutex<Option<(String, Instant, Vec<nyams_doctor::doctor::Outcome>)>> =
    Mutex::new(None);

/// Doctor outcomes, cached — but never across an engine-state
/// transition: the key carries the current engine verdict, so the
/// first poll after podman recovers (or breaks) re-runs doctor
/// instead of serving the pre-reboot FAIL rows for up to a minute.
/// Outcomes containing a FAIL also cache for only 10s (a fix in
/// progress should clear promptly); all-pass/warn keeps 60s.
fn doctor_outcomes_cached(
    app: &App,
    engine_error: bool,
    pause_process_failure: bool,
) -> Vec<nyams_doctor::doctor::Outcome> {
    let key = format!(
        "{}|engine_error={engine_error}|pause={pause_process_failure}",
        app.install_dir.display()
    );
    {
        let guard = DOCTOR_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((k, at, outcomes)) = guard.as_ref() {
            let ttl = if outcomes.iter().any(|o| o.status == Status::Fail) {
                Duration::from_secs(10)
            } else {
                Duration::from_secs(60)
            };
            if *k == key && at.elapsed() < ttl {
                return outcomes.clone();
            }
        }
    }
    let outcomes = crate::doctor_ops::outcomes(app);
    let mut guard = DOCTOR_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some((key, Instant::now(), outcomes.clone()));
    outcomes
}

/// (body, engine_error) — the flag drives state-cache invalidation.
fn build(app: &App) -> (String, bool) {
    let cfg = &app.cfg;
    let configured = app.env_path.exists();
    let media = cfg.media_directory.display().to_string();

    // Real podman data; failure becomes engineError, never a crash.
    let (containers, engine_error, pause_process_failure) = match app.podman.list_containers() {
        Ok(cs) => (cs, None, false),
        Err(e) => {
            let pause = e.is_pause_process_failure();
            let detail = e.detail().trim();
            let msg = if detail.is_empty() || e.to_string().contains(detail) {
                e.to_string()
            } else {
                format!("{e}: {detail}")
            };
            (Vec::new(), Some(msg), pause)
        }
    };
    // Stats degrade to null cpu/mem on failure — per-service AND
    // aggregate: a failed ps/stats must read "unknown" (null),
    // never 0% / 0 bytes, which looks like an idle healthy stack.
    // List already proved (or disproved) the engine, so a stats
    // failure doesn't mask it with a second error; it only voids
    // the numbers (`stats_known`).
    let (stats, stats_known): (Vec<ContainerStats>, bool) = if engine_error.is_none() {
        match app.podman.stats() {
            Ok(s) => (s, true),
            Err(_) => (Vec::new(), false),
        }
    } else {
        (Vec::new(), false)
    };

    // Host-network detection needs inspect (ps JSON has no network
    // mode); probe running containers in parallel, ignore failures.
    let host_net: Vec<String> = if engine_error.is_none() {
        let running: Vec<&ContainerStatus> =
            containers.iter().filter(|c| c.state.is_running()).collect();
        std::thread::scope(|scope| {
            let handles: Vec<_> = running
                .iter()
                .map(|c| {
                    scope.spawn(move || {
                        app.podman
                            .is_host_network(&c.name)
                            .unwrap_or(false)
                            .then(|| c.service_or_name().to_owned())
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
        })
    } else {
        Vec::new()
    };

    let disk = disk(app);
    let host_cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;

    // ---- services
    let mut services: Vec<Value> = Vec::new();
    let (mut n_running, mut n_stopped, mut n_external, mut n_disabled) = (0, 0, 0, 0);
    let (mut cpu_sum, mut mem_sum) = (0.0f64, 0u64);
    for svc in catalog(app, configured) {
        let container = container_for(&containers, &svc.name);
        if !svc.core && !svc.enabled && container.is_none() {
            continue; // extras appear only when enabled or actually present
        }
        let external = svc.mode == Mode::External;
        let state: &str = if !svc.enabled {
            n_disabled += 1;
            match container {
                Some(c) if c.state.is_running() => "running",
                _ => "stopped",
            }
        } else if external {
            n_external += 1;
            "external"
        } else if engine_error.is_some() {
            "unknown"
        } else {
            match container {
                Some(c) if c.state.is_running() => {
                    n_running += 1;
                    "running"
                }
                Some(c) if c.state == ContainerState::Paused => {
                    n_stopped += 1;
                    "paused"
                }
                _ => {
                    n_stopped += 1;
                    "stopped"
                }
            }
        };

        let (cpu, mem) = if external || !svc.enabled {
            (None, None)
        } else {
            match container {
                Some(c) if c.state.is_running() => match stats_for(&stats, c, &svc.name) {
                    Some(s) => {
                        if let Some(v) = s.cpu_percent.filter(|v| v.is_finite()) {
                            cpu_sum += v;
                        }
                        if let Some(v) = s.mem_used_bytes {
                            mem_sum += v;
                        }
                        (s.cpu_percent.and_then(|v| round(v, 1)), s.mem_used_bytes)
                    }
                    None => (None, None),
                },
                Some(_) => (None, Some(0)), // exists but not running (demo shape)
                None => (None, None),
            }
        };

        let port = if external {
            url_port(&svc.external_url)
        } else {
            published_port(container, svc.port)
        };
        let url: Option<String> = if !svc.enabled {
            None
        } else if external {
            (!svc.external_url.is_empty()).then(|| svc.external_url.clone())
        } else {
            port.map(|p| format!("http://127.0.0.1:{p}/"))
        };

        services.push(json!({
            "name": svc.name,
            "label": svc.label,
            "title": svc.label,
            "description": svc.description,
            "state": state,
            "rawState": container.map(|c| c.state.as_str().to_owned()),
            "status": container.map(|c| c.status.clone()),
            "mode": svc.mode.as_str(),
            "enabled": svc.enabled,
            "configured": svc.configured,
            "port": port,
            "cpu": cpu,
            "cpuPercent": cpu,
            "mem": mem,
            "memoryBytes": mem,
            "url": url,
        }));
    }

    // ---- attention
    let mut attn: Vec<Value> = Vec::new();
    if let Some(err) = &engine_error {
        if pause_process_failure {
            // Structured action for the UI button: kind + typed
            // confirm + accurate consequences. The button must
            // confirm with the user before POSTing
            // {kind:"podman-migrate", confirm:"migrate"}; the
            // backend re-checks both the confirm and the failure
            // class, single-flight, behind auth/CSRF like every
            // other action. Never auto-run, never reboot.
            let mut item = attention(
                "bad",
                "Podman pause process is broken".into(),
                format!(
                    "{err} Service states are unknown and CPU/RAM are unknown (not zero). {}",
                    nyams_podman::PAUSE_PROCESS_RECOVERY
                ),
                "Repair Podman",
            );
            item["action"] = json!("podman-migrate");
            item["confirm"] = json!(nyams_podman::PAUSE_PROCESS_CONFIRM);
            item["confirmBody"] = json!(nyams_podman::PAUSE_PROCESS_RECOVERY);
            attn.push(item);
        } else {
            attn.push(attention(
                "bad",
                "Podman is not responding".into(),
                format!("{err} Service states below may be stale or unknown."),
                "Run nyams doctor",
            ));
        }
    }
    let watchtower_running = container_for(&containers, "watchtower")
        .is_some_and(|c| c.state.is_running())
        || stats.iter().any(|s| s.name.contains("watchtower"));
    if cfg.watchtower_enabled || watchtower_running {
        attn.push(attention(
            if watchtower_running { "bad" } else { "warn" },
            "Watchtower holds the Podman socket".into(),
            "Auto-updates with no rollback. Nyams update replaces it.".into(),
            "Disable Watchtower",
        ));
    }
    if let Some(pct) = disk.used_percent.filter(|p| *p >= 85) {
        let free_gb = disk.free_bytes.map(|b| b as f64 / 1e9).unwrap_or(0.0);
        attn.push(attention(
            if pct >= 95 { "bad" } else { "warn" },
            format!("Disk {pct}% full"),
            format!("{free_gb:.0} GB free on {} — updates and downloads may fail.", disk.path),
            "Review storage",
        ));
    }
    if !host_net.is_empty() {
        attn.push(attention(
            "warn",
            "Legacy host-network containers".into(),
            format!(
                "{} service(s) still expose ports on the LAN ({}). Re-saving configuration moves them to loopback.",
                host_net.len(),
                host_net.join(", ")
            ),
            "Re-save configuration",
        ));
    } else {
        // Bridge containers publishing on 0.0.0.0 (qBit peer port excluded).
        let lan: Vec<String> = containers
            .iter()
            .filter(|c| c.state.is_running())
            .filter(|c| {
                c.ports.iter().any(|p| {
                    p.host_port.is_some_and(|h| h != 6881)
                        && matches!(p.host_ip.as_deref(), Some("0.0.0.0") | Some("::") | Some(""))
                })
            })
            .map(|c| c.service_or_name().to_owned())
            .collect();
        if !lan.is_empty() {
            attn.push(attention(
                "warn",
                "Ports exposed on the LAN".into(),
                format!("{} publish web ports beyond loopback.", lan.join(", ")),
                "Re-save configuration",
            ));
        }
    }
    if cfg.prowlarr_enabled && cfg.prowlarr_mode == Mode::External {
        let (detail, fix) = if cfg.external_prowlarr_url.is_empty() {
            ("Prowlarr is set to external but no external URL is configured; Sonarr/Radarr get no indexers.".into(),
             "Edit configuration")
        } else {
            (format!("Using external Prowlarr at {}; indexer sync to Sonarr/Radarr depends on that instance.", cfg.external_prowlarr_url),
             "Sync indexers")
        };
        attn.push(attention("warn", "Prowlarr is external".into(), detail, fix));
    }
    let hints = stale_mapping_hints(app);
    if !hints.is_empty() {
        attn.push(attention(
            "warn",
            "Stale host mappings".into(),
            format!("{}. Re-saving configuration rewires apps over the bridge network.", hints.join("; ")),
            "Re-save configuration",
        ));
    }

    // ---- doctor + jobs
    // Doctor probes every API + podman; running it on every 10s
    // dashboard poll is wasteful and churns allocations in the
    // long-lived dashboard process. Cached per install + engine
    // state (see doctor_outcomes_cached); `nyams doctor` CLI
    // always runs fresh.
    let doctor: Vec<Value> = doctor_outcomes_cached(
        app,
        engine_error.is_some(),
        pause_process_failure,
    )
    .into_iter()
    .map(|o| {
        let (status, sev) = match o.status {
            Status::Pass => ("pass", "ok"),
            Status::Warn => ("warn", "warn"),
            Status::Fail => ("fail", "bad"),
            Status::Skip => ("skip", "skip"),
        };
        // Preact renders `label` as the row text: cap it like the
        // fix queue, full text in detail/detailFull for expand.
        let (label, truncated) = truncate_detail(&o.detail);
        let mut row = json!({
            "id": o.id,
            "section": o.section.label(),
            "label": label,
            "status": status,
            "sev": sev,
            "detail": o.detail,
            "fix": o.fix,
        });
        if truncated {
            row["detailFull"] = json!(o.detail);
            row["expandable"] = json!(true);
        }
        row
    })
    .collect();
    // This install's ring, not the default dir's: records go through
    // record_in(app.install_dir), so reading list() showed empty/stale
    // Activity for any non-default install.
    let jobs = crate::jobs::list_in(&app.install_dir);

    // ---- machine / resources (podman cpu% is per-core: divide by host)
    // Unknown (null), not 0, when podman ps/stats failed: 0% CPU /
    // 0 RAM on a broken engine reads as a healthy idle stack.
    // Host facts (cpu count, host RAM, disk) stay real.
    let cpu_percent = stats_known.then(|| round(cpu_sum / host_cpus, 1)).flatten();
    let cpu_cores = stats_known.then(|| round(cpu_sum / 100.0, 2)).flatten();
    let mem_used: Option<u64> = stats_known.then_some(mem_sum);
    let host_mem = host_memory_bytes();
    let ram_percent = mem_used.and_then(|used| {
        host_mem
            .filter(|h| *h > 0)
            .and_then(|h| round(used as f64 / h as f64 * 100.0, 1))
    });

    let has_engine_error = engine_error.is_some();
    let generated_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let body = json!({
        "demo": false,
        "configured": configured,
        // When this body was probed (unix seconds) + cacheAgeMs /
        // ageSeconds / cached stamped at serve time: stale data is
        // labelled, never presented as current. `checkedAt` is the
        // same probe instant as `generatedAt` (UI-facing alias).
        "generatedAt": generated_at,
        "checkedAt": generated_at,
        "cached": false,
        "ageSeconds": 0.0,
        "cacheAgeMs": 0,
        "engineError": engine_error,
        // Machine-readable failure class + recovery offer for the
        // UI: "pause-process" is the only kind with a button, and
        // it still requires the typed confirm in the POST.
        "engineErrorKind": if pause_process_failure {
            json!("pause-process")
        } else if engine_error.is_some() {
            json!("podman")
        } else {
            Value::Null
        },
        "podmanRecovery": if pause_process_failure {
            json!({
                "kind": "pause-process",
                "action": "podman-migrate",
                "confirm": nyams_podman::PAUSE_PROCESS_CONFIRM,
                "title": "Repair Podman",
                "detail": nyams_podman::PAUSE_PROCESS_RECOVERY,
            })
        } else {
            Value::Null
        },
        "version": env!("CARGO_PKG_VERSION"),
        "mediaDirectory": media.clone(),
        "summary": {
            "total": services.len(),
            "running": n_running,
            "stopped": n_stopped,
            "external": n_external,
            "disabled": n_disabled,
        },
        "resources": {
            "cpuPercent": cpu_percent,
            "cpuCores": cpu_cores,
            "hostCpuCount": host_cpus as u64,
            "memoryBytes": mem_used,
            "hostMemoryBytes": host_mem,
            "diskUsedPercent": disk.used_percent,
            "diskFreeBytes": disk.free_bytes,
        },
        "machine": {
            "cpu": { "percent": cpu_percent, "cores": cpu_cores, "hostCores": host_cpus as u64 },
            "ram": { "usedBytes": mem_used, "hostBytes": host_mem, "percent": ram_percent },
            "disk": {
                "path": disk.path,
                "usedPercent": disk.used_percent,
                "freeBytes": disk.free_bytes,
                "totalBytes": disk.total_bytes,
            },
            "media": media,
        },
        "attention": attn,
        "services": services,
        "jobs": jobs,
        "doctor": doctor,
    });
    (body.to_string(), has_engine_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    /// Tests calling `state_json*` share the global one-slot cache;
    /// serialize them so parallel tests with different install keys
    /// cannot evict each other's entry mid-assertion.
    static STATE_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// App whose podman is a fake script; `ps_body`/`stats_body` are
    /// sh fragments. Logs every argv to calls.log.
    fn fake_app(tag: &str, ps_body: &str, stats_body: &str) -> (App, PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-state-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("podman");
        let ps_body = ps_body.replace("{DIR}", &dir.display().to_string());
        let stats_body = stats_body.replace("{DIR}", &dir.display().to_string());
        let body = format!(
            "#!/bin/sh\necho \"$@\" >> \"{}/calls.log\"\ncase \"$1\" in\n  ps) {ps_body};;\n  stats) {stats_body};;\n  *) echo \"direct ok: $@\";;\nesac\n",
            dir.display()
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "Asia/Tehran".into(),
        };
        let mut cfg = nyams_config::Config::defaults(&ctx);
        cfg.media_directory = dir.join("media");
        cfg.install_directory = dir.clone();
        let app = App {
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::new(dir.clone()).with_binary(script),
            cfg,
            install_dir: dir.clone(),
        };
        (app, dir)
    }

    #[test]
    fn pause_process_state_offers_confirmed_recovery_and_null_stats() {
        // Exact user fixture: podman ps exit 125, conmon.pid gone.
        let (app, dir) = fake_app(
            "pause",
            &format!(
                "echo '{}' >&2; exit 125",
                nyams_podman::PAUSE_PROCESS_FIXTURE
            ),
            "echo 'stats must not run' >&2; exit 1",
        );
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        assert_eq!(state["engineErrorKind"], json!("pause-process"));
        assert!(state["engineError"]
            .as_str()
            .unwrap()
            .contains("conmon.pid"));
        assert_eq!(state["podmanRecovery"]["action"], json!("podman-migrate"));
        assert_eq!(
            state["podmanRecovery"]["confirm"],
            json!(nyams_podman::PAUSE_PROCESS_CONFIRM)
        );
        assert!(state["podmanRecovery"]["detail"]
            .as_str()
            .unwrap()
            .contains("ALL of your rootless containers"));
        let attn = &state["attention"][0];
        assert_eq!(attn["action"], json!("podman-migrate"));
        assert_eq!(attn["confirm"], json!("migrate"));
        assert_eq!(attn["fix"], json!("Repair Podman"));
        // Long error truncated in the card, full text expandable.
        assert!(attn["detail"].as_str().unwrap().chars().count() <= DETAIL_MAX_CHARS + 1);
        assert_eq!(attn["expandable"], json!(true));
        assert!(attn["detailFull"]
            .as_str()
            .unwrap()
            .contains("ALL of your rootless containers"));
        assert!(state["generatedAt"].as_u64().unwrap() > 0);
        // Unknown, never 0: aggregate + machine + per-service.
        assert_eq!(state["resources"]["cpuPercent"], Value::Null);
        assert_eq!(state["resources"]["cpuCores"], Value::Null);
        assert_eq!(state["resources"]["memoryBytes"], Value::Null);
        assert_eq!(state["machine"]["cpu"]["percent"], Value::Null);
        assert_eq!(state["machine"]["ram"]["usedBytes"], Value::Null);
        assert_eq!(state["machine"]["ram"]["percent"], Value::Null);
        // Host facts stay real.
        assert!(state["resources"]["hostCpuCount"].as_u64().unwrap() >= 1);
        for svc in state["services"].as_array().unwrap() {
            if svc["enabled"] == json!(true) && svc["mode"] == json!("local") {
                assert_eq!(svc["state"], json!("unknown"), "{svc}");
                assert_eq!(svc["cpuPercent"], Value::Null, "{svc}");
                assert_eq!(svc["memoryBytes"], Value::Null, "{svc}");
            }
        }
        // Detection only: state never runs migrate/reboot/stats.
        let calls = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(!calls.contains("system migrate"), "{calls}");
        assert!(!calls.contains("reboot"), "{calls}");
        assert!(!calls.contains("stats"), "{calls}");
    }

    #[test]
    fn stats_failure_alone_is_null_not_zero_and_no_recovery_offer() {
        let (app, _dir) = fake_app(
            "stats-fail",
            "echo '[]'",
            "echo 'Error: stats exploded' >&2; exit 1",
        );
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        assert_eq!(state["engineError"], Value::Null);
        assert_eq!(state["engineErrorKind"], Value::Null);
        assert_eq!(state["podmanRecovery"], Value::Null);
        assert_eq!(state["resources"]["cpuPercent"], Value::Null);
        assert_eq!(state["resources"]["cpuCores"], Value::Null);
        assert_eq!(state["resources"]["memoryBytes"], Value::Null);
        assert_eq!(state["machine"]["ram"]["usedBytes"], Value::Null);
    }

    #[test]
    fn stale_pause_error_clears_on_first_poll_after_recovery() {
        let _serial = STATE_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Regression (user, after reboot): doctor 0 FAIL but the
        // dashboard fix queue still showed the cached "Podman is
        // not responding" pause-process error as current. An
        // engine-error body must never be served to a later poll.
        let (app, dir) = fake_app(
            "stale-clear",
            &format!(
                "if [ -f '{{DIR}}/recovered' ]; then echo '[]'; else echo '{}' >&2; exit 125; fi",
                nyams_podman::PAUSE_PROCESS_FIXTURE
            ),
            "echo '[]'",
        );
        let before: Value = serde_json::from_str(&state_json(&app)).unwrap();
        assert_eq!(before["engineErrorKind"], json!("pause-process"));
        assert!(before["attention"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["title"] == json!("Podman pause process is broken")));
        assert!(before["doctor"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["id"] == json!("podman.pause") && o["status"] == json!("fail")));
        // Podman recovers (reboot/migrate): next poll, well inside
        // every TTL, must reprobe and clear queue + doctor row.
        std::fs::write(dir.join("recovered"), "1").unwrap();
        let after: Value = serde_json::from_str(&state_json(&app)).unwrap();
        assert_eq!(after["engineError"], Value::Null, "{after}");
        assert_eq!(after["engineErrorKind"], Value::Null);
        assert_eq!(after["podmanRecovery"], Value::Null);
        assert!(!after["attention"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == json!("podman-migrate")
                || a["title"].as_str().unwrap_or("").contains("Podman")),
            "{}", after["attention"]);
        assert!(!after["doctor"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["id"] == json!("podman.pause")),
            "stale doctor row survived recovery");
        assert_eq!(after["resources"]["cpuPercent"], json!(0.0));
        assert!(after["generatedAt"].as_u64().unwrap()
            >= before["generatedAt"].as_u64().unwrap());
        assert_eq!(after["cacheAgeMs"], json!(0));
    }

    #[test]
    fn reuse_cached_matrix() {
        let s = Duration::from_secs;
        // Normal poll: 5s TTL.
        assert!(reuse_cached(false, false, s(2), false));
        assert!(!reuse_cached(false, false, s(6), false));
        // Fresh probe bypasses the TTL past the rate-limit window…
        assert!(!reuse_cached(true, false, s(2), false));
        // …but inside it, fresh is coalesced onto the cached body.
        assert!(reuse_cached(true, false, Duration::from_millis(500), false));
        // Engine-error bodies are never reused by a later poll.
        assert!(!reuse_cached(false, true, Duration::ZERO, false));
        assert!(!reuse_cached(true, true, Duration::ZERO, false));
        // Built while waiting always coalesces (single-flight),
        // even an error body fresher than the call.
        assert!(reuse_cached(true, true, s(60), true));
        assert!(reuse_cached(false, false, s(60), true));
    }

    #[test]
    fn fresh_probe_bypasses_ttl_rate_limited_and_stamps_fields() {
        let _serial = STATE_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (app, dir) = fake_app("fresh", "echo '[]'", "echo '[]'");
        // Count builds via `stats`: only the state build calls it
        // (doctor probes `ps`, and its cache may be evicted by a
        // parallel test, which would skew a `ps` count).
        let builds_so_far = |dir: &PathBuf| {
            std::fs::read_to_string(dir.join("calls.log"))
                .unwrap_or_default()
                .lines()
                .filter(|l| l.starts_with("stats"))
                .count()
        };

        // First poll builds: not cached, checkedAt == generatedAt.
        let first: Value = serde_json::from_str(&state_json(&app)).unwrap();
        assert_eq!(first["cached"], json!(false));
        assert_eq!(first["checkedAt"], first["generatedAt"]);
        assert!(first["checkedAt"].as_u64().unwrap() > 0);
        assert_eq!(first["ageSeconds"], json!(0.0));
        assert_eq!(first["cacheAgeMs"], json!(0));
        let builds = builds_so_far(&dir);
        assert_eq!(builds, 1);

        // Normal poll inside the 5s TTL: cached, same probe time.
        let polled: Value = serde_json::from_str(&state_json(&app)).unwrap();
        assert_eq!(polled["cached"], json!(true));
        assert_eq!(polled["generatedAt"], first["generatedAt"]);
        assert_eq!(polled["checkedAt"], first["checkedAt"]);
        assert!(polled["ageSeconds"].as_f64().unwrap() >= 0.0);
        assert_eq!(builds_so_far(&dir), builds);

        // Fresh probe inside the min interval: rate-limited onto
        // the cached body, honestly labelled, no new probe fan-out.
        let limited: Value = serde_json::from_str(&state_json_fresh(&app, true)).unwrap();
        assert_eq!(limited["cached"], json!(true));
        assert_eq!(limited["generatedAt"], first["generatedAt"]);
        assert_eq!(builds_so_far(&dir), builds);

        // Past the min interval (still well inside the 5s TTL) a
        // fresh probe reprobes exactly once and restamps.
        std::thread::sleep(FRESH_MIN_INTERVAL + Duration::from_millis(50));
        let probed: Value = serde_json::from_str(&state_json_fresh(&app, true)).unwrap();
        assert_eq!(probed["cached"], json!(false), "{probed}");
        assert_eq!(probed["checkedAt"], probed["generatedAt"]);
        assert!(probed["generatedAt"].as_u64().unwrap()
            >= first["generatedAt"].as_u64().unwrap());
        assert_eq!(probed["ageSeconds"], json!(0.0));
        assert_eq!(probed["cacheAgeMs"], json!(0));
        assert_eq!(builds_so_far(&dir), builds + 1);
    }

    #[test]
    fn healthy_empty_stack_stats_are_real_zero() {
        // Podman answering with no containers: 0 is the truth and
        // must not be nulled by the failure handling above.
        let (app, _dir) = fake_app("healthy", "echo '[]'", "echo '[]'");
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        assert_eq!(state["resources"]["cpuPercent"], json!(0.0));
        assert_eq!(state["resources"]["memoryBytes"], json!(0));
        assert_eq!(state["machine"]["ram"]["usedBytes"], json!(0));
    }
}
