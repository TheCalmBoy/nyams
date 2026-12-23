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
//! Results are cached 5s behind one mutex held across the build, so
//! concurrent polls single-flight instead of stampeding podman/doctor.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use nyams_config::Mode;
use nyams_doctor::doctor::Status;
use nyams_podman::{ContainerState, ContainerStats, ContainerStatus};
use serde_json::{json, Value};

use crate::App;

const CACHE_TTL: Duration = Duration::from_secs(5);

struct Cached {
    key: String,
    at: Instant,
    body: String,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

/// Cached, single-flight state JSON. The lock is held while building:
/// waiters block, then reuse the fresh body instead of rebuilding.
pub fn state_json(app: &App) -> String {
    let key = format!("{}|{}", app.install_dir.display(), app.env_path.display());
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_ref() {
        if c.key == key && c.at.elapsed() < CACHE_TTL {
            return c.body.clone();
        }
    }
    let body = build(app);
    *guard = Some(Cached { key, at: Instant::now(), body: body.clone() });
    body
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

fn attention(sev: &str, title: String, detail: String, fix: &str) -> Value {
    json!({ "sev": sev, "title": title, "detail": detail, "fix": fix })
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

fn doctor_outcomes_cached(app: &App) -> Vec<nyams_doctor::doctor::Outcome> {
    let key = app.install_dir.display().to_string();
    {
        let guard = DOCTOR_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((k, at, outcomes)) = guard.as_ref() {
            if *k == key && at.elapsed() < Duration::from_secs(60) {
                return outcomes.clone();
            }
        }
    }
    let outcomes = crate::doctor_ops::outcomes(app);
    let mut guard = DOCTOR_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some((key, Instant::now(), outcomes.clone()));
    outcomes
}

fn build(app: &App) -> String {
    let cfg = &app.cfg;
    let configured = app.env_path.exists();
    let media = cfg.media_directory.display().to_string();

    // Real podman data; failure becomes engineError, never a crash.
    let (containers, engine_error) = match app.podman.list_containers() {
        Ok(cs) => (cs, None),
        Err(e) => {
            let detail = e.detail().trim();
            let msg = if detail.is_empty() || e.to_string().contains(detail) {
                e.to_string()
            } else {
                format!("{e}: {detail}")
            };
            (Vec::new(), Some(msg))
        }
    };
    // Stats degrade to null cpu/mem on failure; list already proved
    // (or disproved) the engine, so don't mask it with a second error.
    let stats: Vec<ContainerStats> = if engine_error.is_none() {
        app.podman.stats().unwrap_or_default()
    } else {
        Vec::new()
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
        attn.push(attention(
            "bad",
            "Podman is not responding".into(),
            format!("{err} Service states below may be stale or unknown."),
            "Run nyams doctor",
        ));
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
    // long-lived dashboard process. Cache outcomes 60s per install;
    // `nyams doctor` CLI always runs fresh.
    let doctor: Vec<Value> = doctor_outcomes_cached(app)
        .into_iter()
        .map(|o| {
            let (status, sev) = match o.status {
                Status::Pass => ("pass", "ok"),
                Status::Warn => ("warn", "warn"),
                Status::Fail => ("fail", "bad"),
                Status::Skip => ("skip", "skip"),
            };
            json!({
                "id": o.id,
                "section": o.section.label(),
                // Preact renders `label` as the row text, so it is the
                // human detail; `detail` carries the same for API users.
                "label": o.detail.clone(),
                "status": status,
                "sev": sev,
                "detail": o.detail,
                "fix": o.fix,
            })
        })
        .collect();
    // This install's ring, not the default dir's: records go through
    // record_in(app.install_dir), so reading list() showed empty/stale
    // Activity for any non-default install.
    let jobs = crate::jobs::list_in(&app.install_dir);

    // ---- machine / resources (podman cpu% is per-core: divide by host)
    let cpu_percent = round(cpu_sum / host_cpus, 1);
    let cpu_cores = round(cpu_sum / 100.0, 2);
    let host_mem = host_memory_bytes();
    let ram_percent = host_mem
        .filter(|h| *h > 0)
        .and_then(|h| round(mem_sum as f64 / h as f64 * 100.0, 1));

    let body = json!({
        "demo": false,
        "configured": configured,
        "engineError": engine_error,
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
            "memoryBytes": mem_sum,
            "hostMemoryBytes": host_mem,
            "diskUsedPercent": disk.used_percent,
            "diskFreeBytes": disk.free_bytes,
        },
        "machine": {
            "cpu": { "percent": cpu_percent, "cores": cpu_cores, "hostCores": host_cpus as u64 },
            "ram": { "usedBytes": mem_sum, "hostBytes": host_mem, "percent": ram_percent },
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
    body.to_string()
}
