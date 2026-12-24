//! `GET /api/state` payload for the dashboard.
//!
//! Engine failure is data, not a crash: `engineError` carries the message,
//! local services report `state:"unknown"`, the rest stays real. Healthy
//! bodies cache 5s behind one mutex held across the build (single-flight,
//! no podman/doctor stampede); an engine-error body is never served to a
//! later poll, so recovery clears the fix queue on the next poll.
//! `generatedAt`/`checkedAt` + `cacheAgeMs`/`ageSeconds`/`cached` label a
//! body's age. `?fresh=1` bypasses the TTL but is rate-limited to one
//! build/sec. Long details are capped in `detail`/`label`, full text in
//! `detailFull`.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use nyams_config::Mode;
use nyams_doctor::doctor::Status;
use nyams_podman::{ContainerState, ContainerStats, ContainerStatus};
use serde_json::{json, Value};

use crate::App;

const CACHE_TTL: Duration = Duration::from_secs(5);

/// `?fresh=1` bypasses `CACHE_TTL`, not this: inside the window a fresh
/// probe gets the cached body (labelled `cached: true`), capping forced
/// builds at one/sec and coalescing concurrent probes on the lock.
const FRESH_MIN_INTERVAL: Duration = Duration::from_secs(1);

struct Cached {
    key: String,
    at: Instant,
    body: String,
    engine_error: bool,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

/// Stamp a body's age so cached data never masquerades as a fresh probe.
/// Age fields are rewritten on every serve.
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

/// Reuse rules: built-while-waiting always coalesces (fresher than the
/// call); engine-error bodies are never reused by a later poll; fresh
/// probes reuse only inside `FRESH_MIN_INTERVAL`, normal polls inside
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

pub fn state_json(app: &App) -> String {
    state_json_fresh(app, false)
}

/// Cached, single-flight state JSON: the lock is held while building, so
/// waiters reuse the body built while they waited. A later poll never
/// reuses an engine-error body. Healthy bodies keep the 5s TTL; `fresh`
/// bypasses it subject to `FRESH_MIN_INTERVAL`, labelled honestly.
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


struct Svc {
    name: String,
    label: &'static str,
    description: &'static str,
    port: Option<u16>,
    enabled: bool,
    mode: Mode,
    external_url: String,
    configured: bool,
    /// Show even when disabled (core stack); extras only when on/present.
    core: bool,
    primary: bool,
    /// Effective LAN membership; None = no LAN bind to flip.
    lan: Option<bool>,
    /// In the enabled media set but dormant
    /// (`MEDIA_SERVER_ENABLED=false`): remembered, not running.
    dormant: bool,
}

/// Resolved enabled + LAN sets. On an invalid set both are empty and the
/// caller surfaces the error — rows fall back to legacy booleans, never
/// a crash or a silently invented set.
fn resolved_sets(
    app: &App,
) -> (
    Option<crate::stack::EnabledSet>,
    std::collections::BTreeSet<String>,
) {
    match crate::stack::enabled_set(&app.cfg) {
        Ok(set) => {
            let lan = crate::stack::effective_lan_services(&app.cfg, &set)
                .unwrap_or_else(|_| {
                    crate::stack::parse_lan_services(&app.cfg.lan_services)
                        .unwrap_or_default()
                });
            (Some(set), lan)
        }
        Err(_) => (None, std::collections::BTreeSet::new()),
    }
}

fn catalog(
    app: &App,
    configured: bool,
    present: &std::collections::BTreeSet<String>,
) -> Vec<Svc> {
    let c = &app.cfg;
    let (set, lan) = resolved_sets(app);
    let lan_of = |name: &str| -> Option<bool> {
        crate::stack::LAN_OPT_IN_SERVICES
            .contains(&name)
            .then(|| lan.contains(name))
    };
    let enabled_of = |name: &str, fallback: bool| -> bool {
        set.as_ref().map(|s| s.contains(name)).unwrap_or(fallback)
    };
    // Local Arr/Prowlarr/Bazarr need their API key for reconcile wiring;
    // external ones need URL + key.
    let keyed = |mode: Mode, url: &str, key: &str| match mode {
        Mode::Local => configured && !key.is_empty(),
        Mode::External => !url.is_empty() && !key.is_empty(),
    };
    let plain = |mode: Mode, url: &str| match mode {
        Mode::Local => configured,
        Mode::External => !url.is_empty(),
    };
    let mut rows: Vec<Svc> = Vec::new();
    // Every enabled media server gets a row (secondaries too), plus a
    // disabled server whose container is still present, plus — when none
    // is enabled — the legacy selection as the one disabled core row.
    let media_label = |name: &str| -> (&'static str, &'static str) {
        match name {
            "ferrofin" => ("Ferrofin", "Watch movies and shows (Rust Jellyfin)"),
            "emby" => ("Emby", "Watch movies and shows"),
            "silo" => ("Silo", "Watch movies and shows"),
            "plex" => ("Plex", "Watch movies and shows"),
            _ => ("Jellyfin", "Watch movies and shows"),
        }
    };
    let enabled_media: Vec<&'static str> = set
        .as_ref()
        .map(|s| s.media_servers())
        .unwrap_or_default();
    let mut media_rows: Vec<&'static str> = crate::stack::MEDIA_SERVERS
        .iter()
        .copied()
        .filter(|name| enabled_media.contains(name) || present.contains(*name))
        .collect();
    if media_rows.is_empty() {
        let fallback = set
            .as_ref()
            .and_then(|s| s.declared_primary.as_deref())
            .unwrap_or(c.media_service.as_str());
        if let Some(name) = crate::stack::MEDIA_SERVERS
            .iter()
            .find(|name| **name == fallback)
        {
            media_rows.push(name);
        }
    }
    for name in media_rows {
        let (label, description) = media_label(name);
        let enabled = enabled_media.contains(&name);
        let primary = set
            .as_ref()
            .is_some_and(|s| s.primary_media.as_deref() == Some(name));
        let external = set
            .as_ref()
            .is_some_and(|s| s.external_primary(c) == Some(name));
        let mode = if external { Mode::External } else { Mode::Local };
        let port = if external {
            url_port(&c.media_server_external_url)
        } else {
            set.as_ref()
                .and_then(|s| crate::stack::media_host_port(c, s, name))
        };
        rows.push(Svc {
            name: name.to_string(),
            label,
            description,
            port,
            enabled,
            mode,
            external_url: if external {
                c.media_server_external_url.clone()
            } else {
                String::new()
            },
            configured: plain(
                mode,
                if external {
                    &c.media_server_external_url
                } else {
                    ""
                },
            ),
            core: true,
            primary,
            lan: lan_of(name),
            dormant: enabled && !c.media_server_enabled,
        });
    }
    let mut push = |svc: Svc| rows.push(svc);
    push(Svc { name: "sonarr".into(), label: "Sonarr", description: "TV shows — search and organize",
          port: Some(8989), enabled: enabled_of("sonarr", c.sonarr_enabled), mode: c.sonarr_mode,
          external_url: c.sonarr_external_url.clone(),
          configured: keyed(c.sonarr_mode, &c.sonarr_external_url, &c.sonarr_external_api_key), core: true,
          primary: false, lan: lan_of("sonarr"), dormant: false });
    push(Svc { name: "radarr".into(), label: "Radarr", description: "Movies — search and organize",
          port: Some(7878), enabled: enabled_of("radarr", c.radarr_enabled), mode: c.radarr_mode,
          external_url: c.radarr_external_url.clone(),
          configured: keyed(c.radarr_mode, &c.radarr_external_url, &c.radarr_external_api_key), core: true,
          primary: false, lan: lan_of("radarr"), dormant: false });
    push(Svc { name: "lidarr".into(), label: "Lidarr", description: "Music — search and organize",
          port: Some(8686), enabled: enabled_of("lidarr", c.lidarr_enabled), mode: c.lidarr_mode,
          external_url: c.lidarr_external_url.clone(),
          configured: keyed(c.lidarr_mode, &c.lidarr_external_url, &c.lidarr_external_api_key), core: true,
          primary: false, lan: lan_of("lidarr"), dormant: false });
    push(Svc { name: "prowlarr".into(), label: "Prowlarr", description: "Indexer manager for Sonarr/Radarr",
          port: Some(9696), enabled: enabled_of("prowlarr", c.prowlarr_enabled), mode: c.prowlarr_mode,
          external_url: c.external_prowlarr_url.clone(),
          configured: keyed(c.prowlarr_mode, &c.external_prowlarr_url, &c.external_prowlarr_api_key), core: true,
          primary: false, lan: lan_of("prowlarr"), dormant: false });
    push(Svc { name: "qbittorrent".into(), label: "qBittorrent", description: "Torrent download client",
          port: Some(8081), enabled: enabled_of("qbittorrent", c.qbittorrent_enabled), mode: c.qbittorrent_mode,
          external_url: c.qbittorrent_external_url.clone(),
          configured: plain(c.qbittorrent_mode, &c.qbittorrent_external_url), core: true,
          primary: false, lan: lan_of("qbittorrent"), dormant: false });
    push(Svc { name: "sabnzbd".into(), label: "SABnzbd", description: "Usenet download client",
          port: Some(8080), enabled: enabled_of("sabnzbd", c.sabnzbd_enabled), mode: c.sabnzbd_mode,
          external_url: c.sabnzbd_external_url.clone(),
          configured: keyed(c.sabnzbd_mode, &c.sabnzbd_external_url, &c.sabnzbd_api_key), core: false,
          primary: false, lan: lan_of("sabnzbd"), dormant: false });
    push(Svc { name: "bazarr".into(), label: "Bazarr", description: "Subtitles for Sonarr/Radarr",
          port: Some(6767), enabled: enabled_of("bazarr", c.bazarr_enabled), mode: c.bazarr_mode,
          external_url: c.bazarr_external_url.clone(),
          configured: keyed(c.bazarr_mode, &c.bazarr_external_url, &c.bazarr_external_api_key), core: true,
          primary: false, lan: lan_of("bazarr"), dormant: false });
    push(Svc { name: "seerr".into(), label: "Seerr", description: "Request movies and shows",
          port: Some(5055), enabled: enabled_of("seerr", c.seerr_enabled), mode: Mode::Local,
          external_url: String::new(), configured, core: true,
          primary: false, lan: lan_of("seerr"), dormant: false });
    push(Svc { name: "flaresolverr".into(), label: "FlareSolverr", description: "Cloudflare challenge solver for indexers",
          port: Some(8191), enabled: enabled_of("flaresolverr", c.flaresolverr_enabled), mode: c.flaresolverr_mode,
          external_url: c.flaresolverr_external_url.clone(),
          configured: plain(c.flaresolverr_mode, &c.flaresolverr_external_url), core: true,
          primary: false, lan: lan_of("flaresolverr"), dormant: false });
    push(Svc { name: "holyarrs".into(), label: "HolyArrs", description: "All-in-one Arr replacement (~150 MB RAM)",
          port: Some(c.holyarrs_host_port()), enabled: enabled_of("holyarrs", c.holyarrs_enabled), mode: Mode::Local,
          external_url: String::new(), configured, core: false,
          primary: c.primary_arr_stack == "holyarrs", lan: lan_of("holyarrs"), dormant: false });
    push(Svc { name: "unarr".into(), label: "Unarr", description: "Light Arr clones, keep Bazarr/Seerr (~110 MB RAM)",
          port: Some(18989), enabled: enabled_of("unarr", c.unarr_enabled), mode: Mode::Local,
          external_url: String::new(), configured, core: false,
          primary: c.primary_arr_stack == "unarr", lan: lan_of("unarr"), dormant: false });
    push(Svc { name: "scryer".into(), label: "Scryer", description: "Anime-first Arr alternative, music stays Lidarr (~200 MB RAM)",
          port: Some(c.scryer_host_port()), enabled: enabled_of("scryer", c.scryer_enabled), mode: Mode::Local,
          external_url: String::new(), configured, core: false,
          primary: c.primary_arr_stack == "scryer", lan: lan_of("scryer"), dormant: false });
    push(Svc { name: "unpackerr".into(), label: "Unpackerr", description: "Extracts completed downloads for Sonarr/Radarr",
          port: None, enabled: enabled_of("unpackerr", c.unpackerr_enabled), mode: Mode::Local,
          external_url: String::new(), configured, core: false,
          primary: false, lan: None, dormant: false });
    push(Svc { name: "recyclarr".into(), label: "Recyclarr", description: "Syncs TRaSH quality profiles",
          port: None, enabled: enabled_of("recyclarr", c.recyclarr_enabled), mode: Mode::Local,
          external_url: String::new(), configured, core: false,
          primary: false, lan: None, dormant: false });
    push(Svc { name: "watchtower".into(), label: "Watchtower", description: "Legacy auto-updater holding the Podman socket",
          port: None, enabled: c.watchtower_enabled, mode: Mode::Local,
          external_url: String::new(), configured, core: false,
          primary: false, lan: None, dormant: false });
    push(Svc { name: "gluetun".into(), label: "Gluetun", description: "VPN gateway for the download client",
          port: None, enabled: c.use_vpn, mode: Mode::Local,
          external_url: String::new(), configured, core: false,
          primary: false, lan: None, dormant: false });
    rows
}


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

/// Actual published host port, else catalog port. qBittorrent's 6881 peer
/// port is never the web UI.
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

/// Cap `detail` so a multi-line podman error cannot wall the card; full
/// text in `detailFull` with `expandable: true`. Char-boundary safe.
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

/// `df -kP` with a hard timeout; install dir fallback so a missing media
/// mount still reports.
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

/// Stale host-loopback wiring leftovers in .env / the compose file.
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


static DOCTOR_CACHE: Mutex<Option<(String, Instant, Vec<nyams_doctor::doctor::Outcome>)>> =
    Mutex::new(None);

/// Doctor outcomes cached per engine verdict: the first poll after podman
/// recovers (or breaks) re-runs doctor instead of serving stale rows.
/// FAIL outcomes cache 10s (fixes clear promptly); pass/warn keeps 60s.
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

fn build(app: &App) -> (String, bool) {
    let cfg = &app.cfg;
    let configured = app.env_path.exists();
    let media = cfg.media_directory.display().to_string();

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
    // Stats failure degrades to null, never 0% / 0 bytes — that reads as
    // an idle healthy stack. It does not mask the engine verdict ps
    // already proved; it only voids the numbers.
    let (stats, stats_known): (Vec<ContainerStats>, bool) = if engine_error.is_none() {
        match app.podman.stats() {
            Ok(s) => (s, true),
            Err(_) => (Vec::new(), false),
        }
    } else {
        (Vec::new(), false)
    };

    // Host-network detection needs inspect (ps has no network mode);
    // probe in parallel, ignore failures.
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

    let mut services: Vec<Value> = Vec::new();
    let (mut n_running, mut n_stopped, mut n_external, mut n_disabled) = (0, 0, 0, 0);
    let (mut cpu_sum, mut mem_sum) = (0.0f64, 0u64);
    let present: std::collections::BTreeSet<String> = containers
        .iter()
        .map(|c| c.service_or_name().to_string())
        .collect();
    for svc in catalog(app, configured, &present) {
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
        } else if svc.dormant {
            // Set remembered, global toggle off: stopped by design.
            n_disabled += 1;
            match container {
                Some(c) if c.state.is_running() => "running",
                _ => "stopped",
            }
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
        let url: Option<String> = if !svc.enabled || svc.dormant {
            None
        } else if external {
            (!svc.external_url.is_empty()).then(|| svc.external_url.clone())
        } else {
            port.map(|p| format!("http://127.0.0.1:{p}/"))
        };

        // Role makes primary/trial/fallback/off unambiguous in the UI:
        // exactly one Arr stack is primary (automation follows it),
        // other enabled stacks are trial/fallback with data kept.
        let role = if ["sonarr","radarr","lidarr","prowlarr","bazarr","seerr"].contains(&svc.name.as_str()) {
            if app.cfg.primary_arr_stack == "arr" { "primary" }
            else if svc.enabled { "fallback" } else { "off" }
        } else if ["holyarrs","unarr","scryer"].contains(&svc.name.as_str()) {
            if app.cfg.primary_arr_stack == svc.name { "primary" }
            else if svc.enabled { "trial" } else { "off" }
        } else if svc.primary {
            "primary"
        } else if svc.enabled {
            "secondary"
        } else {
            "off"
        };
        services.push(json!({
            "name": svc.name,
            "role": role,
            "label": svc.label,
            "title": svc.label,
            "description": svc.description,
            "state": state,
            "rawState": container.map(|c| c.state.as_str().to_owned()),
            "status": container.map(|c| c.status.clone()),
            "mode": svc.mode.as_str(),
            "enabled": svc.enabled,
            "primary": svc.primary,
            "lan": svc.lan,
            "configured": svc.configured,
            "port": port,
            "cpu": cpu,
            "cpuPercent": cpu,
            "mem": mem,
            "memoryBytes": mem,
            "url": url,
        }));
    }

    let mut attn: Vec<Value> = Vec::new();
    if let Some(err) = &engine_error {
        if pause_process_failure {
            // Structured action: the button must confirm before POSTing;
            // the backend re-checks confirm + failure class, single-flight,
            // behind auth/CSRF. Never auto-run, never reboot.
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
        let deliberate = resolved_sets(app).1;
        let lan: Vec<String> = containers
            .iter()
            .filter(|c| c.state.is_running())
            .filter(|c| !deliberate.contains(c.service_or_name()))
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
                "Edit LAN access in Settings",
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

    // Invalid set, primary substitution, or pending legacy migration is
    // named in the fix queue, not only in Settings.
    match crate::stack::enabled_set(cfg) {
        Ok(set) => {
            for warning in &set.warnings {
                attn.push(attention(
                    "warn",
                    "Enabled set needs attention".into(),
                    warning.clone(),
                    "Edit configuration",
                ));
            }
            if set.legacy_enabled_services_present {
                attn.push(attention(
                    "warn",
                    "Legacy ENABLED_SERVICES will be migrated".into(),
                    "The next start/save folds ENABLED_SERVICES into                      MEDIA_SERVERS_ENABLED / PRIMARY_MEDIA_SERVER /                      *_ENABLED and removes the legacy key."
                        .into(),
                    "Start the stack",
                ));
            }
        }
        Err(e) => attn.push(attention(
            "bad",
            "Enabled set is invalid".into(),
            e,
            "Fix ~/.config/nyams/.env",
        )),
    }

        // Doctor probes every API + podman; cache it (see
        // doctor_outcomes_cached) instead of running per dashboard poll.
        // The CLI always runs fresh.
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
        // Preact renders `label` as row text: cap it, full text expandable.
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
    // This install's ring: reading the default dir's showed empty/stale
    // Activity for any non-default install.
    // Queued/running operations first (live queue snapshot), then the
    // recorded history ring.
    let operations = crate::dashboard_api::operations_snapshot();
    let mut jobs = operations.clone();
    jobs.extend(crate::jobs::list_in(&app.install_dir));

    // podman cpu% is per-core: divide by host. Unknown (null), not 0, when
    // ps/stats failed; host facts stay real.
    let cpu_percent = stats_known.then(|| round(cpu_sum / host_cpus, 1)).flatten();
    let cpu_cores = stats_known.then(|| round(cpu_sum / 100.0, 2)).flatten();
    let mem_used: Option<u64> = stats_known.then_some(mem_sum);
    let host_mem = host_memory_bytes();
    let ram_percent = mem_used.and_then(|used| {
        host_mem
            .filter(|h| *h > 0)
            .and_then(|h| round(used as f64 / h as f64 * 100.0, 1))
    });

    let (resolved_set, resolved_lan) = resolved_sets(app);
    let has_engine_error = engine_error.is_some();
    let generated_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let n_enabled = services.iter().filter(|s| s["enabled"] == true).count();
    let n_running_enabled = services.iter()
        .filter(|s| s["enabled"] == true && s["state"] == "running").count();
    // Arr stack catalog: one primary, others trial/fallback/off, with
    // config/data presence so migration status is visible at a glance.
    let arr_stacks: Vec<Value> = [
        ("arr", "Original Arr", "Sonarr + Radarr + Lidarr + Prowlarr + Bazarr + Seerr", "~900 MB RAM"),
        ("holyarrs", "HolyArrs", "All-in-one replacement", "~150 MB RAM"),
        ("unarr", "Unarr", "Light Arr clones; keep Bazarr/Seerr", "~110 MB RAM"),
        ("scryer", "Scryer", "Anime-first; music stays on Lidarr", "~200 MB RAM"),
    ].iter().map(|(id, title, desc, ram)| {
        let members: &[&str] = if *id == "arr" {
            &["sonarr", "radarr", "lidarr", "prowlarr", "bazarr", "seerr"]
        } else {
            std::slice::from_ref(id)
        };
        let rows: Vec<&Value> = services.iter()
            .filter(|s| members.contains(&s["name"].as_str().unwrap_or("")))
            .collect();
        let enabled = if *id == "arr" {
            rows.iter().any(|s| s["enabled"] == true)
        } else {
            rows.iter().any(|s| s["enabled"] == true)
        };
        let primary = app.cfg.primary_arr_stack == *id;
        let role = if primary { "primary" }
            else if enabled && *id == "arr" { "fallback" }
            else if enabled { "trial" } else { "off" };
        let config_present = members.iter().any(|m| {
            app.install_dir.join("config").join(m).is_dir()
        });
        let running = rows.iter().filter(|s| s["state"] == "running").count();
        let migration = if primary && config_present {
            "Active primary — new wiring targets this stack and only it grabs. Enabled fallbacks keep their data; whole-stack start does not start them and reconcile disables their download clients."
        } else if primary {
            "Primary, but no config/data yet — start it to create fresh config and wire it."
        } else if role == "trial" {
            "Trial side-by-side with a fresh empty library — nothing was copied from Original Arr, and original data is untouched. Downloaders stay disabled while it is not primary, so it cannot grab. Make it primary when ready, or switch it off."
        } else if role == "fallback" {
            "Fallback — data kept; download clients disabled and whole-stack start does not start it, so it cannot grab. One click switches back to primary, or switch it off entirely (Prowlarr/Bazarr/Seerr stop too; data kept)."
        } else if config_present {
            "Off — config/data kept on disk. Switch it back on as fallback (Prowlarr/Bazarr/Seerr run, grabbing stays stopped) or Make primary to switch back."
        } else {
            "Not set up — one-click trial creates fresh config and an empty library side-by-side; nothing is copied and nothing existing is touched."
        };
        let manifest = nyams_config::service_manifest(
            if *id == "arr" { "sonarr" } else { id },
        );
        json!({
            "id": id, "title": title, "description": desc, "ram": ram,
            "enabled": enabled, "primary": primary, "role": role,
            "running": running, "members": members,
            "configPresent": config_present, "migration": migration,
            "grade": manifest.map(|m| m.grade.badge()),
            "gradeLevel": manifest.map(|m| m.grade.level),
            "migrationStatus": manifest.map(|m| m.migration.kind.as_str()),
            "migrationNote": manifest.map(|m| m.migration.note),
        })
    }).collect();
    // ---- 0.3.5 UI contract glue: operations/connections/catalog/
    // backupMatrix/backups/updates, all from the real backend
    // records (never invented; errors surface as *Error fields).
    let (connections, connections_error) = match app.cfg.resolve_connections() {
        Ok(choices) => (
            choices
                .iter()
                .map(|c| {
                    let status = if c.warning.is_some() {
                        "degraded"
                    } else if c.provider.is_some() {
                        "connected"
                    } else if c.required {
                        "missing"
                    } else {
                        "unknown"
                    };
                    json!({
                        "dependent": c.dependent,
                        "provider": c.provider.unwrap_or("none"),
                        "kind": c.role.as_str(),
                        "status": status,
                        "required": c.required,
                        "source": c.source.as_str(),
                        "detail": c.warning.clone().unwrap_or_else(|| match c.source {
                            nyams_config::ConnectionSource::Override =>
                                "pinned in CONNECTIONS".to_string(),
                            nyams_config::ConnectionSource::Primary =>
                                "follows the primary".to_string(),
                            nyams_config::ConnectionSource::FirstEnabled =>
                                "first enabled provider".to_string(),
                            nyams_config::ConnectionSource::None =>
                                "no provider resolved".to_string(),
                        }),
                    })
                })
                .collect::<Vec<Value>>(),
            Value::Null,
        ),
        Err(e) => (Vec::new(), json!(e)),
    };
    let catalog: Vec<Value> = nyams_config::SERVICE_MANIFESTS
        .iter()
        .map(|m| {
            json!({
                "name": m.service,
                "title": m.label,
                "summary": m.summary,
                "grade": m.grade.badge(),
                "gradeLevel": m.grade.level,
                "gradeCheckedOn": m.grade.checked_on,
                "gradeUntested": m.grade.untested,
                "migrationStatus": m.migration.kind.as_str(),
                "migration": {
                    "status": m.migration.kind.as_str(),
                    "label": m.migration.note,
                },
                "migrationNote": m.migration.note,
                "migrationChecked": m.migration.checked,
                "resources": {
                    "ramMiBTypical": m.resources.ram_mib_typical,
                    "ramMiBPeak": m.resources.ram_mib_peak,
                    "diskMiBTypical": m.resources.disk_mib_typical,
                    "note": m.resources.note,
                },
                "formFields": m.form_fields.iter().map(|f| json!({
                    "key": f.key,
                    "type": f.field_type.as_str(),
                    "label": f.label,
                    "hint": f.hint,
                    "default": f.default,
                    "required": f.required,
                    "secret": f.secret,
                    "options": f.options,
                })).collect::<Vec<Value>>(),
            })
        })
        .collect();
    let enabled_names: std::collections::BTreeSet<String> = services
        .iter()
        .filter(|s| s["enabled"] == true)
        .filter_map(|s| s["name"].as_str().map(str::to_string))
        .collect();
    let backup_matrix: Vec<Value> = nyams_config::SERVICE_BACKUP_MATRIX
        .iter()
        .filter(|row| row.service == "nyams" || enabled_names.contains(row.service))
        .map(|row| {
            json!({
                "service": row.service,
                "config": !row.included.is_empty(),
                "data": row.included.iter().any(|i| {
                    matches!(*i, "database" | "session-state" | "users")
                }),
                "media": false,
                "included": row.included,
                "optIn": row.opt_in,
                "never": row.never,
                "note": format!(
                    "included: {}; opt-in: {}; never: {}",
                    if row.included.is_empty() { "nothing".into() } else { row.included.join(", ") },
                    if row.opt_in.is_empty() { "nothing".into() } else { row.opt_in.join(", ") },
                    row.never.join(", "),
                ),
            })
        })
        .collect();
    let mut backups: Vec<(u64, Value)> =
        nyams_backup::list_backups(&app.install_dir.join("backups"), false)
            .unwrap_or_default()
            .iter()
            .map(|b| {
                let file = b
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mtime = std::fs::metadata(&b.path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (
                    mtime,
                    json!({
                        "file": file,
                        "when": if mtime > 0 { json!(mtime) } else { Value::Null },
                        "sizeBytes": b.size,
                        // Hash not checked on a state poll (could be
                        // GiB): verified stays unreported, marker is
                        // the honest status.
                        "verified": Value::Null,
                        "status": b.marker.describe(),
                        "dryRunAction": { "kind": "restore-dry-run", "file": file },
                    }),
                )
            })
            .collect();
    backups.sort_by_key(|a| std::cmp::Reverse(a.0));
    let backups: Vec<Value> = backups.into_iter().map(|(_, v)| v).collect();
    let (holds, holds_error) = match crate::update::holds_snapshot(&app.install_dir) {
        Ok(h) => (h, Value::Null),
        Err(e) => (std::collections::BTreeMap::new(), json!(e)),
    };
    if let Some(e) = holds_error.as_str() {
        attn.push(attention(
            "warn",
            "Update holds file is unreadable".into(),
            format!("{e} Updates will refuse until it is fixed."),
            "Edit configuration",
        ));
    }
    let undo_by_service: std::collections::BTreeMap<String, crate::update::UndoInfo> =
        crate::update::undo_snapshot(&app.install_dir)
            .into_iter()
            .map(|u| (u.service.clone(), u))
            .collect();
    let mut update_names: std::collections::BTreeSet<String> = enabled_names.clone();
    update_names.extend(holds.keys().cloned());
    update_names.extend(undo_by_service.keys().cloned());
    let updates: Vec<Value> = update_names
        .iter()
        .map(|name| {
            let (held, ignored) = holds
                .get(name)
                .map(|(h, i)| (*h, i.clone()))
                .unwrap_or((false, Vec::new()));
            let undo = undo_by_service.get(name);
            json!({
                "service": name,
                "name": name,
                "updateHeld": if holds_error.is_null() { json!(held) } else { Value::Null },
                "held": if holds_error.is_null() { json!(held) } else { Value::Null },
                "ignoredDigests": ignored,
                "updateUndo": undo.map(|u| json!({
                    "available": u.available,
                    "from": u.previous,
                    "to": u.after,
                    "when": u.epoch,
                    "detail": u.detail,
                    "snapshot": u.snapshot_dir.display().to_string(),
                })),
                "undoAvailable": undo.is_some_and(|u| u.available),
            })
        })
        .collect();

    let body = json!({
        "demo": false,
        "configured": configured,
        // Probe time + serve-time age stamp: stale data is labelled, never
        // presented as current.
        "generatedAt": generated_at,
        "checkedAt": generated_at,
        "cached": false,
        "ageSeconds": 0.0,
        "cacheAgeMs": 0,
        "engineError": engine_error,
        // Failure class + recovery offer; the one button kind still
        // requires the typed confirm in the POST.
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
        "primaryMediaServer": resolved_set.as_ref()
            .and_then(|s| s.primary_media.clone()),
        "mediaServersEnabled": resolved_set.as_ref()
            .map(|s| s.media_servers()).unwrap_or_default(),
        "lanServices": resolved_lan.into_iter().collect::<Vec<_>>(),
        "summary": {
            "total": services.len(),
            "running": n_running,
            "stopped": n_stopped,
            "external": n_external,
            "disabled": n_disabled,
            "enabled": n_enabled,
            "runningEnabled": n_running_enabled,
        },
        "primaryArrStack": app.cfg.primary_arr_stack,
        "arrStacks": arr_stacks,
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
        "operations": operations,
        "connections": connections,
        "connectionsError": connections_error,
        "catalog": catalog,
        "backupMatrix": backup_matrix,
        "backups": backups,
        "updates": updates,
        "updateHoldsError": holds_error,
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

    /// Tests share the global one-slot cache; serialize so parallel tests
    /// cannot evict each other's entry mid-assertion.
    static STATE_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// App with a fake podman script; logs every argv to calls.log.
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
        assert!(attn["detail"].as_str().unwrap().chars().count() <= DETAIL_MAX_CHARS + 1);
        assert_eq!(attn["expandable"], json!(true));
        assert!(attn["detailFull"]
            .as_str()
            .unwrap()
            .contains("ALL of your rootless containers"));
        assert!(state["generatedAt"].as_u64().unwrap() > 0);
        assert_eq!(state["resources"]["cpuPercent"], Value::Null);
        assert_eq!(state["resources"]["cpuCores"], Value::Null);
        assert_eq!(state["resources"]["memoryBytes"], Value::Null);
        assert_eq!(state["machine"]["cpu"]["percent"], Value::Null);
        assert_eq!(state["machine"]["ram"]["usedBytes"], Value::Null);
        assert_eq!(state["machine"]["ram"]["percent"], Value::Null);
        assert!(state["resources"]["hostCpuCount"].as_u64().unwrap() >= 1);
        for svc in state["services"].as_array().unwrap() {
            if svc["enabled"] == json!(true) && svc["mode"] == json!("local") {
                assert_eq!(svc["state"], json!("unknown"), "{svc}");
                assert_eq!(svc["cpuPercent"], Value::Null, "{svc}");
                assert_eq!(svc["memoryBytes"], Value::Null, "{svc}");
            }
        }
        // Detection only: state never runs migrate/reboot.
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
        // Regression: doctor 0 FAIL but the fix queue still showed the
        // cached engine error as current. Error bodies are never reused
        // by a later poll.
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
        // Recovery inside every TTL must reprobe and clear the queue.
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
        assert!(reuse_cached(false, false, s(2), false));
        assert!(!reuse_cached(false, false, s(6), false));
        assert!(!reuse_cached(true, false, s(2), false));
        assert!(reuse_cached(true, false, Duration::from_millis(500), false));
        assert!(!reuse_cached(false, true, Duration::ZERO, false));
        assert!(!reuse_cached(true, true, Duration::ZERO, false));
        assert!(reuse_cached(true, true, s(60), true));
        assert!(reuse_cached(false, false, s(60), true));
    }

    #[test]
    fn fresh_probe_bypasses_ttl_rate_limited_and_stamps_fields() {
        let _serial = STATE_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (app, dir) = fake_app("fresh", "echo '[]'", "echo '[]'");
        // Count builds via `stats` (only the state build calls it; a `ps`
        // count would be skewed by doctor's cache).
        let builds_so_far = |dir: &PathBuf| {
            std::fs::read_to_string(dir.join("calls.log"))
                .unwrap_or_default()
                .lines()
                .filter(|l| l.starts_with("stats"))
                .count()
        };

        let first: Value = serde_json::from_str(&state_json(&app)).unwrap();
        assert_eq!(first["cached"], json!(false));
        assert_eq!(first["checkedAt"], first["generatedAt"]);
        assert!(first["checkedAt"].as_u64().unwrap() > 0);
        assert_eq!(first["ageSeconds"], json!(0.0));
        assert_eq!(first["cacheAgeMs"], json!(0));
        let builds = builds_so_far(&dir);
        assert_eq!(builds, 1);

        let polled: Value = serde_json::from_str(&state_json(&app)).unwrap();
        assert_eq!(polled["cached"], json!(true));
        assert_eq!(polled["generatedAt"], first["generatedAt"]);
        assert_eq!(polled["checkedAt"], first["checkedAt"]);
        assert!(polled["ageSeconds"].as_f64().unwrap() >= 0.0);
        assert_eq!(builds_so_far(&dir), builds);

        // Fresh inside the min interval: rate-limited, labelled cached.
        let limited: Value = serde_json::from_str(&state_json_fresh(&app, true)).unwrap();
        assert_eq!(limited["cached"], json!(true));
        assert_eq!(limited["generatedAt"], first["generatedAt"]);
        assert_eq!(builds_so_far(&dir), builds);

        // Past the min interval, fresh reprobes exactly once.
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
        // No containers: 0 is the truth, must not be nulled.
        let (app, _dir) = fake_app("healthy", "echo '[]'", "echo '[]'");
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        assert_eq!(state["resources"]["cpuPercent"], json!(0.0));
        assert_eq!(state["resources"]["memoryBytes"], json!(0));
        assert_eq!(state["machine"]["ram"]["usedBytes"], json!(0));
    }

    #[test]
    fn state_rows_primary_lan_secondary_and_external_primary() {
        let (mut app, _dir) = fake_app("rows", "echo '[]'", "echo '[]'");
        app.cfg
            .set_media_servers(
                vec![
                    nyams_config::MediaServer::Jellyfin,
                    nyams_config::MediaServer::Plex,
                ],
                Some(nyams_config::MediaServer::Plex),
            )
            .unwrap();
        app.cfg.seerr_enabled = true;
        app.cfg.unpackerr_enabled = true;
        app.cfg.recyclarr_enabled = true;
        app.cfg.lan_services = "jellyfin,seerr".into();
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        let row = |name: &str| {
            state["services"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == json!(name))
                .cloned()
                .unwrap_or_else(|| panic!("no {name} row in {}", state["services"]))
        };
        assert_eq!(row("jellyfin")["enabled"], json!(true));
        assert_eq!(row("jellyfin")["primary"], json!(false));
        assert_eq!(row("jellyfin")["lan"], json!(true));
        assert_eq!(row("plex")["primary"], json!(true));
        assert_eq!(row("plex")["lan"], json!(false));
        assert_eq!(row("seerr")["lan"], json!(true));
        assert_eq!(row("sonarr")["lan"], json!(false));
        assert_eq!(row("unpackerr")["lan"], Value::Null);
        assert_eq!(state["primaryMediaServer"], json!("plex"));
        assert_eq!(state["mediaServersEnabled"], json!(["jellyfin", "plex"]));
        assert_eq!(state["lanServices"], json!(["jellyfin", "seerr"]));
        assert_eq!(
            state["services"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["primary"] == json!(true))
                .count(),
            1
        );

        // External primary only; secondary stays a local row.
        app.cfg.media_server_mode = Mode::External;
        app.cfg.media_server_external_url = "http://127.0.0.1:32400".into();
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        let row = |name: &str| {
            state["services"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == json!(name))
                .cloned()
                .unwrap()
        };
        assert_eq!(row("plex")["mode"], json!("external"));
        assert_eq!(row("plex")["state"], json!("external"));
        assert_eq!(row("plex")["primary"], json!(true));
        assert_eq!(row("jellyfin")["mode"], json!("local"));
        assert_eq!(row("jellyfin")["enabled"], json!(true));
        assert_eq!(state["primaryMediaServer"], json!("plex"));

        // Legacy set resolves to the same rows; migration in fix queue.
        let (mut app, _dir) = fake_app("rows-legacy", "echo '[]'", "echo '[]'");
        app.cfg.media_servers_enabled = None;
        app.cfg.primary_media_server = None;
        app.cfg.unknown.push((
            "ENABLED_SERVICES".into(),
            "jellyfin,emby,seerr".into(),
            0,
        ));
        app.cfg
            .unknown
            .push(("PRIMARY_MEDIA_SERVER".into(), "emby".into(), 0));
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        assert_eq!(state["primaryMediaServer"], json!("emby"));
        assert_eq!(state["mediaServersEnabled"], json!(["jellyfin", "emby"]));
        assert_eq!(state["lanServices"], json!(["emby", "jellyfin", "seerr"]));
        assert!(state["attention"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["title"] == json!("Legacy ENABLED_SERVICES will be migrated")));
        let emby = state["services"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == json!("emby"))
            .unwrap();
        assert_eq!(emby["primary"], json!(true));
        assert_eq!(emby["lan"], json!(true));

        app.cfg.media_server_enabled = false;
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        assert_eq!(state["primaryMediaServer"], Value::Null);
        let emby = state["services"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == json!("emby"))
            .unwrap();
        assert_eq!(emby["enabled"], json!(true));
        assert_eq!(emby["primary"], json!(false));
        assert_eq!(emby["state"], json!("stopped"));
        assert_eq!(emby["url"], Value::Null);
    }

    #[test]
    fn state_glue_operations_connections_catalog_backups_updates() {
        let (mut app, dir) = fake_app("glue", "echo '[]'", "echo '[]'");
        app.cfg.seerr_enabled = true;
        std::fs::create_dir_all(dir.join("backups")).unwrap();
        std::fs::write(dir.join("backups/nyams-backup-1.tar.gz"), b"fake").unwrap();
        crate::update::set_hold(&dir, "sonarr", true).unwrap();
        let state: Value = serde_json::from_str(&build(&app).0).unwrap();
        assert!(state["operations"].is_array(), "operations: {state}");
        let conns = state["connections"].as_array().expect("connections array");
        assert!(
            conns.iter().any(|c| c["dependent"] == json!("seerr")),
            "seerr connections resolved: {conns:?}"
        );
        let catalog = state["catalog"].as_array().expect("catalog array");
        let holy = catalog
            .iter()
            .find(|c| c["name"] == json!("holyarrs"))
            .expect("holyarrs catalog row");
        assert!(
            holy["grade"].as_str().unwrap().starts_with("Grade "),
            "{holy}"
        );
        assert!(holy["migrationStatus"].is_string(), "{holy}");
        assert!(holy["formFields"].is_array(), "{holy}");
        let matrix = state["backupMatrix"].as_array().expect("backupMatrix");
        assert!(matrix.iter().any(|r| r["service"] == json!("nyams")));
        let backups = state["backups"].as_array().expect("backups array");
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0]["file"], json!("nyams-backup-1.tar.gz"));
        assert_eq!(
            backups[0]["dryRunAction"]["kind"],
            json!("restore-dry-run")
        );
        assert_eq!(backups[0]["verified"], Value::Null, "not hash-checked on poll");
        let updates = state["updates"].as_array().expect("updates array");
        let sonarr = updates
            .iter()
            .find(|u| u["service"] == json!("sonarr"))
            .expect("sonarr update row");
        assert_eq!(sonarr["updateHeld"], json!(true));
        assert_eq!(sonarr["undoAvailable"], json!(false));
    }
}
