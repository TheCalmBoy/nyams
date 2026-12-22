//! Stack lifecycle: config -> compose mapping, compose regeneration, and
//! podman up/stop/restart/down/status/logs.
//!
//! Invariants:
//! - `start`/`restart` regenerate the compose file first (validation
//!   errors abort before podman is touched); `stop`/`remove`/`destroy`
//!   never regenerate, so a broken config cannot block teardown.
//! - Reconcile and dashboard-ensure after `start` are best-effort: the
//!   containers are already up, so their failures are appended as
//!   warnings, never reported as a failed start.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use nyams_compose::{Config as ComposeConfig, Layout, MediaService, Mode as ComposeMode, Rendered};
use nyams_config::Mode as CfgMode;
use nyams_podman::{merge_service_status, ContainerState};

use crate::App;

fn mode(enabled: bool, mode: CfgMode) -> ComposeMode {
    if !enabled {
        ComposeMode::Disabled
    } else {
        match mode {
            CfgMode::Local => ComposeMode::Local,
            CfgMode::External => ComposeMode::External,
        }
    }
}

/// Stable per-install id for the `nyams.install-id` label, derived from
/// the install path (no config field, no fs state to lose).
fn install_id(app: &App) -> String {
    // FNV-1a 64.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in app.install_dir.to_string_lossy().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("nyams-{hash:016x}")
}

/// Map the typed `.env` config onto the compose generator's input.
/// Every compose field is set explicitly; fields with no config source
/// (layout, LAN opt-ins, custom services) take their safe defaults —
/// TRaSH layout, loopback-only, no custom services — while the disabled
/// custom-service list does come from config.
pub fn compose_config(app: &App) -> ComposeConfig {
    let cfg = &app.cfg;
    let media_service = if !cfg.media_server_enabled || cfg.media_server_mode == CfgMode::External {
        MediaService::None
    } else {
        match cfg.media_service.as_str() {
            "silo" => MediaService::Silo,
            "plex" => MediaService::Plex,
            "emby" => MediaService::Emby,
            // Config cast only admits jellyfin/silo/plex.
            _ => MediaService::Jellyfin,
        }
    };
    let vpn_has_credentials = match cfg.vpn_type.as_str() {
        "wireguard" => !cfg.wireguard_private_key.trim().is_empty(),
        _ => !cfg.vpn_user.trim().is_empty() && !cfg.vpn_password.trim().is_empty(),
    };
    let external_qbit_save_path =
        if cfg.qbittorrent_enabled && cfg.qbittorrent_mode == CfgMode::External {
            // Local path is the host-visible one; remote is the fallback
            // (same-host external qBittorrent).
            let local = cfg.qbittorrent_external_local_path.trim();
            let remote = cfg.qbittorrent_external_remote_path.trim();
            if !local.is_empty() {
                Some(local.to_owned())
            } else if !remote.is_empty() {
                Some(remote.to_owned())
            } else {
                None
            }
        } else {
            None
        };
    ComposeConfig {
        media_directory: cfg.media_directory.to_string_lossy().into_owned(),
        install_directory: app.install_dir.to_string_lossy().into_owned(),
        install_id: install_id(app),
        puid: cfg.puid,
        pgid: cfg.pgid,
        tz: cfg.tz.clone(),
        // Python parity: rootless rewrites PUID/PGID to 0; rootful or
        // podman absent/unparseable leaves them untouched.
        rootless: app.podman.is_rootless().unwrap_or(false),
        media_service,
        sonarr: mode(cfg.sonarr_enabled, cfg.sonarr_mode),
        radarr: mode(cfg.radarr_enabled, cfg.radarr_mode),
        lidarr: mode(cfg.lidarr_enabled, cfg.lidarr_mode),
        bazarr: mode(cfg.bazarr_enabled, cfg.bazarr_mode),
        prowlarr: mode(cfg.prowlarr_enabled, cfg.prowlarr_mode),
        qbittorrent: mode(cfg.qbittorrent_enabled, cfg.qbittorrent_mode),
        sabnzbd: mode(cfg.sabnzbd_enabled, cfg.sabnzbd_mode),
        flaresolverr: mode(cfg.flaresolverr_enabled, cfg.flaresolverr_mode),
        seerr: cfg.seerr_enabled,
        unpackerr: cfg.unpackerr_enabled,
        recyclarr: cfg.recyclarr_enabled,
        watchtower: cfg.watchtower_enabled,
        use_vpn: cfg.use_vpn,
        use_prowlarr_vpn: cfg.use_prowlarr_vpn,
        vpn_has_credentials,
        layout: Layout::Trash,
        lan_services: BTreeSet::new(),
        dashboard_port: cfg.dashboard_port,
        image_overrides: cfg.image_overrides.clone(),
        custom_services: Vec::new(),
        disabled_custom_services: cfg
            .custom_services_disabled
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        external_qbit_save_path,
    }
}

/// Render the compose file and atomically write it (0644) only when the
/// content changed. On a render/validation error nothing is written.
pub fn regenerate(app: &App) -> Result<Rendered, String> {
    let rendered = nyams_compose::render(&compose_config(app)).map_err(|e| e.to_string())?;
    let path = app.compose_path();
    if fs::read_to_string(&path).is_ok_and(|existing| existing == rendered.compose_yaml) {
        return Ok(rendered);
    }
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "refusing to write through symlinked compose file: {}",
            path.display()
        ));
    }
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    let mut tmp = None;
    for attempt in 0..100u32 {
        let candidate =
            parent.join(format!(".podman-compose.yml.{}.{attempt}.tmp", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&candidate)
        {
            Ok(file) => {
                tmp = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write {}: {e}", path.display())),
        }
    }
    let (tmp_path, mut tmp_file) =
        tmp.ok_or_else(|| format!("cannot create temp file in {}", parent.display()))?;
    let write = (|| -> std::io::Result<()> {
        tmp_file.write_all(rendered.compose_yaml.as_bytes())?;
        // Explicit chmod: open mode is masked by umask, 0644 is required.
        tmp_file.set_permissions(fs::Permissions::from_mode(0o644))?;
        tmp_file.sync_all()
    })();
    drop(tmp_file);
    if let Err(e) = write {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("cannot write {}: {e}", path.display())
    })?;
    // Best-effort directory fsync so the rename survives a crash.
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(rendered)
}

fn podman_err(e: nyams_podman::Error) -> String {
    let detail = e.detail();
    if detail.is_empty() {
        e.to_string()
    } else {
        format!("{e}: {detail}")
    }
}

fn refs(services: &[String]) -> Vec<&str> {
    services.iter().map(String::as_str).collect()
}

fn append(out: &mut String, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(text);
}

fn append_warnings(out: &mut String, rendered: &Rendered) {
    for warning in &rendered.warnings {
        append(out, &format!("warning: {warning}"));
    }
}

/// Best-effort reconcile: failure is a warning line, never a failed
/// start/restart (containers are already up).
fn append_reconcile(app: &App, out: &mut String) {
append(out, &crate::reconcile::reconcile_all(app));
}

/// Regenerate, `compose up -d`, then best-effort reconcile and dashboard
/// ensure. Empty `services` starts the whole project.
pub fn start(app: &App, services: &[String]) -> Result<String, String> {
    let rendered = regenerate(app)?;
    let mut out = String::new();
    append_warnings(&mut out, &rendered);
    let output = app.podman.up(&refs(services)).map_err(podman_err)?;
    let text = output.combined_trimmed();
    append(
        &mut out,
        if text.is_empty() {
            "Containers started successfully."
        } else {
            &text
        },
    );
    append_reconcile(app, &mut out);
append(&mut out, &crate::autostart::ensure_dashboard(app));
    Ok(out)
}

/// `compose stop`. No regeneration: teardown must work with a broken
/// config. Empty `services` stops the whole project.
pub fn stop(app: &App, services: &[String]) -> Result<String, String> {
    let output = app.podman.stop(&refs(services)).map_err(podman_err)?;
    let text = output.combined_trimmed();
    Ok(if text.is_empty() {
        "Containers stopped successfully.".into()
    } else {
        text
    })
}

/// Regenerate, `compose restart`, then best-effort reconcile (a restart
/// can change Arr <-> qBittorrent wiring just like a start).
pub fn restart(app: &App, services: &[String]) -> Result<String, String> {
    let rendered = regenerate(app)?;
    let mut out = String::new();
    append_warnings(&mut out, &rendered);
    let output = app.podman.restart(&refs(services)).map_err(podman_err)?;
    let text = output.combined_trimmed();
    append(
        &mut out,
        if text.is_empty() {
            "Containers restarted successfully."
        } else {
            &text
        },
    );
    append_reconcile(app, &mut out);
    Ok(out)
}

/// `compose down` without volumes: containers and networks removed,
/// data kept. No regeneration (see `stop`).
pub fn remove(app: &App) -> Result<String, String> {
    let output = app.podman.down(false).map_err(podman_err)?;
    let text = output.combined_trimmed();
    Ok(if text.is_empty() {
        "Containers removed successfully.".into()
    } else {
        text
    })
}

/// `compose down --volumes`: containers, networks, and volumes removed.
/// Host files (config/media directories) are the caller's concern.
/// No regeneration (see `stop`).
pub fn destroy_containers(app: &App) -> Result<String, String> {
    let output = app.podman.down(true).map_err(podman_err)?;
    let text = output.combined_trimmed();
    Ok(if text.is_empty() {
        "Containers and volumes removed successfully.".into()
    } else {
        text
    })
}

fn fmt_mem(bytes: Option<u64>) -> String {
    match bytes {
        Some(b) => format!("{:.1}MiB", b as f64 / (1024.0 * 1024.0)),
        None => "-".into(),
    }
}

/// Desired services (from the generated compose) merged with reality
/// (`podman ps` + `podman stats`), one row per service. Host-network
/// and LAN-published (0.0.0.0) services are called out in NOTES;
/// external services are listed as not managed.
///
/// Exit semantics: `Err(text)` — with the full table as the message —
/// when none of the requested/desired services has a container (Python
/// `show_status` returned false for "no containers"), or when podman
/// itself fails. A table with at least one existing container is `Ok`
/// even if some services are stopped/not created.
pub fn status_text(app: &App, services: &[String]) -> Result<String, String> {
    let containers = app.podman.list_containers().map_err(podman_err)?;
    // Stats are decoration: failure degrades to "-" columns, not an error.
    let stats = app.podman.stats().unwrap_or_default();
    let rendered = nyams_compose::render(&compose_config(app));
    let (desired, lan_exposed, render_note) = match &rendered {
        Ok(r) => (
            r.desired.services.clone(),
            r.desired.lan_exposed.clone(),
            None,
        ),
        Err(e) => (
            Vec::new(),
            Vec::new(),
            Some(format!("warning: compose render failed: {e}")),
        ),
    };

    // Rows: requested services if given, else desired ∪ actual (orphans
    // from an older config stay visible, marked as such).
    let expected: Vec<String> = if services.is_empty() {
        let mut all = desired.clone();
        for c in &containers {
            let name = c.service_or_name().to_owned();
            if !all.contains(&name) {
                all.push(name);
            }
        }
        all
    } else {
        services.to_vec()
    };
    let expected_refs: Vec<&str> = expected.iter().map(String::as_str).collect();
    let merged = merge_service_status(&expected_refs, &containers);

    let mut out = String::new();
    if let Some(note) = render_note {
        append(&mut out, &note);
    }
    append(
        &mut out,
        &format!(
            "{:<16} {:<12} {:<28} {:<24} {:>7} {:>10}  NOTES",
            "SERVICE", "STATE", "STATUS", "PORTS", "CPU%", "MEM"
        ),
    );
    let mut existing = 0usize;
    let mut running = 0usize;
    for row in &merged {
        let (status, ports, cpu, mem, mut notes) = match &row.container {
            Some(c) => {
                existing += 1;
                if c.state.is_running() {
                    running += 1;
                }
                let stat = stats
                    .iter()
                    .find(|s| s.name == c.name || (!c.id.is_empty() && s.id == c.id));
                let mut notes = Vec::new();
                if !desired.contains(&row.service) {
                    notes.push("not in desired config".to_owned());
                }
                if lan_exposed.contains(&row.service) {
                    notes.push("LAN-exposed (opt-in)".to_owned());
                }
                if c.ports.iter().any(|p| {
                    matches!(p.host_ip.as_deref(), Some("0.0.0.0") | Some("::") | Some(""))
                        && p.host_port.is_some_and(|port| port != 0)
                }) {
                    notes.push("publishes on 0.0.0.0 (LAN)".to_owned());
                }
                // Legacy host-net containers (old Seerr) bypass loopback
                // publishing entirely; inspect is best-effort per row.
                if app.podman.is_host_network(&c.name).unwrap_or(false) {
                    notes.push("host network (LAN-exposed)".to_owned());
                }
                (
                    if c.status.is_empty() {
                        "-".to_owned()
                    } else {
                        c.status.clone()
                    },
                    {
                        let p = c.port_displays();
                        if p.is_empty() {
                            "-".to_owned()
                        } else {
                            p.join(",")
                        }
                    },
                    stat.and_then(|s| s.cpu_percent)
                        .map(|v| format!("{v:.1}"))
                        .unwrap_or_else(|| "-".into()),
                    fmt_mem(stat.and_then(|s| s.mem_used_bytes)),
                    notes,
                )
            }
            None => ("-".into(), "-".into(), "-".into(), "-".into(), Vec::new()),
        };
        if row.state == ContainerState::NotCreated && !desired.contains(&row.service) {
            notes.push("unknown service".to_owned());
        }
        append(
            &mut out,
            &format!(
                "{:<16} {:<12} {:<28} {:<24} {:>7} {:>10}  {}",
                row.service,
                row.state.as_str(),
                status,
                ports,
                cpu,
                mem,
                notes.join("; ")
            ),
        );
    }

    // External services have no container by design; say so instead of
    // leaving the user wondering where they are.
    let cfg = &app.cfg;
    let externals: Vec<&str> = [
        ("sonarr", cfg.sonarr_enabled, cfg.sonarr_mode),
        ("radarr", cfg.radarr_enabled, cfg.radarr_mode),
        ("lidarr", cfg.lidarr_enabled, cfg.lidarr_mode),
        ("bazarr", cfg.bazarr_enabled, cfg.bazarr_mode),
        ("prowlarr", cfg.prowlarr_enabled, cfg.prowlarr_mode),
        ("qbittorrent", cfg.qbittorrent_enabled, cfg.qbittorrent_mode),
        ("sabnzbd", cfg.sabnzbd_enabled, cfg.sabnzbd_mode),
        ("flaresolverr", cfg.flaresolverr_enabled, cfg.flaresolverr_mode),
    ]
    .into_iter()
    .filter(|(_, enabled, m)| *enabled && *m == CfgMode::External)
    .map(|(name, _, _)| name)
    .collect();
    if !externals.is_empty() {
        append(
            &mut out,
            &format!("external (not managed): {}", externals.join(", ")),
        );
    }
    append(
        &mut out,
        &format!(
            "{running} running, {existing} existing, {} desired",
            desired.len()
        ),
    );

    if existing == 0 {
        let what = if services.is_empty() {
            "no containers found for this project".to_owned()
        } else {
            format!("no containers found for: {}", services.join(", "))
        };
        Err(format!("{out}\n{what}"))
    } else {
        Ok(out)
    }
}

/// Container logs. `follow` streams to the terminal (inherited stdio,
/// blocks until Ctrl-C) and returns an empty string; otherwise returns
/// the last `tail` lines captured.
pub fn logs(app: &App, service: &str, follow: bool, tail: u32) -> Result<String, String> {
    if follow {
        app.podman.logs_follow(service).map_err(podman_err)?;
        Ok(String::new())
    } else {
        let output = app.podman.logs(service, tail).map_err(podman_err)?;
        Ok(output.combined_trimmed())
    }
}
