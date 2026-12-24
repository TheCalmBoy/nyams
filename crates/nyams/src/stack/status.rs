use nyams_config::Mode as CfgMode;
use nyams_podman::{merge_service_status, ContainerState};

use super::compose_config::compose_config;
use super::enabled::{
    effective_primary_arr, enabled_set, fallback_grabbing_services, BUILTIN_SERVICES,
    MEDIA_SERVERS,
};
use super::lifecycle::append;
use super::podman_err;
use crate::App;

fn fmt_mem(bytes: Option<u64>) -> String {
    match bytes {
        Some(b) => format!("{:.1}MiB", b as f64 / (1024.0 * 1024.0)),
        None => "-".into(),
    }
}

/// Desired (compose) merged with reality (ps + stats), one row per
/// service; host-network/LAN services called out, external listed
/// unmanaged. `all_up` false (exit 1) if any desired/named service
/// not running incl. not created; orphans shown but do not fail.
/// `Err` only when podman itself fails.
pub fn status_text(app: &App, services: &[String]) -> Result<(String, bool), String> {
    let containers = app.podman.list_containers().map_err(podman_err)?;
    // Stats are decoration: failure degrades to "-" columns, not an error.
    let stats = app.podman.stats().unwrap_or_default();
    let rendered = compose_config(app).and_then(|c| nyams_compose::render(&c).map_err(|e| e.to_string()));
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
    let render_failed = render_note.is_some();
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
    let mut down: Vec<String> = Vec::new();
    // Fallback grabbing services are in the compose desired set
    // (explicit named start = trial/browse) but whole-stack start
    // deliberately does not start them; a stopped fallback is the
    // correct state, not "down".
    let fallback: Vec<&str> = enabled_set(&app.cfg)
        .map(|set| fallback_grabbing_services(&app.cfg, &set))
        .unwrap_or_default();
    for row in &merged {
        // Desired (or explicitly named) but not running = down.
        // Orphans outside the desired config do not fail status.
        let counts = !services.is_empty()
            || (desired.contains(&row.service)
                && !fallback.contains(&row.service.as_str()));
        if counts && row.state != ContainerState::Running {
            down.push(row.service.clone());
        }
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
                    // A built-in orphan is a disabled service whose
                    // container has not been orphan-removed yet:
                    // say its data survives, because disabling must
                    // never look like deleting.
                    if BUILTIN_SERVICES.contains(&row.service.as_str()) {
                        notes.push(
                            "not in desired config (disabled; its data is kept)"
                                .to_owned(),
                        );
                    } else {
                        notes.push("not in desired config".to_owned());
                    }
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
        if services.is_empty() && fallback.contains(&row.service.as_str()) {
            let primary = enabled_set(&app.cfg)
                .map(|set| effective_primary_arr(&app.cfg, &set).to_string())
                .unwrap_or_else(|_| "arr".to_string());
            notes.push(format!(
                "fallback ({primary} is primary; not started by whole-stack start, download clients disabled by reconcile)"
            ));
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

    // External services have no container by design; say so.
    // Enabled-ness from canonical set; external primary is external,
    // secondaries still local.
    let cfg = &app.cfg;
    let set = enabled_set(cfg).ok();
    let is_enabled = |name: &str| set.as_ref().is_some_and(|s| s.contains(name));
    let mut externals: Vec<&str> = [
        ("sonarr", cfg.sonarr_mode),
        ("radarr", cfg.radarr_mode),
        ("lidarr", cfg.lidarr_mode),
        ("bazarr", cfg.bazarr_mode),
        ("prowlarr", cfg.prowlarr_mode),
        ("qbittorrent", cfg.qbittorrent_mode),
        ("sabnzbd", cfg.sabnzbd_mode),
        ("flaresolverr", cfg.flaresolverr_mode),
    ]
    .into_iter()
    .filter(|(name, m)| is_enabled(name) && *m == CfgMode::External)
    .map(|(name, _)| name)
    .collect();
    if cfg.media_server_mode == CfgMode::External {
        // Only the primary is the external server; secondaries
        // run locally alongside it, never "external".
        if let Some(primary) = set.as_ref().and_then(|s| s.primary_media.as_deref()) {
            if let Some(media) = MEDIA_SERVERS.iter().find(|m| **m == primary) {
                externals.push(media);
            }
        }
    }
    if !externals.is_empty() {
        append(
            &mut out,
            &format!("external (not managed): {}", externals.join(", ")),
        );
    }
    // Several media servers: name the one Seerr/Bazarr follow, and
    // surface any primary substitution warning instead of hiding it.
    if let Some(set) = &set {
        let media = set.media_servers();
        if media.len() > 1 {
            append(
                &mut out,
                &format!(
                    "media servers: {} (primary: {}; Seerr/Bazarr follow the primary)",
                    media.join(", "),
                    set.primary_media.as_deref().unwrap_or("<none>")
                ),
            );
        }
        for warning in &set.warnings {
            append(&mut out, &format!("warning: {warning}"));
        }
    }
    let desired_count = if services.is_empty() {
        desired
            .iter()
            .filter(|svc| !fallback.contains(&svc.as_str()))
            .count()
    } else {
        desired.len()
    };
    append(
        &mut out,
        &format!("{running} running, {existing} existing, {desired_count} desired"),
    );

    if existing == 0 {
        append(
            &mut out,
            &if services.is_empty() {
                "no containers found for this project".to_owned()
            } else {
                format!("no containers found for: {}", services.join(", "))
            },
        );
    }
    if !down.is_empty() {
        append(&mut out, &format!("down: {}", down.join(", ")));
    }
    Ok((out, down.is_empty() && !render_failed))
}

/// Container logs. `follow` streams to the terminal (inherited stdio,
/// blocks until Ctrl-C) and returns an empty string; otherwise returns
/// the last `tail` lines captured. Deliberately NOT passed through
/// `human_compose_output`: a log line that happens to be 64 hex chars
/// is the service's own output, not compose spam.
pub fn logs(app: &App, service: &str, follow: bool, tail: u32) -> Result<String, String> {
    // Same bound the CLI enforces; dashboard callers get clamped
    // instead of silently defaulting or dumping unbounded history.
    let tail = tail.clamp(1, nyams_cli::MAX_LOG_TAIL);
    if follow {
        app.podman.logs_follow(service).map_err(podman_err)?;
        Ok(String::new())
    } else {
        let output = app.podman.logs(service, tail).map_err(podman_err)?;
        Ok(output.combined_trimmed())
    }
}
