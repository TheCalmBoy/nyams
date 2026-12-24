use nyams_compose::Rendered;
use nyams_podman::ContainerState;

use super::compose_config::regenerate;
use super::migrate::{
    prepared_app, remove_orphan_watchtower, split_watchtower, WATCHTOWER_NOT_STARTED,
};
use super::podman_err;
use super::recovery::{append_compose_result, compose_up_recovering, vpn_tenants};
use crate::App;

pub(super) fn refs(services: &[String]) -> Vec<&str> {
    services.iter().map(String::as_str).collect()
}

pub(super) fn append(out: &mut String, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(text);
}

/// Whole-stack operations (no services named) act on the desired
/// set minus the fallback Arr stack's grabbing services: a whole
/// `nyams start` must never restart fallback grabbing alongside
/// the primary (the 0.3.5 real-stack failure). Explicitly named
/// services pass through untouched — naming the fallback is the
/// trial/browse path, and reconcile still disables its download
/// clients while it is not primary.
pub(super) fn expand_whole_stack(
    app: &App,
    requested: &[String],
    desired: &[String],
) -> (Vec<String>, Option<String>) {
    if !requested.is_empty() {
        return (requested.to_vec(), None);
    }
    let fallback: Vec<&str> = super::enabled_set(&app.cfg)
        .map(|set| super::fallback_grabbing_services(&app.cfg, &set))
        .unwrap_or_default();
    let excluded: Vec<String> = desired
        .iter()
        .filter(|svc| fallback.contains(&svc.as_str()))
        .cloned()
        .collect();
    if excluded.is_empty() {
        return (Vec::new(), None);
    }
    let services: Vec<String> = desired
        .iter()
        .filter(|svc| !fallback.contains(&svc.as_str()))
        .cloned()
        .collect();
    let primary = super::enabled_set(&app.cfg)
        .map(|set| super::effective_primary_arr(&app.cfg, &set).to_string())
        .unwrap_or_else(|_| "arr".to_string());
    (
        services,
        Some(format!(
            "info: fallback {} not started by whole-stack operation \
             ({primary} is primary; its data is kept and reconcile \
             disables its download clients so it cannot grab — start \
             it explicitly by name to browse/trial it)",
            excluded.join(", ")
        )),
    )
}

fn append_warnings(out: &mut String, rendered: &Rendered) {
    for warning in &rendered.warnings {
        append(out, &format!("warning: {warning}"));
    }
}

/// Reconcile after containers come up. Returns true when a core
/// service failed to reconcile; the caller then fails the command
/// (exit 1) with the report, instead of claiming success.
fn append_reconcile(app: &App, out: &mut String) -> bool {
    let report = crate::reconcile::reconcile_all(app);
    let failed = crate::reconcile::report_has_core_failure(&report);
    append(out, &report);
    failed
}

fn finish_up(out: String, reconcile_failed: bool) -> Result<String, String> {
    if reconcile_failed {
        Err(format!(
            "{out}\ncontainers are up, but auto-reconcile failed for a core service              (see the skipped/failed lines above); fix the cause, then run `nyams start` again"
        ))
    } else {
        Ok(out)
    }
}

/// Remove pre-per-install-project containers (`nyams`, bare names)
/// only if carrying this install's `nyams.install-id` (ownership
/// proof), avoiding collisions/orphan duplicates. Foreign `nyams`
/// projects untouched. Best-effort notes; failure warns.
pub(crate) fn migrate_legacy_project(app: &App) -> Vec<String> {
    match app.podman.remove_legacy_project_containers() {
        Ok(removed) if removed.is_empty() => Vec::new(),
        Ok(removed) => vec![format!(
            "Migrated this install to its own compose project ({}): removed {}              legacy container(s) [{}]; they are recreated under the new project.",
            app.podman.project_name(),
            removed.len(),
            removed.join(", ")
        )],
        Err(e) if e.is_not_found() => Vec::new(),
        Err(e) => vec![format!(
            "warning: could not check/remove legacy-project containers: {}",
            podman_err(e)
        )],
    }
}

/// Migrate Watchtower off, regenerate, remove orphan, `up -d`,
/// reconcile (core failure fails the command), dashboard ensure.
/// Empty `services` = whole project.
pub fn start(app: &App, services: &[String]) -> Result<String, String> {
    let (app, notes) = prepared_app(app)?;
    let app = &app;
    let mut out = String::new();
    for note in &notes {
        append(&mut out, note);
    }
    let rendered = regenerate(app).map_err(|e| {
        if out.is_empty() {
            e
        } else {
            format!("{out}\n{e}")
        }
    })?;
    append_warnings(&mut out, &rendered);
    for note in migrate_legacy_project(app).into_iter().chain(remove_orphan_watchtower(app)) {
        append(&mut out, &note);
    }
    let (services, watchtower_requested) = split_watchtower(services);
    if watchtower_requested {
        append(&mut out, WATCHTOWER_NOT_STARTED);
        if services.is_empty() {
            // Only Watchtower named: migration/removal is the whole job;
            // `compose up watchtower` would fail (not in compose file).
            append(&mut out, &crate::autostart::ensure_dashboard(app));
            return Ok(out);
        }
    }
    let (services, fallback_note) =
        expand_whole_stack(app, &services, &rendered.desired.services);
    if let Some(note) = fallback_note {
        append(&mut out, &note);
    }
    let tenants = vpn_tenants(app, &rendered.desired.services);
    let gluetun_named = services.iter().any(|s| s == "gluetun");
    let services = expand_gluetun_tenants(&services, &rendered.desired.services, &tenants);
    if gluetun_named && services.len() > 1 {
        append(
            &mut out,
            "info: gluetun named; recreating its VPN tenants too so they move to the new network namespace.",
        );
    }
    // Force-recreate when gluetun is named: a plain up that recreates
    // gluetun (compose change) would strand tenants in the dead
    // netns, and plain up would not recreate the tenants to follow.
    let (output, recovery_notes) =
        compose_up_recovering(app, &services, &rendered.desired.services, gluetun_named)
            .map_err(|err| {
                if out.is_empty() { err } else { format!("{out}\n{err}") }
            })?;
    for note in &recovery_notes { append(&mut out, note); }
    append_compose_result(&mut out, "Containers started successfully.", &output);
    let reconcile_failed = append_reconcile(app, &mut out);
    append(&mut out, &crate::autostart::ensure_dashboard(app));
    finish_up(out.clone(), reconcile_failed || out.contains("cannot start: host port"))
}

/// Destroy + recreate containers, then reconcile + dashboard like
/// `start`. Named: label-verified force-remove + up. None: whole-
/// project down (data kept) + up. Not `restart`: new compose/env/
/// images apply.
pub fn recycle(app: &App, services: &[String]) -> Result<String, String> {
    let (app, notes) = prepared_app(app)?;
    let app = &app;
    let mut out = String::new();
    for note in &notes {
        append(&mut out, note);
    }
    let rendered = regenerate(app).map_err(|e| {
        if out.is_empty() { e } else { format!("{out}\n{e}") }
    })?;
    append_warnings(&mut out, &rendered);
    for note in migrate_legacy_project(app).into_iter().chain(remove_orphan_watchtower(app)) {
        append(&mut out, &note);
    }
    let (services, watchtower_requested) = split_watchtower(services);
    if watchtower_requested {
        append(&mut out, WATCHTOWER_NOT_STARTED);
        if services.is_empty() {
            append(&mut out, &crate::autostart::ensure_dashboard(app));
            return Ok(out);
        }
    }
    // Named-but-not-desired is a clear error before any teardown:
    // never rm an orphan the user just disabled, never doomed ups.
    let unknown: Vec<&String> = services
        .iter()
        .filter(|svc| !rendered.desired.services.contains(svc))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "{}{}service(s) {} are not in the desired compose configuration              (disabled, external, or unknown; desired: {}); nothing was recycled",
            out,
            if out.is_empty() { "" } else { "\n" },
            unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            rendered.desired.services.join(", ")
        ));
    }
    let (services, fallback_note) =
        expand_whole_stack(app, &services, &rendered.desired.services);
    if let Some(note) = fallback_note {
        append(&mut out, &note);
    }
    let tenants = vpn_tenants(app, &rendered.desired.services);
    let services = expand_gluetun_tenants(&services, &rendered.desired.services, &tenants);
    // Teardown failure never aborts before the up: a partial down/rm
    // is exactly when the recovering up must run, or the stack is
    // left half-deleted. Errors are collected and reported; the up
    // (and its verification) decides the final result.
    let mut teardown_errors: Vec<String> = Vec::new();
    if services.is_empty() {
        match app.podman.down(false) {
            Ok(output) => {
                append_compose_result(&mut out, "Containers removed for recycle.", &output)
            }
            Err(e) => teardown_errors.push(format!("compose down: {}", podman_err(e))),
        }
    } else {
        for service in &services {
            let containers = match app.podman.managed_containers(service) {
                Ok(containers) => containers,
                Err(e) => {
                    teardown_errors.push(format!(
                        "listing {service} containers for recycle: {}",
                        podman_err(e)
                    ));
                    continue;
                }
            };
            if containers.is_empty() {
                append(&mut out, &format!("{service}: no container to remove; creating fresh"));
            }
            for container in &containers {
                let target = if container.id.is_empty() {
                    container.name.as_str()
                } else {
                    container.id.as_str()
                };
                match app.podman.rm_force(target) {
                    Ok(_) => append(&mut out, &format!("{service}: container destroyed")),
                    Err(e) => teardown_errors.push(format!(
                        "removing {service} container {}: {}",
                        container.name,
                        podman_err(e)
                    )),
                }
            }
        }
    }
    if !teardown_errors.is_empty() {
        append(
            &mut out,
            &format!(
                "warning: recycle teardown was incomplete ({});                  bringing the stack back up and verifying it anyway",
                teardown_errors.join("; ")
            ),
        );
    }
    let (output, recovery_notes) =
        compose_up_recovering(app, &services, &rendered.desired.services, false).map_err(
            |err| {
                if out.is_empty() {
                    err
                } else {
                    format!("{out}\n{err}")
                }
            },
        )?;
    for note in &recovery_notes { append(&mut out, note); }
    append_compose_result(&mut out, "Containers recreated successfully.", &output);
    let reconcile_failed = append_reconcile(app, &mut out);
    append(&mut out, &crate::autostart::ensure_dashboard(app));
    finish_up(out.clone(), reconcile_failed || out.contains("cannot start: host port"))
}

/// `compose stop`. No regeneration: teardown must work with a broken
/// config. Empty `services` stops the whole project. Naming Watchtower
/// removes its legacy container instead (it is no longer in compose,
/// so `compose stop watchtower` would just error).
pub fn stop(app: &App, services: &[String]) -> Result<String, String> {
    let (services, watchtower_requested) = split_watchtower(services);
    let mut out = String::new();
    if watchtower_requested {
        let notes = remove_orphan_watchtower(app);
        if notes.is_empty() {
            append(&mut out, "Watchtower: no nyams-managed legacy container to remove.");
        }
        for note in notes {
            append(&mut out, &note);
        }
        if services.is_empty() {
            return Ok(out);
        }
    }
    let output = app.podman.stop(&refs(&services)).map_err(podman_err)?;
    append_compose_result(&mut out, "Containers stopped successfully.", &output);
    Ok(out)
}

/// Requested services plus, if gluetun named, its netns tenants
/// (else stranded in dead namespace). Empty = whole project.
fn expand_gluetun_tenants(
    requested: &[String],
    desired: &[String],
    tenants: &[String],
) -> Vec<String> {
    let mut out = requested.to_vec();
    if requested.iter().any(|s| s == "gluetun") {
        for tenant in tenants {
            if desired.iter().any(|d| d == tenant) && !out.iter().any(|s| s == tenant) {
                out.push(tenant.clone());
            }
        }
    }
    out
}

/// Migrate Watchtower off, provision secrets, regenerate, remove the
/// orphan, then recreate with `compose up -d --force-recreate` so
/// the regenerated compose (env, ports, topology, image) actually
/// applies — plain `compose restart` reuses existing containers and
/// silently ignores all of it. Then reconcile + dashboard ensure.
pub fn restart(app: &App, services: &[String]) -> Result<String, String> {
    let (app, notes) = prepared_app(app)?;
    let app = &app;
    let mut out = String::new();
    for note in &notes {
        append(&mut out, note);
    }
    let rendered = regenerate(app).map_err(|e| {
        if out.is_empty() {
            e
        } else {
            format!("{out}\n{e}")
        }
    })?;
    append_warnings(&mut out, &rendered);
    for note in migrate_legacy_project(app).into_iter().chain(remove_orphan_watchtower(app)) {
        append(&mut out, &note);
    }
    let (services, watchtower_requested) = split_watchtower(services);
    if watchtower_requested {
        append(&mut out, WATCHTOWER_NOT_STARTED);
        if services.is_empty() {
            append(&mut out, &crate::autostart::ensure_dashboard(app));
            return Ok(out);
        }
    }
    let (services, fallback_note) =
        expand_whole_stack(app, &services, &rendered.desired.services);
    if let Some(note) = fallback_note {
        append(&mut out, &note);
    }
    let tenants = vpn_tenants(app, &rendered.desired.services);
    let services = expand_gluetun_tenants(&services, &rendered.desired.services, &tenants);
    let (output, recovery_notes) =
        compose_up_recovering(app, &services, &rendered.desired.services, true).map_err(|err| {
            if out.is_empty() { err } else { format!("{out}\n{err}") }
        })?;
    for note in &recovery_notes { append(&mut out, note); }
    append_compose_result(&mut out, "Containers recreated successfully (restart applies regenerated compose/env).", &output);
    let reconcile_failed = append_reconcile(app, &mut out);
    append(&mut out, &crate::autostart::ensure_dashboard(app));
    finish_up(out.clone(), reconcile_failed || out.contains("cannot start: host port"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigRestart {
    Restarted,
    /// No restart was issued: the container is absent (`None`) or in
    /// this non-running state, so a config-file change applies when
    /// it next starts. Paused is reported here too — only a running
    /// container is auto-restarted.
    NotRunning(Option<ContainerState>),
}

/// Restart one container to re-read a changed config file (Bazarr
/// config.yaml). Deliberately NOT [`restart`]: that regenerates,
/// force-recreates and reconciles — recursion from reconcile, and
/// heavier than needed. Plain `compose restart` reuses container;
/// process re-reads config.
///
/// Only running containers restart (stopped/absent picks config up
/// next start; restarting would start a stopped service). State
/// verified running after; anything else is `Err` with fix.
pub(crate) fn restart_running_service(
    app: &App,
    service: &str,
) -> Result<ConfigRestart, String> {
    let state = app
        .podman
        .container_state(service)
        .map_err(|e| format!("could not check whether {service} is running: {}", podman_err(e)))?;
    match state {
        Some(state) if state.is_running() => {}
        other => return Ok(ConfigRestart::NotRunning(other)),
    }
    app.podman
        .restart(&[service])
        .map_err(|e| format!("restarting {service} container: {}", podman_err(e)))?;
    match app.podman.container_state(service) {
        Ok(Some(state)) if state.is_running() => Ok(ConfigRestart::Restarted),
        Ok(Some(state)) => Err(format!(
            "{service} container is {state} after restart, not running"
        )),
        Ok(None) => Err(format!("{service} container disappeared after restart")),
        Err(e) => Err(format!(
            "could not verify {service} container state after restart: {}",
            podman_err(e)
        )),
    }
}

/// `compose down` without volumes: containers and networks removed,
/// data kept. No regeneration (see `stop`).
pub fn remove(app: &App) -> Result<String, String> {
    let mut out = String::new();
    match app.podman.down(false) {
        Ok(output) => append_compose_result(&mut out, "Containers removed successfully.", &output),
        Err(nyams_podman::Error::ComposeMissing { .. }) => {
            append(&mut out, "No compose file; nothing to remove for this project.")
        }
        Err(e) => return Err(podman_err(e)),
    }
    for note in migrate_legacy_project(app) {
        append(&mut out, &note);
    }
    Ok(out)
}

/// `compose down --volumes`: containers, networks, and volumes removed.
/// Host files (config/media directories) are the caller's concern.
/// No regeneration (see `stop`).
pub fn destroy_containers(app: &App) -> Result<String, String> {
    let mut out = String::new();
    match app.podman.down(true) {
        Ok(output) => append_compose_result(
            &mut out,
            "Containers and volumes removed successfully.",
            &output,
        ),
        Err(nyams_podman::Error::ComposeMissing { .. }) => {
            append(&mut out, "No compose file; no project containers to remove.")
        }
        Err(e) => return Err(podman_err(e)),
    }
    // Legacy-project containers must not survive destroy; failure is
    // real error. Exception: missing podman with already-missing
    // compose file = config-only install, no runtime hiding containers.
    let removed = match app.podman.remove_legacy_project_containers() {
        Ok(removed) => removed,
        Err(e) if e.is_not_found() => {
            append(
                &mut out,
                "warning: no podman binary found; legacy-project containers \
                 could not be checked",
            );
            Vec::new()
        }
        Err(e) => return Err(podman_err(e)),
    };
    if !removed.is_empty() {
        append(
            &mut out,
            &format!("Removed legacy-project container(s): {}", removed.join(", ")),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
