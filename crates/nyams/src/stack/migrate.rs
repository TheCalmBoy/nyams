use std::fs;

use super::enabled::migrate_legacy_enabled_services;
use super::lifecycle::start;
use super::podman_err;
use crate::App;

/// Confirmed pause-process recovery (dashboard button; caller
/// checks typed confirmation). Re-probes first: migrate stops ALL
/// rootless containers, so only in verified pause-process failure
/// — healthy/other failure is refusal. On success nyams restarts;
/// other containers stay stopped, summary says so. Never reboots.
pub(crate) fn podman_migrate_recovery(app: &App) -> Result<String, String> {
    match app.podman.list_containers() {
        Ok(_) => {
            return Err(
                "Podman is responding again, so `podman system migrate` was NOT run \
                 (it would stop all of your rootless containers for nothing). \
                 Run Start stack / `nyams start` if services are down."
                    .to_string(),
            );
        }
        Err(e) if !e.is_pause_process_failure() => {
            return Err(format!(
                "Podman is failing, but not with the pause-process error, so \
                 `podman system migrate` was NOT run (it stops all of your \
                 rootless containers and only fixes that one failure class): {}",
                podman_err(e)
            ));
        }
        Err(_) => {} // pause-process class confirmed: proceed
    }
    app.podman.system_migrate().map_err(|e| {
        format!(
            "`podman system migrate` failed, so nothing was restarted: {}",
            podman_err(e)
        )
    })?;
    // Verify the runtime answers before claiming recovery; a fresh
    // pause process is created by this very probe.
    app.podman.list_containers().map_err(|e| {
        format!(
            "`podman system migrate` ran, but podman still cannot list containers: {}",
            podman_err(e)
        )
    })?;
    let started = start(app, &[]).map_err(|e| {
        format!(
            "Podman recovered (`podman system migrate` succeeded and podman answers again), \
             but starting the nyams stack failed: {e}\nRun `nyams start` / Start stack to retry."
        )
    })?;
    Ok(format!(
        "Podman recovered: `podman system migrate` stopped all rootless containers and the \
         broken pause process, then the nyams stack was started again. Any non-nyams \
         containers remain stopped until you start them.\n{started}"
    ))
}

/// Does the `.env` on disk still say `WATCHTOWER_ENABLED=true` (last
/// occurrence wins, as in the config parser)? Config load may already
/// have migrated it off in memory; start must still persist the
/// migration so the file itself stops saying true.
fn env_file_watchtower_enabled(path: &std::path::Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let mut enabled = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(value) = line.strip_prefix("WATCHTOWER_ENABLED=") {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            enabled = matches!(
                value.to_ascii_lowercase().as_str(),
                "true" | "on" | "1" | "yes"
            );
        }
    }
    enabled
}

/// Force Watchtower off, persisting to `.env` if it was on. Failed
/// save is a warning, not abort: compose still omits it, orphan
/// still removed, next start retries persist.
pub(crate) fn migrated_app(app: &App) -> (App, Vec<String>) {
    let mut cfg = app.cfg.clone();
    let mut notes = Vec::new();
    if cfg.watchtower_enabled || env_file_watchtower_enabled(&app.env_path) {
        cfg.watchtower_enabled = false;
        // This save must not write the legacy ENABLED_SERVICES key
        // back: fold it into the canonical keys first. A legacy
        // set that does not parse is left for provision to report
        // as the hard error it is; the save below is then skipped
        // rather than persisting the legacy spelling again.
        if let Err(e) = migrate_legacy_enabled_services(&mut cfg) {
            notes.push(format!(
                "warning: Watchtower was enabled but the legacy enabled set                  could not be migrated ({e}); WATCHTOWER_ENABLED=false was                  not persisted — fix the set in .env, then run `nyams start`"
            ));
            return (
                App {
                    cfg,
                    install_dir: app.install_dir.clone(),
                    env_path: app.env_path.clone(),
                    podman: app.podman.clone(),
                },
                notes,
            );
        }
        let _ = fs::create_dir_all(&app.install_dir);
        match cfg.save(&app.env_path) {
            // Info, not an error: migration succeeding is the
            // expected upgrade path. The `info:` prefix also keeps
            // CLI error rendering from labelling it `error:` when a
            // later step in the same command fails (see app::fail).
            Ok(_) => notes.push(
                "info: Watchtower was enabled: disabled it (WATCHTOWER_ENABLED=false in .env). \
                 It held the Podman socket and auto-updated with no rollback; \
                 `nyams update` replaces it."
                    .to_string(),
            ),
            Err(e) => notes.push(format!(
                "warning: Watchtower was enabled but saving WATCHTOWER_ENABLED=false to {} \
                 failed: {}; compose still omits it and the legacy container is still \
                 removed, but fix .env so it stays off",
                app.env_path.display(),
                e.to_string().trim()
            )),
        }
    }
    (
        App {
            cfg,
            install_dir: app.install_dir.clone(),
            env_path: app.env_path.clone(),
            podman: app.podman.clone(),
        },
        notes,
    )
}

/// Watchtower migration + first-run provisioning, before compose is
/// regenerated or any container is (re)created: secrets generated /
/// adopted into `.env` and service config files pre-seeded, so the
/// containers that come up already match what reconcile expects.
pub(super) fn prepared_app(app: &App) -> Result<(App, Vec<String>), String> {
    let (app, mut notes) = migrated_app(app);
    let (app, mut provision_notes) = crate::provision::provision(&app)?;
    notes.append(&mut provision_notes);
    Ok((app, notes))
}

/// Remove legacy Watchtower only if it carries this project's
/// labels (verified client-side, `rm_force` re-verifies by ID).
/// Foreign namesake left silently; no podman = silent. Else loud
/// warning: socket-holding updater must never survive unnoticed.
pub(crate) fn remove_orphan_watchtower(app: &App) -> Vec<String> {
    let containers = match app.podman.managed_containers("watchtower") {
        Ok(containers) => containers,
        Err(e) if e.is_not_found() => return Vec::new(),
        Err(e) => {
            return vec![format!(
                "warning: could not check for a legacy Watchtower container: {}",
                podman_err(e)
            )]
        }
    };
    let mut notes = Vec::new();
    for container in &containers {
        let target = if container.id.is_empty() {
            container.name.as_str()
        } else {
            container.id.as_str()
        };
        match app.podman.rm_force(target) {
            Ok(_) => notes.push(
                "info: Removed the legacy Watchtower container (it held the Podman socket; \
                 `nyams update` replaces it)."
                    .to_string(),
            ),
            Err(e) => notes.push(format!(
                "warning: could not remove the legacy Watchtower container {}: {}; \
                 it holds the Podman socket — remove it with `podman rm -f {}`",
                container.name,
                podman_err(e),
                container.name
            )),
        }
    }
    notes
}

/// Split a requested service list into (services to act on, whether
/// Watchtower was named). Watchtower is never started/restarted, even
/// when named explicitly — migration + orphan removal is its whole
/// lifecycle now.
pub(super) fn split_watchtower(services: &[String]) -> (Vec<String>, bool) {
    let requested = services.iter().any(|s| s == "watchtower");
    let rest = services
        .iter()
        .filter(|s| s.as_str() != "watchtower")
        .cloned()
        .collect();
    (rest, requested)
}

pub(super) const WATCHTOWER_NOT_STARTED: &str =
    "Watchtower is not started: it is removed (it held the Podman socket); \
     use `nyams update` for image updates.";

#[cfg(test)]
mod tests;
