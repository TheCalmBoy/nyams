//! `nyams update`: pull new images and recreate only what changed.
//! This replaces Watchtower outright (see
//! `nyams-rust-update-watchtower.md`): no socket-holding container, no
//! daemon, and `watchtower` is never a target here — if a legacy
//! Watchtower container still exists it is left for the next full
//! `compose up --remove-orphans` to drop once it is out of the
//! generated compose file.
//!
//! Pipeline: disk preflight → regenerate compose (never pull/up a
//! stale file) → snapshot containers → `compose pull` → recovering
//! `compose up -d <targets>` (the same ladder as `start`: verified
//! ports/duplicates, per-service recovery; podman-compose recreates
//! a service only when its image/config actually changed, so
//! unchanged services are not restarted) → health gate via
//! `list_containers` → record the outcome as a job. Targets are
//! intersected with the desired compose services: an orphan or
//! legacy Watchtower container never poisons the pull, and a named
//! service outside desired is a clear error before anything runs.
//!
//! Deliberately not here (design-doc scope, later rounds): digest
//! pre-check without pulling (`podman manifest inspect`), rollback to
//! the previous digest on health failure, pin/exclude config, and the
//! systemd timer. Old images are never pruned by this code, so a
//! manual rollback stays possible.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use nyams_podman::{validate_service_names, ContainerState, ContainerStatus};

use crate::{jobs, App};

/// Refuse to pull with less free space than this on the install /
/// image-store filesystem. One Arr image layer set can exceed 1 GiB;
/// pulling into a full disk leaves a half-updated stack.
const MIN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Warn (but proceed) below this.
const WARN_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Health gate budget after recreate. Arr first-boot DB migrations
/// are the slow case; 120s covers them without hanging forever.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(120);
const HEALTH_POLL: Duration = Duration::from_secs(2);

fn err_string(e: &nyams_podman::Error) -> String {
    let detail = e.detail();
    if detail.is_empty() {
        e.to_string()
    } else {
        format!("{e}: {detail}")
    }
}

/// Free bytes on the filesystem holding `path`, via `df -kP`
/// (std has no statvfs; same approach as the doctor disk check).
/// `None` = could not measure; preflight then warns, never blocks on
/// a measurement failure.
pub(crate) fn free_bytes(path: &Path) -> Option<u64> {
    // df needs an existing path; walk up to the nearest ancestor.
    let mut probe = path;
    while !probe.exists() {
        probe = probe.parent()?;
    }
    let out = std::process::Command::new("df")
        .args(["-kP", "--"])
        .arg(probe)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_df_free_bytes(&String::from_utf8_lossy(&out.stdout))
}

/// Parse `df -kP` output: header line, then
/// `Filesystem 1024-blocks Used Available Capacity Mounted-on`.
fn parse_df_free_bytes(text: &str) -> Option<u64> {
    let line = text.lines().nth(1)?;
    let avail_kib: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(avail_kib * 1024)
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

/// Disk preflight over the filesystems a pull writes to: the install
/// dir and the rootless image store (`~/.local/share/containers`).
/// Same filesystem measured twice is harmless (the min wins).
fn disk_preflight(app: &App) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let mut targets = vec![app.install_dir.clone()];
    if let Some(home) = std::env::var_os("HOME") {
        targets.push(
            std::path::PathBuf::from(home).join(".local/share/containers"),
        );
    }
    for target in &targets {
        match free_bytes(target) {
            Some(free) if free < MIN_FREE_BYTES => {
                return Err(format!(
                    "disk preflight: only {} free on the filesystem holding {} \
                     (need at least {} headroom to pull images safely). \
                     Free space first — `podman image prune` reclaims old \
                     images — then retry. Nothing was pulled or restarted.",
                    gib(free),
                    target.display(),
                    gib(MIN_FREE_BYTES),
                ));
            }
            Some(free) if free < WARN_FREE_BYTES => notes.push(format!(
                "warning: only {} free on the filesystem holding {}",
                gib(free),
                target.display()
            )),
            Some(_) => {}
            None => notes.push(format!(
                "warning: could not measure free space for {} (df failed); proceeding",
                target.display()
            )),
        }
    }
    Ok(notes)
}

fn by_service(containers: &[ContainerStatus]) -> BTreeMap<String, &ContainerStatus> {
    containers
        .iter()
        .map(|c| (c.service_or_name().to_owned(), c))
        .collect()
}

/// Services sharing gluetun's network namespace must be recreated
/// after gluetun itself, or they keep a stale netns. Detect them from
/// their live NetworkMode (`container:<gluetun-id-or-name>`) instead
/// of hard-coding which services the user routed through the VPN.
fn gluetun_dependents(
    app: &App,
    containers: &[ContainerStatus],
    desired: &[String],
) -> Vec<String> {
    let Some(gluetun) = containers.iter().find(|c| c.service_or_name() == "gluetun") else {
        return Vec::new();
    };
    let mut deps = Vec::new();
    for c in containers {
        let svc = c.service_or_name();
        if svc == "gluetun" || svc == "watchtower" {
            continue;
        }
        if let Ok(Some(mode)) = app.podman.network_mode(&c.name) {
            if mode == format!("container:{}", gluetun.id)
                || mode == format!("container:{}", gluetun.name)
                || mode == "service:gluetun"
            {
                deps.push(svc.to_owned());
            }
        }
    }
    // Inspect failure must not silently strand a tenant: union in
    // the config-declared VPN tenants that are in desired.
    if app.cfg.use_vpn {
        let mut tenants = vec!["qbittorrent"];
        if app.cfg.use_prowlarr_vpn {
            tenants.push("prowlarr");
        }
        if app.cfg.use_sabnzbd_vpn {
            tenants.push("sabnzbd");
        }
        for tenant in tenants {
            if desired.iter().any(|d| d == tenant) && !deps.iter().any(|d| d == tenant) {
                deps.push(tenant.to_string());
            }
        }
    }
    deps
}

/// Health gate: every target that was recreated/started must reach
/// Running (and not report unhealthy) within [`HEALTH_TIMEOUT`].
/// Exited/Dead fails fast. Returns one line per target.
fn health_gate(app: &App, targets: &[String]) -> Result<Vec<String>, String> {
    let deadline = Instant::now() + HEALTH_TIMEOUT;
    loop {
        let containers = app.podman.list_containers().map_err(|e| {
            format!("health gate: could not list containers: {}", err_string(&e))
        })?;
        let map = by_service(&containers);
        let mut lines = Vec::new();
        let mut pending = Vec::new();
        for svc in targets {
            match map.get(svc) {
                None => pending.push(format!("{svc}: no container yet")),
                Some(c) => {
                    let unhealthy = c.status.to_ascii_lowercase().contains("unhealthy");
                    match (&c.state, unhealthy) {
                        (ContainerState::Running, false) => {
                            lines.push(format!("{svc}: running ({})", c.image))
                        }
                        (ContainerState::Running, true) => {
                            pending.push(format!("{svc}: running but unhealthy"))
                        }
                        (ContainerState::Exited | ContainerState::Dead, _) => {
                            return Err(format!(
                                "health gate: {svc} is {} after update ({}). \
                                 Check `nyams logs {svc}`; the previous image \
                                 was kept, so this is recoverable.",
                                c.state.as_str(),
                                c.status.trim(),
                            ));
                        }
                        (state, _) => {
                            pending.push(format!("{svc}: {}", state.as_str()))
                        }
                    }
                }
            }
        }
        if pending.is_empty() {
            return Ok(lines);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "health gate: not healthy after {}s — {}. \
                 Containers were left as-is; check logs before retrying.",
                HEALTH_TIMEOUT.as_secs(),
                pending.join(", ")
            ));
        }
        std::thread::sleep(HEALTH_POLL);
    }
}

/// Update `services` (empty = every service that currently has a
/// container; a fresh install with no containers updates/starts the
/// whole project). Returns a human summary; failures are `Err` with
/// the registry/podman detail verbatim. Either way the outcome is
/// recorded as a job. Never touches `watchtower`.
pub fn update(app: &App, services: &[String]) -> Result<String, String> {
    let label = if services.is_empty() {
        "Update all services".to_owned()
    } else {
        format!("Update {}", services.join(", "))
    };
    match update_inner(app, services) {
        Ok(summary) => {
            jobs::record_in(&app.install_dir, &label, "succeeded", &summary);
            Ok(summary)
        }
        Err(e) => {
            jobs::record_in(&app.install_dir, &label, "failed", &e);
            Err(e)
        }
    }
}

fn update_inner(app: &App, services: &[String]) -> Result<String, String> {
    validate_service_names(services).map_err(|e| err_string(&e))?;
    if services.iter().any(|s| s == "watchtower") {
        return Err(
            "watchtower is not updated by nyams: it is removed in favour of \
             `nyams update` itself (no socket-holding container). Regenerate \
             the compose file and start the stack to drop the legacy container."
                .into(),
        );
    }

    let mut notes = disk_preflight(app)?;

    // Regenerate first: pulling/up'ing a stale compose file rides
    // along config edits never applied, removed custom services,
    // and a legacy Watchtower still in the old file. The rendered
    // desired set is also the authority for target filtering.
    let rendered = crate::stack::regenerate(app)
        .map_err(|e| format!("could not regenerate compose before update: {e}"))?;
    for warning in &rendered.warnings {
        notes.push(format!("warning: {warning}"));
    }
    let desired = rendered.desired.services.clone();
    // Named-but-not-desired: clear error, no pull, no doomed ups.
    let unknown: Vec<&String> = services.iter().filter(|s| !desired.contains(s)).collect();
    if !unknown.is_empty() {
        return Err(format!(
            "service(s) {} are not in the desired compose configuration \
             (disabled, external, or unknown; desired: {}); nothing was pulled or restarted",
            unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            desired.join(", ")
        ));
    }

    // Snapshot before: decides targets for update-all, which services
    // were running (only those get recreated — updating must not start
    // a stack the user deliberately stopped), and change reporting.
    let before = app
        .podman
        .list_containers()
        .map_err(|e| format!("could not list containers before update: {}", err_string(&e)))?;
    let before_map = by_service(&before);

    let explicit = !services.is_empty();
    let mut targets: Vec<String> = if explicit {
        services.to_vec()
    } else {
        // Update-all targets come from existing containers, but only
        // desired ones: an orphan/disabled/legacy container in ps
        // must not poison `pull` for the whole update.
        let (kept, excluded): (Vec<String>, Vec<String>) = before_map
            .keys()
            .cloned()
            .partition(|s| desired.contains(s));
        if !excluded.is_empty() {
            notes.push(format!(
                "warning: not updating container(s) outside the desired compose \
                 configuration (orphan/disabled/legacy): {}; run `nyams start` to clean up",
                excluded.join(", ")
            ));
        }
        kept
    };
    // Gluetun first, its netns dependents right after it.
    if targets.iter().any(|s| s == "gluetun") {
        for dep in gluetun_dependents(app, &before, &desired) {
            if !targets.contains(&dep) {
                notes.push(format!(
                    "{dep} shares gluetun's network namespace; recreating it too"
                ));
                targets.push(dep);
            }
        }
        targets.sort_by_key(|s| s != "gluetun");
    }

    // Empty targets = no containers yet: pull + up the whole project
    // (compose semantics), which is also first-start.
    let pull_refs: Vec<&str> = targets.iter().map(String::as_str).collect();
    app.podman
        .pull(&pull_refs)
        .map_err(|e| format!("pull failed, nothing restarted: {}", err_string(&e)))?;

    // Recreate only what was running (explicit targets are started even
    // if stopped — the user named them). `up -d` recreates a service
    // only when its image/config changed; unchanged ones keep running.
    let recreate: Vec<String> = targets
        .iter()
        .filter(|svc| {
            explicit
                || before_map
                    .get(svc.as_str())
                    .is_some_and(|c| c.state.is_running())
        })
        .cloned()
        .collect();
    let stayed_stopped: Vec<&String> = targets
        .iter()
        .filter(|svc| !recreate.contains(svc))
        .collect();

    if !recreate.is_empty() || targets.is_empty() {
        // Same recovering ladder as start: a half-recreated update
        // (exit 125, portless-running) is recovered and verified,
        // not left half-down with a bare error.
        let (_output, recovery_notes) =
            crate::stack::compose_up_recovering(app, &recreate, &desired, false)
                .map_err(|e| format!("images pulled, but recreate failed: {e}"))?;
        notes.extend(recovery_notes);
    }

    // Change report: a recreated service gets a new container id.
    let after = app.podman.list_containers().map_err(|e| {
        format!("updated, but could not verify containers after: {}", err_string(&e))
    })?;
    let after_map = by_service(&after);
    let mut changed = Vec::new();
    let mut unchanged = Vec::new();
    for svc in &recreate {
        match (before_map.get(svc), after_map.get(svc)) {
            (Some(old), Some(new)) if old.id != new.id => changed.push(svc.clone()),
            (None, Some(_)) => changed.push(svc.clone()),
            _ => unchanged.push(svc.clone()),
        }
    }

    // Health-gate everything we recreated/started. On a first start
    // (no targets known up front) gate whatever now exists.
    let gate_targets: Vec<String> = if targets.is_empty() {
        after_map
            .keys()
            .filter(|s| desired.contains(s))
            .cloned()
            .collect()
    } else {
        recreate.clone()
    };
    let health = if gate_targets.is_empty() {
        Vec::new()
    } else {
        health_gate(app, &gate_targets)?
    };

    let mut lines = notes;
    if targets.is_empty() {
        lines.push("pulled and started the whole stack (no containers existed)".into());
    } else {
        lines.push(format!(
            "pulled {} service(s): {}",
            targets.len(),
            targets.join(", ")
        ));
    }
    if !changed.is_empty() {
        lines.push(format!("recreated on new image: {}", changed.join(", ")));
    }
    if !unchanged.is_empty() {
        lines.push(format!(
            "already up to date, left running: {}",
            unchanged.join(", ")
        ));
    }
    if !stayed_stopped.is_empty() {
        lines.push(format!(
            "pulled but left stopped (was not running): {}",
            stayed_stopped
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    lines.extend(health);
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn df_parse() {
        let text = "Filesystem     1024-blocks    Used Available Capacity Mounted on\n\
                    /dev/sda1        100000000 89000000  11000000      89% /\n";
        assert_eq!(parse_df_free_bytes(text), Some(11_000_000 * 1024));
        assert_eq!(parse_df_free_bytes("garbage"), None);
        assert_eq!(parse_df_free_bytes(""), None);
    }
}
