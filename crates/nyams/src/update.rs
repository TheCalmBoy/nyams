//! `nyams update`: pull images, recreate only what changed. No daemon/
//! socket container; `watchtower` never a target (legacy container left
//! for next `compose up --remove-orphans`).
//! Pipeline: disk preflight → regenerate compose → snapshot → Ferrofin
//! guard if targeted (one-way migration: warn, digest/id, stop, DB-subset
//! backup, abort before pull on backup failure) → pull → recovering
//! `up -d` (as `start`; unchanged not restarted) → health gate → record
//! job. Targets ∩ desired: orphans never poison pull, named-undesired
//! errors before anything runs. Old images never pruned (manual rollback;
//! Ferrofin rollback must also restore DB backup).

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nyams_podman::{validate_service_names, ContainerState, ContainerStatus};

use crate::{jobs, App};

/// Refuse pull below this free: Arr layers >1GiB, full disk half-updates.
const MIN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const WARN_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Health budget: Arr first-boot migrations are slow case.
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

/// Free bytes via `df -kP` (std has no statvfs). `None`=unmeasurable:
/// preflight warns, never blocks on measurement failure.
pub(crate) fn free_bytes(path: &Path) -> Option<u64> {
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

/// Parse `df -kP` (Available column).
fn parse_df_free_bytes(text: &str) -> Option<u64> {
    let line = text.lines().nth(1)?;
    let avail_kib: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(avail_kib * 1024)
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

/// Preflight install + image-store filesystems; min wins.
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

/// Gluetun netns tenants recreate after gluetun or keep stale netns;
/// detect via live NetworkMode, not hard-coded VPN list.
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
    // Inspect failure: union config-declared tenants, don't strand.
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

/// Recreated targets must reach Running/not-unhealthy in timeout;
/// Exited/Dead fails fast.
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

/// Empty/`<no value>` digest (local build) falls through to id.
fn parse_image_identity(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    let (digest, id) = line.split_once('|').unwrap_or((line, ""));
    let clean = |v: &str| {
        let v = v.trim();
        (!v.is_empty() && v != "<no value>").then(|| v.to_owned())
    };
    if let Some(digest) = clean(digest) {
        return Some(format!("digest {digest}"));
    }
    clean(id).map(|id| format!("image id {id}"))
}

/// Image identity for reporting (digest, else id, else None): shows if
/// floating tag actually changed. Reporting never fails update; 15s bound
/// so wedged podman cannot hang it.
fn image_identity(app: &App, image: &str) -> Option<String> {
    use std::io::Read;
    // Flag-injection guard: leading '-'/whitespace never valid here.
    if image.is_empty()
        || image.starts_with('-')
        || image.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let mut child = std::process::Command::new(app.podman.binary())
        .args([
            "image",
            "inspect",
            "--format",
            "{{.Digest}}|{{.Id}}",
            "--",
            image,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut out = String::new();
                child.stdout.take()?.read_to_string(&mut out).ok()?;
                return parse_image_identity(&out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
}

/// Ferrofin targeted = named, in update-all, or first-start whole-stack.
/// Decided pre-pull: changed-or-not known only after, too late for backup.
fn ferrofin_targeted(targets: &[String], desired: &[String]) -> bool {
    targets.iter().any(|s| s == "ferrofin")
        || (targets.is_empty() && desired.iter().any(|s| s == "ferrofin"))
}

/// Service `image:` from rendered compose (overrides included).
fn parse_service_image(yaml: &str, service: &str) -> Option<String> {
    let header = format!("\n  {service}:\n");
    let start = yaml.find(&header)? + header.len();
    for line in yaml[start..].lines() {
        if !line.is_empty() && !line.starts_with("    ") {
            break;
        }
        if let Some(rest) = line.trim_start().strip_prefix("image:") {
            let image = rest.trim().trim_matches('"');
            if !image.is_empty() {
                return Some(image.to_owned());
            }
        }
    }
    None
}

/// Never in DB subset: regenerate/re-fetchable, not migrated.
const FERROFIN_BACKUP_SKIP_DIRS: &[&str] = &["cache", "metadata", "trickplay", "transcoding-temp"];

fn is_ferrofin_db_file(rel: &Path) -> bool {
    let name = rel.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
    name.ends_with(".db")
        || name.ends_with(".db-wal")
        || name.ends_with(".db-shm")
        // Device identity is part of adoption subset.
        || rel == Path::new("data/device.txt")
}

/// DB subset: `*.db{,-wal,-shm}` + device.txt, depth 3, skip cache/
/// metadata. Symlinked DB is hard error: following copies outside tree,
/// skipping silently incompletes backup.
fn collect_ferrofin_db_files(
    dir: &Path,
    rel: &Path,
    depth: u32,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let child_rel = rel.join(&name);
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|e| format!("cannot stat {}: {e}", entry.path().display()))?;
        if meta.file_type().is_symlink() {
            if is_ferrofin_db_file(&child_rel) {
                return Err(format!(
                    "{} is a symlink; refusing to back up a Ferrofin database \
                     through a symlink (replace it with the real file first)",
                    entry.path().display()
                ));
            }
            continue;
        }
        if meta.is_dir() {
            if depth < 3 && !FERROFIN_BACKUP_SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                collect_ferrofin_db_files(&entry.path(), &child_rel, depth + 1, out)?;
            }
        } else if meta.is_file() && is_ferrofin_db_file(&child_rel) {
            out.push(child_rel);
        }
    }
    Ok(())
}

/// Copy subset to `backups/ferrofin-pre-update-<epoch>/` (0700/0600:
/// hashes inside). `Ok(None)`=no DB yet. Failure removes partial, Err
/// aborts pre-pull: half-backup as rollback worse than none.
fn backup_ferrofin_db(install_dir: &Path, epoch: u64) -> Result<Option<PathBuf>, String> {
    let src = install_dir.join("config").join("ferrofin");
    if !src.is_dir() {
        return Ok(None);
    }
    let mut files = Vec::new();
    collect_ferrofin_db_files(&src, Path::new(""), 0, &mut files)?;
    if files.is_empty() {
        return Ok(None);
    }
    let backups = install_dir.join("backups");
    let mut dest = backups.join(format!("ferrofin-pre-update-{epoch}"));
    let mut suffix = 1;
    while dest.exists() {
        dest = backups.join(format!("ferrofin-pre-update-{epoch}-{suffix}"));
        suffix += 1;
    }
    let copy_all = |dest: &Path| -> Result<(), String> {
        std::fs::create_dir_all(dest)
            .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
        let _ = std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o700));
        for rel in &files {
            let to = dest.join(rel);
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
            std::fs::copy(src.join(rel), &to).map_err(|e| {
                format!("cannot copy {} to {}: {e}", src.join(rel).display(), to.display())
            })?;
            let _ = std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600));
        }
        let manifest = format!(
            "Ferrofin pre-upgrade database backup\n\
             source: {}\n\
             taken: epoch {epoch} (before `nyams update` pulled/recreated Ferrofin)\n\
             files:\n{}\n\
             Restore by stopping Ferrofin, copying these files back over \
             config/ferrofin at the same relative paths, then starting the \
             Ferrofin version that wrote them. Ferrofin migrations are \
             one-way: an older binary against a newer migrated database \
             can fail or corrupt it.\n",
            src.display(),
            files
                .iter()
                .map(|f| format!("  {}", f.display()))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let manifest_path = dest.join("PRE-UPDATE-BACKUP.txt");
        std::fs::write(&manifest_path, manifest)
            .map_err(|e| format!("cannot write {}: {e}", manifest_path.display()))?;
        let _ = std::fs::set_permissions(&manifest_path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    };
    match copy_all(&dest) {
        Ok(()) => Ok(Some(dest)),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dest);
            Err(format!("{e} (partial backup {} removed)", dest.display()))
        }
    }
}

fn epoch_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Empty = services with containers (fresh: whole project). Outcome
/// recorded as job either way; never touches watchtower.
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

    // Regenerate first: stale compose rides unapplied edits/legacy
    // Watchtower; rendered desired set filters targets.
    let rendered = crate::stack::regenerate(app)
        .map_err(|e| format!("could not regenerate compose before update: {e}"))?;
    for warning in &rendered.warnings {
        notes.push(format!("warning: {warning}"));
    }
    let desired = rendered.desired.services.clone();
    let unknown: Vec<&String> = services.iter().filter(|s| !desired.contains(s)).collect();
    if !unknown.is_empty() {
        return Err(format!(
            "service(s) {} are not in the desired compose configuration \
             (disabled, external, or unknown; desired: {}); nothing was pulled or restarted",
            unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            desired.join(", ")
        ));
    }

    // Snapshot decides targets/running (never start deliberately stopped
    // stack) and change reporting.
    let before = app
        .podman
        .list_containers()
        .map_err(|e| format!("could not list containers before update: {}", err_string(&e)))?;
    let before_map = by_service(&before);

    let explicit = !services.is_empty();
    let mut targets: Vec<String> = if explicit {
        services.to_vec()
    } else {
        // Only desired containers target; orphans must not poison pull.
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

    // Recreate running + explicit targets only. Computed pre-pull so
    // Ferrofin guard knows stopped Ferrofin will be started again.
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

    // Ferrofin floats :latest, migrations one-way: image downgrade alone
    // is not rollback. Warn, digest, stop (live SQLite copy tears), backup;
    // failed backup aborts before pull.
    let ferrofin_in_update = ferrofin_targeted(&targets, &desired);
    let mut ferrofin_image: Option<String> = None;
    let mut ferrofin_before_identity: Option<String> = None;
    let mut ferrofin_backup: Option<PathBuf> = None;
    let mut ferrofin_stopped_for_backup = false;
    if ferrofin_in_update {
        notes.push(
            "warning: Ferrofin floats on :latest and its database migrations are \
             one-way; backing up the config/ferrofin database subset before \
             pulling/recreating it (downgrading the image later without \
             restoring that backup can fail or corrupt the database)"
                .into(),
        );
        ferrofin_image = parse_service_image(&rendered.compose_yaml, "ferrofin");
        if let Some(image) = &ferrofin_image {
            ferrofin_before_identity = image_identity(app, image);
            notes.push(format!(
                "ferrofin image before update: {image} ({})",
                ferrofin_before_identity
                    .as_deref()
                    .unwrap_or("not pulled yet, or digest/id unavailable")
            ));
        }
        let ferrofin_running = before_map
            .get("ferrofin")
            .is_some_and(|c| c.state.is_running());
        if ferrofin_running {
            app.podman.stop(&["ferrofin"]).map_err(|e| {
                format!(
                    "could not stop ferrofin for a consistent pre-upgrade \
                     database backup; update aborted before pull: {}",
                    err_string(&e)
                )
            })?;
            ferrofin_stopped_for_backup = true;
            notes.push(
                "stopped ferrofin for a consistent pre-upgrade database backup; \
                 it is recreated/started again below"
                    .into(),
            );
        }
        match backup_ferrofin_db(&app.install_dir, epoch_now()) {
            Ok(Some(path)) => {
                notes.push(format!(
                    "ferrofin pre-upgrade database backup: {}",
                    path.display()
                ));
                ferrofin_backup = Some(path);
            }
            Ok(None) => notes.push(
                "ferrofin: no existing database in config/ferrofin yet; \
                 nothing to back up before this update"
                    .into(),
            ),
            Err(e) => {
                // Restart stopped Ferrofin, abort untouched.
                let mut msg = format!(
                    "ferrofin pre-upgrade database backup failed; update aborted \
                     before pull (the backup is mandatory with one-way \
                     migrations): {e}"
                );
                if ferrofin_stopped_for_backup {
                    match crate::stack::compose_up_recovering(
                        app,
                        &["ferrofin".to_string()],
                        &desired,
                        false,
                    ) {
                        Ok(_) => msg.push_str("; ferrofin has been started again"),
                        Err(re) => msg.push_str(&format!(
                            "; WARNING ferrofin was stopped for the backup and \
                             restarting it failed: {re}; run `nyams start ferrofin`"
                        )),
                    }
                }
                return Err(msg);
            }
        }
    }
    let ferrofin_backup_suffix = ferrofin_backup
        .as_ref()
        .map(|p| format!("; ferrofin pre-upgrade database backup kept at {}", p.display()))
        .unwrap_or_default();

    // Empty targets: whole project (also first-start).
    let pull_refs: Vec<&str> = targets.iter().map(String::as_str).collect();
    if let Err(e) = app.podman.pull(&pull_refs) {
        let mut msg = format!("pull failed, nothing restarted: {}", err_string(&e));
        if ferrofin_stopped_for_backup {
            // Failed pull must not leave guard-stopped Ferrofin down.
            match crate::stack::compose_up_recovering(
                app,
                &["ferrofin".to_string()],
                &desired,
                false,
            ) {
                Ok(_) => msg.push_str(
                    "; ferrofin was stopped for its pre-upgrade backup and \
                     has been started again",
                ),
                Err(re) => msg.push_str(&format!(
                    "; WARNING ferrofin was stopped for its pre-upgrade backup \
                     and restarting it failed: {re}; run `nyams start ferrofin`"
                )),
            }
        }
        msg.push_str(&ferrofin_backup_suffix);
        return Err(msg);
    }

    if !recreate.is_empty() || targets.is_empty() {
        // Recovering ladder: half-recreated state recovered/verified.
        let (_output, recovery_notes) =
            crate::stack::compose_up_recovering(app, &recreate, &desired, false)
                .map_err(|e| {
                    format!("images pulled, but recreate failed: {e}{ferrofin_backup_suffix}")
                })?;
        notes.extend(recovery_notes);
    }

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

    // Gate recreated; first-start gates whatever now exists.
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
        health_gate(app, &gate_targets)
            .map_err(|e| format!("{e}{ferrofin_backup_suffix}"))?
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
    if ferrofin_in_update {
        if let Some(image) = &ferrofin_image {
            let after_identity = image_identity(app, image);
            let verdict = match (&ferrofin_before_identity, &after_identity) {
                (Some(before), Some(after)) if before != after => " — changed",
                (Some(before), Some(after)) if before == after => " — unchanged",
                _ => "",
            };
            lines.push(format!(
                "ferrofin image after update: {image} ({}){verdict}",
                after_identity
                    .as_deref()
                    .unwrap_or("digest/id unavailable")
            ));
        }
    }
    lines.extend(health);
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_identity_digest_id_and_missing() {
        assert_eq!(
            parse_image_identity("sha256:aaa|sha256:bbb\n").as_deref(),
            Some("digest sha256:aaa")
        );
        assert_eq!(
            parse_image_identity("|sha256:bbb\n").as_deref(),
            Some("image id sha256:bbb")
        );
        assert_eq!(
            parse_image_identity("<no value>|sha256:bbb").as_deref(),
            Some("image id sha256:bbb")
        );
        assert_eq!(parse_image_identity("|\n"), None);
        assert_eq!(parse_image_identity(""), None);
    }

    #[test]
    fn ferrofin_targeted_only_when_in_update() {
        let desired = vec!["ferrofin".to_string(), "sonarr".to_string()];
        assert!(ferrofin_targeted(&["ferrofin".into()], &desired));
        assert!(ferrofin_targeted(
            &["sonarr".into(), "ferrofin".into()],
            &desired
        ));
        assert!(!ferrofin_targeted(&["sonarr".into()], &desired));
        assert!(ferrofin_targeted(&[], &desired));
        assert!(!ferrofin_targeted(&[], &["jellyfin".into(), "sonarr".into()]));
        assert!(!ferrofin_targeted(
            &["jellyfin".into()],
            &["jellyfin".into()]
        ));
    }

    #[test]
    fn parse_service_image_from_rendered_compose() {
        let yaml = "services:\n  ferrofin:\n    image: ghcr.io/mangoleaf/ferrofin:latest\n    ports:\n      - \"0.0.0.0:8096:8096\"\n  sonarr:\n    image: lscr.io/linuxserver/sonarr:latest\n";
        assert_eq!(
            parse_service_image(yaml, "ferrofin").as_deref(),
            Some("ghcr.io/mangoleaf/ferrofin:latest")
        );
        assert_eq!(
            parse_service_image(yaml, "sonarr").as_deref(),
            Some("lscr.io/linuxserver/sonarr:latest")
        );
        assert_eq!(parse_service_image(yaml, "jellyfin"), None);
        let yaml = "services:\n  ferrofin:\n    image: ghcr.io/mangoleaf/ferrofin:v1.6.0\n";
        assert_eq!(
            parse_service_image(yaml, "ferrofin").as_deref(),
            Some("ghcr.io/mangoleaf/ferrofin:v1.6.0")
        );
    }

    fn tmp_install(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nyams-update-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ferrofin_db_backup_copies_subset_only() {
        let install = tmp_install("backup-subset");
        let ff = install.join("config/ferrofin");
        for (rel, body) in [
            ("ferrofin.db", "main-db"),
            ("ferrofin.db-wal", "wal"),
            ("data/jellyfin.db", "adopted-db"),
            ("data/jellyfin.db-shm", "shm"),
            ("data/device.txt", "device"),
            ("data/library.db", "split-db"),
            ("cache/thumb.db", "cache-db"),
            ("metadata/poster.db", "metadata-db"),
            ("config/system.xml", "<xml/>"),
            ("notes.txt", "notes"),
        ] {
            let path = ff.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
        }
        let dest = backup_ferrofin_db(&install, 1_700_000_000)
            .unwrap()
            .expect("backup created");
        assert_eq!(
            dest,
            install.join("backups/ferrofin-pre-update-1700000000")
        );
        for rel in [
            "ferrofin.db",
            "ferrofin.db-wal",
            "data/jellyfin.db",
            "data/jellyfin.db-shm",
            "data/device.txt",
            "data/library.db",
            "PRE-UPDATE-BACKUP.txt",
        ] {
            assert!(dest.join(rel).is_file(), "missing {rel} in {dest:?}");
        }
        assert_eq!(std::fs::read_to_string(dest.join("data/jellyfin.db")).unwrap(), "adopted-db");
        for rel in ["cache/thumb.db", "metadata/poster.db", "config/system.xml", "notes.txt"] {
            assert!(!dest.join(rel).exists(), "{rel} must not be in the DB subset");
        }
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dest.join("ferrofin.db")), 0o600);
        assert_eq!(mode(&dest), 0o700);
        let manifest = std::fs::read_to_string(dest.join("PRE-UPDATE-BACKUP.txt")).unwrap();
        assert!(manifest.contains("one-way"), "{manifest}");
        assert!(manifest.contains("data/jellyfin.db"), "{manifest}");
        let dest2 = backup_ferrofin_db(&install, 1_700_000_000).unwrap().unwrap();
        assert_ne!(dest, dest2);
        assert!(dest.join("ferrofin.db").is_file() && dest2.join("ferrofin.db").is_file());
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn ferrofin_db_backup_none_when_no_database() {
        let install = tmp_install("backup-none");
        assert_eq!(backup_ferrofin_db(&install, 1).unwrap(), None);
        std::fs::create_dir_all(install.join("config/ferrofin/cache")).unwrap();
        std::fs::write(install.join("config/ferrofin/cache/x.db"), "cache").unwrap();
        assert_eq!(backup_ferrofin_db(&install, 1).unwrap(), None);
        assert!(!install.join("backups").exists(), "no empty backup dir");
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn ferrofin_db_backup_refuses_symlinked_database() {
        let install = tmp_install("backup-symlink");
        let ff = install.join("config/ferrofin");
        std::fs::create_dir_all(&ff).unwrap();
        std::fs::write(install.join("outside.db"), "outside").unwrap();
        std::os::unix::fs::symlink(install.join("outside.db"), ff.join("ferrofin.db")).unwrap();
        let err = backup_ferrofin_db(&install, 1).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(
            !install.join("backups/ferrofin-pre-update-1").exists(),
            "refused backup must not leave a trusted-looking directory"
        );
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn df_parse() {
        let text = "Filesystem     1024-blocks    Used Available Capacity Mounted on\n\
                    /dev/sda1        100000000 89000000  11000000      89% /\n";
        assert_eq!(parse_df_free_bytes(text), Some(11_000_000 * 1024));
        assert_eq!(parse_df_free_bytes("garbage"), None);
        assert_eq!(parse_df_free_bytes(""), None);
    }
}
