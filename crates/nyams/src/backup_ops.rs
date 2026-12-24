//! `nyams backup`/`restore` orchestration. Archive mechanics live in
//! `nyams_backup`; this module owns ordering: validate before stopping,
//! stop exactly running services, restart exactly those even on error,
//! swap installs by rename with rollback.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nyams_backup::{BackupOptions, Manifest};
use nyams_config::Config;
use nyams_podman::Podman;

use crate::App;

/// Exact paths never backed up (exact only: `media-database.db` is kept).
const EXCLUDE_ALWAYS: &[&str] = &[
    // Archiving lock restores stale holder; restore pre-locks staging.
    crate::install_lock::LOCK_FILE_NAME,
    "backups",
    "tmp_backup",
    "transcoding-temp",
    "config/jellyfin/cache",
    "config/ferrofin/cache",
    "config/emby/cache",
    "config/plex/cache",
    "config/silo/cache",
    "config/holyarrs/cache",
    "config/scryer/cache",
    "config/unarr/cache",
    "config/jellyfin/transcodes",
    "config/ferrofin/transcodes",
    "jellyfin/cache",
];

fn epoch_now() -> Result<u64, String> {
    // SOURCE_DATE_EPOCH pins the archive name/mtimes for reproducibility;
    // an invalid value aborts rather than silently producing a
    // non-reproducible archive the caller asked to be stable.
    if let Ok(raw) = std::env::var("SOURCE_DATE_EPOCH") {
        let raw = raw.trim();
        if !raw.is_empty() {
            return raw.parse::<u64>().map_err(|_| {
                format!("SOURCE_DATE_EPOCH={raw:?} is not a non-negative integer; aborting")
            });
        }
    }
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0))
}

fn human_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn fsync_dir(dir: &Path) {
    if let Ok(f) = fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

fn set_mode(path: &Path, mode: u32) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

fn rel_inside(root: &Path, path: &Path) -> Option<String> {
    let root = fs::canonicalize(root).ok()?;
    let path = fs::canonicalize(path).ok()?;
    let rel = path.strip_prefix(&root).ok()?;
    if rel.as_os_str().is_empty() {
        return Some(String::new()); // path == root
    }
    Some(rel.to_string_lossy().replace('\\', "/"))
}

/// Running services by label. No compose = empty, not error. Podman
/// unreachable with compose present IS error: could snapshot live DBs
/// or swap under running containers.
fn running_services(app: &App) -> Result<Vec<String>, String> {
    // Containers outlive deleted compose; still stop before snapshot/swap.
    let containers = match app.podman.list_containers() {
        Ok(c) => c,
        // No compose + unreachable: config-only, nothing running.
        Err(_) if !app.compose_path().exists() => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "cannot list containers (is podman running?): {e}"
            ))
        }
    };
    let mut services: Vec<String> = containers
        .iter()
        .filter(|c| c.state.is_running())
        .filter_map(|c| c.service.clone())
        .collect();
    services.sort();
    services.dedup();
    Ok(services)
}

/// Split into compose-defined vs orphan (disabled/legacy) services.
/// `compose stop/up <orphan>` fails mid-stop and restart fails too,
/// leaving stack stopped. Orphans reported, left alone: never stop
/// what cannot be restarted.
fn partition_compose_services(app: &App, services: &[String]) -> (Vec<String>, Vec<String>) {
    let desired = crate::stack::desired_services_from_compose(app);
    if desired.is_empty() {
        // Let compose report real error, don't filter everything away.
        return (services.to_vec(), Vec::new());
    }
    services
        .iter()
        .cloned()
        .partition(|svc| desired.contains(svc))
}

fn warn_excluded(action: &str, excluded: &[String]) {
    if !excluded.is_empty() {
        eprintln!(
            "warning: not {action} container(s) outside the compose file \
             (orphan/disabled/legacy, e.g. Watchtower): {}; they are left \
             as-is — run `nyams start` to clean them up",
            excluded.join(", ")
        );
    }
}

fn stop(app: &App, services: &[String]) -> Result<(), String> {
    let (services, excluded) = partition_compose_services(app, services);
    warn_excluded("stopping", &excluded);
    if services.is_empty() {
        return Ok(());
    }
    let refs: Vec<&str> = services.iter().map(String::as_str).collect();
    app.podman
        .stop(&refs)
        .map(|_| ())
        .map_err(|e| format!("stopping {} failed: {e}", services.join(", ")))
}

/// Restart via `start`'s recovering ladder: transient exit-125 half-state
/// is recovered/verified, not left half-up or triggering rollback.
fn start(app: &App, services: &[String]) -> Result<(), String> {
    start_inner(app, services, false)
}

/// Post-restore force-recreate: plain `up` may reuse stopped container
/// with matching hash, keeping old env/mounts/install-id identity.
fn start_restored(app: &App, services: &[String]) -> Result<(), String> {
    start_inner(app, services, true)
}

fn start_inner(app: &App, services: &[String], force_recreate: bool) -> Result<(), String> {
    let (services, excluded) = partition_compose_services(app, services);
    warn_excluded("starting", &excluded);
    if services.is_empty() {
        return Ok(());
    }
    let mut desired = crate::stack::desired_services_from_compose(app);
    if desired.is_empty() {
        desired = services.clone();
    }
    let (_output, notes) =
        crate::stack::compose_up_recovering(app, &services, &desired, force_recreate)
        .map_err(|e| format!("starting {} failed: {e}", services.join(", ")))?;
    for note in notes {
        eprintln!("{note}");
    }
    Ok(())
}

/// Merge result with mandatory restart: restart failure never swallowed,
/// never masks original error.
fn finish<T>(result: Result<T, String>, restart: Result<(), String>) -> Result<T, String> {
    match (result, restart) {
        (Ok(v), Ok(())) => Ok(v),
        (Ok(_), Err(e)) => Err(format!(
            "operation succeeded but services could not be restarted: {e}\n\
             run `nyams start` to bring the stack back up"
        )),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(r)) => Err(format!(
            "{e}\nalso, services could not be restarted: {r}\n\
             run `nyams start` to bring the stack back up"
        )),
    }
}

/// RAII restart guard: Drop restarts stopped services on panic/early
/// return. Normal path restarts explicitly via `finish`, then disarms.
struct RestartGuard<'a> {
    app: &'a App,
    services: Vec<String>,
    armed: bool,
}
impl<'a> RestartGuard<'a> {
    fn new(app: &'a App, services: Vec<String>) -> Self {
        RestartGuard { app, services, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}
impl Drop for RestartGuard<'_> {
    fn drop(&mut self) {
        if self.armed && !self.services.is_empty() {
            if let Err(e) = start(self.app, &self.services) {
                eprintln!(
                    "error: could not restart services after backup failure: {e}; \
                     run `nyams start`"
                );
            }
        }
    }
}

/// Legacy manifest-less `.tar.gz` cannot restore directly (legacy `.zip`
/// can): give manual instructions, not bare corrupt error. Other verifier
/// failures keep precise error.
fn verify_error(path: &Path, err: nyams_backup::Error) -> String {
    let msg = err.to_string();
    if msg.contains("first member") || msg.contains("not a gzip file") {
        format!(
            "{} is a legacy manifest-less tar.gz backup (no nyams-manifest.toml), \
             which this version cannot restore directly: {msg}. \
             To recover it manually: 1) verify the sidecar if present: \
             `sha256sum -c {0}.sha256`; 2) inspect members: `tar -tzf {0}` \
             (refuse absolute or `..` paths); 3) stop the stack: `nyams stop`; \
             4) extract to a staging dir: `mkdir -p /tmp/nyams-legacy-restore && \
             tar --no-same-owner --no-same-permissions -xzf {0} -C /tmp/nyams-legacy-restore`; \
             5) check /tmp/nyams-legacy-restore/.env, copy its contents over your \
             install dir, `chmod 600` the .env; 6) `nyams start`, then take a \
             fresh `nyams backup`. Legacy .zip backups restore directly.",
            path.display()
        )
    } else {
        format!("{}: {msg}", path.display())
    }
}

fn sidecar_note(path: &Path) -> Result<Option<&'static str>, String> {
    match nyams_backup::sidecar_status(path).map_err(|e| e.to_string())? {
        Some(true) => Ok(Some("checksum sidecar OK")),
        Some(false) => Err(format!(
            "refusing {}: sha256 sidecar mismatch (archive changed or corrupt)",
            path.display()
        )),
        None => Ok(None),
    }
}

/// Uncompressed size per service (`config/<svc>`), largest first,
/// plus nyams' own files and media. Makes a bloated backup obvious
/// at create/verify time instead of at restore time.
fn service_size_report(m: &Manifest) -> String {
    let mut groups: std::collections::BTreeMap<String, (u64, usize)> =
        std::collections::BTreeMap::new();
    for f in &m.files {
        let mut parts = f.path.split('/');
        let group = match (parts.next(), parts.next()) {
            (Some("config"), Some(svc)) => svc.to_string(),
            (Some("media"), _) => "media".to_string(),
            _ => "nyams".to_string(),
        };
        let entry = groups.entry(group).or_default();
        entry.0 = entry.0.saturating_add(f.size);
        entry.1 += 1;
    }
    let mut rows: Vec<_> = groups.into_iter().collect();
    rows.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
    let mut out = String::from("size by service (uncompressed):");
    for (name, (bytes, count)) in rows {
        out.push_str(&format!("\n  {name}: {} ({count} file(s))", human_size(bytes)));
    }
    out
}

/// Included/opt-in/never matrix as stamped in the manifest, plus the
/// plain not-backed-up banner: what restore will NOT bring back must
/// be readable before anyone relies on the backup.
fn matrix_report(m: &Manifest) -> String {
    let mut out = String::new();
    if m.matrix.is_empty() {
        out.push_str("backup matrix: none (legacy manifest)");
    } else {
        out.push_str("backup matrix (included / opt-in / never):");
        for row in &m.matrix {
            let join = |v: &[String]| if v.is_empty() { "-".to_string() } else { v.join(", ") };
            out.push_str(&format!(
                "\n  {}: included [{}] opt-in [{}] never [{}]",
                row.service,
                join(&row.included),
                join(&row.opt_in),
                join(&row.never)
            ));
        }
    }
    out.push_str(
        "\nNOT backed up: metadata, images/artwork, trickplay, cache, logs, \
         transcode scratch and each service's own rotating backups \
         (re-downloaded or regenerated after restore)",
    );
    if m.includes_media {
        out.push_str("; media tree IS included (--media)");
    } else {
        out.push_str("; media tree is NOT included (use `nyams backup --media` for that)");
    }
    out
}

fn manifest_summary(m: &Manifest) -> String {
    let total: u64 = manifest_total(m);
    format!(
        "{} file(s), {} uncompressed, format {}, nyams {}, created_epoch {}, \
         includes_media={}, config_only={}, running at backup: [{}]",
        m.files.len(),
        human_size(total),
        m.format,
        m.nyams_version,
        m.created_epoch,
        m.includes_media,
        m.config_only,
        m.running_services.join(", ")
    ) + "\n" + &service_size_report(m) + "\n" + &matrix_report(m)
}

/// Human dry-run report shared by `--verify` and restore's gate.
fn dry_run_report(path: &Path, dry: &nyams_backup::DryRun) -> String {
    let mut out = format!(
        "restore dry-run (no changes made): {}\narchive: {}, markers: {}, sidecar: {}",
        path.display(),
        human_size(dry.archive_bytes),
        dry.marker.describe(),
        match dry.sidecar {
            Some(true) => "OK",
            Some(false) => "MISMATCH",
            None => "none (unchecked)",
        }
    );
    if let Some(m) = &dry.manifest {
        out.push_str(&format!("\n{}", manifest_summary(m)));
    } else {
        out.push_str("\nmanifest: none valid");
    }
    for warning in &dry.warnings {
        out.push_str(&format!("\nwarning: {warning}"));
    }
    if dry.unsafe_count == 0 {
        out.push_str("\nunsafe entries: 0 — safe to restore");
    } else {
        out.push_str(&format!(
            "\nunsafe entries: {} — restore would be refused:",
            dry.unsafe_count
        ));
        for entry in &dry.unsafe_entries {
            out.push_str(&format!("\n  {}: {}", entry.path, entry.reason));
        }
        if dry.unsafe_count > dry.unsafe_entries.len() {
            out.push_str(&format!(
                "\n  … and {} more",
                dry.unsafe_count - dry.unsafe_entries.len()
            ));
        }
    }
    out
}

/// Restore dry-run as a standalone surface (CLI `--verify` and the
/// restore gate both use it; dashboard can call it directly):
/// validates the archive and counts unsafe entries, mutates nothing.
pub fn restore_dry_run(file: &Path) -> Result<String, String> {
    backup_verify(file)
}

pub fn backup(
    app: &App,
    destination: Option<PathBuf>,
    media: bool,
    list: bool,
    verify: Option<PathBuf>,
) -> Result<String, String> {
    if let Some(path) = verify {
        return backup_verify(&path);
    }
    let dest = destination.unwrap_or_else(|| app.install_dir.join("backups"));
    if list {
        return backup_list(app, &dest);
    }
    backup_create(app, &dest, media)
}

/// `nyams backup --verify <file>` is the restore dry-run surface:
/// full verification + manifest/matrix + unsafe-entry count, with
/// zero mutation. Exit is Err (non-zero) when restore would refuse.
fn backup_verify(path: &Path) -> Result<String, String> {
    if !path.is_file() {
        return Err(format!("backup file {} not found", path.display()));
    }
    let dry = nyams_backup::restore_dry_run(path)
        .map_err(|e| verify_error(path, e))?;
    let report = dry_run_report(path, &dry);
    if !dry.is_safe() {
        return Err(format!("backup NOT safe to restore\n{report}"));
    }
    let manifest = dry.manifest.as_ref().expect("safe dry-run has manifest");
    check_decompression_cap(manifest_total(manifest), dry.archive_bytes)?;
    Ok(format!("backup OK\n{report}"))
}

fn backup_list(app: &App, dest: &Path) -> Result<String, String> {
    let mut out = String::new();
    if !dest.is_dir() {
        out.push_str(&format!("no backups found ({} does not exist)\n", dest.display()));
    } else {
        // Don't hash every archive on list; `--verify` checks sidecars.
        let listed = nyams_backup::list_backups(dest, false).map_err(|e| e.to_string())?;
        if listed.is_empty() {
            out.push_str(&format!("no backups found in {}\n", dest.display()));
        }
        for item in &listed {
            let sidecar = match item.sidecar {
                Some(true) => "sidecar OK",
                Some(false) => "SIDECAR MISMATCH",
                None => "sidecar unchecked (use --verify)",
            };
            out.push_str(&format!(
                "{}  {}  {}  {}\n",
                item.path.display(),
                human_size(item.size),
                sidecar,
                item.marker.describe()
            ));
        }
        // Incomplete backups: STARTED marker whose archive never
        // published (crash/kill mid-backup). Named plainly so they
        // are never mistaken for restorable backups.
        let mut incomplete: Vec<PathBuf> = fs::read_dir(dest)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().ends_with(".tar.gz.STARTED"))
                            .unwrap_or(false)
                    })
                    .filter(|p| {
                        let archive = PathBuf::from(
                            p.to_string_lossy().trim_end_matches(".STARTED").to_string(),
                        );
                        !archive.exists()
                    })
                    .collect()
            })
            .unwrap_or_default();
        incomplete.sort();
        for marker in incomplete {
            out.push_str(&format!(
                "incomplete backup (STARTED, never published; safe to delete): {}\n",
                marker.display()
            ));
        }
    }
    // Surface pre-restore snapshots so they aren't forgotten disk.
    if let (Some(parent), Some(name)) = (app.install_dir.parent(), app.install_dir.file_name()) {
        let prefix = format!("{}.nyams-pre-restore-", name.to_string_lossy());
        let mut snapshots: Vec<PathBuf> = fs::read_dir(parent)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().starts_with(&prefix))
                            .unwrap_or(false)
                    })
                    .collect()
            })
            .unwrap_or_default();
        snapshots.sort();
        for snap in snapshots {
            out.push_str(&format!("pre-restore snapshot: {}\n", snap.display()));
        }
    }
    Ok(out.trim_end().to_string())
}

fn backup_create(app: &App, dest: &Path, media: bool) -> Result<String, String> {
    // Preflight: validate everything before stopping anything.
    if !app.install_dir.is_dir() {
        return Err(format!(
            "install dir {} not found; nothing to backup",
            app.install_dir.display()
        ));
    }
    if fs::symlink_metadata(dest)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "backup destination {} is a symlink; refusing",
            dest.display()
        ));
    }
    let dest_existed = dest.is_dir();
    fs::create_dir_all(dest)
        .map_err(|e| format!("cannot create backup destination {}: {e}", dest.display()))?;
    if !dest_existed {
        set_mode(dest, 0o700); // archives contain secrets
    }
    let probe = dest.join(format!(".nyams-write-probe-{}", std::process::id()));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|e| format!("backup destination {} is not writable: {e}", dest.display()))?;
    let _ = fs::remove_file(&probe);

    let mut exclude: Vec<String> = EXCLUDE_ALWAYS.iter().map(|s| s.to_string()).collect();
    match rel_inside(&app.install_dir, dest).as_deref() {
        Some("") => {
            return Err(format!(
                "backup destination {} is the install dir itself; choose a \
                 subdirectory (default: {}) or a directory outside it",
                dest.display(),
                app.install_dir.join("backups").display()
            ));
        }
        Some(rel) => exclude.push(rel.to_string()), // never archive the archive
        None => {}
    }

    let media_dir = &app.cfg.media_directory;
    let media_rel = rel_inside(&app.install_dir, media_dir);
    // External media under `media/` prefix; in-tree media collected
    // in place. Decided before stopping.
    let mut media_root: Option<PathBuf> = None;
    if media {
        if !media_dir.is_dir() {
            return Err(format!(
                "--media given but media directory {} does not exist; aborting",
                media_dir.display()
            ));
        }
        if fs::symlink_metadata(media_dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!(
                "--media: media directory {} is a symlink; refusing",
                media_dir.display()
            ));
        }
        match media_rel.as_deref() {
            None => {
                media_root = Some(media_dir.clone());
                // Install-local `media` collides with archive prefix.
                exclude.push("media".to_string());
            }
            Some("") => {} // media == install root; already in the tree
            Some(_) => {}  // inside install: included by not excluding it
        }
        if rel_inside(media_dir, dest).is_some() {
            return Err(format!(
                "backup destination {} is inside the media directory {}; \
                 the archive would contain itself",
                dest.display(),
                media_dir.display()
            ));
        }
        if rel_inside(dest, media_dir).is_some() && media_root.is_some() {
            return Err(format!(
                "media directory {} is inside the backup destination {}; \
                 choose a destination outside the media tree",
                media_dir.display(),
                dest.display()
            ));
        }
    } else {
        exclude.push("media".to_string());
        if let Some(rel) = media_rel.as_deref() {
            if !rel.is_empty() {
                exclude.push(rel.to_string());
            }
        }
    }
    exclude.sort();
    exclude.dedup();

    let epoch = epoch_now()?;
    let running = running_services(app)?;
    // Legacy-project containers keep writing, not stopped by new project:
    // refuse before stopping; `nyams start` migrates them.
    match app.podman.legacy_project_containers() {
        Ok(legacy) if !legacy.is_empty() => {
            return Err(format!(
                "{} legacy-project container(s) from before per-install project \
                 names are still present; run `nyams start` once to migrate them, \
                 then re-run backup. Nothing was stopped.",
                legacy.len()
            ));
        }
        _ => {}
    }

    let opts = BackupOptions {
        install_dir: app.install_dir.clone(),
        dest_dir: dest.to_path_buf(),
        media_dir: media_dir.to_string_lossy().into_owned(),
        includes_media: media,
        running_services: running.clone(),
        nyams_version: nyams_cli::VERSION.to_string(),
        epoch,
        exclude,
        // Default backup is configs/DBs/secrets only, even with
        // --media (media tree itself keeps its sidecars).
        config_only: true,
        media_root,
    };
    let preflight = nyams_backup::preflight_backup(&opts)
        .map_err(|e| format!("backup preflight failed (nothing stopped): {e}"))?;
    // Require ~uncompressed size + margin: never stop stack, fill disk,
    // then fail restart.
    let required = preflight
        .total_bytes
        .saturating_add(preflight.total_bytes / 100)
        .saturating_add(64 * 1024 * 1024);
    match crate::update::free_bytes(dest) {
        Some(free) if free < required => {
            return Err(format!(
                "not enough free space for backup: {} file(s), {} uncompressed, \
                 need ~{} free on {} but only {} available. Nothing was stopped; \
                 free space or choose another destination.",
                preflight.file_count,
                human_size(preflight.total_bytes),
                human_size(required),
                dest.display(),
                human_size(free)
            ));
        }
        Some(free) => {
            eprintln!(
                "backup preflight: {} file(s), {} uncompressed, {} free on {}",
                preflight.file_count,
                human_size(preflight.total_bytes),
                human_size(free),
                dest.display()
            );
        }
        // Fail closed: unmeasurable free space must not stop the
        // stack and then fill the disk mid-backup.
        None => {
            return Err(format!(
                "could not measure free space on {} (df failed); backup needs \
                 ~{}. Refusing before anything is stopped — check the \
                 destination filesystem and retry.",
                dest.display(),
                human_size(required)
            ));
        }
    }
    for warning in &preflight.warnings {
        eprintln!("warning: {warning}");
    }
    // Secrets warning before creation, not after.
    eprintln!(
        "warning: the backup contains your .env with plaintext secrets (API keys, \
         passwords, VPN credentials) and runnable config, stored mode 0600 and \
         NOT encrypted. Store it somewhere private."
    );

    let mut guard = RestartGuard::new(app, running.clone());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stop(app, &running).and_then(|()| {
            nyams_backup::create_backup(&opts)
                .map_err(|e| format!("backup failed: {e}"))
        })
    }))
    .unwrap_or_else(|_| {
        Err("backup panicked (bug); partial archive discarded".to_string())
    });
    let restart = start(app, &running);
    guard.disarm();
    let created = finish(result, restart)?;

    let mut out = format!(
        "warning: backup contains secrets (.env, API keys), mode 0600\n\
         config-only backup: service configs, databases and secrets; \
         metadata/images/trickplay/cache/logs/transcode excluded \
         (re-downloaded or regenerated after restore)\n\
         backup created: {}\nsidecar: {}\n{}\nrestarted: [{}]",
        created.archive.display(),
        created.sidecar.display(),
        manifest_summary(&created.manifest),
        running.join(", ")
    );
    if !created.skipped_symlinks.is_empty() {
        out.push_str(&format!(
            "\nskipped {} symlink/special/unreadable path(s) (container-owned? fix ownership with `podman unshare chown -R $(id -u):$(id -g) <path>`): {}",
            created.skipped_symlinks.len(),
            created.skipped_symlinks.join(", ")
        ));
    }
    Ok(out)
}

/// Sibling `<name>.nyams-<kind>-<epoch>-<pid>`: same fs, atomic rename.
fn sibling(app: &App, kind: &str) -> Result<PathBuf, String> {
    let parent = app.install_dir.parent().ok_or_else(|| {
        format!("install dir {} has no parent directory", app.install_dir.display())
    })?;
    let name = app
        .install_dir
        .file_name()
        .ok_or_else(|| format!("install dir {} has no name", app.install_dir.display()))?
        .to_string_lossy();
    Ok(parent.join(format!(
        "{name}.nyams-{kind}-{}-{}",
        epoch_now().unwrap_or(0),
        std::process::id()
    )))
}


/// Bomb cap: declared uncompressed vs archive size (media ~1x, DBs
/// 10-50x; 200x+256MiB is above real backups, below disk-fill). After
/// verify, before extraction writes; verify itself stream-bounded.
fn check_decompression_cap(total_uncompressed: u64, archive_len: u64) -> Result<(), String> {
    let cap = archive_len
        .saturating_mul(200)
        .saturating_add(256 * 1024 * 1024);
    if total_uncompressed > cap {
        return Err(format!(
            "refusing backup: manifest declares {} uncompressed from a {} archive \
             (over the {} sanity cap) — decompression bomb or corrupt manifest; \
             install untouched",
            human_size(total_uncompressed),
            human_size(archive_len),
            human_size(cap)
        ));
    }
    Ok(())
}

fn manifest_total(m: &Manifest) -> u64 {
    m.files.iter().fold(0u64, |acc, f| acc.saturating_add(f.size))
}

fn nearest_existing(path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    loop {
        if cur.exists() {
            return cur;
        }
        if !cur.pop() {
            return PathBuf::from("/");
        }
    }
}

fn canonical_nearest(path: &Path) -> PathBuf {
    let mut anc = path.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = anc.canonicalize() {
            let mut out = canon;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match anc.file_name() {
            Some(name) => {
                suffix.push(name.to_os_string());
                anc.pop();
            }
            None => return path.to_path_buf(),
        }
    }
}

/// Unmeasurable free space warns/proceeds; measured-insufficient refuses
/// before anything stopped/written.
fn check_free_space(path: &Path, required: u64, what: &str) -> Result<(), String> {
    let probe = nearest_existing(path);
    match crate::update::free_bytes(&probe) {
        Some(free) if free < required => Err(format!(
            "not enough free space to restore {what}: need ~{} free on {} but \
             only {} available; install untouched, nothing was stopped. \
             Free space and re-run.",
            human_size(required),
            probe.display(),
            human_size(free)
        )),
        Some(_) => Ok(()),
        None => {
            eprintln!(
                "warning: could not measure free space on {}; restore needs ~{}",
                probe.display(),
                human_size(required)
            );
            Ok(())
        }
    }
}

fn confirm_restore(app: &App, file: &Path, yes: bool, media_target: Option<&Path>) -> bool {
    // Name media target before confirmation: no surprise rename-aside.
    let media_note = match media_target {
        Some(target) => format!(
            " It will also replace the media tree at {} (the current tree there \
             is kept as a pre-restore snapshot).",
            target.display()
        ),
        None => String::new(),
    };
    if yes {
        eprintln!(
            "warning: a backup is runnable configuration (.env, compose, scripts); \
             only restore backups you created yourself. Restoring {} over {}.{}",
            file.display(),
            app.install_dir.display(),
            media_note
        );
        return true;
    }
    eprint!(
        "warning: a backup is runnable configuration (.env, compose, scripts); \
         only restore backups you created yourself.\n\
         This will OVERWRITE the current install in {} with {}.{} Continue? [y/N] ",
        app.install_dir.display(),
        file.display(),
        media_note
    );
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    // EOF/non-tty stdin = cancel, never error.
    let answer = match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.as_str()),
    };
    nyams_cli::confirm_answer(answer, false) == nyams_cli::Confirm::Proceed
}

/// Staging-rendered compose must name live install (install-id present,
/// staging path absent), else containers are foreign / mount vanishing
/// staging path while restore reports success.
fn ensure_live_identity(yaml: &str, app: &App, staging: &Path) -> Result<(), String> {
    let live_id = nyams_podman::install_id_for(&app.install_dir);
    if !yaml.contains(&live_id) {
        return Err(format!(
            "regenerated compose does not carry this install's identity \
             ({live_id}); refusing to restore, install untouched"
        ));
    }
    let staging_s = staging.to_string_lossy();
    if !staging_s.is_empty() && yaml.contains(staging_s.as_ref()) {
        return Err(format!(
            "regenerated compose still references the staging directory \
             {}; refusing to restore, install untouched",
            staging.display()
        ));
    }
    Ok(())
}

pub fn restore(app: &App, file: &Path, yes: bool) -> Result<String, String> {
    // Phase 1: verify only; nothing stopped/prompted.
    if !file.is_file() {
        return Err(format!("backup file {} not found", file.display()));
    }
    if fs::symlink_metadata(&app.install_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "install dir {} is a symlink; refusing to restore over it",
            app.install_dir.display()
        ));
    }
    // Restore dry-run gate: validate archive/manifest/markers and
    // count unsafe entries before staging anything. Unsafe = refuse
    // with the full list; install untouched, nothing stopped.
    let dry = nyams_backup::restore_dry_run(file)
        .map_err(|e| verify_error(file, e))?;
    eprintln!("{}", dry_run_report(file, &dry));
    if !dry.is_safe() {
        return Err(format!(
            "refusing to restore {}: {} unsafe entr{} (see dry-run above); \
             install untouched, nothing was stopped",
            file.display(),
            dry.unsafe_count,
            if dry.unsafe_count == 1 { "y" } else { "ies" }
        ));
    }
    let sidecar = sidecar_note(file)?;
    let manifest = dry.manifest.expect("safe dry-run has manifest");
    // Bomb/free-space guards before extraction (swap renames need no room).
    let archive_len = fs::metadata(file).map(|m| m.len()).unwrap_or(0);
    check_decompression_cap(manifest_total(&manifest), archive_len)?;
    if let Some(parent) = app.install_dir.parent() {
        let total = manifest_total(&manifest);
        let required = total
            .saturating_add(total / 100)
            .saturating_add(16 * 1024 * 1024);
        check_free_space(parent, required, "the staged install")?;
    }
    if manifest.format == 1 {
        eprintln!(
            "note: legacy Python-era .zip backup; restoring it directly. \
             Take a fresh `nyams backup` afterwards."
        );
    }
    // External media iff under `media/` and not in backed-up install tree.
    let archive_external_media = manifest.includes_media
        && manifest.files.iter().any(|f| f.path.starts_with("media/"))
        && (manifest.format == 1
            || rel_inside(Path::new(&manifest.install_dir), Path::new(&manifest.media_dir))
                .is_none());
    if manifest.includes_media && !archive_external_media {
        eprintln!(
            "note: backup includes media inside the install tree; it will be \
             restored with the install."
        );
    }

    // Phase 2: stage+validate, live install untouched. Confirm after
    // staging so prompt names exact media target; cancel removes staging.
    let parent = app
        .install_dir
        .parent()
        .ok_or_else(|| format!("install dir {} has no parent", app.install_dir.display()))?
        .to_path_buf();
    fs::create_dir_all(&parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    let staging = sibling(app, "staging")?;
    fs::create_dir(&staging)
        .map_err(|e| format!("cannot create staging dir {}: {e}", staging.display()))?;
    set_mode(&staging, 0o700); // secrets inside
    let staged = stage_and_validate(app, file, &staging);
    let (staged_cfg, notes) = match staged {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };

    // Render compose in staging from restored .env (unrenderable fails
    // before live touched) but with LIVE identity: staging-as-install
    // stamps containers foreign, mounts at vanished staging path.
    let staging_app = App {
        cfg: staged_cfg,
        install_dir: app.install_dir.clone(),
        env_path: staging.join(".env"),
        podman: Podman::for_install(app.install_dir.clone()),
    };
    if let Err(e) =
        crate::stack::regenerate_into(&staging_app, &staging.join("podman-compose.yml"))
            .map(|_| ())
    {
        let _ = fs::remove_dir_all(&staging);
        return Err(format!(
            "restored .env does not produce a valid compose ({e}); install untouched"
        ));
    }
    let compose_yaml = match fs::read_to_string(staging.join("podman-compose.yml")) {
        Ok(y) => y,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("regenerated compose unreadable: {e}"));
        }
    };
    if let Err(e) = ensure_live_identity(&compose_yaml, app, &staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }
    let compose_services = nyams_cli::service_names_from_compose(&compose_yaml);
    if compose_services.is_empty() {
        let _ = fs::remove_dir_all(&staging);
        return Err(
            "regenerated compose has no services; refusing to restore, install untouched"
                .to_string(),
        );
    }

    // Validate media target before anything stopped/moved.
    let media_target: Option<PathBuf> = if archive_external_media
        && staging.join("media").is_dir()
    {
        let target = staging_app.cfg.media_directory.clone();
        if let Err(e) = validate_media_target(app, &target) {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        eprintln!(
            "note: backup includes the external media tree; it will be restored to {} \
             (the current tree there is kept as a pre-restore snapshot)",
            target.display()
        );
        Some(target)
    } else {
        None
    };

    // Cross-fs media copy needs target room; same-device is rename.
    if let Some(target) = &media_target {
        use std::os::unix::fs::MetadataExt;
        let staging_dev = fs::metadata(&staging).map(|m| m.dev()).ok();
        let target_dev = fs::metadata(nearest_existing(target)).map(|m| m.dev()).ok();
        if staging_dev.is_some() && target_dev.is_some() && staging_dev != target_dev {
            let media_bytes: u64 = manifest
                .files
                .iter()
                .filter(|f| f.path.starts_with("media/"))
                .fold(0u64, |acc, f| acc.saturating_add(f.size));
            if let Err(e) = check_free_space(target, media_bytes, "the media tree") {
                let _ = fs::remove_dir_all(&staging);
                return Err(e);
            }
        }
    }

    if !confirm_restore(app, file, yes, media_target.as_deref()) {
        let _ = fs::remove_dir_all(&staging);
        return Ok("cancelled (no input)".to_string());
    }

    // Lock staging .nyams.lock before swap: entry lock inode gets renamed
    // aside as snapshot, so restored tree would land unlocked and a
    // concurrent mutator could interleave with phase 4. Holding both,
    // inode landing at <install>/.nyams.lock is already held.
    let _staging_lock = match crate::install_lock::InstallLock::try_acquire(
        &staging,
        "nyams restore",
    ) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!(
                "cannot lock the staged install {}: {e}; restore aborted,                  install untouched",
                staging.display()
            ));
        }
    };

    // Phase 3: stop, snapshot, swap by rename.
    let previously_running = match running_services(app) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    if let Err(e) = stop(app, &previously_running) {
        let _ = fs::remove_dir_all(&staging);
        let restart = start(app, &previously_running);
        return finish(Err(format!("{e}; restore aborted, install untouched")), restart);
    }

    // Snapshot = whole install renamed aside, for rollback/recovery.
    let snapshot = if app.install_dir.exists() {
        let snap = sibling(app, "pre-restore")?;
        if let Err(e) = fs::rename(&app.install_dir, &snap) {
            let _ = fs::remove_dir_all(&staging);
            let restart = start(app, &previously_running);
            return finish(
                Err(format!(
                    "cannot snapshot current install {} -> {}: {e}; restore aborted",
                    app.install_dir.display(),
                    snap.display()
                )),
                restart,
            );
        }
        set_mode(&snap, 0o700);
        Some(snap)
    } else {
        None
    };
    if let Err(e) = fs::rename(&staging, &app.install_dir) {
        let mut msg = format!(
            "cannot move restored install into place ({} -> {}): {e}",
            staging.display(),
            app.install_dir.display()
        );
        if let Some(snap) = &snapshot {
            match fs::rename(snap, &app.install_dir) {
                Ok(()) => msg.push_str("; previous install put back"),
                Err(re) => msg.push_str(&format!(
                    "; ROLLBACK ALSO FAILED ({re}): previous install is at {}, \
                     restored tree at {} — move one back manually",
                    snap.display(),
                    staging.display()
                )),
            }
        }
        let _ = fs::remove_dir_all(&staging);
        let restart = start(app, &previously_running);
        return finish(Err(msg), restart);
    }
    fsync_dir(&parent);

    // Media swap failure rolls back both swaps.
    let mut media_snapshot: Option<PathBuf> = None;
    if let Some(target) = &media_target {
        match swap_media(app, target) {
            Ok(snap) => media_snapshot = snap,
            Err(e) => {
                return rollback(
                    app,
                    snapshot.as_deref(),
                    None,
                    &previously_running,
                    &format!("media restore failed: {e}"),
                );
            }
        }
    }
    let media_rollback = media_target
        .as_ref()
        .map(|t| (t.as_path(), media_snapshot.as_deref()));

    // Phase 4: start+reconcile. Load .env from swapped dir exactly:
    // App::load could resolve a different install when non-default.
    let restored_app = match Config::load(&app.env_path) {
        Ok(cfg) => App {
            cfg,
            install_dir: app.install_dir.clone(),
            env_path: app.env_path.clone(),
            podman: Podman::for_install(app.install_dir.clone()),
        },
        Err(e) => {
            return rollback(
                app,
                snapshot.as_deref(),
                media_rollback,
                &previously_running,
                &format!("restored .env failed to load after swap: {e}"),
            );
        }
    };

    // Start backup-time running ∩ compose; manifest empty falls back to
    // running here — never silently leave stack down.
    let wanted: &[String] = if manifest.running_services.is_empty() {
        &previously_running
    } else {
        &manifest.running_services
    };
    let mut to_start: Vec<String> = wanted
        .iter()
        .filter(|s| compose_services.contains(s))
        .cloned()
        .collect();
    // All manifest services renamed/disabled: fall back to running here.
    let mut start_note = String::new();
    if to_start.is_empty() && !previously_running.is_empty() {
        to_start = previously_running
            .iter()
            .filter(|s| compose_services.contains(s))
            .cloned()
            .collect();
        if !to_start.is_empty() {
            start_note = format!(
                "\nnote: backup's running services [{}] are not in the restored \
                 compose; restarted previously-running [{}] instead",
                manifest.running_services.join(", "),
                to_start.join(", ")
            );
        }
    }
    if to_start.is_empty() && !previously_running.is_empty() {
        start_note = format!(
            "\nwarning: previously-running services [{}] are not in the restored \
             compose and were NOT restarted",
            previously_running.join(", ")
        );
    }
    // Regenerate on swapped tree under live identity, never archive-carried
    // compose. Failure rolls back rather than starting foreign containers.
    if let Err(e) = crate::stack::regenerate(&restored_app) {
        return rollback(
            app,
            snapshot.as_deref(),
            media_rollback,
            &previously_running,
            &format!("regenerating compose on the restored install failed: {e}"),
        );
    }
    if let Err(e) = start_restored(&restored_app, &to_start) {
        return rollback(app, snapshot.as_deref(), media_rollback, &previously_running, &e);
    }

    // Reconcile failure != restore failure: report with retry command.
    let reconcile_note = format!("reconcile: {}", crate::reconcile::reconcile_all(&restored_app).trim());

    let mut out = format!(
        "restore complete: {} -> {}\n{}\n{}\nstarted: [{}]\n{}",
        file.display(),
        app.install_dir.display(),
        manifest_summary(&manifest),
        sidecar.unwrap_or("no checksum sidecar (unchecked)"),
        to_start.join(", "),
        reconcile_note
    );
    out.push_str(&start_note);
    for note in &notes {
        out.push_str(&format!("\n{note}"));
    }
    if let Some(snap) = &snapshot {
        out.push_str(&format!(
            "\nprevious install kept at {} (contains its .env and compose); \
             delete it once the restored stack is verified",
            snap.display()
        ));
    }
    if let (Some(target), Some(snap)) = (&media_target, &media_snapshot) {
        out.push_str(&format!(
            "\nmedia restored to {}; previous media tree kept at {}",
            target.display(),
            snap.display()
        ));
    } else if let Some(target) = &media_target {
        out.push_str(&format!("\nmedia restored to {}", target.display()));
    }
    // Keep newest 2 snapshots/kind (old secrets, disk); just-created are
    // newest, so own rollback copy survives.
    for pruned in prune_snapshots(app, media_target.as_deref()) {
        out.push_str(&format!("\npruned old pre-restore snapshot: {}", pruned.display()));
    }
    Ok(out)
}

/// Extract to staging (re-verified while writing), validate/remap .env.
fn stage_and_validate(
    app: &App,
    file: &Path,
    staging: &Path,
) -> Result<(Config, Vec<String>), String> {
    nyams_backup::verify_or_extract(file, Some(staging))
        .map_err(|e| verify_error(file, e))?;

    let env_path = staging.join(".env");
    if !env_path.is_file() {
        return Err("restored backup contains no .env; install untouched".to_string());
    }
    let mut cfg = Config::load(&env_path)
        .map_err(|e| format!("restored .env is invalid, install untouched:\n{e}"))?;

    let mut notes = Vec::new();
    // Archive paths informational, never trusted.
    if cfg.install_directory != app.install_dir {
        notes.push(format!(
            "INSTALL_DIRECTORY remapped {} -> {}",
            cfg.install_directory.display(),
            app.install_dir.display()
        ));
        cfg.install_directory = app.install_dir.clone();
    }
    // Existing install's MEDIA_DIRECTORY wins over archive's.
    if app.env_path.exists() && cfg.media_directory != app.cfg.media_directory {
        notes.push(format!(
            "MEDIA_DIRECTORY kept as {} (backup had {}); edit .env if the \
             backup's path is the right one on this machine",
            app.cfg.media_directory.display(),
            cfg.media_directory.display()
        ));
        cfg.media_directory = app.cfg.media_directory.clone();
    }
    // Fresh machine: archive paths untrusted. Foreign MEDIA_DIRECTORY
    // (`/`, system, $HOME, in-install) remapped to default; non-loopback
    // dashboard host + archive admin password reset to loopback.
    if !app.env_path.exists() {
        if validate_media_target(app, &cfg.media_directory).is_err() {
            notes.push(format!(
                "MEDIA_DIRECTORY {} from the backup is not a safe media target \
                 on this machine; remapped to {}",
                cfg.media_directory.display(),
                app.cfg.media_directory.display()
            ));
            cfg.media_directory = app.cfg.media_directory.clone();
        }
        if !matches!(
            cfg.dashboard_host.as_str(),
            "127.0.0.1" | "::1" | "localhost"
        ) {
            notes.push(format!(
                "NYAMS_DASHBOARD_HOST={} from the backup exposes the dashboard \
                 beyond loopback; reset to 127.0.0.1 (re-enable in settings if \
                 intended)",
                cfg.dashboard_host
            ));
            cfg.dashboard_host = "127.0.0.1".to_string();
        }
    }
    cfg.save(&env_path)
        .map_err(|e| format!("cannot write remapped .env in staging: {e}"))?;
    set_mode(&env_path, 0o600);

    // Archive compose must name services; regenerated before swap anyway.
    let compose = staging.join("podman-compose.yml");
    if compose.exists() {
        let yaml = fs::read_to_string(&compose)
            .map_err(|e| format!("restored compose unreadable: {e}"))?;
        if nyams_cli::service_names_from_compose(&yaml).is_empty() {
            return Err(
                "restored podman-compose.yml has no services; refusing, install untouched"
                    .to_string(),
            );
        }
    }
    Ok((cfg, notes))
}

/// Undo swap: restored tree kept aside, snapshot back, restart prior set.
fn rollback(
    app: &App,
    snapshot: Option<&Path>,
    media: Option<(&Path, Option<&Path>)>,
    previously_running: &[String],
    cause: &str,
) -> Result<String, String> {
    if let Ok(running) = running_services(app) {
        let _ = stop(app, &running);
    }
    let failed = sibling(app, "failed-restore")?;
    let mut msg = format!("restore failed after swap: {cause}");
    // Media first, restored tree kept not deleted.
    if let Some((target, media_snapshot)) = media {
        if target.exists() {
            let aside = sibling_path(target, "failed-restore-media");
            match aside.and_then(|a| fs::rename(target, &a).map(|()| a).map_err(|e| e.to_string())) {
                Ok(a) => msg.push_str(&format!("; restored media kept at {}", a.display())),
                Err(e) => msg.push_str(&format!(
                    "; could not move restored media {} aside: {e}",
                    target.display()
                )),
            }
        }
        if let Some(snap) = media_snapshot {
            match fs::rename(snap, target) {
                Ok(()) => msg.push_str("; previous media tree put back"),
                Err(e) => msg.push_str(&format!(
                    "; MEDIA ROLLBACK FAILED ({e}): previous media is at {} — \
                     move it back to {} manually",
                    snap.display(),
                    target.display()
                )),
            }
        }
    }
    match fs::rename(&app.install_dir, &failed) {
        Ok(()) => {
            msg.push_str(&format!("; restored tree kept at {}", failed.display()));
            match snapshot {
                Some(snap) => match fs::rename(snap, &app.install_dir) {
                    Ok(()) => msg.push_str("; previous install put back"),
                    Err(e) => msg.push_str(&format!(
                        "; ROLLBACK FAILED ({e}): previous install is at {} — \
                         move it back to {} manually",
                        snap.display(),
                        app.install_dir.display()
                    )),
                },
                None => msg.push_str("; no previous install existed"),
            }
        }
        Err(e) => msg.push_str(&format!(
            "; ROLLBACK FAILED ({e}): restored tree still at {}, previous \
             install at {} — resolve manually",
            app.install_dir.display(),
            snapshot.map(|s| s.display().to_string()).unwrap_or_else(|| "<none>".into())
        )),
    }
    if let Some(parent) = app.install_dir.parent() {
        fsync_dir(parent);
    }
    let restart = start(app, previously_running);
    finish(Err(msg), restart)
}

fn sibling_path(path: &Path, kind: &str) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} has no name", path.display()))?
        .to_string_lossy();
    Ok(parent.join(format!(
        "{name}.nyams-{kind}-{}-{}",
        epoch_now().unwrap_or(0),
        std::process::id()
    )))
}

/// Media target guard (as destroy): never system/$HOME/install/ancestor,
/// never through symlink.
fn validate_media_target(app: &App, target: &Path) -> Result<(), String> {
    if !target.is_absolute() {
        return Err(format!(
            "media directory {} is not absolute; refusing to restore media there",
            target.display()
        ));
    }
    if fs::symlink_metadata(target)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "media directory {} is a symlink; refusing to restore media over it",
            target.display()
        ));
    }
    // Canonicalize nearest ancestor both sides (symlinked parent, e.g.
    // /tmp, must still compare install/media equal).
    let canon = canonical_nearest(target);
    let install_canon = canonical_nearest(&app.install_dir);
    // /var,/srv,/opt,/home subdirs may hold media; exact roots cannot.
    const SYSTEM_TREES: &[&str] = &[
        "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin",
        "/sys", "/usr",
    ];
    if canon.parent().is_none()
        || matches!(canon.to_str(), Some("/var" | "/srv" | "/opt" | "/home" | "/root"))
        || SYSTEM_TREES.iter().any(|d| canon.starts_with(d))
    {
        return Err(format!(
            "refusing to restore media over system directory {}",
            target.display()
        ));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        if let Ok(home_canon) = PathBuf::from(home).canonicalize() {
            if canon == home_canon || home_canon.starts_with(&canon) {
                return Err(format!(
                    "refusing to restore media over {}: home directory or its ancestor",
                    target.display()
                ));
            }
        }
    }
    if canon == install_canon || install_canon.starts_with(&canon) {
        return Err(format!(
            "refusing to restore media over {}: it is or contains the install directory",
            target.display()
        ));
    }
    // In-install only exactly install/media; else renames live config
    // aside or copy recurses into own output.
    if canon.starts_with(&install_canon) && canon != install_canon.join("media") {
        return Err(format!(
            "refusing to restore media over {}: inside the install directory \
             (only {} itself is allowed there); fix MEDIA_DIRECTORY",
            target.display(),
            install_canon.join("media").display()
        ));
    }
    Ok(())
}

/// Cross-fs copy fallback; refuse symlinks rather than following.
fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst)
        .map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("read {}: {e}", src.display()))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let md = fs::symlink_metadata(&from)
            .map_err(|e| format!("stat {}: {e}", from.display()))?;
        if md.file_type().is_symlink() {
            return Err(format!("refusing to copy symlink {}", from.display()));
        } else if md.is_dir() {
            copy_tree(&from, &to)?;
        } else if md.is_file() {
            fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
            set_mode(&to, {
                use std::os::unix::fs::MetadataExt;
                md.mode() & 0o777
            });
        }
    }
    Ok(())
}

/// Move restored media to target, existing target aside as snapshot.
fn swap_media(app: &App, target: &Path) -> Result<Option<PathBuf>, String> {
    let src = app.install_dir.join("media");
    if !src.is_dir() {
        return Ok(None);
    }
    if target == src {
        return Ok(None); // already exactly in place
    }
    // Containment either way recurses/swallows source; refuse again here
    // so no caller bypasses validate_media_target.
    let src_canon = canonical_nearest(&src);
    let target_canon = canonical_nearest(target);
    if target_canon.starts_with(&src_canon) || src_canon.starts_with(&target_canon) {
        return Err(format!(
            "refusing to restore media from {} to {}: one contains the other",
            src.display(),
            target.display()
        ));
    }
    let mut snapshot = None;
    if target.exists() {
        let snap = sibling_path(target, "pre-restore-media")?;
        fs::rename(target, &snap).map_err(|e| {
            format!(
                "cannot snapshot current media {} -> {}: {e}",
                target.display(),
                snap.display()
            )
        })?;
        snapshot = Some(snap);
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let moved = fs::rename(&src, target).or_else(|rename_err| {
        // Copy failure: remove partial target for clean rollback.
        copy_tree(&src, target).map_err(|copy_err| {
            let _ = fs::remove_dir_all(target);
            format!("rename failed ({rename_err}); copy fallback failed: {copy_err}")
        })?;
        fs::remove_dir_all(&src)
            .map_err(|e| format!("copied media to {} but cannot remove {}: {e}", target.display(), src.display()))
    });
    if let Err(e) = moved {
        if let Some(snap) = &snapshot {
            let _ = fs::rename(snap, target);
        }
        return Err(e);
    }
    if let Some(parent) = target.parent() {
        fsync_dir(parent);
    }
    Ok(snapshot)
}

/// Prune to newest 2 snapshots/kind; only exact-prefix real dirs,
/// symlinks left alone.
fn prune_snapshots(app: &App, media_target: Option<&Path>) -> Vec<PathBuf> {
    const KEEP: usize = 2;
    let mut pruned = Vec::new();
    let mut groups: Vec<(PathBuf, String)> = Vec::new();
    if let (Some(parent), Some(name)) = (app.install_dir.parent(), app.install_dir.file_name()) {
        groups.push((
            parent.to_path_buf(),
            format!("{}.nyams-pre-restore-", name.to_string_lossy()),
        ));
    }
    if let Some(target) = media_target {
        if let (Some(parent), Some(name)) = (target.parent(), target.file_name()) {
            groups.push((
                parent.to_path_buf(),
                format!("{}.nyams-pre-restore-media-", name.to_string_lossy()),
            ));
        }
    }
    for (parent, prefix) in groups {
        // Only exact `<prefix><epoch>-<pid>` dirs are prunable (user
        // `...-notes` folder never deleted). Sort by name epoch, not mtime:
        // rename keeps old mtime, could prune just-made rollback copy.
        let snapshot_epoch = |p: &Path| -> Option<u64> {
            let name = p.file_name()?.to_string_lossy();
            let rest = name.strip_prefix(&prefix)?;
            let (epoch, pid) = rest.rsplit_once('-')?;
            if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            epoch.parse::<u64>().ok()
        };
        let mut snaps: Vec<PathBuf> = fs::read_dir(&parent)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| {
                        snapshot_epoch(p).is_some()
                            && fs::symlink_metadata(p)
                                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                                .unwrap_or(false)
                    })
                    .collect()
            })
            .unwrap_or_default();
        snaps.sort_by_key(|p| (snapshot_epoch(p).unwrap_or(0), p.clone()));
        while snaps.len() > KEEP {
            let old = snaps.remove(0);
            if fs::remove_dir_all(&old).is_ok() {
                pruned.push(old);
            } else {
                break;
            }
        }
    }
    pruned
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nyams-backup-ops-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn app(install: PathBuf, media: PathBuf) -> App {
        let mut cfg = nyams_config::Config::defaults(&nyams_config::DefaultsCtx::detect());
        cfg.media_directory = media;
        cfg.install_directory = install.clone();
        App {
            env_path: install.join(".env"),
            podman: Podman::for_install(install.clone()),
            cfg,
            install_dir: install,
        }
    }

    #[test]
    fn media_target_guards() {
        let root = tmp("mediaguard");
        let install = root.join("nyams");
        fs::create_dir_all(&install).unwrap();
        let a = app(install.clone(), root.join("media"));
        assert!(validate_media_target(&a, &root.join("media")).is_ok());
        assert!(validate_media_target(&a, &install).is_err(), "install itself");
        assert!(validate_media_target(&a, &root).is_err(), "ancestor of install");
        assert!(validate_media_target(&a, Path::new("/etc")).is_err(), "system");
        assert!(validate_media_target(&a, Path::new("/etc/nyams")).is_err(), "inside system");
        assert!(validate_media_target(&a, Path::new("/usr/local/media")).is_err());
        assert!(validate_media_target(&a, Path::new("/")).is_err(), "root");
        assert!(validate_media_target(&a, Path::new("relative/media")).is_err());
        assert!(validate_media_target(&a, &install.join("media")).is_ok());
        assert!(validate_media_target(&a, &install.join("config")).is_err(), "install/config");
        assert!(
            validate_media_target(&a, &install.join("media/sub")).is_err(),
            "child of source"
        );
        assert!(validate_media_target(&a, &install.join("backups")).is_err());
    }

    #[test]
    fn staged_compose_must_carry_live_identity() {
        // Staging identity in compose refused before swap; live passes.
        let root = tmp("liveid");
        let install = root.join("nyams");
        let staging = root.join("nyams.nyams-staging-1-1");
        fs::create_dir_all(&install).unwrap();
        let a = app(install.clone(), root.join("media"));
        let live = nyams_podman::install_id_for(&install);
        let staged = nyams_podman::install_id_for(&staging);
        assert!(ensure_live_identity(&format!("labels: {live}"), &a, &staging).is_ok());
        assert!(ensure_live_identity(&format!("labels: {staged}"), &a, &staging).is_err());
        assert!(ensure_live_identity("labels: none", &a, &staging).is_err());
        let poisoned = format!("{live}\nvolumes: {}/config/sonarr", staging.display());
        assert!(ensure_live_identity(&poisoned, &a, &staging).is_err());
    }

    #[test]
    fn decompression_cap_bounds_bombs_not_backups() {
        assert!(check_decompression_cap(10 << 30, 10 << 30).is_ok());
        assert!(check_decompression_cap(500 << 20, 10 << 20).is_ok());
        assert!(check_decompression_cap(5 << 20, 10 << 10).is_ok());
        assert!(check_decompression_cap(1 << 40, 1 << 20).is_err());
        assert!(check_decompression_cap(u64::MAX, 1024).is_err());
    }

    #[test]
    fn prune_snapshots_keeps_newest_two() {
        let root = tmp("prune");
        let install = root.join("nyams");
        fs::create_dir_all(&install).unwrap();
        let a = app(install, root.join("media"));
        for i in 0..4 {
            let snap = root.join(format!("nyams.nyams-pre-restore-{i}-1"));
            fs::create_dir_all(&snap).unwrap();
            fs::write(snap.join(".env"), "old secret").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let notes = root.join("nyams.nyams-pre-restore-notes");
        fs::create_dir_all(&notes).unwrap();
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("nyams.nyams-pre-restore-9-9")).unwrap();
        let pruned = prune_snapshots(&a, None);
        assert_eq!(pruned.len(), 2, "{pruned:?}");
        assert!(root.join("nyams.nyams-pre-restore-2-1").exists());
        assert!(root.join("nyams.nyams-pre-restore-3-1").exists());
        assert!(notes.exists(), "user folder sharing prefix kept");
        assert!(outside.exists());
    }

    #[test]
    fn swap_media_snapshots_existing_tree() {
        let root = tmp("swapmedia");
        let install = root.join("nyams");
        fs::create_dir_all(install.join("media/movies")).unwrap();
        fs::write(install.join("media/movies/new.mkv"), "new").unwrap();
        let target = root.join("media");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("old.mkv"), "old").unwrap();
        let a = app(install, target.clone());
        let snap = swap_media(&a, &target).unwrap().unwrap();
        assert_eq!(fs::read_to_string(target.join("movies/new.mkv")).unwrap(), "new");
        assert_eq!(fs::read_to_string(snap.join("old.mkv")).unwrap(), "old");
    }

    #[test]
    fn swap_media_refuses_containment() {
        let root = tmp("swapcontain");
        let install = root.join("nyams");
        fs::create_dir_all(install.join("media")).unwrap();
        fs::write(install.join("media/new.mkv"), "new").unwrap();
        let a = app(install.clone(), install.join("media/sub"));
        assert!(swap_media(&a, &install.join("media/sub")).is_err());
        assert!(install.join("media/new.mkv").exists(), "source untouched");
        assert!(swap_media(&a, &install).is_err());
        assert!(install.join("media/new.mkv").exists());
    }
    #[test]
    fn backup_covers_every_catalog_service_config_and_restores() {
        let root = tmp("allservices");
        let install = root.join("nyams");
        let services = ["jellyfin","ferrofin","emby","plex","silo","sonarr","radarr",
            "lidarr","prowlarr","bazarr","seerr","qbittorrent","sabnzbd","flaresolverr",
            "holyarrs","unarr","scryer","gluetun","recyclarr","unpackerr"];
        for svc in services {
            let dir = install.join("config").join(svc);
            fs::create_dir_all(dir.join("secrets")).unwrap();
            fs::write(dir.join("config.xml"), format!("<{svc}/>")).unwrap();
            fs::write(dir.join("secrets/key"), "secret-canary").unwrap();
            fs::create_dir_all(dir.join("cache")).unwrap();
            fs::write(dir.join("cache/junk"), "junk").unwrap();
            // Config-only bloat: must never reach the archive.
            for junk in ["metadata/people/a.jpg", "images/poster.png",
                "data/trickplay/ep.bif", "data/subtitles/ep.srt",
                "logs/app.log", "MediaCover/1/poster.jpg",
                "sidecar-archive/x/thumb.jpg", "Backups/db.zip",
                "plugins/Foo/Foo.dll", "plugins/Foo/frontend/assets/app.js",
                "plugins/Foo/frontend/index.html", "plugins/Foo/helper.exe",
                "data/library.db.pre-ferrofin"] {
                let path = dir.join(junk);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, "bloat").unwrap();
            }
            // Keepers beside the bloat: DB, plugin config, playlists.
            fs::create_dir_all(dir.join("data/playlists")).unwrap();
            fs::write(dir.join("data/library.db"), "db").unwrap();
            fs::write(dir.join("data/playlists/favs.xml"), "<playlist/>").unwrap();
            fs::create_dir_all(dir.join("plugins/configurations")).unwrap();
            fs::write(dir.join("plugins/configurations/Foo.xml"), "<foo/>").unwrap();
        }
        // Silo embedded DB/search data beside its config files.
        for junk in ["postgres/base/16384/2619", "postgres/PG_VERSION",
            "redis/dump.rdb", "meilisearch/data.ms/index"] {
            let path = install.join("config/silo").join(junk);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "bloat").unwrap();
        }
        fs::write(install.join("config/silo/config.yaml"), "silo: true").unwrap();
        fs::write(install.join(".env"), "SECRET=canary").unwrap();
        let dest = root.join("backups");
        fs::create_dir_all(&dest).unwrap();
        let created = nyams_backup::create_backup(&nyams_backup::BackupOptions {
            install_dir: install.clone(), dest_dir: dest, media_dir: String::new(),
            includes_media: false, running_services: vec![],
            nyams_version: "test".into(), epoch: 42,
            exclude: EXCLUDE_ALWAYS.iter().map(|s| s.to_string()).collect(),
            config_only: true,
            media_root: None,
        }).unwrap();
        for svc in services {
            // FlareSolverr is stateless: its whole config dir is excluded.
            if svc == "flaresolverr" {
                assert!(!created.manifest.files.iter().any(|f| f.path.starts_with("config/flaresolverr/")));
                continue;
            }
            assert!(created.manifest.files.iter().any(|f| f.path == format!("config/{svc}/config.xml")), "{svc} config missing");
            assert!(created.manifest.files.iter().any(|f| f.path == format!("config/{svc}/secrets/key")), "{svc} secret missing");
        }
        assert!(!created.manifest.files.iter().any(|f| f.path.contains("/cache/") && ["jellyfin","ferrofin","emby","plex","silo","holyarrs","scryer","unarr"].iter().any(|s| f.path.starts_with(&format!("config/{s}/cache")))));
        for svc in services {
            for junk in ["metadata/", "images/", "trickplay/", "subtitles/",
                "logs/", "MediaCover/", "sidecar-archive/", "Backups/",
                "Foo.dll", "app.js", "index.html", "helper.exe", ".db.pre-"] {
                assert!(!created.manifest.files.iter().any(|f|
                    f.path.starts_with(&format!("config/{svc}/")) && f.path.contains(junk)),
                    "{svc} bloat {junk} in backup");
            }
            if svc == "flaresolverr" { continue; }
            for keep in ["data/library.db", "data/playlists/favs.xml",
                "plugins/configurations/Foo.xml"] {
                assert!(created.manifest.files.iter().any(|f|
                    f.path == format!("config/{svc}/{keep}")), "{svc} {keep} missing");
            }
        }
        for junk in ["config/silo/postgres/", "config/silo/redis/",
            "config/silo/meilisearch/"] {
            assert!(!created.manifest.files.iter().any(|f| f.path.starts_with(junk)),
                "silo data {junk} in backup");
        }
        assert!(created.manifest.files.iter().any(|f| f.path == "config/silo/config.yaml"),
            "silo config file missing");
        // Size report names every service.
        let report = service_size_report(&created.manifest);
        for svc in services.iter().filter(|s| **s != "flaresolverr") {
            assert!(report.contains(&format!("{svc}:")), "{svc} not in size report");
        }
        let restored = root.join("restored"); fs::create_dir_all(&restored).unwrap();
        nyams_backup::verify_or_extract(&created.archive, Some(&restored)).unwrap();
        for svc in services.iter().filter(|s| **s != "flaresolverr") {
            assert_eq!(fs::read_to_string(restored.join(format!("config/{svc}/config.xml"))).unwrap(), format!("<{svc}/>"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&created.archive).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "archive contains secrets");
        }
    }

    #[test]
    fn verify_is_restore_dry_run_with_matrix_and_markers() {
        let root = tmp("dryrun-surface");
        let install = root.join("nyams");
        fs::create_dir_all(install.join("config/sonarr")).unwrap();
        fs::write(install.join(".env"), "SECRET=x\n").unwrap();
        fs::write(install.join("config/sonarr/config.xml"), "<c/>").unwrap();
        let dest = root.join("backups");
        fs::create_dir_all(&dest).unwrap();
        let created = nyams_backup::create_backup(&nyams_backup::BackupOptions {
            install_dir: install.clone(),
            dest_dir: dest.clone(),
            media_dir: String::new(),
            includes_media: false,
            running_services: vec!["sonarr".into()],
            nyams_version: "test".into(),
            epoch: 42,
            exclude: EXCLUDE_ALWAYS.iter().map(|s| s.to_string()).collect(),
            config_only: true,
            media_root: None,
        })
        .unwrap();
        let report = restore_dry_run(&created.archive).unwrap();
        assert!(report.contains("restore dry-run (no changes made)"), "{report}");
        assert!(report.contains("backup matrix"), "{report}");
        assert!(report.contains("sonarr: included [database"), "{report}");
        assert!(report.contains("NOT backed up: metadata, images"), "{report}");
        assert!(report.contains("media tree is NOT included"), "{report}");
        assert!(report.contains("unsafe entries: 0"), "{report}");
        assert!(report.contains("COMPLETE marker present"), "{report}");
        // STARTED without COMPLETE: dry-run refuses, list names it.
        fs::remove_file(&created.complete_marker).unwrap();
        fs::write(
            nyams_backup::started_marker_path(&created.archive),
            "state=STARTED\n",
        )
        .unwrap();
        let err = restore_dry_run(&created.archive).unwrap_err();
        assert!(err.contains("NOT safe to restore"), "{err}");
        assert!(err.contains("STARTED"), "{err}");
        let a = app(install, root.join("media"));
        let listed = backup_list(&a, &dest).unwrap();
        assert!(listed.contains("STARTED without COMPLETE"), "{listed}");
        // Orphan STARTED (archive never published) is listed too.
        fs::write(dest.join("nyams-backup-99.tar.gz.STARTED"), "state=STARTED\n").unwrap();
        let listed = backup_list(&a, &dest).unwrap();
        assert!(listed.contains("incomplete backup"), "{listed}");
        assert!(listed.contains("nyams-backup-99"), "{listed}");
    }
}
