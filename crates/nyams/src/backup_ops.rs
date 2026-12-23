//! `nyams backup` / `nyams restore` orchestration.
//! Design: ~/workspace/nyams-rust-backup-restore-destroy.md §1–2.
//!
//! Archive mechanics (manifest, hashing, tar-slip defence) live in
//! `nyams_backup`; this module owns ordering: validate everything before
//! stopping anything, stop exactly the running services, restart exactly
//! those even on error, and swap installs by rename with rollback.
//!
//! Assumed sibling contracts (stack/reconcile squads):
//! - `crate::stack::regenerate_compose(&App) -> Result<String, String>`
//!   renders compose from `app.cfg` and writes `app.compose_path()`.
//! - `crate::reconcile::reconcile(&App) -> Result<String, String>`
//!   idempotent Arr/qBit/Prowlarr wiring for `app.cfg`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nyams_backup::{BackupOptions, Manifest};
use nyams_config::Config;
use nyams_podman::Podman;

use crate::App;

/// Exact relative paths never backed up (Python `_IGNORE_EXACT` parity:
/// exact matches only, so `media-database.db` is still backed up).
const EXCLUDE_ALWAYS: &[&str] = &[
    // The mutator lock file: archiving it would restore a stale
    // holder record, and restore pre-locks its own staging copy.
    crate::install_lock::LOCK_FILE_NAME,
    "backups",
    "tmp_backup",
    "transcoding-temp",
    "config/jellyfin/cache",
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

/// Relative path of `path` under `root`, both canonicalized, `/`-joined.
/// `None` when `path` is not inside `root` (or either cannot resolve).
fn rel_inside(root: &Path, path: &Path) -> Option<String> {
    let root = fs::canonicalize(root).ok()?;
    let path = fs::canonicalize(path).ok()?;
    let rel = path.strip_prefix(&root).ok()?;
    if rel.as_os_str().is_empty() {
        return Some(String::new()); // path == root
    }
    Some(rel.to_string_lossy().replace('\\', "/"))
}

/// Services with a running container right now, by compose service label.
/// No compose file = nothing was ever started = empty set, not an error.
/// Podman unreachable while a compose file exists IS an error: proceeding
/// could snapshot live databases or swap under running containers.
fn running_services(app: &App) -> Result<Vec<String>, String> {
    // Label query, independent of the compose file: containers can outlive
    // a deleted compose and must still be stopped before a snapshot/swap.
    let containers = match app.podman.list_containers() {
        Ok(c) => c,
        // No compose and podman unreachable: fresh/config-only install,
        // nothing can be running under nyams. With a compose file, an
        // unreachable podman must abort rather than guess.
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

/// Split a stop/start set into services in the compose file on disk
/// and excluded orphans (disabled-but-running, legacy Watchtower).
/// `compose stop/up <orphan>` fails "no such service" — possibly
/// after stopping some services — and the matching restart then
/// fails the same way, leaving the stack stopped. Excluded
/// containers are reported loudly and left exactly as they are:
/// backup never stops what it cannot restart, and never restarts
/// what compose no longer defines.
fn partition_compose_services(app: &App, services: &[String]) -> (Vec<String>, Vec<String>) {
    let desired = crate::stack::desired_services_from_compose(app);
    if desired.is_empty() {
        // No readable compose file: let compose itself report the
        // real error rather than filtering everything away.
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

/// Restart exactly `services` through the same recovering ladder
/// as `nyams start`: a transient exit-125 half-state during a
/// backup restart or post-restore start is recovered and verified
/// (ports/duplicates), not a bare failure that leaves the stack
/// half-up or triggers a full restore rollback.
fn start(app: &App, services: &[String]) -> Result<(), String> {
    start_inner(app, services, false)
}

/// Post-restore start: force-recreate, so no pre-restore container
/// spec (old env/mounts/labels — including a container poisoned by
/// an older restore's staging install-id) is reused against the
/// restored tree. Plain `up` may keep a stopped container whose
/// compose hash still matches and silently keep its old identity.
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

/// Merge an operation result with the mandatory restart of the services we
/// stopped. Restart is attempted whatever happened; a restart failure is
/// never swallowed, and never masks the original error.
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

/// RAII stack-restart guard: if the guarded operation panics (or
/// returns early through a path that forgot the explicit restart),
/// Drop restarts exactly the services that were stopped. The normal
/// path restarts explicitly, merges errors via `finish`, then
/// disarms. Belt and braces on top of catch_unwind + panic=unwind:
/// a backup failure must never leave the stack stopped.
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

/// Legacy manifest-less `.tar.gz` (Python PAX) is the one format we
/// still cannot restore directly; legacy `.zip` is supported by the
/// backup crate. Detect it and give exact manual instructions
/// instead of claiming support or a bare corrupt-archive error.
/// Map a verifier failure on a manifest-less gzip to the legacy message;
/// anything else is genuine corruption and keeps its precise error.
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

fn manifest_summary(m: &Manifest) -> String {
    let total: u64 = manifest_total(m);
    format!(
        "{} file(s), {} uncompressed, format {}, nyams {}, created_epoch {}, \
         includes_media={}, running at backup: [{}]",
        m.files.len(),
        human_size(total),
        m.format,
        m.nyams_version,
        m.created_epoch,
        m.includes_media,
        m.running_services.join(", ")
    )
}

pub fn backup(
    app: &App,
    destination: Option<PathBuf>,
    media: bool,
    list: bool,
    verify: Option<PathBuf>,
) -> Result<String, String> {
    // Documented precedence: verify > list > create (cli::backup_mode).
    if let Some(path) = verify {
        return backup_verify(&path);
    }
    let dest = destination.unwrap_or_else(|| app.install_dir.join("backups"));
    if list {
        return backup_list(app, &dest);
    }
    backup_create(app, &dest, media)
}

fn backup_verify(path: &Path) -> Result<String, String> {
    if !path.is_file() {
        return Err(format!("backup file {} not found", path.display()));
    }
    let note = sidecar_note(path)?;
    let manifest =
        nyams_backup::verify_backup(path).map_err(|e| verify_error(path, e))?;
    check_decompression_cap(
        manifest_total(&manifest),
        fs::metadata(path).map(|m| m.len()).unwrap_or(0),
    )?;
    Ok(format!(
        "backup OK: {}\n{}\n{}",
        path.display(),
        manifest_summary(&manifest),
        note.unwrap_or("no checksum sidecar (unchecked)")
    ))
}

fn backup_list(app: &App, dest: &Path) -> Result<String, String> {
    let mut out = String::new();
    if !dest.is_dir() {
        out.push_str(&format!("no backups found ({} does not exist)\n", dest.display()));
    } else {
        // Listing must not sha256 every archive in full; sidecars are
        // checked by `backup --verify <file>`, not on every list.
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
                "{}  {}  {}\n",
                item.path.display(),
                human_size(item.size),
                sidecar
            ));
        }
    }
    // Pre-restore snapshots sit next to the install dir; surface them so
    // they are never forgotten disk (design §2.6).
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
    // ---- preflight: everything validated before stopping anything ----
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
    // Writable probe now, not after containers are stopped.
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
    // External media tree (the default layout) is collected under the
    // archive's `media/` prefix; media inside the install tree is
    // already collected in place. Either way --media works in the
    // default layout, and all of this is decided before stopping.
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
                // An install-local `media` dir would collide with the
                // archive prefix; it is not the configured media tree.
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
    // Legacy-project containers (non-default install, pre-suffix
    // project) would keep writing during the snapshot and are not
    // stopped by compose stop on the new project. Refuse before
    // stopping anything; `nyams start` migrates them.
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

    // ---- preflight: collect + size + free space, stack still up ----
    let opts = BackupOptions {
        install_dir: app.install_dir.clone(),
        dest_dir: dest.to_path_buf(),
        media_dir: media_dir.to_string_lossy().into_owned(),
        includes_media: media,
        running_services: running.clone(),
        nyams_version: nyams_cli::VERSION.to_string(),
        epoch,
        exclude,
        media_root,
    };
    let preflight = nyams_backup::preflight_backup(&opts)
        .map_err(|e| format!("backup preflight failed (nothing stopped): {e}"))?;
    // Worst case the archive is ~uncompressed size (incompressible
    // media) plus tar/gzip overhead; require that plus a margin, so
    // we never stop the stack, fill the disk, and fail the restart.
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
        None => {
            eprintln!(
                "warning: could not measure free space on {}; backup needs ~{}",
                dest.display(),
                human_size(required)
            );
        }
    }
    // Secrets warning BEFORE creation, not after (Python parity).
    eprintln!(
        "warning: the backup contains your .env with plaintext secrets (API keys, \
         passwords, VPN credentials) and runnable config, stored mode 0600 and \
         NOT encrypted. Store it somewhere private."
    );

    // ---- stop, snapshot, restart exactly those — even on panic ----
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
         backup created: {}\nsidecar: {}\n{}\nrestarted: [{}]",
        created.archive.display(),
        created.sidecar.display(),
        manifest_summary(&created.manifest),
        running.join(", ")
    );
    if !created.skipped_symlinks.is_empty() {
        out.push_str(&format!(
            "\nskipped {} symlink/special file(s), not followed: {}",
            created.skipped_symlinks.len(),
            created.skipped_symlinks.join(", ")
        ));
    }
    Ok(out)
}

/// Sibling path next to the install dir: `<name>.nyams-<kind>-<epoch>-<pid>`
/// (same filesystem, so the swap renames are atomic).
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


/// Decompression-bomb cap: manifest-declared uncompressed total vs
/// archive size. Legitimate media is ~1x, config databases maybe
/// 10-50x; a tiny gzip of zeros declaring terabytes is a bomb.
/// 200x + 256MiB slack is far above any real nyams backup and far
/// below disk-fill territory. Checked after verify (the manifest
/// only exists then) and before extraction writes a byte; the
/// verify pass itself is bounded by the backup crate's stream
/// limits, not by this cap.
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

/// Nearest existing ancestor of `path` (itself when it exists), for
/// free-space/device queries on not-yet-created targets.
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

/// Canonical form of `path`, resolving symlinks in the nearest
/// existing ancestor when the tail does not exist yet.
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

/// Require `required` free bytes on the filesystem holding `path`.
/// Unmeasurable free space warns and proceeds (same policy as
/// backup create); measured-and-insufficient refuses before
/// anything is stopped or written.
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
    // The media target is named BEFORE confirmation: a restore that
    // swaps an external media tree must never surprise the user
    // with which directory gets renamed aside.
    let media_note = match media_target {
        Some(target) => format!(
            " It will also replace the media tree at {} (the current tree there \
             is kept as a pre-restore snapshot).",
            target.display()
        ),
        None => String::new(),
    };
    if yes {
        // --yes skips the prompt, never the warning.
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
    // EOF / non-tty stdin = cancel, never an error (design §2).
    let answer = match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.as_str()),
    };
    nyams_cli::confirm_answer(answer, false) == nyams_cli::Confirm::Proceed
}

/// A compose file rendered for restore staging must already name
/// the live install: the live `nyams.install-id` label value present,
/// the staging path nowhere in it. Anything else would start
/// containers `is_managed` rejects as foreign (or mount a staging
/// path that vanishes at the swap) while restore reports success.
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
    // ---- phase 1: verify, pure read, nothing stopped or prompted yet ----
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
    let sidecar = sidecar_note(file)?;
    let manifest =
        nyams_backup::verify_backup(file).map_err(|e| verify_error(file, e))?;
    if !manifest.files.iter().any(|f| f.path == ".env") {
        return Err(format!(
            "{} contains no .env; not a complete nyams backup, install untouched",
            file.display()
        ));
    }
    // Bomb/disk-fill guards before extraction writes anything:
    // declared-vs-archive ratio cap, and free space for the staged
    // tree on the install filesystem (snapshot/swap are renames on
    // that same filesystem and need no extra room).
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
    // Archive media came from an external tree iff it rides under the
    // `media/` prefix and was not inside the backed-up install tree
    // (legacy zips only ever used the prefix for external media).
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

    // ---- phase 2: stage + validate the staged tree (still no mutation
    // of the live install, containers still running). Confirmation
    // happens after staging so the prompt can name the exact media
    // target that will be swapped; cancelling removes staging. ----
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

    // Regenerate compose inside staging from the restored .env, so a
    // config that cannot render fails before the live install is
    // touched. The render must carry the LIVE install identity
    // (install-id label, install bind mounts, project): staging is
    // renamed onto `app.install_dir`, so a compose rendered as if
    // staging were the install stamps every restored container
    // foreign to itself (invisible to status/direct ops, mounts
    // pointing at a staging path that no longer exists). Only the
    // output file and `custom-services.yml` come from staging.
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

    // External-media restore target: the staged config's media dir
    // (already remapped to this machine's when an install exists).
    // Validated now, before anything is stopped or moved.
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

    // Cross-filesystem media move copies the tree: require room on
    // the target filesystem. Same-device is a rename (no extra
    // room needed beyond the staging already checked).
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

    // Lock the staging tree's .nyams.lock BEFORE the swap: the
    // entry-point lock is on the current install dir's inode, which
    // the swap renames aside as the snapshot — without this, the
    // restored tree would land at the install path with an unlocked
    // (or absent) lock file and a concurrent CLI/dashboard mutator
    // could acquire it and interleave with phase 4. Holding both
    // locks through the swap means the inode that becomes
    // <install>/.nyams.lock is already held. Staging is a unique
    // sibling only this process knows, so this cannot contend;
    // failure is an IO/symlink problem and aborts untouched.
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

    // ---- phase 3: stop, snapshot current install, swap by rename ----
    let previously_running = match running_services(app) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    if let Err(e) = stop(app, &previously_running) {
        let _ = fs::remove_dir_all(&staging);
        // Some may have stopped before the failure: bring them all back.
        let restart = start(app, &previously_running);
        return finish(Err(format!("{e}; restore aborted, install untouched")), restart);
    }

    // Snapshot = the whole current install renamed aside (superset of
    // .env + compose), kept for rollback and manual recovery.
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
        // Roll the snapshot straight back and restart what was running.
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

    // Move the restored external media tree into place, keeping the
    // current tree as a snapshot. Failure rolls back both swaps.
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

    // ---- phase 4: start + reconcile on the restored config ----
    // Load the restored .env from the exact dir we swapped into.
    // (App::load resolves via $NYAMS_INSTALL_DIR/default and could read a
    // different install's .env when install_dir is non-default.)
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

    // Start what was running when the backup was taken, intersected with
    // the regenerated compose. Manifest empty (backup taken stopped):
    // fall back to what was running here, so restore never silently
    // leaves a previously-running stack down.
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
    // Manifest services all renamed/disabled since the backup:
    // falling back to what was running here beats leaving a
    // previously-running stack down and calling it success.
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
    // Regenerate on the swapped-in tree before starting anything:
    // belt and braces over the staging render, so the compose file
    // phase 4 starts from is rendered from the restored .env +
    // restored custom-services.yml under the live install identity,
    // never whatever the archive/staging carried. Failure rolls the
    // whole restore back rather than starting foreign containers.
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

    // Reconcile failure is not restore failure (design §2.5): the stack
    // is up on restored config; report separately with the retry command.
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
    // Snapshot cleanup: keep the newest 2 pre-restore snapshots of
    // each kind; older ones are deleted (they contain old secrets and
    // unbounded disk). The just-created snapshots are newest, so a
    // restore never deletes its own rollback copy here.
    for pruned in prune_snapshots(app, media_target.as_deref()) {
        out.push_str(&format!("\npruned old pre-restore snapshot: {}", pruned.display()));
    }
    Ok(out)
}

/// Extract into staging (verifier re-checks every member while writing)
/// and validate/remap the staged `.env`. Returns the staged config.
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
    // Config::load enforces the size cap / FIFO refusal before reading.
    let mut cfg = Config::load(&env_path)
        .map_err(|e| format!("restored .env is invalid, install untouched:\n{e}"))?;

    let mut notes = Vec::new();
    // Path remapping: the archive's paths are informational, never trusted.
    if cfg.install_directory != app.install_dir {
        notes.push(format!(
            "INSTALL_DIRECTORY remapped {} -> {}",
            cfg.install_directory.display(),
            app.install_dir.display()
        ));
        cfg.install_directory = app.install_dir.clone();
    }
    // Never silently mount a foreign media path: when this machine already
    // has a configured install, its MEDIA_DIRECTORY wins over the archive's.
    if app.env_path.exists() && cfg.media_directory != app.cfg.media_directory {
        notes.push(format!(
            "MEDIA_DIRECTORY kept as {} (backup had {}); edit .env if the \
             backup's path is the right one on this machine",
            app.cfg.media_directory.display(),
            cfg.media_directory.display()
        ));
        cfg.media_directory = app.cfg.media_directory.clone();
    }
    // Fresh machine (no existing .env): the archive's paths/host are
    // still untrusted. A foreign MEDIA_DIRECTORY of `/`, a system
    // dir, $HOME, or inside the install would be mounted into every
    // container on next start; remap it to this machine's default.
    // A non-loopback dashboard host paired with the archive's
    // admin password is reset to loopback (re-enable deliberately).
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

    // A compose shipped in the archive must at least name services; it is
    // regenerated from .env before the swap regardless.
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

/// Undo a completed swap after a post-swap failure: move the restored
/// tree aside (kept for inspection, never deleted), put the snapshot
/// back, restart exactly what was running before the restore.
fn rollback(
    app: &App,
    snapshot: Option<&Path>,
    media: Option<(&Path, Option<&Path>)>,
    previously_running: &[String],
    cause: &str,
) -> Result<String, String> {
    // Best effort: stop anything the failed restore may have started.
    if let Ok(running) = running_services(app) {
        let _ = stop(app, &running);
    }
    let failed = sibling(app, "failed-restore")?;
    let mut msg = format!("restore failed after swap: {cause}");
    // Media first: move the restored tree aside (kept, not deleted),
    // put the previous media snapshot back.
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

/// `<name>.nyams-<kind>-<epoch>-<pid>` next to `path` itself.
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

/// Guard the external-media restore target with the same rules as
/// destroy: never a system dir, $HOME, the install dir, or an
/// ancestor of the install dir; never through a symlink.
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
    // Compare canonical forms; for not-yet-created paths,
    // canonicalize the nearest existing ancestor (both sides the
    // same way, so install/media compares equal on a fresh install
    // whose parent is a symlink, e.g. /tmp).
    let canon = canonical_nearest(target);
    let install_canon = canonical_nearest(&app.install_dir);
    // System trees: the target itself or anything inside the
    // read-only/runtime ones. (/var, /srv, /opt, /home subdirs can
    // legitimately hold media; the exact roots cannot.)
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
    // Inside the install is only ever exactly install/media (the
    // tree swap_media moves FROM). Anything else — install/config,
    // install/media/sub — would rename live config aside or make
    // the copy fallback recurse into its own output.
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

/// Recursive copy (cross-filesystem media move fallback). Symlinks in
/// the restored tree cannot exist (verifier rejects them), but refuse
/// them anyway rather than following.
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

/// Move `install/media` (the restored external tree) to `target`,
/// renaming any existing target aside as a pre-restore snapshot.
/// Returns the snapshot path, if there was an existing tree.
fn swap_media(app: &App, target: &Path) -> Result<Option<PathBuf>, String> {
    let src = app.install_dir.join("media");
    if !src.is_dir() {
        return Ok(None);
    }
    if target == src {
        return Ok(None); // already exactly in place
    }
    // Containment either way makes rename/copy recurse into itself
    // (target inside source) or swallow the source (source inside
    // target). validate_media_target should have caught this;
    // refuse again here so no caller can bypass it.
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
        // Cross-filesystem: copy, then remove the source. On copy
        // failure remove the partial target so rollback sees a clean
        // slate (the snapshot rename-back then succeeds).
        copy_tree(&src, target).map_err(|copy_err| {
            let _ = fs::remove_dir_all(target);
            format!("rename failed ({rename_err}); copy fallback failed: {copy_err}")
        })?;
        fs::remove_dir_all(&src)
            .map_err(|e| format!("copied media to {} but cannot remove {}: {e}", target.display(), src.display()))
    });
    if let Err(e) = moved {
        // Put the previous tree back before reporting failure.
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

/// Delete all but the newest 2 pre-restore snapshots (install and
/// media kinds). Only real directories matching the exact prefix are
/// removed; symlinks are left alone. Returns what was pruned.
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
        // Only exact `<prefix><epoch>-<pid>` directories are ours to
        // prune: a user folder like `nyams.nyams-pre-restore-notes`
        // must never be deleted. Sort by the epoch embedded in the
        // name, NOT directory mtime — rename does not update mtime,
        // so the just-created snapshot carries the install dir's old
        // mtime and mtime order could prune the rollback copy this
        // restore just made.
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
        // Inside the install: only exactly install/media is allowed.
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
        // S1-1 guard: a staging-rendered compose naming the staging
        // install-id/path (the old restore bug) is refused before
        // the swap; the live identity passes.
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
        // Real shapes: media ~1x, config DBs ~50x, small archive.
        assert!(check_decompression_cap(10 << 30, 10 << 30).is_ok());
        assert!(check_decompression_cap(500 << 20, 10 << 20).is_ok());
        assert!(check_decompression_cap(5 << 20, 10 << 10).is_ok());
        // Bomb: terabytes declared from a tiny archive.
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
            // Distinct mtimes, oldest first.
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // A user folder merely sharing the prefix is not a snapshot.
        let notes = root.join("nyams.nyams-pre-restore-notes");
        fs::create_dir_all(&notes).unwrap();
        // A symlink with the prefix must never be pruned/followed.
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
        // Target inside source: copy fallback would recurse forever.
        assert!(swap_media(&a, &install.join("media/sub")).is_err());
        assert!(install.join("media/new.mkv").exists(), "source untouched");
        // Target containing source (the install itself).
        assert!(swap_media(&a, &install).is_err());
        assert!(install.join("media/new.mkv").exists());
    }
}
