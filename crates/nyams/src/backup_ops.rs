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
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nyams_backup::{BackupOptions, Manifest};
use nyams_config::{Config, DefaultsCtx};
use nyams_podman::Podman;

use crate::App;

/// Exact relative paths never backed up (Python `_IGNORE_EXACT` parity:
/// exact matches only, so `media-database.db` is still backed up).
const EXCLUDE_ALWAYS: &[&str] = &[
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

fn stop(app: &App, services: &[String]) -> Result<(), String> {
    if services.is_empty() {
        return Ok(());
    }
    let refs: Vec<&str> = services.iter().map(String::as_str).collect();
    app.podman
        .stop(&refs)
        .map(|_| ())
        .map_err(|e| format!("stopping {} failed: {e}", services.join(", ")))
}

fn start(app: &App, services: &[String]) -> Result<(), String> {
    if services.is_empty() {
        return Ok(());
    }
    let refs: Vec<&str> = services.iter().map(String::as_str).collect();
    app.podman
        .up(&refs)
        .map(|_| ())
        .map_err(|e| format!("starting {} failed: {e}", services.join(", ")))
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

/// Legacy archives get a clear refusal, not a corrupt-archive error.
/// Python-era `.zip` backups (and manifest-less Python `.tar.gz`) are not
/// readable by the v2 verifier; supporting zip needs a zip+inflate dep
/// this crate deliberately does not carry.
fn legacy_archive_error(path: &Path) -> Option<String> {
    let mut magic = [0u8; 4];
    let n = fs::File::open(path)
        .and_then(|mut f| f.read(&mut magic))
        .unwrap_or(0);
    if n >= 4 && &magic == b"PK\x03\x04" {
        return Some(format!(
            "{} is a legacy Python-era .zip backup; this version only restores \
             v2 .tar.gz backups (with nyams-manifest.toml). Restore it once with \
             the Python nyams 0.1.x, then take a fresh `nyams backup`, or \
             re-create the backup from the running stack.",
            path.display()
        ));
    }
    None
}

/// Map a verifier failure on a manifest-less gzip to the legacy message;
/// anything else is genuine corruption and keeps its precise error.
fn verify_error(path: &Path, err: nyams_backup::Error) -> String {
    let msg = err.to_string();
    if msg.contains("first member") || msg.contains("not a gzip file") {
        format!(
            "{} is not a v2 nyams backup (no nyams-manifest.toml): {msg}. \
             Legacy Python-era backups are not supported; restore once with \
             the Python nyams 0.1.x, then take a fresh `nyams backup`.",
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
    let total: u64 = m.files.iter().map(|f| f.size).sum();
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
    if let Some(e) = legacy_archive_error(path) {
        return Err(e);
    }
    let note = sidecar_note(path)?;
    let manifest =
        nyams_backup::verify_backup(path).map_err(|e| verify_error(path, e))?;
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
        let listed = nyams_backup::list_backups(dest, true).map_err(|e| e.to_string())?;
        if listed.is_empty() {
            out.push_str(&format!("no backups found in {}\n", dest.display()));
        }
        for item in &listed {
            let sidecar = match item.sidecar {
                Some(true) => "sidecar OK",
                Some(false) => "SIDECAR MISMATCH",
                None => "unchecked (no sidecar)",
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
    if media {
        if !media_dir.is_dir() {
            return Err(format!(
                "--media given but media directory {} does not exist; aborting",
                media_dir.display()
            ));
        }
        match media_rel.as_deref() {
            // The backup crate walks the install tree only; media outside
            // it cannot be included. Refuse loudly instead of shipping a
            // "full" backup that silently omits the media.
            None => {
                return Err(format!(
                    "--media: media directory {} is outside the install dir {}; \
                     full-media backup of an external media tree is not supported \
                     yet. Back up the media directory with your usual file backup; \
                     `nyams backup` without --media covers all config/state.",
                    media_dir.display(),
                    app.install_dir.display()
                ));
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

    // ---- stop, snapshot, restart exactly those — even on error ----
    let stopped = stop(app, &running);
    let result = stopped.and_then(|()| {
        nyams_backup::create_backup(&BackupOptions {
            install_dir: app.install_dir.clone(),
            dest_dir: dest.to_path_buf(),
            media_dir: media_dir.to_string_lossy().into_owned(),
            includes_media: media,
            running_services: running.clone(),
            nyams_version: nyams_cli::VERSION.to_string(),
            epoch,
            exclude,
        })
        .map_err(|e| format!("backup failed: {e}"))
    });
    let restart = start(app, &running);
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

fn confirm_restore(app: &App, file: &Path, yes: bool) -> bool {
    if yes {
        return true;
    }
    eprint!(
        "warning: a backup is runnable configuration (.env, compose, scripts); \
         only restore backups you created yourself.\n\
         This will OVERWRITE the current install in {} with {}. Continue? [y/N] ",
        app.install_dir.display(),
        file.display()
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
    if let Some(e) = legacy_archive_error(file) {
        return Err(e);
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
    if manifest.includes_media {
        // Media members live under the install tree in v2 archives made by
        // backup_create; they swap with the install. Nothing extra to do,
        // but say so rather than letting it be a surprise.
        eprintln!(
            "note: backup includes media inside the install tree; it will be \
             restored with the install. External media directory is untouched."
        );
    }

    if !confirm_restore(app, file, yes) {
        return Ok("cancelled (no input)".to_string());
    }

    // ---- phase 2: stage + validate the staged tree (still no mutation
    // of the live install, containers still running) ----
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
    // config that cannot render fails before the live install is touched.
    let staging_app = App {
        cfg: staged_cfg,
        install_dir: staging.clone(),
        env_path: staging.join(".env"),
        podman: Podman::new(staging.clone()),
    };
    if let Err(e) = crate::stack::regenerate(&staging_app).map(|_| ()) {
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
    let compose_services = nyams_cli::service_names_from_compose(&compose_yaml);
    if compose_services.is_empty() {
        let _ = fs::remove_dir_all(&staging);
        return Err(
            "regenerated compose has no services; refusing to restore, install untouched"
                .to_string(),
        );
    }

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

    // ---- phase 4: start + reconcile on the restored config ----
    // Load the restored .env from the exact dir we swapped into.
    // (App::load resolves via $NYAMS_INSTALL_DIR/default and could read a
    // different install's .env when install_dir is non-default.)
    let restored_app = match Config::load(&app.env_path) {
        Ok(cfg) => App {
            cfg,
            install_dir: app.install_dir.clone(),
            env_path: app.env_path.clone(),
            podman: Podman::new(app.install_dir.clone()),
        },
        Err(e) => {
            return rollback(
                app,
                snapshot.as_deref(),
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
    let to_start: Vec<String> = wanted
        .iter()
        .filter(|s| compose_services.contains(s))
        .cloned()
        .collect();
    if let Err(e) = start(&restored_app, &to_start) {
        return rollback(app, snapshot.as_deref(), &previously_running, &e);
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
    let text = fs::read_to_string(&env_path)
        .map_err(|e| format!("restored .env unreadable: {e}"))?;
    let mut cfg = Config::from_str(&text, &env_path.display().to_string(), &DefaultsCtx::detect())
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
    previously_running: &[String],
    cause: &str,
) -> Result<String, String> {
    // Best effort: stop anything the failed restore may have started.
    if let Ok(running) = running_services(app) {
        let _ = stop(app, &running);
    }
    let failed = sibling(app, "failed-restore")?;
    let mut msg = format!("restore failed after swap: {cause}");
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
