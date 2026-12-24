//! First-run provisioning: make a fresh install wire itself. Runs on
//! start/restart, configure save, and atop `reconcile_all`, before
//! containers are (re)created where the caller controls that.
//!
//! - Local enabled Servarr (Sonarr/Radarr/Lidarr/Prowlarr): empty `.env`
//!   key adopts `config/<svc>/config.xml`'s key (container file is
//!   authoritative), else generate; absent config.xml is pre-seeded with
//!   key + forms-auth. Existing config.xml is never overwritten; mismatch
//!   adopts file key into `.env` with a loud note.
//! - Bazarr/SABnzbd (local enabled): same generate/adopt; seed config
//!   only when absent (minimal; apps fill defaults).
//! - qBit password: legacy `QBITTORRENT_EXTERNAL_PASSWORD` alias migrated
//!   to canonical `QBITTORRENT_PASSWORD` at load (canonical wins; alias
//!   only if canonical empty); provision persists dedupe even if nothing
//!   else changed. Local enabled: generate when empty, distinct from
//!   `NYAMS_ADMIN_PASSWORD`. Absent conf pre-seeded with
//!   `WebUI\Password_PBKDF2` (`@ByteArray(<b64 salt>:<b64 PBKDF2-HMAC-
//!   SHA512>)`, 100k iters) so no temporary-password scrape. Existing
//!   stored hash never touched; hashless conf gets hash inserted, applies
//!   next recreate (running qBit may rewrite conf on shutdown: restart).
//! - Silo (selected local): generate `SILO_SECRET_KEY` when empty.
//! - Gates read canonical enabled set (`crate::stack::enabled_set`);
//!   legacy `ENABLED_SERVICES` migrates into it once, before seeding,
//!   never written again. Dropped service: not provisioned, config/secrets
//!   untouched (disable keeps data). Local media servers provision
//!   independently, except Jellyfin->Ferrofin adoption copy is skipped
//!   while Jellyfin is also local-enabled (live DB copy would tear).
//!
//! Values persist to `.env` (0600), never printed. Idempotent (except
//! persistent warnings, e.g. qBit password == dashboard password).
//! Servarr `SONARR__AUTH__APIKEY` env overrides deliberately unused: they
//! would override a UI-rotated key on every recreate.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use nyams_config::Mode;

use crate::App;

/// Returns updated `App` + notes (names only, never secrets);
/// `.env` saved iff something changed.
pub fn provision(app: &App) -> Result<(App, Vec<String>), String> {
    let mut cfg = app.cfg.clone();
    let mut notes: Vec<String> = Vec::new();
    let mut changed = false;

    // Enabled set first: invalid set must not leave half-provisioned
    // secrets; disabled service must not provision from stale booleans.
    // Legacy key migrates here once; `changed` persists it alone.
    if crate::stack::migrate_legacy_enabled_services(&mut cfg)? {
        changed = true;
        notes.push(
            "info: Migrated legacy ENABLED_SERVICES into the canonical              MEDIA_SERVERS_ENABLED / PRIMARY_MEDIA_SERVER / *_ENABLED              keys and removed ENABLED_SERVICES from .env."
                .to_string(),
        );
    }
    let set = crate::stack::enabled_set(&cfg)?;
    for warning in &set.warnings {
        notes.push(format!("warning: {warning}"));
    }
    let local_media = set.local_media_servers(&cfg);

    // Alias resolved at load; saving removes duplicate key from disk.
    // Unconditional: external/disabled installs carry it too.
    if cfg.legacy_qbittorrent_password_present {
        changed = true;
        // `info:` prefix keeps later failure from labelling this `error:`
        // (app::format_error).
        notes.push(
            "info: Unified the qBittorrent password under QBITTORRENT_PASSWORD \
             (the one canonical field, both modes) and removed the legacy \
             QBITTORRENT_EXTERNAL_PASSWORD duplicate from .env."
                .to_string(),
        );
    }

    macro_rules! servarr {
        ($svc:literal, $enabled:expr, $mode:expr, $field:ident, $env:literal, $port:literal) => {
            if $enabled && $mode == Mode::Local {
                let (key, key_changed, mut svc_notes) =
                    provision_servarr(app, $svc, $env, $port, &cfg.$field)?;
                if key_changed {
                    cfg.$field = key;
                    changed = true;
                }
                notes.append(&mut svc_notes);
            }
        };
    }
    servarr!("sonarr", set.contains("sonarr"), cfg.sonarr_mode, sonarr_api_key, "SONARR_API_KEY", 8989);
    servarr!("radarr", set.contains("radarr"), cfg.radarr_mode, radarr_api_key, "RADARR_API_KEY", 7878);
    servarr!("lidarr", set.contains("lidarr"), cfg.lidarr_mode, lidarr_api_key, "LIDARR_API_KEY", 8686);
    servarr!("prowlarr", set.contains("prowlarr"), cfg.prowlarr_mode, prowlarr_api_key, "PROWLARR_API_KEY", 9696);

    if set.contains("bazarr") && cfg.bazarr_mode == Mode::Local {
        let (key, key_changed, mut n) = provision_bazarr(app, &cfg, &set)?;
        if key_changed {
            cfg.bazarr_api_key = key;
            changed = true;
        }
        notes.append(&mut n);
    }
    if set.contains("sabnzbd") && cfg.sabnzbd_mode == Mode::Local {
        let (key, key_changed, mut n) = provision_sabnzbd(app, &cfg.sabnzbd_api_key)?;
        if key_changed {
            cfg.sabnzbd_api_key = key;
            changed = true;
        }
        notes.append(&mut n);
    }
    if set.contains("qbittorrent") && cfg.qbittorrent_mode == Mode::Local {
        // Persist before seed: hash is one-way; seeding then failing
        // .env save loses plaintext and locks user out.
        let mut persist_cfg = cfg.clone();
        let mut persist = |password: &str| -> Result<(), String> {
            persist_cfg.qbittorrent_password = password.to_string();
            let _ = fs::create_dir_all(&app.install_dir);
            persist_cfg.save(&app.env_path).map(|_| ()).map_err(|e| {
                format!(
                    "cannot save QBITTORRENT_PASSWORD to {} before seeding \
                     qBittorrent.conf: {}; nothing was seeded",
                    app.env_path.display(),
                    e.to_string().trim()
                )
            })
        };
        let (pw, pw_changed, mut n) = provision_qbittorrent(app, &cfg, &mut persist)?;
        if pw_changed {
            cfg.qbittorrent_password = pw;
            changed = true;
        }
        notes.append(&mut n);
    }
    // Local-set membership, primary or secondary; external provisions none.
    if local_media.contains(&"silo") && cfg.silo_secret_key.trim().is_empty() {
        cfg.silo_secret_key = nyams_config::generate_password()
            .map_err(|e| format!("cannot generate SILO_SECRET_KEY: {e}"))?;
        changed = true;
        notes.push("Generated SILO_SECRET_KEY in .env (was empty).".to_string());
    }

    if local_media.contains(&"ferrofin") {
        if cfg.ferrofin_admin_password.trim().is_empty() {
            cfg.ferrofin_admin_password = nyams_config::generate_password()
                .map_err(|e| format!("cannot generate FERROFIN_ADMIN_PASSWORD: {e}"))?;
            changed = true;
            notes.push(
                "Generated FERROFIN_ADMIN_PASSWORD in .env (was empty): Ferrofin                  first start seeds admin with it instead of a passwordless                  admin. Fresh installs log in as admin with that value;                  adopted Jellyfin accounts keep their own passwords."
                    .to_string(),
            );
        }
        // Adoption before Ferrofin first start (existing ferrofin.db wins
        // over later copy). Copy-only: switching back is rollback.
        // Concurrent Jellyfin may be writing live SQLite (+wal/shm):
        // copying tears, so skip with instructions; Ferrofin starts fresh.
        if local_media.contains(&"jellyfin") {
            let ferrofin_db = app
                .install_dir
                .join("config/ferrofin/data/jellyfin.db");
            let ferrofin_own_db = app.install_dir.join("config/ferrofin/ferrofin.db");
            let jellyfin_db = app.install_dir.join("config/jellyfin/data/jellyfin.db");
            if !ferrofin_db.exists() && !ferrofin_own_db.exists() && jellyfin_db.is_file() {
                notes.push(
                    "warning: Jellyfin and Ferrofin are both enabled, so the \
                     Jellyfin database was NOT copied into Ferrofin (copying \
                     a live database can corrupt the copy). Ferrofin starts \
                     fresh with FERROFIN_ADMIN_PASSWORD; to adopt the \
                     Jellyfin database instead, disable Jellyfin (its data \
                     is kept), remove config/ferrofin, and run `nyams start` \
                     again."
                        .to_string(),
                );
            }
        } else {
            let mut n = provision_ferrofin_adoption(app)?;
            notes.append(&mut n);
        }
    }

    // Arr alternatives: generated owner/admin credentials persisted
    // before seeding secret files (first-visitor-owner window closed).
    if set.contains("holyarrs") {
        if cfg.holyarrs_owner_password.trim().is_empty() {
            cfg.holyarrs_owner_password = nyams_config::generate_password()
                .map_err(|e| format!("cannot generate HOLYARRS_OWNER_PASSWORD: {e}"))?;
            changed = true;
            notes.push("Generated HOLYARRS_OWNER_PASSWORD in .env: HolyArrs owner is admin with that value.".into());
        }
        if cfg.holyarrs_api_key.trim().is_empty() {
            let raw = nyams_config::generate_holyarrs_api_key()
                .map_err(|e| format!("cannot generate HOLYARRS_API_KEY: {e}"))?;
            cfg.holyarrs_api_key = format!("hak_{}", raw.chars().filter(|c| c.is_ascii_alphanumeric()).take(43).collect::<String>());
            changed = true;
        }
        if !cfg.holyarrs_allow_fakeip && detect_clash_fakeip() {
            cfg.holyarrs_allow_fakeip = true;
            changed = true;
            notes.push("Detected Clash fake-ip DNS (metadata host resolves into 198.18.0.0/15): persisted HOLYARRS_ALLOW_FAKEIP=true so compose regeneration keeps emitting HOLYARRS_ALLOW_FAKEIP=1 for HolyArrs.".into());
        }
        if cfg.holyarrs_metadata_mode == "own" && cfg.holyarrs_tmdb_token.trim().is_empty() {
            notes.push("warning: HolyArrs own-metadata mode without HOLYARRS_TMDB_TOKEN: adding titles will fail until a TMDB token is set in Settings (never silently hosted).".into());
        }
    }
    if set.contains("scryer") {
        if cfg.scryer_admin_password.trim().is_empty() {
            cfg.scryer_admin_password = nyams_config::generate_password()
                .map_err(|e| format!("cannot generate SCRYER_ADMIN_PASSWORD: {e}"))?;
            changed = true;
            notes.push("Generated SCRYER_ADMIN_PASSWORD in .env: Scryer admin first login uses it (upstream may force change).".into());
        }
        if !cfg.scryer_smg_ack {
            notes.push("warning: Scryer sends lookups to its hosted metadata gateway (no own-key mode); acknowledge in Settings.".into());
        }
    }
    if changed {
        let _ = fs::create_dir_all(&app.install_dir);
        cfg.save(&app.env_path).map_err(|e| {
            format!(
                "cannot save provisioned secrets to {}: {}",
                app.env_path.display(),
                e.to_string().trim()
            )
        })?;
        cfg.legacy_qbittorrent_password_present = false;
    }
    if set.contains("holyarrs") {
        let dir = app.install_dir.join("config/holyarrs/secrets");
        sync_secret_file(&app.install_dir, &dir.join("owner-password"), &cfg.holyarrs_owner_password)?;
        sync_secret_file(&app.install_dir, &dir.join("api-key"), &cfg.holyarrs_api_key)?;
        if !cfg.holyarrs_tmdb_token.trim().is_empty() {
            sync_secret_file(&app.install_dir, &dir.join("tmdb-token"), &cfg.holyarrs_tmdb_token)?;
        }
    }
    if set.contains("scryer") {
        let dir = app.install_dir.join("config/scryer/secrets");
        sync_secret_file(&app.install_dir, &dir.join("admin-password"), &cfg.scryer_admin_password)?;
    }
    Ok((
        App {
            cfg,
            install_dir: app.install_dir.clone(),
            env_path: app.env_path.clone(),
            podman: app.podman.clone(),
        },
        notes,
    ))
}


/// Jellyfin->Ferrofin adoption: only when Ferrofin selected+local, no
/// Ferrofin DB yet, Jellyfin DB exists. Copies upstream subset (db+wal/shm,
/// device.txt, playlists/collections/trickplay, root/default, metadata,
/// XML config, counterpart plugin XMLs only — never .NET binaries) to
/// same paths under `config/ferrofin`; Jellyfin tree read-only, rollback
/// = re-enable jellyfin. Once either DB exists there, never re-copies.
/// Atomic via staging sibling + rename publish: direct copy left a torn
/// subset that idempotence check treated as done forever. Failure removes
/// staging, leaves existing dst untouched, next start retries. Pre-existing
/// non-empty dst without DB is renamed aside, never overwritten/merged.
fn provision_ferrofin_adoption(app: &App) -> Result<Vec<String>, String> {
    let src = app.install_dir.join("config").join("jellyfin");
    let dst = app.install_dir.join("config").join("ferrofin");
    if dst.join("ferrofin.db").exists() || dst.join("data").join("jellyfin.db").exists() {
        return Ok(Vec::new());
    }
    let src_db = src.join("data").join("jellyfin.db");
    if !src_db.is_file() {
        return Ok(vec![
            "info: Ferrofin fresh install (no Jellyfin database to adopt):              log in as admin with FERROFIN_ADMIN_PASSWORD from .env, then              add libraries under /data."
                .to_string(),
        ]);
    }
    let mut unsupported: Vec<String> = Vec::new();
    for plugins_dir in [src.join("data").join("plugins"), src.join("plugins")] {
        if let Ok(entries) = fs::read_dir(&plugins_dir) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                for known in ["AniDB", "AniSearch", "Trakt", "Bookshelf", "Moonbase"] {
                    if name.starts_with(known) && !unsupported.iter().any(|u| u == known) {
                        unsupported.push(known.to_string());
                    }
                }
            }
        }
    }

    let parent = app.install_dir.join("config");
    fs::create_dir_all(&parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    // Dead-pid staging = crashed partial copy: remove. Live pid: leave.
    if let Ok(entries) = fs::read_dir(&parent) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(pid) = name
                .strip_prefix(".ferrofin-adoption-")
                .and_then(|rest| rest.split('-').next())
                .and_then(|pid| pid.parse::<u32>().ok())
            {
                if pid != std::process::id()
                    && !Path::new(&format!("/proc/{pid}")).exists()
                    && e.file_type().is_ok_and(|ft| ft.is_dir())
                {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
    }
    // Fresh staging dir, create_dir = O_EXCL: a planted symlink or
    // leftover at the name is never written through.
    let mut staging = None;
    for n in 0..100 {
        let candidate = if n == 0 {
            parent.join(format!(".ferrofin-adoption-{}", std::process::id()))
        } else {
            parent.join(format!(".ferrofin-adoption-{}-{n}", std::process::id()))
        };
        match fs::create_dir(&candidate) {
            Ok(()) => {
                staging = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "cannot create adoption staging {}: {e}; nothing was adopted",
                    candidate.display()
                ))
            }
        }
    }
    let Some(staging) = staging else {
        return Err("cannot create a free Ferrofin adoption staging dir; \
                    nothing was adopted"
            .to_string());
    };

    let copied = copy_ferrofin_adoption(&src, &staging);
    if let Err(e) = copied {
        // All-or-nothing: next start retries from intact Jellyfin tree.
        let _ = fs::remove_dir_all(&staging);
        return Err(format!(
            "{e}; Ferrofin adoption aborted, nothing was copied into \
             config/ferrofin — fix the cause and re-run nyams start"
        ));
    }
    // Sync staging dirs so entries survive crash after publish rename.
    sync_dirs(&staging);

    // Existing dst never overwritten/merged: preserved aside.
    let mut preserved: Option<std::path::PathBuf> = None;
    match fs::symlink_metadata(&dst) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!(
                "cannot stat {}: {e}; Ferrofin adoption aborted, nothing was copied",
                dst.display()
            ));
        }
        Ok(md) if md.is_dir()
            && fs::read_dir(&dst).is_ok_and(|mut d| d.next().is_none()) =>
        {
            if let Err(e) = fs::remove_dir(&dst) {
                let _ = fs::remove_dir_all(&staging);
                return Err(format!(
                    "cannot remove empty {}: {e}; Ferrofin adoption aborted, \
                     nothing was copied",
                    dst.display()
                ));
            }
        }
        Ok(_) => {
            let mut aside = None;
            for n in 0..100 {
                let candidate = if n == 0 {
                    parent.join(format!(".ferrofin-pre-adoption-{}", std::process::id()))
                } else {
                    parent.join(format!(
                        ".ferrofin-pre-adoption-{}-{n}",
                        std::process::id()
                    ))
                };
                if fs::symlink_metadata(&candidate).is_err() {
                    aside = Some(candidate);
                    break;
                }
            }
            let Some(aside_path) = aside else {
                let _ = fs::remove_dir_all(&staging);
                return Err("cannot find a free name to preserve the existing \
                            config/ferrofin aside; Ferrofin adoption aborted, \
                            nothing was copied"
                    .to_string());
            };
            if let Err(e) = fs::rename(&dst, &aside_path) {
                let _ = fs::remove_dir_all(&staging);
                return Err(format!(
                    "cannot move existing {} aside: {e}; Ferrofin adoption \
                     aborted, nothing was copied",
                    dst.display()
                ));
            }
            preserved = Some(aside_path);
        }
    }
    if let Err(e) = fs::rename(&staging, &dst) {
        if let Some(aside_path) = &preserved {
            let _ = fs::rename(aside_path, &dst);
        }
        let _ = fs::remove_dir_all(&staging);
        return Err(format!(
            "cannot publish Ferrofin adoption into {}: {e}; nothing was adopted",
            dst.display()
        ));
    }
    if let Ok(dir) = fs::File::open(&parent) {
        let _ = dir.sync_all();
    }

    let mut notes = vec![
        "info: Copied Jellyfin database/config into config/ferrofin for          Ferrofin adoption (Jellyfin data untouched; re-enable jellyfin to roll back). Ferrofin adopts Jellyfin          10.11.8-10.11.11 / 12.0.0-12.4.0 databases and refuses others          loudly; accounts, passwords and watch state carry over."
            .to_string(),
    ];
    if let Some(aside_path) = preserved {
        notes.push(format!(
            "info: The previous config/ferrofin (no database; a partial copy or \
             pre-placed files) was preserved untouched at {} instead of being \
             overwritten or merged into the adopted copy.",
            aside_path.display()
        ));
    }
    if !unsupported.is_empty() {
        notes.push(format!(
            "Ferrofin does not support your Jellyfin plugins {}: they will              not run under Ferrofin (existing metadata carries over; new              anime identification falls back to TMDB, Trakt sync stops).",
            unsupported.join(", ")
        ));
    }
    Ok(notes)
}

/// Copy subset into fresh `staging`, every file O_EXCL (planted symlink
/// never truncated/followed). First copy wins for plugin configs.
fn copy_ferrofin_adoption(src: &Path, staging: &Path) -> Result<(), String> {
    fn copy_file(from: &Path, to: &Path) -> Result<(), String> {
        if fs::symlink_metadata(to).is_ok() {
            return Ok(()); // already copied (counterpart in both roots)
        }
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let mut input = fs::File::open(from)
            .map_err(|e| format!("cannot read {}: {e}", from.display()))?;
        let mode = input
            .metadata()
            .map(|m| m.mode() & 0o777)
            .unwrap_or(0o600);
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(to)
            .map_err(|e| format!("cannot create {}: {e}", to.display()))?;
        let result = std::io::copy(&mut input, &mut output)
            .and_then(|_| output.sync_all())
            .and_then(|_| {
                output.set_permissions(fs::Permissions::from_mode(if mode == 0 {
                    0o600
                } else {
                    mode
                }))
            });
        if let Err(e) = result {
            drop(output);
            let _ = fs::remove_file(to);
            return Err(format!(
                "cannot copy {} to {}: {e}",
                from.display(),
                to.display()
            ));
        }
        Ok(())
    }
    fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
        // Explicit stack, not recursion: metadata trees nest deep.
        // Symlinks are never followed out of the Jellyfin tree,
        // the top-level dir included.
        match fs::symlink_metadata(from) {
            Ok(md) if md.is_dir() => {}
            _ => return Ok(()),
        }
        let mut stack = vec![(from.to_path_buf(), to.to_path_buf())];
        while let Some((dir, dest)) = stack.pop() {
            fs::create_dir_all(&dest)
                .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
            for entry in fs::read_dir(&dir)
                .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            {
                let entry =
                    entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
                let ft = entry
                    .file_type()
                    .map_err(|e| format!("cannot stat {}: {e}", entry.path().display()))?;
                if ft.is_symlink() {
                    continue;
                }
                let dest = dest.join(entry.file_name());
                if ft.is_dir() {
                    stack.push((entry.path(), dest));
                } else if ft.is_file() {
                    copy_file(&entry.path(), &dest)?;
                }
            }
        }
        Ok(())
    }

    for name in ["jellyfin.db", "jellyfin.db-wal", "jellyfin.db-shm", "device.txt"] {
        let from = src.join("data").join(name);
        if from.is_file() {
            copy_file(&from, &staging.join("data").join(name))?;
        }
    }
    for dir in ["playlists", "collections", "trickplay"] {
        copy_tree(&src.join("data").join(dir), &staging.join("data").join(dir))?;
    }
    copy_tree(&src.join("root").join("default"), &staging.join("root").join("default"))?;
    copy_tree(&src.join("metadata"), &staging.join("metadata"))?;
    // XML config: omitting network.xml drops remote/IP-filter policy.
    // Existing-but-unreadable config dir aborts (retryable), not silent.
    let config_dir = src.join("config");
    if fs::symlink_metadata(&config_dir).is_ok_and(|m| m.is_dir()) {
        let entries = fs::read_dir(&config_dir)
            .map_err(|e| format!("cannot read {}: {e}", config_dir.display()))?;
        for e in entries {
            let e = e.map_err(|err| format!("cannot read {}: {err}", config_dir.display()))?;
            let path = e.path();
            if path.extension().is_some_and(|x| x == "xml") && path.is_file() {
                copy_file(&path, &staging.join("config").join(e.file_name()))?;
            }
        }
    }
    const COUNTERPARTS: &[&str] = &[
        "Jellyfin.Plugin.Tmdb.xml",
        "Jellyfin.Plugin.Omdb.xml",
        "Jellyfin.Plugin.MusicBrainz.xml",
        "Jellyfin.Plugin.AudioDb.xml",
        "Jellyfin.Plugin.StudioImages.xml",
        "Jellyfin.Plugin.ListenBrainz.xml",
        "LDAP-Auth.xml",
        "IntroSkipper.xml",
        "Jellyfin.Plugin.MergeVersions.xml",
        "Jellyfin.Plugin.FileTransformation.xml",
        "Jellyfin.Plugin.OpenSubtitles.xml",
        "Jellyfin.Plugin.JavaScriptInjector.xml",
    ];
    for base in [src.join("plugins"), src.join("data").join("plugins")] {
        for name in COUNTERPARTS {
            let from = base.join("configurations").join(name);
            if from.is_file() {
                copy_file(&from, &staging.join("plugins").join("configurations").join(name))?;
            }
        }
    }
    Ok(())
}

/// Best-effort fsync of dirs under `root` (publish durability).
fn sync_dirs(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                if e.file_type().is_ok_and(|ft| ft.is_dir()) {
                    stack.push(e.path());
                }
            }
        }
        if let Ok(f) = fs::File::open(&dir) {
            let _ = f.sync_all();
        }
    }
}

/// Cap: container-writable config could be multi-GB/FIFO; must not
/// OOM/hang every `start`.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// ABSENT (`Ok(None)`, seed it) vs BROKEN (unreadable, bad UTF-8, dir,
/// symlink, FIFO, oversize = loud error). Treating broken as absent mints
/// a divergent secret container never uses; generate/save nothing.
fn read_existing_config(path: &Path, what: &str) -> Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot stat {what} {}: {e}; refusing to provision over it \
                 (fix its ownership/permissions, then re-run nyams start)",
                path.display()
            ))
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{what} {} exists but is not a regular file (symlink/directory/FIFO?); \
             refusing to provision over it — replace it with the real config file \
             or remove it, then re-run nyams start. Nothing was generated or saved.",
            path.display()
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "{what} {} is {} bytes (limit {MAX_CONFIG_BYTES}); refusing to read it. \
             Nothing was generated or saved.",
            path.display(),
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| {
            format!(
                "cannot read {what} {}: {e}; it exists, so generating a replacement \
                 secret would diverge from the container's. Fix its \
                 ownership/permissions (container-owned from a legacy/rootful \
                 install?), then re-run nyams start. Nothing was generated or saved.",
                path.display()
            )
        })?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "{what} {} exceeds {MAX_CONFIG_BYTES} bytes; refusing to read it",
            path.display()
        ));
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        format!(
            "{what} {} is not valid UTF-8; refusing to provision over it. \
             Nothing was generated or saved.",
            path.display()
        )
    })
}

/// Adopted key is container-written: reject whitespace/control/bloat
/// that would poison `.env` saves.
fn validate_adopted_key(key: &str, what: &str, path: &Path) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 512
        || key.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "{what} in {} contains an implausible API key (empty, oversize, or \
             whitespace/control characters); refusing to adopt it into .env. \
             Fix or rotate the key in the service, then re-run nyams start.",
            path.display()
        ));
    }
    Ok(())
}

/// Clash fake-ip detection: a public metadata host resolving
/// into the 198.18.0.0/15 benchmarking range Clash's fake-ip pool
/// uses. Bounded (2s thread) so a dead resolver cannot hang start;
/// any failure is simply "not detected".
pub(crate) fn is_fakeip_addr(ip: std::net::IpAddr) -> bool {
    matches!(ip, std::net::IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
}

fn detect_clash_fakeip() -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::net::ToSocketAddrs;
        let found = "api.holyarrs.com:443"
            .to_socket_addrs()
            .map(|addrs| addrs.into_iter().any(|a| is_fakeip_addr(a.ip())))
            .unwrap_or(false);
        let _ = tx.send(found);
    });
    rx.recv_timeout(std::time::Duration::from_secs(2))
        .unwrap_or(false)
}

/// Secret file owned by `.env`: seed if absent, and propagate
/// rotation (a changed .env value rewrites the file atomically,
/// 0600) — seed-if-absent alone meant rotating HOLYARRS_API_KEY
/// in Settings never reached the container. Symlinked path or
/// parent components are refused, as in `seed_if_absent`.
fn sync_secret_file(root: &Path, path: &Path, content: &str) -> Result<bool, String> {
    if let Ok(existing) = fs::read_to_string(path) {
        if existing == content {
            return Ok(false);
        }
    } else if !path.exists() {
        return seed_if_absent(root, path, content);
    }
    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "refusing to rotate {}: it is a symlink",
            path.display()
        ));
    }
    if let Ok(rel) = path.strip_prefix(root) {
        let mut cur = root.to_path_buf();
        for component in rel.components() {
            cur.push(component);
            if cur == path {
                break;
            }
            if fs::symlink_metadata(&cur)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "refusing to rotate {}: {} is a symlink",
                    path.display(),
                    cur.display()
                ));
            }
        }
    }
    let parent = path.parent().ok_or("secret file has no parent")?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let write = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.sync_all()
    })();
    if let Err(e) = write {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot rotate {}: {e}", path.display()));
    }
    fs::rename(&tmp, path)
        .map_err(|e| format!("cannot rotate {}: {e}", path.display()))?;
    Ok(true)
}

/// Seed only if absent (`create_new`, never overwrite). Refuse if any
/// component under `root` is a symlink: planted `config/sonarr ->
/// ~/Documents` must not receive secrets. True = seeded.
fn seed_if_absent(root: &Path, path: &Path, content: &str) -> Result<bool, String> {
    if path.exists() || fs::symlink_metadata(path).is_ok() {
        return Ok(false);
    }
    if let Ok(rel) = path.strip_prefix(root) {
        let mut cur = root.to_path_buf();
        for component in rel.components() {
            cur.push(component);
            if cur == path {
                break;
            }
            if fs::symlink_metadata(&cur)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "refusing to seed {}: {} is a symlink",
                    path.display(),
                    cur.display()
                ));
            }
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(format!("cannot seed {}: {e}", path.display())),
    };
    file.write_all(content.as_bytes())
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o600)))
        .map_err(|e| format!("cannot seed {}: {e}", path.display()))?;
    Ok(true)
}

fn servarr_key_from_xml(xml: &str) -> Option<String> {
    let start = xml.find("<ApiKey>")? + "<ApiKey>".len();
    let end = xml[start..].find("</ApiKey>")? + start;
    let key = xml[start..end].trim();
    (!key.is_empty()).then(|| key.to_string())
}

fn provision_servarr(
    app: &App,
    service: &str,
    env_name: &str,
    port: u16,
    current_key: &str,
) -> Result<(String, bool, Vec<String>), String> {
    let config_xml = app
        .install_dir
        .join("config")
        .join(service)
        .join("config.xml");
    let existing_xml = read_existing_config(&config_xml, &format!("{service} config.xml"))?;
    let file_key = existing_xml.as_deref().and_then(servarr_key_from_xml);
    if let Some(file_key) = &file_key {
        validate_adopted_key(file_key, &format!("{service} API key"), &config_xml)?;
    }
    let mut notes = Vec::new();
    let mut key = current_key.trim().to_string();
    let mut changed = false;

    match (&file_key, key.is_empty()) {
        (Some(file_key), true) => {
            key = file_key.clone();
            changed = true;
            notes.push(format!(
                "Adopted existing {service} API key from config.xml into .env ({env_name})."
            ));
        }
        (Some(file_key), false) if *file_key != key => {
            // Container answers to config.xml key: sync .env, never rewrite file.
            key = file_key.clone();
            changed = true;
            notes.push(format!(
                "warning: {env_name} in .env did not match {service}'s config.xml; \
                 adopted the config.xml key into .env (the container's key wins; \
                 rotate it in {service} and re-run nyams start to re-adopt)"
            ));
        }
        _ => {}
    }
    if key.is_empty() {
        key = nyams_config::generate_api_key()
            .map_err(|e| format!("cannot generate {env_name}: {e}"))?;
        changed = true;
        notes.push(format!("Generated {env_name} in .env (was empty)."));
    }
    if existing_xml.is_some() && file_key.is_none() {
        notes.push(format!(
            "warning: {service} config.xml exists but has no <ApiKey>; the .env \
             key will not match until {service} writes one and a later nyams \
             start adopts it (existing config.xml is never overwritten)"
        ));
    }
    if existing_xml.is_none() {
        // Seed file Servarr would create: forms auth, no user yet (prompted
        // on first UI visit); API key works immediately.
        let xml = format!(
            "<Config>\n  <BindAddress>*</BindAddress>\n  <Port>{port}</Port>\n  \
             <SslPort>{}</SslPort>\n  <EnableSsl>False</EnableSsl>\n  \
             <LaunchBrowser>False</LaunchBrowser>\n  <ApiKey>{key}</ApiKey>\n  \
             <AuthenticationMethod>Forms</AuthenticationMethod>\n  \
             <AuthenticationRequired>Enabled</AuthenticationRequired>\n  \
             <Branch>master</Branch>\n  <LogLevel>info</LogLevel>\n  \
             <UrlBase></UrlBase>\n  <InstanceName>{}</InstanceName>\n  \
             <UpdateMechanism>Docker</UpdateMechanism>\n</Config>\n",
            port + 1000,
            capitalize(service),
        );
        if seed_if_absent(&app.install_dir, &config_xml, &xml)? {
            notes.push(format!(
                "Pre-seeded {service} config.xml with its API key (first install)."
            ));
        }
    }
    Ok((key, changed, notes))
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

fn bazarr_key_from_yaml(yaml: &str) -> Option<String> {
    let mut in_auth = false;
    for line in yaml.lines() {
        if !line.starts_with([' ', '\t']) && line.contains(':') {
            in_auth = line.trim_end() == "auth:";
            continue;
        }
        if in_auth {
            if let Some(value) = line.trim().strip_prefix("apikey:") {
                let value = value.trim().trim_matches('"').trim_matches('\'');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

fn provision_bazarr(
    app: &App,
    cfg: &nyams_config::Config,
    set: &crate::stack::EnabledSet,
) -> Result<(String, bool, Vec<String>), String> {
    let config_yaml = app
        .install_dir
        .join("config/bazarr/config/config.yaml");
    let existing = read_existing_config(&config_yaml, "bazarr config.yaml")?;
    let file_key = existing.as_deref().and_then(bazarr_key_from_yaml);
    if let Some(file_key) = &file_key {
        validate_adopted_key(file_key, "bazarr API key", &config_yaml)?;
    }
    let mut notes = Vec::new();
    let mut key = cfg.bazarr_api_key.trim().to_string();
    let mut changed = false;
    if let Some(file_key) = file_key {
        if key.is_empty() {
            key = file_key;
            changed = true;
            notes.push(
                "Adopted existing bazarr API key from config.yaml into .env (BAZARR_API_KEY)."
                    .to_string(),
            );
        } else if file_key != key {
            key = file_key;
            changed = true;
            notes.push(
                "warning: BAZARR_API_KEY in .env did not match bazarr's config.yaml; \
                 adopted the config.yaml key into .env"
                    .to_string(),
            );
        }
    }
    if key.is_empty() {
        key = nyams_config::generate_api_key()
            .map_err(|e| format!("cannot generate BAZARR_API_KEY: {e}"))?;
        changed = true;
        notes.push("Generated BAZARR_API_KEY in .env (was empty).".to_string());
    }
    if existing.is_some() && !existing.as_deref().is_some_and(|y| bazarr_key_from_yaml(y).is_some()) {
        notes.push(
            "warning: bazarr config.yaml exists but has no auth apikey; the .env \
             key will not match until bazarr writes one and a later nyams start \
             adopts it (existing config.yaml is never overwritten)"
                .to_string(),
        );
    }
    if existing.is_none() {
        // Minimal seed: auth + Arr DNS wiring + primary integration
        // (use_plex/use_jellyfin, other off; emby/silo have none, both off
        // rather than pointing at secondary). Flags follow canonical set.
        let endpoint = crate::stack::primary_media_endpoint(cfg, set, false)
            .ok()
            .flatten();
        let (use_plex, use_jellyfin, media_section) = match endpoint.as_ref() {
            Some(ep) if ep.service == "plex" => (
                true,
                false,
                format!(
                    "plex:\n  ip: {}\n  port: {}\n  ssl: {}\n",
                    ep.host, ep.port, ep.ssl
                ),
            ),
            Some(ep) if matches!(ep.service.as_str(), "jellyfin" | "ferrofin") => (
                false,
                true,
                format!("jellyfin:\n  url: {}\n", ep.url()),
            ),
            _ => (false, false, String::new()),
        };
        let yaml = format!(
            "auth:\n  apikey: {key}\n  type: null\ngeneral:\n  use_sonarr: {}\n  \
             use_radarr: {}\n  use_plex: {use_plex}\n  use_jellyfin: {use_jellyfin}\nsonarr:\n  ip: sonarr\n  port: 8989\n  \
             apikey: {}\n  base_url: ''\n  ssl: false\nradarr:\n  ip: radarr\n  \
             port: 7878\n  apikey: {}\n  base_url: ''\n  ssl: false\n{media_section}",
            set.contains("sonarr"),
            set.contains("radarr"),
            cfg.sonarr_api_key.trim(),
            cfg.radarr_api_key.trim(),
        );
        if seed_if_absent(&app.install_dir, &config_yaml, &yaml)? {
            notes.push(
                "Pre-seeded bazarr config.yaml with its API key (first install).".to_string(),
            );
        }
    }
    Ok((key, changed, notes))
}

fn sabnzbd_key_from_ini(ini: &str) -> Option<String> {
    for line in ini.lines() {
        if let Some(value) = line.trim().strip_prefix("api_key") {
            if let Some(value) = value.trim().strip_prefix('=') {
                let value = value.trim().trim_matches('"');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

fn provision_sabnzbd(
    app: &App,
    current_key: &str,
) -> Result<(String, bool, Vec<String>), String> {
    let ini_path = app.install_dir.join("config/sabnzbd/sabnzbd.ini");
    let existing = read_existing_config(&ini_path, "sabnzbd.ini")?;
    let file_key = existing.as_deref().and_then(sabnzbd_key_from_ini);
    if let Some(file_key) = &file_key {
        validate_adopted_key(file_key, "sabnzbd API key", &ini_path)?;
    }
    let mut notes = Vec::new();
    let mut key = current_key.trim().to_string();
    let mut changed = false;
    if let Some(file_key) = file_key {
        if key.is_empty() {
            key = file_key;
            changed = true;
            notes.push(
                "Adopted existing sabnzbd API key from sabnzbd.ini into .env (SABNZBD_API_KEY)."
                    .to_string(),
            );
        } else if file_key != key {
            key = file_key;
            changed = true;
            notes.push(
                "warning: SABNZBD_API_KEY in .env did not match sabnzbd.ini; \
                 adopted the sabnzbd.ini key into .env"
                    .to_string(),
            );
        }
    }
    if key.is_empty() {
        key = nyams_config::generate_api_key()
            .map_err(|e| format!("cannot generate SABNZBD_API_KEY: {e}"))?;
        changed = true;
        notes.push("Generated SABNZBD_API_KEY in .env (was empty).".to_string());
    }
    if existing.is_some() && !existing.as_deref().is_some_and(|i| sabnzbd_key_from_ini(i).is_some()) {
        notes.push(
            "warning: sabnzbd.ini exists but has no api_key; the .env key will \
             not match until sabnzbd writes one and a later nyams start adopts \
             it (existing sabnzbd.ini is never overwritten)"
                .to_string(),
        );
    }
    if existing.is_none() {
        let ini = format!("[misc]\napi_key = {key}\nhost = 0.0.0.0\nport = 8080\n");
        if seed_if_absent(&app.install_dir, &ini_path, &ini)? {
            notes.push(
                "Pre-seeded sabnzbd.ini with its API key (first install).".to_string(),
            );
        }
    }
    Ok((key, changed, notes))
}

/// Stored hash = uncommented non-empty `WebUI\Password_PBKDF2=` line;
/// commented-out is not stored (substring search left temp password).
fn qbit_has_stored_hash(conf: &str) -> bool {
    conf.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#')
            && !line.starts_with(';')
            && line
                .strip_prefix("WebUI\\Password_PBKDF2=")
                .is_some_and(|v| !v.trim().trim_matches('"').is_empty())
    })
}

fn provision_qbittorrent(
    app: &App,
    cfg: &nyams_config::Config,
    persist: &mut dyn FnMut(&str) -> Result<(), String>,
) -> Result<(String, bool, Vec<String>), String> {
    let conf_path = app
        .install_dir
        .join("config/qbittorrent/qBittorrent/qBittorrent.conf");
    let existing = read_existing_config(&conf_path, "qBittorrent.conf")?;
    let has_hash = existing.as_deref().is_some_and(qbit_has_stored_hash);
    let mut notes = Vec::new();
    let mut password = cfg.qbittorrent_password.clone();
    let mut changed = false;

    if password.is_empty() {
        // Regenerate on collision with admin password.
        loop {
            password = nyams_config::generate_password()
                .map_err(|e| format!("cannot generate QBITTORRENT_PASSWORD: {e}"))?;
            if password != cfg.admin_password {
                break;
            }
        }
        changed = true;
        notes.push(
            "Generated QBITTORRENT_PASSWORD in .env (distinct from the dashboard password)."
                .to_string(),
        );
    } else if !cfg.admin_password.is_empty() && password == cfg.admin_password {
        if existing.is_none() {
            // Break credential reuse before baking into conf.
            loop {
                password = nyams_config::generate_password()
                    .map_err(|e| format!("cannot generate QBITTORRENT_PASSWORD: {e}"))?;
                if password != cfg.admin_password {
                    break;
                }
            }
            changed = true;
            notes.push(
                "QBITTORRENT_PASSWORD equalled the dashboard password; generated a \
                 distinct one before first qBittorrent start."
                    .to_string(),
            );
        } else {
            notes.push(
                "warning: QBITTORRENT_PASSWORD equals the dashboard password \
                 (credential reuse); change it in qBittorrent and .env"
                    .to_string(),
            );
        }
    }

    if changed {
        // .env first: save failure seeds nothing, next run retries.
        persist(&password)?;
    }
    let hash = qbit_password_hash(&password)?;
    match &existing {
        None => {
            let conf = format!(
                "[Preferences]\nWebUI\\Username=admin\n\
                 WebUI\\Password_PBKDF2=\"{hash}\"\n\
                 WebUI\\AuthSubnetWhitelistEnabled=false\n\
                 WebUI\\AuthSubnetWhitelist=\n"
            );
            if seed_if_absent(&app.install_dir, &conf_path, &conf)? {
                notes.push(
                    "Pre-seeded qBittorrent.conf with the WebUI password hash \
                     (first install; no temporary password)."
                        .to_string(),
                );
            }
        }
        Some(conf) if !has_hash => {
            // Temporary-password state: insert hash, applies next recreate;
            // running qBit may drop it on shutdown — note says restart.
            let mut updated = conf.clone();
            if let Some(pos) = updated.find("[Preferences]") {
                let insert_at = pos + "[Preferences]".len();
                updated.insert_str(
                    insert_at,
                    &format!("\nWebUI\\Password_PBKDF2=\"{hash}\""),
                );
            } else {
                updated.push_str(&format!(
                    "\n[Preferences]\nWebUI\\Password_PBKDF2=\"{hash}\"\n"
                ));
            }
            // Same-dir temp+rename, O_EXCL 0600 unpredictable name: planted
            // symlink never followed; mode never widens (holds hash).
            // Container-owned conf errors loudly, not silent temp password.
            let mode = fs::metadata(&conf_path)
                .map(|m| m.mode() & 0o600)
                .unwrap_or(0o600);
            let mode = if mode == 0 { 0o600 } else { mode };
            let dir = conf_path.parent().unwrap_or(Path::new("."));
            let mut tmp = None;
            for attempt in 0..100u32 {
                let candidate = dir.join(format!(
                    ".qBittorrent.conf.nyams-tmp-{}-{attempt}",
                    std::process::id()
                ));
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&candidate)
                {
                    Ok(mut f) => {
                        let written = f
                            .write_all(updated.as_bytes())
                            .and_then(|()| f.set_permissions(fs::Permissions::from_mode(mode)))
                            .and_then(|()| f.sync_all());
                        match written {
                            Ok(()) => tmp = Some(candidate),
                            Err(e) => {
                                let _ = fs::remove_file(&candidate);
                                return Err(format!(
                                    "cannot insert WebUI password hash into {}: {e}; \
                                     set the qBittorrent password manually to \
                                     QBITTORRENT_PASSWORD from .env",
                                    conf_path.display()
                                ));
                            }
                        }
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(format!(
                            "cannot insert WebUI password hash into {}: {e}; set the \
                             qBittorrent password manually to QBITTORRENT_PASSWORD \
                             from .env",
                            conf_path.display()
                        ))
                    }
                }
            }
            let Some(tmp) = tmp else {
                return Err(format!(
                    "cannot insert WebUI password hash into {}: no free temp name",
                    conf_path.display()
                ));
            };
            if let Err(e) = fs::rename(&tmp, &conf_path) {
                let _ = fs::remove_file(&tmp);
                return Err(format!(
                    "cannot insert WebUI password hash into {}: {e}; set the \
                     qBittorrent password manually to QBITTORRENT_PASSWORD from .env",
                    conf_path.display()
                ));
            }
            notes.push(
                "qBittorrent.conf had no stored WebUI password (temporary-password \
                 state); inserted the QBITTORRENT_PASSWORD hash — run nyams restart \
                 to apply it"
                    .to_string(),
            );
        }
        Some(_) => {
            // Existing hash never overwritten; fresh .env password won't match.
            if changed {
                notes.push(
                    "warning: qBittorrent.conf already has a WebUI password hash, so \
                     the generated QBITTORRENT_PASSWORD does not match it; set \
                     QBITTORRENT_PASSWORD in .env to the existing qBittorrent \
                     password, or change the password in qBittorrent to match .env"
                        .to_string(),
                );
            }
        }
    }
    Ok((password, changed, notes))
}

// qBit PBKDF2: "@ByteArray(<b64 salt>:<b64 digest>)", digest =
// PBKDF2-HMAC-SHA512(password, salt16, 100_000, 64). SHA-512 hand-rolled
// (std has none; no crypto dep for one hash), pinned by known-answer tests.

/// Domain-separated fingerprint for qBit state: equality without storing
/// secret. Length-prefixed parts so boundaries cannot blur.
pub(crate) fn secret_fingerprint(domain: &str, parts: &[&str]) -> String {
    let mut data = Vec::new();
    data.extend_from_slice(domain.as_bytes());
    for part in parts {
        data.push(0);
        data.extend_from_slice(&(part.len() as u64).to_be_bytes());
        data.extend_from_slice(part.as_bytes());
    }
    sha512(&data).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn qbit_password_hash(password: &str) -> Result<String, String> {
    let salt: [u8; 16] = nyams_config::random_bytes()
        .map_err(|e| format!("cannot generate qBittorrent password salt: {e}"))?;
    Ok(qbit_password_hash_with_salt(password, &salt))
}

fn qbit_password_hash_with_salt(password: &str, salt: &[u8]) -> String {
    let digest = pbkdf2_hmac_sha512(password.as_bytes(), salt, 100_000, 64);
    format!(
        "@ByteArray({}:{})",
        base64_encode(salt),
        base64_encode(&digest)
    )
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut dk = Vec::with_capacity(dk_len);
    let mut block_index = 1u32;
    while dk.len() < dk_len {
        let mut msg = salt.to_vec();
        msg.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha512(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha512(password, &u);
            for (t_byte, u_byte) in t.iter_mut().zip(u.iter()) {
                *t_byte ^= u_byte;
            }
        }
        dk.extend_from_slice(&t);
        block_index += 1;
    }
    dk.truncate(dk_len);
    dk
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut key_block = [0u8; 128];
    if key.len() > 128 {
        key_block[..64].copy_from_slice(&sha512(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(128 + msg.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let inner_hash = sha512(&inner);
    let mut outer = Vec::with_capacity(128 + 64);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha512(&outer)
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let bit_len = (data.len() as u128) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 128 != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<128>().0.iter().copied() {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (h_i, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *h_i = h_i.wrapping_add(v);
        }
    }
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp_app(tag: &str) -> (App, PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-provision-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "UTC".into(),
        };
        let mut cfg = nyams_config::Config::defaults(&ctx);
        cfg.media_directory = dir.join("media");
        cfg.install_directory = dir.clone();
        cfg.admin_password = "dashboard-password-123".into();
        let app = App {
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::new(dir.clone())
                .with_binary("/nonexistent/podman-nyams-test"),
            cfg,
            install_dir: dir.clone(),
        };
        (app, dir)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha512_and_pbkdf2_known_answers() {
        // FIPS 180-4 example: SHA-512("abc").
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // hashlib.pbkdf2_hmac("sha512", b"password", b"salt", n, 64).
        assert_eq!(
            hex(&pbkdf2_hmac_sha512(b"password", b"salt", 1, 64)),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c\
             02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha512(b"password", b"salt", 100_000, 64)),
            "f5d17022c96af46c0a1dc49a58bbe654a28e98104883e4af4de974cda2c74122\
             dd082f4105a93fc80692ca4eb1a784cfeda81bfaa33f5192cc9143d818bd7581"
        );
        let hash = qbit_password_hash_with_salt("password", b"0123456789abcdef");
        assert!(hash.starts_with("@ByteArray(MDEyMzQ1Njc4OWFiY2RlZg==:"), "{hash}");
        assert!(hash.ends_with(')'));
    }

    #[test]
    fn fresh_install_generates_and_seeds_everything_idempotently() {
        let (app, dir) = tmp_app("fresh");
        let (app, notes) = provision(&app).unwrap();
        assert!(!notes.is_empty());
        let cfg = &app.cfg;
        for key in [
            &cfg.sonarr_api_key,
            &cfg.radarr_api_key,
            &cfg.prowlarr_api_key,
        ] {
            assert_eq!(key.len(), 32, "32-hex Servarr key: {key}");
            assert!(key.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert!(!cfg.qbittorrent_password.is_empty());
        assert_ne!(cfg.qbittorrent_password, cfg.admin_password);
        let xml = fs::read_to_string(dir.join("config/sonarr/config.xml")).unwrap();
        assert!(xml.contains(&format!("<ApiKey>{}</ApiKey>", cfg.sonarr_api_key)));
        assert!(xml.contains("<AuthenticationMethod>Forms</AuthenticationMethod>"));
        let conf =
            fs::read_to_string(dir.join("config/qbittorrent/qBittorrent/qBittorrent.conf"))
                .unwrap();
        assert!(conf.contains("WebUI\\Password_PBKDF2=\"@ByteArray("), "{conf}");
        let env = fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("SONARR_API_KEY="));
        assert!(env.contains("QBITTORRENT_PASSWORD="));
        for note in &notes {
            assert!(!note.contains(&cfg.sonarr_api_key));
            assert!(!note.contains(&cfg.qbittorrent_password));
        }
        let (app2, notes2) = provision(&app).unwrap();
        assert!(notes2.is_empty(), "{notes2:?}");
        assert_eq!(app2.cfg.sonarr_api_key, cfg.sonarr_api_key);
        assert_eq!(app2.cfg.qbittorrent_password, cfg.qbittorrent_password);
        assert_eq!(
            fs::read_to_string(dir.join("config/sonarr/config.xml")).unwrap(),
            xml
        );
    }

    #[test]
    fn existing_config_xml_key_adopted_never_overwritten() {
        let (app, dir) = tmp_app("adopt");
        let sonarr_dir = dir.join("config/sonarr");
        fs::create_dir_all(&sonarr_dir).unwrap();
        let xml = "<Config><ApiKey>existingkey123</ApiKey><Port>8989</Port></Config>\n";
        fs::write(sonarr_dir.join("config.xml"), xml).unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert_eq!(app.cfg.sonarr_api_key, "existingkey123");
        assert!(notes.iter().any(|n| n.contains("Adopted")), "{notes:?}");
        assert_eq!(
            fs::read_to_string(sonarr_dir.join("config.xml")).unwrap(),
            xml,
            "existing config.xml must not be overwritten"
        );
        let mut app = app;
        app.cfg.sonarr_api_key = "stale-env-key".into();
        let (app, notes) = provision(&app).unwrap();
        assert_eq!(app.cfg.sonarr_api_key, "existingkey123");
        assert!(notes.iter().any(|n| n.contains("did not match")), "{notes:?}");
        assert_eq!(
            fs::read_to_string(sonarr_dir.join("config.xml")).unwrap(),
            xml
        );
    }

    #[test]
    fn existing_qbit_hash_never_overwritten_and_warns() {
        let (app, dir) = tmp_app("qbit-hash");
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(&conf_dir).unwrap();
        let conf = "[Preferences]\nWebUI\\Password_PBKDF2=\"@ByteArray(c2FsdA==:aGFzaA==)\"\n";
        fs::write(conf_dir.join("qBittorrent.conf"), conf).unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert!(!app.cfg.qbittorrent_password.is_empty());
        assert!(
            notes.iter().any(|n| n.contains("does not match")),
            "{notes:?}"
        );
        assert_eq!(
            fs::read_to_string(conf_dir.join("qBittorrent.conf")).unwrap(),
            conf
        );
    }

    #[test]
    fn qbit_conf_without_hash_gets_hash_inserted() {
        let (mut app, dir) = tmp_app("qbit-nohash");
        app.cfg.qbittorrent_password = "known-qbit-password".into();
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::write(
            conf_dir.join("qBittorrent.conf"),
            "[Preferences]\nWebUI\\Port=8081\n",
        )
        .unwrap();
        let (_app, notes) = provision(&app).unwrap();
        let conf = fs::read_to_string(conf_dir.join("qBittorrent.conf")).unwrap();
        assert!(conf.contains("WebUI\\Password_PBKDF2=\"@ByteArray("), "{conf}");
        assert!(conf.contains("WebUI\\Port=8081"), "existing lines kept: {conf}");
        assert!(notes.iter().any(|n| n.contains("nyams restart")), "{notes:?}");
    }

    #[test]
    fn legacy_qbit_password_alias_deduped_on_start() {
        // Exactly one canonical key persists; second run silent.
        for (tag, legacy, canonical, want) in [
            ("dup-same", "same-secret-1", "same-secret-1", "same-secret-1"),
            ("dup-diff", "legacy-secret", "canonical-secret", "canonical-secret"),
            ("legacy-only", "legacy-secret", "", "legacy-secret"),
        ] {
            let (mut app, dir) = tmp_app(tag);
            let text = format!(
                "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_USERNAME=pedi\n\
                 QBITTORRENT_EXTERNAL_PASSWORD={legacy}\n\
                 QBITTORRENT_PASSWORD={canonical}\n"
            );
            let ctx = nyams_config::DefaultsCtx {
                home: dir.clone(),
                uid: 1000,
                gid: 1000,
                tz: "UTC".into(),
            };
            let mut cfg = nyams_config::Config::from_str(&text, ".env", &ctx).unwrap();
            cfg.media_directory = dir.join("media");
            cfg.install_directory = dir.clone();
            cfg.admin_password = "admin-password-123".into();
            cfg.sonarr_mode = Mode::External;
            cfg.radarr_mode = Mode::External;
            cfg.lidarr_mode = Mode::External;
            cfg.prowlarr_mode = Mode::External;
            app.cfg = cfg;
            fs::write(&app.env_path, &text).unwrap();

            let (app, notes) = provision(&app).unwrap();
            assert_eq!(app.cfg.qbittorrent_password, want, "{tag}");
            assert!(!app.cfg.legacy_qbittorrent_password_present, "{tag}");
            assert!(
                notes.iter().any(|n| n.contains("QBITTORRENT_EXTERNAL_PASSWORD")),
                "{tag}: {notes:?}"
            );
            // `info:` prefix: later failure must not relabel as `error:`.
            assert!(
                notes
                    .iter()
                    .any(|n| n.starts_with("info: Unified the qBittorrent password")),
                "{tag}: {notes:?}"
            );
            for note in &notes {
                assert!(!note.contains(legacy), "{tag}: note leaks legacy value");
                assert!(canonical.is_empty() || !note.contains(canonical), "{tag}");
            }
            let env = fs::read_to_string(&app.env_path).unwrap();
            assert!(!env.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{tag}: {env}");
            assert_eq!(env.matches("QBITTORRENT_PASSWORD=").count(), 1, "{tag}");
            assert!(env.contains(&format!("QBITTORRENT_PASSWORD=\"{want}\"")), "{tag}");
            if legacy != want {
                assert!(!env.contains(legacy), "{tag}: legacy value must be gone");
            }
            let (_app2, notes2) = provision(&app).unwrap();
            assert!(notes2.is_empty(), "{tag}: idempotent, {notes2:?}");
        }
    }

    #[test]
    fn broken_existing_config_is_error_not_absent() {
        // Broken config.xml: fail loudly, mint/save nothing.
        for tag in ["dir", "utf8", "symlink"] {
            let (app, dir) = tmp_app(&format!("broken-{tag}"));
            let sonarr_dir = dir.join("config/sonarr");
            fs::create_dir_all(&sonarr_dir).unwrap();
            match tag {
                "dir" => fs::create_dir_all(sonarr_dir.join("config.xml")).unwrap(),
                "utf8" => fs::write(sonarr_dir.join("config.xml"), [0xff, 0xfe, 0x00]).unwrap(),
                _ => {
                    let target = dir.join("elsewhere.xml");
                    fs::write(&target, "<Config><ApiKey>abc123</ApiKey></Config>").unwrap();
                    std::os::unix::fs::symlink(&target, sonarr_dir.join("config.xml")).unwrap();
                }
            }
            let err = provision(&app).err().unwrap();
            assert!(err.contains("config.xml"), "{tag}: {err}");
            assert!(
                !dir.join(".env").exists(),
                "{tag}: no .env with a divergent generated key may be saved"
            );
        }
        let (app, dir) = tmp_app("broken-qbit");
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(conf_dir.join("qBittorrent.conf")).unwrap();
        let err = provision(&app).err().unwrap();
        assert!(err.contains("qBittorrent.conf"), "{err}");
        assert!(!dir.join(".env").exists());
    }

    #[test]
    fn poison_adopted_key_and_commented_qbit_hash() {
        let (app, dir) = tmp_app("poison-key");
        let sonarr_dir = dir.join("config/sonarr");
        fs::create_dir_all(&sonarr_dir).unwrap();
        fs::write(
            sonarr_dir.join("config.xml"),
            "<Config><ApiKey>bad key with spaces</ApiKey></Config>",
        )
        .unwrap();
        assert!(provision(&app).err().unwrap().contains("implausible"));

        assert!(!qbit_has_stored_hash(
            "[Preferences]\n# WebUI\\Password_PBKDF2=\"@ByteArray(x:y)\"\n"
        ));
        assert!(qbit_has_stored_hash(
            "[Preferences]\nWebUI\\Password_PBKDF2=\"@ByteArray(x:y)\"\n"
        ));
        assert!(!qbit_has_stored_hash(
            "[Preferences]\nWebUI\\Password_PBKDF2=\n"
        ));
        let (mut app, dir) = tmp_app("qbit-commented");
        app.cfg.qbittorrent_password = "known-qbit-password".into();
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::write(
            conf_dir.join("qBittorrent.conf"),
            "[Preferences]\n# WebUI\\Password_PBKDF2=\"@ByteArray(x:y)\"\n",
        )
        .unwrap();
        provision(&app).unwrap();
        let conf = fs::read_to_string(conf_dir.join("qBittorrent.conf")).unwrap();
        assert!(qbit_has_stored_hash(&conf), "{conf}");
    }

    #[test]
    fn seed_refuses_symlinked_parent_component() {
        let (app, dir) = tmp_app("seed-symlink");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("config/sonarr")).unwrap();
        let err = provision(&app).err().unwrap();
        assert!(err.contains("symlink"), "{err}");
        assert!(!outside.join("config.xml").exists());
    }

    #[test]
    fn external_and_disabled_services_not_provisioned() {
        let (mut app, dir) = tmp_app("external");
        app.cfg.sonarr_mode = Mode::External;
        app.cfg.qbittorrent_enabled = false;
        let (app, _notes) = provision(&app).unwrap();
        assert!(app.cfg.sonarr_api_key.is_empty(), "external key is user's");
        assert!(app.cfg.qbittorrent_password.is_empty());
        assert!(!dir.join("config/sonarr/config.xml").exists());
        assert!(!dir.join("config/qbittorrent").exists());
    }

    #[test]
    fn ferrofin_adoption_copy_and_password_seed() {
        let (mut app, dir) = tmp_app("ferrofin-adopt");
        app.cfg
            .set_media_servers(
                vec![nyams_config::MediaServer::Ferrofin],
                Some(nyams_config::MediaServer::Ferrofin),
            )
            .unwrap();
        let jf = dir.join("config/jellyfin");
        for d in ["data/playlists", "root/default", "metadata", "config",
                  "data/plugins/AniDB_13.0.0.0", "data/plugins/Trakt_33.0.0.0",
                  "data/plugins/configurations"] {
            fs::create_dir_all(jf.join(d)).unwrap();
        }
        fs::write(jf.join("data/jellyfin.db"), b"fake-db").unwrap();
        fs::write(jf.join("data/jellyfin.db-wal"), b"wal").unwrap();
        fs::write(jf.join("data/device.txt"), b"server-id").unwrap();
        fs::write(jf.join("config/network.xml"), b"<Network/>").unwrap();
        fs::write(jf.join("data/plugins/configurations/Jellyfin.Plugin.Tmdb.xml"), b"<Tmdb/>").unwrap();
        fs::write(jf.join("data/plugins/AniDB_13.0.0.0/Jellyfin.Plugin.AniDB.dll"), b"dll").unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert!(!app.cfg.ferrofin_admin_password.is_empty());
        assert_ne!(app.cfg.ferrofin_admin_password, app.cfg.admin_password);
        let ff = dir.join("config/ferrofin");
        assert_eq!(fs::read(ff.join("data/jellyfin.db")).unwrap(), b"fake-db");
        assert!(ff.join("data/jellyfin.db-wal").exists());
        assert!(ff.join("data/device.txt").exists());
        assert!(ff.join("config/network.xml").exists());
        assert!(ff.join("plugins/configurations/Jellyfin.Plugin.Tmdb.xml").exists());
        assert!(!ff.join("data/plugins").exists());
        assert_eq!(fs::read(jf.join("data/jellyfin.db")).unwrap(), b"fake-db");
        assert!(notes.iter().any(|n| n.contains("AniDB") && n.contains("Trakt")), "{notes:?}");
        fs::write(ff.join("data/jellyfin.db"), b"ferrofin-owned").unwrap();
        let (_app, notes2) = provision(&app).unwrap();
        assert_eq!(fs::read(ff.join("data/jellyfin.db")).unwrap(), b"ferrofin-owned");
        assert!(!notes2.iter().any(|n| n.contains("Copied Jellyfin")), "{notes2:?}");
    }

    #[test]
    fn ferrofin_fresh_install_note_no_jellyfin() {
        let (mut app, dir) = tmp_app("ferrofin-fresh");
        app.cfg
            .set_media_servers(
                vec![nyams_config::MediaServer::Ferrofin],
                Some(nyams_config::MediaServer::Ferrofin),
            )
            .unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert!(!app.cfg.ferrofin_admin_password.is_empty());
        assert!(notes.iter().any(|n| n.contains("fresh install")), "{notes:?}");
        assert!(!dir.join("config/ferrofin/data/jellyfin.db").exists());
    }

    fn ferrofin_app(tag: &str) -> (App, std::path::PathBuf) {
        let (mut app, dir) = tmp_app(tag);
        app.cfg
            .set_media_servers(
                vec![nyams_config::MediaServer::Ferrofin],
                Some(nyams_config::MediaServer::Ferrofin),
            )
            .unwrap();
        let jf = dir.join("config/jellyfin");
        fs::create_dir_all(jf.join("data")).unwrap();
        fs::create_dir_all(jf.join("metadata")).unwrap();
        fs::write(jf.join("data/jellyfin.db"), b"fake-db").unwrap();
        fs::write(jf.join("data/jellyfin.db-wal"), b"wal").unwrap();
        fs::write(jf.join("metadata/poster.jpg"), b"poster").unwrap();
        (app, dir)
    }

    #[test]
    fn ferrofin_adoption_failure_is_atomic_and_retryable() {
        let (app, dir) = ferrofin_app("ferrofin-atomic");
        // Deep unreadable file must not leave DB behind as "adopted".
        let locked = dir.join("config/jellyfin/metadata/locked.jpg");
        fs::write(&locked, b"locked").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&locked).is_ok() {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
            return;
        }
        // Empty dst survives failed adoption; no staging left.
        fs::create_dir_all(dir.join("config/ferrofin")).unwrap();
        let err = provision(&app).err().unwrap();
        assert!(err.contains("nothing was copied"), "{err}");
        assert!(!dir.join("config/ferrofin/data/jellyfin.db").exists());
        let leftovers: Vec<_> = fs::read_dir(dir.join("config"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".ferrofin-adoption-"))
            .collect();
        assert!(leftovers.is_empty(), "staging left behind: {leftovers:?}");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
        let (_app, notes) = provision(&app).unwrap();
        assert!(notes.iter().any(|n| n.contains("Copied Jellyfin")), "{notes:?}");
        let ff = dir.join("config/ferrofin");
        assert_eq!(fs::read(ff.join("data/jellyfin.db")).unwrap(), b"fake-db");
        assert_eq!(fs::read(ff.join("data/jellyfin.db-wal")).unwrap(), b"wal");
        assert_eq!(fs::read(ff.join("metadata/poster.jpg")).unwrap(), b"poster");
        assert_eq!(fs::read(ff.join("metadata/locked.jpg")).unwrap(), b"locked");
    }

    #[test]
    fn ferrofin_adoption_preserves_torn_existing_dir_aside() {
        let (app, dir) = ferrofin_app("ferrofin-torn");
        // Torn/user files, no DB: adoption completes, old preserved aside.
        let ff = dir.join("config/ferrofin");
        fs::create_dir_all(ff.join("config")).unwrap();
        fs::write(ff.join("config/network.xml"), b"<Stale/>").unwrap();
        fs::write(ff.join("keep-me.txt"), b"mine").unwrap();
        let jf_config = dir.join("config/jellyfin/config");
        fs::create_dir_all(&jf_config).unwrap();
        fs::write(jf_config.join("network.xml"), b"<Fresh/>").unwrap();
        let (_app, notes) = provision(&app).unwrap();
        assert_eq!(fs::read(ff.join("data/jellyfin.db")).unwrap(), b"fake-db");
        assert_eq!(
            fs::read(ff.join("config/network.xml")).unwrap(),
            b"<Fresh/>",
            "adopted config, not the stale torn copy"
        );
        assert!(!ff.join("keep-me.txt").exists(), "not merged into adoption");
        let aside: Vec<_> = fs::read_dir(dir.join("config"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(".ferrofin-pre-adoption-"))
            })
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(fs::read(aside[0].join("keep-me.txt")).unwrap(), b"mine");
        assert_eq!(
            fs::read(aside[0].join("config/network.xml")).unwrap(),
            b"<Stale/>"
        );
        assert!(
            notes.iter().any(|n| n.contains("preserved untouched")),
            "{notes:?}"
        );
    }

    fn set_unknown(cfg: &mut nyams_config::Config, key: &str, value: &str) {
        cfg.unknown.retain(|(k, _, _)| k != key);
        cfg.unknown.push((key.to_string(), value.to_string(), 0));
    }

    fn legacy_only(cfg: &mut nyams_config::Config) {
        cfg.media_servers_enabled = None;
        cfg.primary_media_server = None;
    }

    #[test]
    fn provision_enabled_services_set_gates_and_keeps_disabled_data() {
        let (mut app, dir) = tmp_app("set-gates");
        // Set enables only sonarr+seerr: others unprovisioned, config kept.
        legacy_only(&mut app.cfg);
        app.cfg.bazarr_enabled = true;
        app.cfg.radarr_enabled = true;
        set_unknown(&mut app.cfg, "ENABLED_SERVICES", "sonarr,seerr");
        let bazarr_yaml = dir.join("config/bazarr/config/config.yaml");
        fs::create_dir_all(bazarr_yaml.parent().unwrap()).unwrap();
        fs::write(&bazarr_yaml, "auth:\n  apikey: keep-me\n").unwrap();
        let radarr_xml = dir.join("config/radarr/config.xml");
        fs::create_dir_all(radarr_xml.parent().unwrap()).unwrap();
        fs::write(&radarr_xml, "<Config><ApiKey>keep-me</ApiKey></Config>").unwrap();
        let (app, _notes) = provision(&app).unwrap();
        assert!(!app.cfg.sonarr_api_key.is_empty(), "enabled sonarr provisioned");
        assert!(dir.join("config/sonarr/config.xml").exists());
        assert!(app.cfg.bazarr_api_key.is_empty(), "disabled bazarr not provisioned");
        assert!(app.cfg.radarr_api_key.is_empty(), "disabled radarr not provisioned");
        assert_eq!(
            fs::read_to_string(&bazarr_yaml).unwrap(),
            "auth:\n  apikey: keep-me\n"
        );
        assert_eq!(
            fs::read_to_string(&radarr_xml).unwrap(),
            "<Config><ApiKey>keep-me</ApiKey></Config>"
        );
        // Migrated once, never written back.
        let env = fs::read_to_string(&app.env_path).unwrap();
        assert!(!env.contains("ENABLED_SERVICES"), "{env}");
        assert!(env.contains("MEDIA_SERVERS_ENABLED="), "{env}");
        assert!(app.cfg.seerr_enabled && !app.cfg.bazarr_enabled);
        let (_app2, notes2) = provision(&app).unwrap();
        assert!(
            !notes2.iter().any(|n| n.contains("ENABLED_SERVICES")),
            "{notes2:?}"
        );
    }

    #[test]
    fn provision_secondary_media_and_concurrent_ferrofin_guard() {
        let (mut app, dir) = tmp_app("set-secondary");
        legacy_only(&mut app.cfg);
        set_unknown(
            &mut app.cfg,
            "ENABLED_SERVICES",
            "plex,silo,ferrofin,jellyfin",
        );
        set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "plex");
        let jf_db = dir.join("config/jellyfin/data/jellyfin.db");
        fs::create_dir_all(jf_db.parent().unwrap()).unwrap();
        fs::write(&jf_db, b"live-db").unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert!(!app.cfg.silo_secret_key.is_empty(), "secondary silo secret");
        assert!(
            !app.cfg.ferrofin_admin_password.is_empty(),
            "secondary ferrofin password"
        );
        // Live Jellyfin DB never copied; skip named, data untouched.
        assert!(!dir.join("config/ferrofin/data/jellyfin.db").exists());
        assert_eq!(fs::read(&jf_db).unwrap(), b"live-db");
        assert!(
            notes.iter().any(|n| n.contains("both enabled")
                && n.contains("NOT copied")),
            "{notes:?}"
        );
    }

    #[test]
    fn provision_typed_secondary_silo_secret() {
        let (mut app, _dir) = tmp_app("set-typed-silo");
        app.cfg
            .set_media_servers(
                vec![
                    nyams_config::MediaServer::Jellyfin,
                    nyams_config::MediaServer::Silo,
                ],
                Some(nyams_config::MediaServer::Jellyfin),
            )
            .unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert!(!app.cfg.silo_secret_key.is_empty());
        assert!(notes.iter().any(|n| n.contains("SILO_SECRET_KEY")), "{notes:?}");
    }

    #[test]
    fn secret_file_rotation_propagates_and_fakeip_range() {
        let (app, dir) = tmp_app("secret-rotate");
        let path = dir.join("config/holyarrs/secrets/api-key");
        assert!(sync_secret_file(&dir, &path, "hak_old").unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "hak_old");
        // Same value: no rewrite. Rotated .env value: file follows.
        assert!(!sync_secret_file(&dir, &path, "hak_old").unwrap());
        assert!(sync_secret_file(&dir, &path, "hak_new").unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "hak_new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(is_fakeip_addr("198.18.0.5".parse().unwrap()));
        assert!(is_fakeip_addr("198.19.255.1".parse().unwrap()));
        assert!(!is_fakeip_addr("198.20.0.1".parse().unwrap()));
        assert!(!is_fakeip_addr("1.1.1.1".parse().unwrap()));
        let _ = app;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn provision_invalid_enabled_set_seeds_nothing() {
        let (mut app, dir) = tmp_app("set-invalid");
        legacy_only(&mut app.cfg);
        set_unknown(&mut app.cfg, "ENABLED_SERVICES", "sonarr,watchtower");
        let err = provision(&app).err().unwrap();
        assert!(err.contains("watchtower"), "{err}");
        assert!(!dir.join("config/sonarr/config.xml").exists());
        assert!(app.cfg.sonarr_api_key.is_empty());
    }
}
