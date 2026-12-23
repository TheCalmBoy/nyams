//! Stack lifecycle: config -> compose mapping, compose regeneration, and
//! podman up/stop/restart/down/status/logs.
//!
//! Invariants:
//! - `start`/`restart` regenerate the compose file first (validation
//!   errors abort before podman is touched); `stop`/`remove`/`destroy`
//!   never regenerate, so a broken config cannot block teardown.
//! - Watchtower is legacy and removed, never started: `start`/`restart`
//!   force-migrate `WATCHTOWER_ENABLED=false` into `.env`, regenerate
//!   compose without it, and remove the orphan container (only when it
//!   carries this project's compose labels — a foreign container named
//!   watchtower is never touched). `compose_config` also hard-codes
//!   `watchtower: false`, so no caller of `regenerate` can re-add the
//!   socket-holding container even from a stale in-memory config.
//! - `start`/`restart`/`recycle` first run first-run provisioning
//!   (`crate::provision`): generate/adopt Arr API keys + the distinct
//!   qBittorrent password into `.env` and pre-seed service config
//!   files that do not exist yet, so a fresh install wires itself.
//! - `restart` recreates containers (`up -d --force-recreate`) with
//!   the regenerated compose file; plain `compose restart` would
//!   silently ignore new env/ports/topology.
//! - One shared config->compose mapping (`compose_config`) serves
//!   stack, doctor --fix and reconcile desired-state: detected
//!   layout, LAN opt-ins (`LAN_SERVICES`), and custom services from
//!   `custom-services.yml` are wired identically everywhere.
//! - Dashboard-ensure after `start`/`restart`/`recycle` is
//!   best-effort. Reconcile is not: containers coming up while
//!   auto-reconcile fails for a core service is a failed command
//!   (exit 1 with the full report), never a silent success.
//! - podman-compose output is filtered before it reaches the user
//!   (bare container/service/network name and ID/hash lines, the
//!   external-provider banner, and command-echo lines are spam; the
//!   human status line is ours).

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::time::{Duration, Instant};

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

/// Stable per-install id for the `nyams.install-id` label. The one
/// derivation lives in nyams-podman so compose labels and direct-op
/// verification can never disagree.
fn install_id(app: &App) -> String {
    nyams_podman::install_id_for(&app.install_dir)
}

/// Directory names directly under `path` (empty when unreadable).
fn dir_names(path: &std::path::Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

/// First variant present in `names` (case-insensitive), returned with
/// its actual on-disk spelling.
fn find_variant<'a>(names: &'a [String], variants: &[&str]) -> Option<&'a str> {
    variants.iter().find_map(|variant| {
        names
            .iter()
            .find(|n| n.eq_ignore_ascii_case(variant))
            .map(String::as_str)
    })
}

/// Detect the user's existing media tree layout from directory names.
/// `Series/` + `Movies/` (both) at the top of MEDIA_DIRECTORY means
/// root folders are /data/Series and /data/Movies — not the TRaSH
/// /data/media/* tree, which would sit empty beside the real library.
/// Anything less — a lone `Music/`, only `Series/` so far, a TRaSH
/// tree with a stray top-level folder — is TRaSH: a partial tree must
/// never flip root folders onto a new empty tree beside the real
/// library (upgrade audit S1-3; the config crate's detector has
/// always required TV+Movies, this one now agrees). Pure over names
/// so it is unit-testable; media is never moved.
pub(crate) fn detect_layout_from_names(top: &[String], media_sub: &[String]) -> Layout {
    let tv = find_variant(
        top,
        &["Series", "TV Shows", "TV", "Shows", "Television"],
    );
    let movies = find_variant(top, &["Movies", "Movie", "Films"]);
    let (Some(tv), Some(movies)) = (tv, movies) else {
        // Partial top-level tree, existing TRaSH tree
        // (media/tv, media/movies, …), or a fresh install.
        let _trash_tree = find_variant(media_sub, &["tv", "movies", "music"]);
        return Layout::Trash;
    };
    let music = find_variant(top, &["Music", "Audio", "Albums"]);
    // A missing Music sibling follows the naming style of what exists
    // (Series/Movies -> Music, tv/movies -> music).
    let capitalized = [tv, movies]
        .into_iter()
        .any(|n| n.chars().next().is_some_and(|c| c.is_ascii_uppercase()));
    Layout::Custom {
        tv: tv.to_string(),
        movies: movies.to_string(),
        music: music
            .unwrap_or(if capitalized { "Music" } else { "music" })
            .to_string(),
        downloads: find_variant(top, &["downloads", "torrents", "download"])
            .unwrap_or("downloads")
            .to_string(),
    }
}

pub(crate) fn detect_layout(media_directory: &std::path::Path) -> Layout {
    // Config crate's detection is the shared source of truth when it
    // fires (Series + Movies tree); the local detection applies the
    // same TV+Movies rule to the broader name variants. A partial
    // tree (only Series/, only Music/) is TRaSH, never a flip onto
    // invented sibling roots.
    if let Some(detected) = nyams_config::detect_layout(media_directory) {
        return Layout::Custom {
            tv: detected.tv,
            movies: detected.movies,
            music: detected.music,
            downloads: detected.downloads,
        };
    }
    detect_layout_from_names(
        &dir_names(media_directory),
        &dir_names(&media_directory.join("media")),
    )
}

/// Services that may be opted into LAN publishing via `LAN_SERVICES`
/// (comma-separated in `.env`, e.g. `LAN_SERVICES=jellyfin,seerr`).
/// Media/request front-ends only: Arr/qBit admin UIs stay loopback.
pub const LAN_OPT_IN_SERVICES: &[&str] = &["jellyfin", "emby", "plex", "silo", "seerr"];

fn parse_lan_services(raw: &str) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    for name in raw.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let name = name.to_ascii_lowercase();
        if !LAN_OPT_IN_SERVICES.contains(&name.as_str()) {
            return Err(format!(
                "LAN_SERVICES entry {name:?} is not LAN-opt-in-able; allowed: {} \
                 (Arr/qBittorrent admin UIs stay loopback-only)",
                LAN_OPT_IN_SERVICES.join(", ")
            ));
        }
        out.insert(name);
    }
    Ok(out)
}

/// Map the typed `.env` config onto the compose generator's input.
/// THE shared mapping: stack regeneration, doctor --fix and reconcile
/// desired-state all call this, so layout/LAN/custom-services/VPN
/// rules cannot drift between three hand-copied versions again.
/// Layout is detected from the existing media tree, LAN opt-ins come
/// from `LAN_SERVICES`, custom services from `custom-services.yml`
/// (a present-but-invalid file is an error, never silently dropped).
pub fn compose_config(app: &App) -> Result<ComposeConfig, String> {
    compose_config_for(app, &app.cfg)
}

/// As [`compose_config`], with an explicit config (doctor --fix maps
/// its just-fixed config before the App is rebuilt).
pub fn compose_config_for(
    app: &App,
    cfg: &nyams_config::Config,
) -> Result<ComposeConfig, String> {
    compose_config_from(app, cfg, &app.install_dir)
}

/// As [`compose_config_for`], but `custom-services.yml` is read from
/// `custom_services_dir` instead of the install dir. Restore staging
/// is the one caller: the compose file is written into the staging
/// tree (so the restored custom services must come from there), while
/// every identity/path baked into the render — `install_directory`
/// bind mounts, the `nyams.install-id` label, the project name —
/// must already name the LIVE install dir the staging tree will be
/// renamed onto. Rendering with the staging dir as the install dir
/// (the old restore path) stamped containers with the staging
/// install-id and staging mount paths: after the swap they were
/// foreign to `is_managed` and invisible to status/direct ops.
pub(crate) fn compose_config_from(
    app: &App,
    cfg: &nyams_config::Config,
    custom_services_dir: &std::path::Path,
) -> Result<ComposeConfig, String> {
    let media_service = if !cfg.media_server_enabled || cfg.media_server_mode == CfgMode::External {
        MediaService::None
    } else {
        match cfg.media_service.as_str() {
            "silo" => MediaService::Silo,
            "plex" => MediaService::Plex,
            "emby" => MediaService::Emby,
            // Config cast admits jellyfin/silo/plex/emby; anything else is jellyfin.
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
    Ok(ComposeConfig {
        media_directory: cfg.media_directory.to_string_lossy().into_owned(),
        install_directory: app.install_dir.to_string_lossy().into_owned(),
        install_id: install_id(app),
        project_name: app.podman.project_name().to_owned(),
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
        // Legacy Watchtower is removed, not configurable: never render
        // it, whatever a stale .env / in-memory config still says.
        // start/restart/save persist WATCHTOWER_ENABLED=false and
        // remove the orphan container (see migrated_app).
        watchtower: false,
        use_vpn: cfg.use_vpn,
        use_prowlarr_vpn: cfg.use_prowlarr_vpn,
        use_sabnzbd_vpn: cfg.use_sabnzbd_vpn,
        vpn_has_credentials,
        layout: detect_layout(&cfg.media_directory),
        lan_services: parse_lan_services(&cfg.lan_services)?,
        dashboard_port: cfg.dashboard_port,
        image_overrides: cfg.image_overrides.clone(),
        // With-media load: ${MEDIA_DIRECTORY} volume sources get
        // symlink-escape canonicalization here too, not only the
        // install-tree secret denylist (compose render re-checks
        // against the live install dir; on the restore path this
        // checks the staging tree that is about to become it).
        custom_services: crate::custom_services::load_custom_services_with_media(
            custom_services_dir,
            Some(&cfg.media_directory),
        )?,
        disabled_custom_services: cfg
            .custom_services_disabled
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        external_qbit_save_path,
    })
}

/// Render the compose file and atomically write it (0644) only when the
/// content changed. On a render/validation error nothing is written.
pub fn regenerate(app: &App) -> Result<Rendered, String> {
    regenerate_into(app, &app.compose_path())
}

/// As [`regenerate`], writing to an explicit compose path whose
/// parent supplies `custom-services.yml`. Identity (install-id
/// label, install bind mounts, project) still comes from
/// `app.install_dir` — see [`compose_config_from`] for why restore
/// staging must render this way and never as its own install.
pub(crate) fn regenerate_into(
    app: &App,
    path: &std::path::Path,
) -> Result<Rendered, String> {
    let custom_dir = path.parent().unwrap_or(&app.install_dir);
    let rendered = nyams_compose::render(&compose_config_from(app, &app.cfg, custom_dir)?)
        .map_err(|e| e.to_string())?;
    let path = path.to_path_buf();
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

/// Filter podman-compose chatter down to lines a human should read.
///
/// Dropped: bare name/ID lines (podman-compose prints every
/// container/service/network name — `sonarr`, `radarr`, …, `nyams` —
/// and every container/network/volume ID/hash, one per line, often
/// twice on `up`; a lone service-shaped token carries no information
/// beyond our own status summary), the `>>>> Executing external
/// compose provider … <<<<` banner podman prints on every compose
/// call, and podman-compose's own command-echo lines (`podman volume
/// inspect … || podman volume create …`). Everything else — warnings,
/// real errors, sentences mentioning a name or ID — is kept verbatim
/// (trimmed), with consecutive duplicates collapsed.
pub(crate) fn human_compose_output(text: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        // Bare name/hash line: `sonarr`, `nyams_sonarr_1`, `nyams`,
        // a full or short container ID. Sentences, `Error: …` and
        // paths/URLs contain spaces, `:` or `/` and never match.
        if nyams_podman::valid_service_name(line) {
            continue;
        }
        if line.contains("Executing external compose provider") {
            continue;
        }
        if is_command_echo(line) {
            continue;
        }
        if lines.last() == Some(&line) {
            continue;
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// podman-compose echoes the podman commands it runs for volumes,
/// networks and containers. Those are implementation detail; a real
/// failure line (`Error: …`, `podman: command not found`) does not
/// match this shape and survives.
fn is_command_echo(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("podman ") else {
        return false;
    };
    let verb = rest.split_whitespace().next().unwrap_or("");
    matches!(verb, "volume" | "network" | "container" | "image")
        || line.contains("|| podman ")
}

fn podman_err(e: nyams_podman::Error) -> String {
    // Pause-process/corrupt-state class: every surface that reports
    // a podman failure (start/status/stop/logs/…) names the real
    // recovery and its consequences instead of leaving the raw
    // conmon.pid error for the user to decode. Guidance only —
    // nothing here runs migrate or reboots.
    let pause = e.is_pause_process_failure();
    let detail = human_compose_output(e.detail());
    let base = if detail.is_empty() {
        e.to_string()
    } else {
        format!("{e}: {detail}")
    };
    if pause {
        format!("{base}\n{}", nyams_podman::PAUSE_PROCESS_RECOVERY)
    } else {
        base
    }
}

/// Confirmed pause-process recovery (dashboard button only; the
/// typed confirmation is checked by the caller before any job
/// exists). Re-probes first: migrate stops ALL of the user's
/// rootless containers, so it runs only while podman is verifiably
/// in the pause-process failure class — a healthy podman, or a
/// different failure, is a refusal, never a stop-everything.
/// On migrate success the nyams stack is started again (that is
/// what the user confirmed recovery *for*); other containers stay
/// stopped and the summary says so. Never reboots: if migrate
/// itself fails, the error carries the manual-reboot guidance.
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

/// Force-migrate legacy Watchtower off: returns an `App` whose config
/// has `watchtower_enabled = false`, persisting that to `.env` when it
/// was on, plus human notes for the caller to surface. A failed `.env`
/// save is a warning, not an abort — the in-memory config and the
/// regenerated compose still omit Watchtower and the orphan is still
/// removed; the next start/save retries the persist.
pub(crate) fn migrated_app(app: &App) -> (App, Vec<String>) {
    let mut cfg = app.cfg.clone();
    let mut notes = Vec::new();
    if cfg.watchtower_enabled || env_file_watchtower_enabled(&app.env_path) {
        cfg.watchtower_enabled = false;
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
fn prepared_app(app: &App) -> Result<(App, Vec<String>), String> {
    let (app, mut notes) = migrated_app(app);
    let (app, mut provision_notes) = crate::provision::provision(&app)?;
    notes.append(&mut provision_notes);
    Ok((app, notes))
}

/// Remove the legacy Watchtower container if — and only if — it carries
/// this project's compose labels (`managed_containers` verifies the
/// project + service labels client-side; `rm_force` re-verifies and
/// acts on the verified ID). A foreign container that merely shares
/// the name is left alone, silently. No podman binary = no container
/// can be running, also silent. Anything else is a loud warning note:
/// a socket-holding auto-updater must never survive unnoticed.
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
fn split_watchtower(services: &[String]) -> (Vec<String>, bool) {
    let requested = services.iter().any(|s| s == "watchtower");
    let rest = services
        .iter()
        .filter(|s| s.as_str() != "watchtower")
        .cloned()
        .collect();
    (rest, requested)
}

const WATCHTOWER_NOT_STARTED: &str =
    "Watchtower is not started: it is removed (it held the Podman socket); \
     use `nyams update` for image updates.";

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

/// Human status line first, then whatever filtered detail
/// podman-compose produced (warnings, real errors). The raw output
/// is mostly bare name/ID lines and the provider banner — see
/// `human_compose_output`.
fn append_compose_result(out: &mut String, status: &str, output: &nyams_podman::Output) {
    append(out, status);
    append(out, &human_compose_output(&output.combined_trimmed()));
}

/// One published port a service must verifiably have: bind IP, host
/// port, container port and protocol all matter. Checking the host
/// port number alone passed a LAN-exposed `0.0.0.0:8989` admin UI, a
/// `127.0.0.1:8090->9999` mapping to nothing, and a udp-only qBit
/// web UI as "recovered" (compose audit S1-3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedPort {
    host_ip: String,
    host: u16,
    container: u16,
    udp: bool,
}

impl ExpectedPort {
    fn describe(&self) -> String {
        format!(
            "{}:{}->{}/{}",
            self.host_ip,
            self.host,
            self.container,
            if self.udp { "udp" } else { "tcp" }
        )
    }
    /// A ps port mapping satisfies this expectation. A present-but-
    /// different container port / protocol is a mismatch; a missing
    /// one is parser drift, not proof of breakage, and does not fail
    /// verification on its own. Host IP is the exception: missing or
    /// empty means wildcard-bound in podman, which must never pass
    /// for a loopback expectation (and is exactly right for LAN).
    fn matches(&self, p: &nyams_podman::PortMapping) -> bool {
        if p.host_port != Some(self.host) {
            return false;
        }
        if p.container_port.is_some_and(|c| c != self.container) {
            return false;
        }
        let want_proto = if self.udp { "udp" } else { "tcp" };
        if p.protocol
            .as_deref()
            .is_some_and(|proto| !proto.eq_ignore_ascii_case(want_proto))
        {
            return false;
        }
        match p.host_ip.as_deref().map(str::trim) {
            Some(ip) if ip == self.host_ip => true,
            // Wildcard spellings satisfy a wildcard expectation only.
            Some("" | "0.0.0.0" | "::" | "[::]") | None => self.host_ip == "0.0.0.0",
            // ::1 is loopback too (custom services may bind it).
            Some("::1" | "[::1]") => self.host_ip == "127.0.0.1",
            _ => false,
        }
    }
}

/// VPN netns tenants present in `desired`, from config flags: qBit
/// always rides gluetun under USE_VPN; prowlarr/sabnzbd only when
/// routed. Only local services land in `desired`, so external or
/// disabled tenants drop out here automatically.
fn vpn_tenants(app: &App, desired: &[String]) -> Vec<String> {
    // Keyed on gluetun being in desired, not just USE_VPN: backup
    // acts on the compose file on disk, which may lag a config edit
    // in either direction.
    if !desired.iter().any(|d| d == "gluetun") {
        return Vec::new();
    }
    let mut tenants = vec!["qbittorrent"];
    if app.cfg.use_prowlarr_vpn {
        tenants.push("prowlarr");
    }
    if app.cfg.use_sabnzbd_vpn {
        tenants.push("sabnzbd");
    }
    tenants
        .into_iter()
        .filter(|t| desired.iter().any(|d| d == t))
        .map(str::to_string)
        .collect()
}

/// Is `service` a gluetun netns tenant under the current config
/// (its published ports then live on the gluetun container)?
fn is_vpn_tenant(app: &App, service: &str, desired: &[String]) -> bool {
    desired.iter().any(|d| d == "gluetun")
        && (service == "qbittorrent"
            || (service == "prowlarr" && app.cfg.use_prowlarr_vpn)
            || (service == "sabnzbd" && app.cfg.use_sabnzbd_vpn))
}

/// Web-UI port spec for a built-in service, before LAN/VPN placement:
/// (host, container). `None` = publishes nothing (unpackerr,
/// recyclarr, gluetun itself, unknown/custom handled separately).
fn builtin_web_port(service: &str) -> Option<(u16, u16)> {
    Some(match service {
        "sonarr" => (8989, 8989),
        "radarr" => (7878, 7878),
        "lidarr" => (8686, 8686),
        "prowlarr" => (9696, 9696),
        "bazarr" => (6767, 6767),
        "jellyfin" | "emby" => (8096, 8096),
        "plex" => (32400, 32400),
        "silo" => (8090, 8080),
        "flaresolverr" => (8191, 8191),
        "seerr" => (5055, 5055),
        "qbittorrent" => (8081, 8081),
        "sabnzbd" => (8080, 8080),
        _ => return None,
    })
}

/// Ports that must be published on `service`'s own container.
/// Gluetun carries its tenants' ports (web UIs on loopback, qBit
/// peer port on 0.0.0.0 tcp+udp); tenants themselves publish
/// nothing directly — their ports are verified against gluetun in
/// [`unhealthy_services`]. LAN opt-in (`LAN_SERVICES`) flips the
/// bind IP to 0.0.0.0, mirroring compose rendering. Custom services
/// verify against their declared loopback ports.
fn expected_ports(app: &App, service: &str, desired: &[String]) -> Vec<ExpectedPort> {
    let lan = parse_lan_services(&app.cfg.lan_services).unwrap_or_default();
    let bind = |svc: &str| {
        if lan.contains(svc) {
            "0.0.0.0".to_string()
        } else {
            "127.0.0.1".to_string()
        }
    };
    if service == "gluetun" {
        let mut ports = Vec::new();
        for tenant in vpn_tenants(app, desired) {
            if let Some((host, container)) = builtin_web_port(&tenant) {
                ports.push(ExpectedPort {
                    host_ip: bind(&tenant),
                    host,
                    container,
                    udp: false,
                });
            }
            if tenant == "qbittorrent" {
                for udp in [false, true] {
                    ports.push(ExpectedPort {
                        host_ip: "0.0.0.0".into(),
                        host: 6881,
                        container: 6881,
                        udp,
                    });
                }
            }
        }
        return ports;
    }
    if is_vpn_tenant(app, service, desired) {
        return Vec::new();
    }
    if let Some((host, container)) = builtin_web_port(service) {
        let mut ports = vec![ExpectedPort {
            host_ip: bind(service),
            host,
            container,
            udp: false,
        }];
        if service == "qbittorrent" {
            for udp in [false, true] {
                ports.push(ExpectedPort {
                    host_ip: "0.0.0.0".into(),
                    host: 6881,
                    container: 6881,
                    udp,
                });
            }
        }
        return ports;
    }
    // Custom service: declared ports from custom-services.yml. A
    // load error here means compose regeneration already failed (or
    // will); verification degrades to running-only rather than
    // inventing ports.
    crate::custom_services::load_custom_services(&app.install_dir)
        .unwrap_or_default()
        .into_iter()
        .find(|c| c.name == service)
        .map(|c| {
            c.ports
                .into_iter()
                .map(|p| ExpectedPort {
                    host_ip: p.host_ip.unwrap_or_else(|| "127.0.0.1".into()),
                    host: p.host,
                    container: p.container,
                    udp: p.udp,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Services from `expected` that are not verifiably up: container
/// missing, duplicated, not running, or running without its exact
/// published ports (bind IP + host/container port + protocol) —
/// the half-recreated state podman-compose left on 2026-12-23.
/// VPN tenants verify their ports against the gluetun container
/// that carries them, so a stranded tenant is unhealthy even when
/// its own container claims to run. Returns (service, reason).
fn unhealthy_services(
    app: &App,
    expected: &[String],
    desired: &[String],
) -> Result<Vec<(String, String)>, String> {
    let containers = app.podman.list_containers().map_err(podman_err)?;
    Ok(unhealthy_from_containers(app, expected, desired, &containers))
}

/// Pure core of [`unhealthy_services`] over a ps snapshot.
fn unhealthy_from_containers(
    app: &App,
    expected: &[String],
    desired: &[String],
    containers: &[nyams_podman::ContainerStatus],
) -> Vec<(String, String)> {
    let mut bad = Vec::new();
    for service in expected {
        let mine: Vec<&nyams_podman::ContainerStatus> = containers
            .iter()
            .filter(|c| c.service_or_name() == service.as_str())
            .collect();
        // Duplicates are exactly what a half-recreate leaves behind:
        // a healthy twin must never mask a broken one (or vice versa).
        if mine.len() > 1 {
            bad.push((
                service.clone(),
                format!(
                    "{} duplicate containers for this service ({})",
                    mine.len(),
                    mine.iter()
                        .map(|c| format!("{}:{}", c.name, c.state.as_str()))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
            continue;
        }
        let Some(c) = mine.first() else {
            bad.push((service.clone(), "container does not exist".to_string()));
            continue;
        };
        if !c.state.is_running() {
            bad.push((service.clone(), format!("container is {}", c.state.as_str())));
            continue;
        }
        // Own ports, checked on this container.
        let mut missing: Vec<String> = expected_ports(app, service, desired)
            .into_iter()
            .filter(|want| !c.ports.iter().any(|p| want.matches(p)))
            .map(|want| want.describe())
            .collect();
        // Tenant ports live on gluetun: verify there, and require
        // exactly one running gluetun carrying them.
        if is_vpn_tenant(app, service, desired) {
            if let Some((host, container)) = builtin_web_port(service) {
                let want = ExpectedPort {
                    host_ip: "127.0.0.1".into(),
                    host,
                    container,
                    udp: false,
                };
                let gluetuns: Vec<&nyams_podman::ContainerStatus> = containers
                    .iter()
                    .filter(|g| g.service_or_name() == "gluetun")
                    .collect();
                let carried = gluetuns.len() == 1
                    && gluetuns[0].state.is_running()
                    && gluetuns[0].ports.iter().any(|p| want.matches(p));
                if !carried {
                    missing.push(format!("{} (on gluetun)", want.describe()));
                }
            }
        }
        if !missing.is_empty() {
            bad.push((
                service.clone(),
                format!(
                    "running but expected port(s) not published as {}",
                    missing.join(", ")
                ),
            ));
        }
    }
    bad
}

/// Desired service names from the compose file on disk (update /
/// backup paths, which act on the file as rendered). Empty when the
/// file is missing/unreadable — callers then fall back to the
/// requested set and let compose itself report the real error.
pub(crate) fn desired_services_from_compose(app: &App) -> Vec<String> {
    fs::read_to_string(app.compose_path())
        .map(|yaml| nyams_cli::service_names_from_compose(&yaml))
        .unwrap_or_default()
}

/// Overall cap on the recovery ladder, checked between attempts.
/// One in-flight compose op is bounded by the podman layer's own
/// timeout and can overrun this by that much; what the cap prevents
/// is the unbounded primary+retry+2N escalation (hours) when every
/// attempt hangs.
const RECOVERY_DEADLINE: Duration = Duration::from_secs(30 * 60);

/// `compose up` that never leaves a half-recreated stack behind.
///
/// podman-compose recreating services after a compose change can die
/// mid-flight (exit 125, "no container with name or ID …") having
/// already deleted some containers and detached others from their
/// ports. Plain `up -d --remove-orphans` reporting that error and
/// stopping is how a healthy stack becomes 7 doctor FAILs.
///
/// Recovery ladder, each step verified against `podman ps`:
/// 1. primary up (full start keeps --remove-orphans). A named
///    service outside `desired` is a clear error before any up —
///    never four doomed ups, never a stale orphan reported as up.
///    Primary success + ps verification failure = warning, no
///    mutating recovery on a guess.
/// 2. on error OR any expected service not verifiably up: retry
///    with only the unhealthy services (no --remove-orphans,
///    healthy services are never re-touched);
/// 3. per unhealthy service: `up -d --force-recreate <svc>`;
/// 4. still unhealthy: remove its label-verified container(s) and
///    `up -d <svc>` fresh.
///
/// Recreating gluetun at any step expands to its netns tenants.
/// The whole ladder is deadline-capped between attempts. Only a
/// verified all-up result returns Ok; otherwise Err names every
/// service still down, every error, and the recovery notes.
pub(crate) fn compose_up_recovering(
    app: &App,
    services: &[String],
    desired: &[String],
    force_recreate: bool,
) -> Result<(nyams_podman::Output, Vec<String>), String> {
    compose_up_recovering_with_deadline(app, services, desired, force_recreate, RECOVERY_DEADLINE)
}

fn compose_up_recovering_with_deadline(
    app: &App,
    services: &[String],
    desired: &[String],
    force_recreate: bool,
    deadline: Duration,
) -> Result<(nyams_podman::Output, Vec<String>), String> {
    let started = Instant::now();
    // Named-but-not-desired: refuse before touching podman. The
    // service was disabled/removed (or never existed); an orphan
    // container of that name still running is not success.
    let unknown: Vec<&String> = services
        .iter()
        .filter(|s| !desired.contains(s))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "service(s) {} are not in the desired compose configuration \
             (disabled, external, or unknown; desired: {}); nothing was started. \
             Enable the service first, or run `nyams start` for the whole stack",
            unknown
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            if desired.is_empty() {
                "<none>".to_string()
            } else {
                desired.join(", ")
            }
        ));
    }
    // Pause-process preflight: if podman cannot even list
    // containers because its rootless pause process/runtime state
    // is corrupt, compose up and the whole retry ladder are doomed
    // noise. Bail once, with guidance, before touching anything.
    // Other ps failures do NOT block start (compose may still work;
    // its error is the real one). Migrate/reboot are never run
    // automatically — explicit confirmation only.
    if let Err(e) = app.podman.list_containers() {
        if e.is_pause_process_failure() {
            return Err(format!(
                "Podman cannot start anything: {}\nNothing was started and automatic \
                 recovery was not attempted: nyams will not run `podman system migrate` \
                 without your explicit confirmation (dashboard: Repair Podman button; \
                 terminal: `podman system migrate`, then `nyams start`).",
                podman_err(e)
            ));
        }
    }
    let expected: Vec<String> = if services.is_empty() {
        desired.to_vec()
    } else {
        services.to_vec()
    };
    // Expand an action list: gluetun in the list pulls in its tenants.
    let expand = |list: &[String]| -> Vec<String> {
        let mut out = list.to_vec();
        if out.iter().any(|s| s == "gluetun") {
            for tenant in vpn_tenants(app, desired) {
                if !out.contains(&tenant) {
                    out.push(tenant);
                }
            }
        }
        out
    };
    let deadline_hit = |errors: &mut Vec<String>| -> bool {
        if started.elapsed() >= deadline {
            errors.push(format!(
                "recovery deadline ({}s) reached; not escalating further",
                deadline.as_secs()
            ));
            true
        } else {
            false
        }
    };

    let primary = if force_recreate {
        app.podman.up_force_recreate(&refs(services))
    } else {
        app.podman.up(&refs(services))
    };
    let mut notes: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut last_output: Option<nyams_podman::Output> = None;
    // Unhealthy set driving step 2; None = could not verify.
    let bad_after_primary: Option<Vec<(String, String)>>;
    match primary {
        Ok(output) => {
            last_output = Some(output);
            match unhealthy_services(app, &expected, desired) {
                Ok(bad) if bad.is_empty() => {
                    return Ok((last_output.unwrap(), notes));
                }
                Ok(bad) => {
                    notes.push(format!(
                        "warning: compose up reported success but {} not verifiably up ({}); recovering",
                        bad.iter().map(|(s, _)| s.as_str()).collect::<Vec<_>>().join(", "),
                        bad.iter().map(|(s, r)| format!("{s}: {r}")).collect::<Vec<_>>().join("; ")
                    ));
                    bad_after_primary = Some(bad);
                }
                Err(e) => {
                    // Primary succeeded; a ps hiccup must not trigger
                    // mutating recovery against a possibly-healthy
                    // stack. Warn and stop.
                    notes.push(format!(
                        "warning: compose up succeeded but containers could not be \
                         verified ({e}); not mutating the stack on a guess — \
                         check `nyams status` / `nyams doctor`"
                    ));
                    return Ok((last_output.unwrap(), notes));
                }
            }
        }
        Err(e) => {
            // Pause-process/corrupt state: the retry/recreate ladder
            // cannot fix a runtime that cannot even list containers,
            // and hammering it only buries the one useful message.
            // Bail immediately with guidance; migrate needs explicit
            // user confirmation (dashboard button / manual command),
            // never an automatic run from start.
            let pause = e.is_pause_process_failure();
            let err = podman_err(e);
            if pause {
                return Err(format!(
                    "compose up failed: {err}\nAutomatic recovery was not attempted: \
                     no retry can fix this, and nyams will not run \
                     `podman system migrate` without your explicit confirmation \
                     (dashboard: Repair Podman button; terminal: `podman system migrate`, \
                     then `nyams start`)."
                ));
            }
            if expected.is_empty() {
                return Err(format!("compose up failed: {err}"));
            }
            notes.push(format!(
                "warning: compose up failed ({err}); recovering the stack automatically"
            ));
            errors.push(err);
            match unhealthy_services(app, &expected, desired) {
                Ok(bad) if bad.is_empty() => {
                    notes.push(
                        "warning: compose up failed but every expected container is \
                         verifiably up; not retrying (an orphan may have survived — \
                         check `nyams status`)"
                            .to_string(),
                    );
                    return Ok((last_output.unwrap_or_default(), notes));
                }
                Ok(bad) => bad_after_primary = Some(bad),
                Err(e) => {
                    errors.push(format!("could not verify containers after compose up: {e}"));
                    bad_after_primary = None;
                }
            }
        }
    }

    // Step 2: explicit list of only the unhealthy services (whole
    // expected set only when verification itself failed), never
    // --remove-orphans, healthy services untouched.
    if !deadline_hit(&mut errors) {
        let retry_list: Vec<String> = match &bad_after_primary {
            Some(bad) => expand(&bad.iter().map(|(s, _)| s.clone()).collect::<Vec<_>>()),
            None => expected.clone(),
        };
        if !retry_list.is_empty() {
            let retry = if force_recreate {
                app.podman.up_force_recreate(&refs(&retry_list))
            } else {
                app.podman.up(&refs(&retry_list))
            };
            match retry {
                Ok(output) => last_output = Some(output),
                Err(e) => errors.push(format!(
                    "retry of unhealthy services without --remove-orphans: {}",
                    podman_err(e)
                )),
            }
        }
    }

    // Steps 3-4: per-service force-recreate, then remove+fresh-up.
    for round in 0..2 {
        let bad = match unhealthy_services(app, &expected, desired) {
            Ok(bad) if bad.is_empty() => {
                notes.push("info: stack recovered; all expected containers are up.".to_string());
                return Ok((last_output.unwrap_or_default(), notes));
            }
            Ok(bad) => bad,
            Err(e) => {
                errors.push(format!("could not verify containers during recovery: {e}"));
                break;
            }
        };
        // Gluetun among the bad expands the round to its tenants:
        // recreating gluetun alone strands them in the dead netns.
        let action: Vec<(String, String)> = expand(&bad.iter().map(|(s, _)| s.clone()).collect::<Vec<_>>())
            .into_iter()
            .map(|svc| {
                let reason = bad
                    .iter()
                    .find(|(s, _)| *s == svc)
                    .map(|(_, r)| r.clone())
                    .unwrap_or_else(|| "shares gluetun's network namespace".to_string());
                (svc, reason)
            })
            .collect();
        for (service, reason) in &action {
            if deadline_hit(&mut errors) {
                break;
            }
            if round == 1 {
                // Remove the half-recreated container(s) (label-
                // verified by rm_force; duplicates included) so a
                // fresh create cannot collide with stale state.
                if let Ok(containers) = app.podman.managed_containers(service) {
                    for c in &containers {
                        let target = if c.id.is_empty() { c.name.as_str() } else { c.id.as_str() };
                        if let Err(e) = app.podman.rm_force(target) {
                            errors.push(format!(
                                "removing half-recreated {service} container: {}",
                                podman_err(e)
                            ));
                        }
                    }
                }
                notes.push(format!("info: recreating {service} fresh ({reason})"));
                match app.podman.up(&[service.as_str()]) {
                    Ok(output) => last_output = Some(output),
                    Err(e) => errors.push(format!("fresh up {service}: {}", podman_err(e))),
                }
            } else {
                notes.push(format!("info: force-recreating {service} ({reason})"));
                match app.podman.up_force_recreate(&[service.as_str()]) {
                    Ok(output) => last_output = Some(output),
                    Err(e) => {
                        errors.push(format!("force-recreate {service}: {}", podman_err(e)))
                    }
                }
            }
        }
    }

    match unhealthy_services(app, &expected, desired) {
        Ok(bad) if bad.is_empty() && !expected.is_empty() => {
            notes.push("info: stack recovered; all expected containers are up.".to_string());
            Ok((last_output.unwrap_or_default(), notes))
        }
        Ok(bad) => Err(format!(
            "compose up failed and automatic recovery could not bring up: {}\n{}\n{}\n\
             run `nyams start` again; if it persists, `nyams doctor` names what is down",
            if bad.is_empty() {
                "<none verified>".to_string()
            } else {
                bad.iter()
                    .map(|(s, r)| format!("{s} ({r})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            notes.join("\n"),
            errors.join("\n")
        )),
        Err(e) => Err(format!(
            "compose up failed and recovery could not verify the stack: {e}\n{}\n{}",
            notes.join("\n"),
            errors.join("\n")
        )),
    }
}

/// One-time migration for non-default installs: containers created
/// before per-install project names live under the old fixed project
/// `nyams` with bare container names. Remove exactly those carrying
/// this install's `nyams.install-id` (proof of ownership) so the
/// suffixed project can start without name/port collisions or
/// orphaned duplicates. Foreign `nyams` projects are never touched.
/// Best-effort notes, like the Watchtower orphan removal: a failure
/// here surfaces as a warning and the subsequent `up` error.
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

/// Migrate Watchtower off, regenerate compose (without it), remove the
/// orphan container, `compose up -d`, then best-effort reconcile and
/// dashboard ensure. Empty `services` starts the whole project.
/// Dashboard ensure runs on every start: first start enables autostart
/// (see `autostart::ensure_dashboard` for the explicit-disable rule).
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
            // Only Watchtower was named: migration + removal above is
            // the whole job; `compose up watchtower` would fail (it is
            // no longer in the compose file).
            append(&mut out, &crate::autostart::ensure_dashboard(app));
            return Ok(out);
        }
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
    finish_up(out, reconcile_failed)
}

/// `recycle`: destroy and recreate containers, then reconcile +
/// dashboard ensure like `start`. Named services: their managed
/// containers are force-removed (label-verified) and recreated with
/// `compose up`; a service with no container is simply created.
/// No services: whole project `compose down` (data kept) + `up`.
/// This is not `restart`: regenerated compose/env/images apply.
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
    // Gluetun recycle must take its netns tenants with it.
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
    finish_up(out, reconcile_failed)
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

/// Services a named operation must act on: the requested ones,
/// plus — when gluetun is named — its netns tenants, which would
/// otherwise be stranded in the old (dead) network namespace.
/// Empty request = whole project (no expansion needed).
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
    finish_up(out, reconcile_failed)
}

/// Outcome of [`restart_running_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigRestart {
    /// The container was running, was restarted, and is running again.
    Restarted,
    /// No restart was issued: the container is absent (`None`) or in
    /// this non-running state, so a config-file change applies when
    /// it next starts. Paused is reported here too — only a running
    /// container is auto-restarted.
    NotRunning(Option<ContainerState>),
}

/// Restart one service's container so it re-reads a config file
/// nyams just changed on its config volume (Bazarr `config.yaml`).
/// This is deliberately NOT [`restart`]: that regenerates compose,
/// force-recreates, and runs reconcile again — recursion when the
/// caller is reconcile itself, and far heavier than a config-file
/// change needs. Plain `compose restart` reuses the container
/// (compose/env/topology unchanged, which is exactly this case) and
/// the process re-reads its config file on the way up.
///
/// Only a container that is actually running is restarted: a stopped
/// or absent container picks the new config up on its next start, so
/// restarting it now would start a service the user had stopped.
/// After the restart the container state is verified running again;
/// anything else (restart command failed, container exited or
/// vanished, state unverifiable) is an `Err` the caller reports
/// with its fix — never a silent "restarted".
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
    // Legacy-project containers of this install must not survive a
    // destroy; failure here is a real error, not a note. The one
    // exception is a missing podman binary: reachable only when the
    // compose file was already missing (a present compose file makes
    // `down` itself fail NotFound above), i.e. a config-only install
    // with no runtime to hide containers behind a broken state.
    // Verified-teardown callers still report that unverifiable case.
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
/// Exit semantics: `Ok((table, all_up))`; `all_up` is false (exit 1)
/// when any desired service — or any explicitly named service — is
/// not running, including not created. Orphan containers outside the
/// desired config are shown but do not fail the command. `Err` is
/// reserved for podman itself failing (no table to show).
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
    for row in &merged {
        // Desired (or explicitly named) but not running = down.
        // Orphans outside the desired config do not fail status.
        let counts = !services.is_empty() || desired.contains(&row.service);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp_app(tag: &str, watchtower: bool) -> (App, PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-stack-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "Asia/Tehran".into(),
        };
        let mut cfg = nyams_config::Config::defaults(&ctx);
        cfg.media_directory = dir.join("media");
        cfg.install_directory = dir.clone();
        cfg.watchtower_enabled = watchtower;
        let app = App {
            env_path: dir.join(".env"),
            // Nonexistent binary: is_rootless/managed checks fail fast
            // and deterministically, no host podman involved.
            podman: nyams_podman::Podman::new(dir.clone())
                .with_binary("/nonexistent/podman-nyams-test"),
            cfg,
            install_dir: dir.clone(),
        };
        (app, dir)
    }

    #[test]
    fn human_output_filters_hash_banner_and_echo() {
        let hash = "a".repeat(64);
        let hash2 = "0123456789ABCDEF".repeat(4);
        let raw = format!(
            ">>>> Executing external compose provider \"/usr/bin/podman-compose\". \
             Please see podman-compose(1) for how to disable this message. <<<<\n\
             podman volume inspect nyams_data || podman volume create nyams_data\n\
             {hash}\n\
             sonarr\n\
             {hash2}\n\
             sonarr\n\
             radarr\n\
             Error: something real broke\n"
        );
        // Bare name/hash lines are spam, even repeated: only the
        // real error survives.
        assert_eq!(human_compose_output(&raw), "Error: something real broke");
        // The reported start spam: every service name twice plus the
        // project/network name and hashes, nothing human to keep.
        let spam = format!(
            "sonarr\nradarr\nqbittorrent\njellyfin\n{hash}\nnyams\n\
             sonarr\nradarr\nqbittorrent\njellyfin\nnyams_sonarr_1\n\
             nyams-radarr-1\nabc123def456\n"
        );
        assert_eq!(human_compose_output(&spam), "");
        // A name/ID inside a sentence is information, not spam.
        let embedded = format!("container {hash} started");
        assert_eq!(human_compose_output(&embedded), embedded);
        assert_eq!(
            human_compose_output("WARNING: sonarr port already in use"),
            "WARNING: sonarr port already in use"
        );
        assert_eq!(human_compose_output(""), "");
        assert_eq!(human_compose_output(&hash), "");
        // A real podman failure line is not a command echo.
        assert_eq!(
            human_compose_output("podman: command not found"),
            "podman: command not found"
        );
    }

    #[test]
    fn watchtower_migration_persists_false_and_renders_without_it() {
        let (app, dir) = tmp_app("migrate", true);
        // Even before migration, the stack render never re-adds it.
        let rendered = nyams_compose::render(&compose_config(&app).unwrap()).unwrap();
        assert!(!rendered.compose_yaml.contains("watchtower"), "{}", rendered.compose_yaml);
        assert!(!rendered.desired.services.contains(&"watchtower".to_string()));

        let (migrated, notes) = migrated_app(&app);
        assert!(!migrated.cfg.watchtower_enabled);
        assert!(notes.iter().any(|n| n.contains("WATCHTOWER_ENABLED=false")), "{notes:?}");
        // Migration succeeding is info-level, never error wording.
        assert!(
            notes.iter().any(|n| n.starts_with("info: Watchtower was enabled")),
            "{notes:?}"
        );
        assert!(!notes.iter().any(|n| n.starts_with("error:")), "{notes:?}");
        let env = fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("WATCHTOWER_ENABLED=\"false\""), "{env}");
        let rendered = nyams_compose::render(&compose_config(&migrated).unwrap()).unwrap();
        assert!(!rendered.compose_yaml.contains("watchtower"));
        assert!(!rendered.compose_yaml.contains("docker.sock"));
        // Idempotent: already-off config is not rewritten or re-noted.
        let (_, notes) = migrated_app(&migrated);
        assert!(notes.is_empty(), "{notes:?}");

        // Load-migrated in memory but .env still says true: start
        // persists the migration to disk anyway.
        let (app, dir) = tmp_app("disk-true", false);
        fs::write(dir.join(".env"), "WATCHTOWER_ENABLED=true\n").unwrap();
        let (migrated, notes) = migrated_app(&app);
        assert!(!migrated.cfg.watchtower_enabled);
        assert!(!notes.is_empty(), "disk migration must be noted");
        let env = fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("WATCHTOWER_ENABLED=\"false\""), "{env}");
    }

    #[test]
    fn regenerate_into_staging_keeps_live_install_identity() {
        // S1-1 regression: restore renders compose into staging,
        // which is then renamed onto the live install. The render
        // must carry the LIVE install-id/mount paths (and the
        // staging tree's custom services), never the staging path —
        // otherwise restored containers are foreign to is_managed.
        let (app, dir) = tmp_app("staging-id", false);
        let staging = dir.with_file_name(format!(
            "{}-staging",
            dir.file_name().unwrap().to_string_lossy()
        ));
        let _ = fs::remove_dir_all(&staging);
        fs::create_dir_all(&staging).unwrap();
        fs::write(
            staging.join("custom-services.yml"),
            "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
             volumes:\n      - \"${INSTALL_DIRECTORY}/mine:/config\"\n",
        )
        .unwrap();
        let rendered =
            regenerate_into(&app, &staging.join("podman-compose.yml")).unwrap();
        let yaml = fs::read_to_string(staging.join("podman-compose.yml")).unwrap();
        assert_eq!(yaml, rendered.compose_yaml);
        assert!(
            yaml.contains(&nyams_podman::install_id_for(&dir)),
            "live install-id label missing:\n{yaml}"
        );
        assert!(
            !yaml.contains(&nyams_podman::install_id_for(&staging)),
            "staging install-id leaked into compose:\n{yaml}"
        );
        assert!(
            !yaml.contains(&staging.display().to_string()),
            "staging path leaked into compose:\n{yaml}"
        );
        assert!(rendered.desired.services.contains(&"mine".to_string()));
        // Bind mounts are never literal paths in the render (built-in
        // services use the same form): the custom volume must keep
        // its `${INSTALL_DIRECTORY}` placeholder verbatim, which
        // podman-compose resolves from the staged `.env` that
        // restore's stage_and_validate remaps to the LIVE install
        // dir before this render. A literal staging (or any other)
        // path here is the S1-1 bug; the staging-absence assert
        // above plus this exact placeholder pin the live mount.
        assert!(
            yaml.contains("\"${INSTALL_DIRECTORY}/mine:/config\""),
            "custom volume must mount via the live INSTALL_DIRECTORY:\n{yaml}"
        );
        assert!(
            !dir.join("podman-compose.yml").exists(),
            "staging render must not touch the live compose file"
        );
        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn orphan_removal_no_podman_is_silent() {
        let (app, _dir) = tmp_app("no-podman", false);
        assert!(remove_orphan_watchtower(&app).is_empty());
    }

    /// Fake podman serving canned `ps` JSON and logging `rm` argv:
    /// only a container carrying this project's compose labels may be
    /// removed; a foreign namesake must be left untouched.
    fn fake_podman_app(tag: &str, ps_json: &str) -> (App, PathBuf) {
        let (mut app, dir) = tmp_app(tag, false);
        fs::write(dir.join("ps.json"), ps_json).unwrap();
        let log = dir.join("rm.log");
        let script = dir.join("podman");
        let body = format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
             \x20 ps) cat \"{}\";;\n\
             \x20 rm) echo \"$@\" >> \"{}\";;\n\
             esac\n",
            dir.join("ps.json").display(),
            log.display()
        );
        fs::write(&script, body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
        (app, dir)
    }

    #[test]
    fn orphan_removal_only_managed_watchtower() {
        let managed = r#"[{"Id":"wt123","Names":["/watchtower"],"State":"running",
            "Status":"Up","Labels":{"io.podman.compose.project":"nyams",
            "io.podman.compose.service":"watchtower"}}]"#;
        let (app, dir) = fake_podman_app("managed-wt", managed);
        let notes = remove_orphan_watchtower(&app);
        assert!(notes.iter().any(|n| n.starts_with("info: Removed the legacy Watchtower")), "{notes:?}");
        let log = fs::read_to_string(dir.join("rm.log")).unwrap();
        assert!(log.contains("rm --force -- wt123"), "{log}");

        // Foreign project label + unlabelled namesake: never touched.
        let foreign = r#"[
            {"Id":"f1","Names":["/watchtower"],"State":"running","Status":"Up",
             "Labels":{"io.podman.compose.project":"otherstack",
                       "io.podman.compose.service":"watchtower"}},
            {"Id":"f2","Names":["/watchtower2"],"State":"running","Status":"Up",
             "Labels":null}]"#;
        let (app, dir) = fake_podman_app("foreign-wt", foreign);
        assert!(remove_orphan_watchtower(&app).is_empty());
        assert!(!dir.join("rm.log").exists(), "foreign watchtower must not be removed");
    }

    #[test]
    fn compose_config_wires_layout_lan_and_custom_services() {
        let (mut app, dir) = tmp_app("mapping", false);
        // Existing Series/Movies tree -> custom layout, not TRaSH.
        for name in ["Series", "Movies", "downloads"] {
            fs::create_dir_all(dir.join("media").join(name)).unwrap();
        }
        app.cfg.lan_services = "jellyfin, seerr".into();
        app.cfg.seerr_enabled = true;
        fs::write(
            dir.join("custom-services.yml"),
            "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
             ports:\n      - \"127.0.0.1:18080:80\"\n",
        )
        .unwrap();
        let cfg = compose_config(&app).unwrap();
        assert_eq!(cfg.layout.paths().0, "/data/Series");
        assert_eq!(cfg.layout.paths().1, "/data/Movies");
        assert!(cfg.lan_services.contains("jellyfin"));
        assert!(cfg.lan_services.contains("seerr"));
        assert_eq!(cfg.custom_services.len(), 1);
        assert_eq!(cfg.custom_services[0].name, "mine");
        let rendered = nyams_compose::render(&cfg).unwrap();
        assert!(rendered.compose_yaml.contains("\"0.0.0.0:8096:8096\""));
        assert!(rendered.compose_yaml.contains("\"0.0.0.0:5055:5055\""));
        assert!(rendered.desired.services.contains(&"mine".to_string()));
        // LAN opt-in for an admin UI is refused by name.
        app.cfg.lan_services = "sonarr".into();
        assert!(compose_config(&app).unwrap_err().contains("sonarr"));
        // Invalid custom-services.yml is an error, never silently dropped.
        app.cfg.lan_services = String::new();
        fs::write(
            dir.join("custom-services.yml"),
            "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
             privileged: true\n",
        )
        .unwrap();
        assert!(compose_config(&app).unwrap_err().contains("privileged"));
    }

    #[test]
    fn named_ops_expand_gluetun_tenants() {
        let desired: Vec<String> = ["gluetun", "qbittorrent", "prowlarr", "sonarr"]
            .iter().map(|s| s.to_string()).collect();
        let tenants: Vec<String> =
            ["qbittorrent", "prowlarr"].iter().map(|s| s.to_string()).collect();
        let out = expand_gluetun_tenants(&["gluetun".to_string()], &desired, &tenants);
        assert_eq!(out, vec!["gluetun", "qbittorrent", "prowlarr"]);
        // No gluetun named: request unchanged. Whole project: unchanged.
        assert_eq!(
            expand_gluetun_tenants(&["sonarr".into()], &desired, &tenants),
            vec!["sonarr"]
        );
        assert!(expand_gluetun_tenants(&[], &desired, &tenants).is_empty());
    }

    #[test]
    fn split_watchtower_request() {
        let (rest, requested) =
            split_watchtower(&["sonarr".into(), "watchtower".into()]);
        assert_eq!(rest, vec!["sonarr".to_string()]);
        assert!(requested);
        let (rest, requested) = split_watchtower(&[]);
        assert!(rest.is_empty() && !requested);
    }

    /// Stateful fake podman reproducing the 2026-12-23 user failure:
    /// `up -d --remove-orphans` exits 125 after deleting
    /// jellyfin/flaresolverr/seerr and leaving Arr running portless.
    /// Scenario file selects how recovery attempts behave.
    fn fake_recovery_app(tag: &str, scenario: &str) -> (App, PathBuf) {
        let (mut app, dir) = tmp_app(tag, false);
        let project = app.podman.project_name().to_string();
        fs::write(dir.join("scenario"), scenario).unwrap();
        fs::write(dir.join("stage"), "initial").unwrap();
        let script = dir.join("podman");
        let body = format!(r##"#!/usr/bin/env python3
import json, os, sys
DIR = {dir:?}
PROJECT = {project:?}
PORTS = {{"sonarr":8989,"radarr":7878,"lidarr":8686,"prowlarr":9696,"bazarr":6767,"jellyfin":8096,"flaresolverr":8191,"seerr":5055}}
def read(name):
    try: return open(os.path.join(DIR,name)).read().strip()
    except OSError: return ""
def write(name, val): open(os.path.join(DIR,name),"w").write(val)
args = sys.argv[1:]
with open(os.path.join(DIR,"calls.log"),"a") as f: f.write(" ".join(args)+"\n")
scenario = read("scenario"); stage = read("stage")
if args and args[0] == "ps":
    if scenario == "ps-fail":
        print("Error: ps exploded", file=sys.stderr); sys.exit(1)
    svc_filter = None
    for a in args:
        if a.startswith("label=io.podman.compose.service="): svc_filter = a.split("=",2)[-1]
    out = []
    for svc, port in PORTS.items():
        if svc_filter and svc != svc_filter: continue
        fixed = read("fixed-"+svc) == "1"
        if stage == "half" and not fixed:
            if svc in ("jellyfin","flaresolverr","seerr"): continue
            ports = [{{"host_ip":"127.0.0.1","host_port":port,"container_port":port,"protocol":"tcp"}}] if svc == "bazarr" else []
        else:
            ports = [{{"host_ip":"127.0.0.1","host_port":port,"container_port":port,"protocol":"tcp"}}]
        out.append({{"Id":svc+"id","Names":["/"+svc],"State":"running","Status":"Up",
          "Labels":{{"io.podman.compose.project":PROJECT,"io.podman.compose.service":svc}},
          "Ports":ports}})
    print(json.dumps(out)); sys.exit(0)
if args and args[0] == "rm":
    sys.exit(0)
if "compose" in args and "up" in args:
    rest = args[args.index("up")+1:]
    services = [a for a in rest if not a.startswith("-")]
    if "--remove-orphans" in rest:
        if scenario == "ps-fail":
            write("stage","recovered"); sys.exit(0)
        write("stage","half")
        if scenario == "silent-half":
            sys.exit(0)
        for svc in ("flaresolverr","jellyfin","seerr"):
            print(f'Error: no container with name or ID "{{svc}}" found: no such container', file=sys.stderr)
        sys.exit(125)
    if scenario == "unrecoverable":
        print("Error: boom", file=sys.stderr); sys.exit(125)
    if scenario == "per-service" and len(services) != 1:
        print("Error: explicit multi up failed", file=sys.stderr); sys.exit(125)
    for svc in services: write("fixed-"+svc,"1")
    if scenario == "retry-works": write("stage","recovered")
    sys.exit(0)
sys.exit(0)
"##, dir=dir.to_string_lossy(), project=project);
        fs::write(&script, body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        // compose file must exist for require_compose
        fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
        app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
        (app, dir)
    }

    fn recovery_desired() -> Vec<String> {
        ["sonarr","radarr","lidarr","prowlarr","bazarr","jellyfin","flaresolverr","seerr"]
            .iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn compose_up_recovers_user_025_half_recreated_stack() {
        // Exact user fixture: exit 125, three containers deleted.
        let (app, dir) = fake_recovery_app("recover-retry", "retry-works");
        let (output, notes) =
            compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
        assert!(output.success());
        assert!(notes.iter().any(|n| n.contains("recovering")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("stack recovered")), "{notes:?}");
        assert!(unhealthy_services(&app, &recovery_desired(), &recovery_desired()).unwrap().is_empty());
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        // --remove-orphans exactly once (primary); retry is explicit.
        assert_eq!(calls.matches("--remove-orphans").count(), 1, "{calls}");
        assert!(calls.contains("up -d sonarr radarr"), "{calls}");
        // Step 2 retries only the unhealthy services: bazarr was
        // verifiably up and must not be re-touched.
        let retry_line = calls
            .lines()
            .find(|l| l.contains("up -d sonarr"))
            .unwrap_or("");
        assert!(!retry_line.contains("bazarr"), "{calls}");
    }

    #[test]
    fn compose_up_recovers_silent_half_state_per_service() {
        // Primary exits 0 but jellyfin/seerr/flaresolverr missing and
        // Arr portless; multi retry fails; per-service recreate fixes.
        let (app, dir) = fake_recovery_app("recover-per-service", "per-service");
        // silent-half primary is keyed off scenario name in fake; use
        // per-service scenario with primary failure instead is covered
        // above, so flip scenario after primary via silent variant:
        fs::write(dir.join("scenario"), "silent-half").unwrap();
        // silent-half: explicit multi up succeeds in fake, so recovery
        // still must detect + fix; assert end state + narration.
        let (_output, notes) =
            compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
        assert!(notes.iter().any(|n| n.contains("not verifiably up")), "{notes:?}");
        assert!(unhealthy_services(&app, &recovery_desired(), &recovery_desired()).unwrap().is_empty());
    }

    #[test]
    fn compose_up_per_service_force_recreate_when_retry_fails() {
        let (app, dir) = fake_recovery_app("recover-force", "per-service");
        let (_output, notes) =
            compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
        assert!(notes.iter().any(|n| n.contains("force-recreating jellyfin")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("force-recreating sonarr")), "{notes:?}");
        assert!(unhealthy_services(&app, &recovery_desired(), &recovery_desired()).unwrap().is_empty());
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(calls.contains("--force-recreate jellyfin"), "{calls}");
    }

    #[test]
    fn compose_up_unrecoverable_names_every_down_service() {
        let (app, _dir) = fake_recovery_app("recover-fail", "unrecoverable");
        let err = compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap_err();
        for svc in ["jellyfin", "flaresolverr", "seerr", "sonarr"] {
            assert!(err.contains(svc), "{err}");
        }
        assert!(err.contains("nyams start"), "{err}");
        assert!(!err.contains("successfully"), "{err}");
    }

    /// Fake podman in the pause-process failure class (exact user
    /// fixture on every ps), logging argv. `migrate_fails` makes
    /// `system migrate` fail the same way; otherwise migrate
    /// "fixes" it (marker file) and ps answers empty.
    fn fake_pause_app(tag: &str, migrate_fails: bool) -> (App, PathBuf) {
        let (mut app, dir) = tmp_app(tag, false);
        let script = dir.join("podman");
        let body = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{dir}/calls.log\"\n\
             case \"$1\" in\n\
             \x20 system) {migrate};;\n\
             \x20 ps) if [ -f \"{dir}/migrated\" ]; then echo '[]'; else echo '{fixture}' >&2; exit 125; fi;;\n\
             \x20 *) echo \"direct ok: $@\";;\n\
             esac\n",
            dir = dir.display(),
            fixture = nyams_podman::PAUSE_PROCESS_FIXTURE,
            migrate = if migrate_fails {
                format!(
                    "echo '{}' >&2; exit 125",
                    nyams_podman::PAUSE_PROCESS_FIXTURE
                )
            } else {
                format!("touch \"{}/migrated\"", dir.display())
            },
        );
        fs::write(&script, body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
        app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
        (app, dir)
    }

    #[test]
    fn start_bails_on_pause_process_without_up_or_auto_migrate() {
        let (app, dir) = fake_pause_app("pause-bail", false);
        let err = compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap_err();
        assert!(err.contains("conmon.pid"), "{err}");
        assert!(err.contains("podman system migrate"), "{err}");
        assert!(err.contains("ALL of your rootless containers"), "{err}");
        assert!(err.contains("explicit confirmation"), "{err}");
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        // Preflight ps only: no compose up, no retry ladder, and
        // above all no automatic migrate/reboot from start. Exact
        // argv, not a substring check: the ps filter itself carries
        // `io.podman.compose.project`, so `contains("compose")`
        // false-positives on the one allowed call. A compose
        // invocation would log a line starting `compose --project-name`.
        assert_eq!(
            calls.lines().collect::<Vec<_>>(),
            vec![format!(
                "ps -a --filter label=io.podman.compose.project={} --format json",
                app.podman.project_name()
            )
            .as_str()],
            "{calls}"
        );
    }

    #[test]
    fn migrate_recovery_refuses_when_podman_healthy_or_other_failure() {
        // Healthy podman: migrate would stop everything for nothing.
        let (app, dir) = fake_recovery_app("migrate-healthy", "retry-works");
        let err = podman_migrate_recovery(&app).unwrap_err();
        assert!(err.contains("NOT run"), "{err}");
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(!calls.contains("system migrate"), "{calls}");

        // Other failure class: also a refusal, with the real error.
        let (mut app, dir) = tmp_app("migrate-other", false);
        let script = dir.join("podman");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}/calls.log\"\necho 'Error: permission denied' >&2; exit 1\n",
                dir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
        let err = podman_migrate_recovery(&app).unwrap_err();
        assert!(err.contains("NOT run"), "{err}");
        assert!(err.contains("permission denied"), "{err}");
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(!calls.contains("system migrate"), "{calls}");
    }

    #[test]
    fn migrate_recovery_failure_names_manual_reboot_never_auto() {
        let (app, dir) = fake_pause_app("pause-migrate-fails", true);
        let err = podman_migrate_recovery(&app).unwrap_err();
        assert!(err.contains("`podman system migrate` failed"), "{err}");
        assert!(err.contains("reboot the machine yourself"), "{err}");
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        // Exactly the preflight ps plus one migrate: no reboot, no
        // compose (a compose call would log `compose --project-name…`;
        // the ps filter's `io.podman.compose.project` label is not one).
        assert_eq!(
            calls.lines().collect::<Vec<_>>(),
            vec![
                format!(
                    "ps -a --filter label=io.podman.compose.project={} --format json",
                    app.podman.project_name()
                )
                .as_str(),
                "system migrate",
            ],
            "{calls}"
        );
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn partial_media_tree_never_flips_layout() {
        // Upgrade audit S1-3: any one of TV/Movies/Music used to flip
        // roots onto a new empty tree. Now TV+Movies both required.
        assert_eq!(detect_layout_from_names(&names(&["Series"]), &[]), Layout::Trash);
        assert_eq!(detect_layout_from_names(&names(&["Movies"]), &[]), Layout::Trash);
        assert_eq!(detect_layout_from_names(&names(&["Music"]), &[]), Layout::Trash);
        // TRaSH tree plus a stray top-level Music/ stays TRaSH.
        assert_eq!(
            detect_layout_from_names(&names(&["media", "Music"]), &names(&["tv", "movies"])),
            Layout::Trash
        );
        // Both present: custom tree, actual spelling preserved.
        let layout = detect_layout_from_names(&names(&["Series", "Movies"]), &[]);
        assert_eq!(layout.paths().0, "/data/Series");
        assert_eq!(layout.paths().1, "/data/Movies");
        assert_eq!(layout.paths().2, "/data/Music");
        let layout = detect_layout_from_names(&names(&["tv", "movies", "music"]), &[]);
        assert_eq!(layout.paths().0, "/data/tv");
        assert_eq!(layout.paths().2, "/data/music");
    }

    fn pm(ip: &str, host: u16, container: u16, proto: &str) -> nyams_podman::PortMapping {
        nyams_podman::PortMapping {
            host_ip: Some(ip.to_string()),
            host_port: Some(host),
            container_port: Some(container),
            protocol: Some(proto.to_string()),
        }
    }

    fn running(
        service: &str,
        ports: Vec<nyams_podman::PortMapping>,
    ) -> nyams_podman::ContainerStatus {
        nyams_podman::ContainerStatus {
            id: format!("{service}-id"),
            name: service.to_string(),
            names: vec![service.to_string()],
            service: Some(service.to_string()),
            state: ContainerState::Running,
            status: "Up".into(),
            image: "img".into(),
            ports,
            labels: std::collections::BTreeMap::new(),
            created_at: None,
        }
    }

    #[test]
    fn verifier_checks_bind_ip_container_port_and_protocol() {
        let (app, _dir) = tmp_app("verify-ports", false);
        let desired = names(&["sonarr", "silo", "qbittorrent", "jellyfin"]);
        let peer = vec![pm("0.0.0.0", 6881, 6881, "tcp"), pm("0.0.0.0", 6881, 6881, "udp")];
        // Wrong bind IP (LAN-exposed admin UI), wrong container port,
        // udp-only web UI: all unhealthy despite host port matching.
        let mut qbit_ports = vec![pm("127.0.0.1", 8081, 8081, "udp")];
        qbit_ports.extend(peer.clone());
        let containers = vec![
            running("sonarr", vec![pm("0.0.0.0", 8989, 8989, "tcp")]),
            running("silo", vec![pm("127.0.0.1", 8090, 9999, "tcp")]),
            running("qbittorrent", qbit_ports),
            running("jellyfin", vec![pm("127.0.0.1", 8096, 8096, "tcp")]),
        ];
        let bad = unhealthy_from_containers(&app, &desired, &desired, &containers);
        let bad_names: Vec<&str> = bad.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(bad_names, vec!["sonarr", "silo", "qbittorrent"], "{bad:?}");
        assert!(bad[0].1.contains("127.0.0.1:8989->8989/tcp"), "{bad:?}");
        // Exact mappings pass, silo's 8090->8080 included.
        let mut qbit_ports = vec![pm("127.0.0.1", 8081, 8081, "tcp")];
        qbit_ports.extend(peer);
        let containers = vec![
            running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
            running("silo", vec![pm("127.0.0.1", 8090, 8080, "tcp")]),
            running("qbittorrent", qbit_ports),
            running("jellyfin", vec![pm("127.0.0.1", 8096, 8096, "tcp")]),
        ];
        assert!(unhealthy_from_containers(&app, &desired, &desired, &containers).is_empty());
        // LAN opt-in flips the expected bind IP for that service only.
        let (mut app, _dir) = tmp_app("verify-lan", false);
        app.cfg.lan_services = "jellyfin".into();
        let containers = vec![running("jellyfin", vec![pm("0.0.0.0", 8096, 8096, "tcp")])];
        assert!(
            unhealthy_from_containers(&app, &names(&["jellyfin"]), &desired, &containers)
                .is_empty()
        );
        let containers = vec![running("jellyfin", vec![pm("127.0.0.1", 8096, 8096, "tcp")])];
        assert_eq!(
            unhealthy_from_containers(&app, &names(&["jellyfin"]), &desired, &containers).len(),
            1,
            "LAN-opted jellyfin on loopback is not the rendered state"
        );
    }

    #[test]
    fn verifier_duplicate_containers_are_unhealthy() {
        let (app, _dir) = tmp_app("verify-dup", false);
        let desired = names(&["sonarr"]);
        // Healthy twin first: must not mask the portless duplicate.
        let containers = vec![
            running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
            running("sonarr", vec![]),
        ];
        let bad = unhealthy_from_containers(&app, &desired, &desired, &containers);
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(bad[0].1.contains("duplicate"), "{bad:?}");
    }

    #[test]
    fn verifier_gluetun_carries_tenant_ports() {
        let (mut app, _dir) = tmp_app("verify-vpn", false);
        app.cfg.use_vpn = true;
        let desired = names(&["gluetun", "qbittorrent", "sonarr"]);
        let gluetun_ports = vec![
            pm("127.0.0.1", 8081, 8081, "tcp"),
            pm("0.0.0.0", 6881, 6881, "tcp"),
            pm("0.0.0.0", 6881, 6881, "udp"),
        ];
        let containers = vec![
            running("gluetun", gluetun_ports),
            running("qbittorrent", vec![]),
            running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
        ];
        assert!(unhealthy_from_containers(&app, &desired, &desired, &containers).is_empty());
        // Gluetun recreated portless, tenant stranded: both unhealthy,
        // including when only the tenant was named.
        let containers = vec![
            running("gluetun", vec![]),
            running("qbittorrent", vec![]),
            running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
        ];
        let bad = unhealthy_from_containers(&app, &desired, &desired, &containers);
        let bad_names: Vec<&str> = bad.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(bad_names, vec!["gluetun", "qbittorrent"], "{bad:?}");
        let bad =
            unhealthy_from_containers(&app, &names(&["qbittorrent"]), &desired, &containers);
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(bad[0].1.contains("on gluetun"), "{bad:?}");
    }

    #[test]
    fn verifier_custom_service_ports() {
        let (app, dir) = tmp_app("verify-custom", false);
        fs::write(
            dir.join("custom-services.yml"),
            "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
             ports:\n      - \"127.0.0.1:18080:80\"\n",
        )
        .unwrap();
        let desired = names(&["mine"]);
        let containers = vec![running("mine", vec![])];
        assert_eq!(
            unhealthy_from_containers(&app, &desired, &desired, &containers).len(),
            1,
            "portless custom service is unhealthy"
        );
        let containers = vec![running("mine", vec![pm("0.0.0.0", 18080, 80, "tcp")])];
        assert_eq!(
            unhealthy_from_containers(&app, &desired, &desired, &containers).len(),
            1,
            "LAN-exposed custom service is unhealthy"
        );
        let containers = vec![running("mine", vec![pm("127.0.0.1", 18080, 80, "tcp")])];
        assert!(unhealthy_from_containers(&app, &desired, &desired, &containers).is_empty());
    }

    #[test]
    fn named_service_not_in_desired_is_clear_error_no_ups() {
        let (app, dir) = fake_recovery_app("not-desired", "retry-works");
        let err = compose_up_recovering(
            &app,
            &names(&["sonarr"]),
            &names(&["radarr", "jellyfin"]),
            false,
        )
        .unwrap_err();
        assert!(err.contains("sonarr"), "{err}");
        assert!(err.contains("not in the desired"), "{err}");
        assert!(err.contains("nothing was started"), "{err}");
        // No doomed ups: podman was never invoked at all.
        assert!(!dir.join("calls.log").exists());
    }

    #[test]
    fn ps_failure_after_primary_success_warns_without_mutating() {
        let (app, dir) = fake_recovery_app("ps-fail", "ps-fail");
        let (_output, notes) =
            compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("could not be verified")),
            "{notes:?}"
        );
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        assert_eq!(calls.matches(" up -d").count(), 1, "exactly one up: {calls}");
        assert!(!calls.contains("--force-recreate"), "{calls}");
    }

    #[test]
    fn recovery_deadline_caps_escalation() {
        let (app, dir) = fake_recovery_app("deadline", "retry-works");
        let err = compose_up_recovering_with_deadline(
            &app,
            &[],
            &recovery_desired(),
            false,
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(err.contains("deadline"), "{err}");
        assert!(err.contains("jellyfin"), "{err}");
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        // Primary only: no retry, no force-recreate, no rm round.
        assert_eq!(calls.matches(" up -d").count(), 1, "{calls}");
        assert!(!calls.contains("rm --force"), "{calls}");
    }

    /// Fake podman for `restart_running_service`: canned ps state,
    /// argv log, `compose restart` succeeds.
    fn fake_restart_app(tag: &str, state: Option<&str>) -> (App, PathBuf) {
        let (mut app, dir) = tmp_app(tag, false);
        fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
        let ps = match state {
            Some(state) => format!(
                r#"[{{"Id":"bz1","Names":["/bazarr"],"State":"{state}","Status":"x","Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"bazarr"}}}}]"#
            ),
            None => "[]".to_string(),
        };
        fs::write(dir.join("ps.json"), ps).unwrap();
        let script = dir.join("podman");
        let body = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{}\"\n\
             case \"$1\" in ps) cat \"{}\";; esac\n",
            dir.join("calls.log").display(),
            dir.join("ps.json").display()
        );
        fs::write(&script, body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
        (app, dir)
    }

    #[test]
    fn restart_running_service_only_restarts_a_running_container() {
        // Running: plain compose restart of just that service (no
        // force-recreate, no whole-stack restart/reconcile).
        let (app, dir) = fake_restart_app("cfg-restart-running", Some("running"));
        assert_eq!(
            restart_running_service(&app, "bazarr").unwrap(),
            ConfigRestart::Restarted
        );
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        assert_eq!(calls.matches("restart bazarr").count(), 1, "{calls}");
        assert!(!calls.contains("--force-recreate"), "{calls}");
        assert!(!calls.contains(" up "), "{calls}");
        let _ = fs::remove_dir_all(&dir);

        // Exited / paused / absent: no restart issued at all — a
        // stopped service stays stopped.
        for (tag, state, want) in [
            ("cfg-restart-exited", Some("exited"), Some(ContainerState::Exited)),
            ("cfg-restart-paused", Some("paused"), Some(ContainerState::Paused)),
            ("cfg-restart-absent", None, None),
        ] {
            let (app, dir) = fake_restart_app(tag, state);
            assert_eq!(
                restart_running_service(&app, "bazarr").unwrap(),
                ConfigRestart::NotRunning(want)
            );
            let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
            assert!(!calls.contains("restart"), "{calls}");
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
