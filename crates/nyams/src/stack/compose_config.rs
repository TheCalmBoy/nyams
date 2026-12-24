use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use nyams_compose::{Config as ComposeConfig, MediaService, Mode as ComposeMode, Rendered};
use nyams_config::Mode as CfgMode;

use super::enabled::enabled_set;
use super::layout::{detect_layout, install_id};
use super::primary::effective_lan_services;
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

/// Resolve `MEDIA_VAAPI` (auto/on/off) vs `/dev/dri`: `on` forces
/// (start fails if absent — explicit choice), `off` never, `auto`
/// only when present. Boolean spellings honoured; unrecognised is
/// off — config load/doctor reject it, compose must not guess a
/// device into existence.
pub(crate) fn vaapi_passthrough(mode: &str, dri_exists: bool) -> bool {
    match mode.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => true,
        "auto" => dri_exists,
        _ => false,
    }
}

/// `group_add` from `/etc/group`: numeric render/video GIDs (names
/// need not resolve in container/rootless Podman). Missing or
/// malformed GID (NSS/SSSD groups) falls back to the name rather
/// than dropping the group the render node needs. Deduped.
pub(crate) fn vaapi_group_add(group_file: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in ["render", "video"] {
        let gid = group_file.lines().find_map(|line| {
            let mut fields = line.split(':');
            if fields.next()? != name {
                return None;
            }
            let _passwd = fields.next()?;
            fields.next()?.trim().parse::<u32>().ok()
        });
        let entry = gid.map_or_else(|| name.to_string(), |gid| gid.to_string());
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    out
}

/// Resolve VAAPI vs `/dev/dri` (existence, matching doctor's probe
/// so `auto` never disagrees) + numeric GIDs. Compose render stays
/// pure and never stats the host.
fn host_vaapi_wiring(cfg: &nyams_config::Config) -> (bool, Vec<String>) {
    let passthrough =
        vaapi_passthrough(&cfg.media_vaapi, std::path::Path::new("/dev/dri").exists());
    let groups = if passthrough {
        vaapi_group_add(&fs::read_to_string("/etc/group").unwrap_or_default())
    } else {
        vec!["render".into(), "video".into()]
    };
    (passthrough, groups)
}

/// LAN-publishable via `LAN_SERVICES`. Media/Seerr LAN by default
/// (empty value; loopback-only Jellyfin was the 0.2.9 bug);
/// `none` is explicit loopback-only, preserved across saves. Arr/
/// Prowlarr/qBit admin UIs loopback unless named (plaintext HTTP).
pub const LAN_OPT_IN_SERVICES: &[&str] = &[
    "jellyfin", "ferrofin", "emby", "plex", "silo", "seerr", "sonarr", "radarr", "lidarr",
    "bazarr", "prowlarr", "qbittorrent", "sabnzbd", "flaresolverr",
];
pub const LAN_DEFAULT_SERVICES: &[&str] = &["jellyfin", "ferrofin", "emby", "plex", "silo", "seerr"];
pub const LAN_ADMIN_SERVICES: &[&str] = &[
    "sonarr", "radarr", "lidarr", "bazarr", "prowlarr", "qbittorrent", "sabnzbd",
    "flaresolverr",
];

pub fn parse_lan_services(raw: &str) -> Result<BTreeSet<String>, String> {
    let names: Vec<String> = raw
        .split(',')
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        return Ok(LAN_DEFAULT_SERVICES.iter().map(|s| s.to_string()).collect());
    }
    if names == ["none"] {
        return Ok(BTreeSet::new());
    }
    let mut out = BTreeSet::new();
    for name in names {
        if name == "none" {
            return Err(
                "LAN_SERVICES=none (loopback-only) cannot be combined with service names"
                    .into(),
            );
        }
        if !LAN_OPT_IN_SERVICES.contains(&name.as_str()) {
            return Err(format!(
                "LAN_SERVICES entry {name:?} is not a known service; allowed: {}, or none",
                LAN_OPT_IN_SERVICES.join(", ")
            ));
        }
        out.insert(name);
    }
    Ok(out)
}

/// THE shared config->compose mapping (stack, doctor --fix,
/// reconcile) so layout/LAN/custom/VPN rules cannot drift.
/// Invalid `custom-services.yml` is an error, never dropped.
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

/// As [`compose_config_for`], custom services read from
/// `custom_services_dir` (restore staging) while identity/paths
/// still name the LIVE install dir staging will be renamed onto.
/// Rendering as staging stamped containers with staging install-id/
/// mounts: foreign to `is_managed`, invisible to status/ops.
pub(crate) fn compose_config_from(
    app: &App,
    cfg: &nyams_config::Config,
    custom_services_dir: &std::path::Path,
) -> Result<ComposeConfig, String> {
    let set = enabled_set(cfg)?;
    let local_media = set.local_media_servers(cfg);
    // Concurrent media render as a set, primary named, persisted
    // ports (incl. disabled reservations) pass through so allocator
    // never moves a port. External/dormant primary is not rendered:
    // first local server takes allocator-primary role; Seerr/Bazarr
    // primary remains `set.primary_media`.
    let media_services: Vec<MediaService> = local_media
        .iter()
        .filter_map(|name| MediaService::from_name(name))
        .collect();
    let primary_media_service = set
        .primary_media
        .as_deref()
        .and_then(MediaService::from_name)
        .filter(|p| media_services.contains(p))
        .or_else(|| media_services.first().copied());
    let media_service = primary_media_service.unwrap_or(MediaService::None);
    let media_server_ports: std::collections::BTreeMap<MediaService, u16> =
        nyams_config::MediaServer::ALL
            .iter()
            .filter_map(|server| {
                cfg.explicit_media_port(*server).and_then(|port| {
                    MediaService::from_name(server.as_str()).map(|svc| (svc, port))
                })
            })
            .collect();
    let vpn_has_credentials = match cfg.vpn_type.as_str() {
        "wireguard" => !cfg.wireguard_private_key.trim().is_empty(),
        _ => !cfg.vpn_user.trim().is_empty() && !cfg.vpn_password.trim().is_empty(),
    };
    let external_qbit_save_path =
        if set.contains("qbittorrent") && cfg.qbittorrent_mode == CfgMode::External {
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
    let (vaapi_passthrough, vaapi_group_add) = host_vaapi_wiring(cfg);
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
        media_services: Some(media_services),
        primary_media_service,
        media_server_ports,
        sonarr: mode(set.contains("sonarr"), cfg.sonarr_mode),
        radarr: mode(set.contains("radarr"), cfg.radarr_mode),
        lidarr: mode(set.contains("lidarr"), cfg.lidarr_mode),
        bazarr: mode(set.contains("bazarr"), cfg.bazarr_mode),
        prowlarr: mode(set.contains("prowlarr"), cfg.prowlarr_mode),
        qbittorrent: mode(set.contains("qbittorrent"), cfg.qbittorrent_mode),
        sabnzbd: mode(set.contains("sabnzbd"), cfg.sabnzbd_mode),
        flaresolverr: mode(set.contains("flaresolverr"), cfg.flaresolverr_mode),
        seerr: set.contains("seerr"),
        holyarrs: set.contains("holyarrs"),
        unarr: set.contains("unarr"),
        scryer: set.contains("scryer"),
        holyarrs_port: cfg.holyarrs_host_port(),
        scryer_port: cfg.scryer_host_port(),
        holyarrs_metadata_mode: cfg.holyarrs_metadata_mode.clone(),
        holyarrs_allow_fakeip: cfg.holyarrs_allow_fakeip,
        holyarrs_tmdb_token_set: !cfg.holyarrs_tmdb_token.trim().is_empty(),
        unpackerr: set.contains("unpackerr"),
        recyclarr: set.contains("recyclarr"),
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
        lan_services: effective_lan_services(cfg, &set)?,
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
        vaapi_passthrough,
        vaapi_group_add,
        service_proxies: nyams_config::resolve_service_proxies(&cfg.proxies, &cfg.service_proxies)?
            .into_iter().map(|(svc, proxy)| (svc, proxy.container_url())).collect(),
    })
}

/// Render the compose file and atomically write it (0644) only when the
/// content changed. On a render/validation error nothing is written.
pub fn regenerate(app: &App) -> Result<Rendered, String> {
    regenerate_into(app, &app.compose_path())
}

/// As [`regenerate`] to explicit path; identity still from
/// `app.install_dir` (see [`compose_config_from`], restore staging).
pub(crate) fn regenerate_into(
    app: &App,
    path: &std::path::Path,
) -> Result<Rendered, String> {
    let _compose_guard = super::compose_mutation_guard();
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
            .mode(if app.cfg.proxies.trim().is_empty() { 0o644 } else { 0o600 })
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
        tmp_file.set_permissions(fs::Permissions::from_mode(if app.cfg.proxies.trim().is_empty() { 0o644 } else { 0o600 }))?;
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

/// Filter podman-compose chatter to human lines. Dropped: bare
/// name/ID/hash lines (one per container/service/network, often
/// twice), external-provider banner, command-echo lines. Kept
/// verbatim: warnings, errors, sentences mentioning a name/ID;
/// consecutive duplicates collapsed.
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

#[cfg(test)]
mod tests;
