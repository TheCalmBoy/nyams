//! Config-only backup policy, shared by backup creation and doctor.
//!
//! A nyams backup is service configuration: databases, settings files
//! and secrets. It is not a media/metadata archive. Artwork, extracted
//! metadata, trickplay, caches, logs and transcode scratch are all
//! re-downloadable or re-generatable on restore, and including them
//! made real backups ~2 GiB. Directory names below are matched
//! case-insensitively at any depth under `config/` (never in a media
//! tree, where sidecars are the point of an explicit `--media` backup).

/// Directory names excluded from config-only backups at any depth.
pub const BACKUP_EXCLUDE_DIR_NAMES: &[&str] = &[
    // Re-downloadable artwork / metadata stores.
    "metadata",
    "images",
    "image",
    "mediacover",
    "artwork",
    "posters",
    "poster",
    "covers",
    "cover",
    "thumbnails",
    "thumbnail",
    "thumbs",
    "trickplay",
    "trickplays",
    "sidecar-archive",
    "attachments",
    "chapters",
    "geodb",
    "subtitles",
    // Plex bundle store (posters/preview thumbs) under config/plex.
    "media",
    "updates",
    "codecs",
    "drivers",
    // Silo cache/search indexes. Its Postgres/Redis/Meilisearch data
    // dirs are excluded service-scoped in `backup_excluded_config_path`
    // (a `postgres/` dir under another service may be its real DB).
    "redis",
    "meilisearch",
    // Scratch / transient state.
    "cache",
    "caches",
    "logs",
    "log",
    "transcodes",
    "transcode",
    "transcoding-temp",
    "crash reports",
    "crashreports",
    "diagnostics",
    "sentry",
    "updatelogs",
    ".cache",
    "__pycache__",
    "crashpad",
    "gpucache",
    "code cache",
    "shadercache",
    "incomplete",
    // Services' own rotating backups: the live DB beside them is kept,
    // archiving every historical copy multiplies size for nothing.
    "backups",
    "backup",
];

/// File suffixes excluded under `config/` only: artwork, logs, plugin
/// binaries (re-downloaded; their configuration files are kept) and
/// extracted subtitle/metadata sidecars. Databases, settings and
/// secrets never carry these suffixes.
pub const BACKUP_EXCLUDE_CONFIG_SUFFIXES: &[&str] = &[
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".ico", ".bif",
    ".avif", ".log", ".dll", ".exe", ".so", ".dylib", ".pdb", ".bundle", ".nfo", ".mmdb",
    ".pyc", ".wasm", ".cwasm", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    // Redis persistence snapshots (Silo's embedded Redis): cache state,
    // regenerable, never configuration.
    ".rdb", ".aof",
    ".log.gz", ".restore", ".pid", ".srt", ".ass", ".ssa", ".vtt",
];

/// Frontend/code asset suffixes excluded only under a `plugins/` (or
/// Plex `Plug-ins/`) directory: a plugin's shipped web UI (Moonbase's
/// frontend was ~193 MiB of a real 0.3.5 backup) is re-downloaded with
/// the plugin, while plugin *configuration* (`configurations/*.xml`,
/// `*.json`, `*.db` beside them) is kept. Scoped to plugins because
/// the same suffixes elsewhere could be a custom service's own files.
pub const BACKUP_EXCLUDE_PLUGIN_SUFFIXES: &[&str] = &[
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".scss", ".less",
    ".html", ".htm", ".svg", ".map", ".webmanifest",
];

/// Directory names that hold a plugin's shipped frontend bundle when
/// they appear under `plugins/`; excluded whole (extensionless assets
/// inside would slip past the suffix list).
const BACKUP_EXCLUDE_PLUGIN_ASSET_DIRS: &[&str] =
    &["wwwroot", "webroot", "frontend", "dist", "assets", "static"];

/// Silo's embedded database/search data directories, excluded whole
/// under `config/silo/` at any depth: the all-in-one image keeps
/// Postgres/Redis/Meilisearch data beside its config files in the
/// single `/config` volume, and the Postgres tree alone was
/// 141 MiB / 3511 files of a real backup. Silo config files outside
/// these dirs are kept. Scoped to silo: another service's `postgres/`
/// may be a database config-only backups deliberately keep.
const SILO_EXCLUDED_DATA_DIRS: &[&str] = &[
    "postgres", "postgresql", "pgdata", "redis", "meilisearch", "meili", "valkey",
];

/// True when a directory with this name is excluded from config-only
/// backups. `name` is a single path component, any case.
pub fn backup_excluded_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    BACKUP_EXCLUDE_DIR_NAMES.contains(&lower.as_str())
}

/// True when a file under `config/` with this name is excluded.
pub fn backup_excluded_config_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    BACKUP_EXCLUDE_CONFIG_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
        // Dated/snapshot DB copies (Plex `*.db-2026-...`, Ferrofin
        // `*.db.pre-*`): the live DB beside them is kept.
        || matches!(
            lower.as_str(),
            // Servarr Events log DB, Seerr migration leftover,
            // gluetun regenerable server list + stale port state.
            "logs.db" | "logs.db-wal" | "logs.db-shm" | "logs.db-journal" | "settings.old.json"
                | "servers.json" | "forwarded_port"
        )
        || lower.contains(".db.pre-")
        || lower.contains(".db-20")
        // Versioned native libraries (`libfoo.so.1.2`) shipped by plugins.
        || lower.contains(".so.")
}

/// Path-aware config-only exclusion for one install-relative path
/// (`config/<service>/...`); `is_dir` says whether the last component
/// is a directory. This is the single enforcement point shared by
/// backup creation, classification, pre-update snapshots and doctor:
/// excluded dir names at any depth, service-scoped bloat dirs, Silo's
/// embedded DB/search data dirs, plugin binaries/frontend assets
/// (keeping plugin configurations), Plex `.bundle` plugin packages,
/// and excluded file suffixes. Paths outside `config/` are not this
/// function's business and return `false`.
pub fn backup_excluded_config_path(rel: &str, is_dir: bool) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.first().copied() != Some("config") {
        return false;
    }
    // FlareSolverr is stateless; nothing legitimate persists.
    if parts.get(1) == Some(&"flaresolverr") {
        return true;
    }
    // Directory components: every component of a dir, all but the last
    // of a file. `config` and the service name are never policy words.
    let dir_parts: &[&str] = if is_dir {
        &parts[..]
    } else {
        &parts[..parts.len().saturating_sub(1)]
    };
    let sub_dirs: &[&str] = if dir_parts.len() > 2 { &dir_parts[2..] } else { &[] };
    // Service-scoped bloat dirs (generic names, only bloat there).
    if let (Some(svc), Some(dir)) = (parts.get(1), parts.get(2)) {
        let scoped = matches!(
            (*svc, dir.to_ascii_lowercase().as_str()),
            ("recyclarr", "resources")
                | ("bazarr", "restore")
                | ("gluetun", "servers")
                | ("sabnzbd", "downloads")
        );
        if scoped {
            return true;
        }
    }
    // Silo embedded Postgres/Redis/Meilisearch data, at any depth.
    if parts.get(1) == Some(&"silo")
        && sub_dirs
            .iter()
            .any(|p| SILO_EXCLUDED_DATA_DIRS.contains(&p.to_ascii_lowercase().as_str()))
    {
        return true;
    }
    if sub_dirs.iter().any(|p| backup_excluded_dir(p)) {
        return true;
    }
    // Plex plugin packages are directories (`Plug-ins/Foo.bundle/...`):
    // code/resources inside are re-downloadable, unlike the plugin
    // data/preferences under `Plug-in Support/`, which are kept.
    if sub_dirs
        .iter()
        .any(|p| p.to_ascii_lowercase().ends_with(".bundle"))
    {
        return true;
    }
    // Plugin scope: first `plugins`/`plug-ins` component, unless what
    // follows is the configurations subtree (plugin config, kept).
    let plugin_at = sub_dirs.iter().position(|p| {
        matches!(p.to_ascii_lowercase().as_str(), "plugins" | "plug-ins" | "plugin")
    });
    let in_plugin_assets = match plugin_at {
        Some(i) => !matches!(
            sub_dirs.get(i + 1).map(|p| p.to_ascii_lowercase()).as_deref(),
            Some("configurations" | "configuration" | "config")
        ),
        None => false,
    };
    if in_plugin_assets {
        let i = plugin_at.unwrap();
        if sub_dirs[i + 1..]
            .iter()
            .any(|p| BACKUP_EXCLUDE_PLUGIN_ASSET_DIRS.contains(&p.to_ascii_lowercase().as_str()))
        {
            return true;
        }
        if !is_dir {
            if let Some(name) = parts.last() {
                let lower = name.to_ascii_lowercase();
                if BACKUP_EXCLUDE_PLUGIN_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
                    return true;
                }
            }
        }
    }
    !is_dir
        && parts
            .last()
            .is_some_and(|name| backup_excluded_config_file(name))
}

/// Latest-archive size above which doctor warns the backup is not
/// config-only. Real config+DB sets are tens of MiB; even a large
/// library's databases stay well under this. The 2 GiB archive that
/// prompted this policy was metadata/images.
pub const BACKUP_SIZE_WARN_BYTES: u64 = 512 * 1024 * 1024;

// NOTE: the items below are public policy API for the backup/doctor
// crates; they need one re-export line in `config/src/lib.rs`
// (`pub use backup_policy::{...}`) to be reachable, hence the
// targeted dead_code allowances until that lands.
/// Hard size guard for a config-only (no `--media`) backup, enforced
/// fail-closed at preflight/create: above this, something that is not
/// configuration leaked into `config/` (downloads, metadata, images)
/// and the backup is refused with the largest service named, instead
/// of silently producing a multi-GiB "config" archive. Same bound as
/// the doctor warning so warn/refuse can never disagree. The one
/// escape hatch is explicit: `NYAMS_BACKUP_ALLOW_LARGE=1`.
#[allow(dead_code)]
pub const BACKUP_CONFIG_ONLY_MAX_BYTES: u64 = BACKUP_SIZE_WARN_BYTES;

/// Env var that lifts [`BACKUP_CONFIG_ONLY_MAX_BYTES`] for one run.
/// Checked by the backup crate; named here so docs/errors agree.
#[allow(dead_code)]
pub const BACKUP_ALLOW_LARGE_ENV: &str = "NYAMS_BACKUP_ALLOW_LARGE";

/// Whether a config-only backup of `total_bytes` may proceed.
/// `includes_media` backups are exempt (media is the point there);
/// the guard only polices the config tree. Pure so the boundary is
/// unit-testable without touching the environment.
#[allow(dead_code)]
pub fn config_only_size_allowed(total_bytes: u64, includes_media: bool, allow_large: bool) -> bool {
    includes_media || allow_large || total_bytes <= BACKUP_CONFIG_ONLY_MAX_BYTES
}

/// Backup class of one path/service area (SparkBox-style matrix):
/// always in the archive, only when the user opts in (`--media`), or
/// never (re-downloadable / regenerable / scratch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum BackupClass {
    Included,
    OptIn,
    Never,
}

/// One row of the documented included/opt-in/never matrix. Tokens are
/// short, comma-free labels safe to embed in the backup manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct ServiceBackupMatrix {
    pub service: &'static str,
    pub included: &'static [&'static str],
    pub opt_in: &'static [&'static str],
    pub never: &'static [&'static str],
}

/// Never-backed-up areas shared by every service with a config dir.
/// Each token names a class the exclusion lists above enforce.
#[allow(dead_code)]
pub const MATRIX_NEVER_COMMON: &[&str] = &[
    "metadata", "images", "trickplay", "cache", "logs", "transcode",
    "own-backups", "plugin-binaries", "plugin-frontend", "subtitle-sidecars",
];

/// Opt-in area shared by every service: the media tree itself, only
/// with `nyams backup --media` (sidecars inside it are kept then).
#[allow(dead_code)]
pub const MATRIX_OPT_IN_COMMON: &[&str] = &["media-tree(--media)"];

#[allow(dead_code)]
const MATRIX_INCLUDED_ARR: &[&str] = &["database", "config.xml", "settings", "secrets"];
#[allow(dead_code)]
const MATRIX_INCLUDED_MEDIA_SERVER: &[&str] =
    &["database", "settings", "users", "playlists", "plugin-config", "secrets"];

/// The matrix, one row per catalog service plus `nyams` itself.
/// `flaresolverr` is stateless (nothing persists, so nothing is
/// backed up) and `watchtower` is removed/never a backup subject.
/// The backup crate stamps the rows for the services actually present
/// into each archive's manifest; a service missing from this table
/// gets the generic row from [`backup_matrix_for`].
#[allow(dead_code)]
pub const SERVICE_BACKUP_MATRIX: &[ServiceBackupMatrix] = &[
    ServiceBackupMatrix { service: "nyams", included: &[".env", "compose", "custom-services", "settings"], opt_in: MATRIX_OPT_IN_COMMON, never: &["backups", "tmp", "lock", "transcode"] },
    ServiceBackupMatrix { service: "jellyfin", included: MATRIX_INCLUDED_MEDIA_SERVER, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "ferrofin", included: MATRIX_INCLUDED_MEDIA_SERVER, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "emby", included: MATRIX_INCLUDED_MEDIA_SERVER, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "plex", included: &["database", "settings", "users", "playlists", "secrets"], opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    // Silo's embedded Postgres/Redis/Meilisearch data dirs are never
    // backed up (config files beside them are); its users/library
    // live in that Postgres tree, so they are not "included" either.
    ServiceBackupMatrix { service: "silo", included: &["settings", "config-files", "secrets"], opt_in: MATRIX_OPT_IN_COMMON, never: &["metadata", "images", "trickplay", "cache", "logs", "transcode", "own-backups", "plugin-binaries", "plugin-frontend", "subtitle-sidecars", "postgres-data", "redis-data", "meilisearch-data"] },
    ServiceBackupMatrix { service: "sonarr", included: MATRIX_INCLUDED_ARR, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "radarr", included: MATRIX_INCLUDED_ARR, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "lidarr", included: MATRIX_INCLUDED_ARR, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "prowlarr", included: MATRIX_INCLUDED_ARR, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "holyarrs", included: MATRIX_INCLUDED_ARR, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "unarr", included: MATRIX_INCLUDED_ARR, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "scryer", included: MATRIX_INCLUDED_ARR, opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "bazarr", included: &["database", "config.yaml", "settings", "secrets"], opt_in: MATRIX_OPT_IN_COMMON, never: &["metadata", "images", "cache", "logs", "restore-staging", "subtitle-sidecars"] },
    ServiceBackupMatrix { service: "seerr", included: &["database", "settings.json", "secrets"], opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
    ServiceBackupMatrix { service: "qbittorrent", included: &["config", "session-state", "categories", "secrets"], opt_in: &["media-tree(--media)", "incomplete-downloads"], never: &["cache", "logs", "own-backups"] },
    ServiceBackupMatrix { service: "sabnzbd", included: &["sabnzbd.ini", "settings", "secrets"], opt_in: MATRIX_OPT_IN_COMMON, never: &["cache", "logs", "downloads", "incomplete"] },
    ServiceBackupMatrix { service: "gluetun", included: &["settings", "secrets"], opt_in: &[], never: &["server-list", "forwarded-port", "cache", "logs"] },
    ServiceBackupMatrix { service: "recyclarr", included: &["config", "settings", "secrets"], opt_in: &[], never: &["resources", "cache", "logs"] },
    ServiceBackupMatrix { service: "unpackerr", included: &["config", "secrets"], opt_in: &[], never: &["cache", "logs"] },
    ServiceBackupMatrix { service: "flaresolverr", included: &[], opt_in: &[], never: &["everything(stateless)"] },
    ServiceBackupMatrix { service: "watchtower", included: &[], opt_in: &[], never: &["everything(removed)"] },
];

/// Matrix row for `service`; unknown/custom services get the generic
/// config-only row (database/settings/secrets in, bloat never).
#[allow(dead_code)]
pub fn backup_matrix_for(service: &str) -> ServiceBackupMatrix {
    SERVICE_BACKUP_MATRIX
        .iter()
        .find(|row| row.service == service)
        .copied()
        .unwrap_or(ServiceBackupMatrix {
            service: "custom",
            included: &["database", "settings", "secrets"],
            opt_in: MATRIX_OPT_IN_COMMON,
            never: MATRIX_NEVER_COMMON,
        })
}

/// Classify one install-relative path for the matrix/reporting.
/// Mirrors the exclusion enforcement in the backup crate: `media/`
/// is opt-in, excluded dirs/files under `config/` are never, the
/// rest of `config/` and nyams' own files are included.
#[allow(dead_code)]
pub fn classify_backup_path(rel: &str) -> BackupClass {
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.first().copied() {
        Some("media") => return BackupClass::OptIn,
        Some("backups" | "tmp_backup" | "transcode" | "transcoding-temp" | "cache" | "logs") => {
            return BackupClass::Never;
        }
        Some("config") if parts.get(1) == Some(&"flaresolverr") => return BackupClass::Never,
        Some("config") => {}
        _ => return BackupClass::Included,
    }
    if backup_excluded_config_path(rel, false) {
        return BackupClass::Never;
    }
    BackupClass::Included
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_matches_case_insensitively_and_keeps_config() {
        for dir in ["metadata", "MediaCover", "TRICKPLAY", "Logs", "sidecar-archive", "Backups", "cache"] {
            assert!(backup_excluded_dir(dir), "{dir}");
        }
        for dir in ["data", "config", "plugins", "configurations", "secrets", "BT_backup", "root", "playlists", "collections"] {
            assert!(!backup_excluded_dir(dir), "{dir}");
        }
        for file in ["poster.jpg", "profile.PNG", "plugin.dll", "app.log", "movie.nfo", "sub.srt"] {
            assert!(backup_excluded_config_file(file), "{file}");
        }
        for file in ["library.db", "jellyfin.db-wal", "config.xml", "settings.json", "sabnzbd.ini", "key.pem", ".env", "queue.db-shm"] {
            assert!(!backup_excluded_config_file(file), "{file}");
        }
    }

    #[test]
    fn matrix_covers_catalog_and_tokens_are_manifest_safe() {
        let services: Vec<&str> = SERVICE_BACKUP_MATRIX.iter().map(|r| r.service).collect();
        for svc in ["nyams", "jellyfin", "ferrofin", "emby", "plex", "silo", "sonarr",
                    "radarr", "lidarr", "prowlarr", "bazarr", "seerr", "qbittorrent",
                    "sabnzbd", "flaresolverr", "holyarrs", "unarr", "scryer", "gluetun",
                    "recyclarr", "unpackerr", "watchtower"] {
            assert!(services.contains(&svc), "{svc} missing from matrix");
        }
        let mut seen = std::collections::HashSet::new();
        for row in SERVICE_BACKUP_MATRIX {
            assert!(seen.insert(row.service), "duplicate row {}", row.service);
            for token in row.included.iter().chain(row.opt_in).chain(row.never) {
                assert!(
                    !token.is_empty() && !token.contains([',', '\t', '\n']),
                    "token {token:?} unsafe for manifest embedding"
                );
            }
            // Every service with state includes something and refuses
            // something; stateless/removed services include nothing.
            if matches!(row.service, "flaresolverr" | "watchtower") {
                assert!(row.included.is_empty() && !row.never.is_empty(), "{}", row.service);
            } else {
                assert!(!row.included.is_empty() && !row.never.is_empty(), "{}", row.service);
            }
        }
        assert_eq!(backup_matrix_for("sonarr").service, "sonarr");
        assert_eq!(backup_matrix_for("mystery").service, "custom");
        assert!(backup_matrix_for("mystery").never.contains(&"metadata"));
    }

    #[test]
    fn classify_matches_enforcement() {
        use BackupClass::*;
        for (path, want) in [
            (".env", Included),
            ("podman-compose.yml", Included),
            ("config/sonarr/config.xml", Included),
            ("config/sonarr/sonarr.db", Included),
            ("config/jellyfin/data/library.db", Included),
            ("config/jellyfin/data/playlists/favs.xml", Included),
            ("config/jellyfin/metadata/people/a.jpg", Never),
            ("config/jellyfin/images/poster.png", Never),
            ("config/ferrofin/data/trickplay/ep.bif", Never),
            ("config/sonarr/MediaCover/1/poster.jpg", Never),
            ("config/sonarr/logs/app.log", Never),
            ("config/sonarr/Backups/db.zip", Never),
            ("config/sonarr/plugins/Foo/Foo.dll", Never),
            ("config/flaresolverr/anything.json", Never),
            ("config/recyclarr/resources/x.json", Never),
            ("config/bazarr/restore/x", Never),
            ("config/gluetun/servers.json", Never),
            ("config/sabnzbd/downloads/x.mkv", Never),
            ("backups/nyams-backup-1.tar.gz", Never),
            ("media/movies/x.mkv", OptIn),
            ("media/movies/x.nfo", OptIn), // sidecars ride along with --media
        ] {
            assert_eq!(classify_backup_path(path), want, "{path}");
        }
    }

    #[test]
    fn plugin_frontend_and_silo_data_never_but_configs_kept() {
        use BackupClass::*;
        for (path, want) in [
            // Moonbase-style Jellyfin plugin: binaries + shipped frontend.
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/Moonbase.dll", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/helper.exe", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/libnative.so", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/libnative.so.1.2", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/index.html", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/assets/app.js", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/assets/app.css", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/assets/logo.svg", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/assets/font.woff2", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/wwwroot/chunk.wasm", Never),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/dist/extensionless-asset", Never),
            // Plugin configuration/data beside the binaries is kept.
            ("config/jellyfin/data/plugins/configurations/Moonbase.xml", Included),
            ("config/jellyfin/data/plugins/configurations/Moonbase.json", Included),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/meta.json", Included),
            ("config/jellyfin/data/plugins/Moonbase_1.0.0.0/plugin-data.db", Included),
            // Emby/Ferrofin/Servarr share the plugins/ layout.
            ("config/emby/plugins/Foo/web/plugin.js", Never),
            ("config/emby/plugins/configurations/Foo.xml", Included),
            ("config/ferrofin/data/plugins/Foo/Foo.dll", Never),
            ("config/sonarr/plugins/Foo/ui/index.html", Never),
            // Plex .bundle packages are dirs; Plug-in Support is data.
            ("config/plex/Plug-ins/Foo.bundle/Contents/Code/__init__.py", Never),
            ("config/plex/Plug-ins/Foo.bundle/Contents/Resources/icon.png", Never),
            ("config/plex/Plug-in Support/Preferences/com.plexapp.agents.foo.xml", Included),
            ("config/plex/Plug-in Support/Data/com.plexapp.plugins.foo/data.db", Included),
            // Frontend suffixes outside plugins are not policed.
            ("config/customsvc/www/index.html", Included),
            ("config/customsvc/app.js", Included),
            // Silo embedded DB/search data dirs, any depth; config kept.
            ("config/silo/postgres/base/16384/2619", Never),
            ("config/silo/postgres/PG_VERSION", Never),
            ("config/silo/data/postgresql/main/global/pg_control", Never),
            ("config/silo/pgdata/postmaster.pid", Never),
            ("config/silo/redis/dump.rdb", Never),
            ("config/silo/dump.rdb", Never),
            ("config/silo/appendonly.aof", Never),
            ("config/silo/meilisearch/data.ms/index", Never),
            ("config/silo/config.yaml", Included),
            ("config/silo/settings.json", Included),
            ("config/silo/.env", Included),
            // Scoped to silo: another service's postgres/ is its DB.
            ("config/customsvc/postgres/base/16384/2619", Included),
            // Genuine large DBs stay (lidarr 222 MiB on the real PC).
            ("config/lidarr/lidarr.db", Included),
        ] {
            assert_eq!(classify_backup_path(path), want, "{path}");
            assert_eq!(backup_excluded_config_path(path, false), want == Never, "{path}");
        }
        // Directory form (walk pruning): the dirs themselves excluded.
        for dir in ["config/silo/postgres", "config/silo/redis",
                    "config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend",
                    "config/plex/Plug-ins/Foo.bundle"] {
            assert!(backup_excluded_config_path(dir, true), "{dir}");
        }
        for dir in ["config/silo", "config/jellyfin/data/plugins",
                    "config/jellyfin/data/plugins/configurations",
                    "config/plex/Plug-in Support"] {
            assert!(!backup_excluded_config_path(dir, true), "{dir}");
        }
        // Silo matrix must not claim its Postgres users/db are included.
        let silo = backup_matrix_for("silo");
        assert!(!silo.included.contains(&"database"), "{silo:?}");
        assert!(silo.never.contains(&"postgres-data"), "{silo:?}");
    }

    #[test]
    fn size_guard_boundary() {
        assert!(config_only_size_allowed(BACKUP_CONFIG_ONLY_MAX_BYTES, false, false));
        assert!(!config_only_size_allowed(BACKUP_CONFIG_ONLY_MAX_BYTES + 1, false, false));
        assert!(config_only_size_allowed(u64::MAX, true, false), "media exempt");
        assert!(config_only_size_allowed(u64::MAX, false, true), "explicit override");
        assert_eq!(BACKUP_CONFIG_ONLY_MAX_BYTES, BACKUP_SIZE_WARN_BYTES);
    }
}
