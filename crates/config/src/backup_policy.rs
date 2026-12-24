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
    // Silo cache/search indexes; its Postgres DB beside them is kept.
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
    ".log", ".dll", ".bundle", ".nfo", ".mmdb", ".pyc", ".cwasm", ".log.gz", ".restore", ".pid", ".srt", ".ass", ".ssa", ".vtt",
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
    "own-backups", "plugin-binaries", "subtitle-sidecars",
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
    ServiceBackupMatrix { service: "silo", included: &["database", "settings", "users", "secrets"], opt_in: MATRIX_OPT_IN_COMMON, never: MATRIX_NEVER_COMMON },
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
    if let (Some(svc), Some(dir)) = (parts.get(1), parts.get(2)) {
        let scoped = matches!(
            (*svc, dir.to_ascii_lowercase().as_str()),
            ("recyclarr", "resources")
                | ("bazarr", "restore")
                | ("gluetun", "servers")
                | ("sabnzbd", "downloads")
        );
        if scoped {
            return BackupClass::Never;
        }
    }
    // Directory components below `config/<service>/` (all but the file).
    let dir_parts = if parts.len() > 3 { &parts[2..parts.len() - 1] } else { &[] };
    if dir_parts.iter().any(|p| backup_excluded_dir(p)) {
        return BackupClass::Never;
    }
    if parts.last().is_some_and(|name| backup_excluded_config_file(name)) {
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
    fn size_guard_boundary() {
        assert!(config_only_size_allowed(BACKUP_CONFIG_ONLY_MAX_BYTES, false, false));
        assert!(!config_only_size_allowed(BACKUP_CONFIG_ONLY_MAX_BYTES + 1, false, false));
        assert!(config_only_size_allowed(u64::MAX, true, false), "media exempt");
        assert!(config_only_size_allowed(u64::MAX, false, true), "explicit override");
        assert_eq!(BACKUP_CONFIG_ONLY_MAX_BYTES, BACKUP_SIZE_WARN_BYTES);
    }
}
