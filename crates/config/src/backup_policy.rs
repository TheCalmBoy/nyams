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
}
