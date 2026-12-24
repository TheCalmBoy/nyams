//! Backup v2: deterministic tar.gz + manifest + sha256 sidecar. Legacy
//! `.zip` readable (stored/deflate, zip64) so upgrade never strands the
//! only backup. Deps flate2+sha2; ustar/gzip hand-rolled strict parsers:
//! reject-by-default, streaming, constant memory.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

mod zip;
use zip::{is_zip, zip_verify_or_extract};

pub const MANIFEST_NAME: &str = "nyams-manifest.toml";
/// Preflight/create must not produce a manifest verify would refuse.
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// Paths past ustar name/prefix limits ride a pax `path=` header;
/// bound them so a planted tree cannot inflate headers unboundedly.
const MAX_PATH_BYTES: usize = 4096;
const BLOCK: usize = 512;
pub(crate) const BUF: usize = 64 * 1024;

#[derive(Debug)]
pub enum Error {
    Io { ctx: String, source: io::Error },
    Corrupt(String),
    Refused(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { ctx, source } => write!(f, "{ctx}: {source}"),
            Error::Corrupt(m) => write!(f, "backup corrupt: {m}"),
            Error::Refused(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
pub(crate) type Result<T> = std::result::Result<T, Error>;
pub(crate) fn io_err(ctx: impl Into<String>) -> impl Fn(io::Error) -> Error {
    let ctx = ctx.into();
    move |source| Error::Io { ctx: ctx.clone(), source }
}
pub(crate) fn corrupt<T>(m: impl Into<String>) -> Result<T> { Err(Error::Corrupt(m.into())) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry { pub path: String, pub size: u64, pub sha256: String, pub mode: u32 }

/// One included/opt-in/never row stamped into the manifest: what this
/// backup does and does not contain for one service, so restore (and
/// the user reading `--verify`) never has to guess. Tokens are short
/// labels, never paths or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRow {
    pub service: String,
    pub included: Vec<String>,
    pub opt_in: Vec<String>,
    pub never: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub format: u32,
    pub nyams_version: String,
    pub created_epoch: u64,
    pub install_dir: String,
    pub media_dir: String,
    pub includes_media: bool,
    pub running_services: Vec<String>,
    pub files: Vec<FileEntry>,
    /// True when created under the config-only policy (no metadata/
    /// images/trickplay/cache/logs/transcode under `config/`).
    /// Enforced on read: a manifest claiming config-only while
    /// listing such a file is corrupt. Legacy manifests without the
    /// key parse as `false` (unknown, not enforced).
    pub config_only: bool,
    /// Sum of `files[].size`, cross-checked on parse when present.
    pub total_bytes: u64,
    /// Included/opt-in/never matrix for the services present.
    /// Empty only in legacy manifests written before the matrix.
    pub matrix: Vec<MatrixRow>,
}

#[derive(Debug)]
pub struct Created {
    pub archive: PathBuf,
    pub sidecar: PathBuf,
    /// `<archive>.COMPLETE` marker written before publish.
    pub complete_marker: PathBuf,
    pub manifest: Manifest,
    pub skipped_symlinks: Vec<String>,
}

/// Crash-recovery markers beside the archive (Dockhand-style phase
/// markers): `STARTED` is written before the partial archive,
/// `COMPLETE` (with the archive sha256) before publish, `STARTED`
/// removed after publish. Every crash window is therefore visible:
/// STARTED-only = never published, COMPLETE+STARTED = crashed after
/// publish (content verification decides), neither = legacy backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerStatus {
    Missing,
    StartedOnly,
    Complete,
    CompleteAndStarted,
}
impl MarkerStatus {
    pub fn describe(&self) -> &'static str {
        match self {
            MarkerStatus::Missing => "no markers (legacy backup)",
            MarkerStatus::StartedOnly => "STARTED without COMPLETE (incomplete backup)",
            MarkerStatus::Complete => "COMPLETE marker present",
            MarkerStatus::CompleteAndStarted => {
                "COMPLETE+STARTED (crashed after publish; content verified)"
            }
        }
    }
}

pub fn started_marker_path(archive: &Path) -> PathBuf {
    PathBuf::from(format!("{}.STARTED", archive.display()))
}
pub fn complete_marker_path(archive: &Path) -> PathBuf {
    PathBuf::from(format!("{}.COMPLETE", archive.display()))
}
pub fn marker_status(archive: &Path) -> MarkerStatus {
    let started = started_marker_path(archive).exists();
    let complete = complete_marker_path(archive).exists();
    match (started, complete) {
        (false, false) => MarkerStatus::Missing,
        (true, false) => MarkerStatus::StartedOnly,
        (false, true) => MarkerStatus::Complete,
        (true, true) => MarkerStatus::CompleteAndStarted,
    }
}

pub struct BackupOptions {
    pub install_dir: PathBuf,
    pub dest_dir: PathBuf,
    pub media_dir: String,
    pub includes_media: bool,
    pub running_services: Vec<String>,
    pub nyams_version: String,
    pub epoch: u64,
    pub exclude: Vec<String>,
    /// Config-only policy: under `config/`, drop metadata/images/
    /// trickplay/cache/logs/transcode dirs and artwork/log/plugin-
    /// binary files (see `nyams_config::backup_policy`). Never applied
    /// to an explicit media tree. Databases/settings/secrets are kept.
    pub config_only: bool,
    /// External media under `media/` prefix; `None` if in-tree/excluded.
    pub media_root: Option<PathBuf>,
}

/// Preflight contents without hashing/writing, run before stopping
/// containers so failures abort while stack is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preflight {
    pub file_count: usize,
    pub total_bytes: u64,
    pub skipped_symlinks: Vec<String>,
    /// Matrix rows that will be stamped into the manifest.
    pub matrix: Vec<MatrixRow>,
    /// Non-fatal findings (e.g. a running service with no config in
    /// the backup). Size is reported via `total_bytes`, never warned
    /// about or refused: there is no backup size guard.
    pub warnings: Vec<String>,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut f = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; BUF];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(io_err(format!("read {}", path.display())))?;
        if n == 0 { break; }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex(&h.finalize()), total))
}

/// Config-only exclusion for one install-relative path. Scoped to
/// `config/<service>/...` plus install-root scratch dirs, so an
/// in-tree media directory in a `--media` backup keeps its sidecars.
fn config_only_excluded(rel: &str, is_dir: bool) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.first().copied() {
        Some("transcode" | "transcoding-temp" | "sidecar-archive" | "cache" | "logs") => {
            return true;
        }
        // FlareSolverr is stateless and watchtower is removed:
        // neither is ever a backup subject.
        Some("config") if matches!(parts.get(1), Some(&"flaresolverr" | &"watchtower")) => return true,
        Some("config") => {}
        _ => return false,
    }
    // Single policy enforcement point (excluded dirs/files, scoped
    // bloat, Silo DB data dirs, plugin binaries/frontend).
    nyams_config::backup_excluded_config_path(rel, is_dir)
}

/// Never-backed-up labels shared by services with a config dir; each
/// names a class `config_only_excluded` enforces. Mirrors the matrix
/// in `nyams_config::backup_policy` (kept in sync by tests there and
/// here; the config crate does not yet re-export it).
const MATRIX_NEVER_COMMON: &[&str] = &[
    "metadata", "images", "trickplay", "cache", "logs", "transcode",
    "own-backups", "plugin-binaries", "plugin-frontend", "subtitle-sidecars",
];
const MATRIX_OPT_IN_MEDIA: &[&str] = &["media-tree(--media)"];

fn matrix_row(service: &str) -> MatrixRow {
    let (included, opt_in, never): (&[&str], &[&str], &[&str]) = match service {
        "nyams" => (
            &[".env", "compose", "custom-services", "settings"],
            MATRIX_OPT_IN_MEDIA,
            &["backups", "tmp", "lock", "transcode"],
        ),
        "jellyfin" | "ferrofin" | "emby" => (
            &["database", "settings", "users", "playlists", "plugin-config", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            MATRIX_NEVER_COMMON,
        ),
        "plex" => (
            &["database", "settings", "users", "playlists", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            MATRIX_NEVER_COMMON,
        ),
        // Embedded Postgres/Redis/Meilisearch data dirs never; only
        // the config files beside them are backed up.
        "silo" => (
            &["settings", "config-files", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            &["metadata", "images", "trickplay", "cache", "logs", "transcode",
              "own-backups", "plugin-binaries", "plugin-frontend", "subtitle-sidecars",
              "postgres-data", "redis-data", "meilisearch-data"],
        ),
        "sonarr" | "radarr" | "lidarr" | "prowlarr" | "holyarrs" | "unarr" | "scryer" => (
            &["database", "config.xml", "settings", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            MATRIX_NEVER_COMMON,
        ),
        "bazarr" => (
            &["database", "config.yaml", "settings", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            &["metadata", "images", "cache", "logs", "restore-staging", "subtitle-sidecars"],
        ),
        "seerr" => (
            &["database", "settings.json", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            MATRIX_NEVER_COMMON,
        ),
        "qbittorrent" => (
            &["config", "session-state", "categories", "secrets"],
            &["media-tree(--media)", "incomplete-downloads"],
            &["cache", "logs", "own-backups"],
        ),
        "sabnzbd" => (
            &["sabnzbd.ini", "settings", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            &["cache", "logs", "downloads", "incomplete"],
        ),
        "gluetun" => (
            &["settings", "secrets"],
            &[],
            &["server-list", "forwarded-port", "cache", "logs"],
        ),
        "recyclarr" => (
            &["config", "settings", "secrets"],
            &[],
            &["resources", "cache", "logs"],
        ),
        "unpackerr" => (&["config", "secrets"], &[], &["cache", "logs"]),
        // Stateless / removed: nothing of theirs is ever backed up.
        "flaresolverr" => (&[], &[], &["everything(stateless)"]),
        "watchtower" => (&[], &[], &["everything(removed)"]),
        _ => (
            &["database", "settings", "secrets"],
            MATRIX_OPT_IN_MEDIA,
            MATRIX_NEVER_COMMON,
        ),
    };
    let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
    MatrixRow {
        service: service.to_string(),
        included: owned(included),
        opt_in: owned(opt_in),
        never: owned(never),
    }
}

/// Rows for `nyams` plus every service with files under `config/`
/// or reported running, sorted. A running service with no config in
/// the backup still gets a row (its absence is then explicit, and
/// preflight warns) instead of silently vanishing from the matrix.
fn matrix_rows<'a>(
    paths: impl Iterator<Item = &'a str>,
    running_services: &[String],
) -> Vec<MatrixRow> {
    let mut services: std::collections::BTreeSet<String> =
        running_services.iter().cloned().collect();
    for path in paths {
        let mut parts = path.split('/');
        if let (Some("config"), Some(svc)) = (parts.next(), parts.next()) {
            services.insert(svc.to_string());
        }
    }
    services.remove("nyams");
    let mut rows = vec![matrix_row("nyams")];
    rows.extend(services.iter().map(|s| matrix_row(s)));
    rows
}

/// Fail-closed guards shared by preflight and create, run before
/// anything is stopped or written: a config-only backup without
/// `.env` is unrestorable, and a service name that cannot be recorded
/// in the matrix would make the archive unverifiable. Size is NOT
/// guarded: however large the collected tree is, the backup proceeds
/// and its size is merely reported; leak prevention is the
/// config-only exclusion policy, not a byte threshold.
///
/// Returns warnings for the caller to surface.
fn guard_collected(opts: &BackupOptions, paths: &[String]) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    // Matrix rows are label-token lines; a service name outside that
    // charset (space, tab, …) would stamp an unparseable manifest.
    // Refuse at preflight rather than create an unverifiable backup.
    let mut service_names: Vec<&str> = opts.running_services.iter().map(String::as_str).collect();
    for path in paths {
        let mut parts = path.split('/');
        if let (Some("config"), Some(svc)) = (parts.next(), parts.next()) {
            service_names.push(svc);
        }
    }
    for svc in service_names {
        if !valid_matrix_token(svc) {
            return Err(Error::Refused(format!(
                "service name {svc:?} cannot be recorded in the backup matrix; \
                 rename config/{svc} to a plain [A-Za-z0-9._-] name and retry. \
                 Nothing was stopped or written."
            )));
        }
    }
    if opts.config_only && !paths.iter().any(|p| p == ".env") {
        return Err(Error::Refused(
            "config-only backup would contain no .env; it could not be restored. \
             Refusing before anything is stopped — check the install dir."
                .into(),
        ));
    }
    // Running service with no config files in the archive: its state
    // would not come back on restore. Stateless/removed exempt.
    for svc in &opts.running_services {
        if matches!(svc.as_str(), "flaresolverr" | "watchtower") {
            continue;
        }
        let prefix = format!("config/{svc}/");
        if !paths.iter().any(|p| p.starts_with(&prefix)) {
            warnings.push(format!(
                "{svc} is running but has no config files in this backup; \
                 restoring it would not bring {svc} state back"
            ));
        }
    }
    Ok(warnings)
}

type Collected = (Vec<(String, PathBuf, u32)>, Vec<String>);

/// Collect files sorted. Symlinks followed only if target stays in root;
/// escaping/dangling in `skipped`. Unreadable dirs/files are skipped and
/// reported, never silently dropped.
fn collect(root: &Path, exclude: &[String], prefix: &str, config_only: bool) -> Result<Collected> {
    let root_canon = fs::canonicalize(root).map_err(io_err(format!("install dir {}", root.display())))?;
    let exclude_prefixes: Vec<String> = exclude.iter().map(|x| format!("{x}/")).collect();
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut unreadable = Vec::new();
    // Explicit stack: deep media trees must not overflow call stack.
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = match fs::read_dir(&dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
            Err(e) => {
                // Unreadable container-owned dir (e.g. silo plugins):
                // skip + report, never fail whole backup.
                let rel = dir.strip_prefix(root).map(|r| r.to_string_lossy().to_string()).unwrap_or_else(|_| dir.display().to_string());
                skipped.push(format!("unreadable:{rel} ({e})"));
                continue;
            }
        };
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let path = e.path();
            // Non-UTF8 names cannot round-trip manifest: refuse, don't mangle.
            let rel_os = path.strip_prefix(root).unwrap();
            let Some(rel) = rel_os.to_str() else {
                return Err(Error::Refused(format!(
                    "non-UTF8 filename cannot be backed up safely: {}", path.display())));
            };
            // No backslash rewriting: Unix `a\b` is one filename; rewriting
            // corrupts layout and can collide with real `a/b`.
            let rel = rel.to_owned();
            if exclude.contains(&rel)
                || exclude_prefixes.iter().any(|x| rel.starts_with(x.as_str()))
            {
                continue;
            }
            let md = fs::symlink_metadata(&path).map_err(io_err(format!("stat {}", path.display())))?;
            if config_only && config_only_excluded(&rel, md.is_dir()) {
                continue;
            }
            if md.file_type().is_symlink() {
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(&root_canon) && target.is_file() => {
                        if rel.contains(['\t', '\n']) {
                            return Err(Error::Refused(format!(
                                "path contains tab/newline, cannot back up safely: {rel:?}")));
                        }
                        if File::open(&target).is_err() {
                            unreadable.push(rel.clone());
                        } else {
                            let mode = fs::metadata(&target).map(|m| m.mode() & 0o777).unwrap_or(0o600);
                            files.push((rel, target, mode));
                        }
                    }
                    _ => skipped.push(rel),
                }
            } else if md.is_dir() {
                stack.push(path);
            } else if md.is_file() {
                if rel.contains(['\t', '\n']) {
                    return Err(Error::Refused(format!("path contains tab/newline, cannot back up safely: {rel:?}")));
                }
                match File::open(&path) { Ok(_) => files.push((rel, path, md.mode() & 0o777)), Err(_) => unreadable.push(rel.clone()) }
            } else {
                skipped.push(rel); // fifo/device/socket: never stored
            }
        }
    }
    if !prefix.is_empty() {
        for (rel, _, _) in &mut files {
            *rel = format!("{prefix}/{rel}");
        }
        for rel in &mut skipped {
            *rel = format!("{prefix}/{rel}");
        }
        for rel in &mut unreadable {
            *rel = format!("{prefix}/{rel}");
        }
    }
    if !unreadable.is_empty() {
        unreadable.sort();
        for rel in unreadable { skipped.push(format!("unreadable:{rel}")); }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    skipped.sort();
    Ok((files, skipped))
}

fn collect_all(opts: &BackupOptions) -> Result<Collected> {
    let (mut files, mut skipped) = collect(&opts.install_dir, &opts.exclude, "", opts.config_only)?;
    if let Some(media_root) = &opts.media_root {
        // Caller excludes install-local `media` so prefix cannot collide.
        let (media_files, media_skipped) = collect(media_root, &[], "media", false)?;
        files.extend(media_files);
        skipped.extend(media_skipped);
        files.sort_by(|a, b| a.0.cmp(&b.0));
        skipped.sort();
    }
    // File named like manifest = unverifiable self-listing: refuse here.
    if files.iter().any(|(rel, _, _)| rel == MANIFEST_NAME) {
        return Err(Error::Refused(format!(
            "install dir contains a top-level {MANIFEST_NAME}; it would collide \
             with the backup manifest — rename it and retry")));
    }
    // Duplicate archive paths = unverifiable backup.
    for pair in files.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(Error::Refused(format!(
                "duplicate archive path {}; refusing to create an unverifiable backup",
                pair[0].0)));
        }
    }
    Ok((files, skipped))
}

/// Validate create's failure modes without hashing/writing; run before
/// stopping containers. Create re-checks.
fn archive_name(opts: &BackupOptions) -> String {
    format!("nyams-backup-{}{}.tar.gz", if opts.includes_media { "full-" } else { "" }, opts.epoch)
}

/// Shared preflight/create checks, so preflight surfaces all failures
/// before caller stops containers.
fn validate_opts(opts: &BackupOptions) -> Result<()> {
    if opts.media_root.is_some() && !opts.includes_media {
        return Err(Error::Refused(
            "media_root set but includes_media is false; the manifest would lie about its contents".into()));
    }
    // Non-UTF8 install_dir would be lossy-mangled in manifest.
    if opts.install_dir.to_str().is_none() {
        return Err(Error::Refused(format!(
            "install dir {} is not valid UTF-8; cannot record it in the backup manifest",
            opts.install_dir.display())));
    }
    match fs::metadata(&opts.dest_dir) {
        Ok(md) if md.is_dir() => {}
        Ok(_) => return Err(Error::Refused(format!(
            "backup destination {} is not a directory", opts.dest_dir.display()))),
        Err(e) => return Err(io_err(format!("backup destination {}", opts.dest_dir.display()))(e)),
    }
    // Prove writable at preflight; access(2) honours ACLs/caps.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        extern "C" { fn access(path: *const u8, mode: i32) -> i32; }
        const W_OK: i32 = 2;
        const X_OK: i32 = 1;
        let mut cpath = opts.dest_dir.as_os_str().as_bytes().to_vec();
        cpath.push(0);
        // SAFETY: cpath is a NUL-terminated copy that outlives the call.
        if unsafe { access(cpath.as_ptr(), W_OK | X_OK) } != 0 {
            let e = io::Error::last_os_error();
            return Err(Error::Refused(format!(
                "backup destination {} is not writable: {e}", opts.dest_dir.display())));
        }
    }
    // Dest inside tree swallows prior backups unboundedly; media overlap
    // double-collects. Canonical paths: symlinked dest cannot sneak in.
    let dest_canon = fs::canonicalize(&opts.dest_dir)
        .map_err(io_err(format!("backup destination {}", opts.dest_dir.display())))?;
    let install_canon = fs::canonicalize(&opts.install_dir)
        .map_err(io_err(format!("install dir {}", opts.install_dir.display())))?;
    if let Ok(rel) = dest_canon.strip_prefix(&install_canon) {
        let rel = rel.to_string_lossy().replace('\\', "/");
        let excluded = !rel.is_empty()
            && opts.exclude.iter().any(|x| rel == *x || rel.starts_with(&format!("{x}/")));
        if !excluded {
            return Err(Error::Refused(format!(
                "backup destination {} is inside the install dir and not excluded; \
                 backups would contain prior backups", opts.dest_dir.display())));
        }
    }
    if let Some(media_root) = &opts.media_root {
        let media_canon = fs::canonicalize(media_root)
            .map_err(io_err(format!("media dir {}", media_root.display())))?;
        if dest_canon.starts_with(&media_canon) {
            return Err(Error::Refused(format!(
                "backup destination {} is inside the media tree; \
                 backups would contain prior backups", opts.dest_dir.display())));
        }
        if media_canon.starts_with(&install_canon) || install_canon.starts_with(&media_canon) {
            return Err(Error::Refused(
                "media root overlaps the install dir; files would be collected twice".into()));
        }
    }
    let name = archive_name(opts);
    // Planted partial name must surface at preflight, not after stop.
    let partial_name = format!("{name}.partial-{}", std::process::id());
    for taken in [opts.dest_dir.join(&name),
                  opts.dest_dir.join(format!("{name}.sha256")),
                  opts.dest_dir.join(partial_name)] {
        match fs::symlink_metadata(&taken) {
            Ok(_) => return Err(Error::Refused(format!(
                "{} already exists; refusing to overwrite", taken.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(format!("stat {}", taken.display()))(e)),
        }
    }
    // Orphan markers (archive absent: crashed backup, or archive
    // deleted by hand) must not block this epoch forever; create
    // reclaims regular orphan markers. A symlinked/non-regular
    // marker is planted and refused here, at preflight.
    for marker in [opts.dest_dir.join(format!("{name}.STARTED")),
                   opts.dest_dir.join(format!("{name}.COMPLETE"))] {
        match fs::symlink_metadata(&marker) {
            Ok(md) if md.is_file() && !md.file_type().is_symlink() => {}
            Ok(_) => return Err(Error::Refused(format!(
                "marker {} exists and is not a regular file; refusing", marker.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(format!("stat {}", marker.display()))(e)),
        }
    }
    Ok(())
}

pub fn preflight_backup(opts: &BackupOptions) -> Result<Preflight> {
    validate_opts(opts)?;
    let (files, skipped) = collect_all(opts)?;
    let mut total: u64 = 0;
    for (rel, path, _) in &files {
        let size = fs::metadata(path)
            .map_err(io_err(format!("stat {}", path.display())))?
            .len();
        total = total.checked_add(size).ok_or_else(|| {
            Error::Refused(format!("backup size overflow at {rel}"))
        })?;
        // Prove header representable here, not mid-archive.
        let mut field = [0u8; 12];
        write_numeric(&mut field, size)?;
        write_numeric(&mut field, opts.epoch)?;
        check_rel_path(rel).map_err(|_| {
            Error::Refused(format!("unsafe backup path {rel:?}"))
        })?;
        // Long paths are representable via pax header; bound length.
        if rel.len() > MAX_PATH_BYTES {
            return Err(Error::Refused(format!("path too long to back up: {rel}")));
        }
    }
    let paths: Vec<String> = files.iter().map(|(rel, _, _)| rel.clone()).collect();
    let matrix = matrix_rows(paths.iter().map(String::as_str), &opts.running_services);
    // Fail-closed guards (missing .env, matrix-unsafe names) before
    // the caller stops the stack. No size guard: `total` is reported.
    let warnings = guard_collected(opts, &paths)?;
    // Exact manifest size: refuse oversize before stopping; create re-checks.
    let mut manifest_bytes = format!(
        "format = 2\nnyams_version = {:?}\ncreated_epoch = {}\ninstall_dir = {:?}\n\
         media_dir = {:?}\nincludes_media = {}\nrunning_services = {:?}\n\
         config_only = {}\ntotal_bytes = {}\n",
        opts.nyams_version, opts.epoch,
        opts.install_dir.to_string_lossy(), opts.media_dir,
        opts.includes_media, opts.running_services, opts.config_only, total).len();
    for row in &matrix {
        manifest_bytes += matrix_line(row).len();
    }
    for (rel, path, mode) in &files {
        let size = fs::metadata(path)
            .map_err(io_err(format!("stat {}", path.display())))?.len();
        manifest_bytes += "file\t".len() + rel.len() + 1
            + size.to_string().len() + 1 + 64 + 1
            + format!("{mode:o}").len() + 1;
        if manifest_bytes > MAX_MANIFEST_BYTES {
            return Err(Error::Refused(format!(
                "backup manifest would exceed {MAX_MANIFEST_BYTES} bytes \
                 ({} files); refusing to create an unverifiable backup",
                files.len())));
        }
    }
    Ok(Preflight {
        file_count: files.len(),
        total_bytes: total,
        skipped_symlinks: skipped,
        matrix,
        warnings,
    })
}

fn matrix_line(row: &MatrixRow) -> String {
    format!(
        "matrix\t{}\t{}\t{}\t{}\n",
        row.service,
        row.included.join(","),
        row.opt_in.join(","),
        row.never.join(",")
    )
}

fn manifest_text(m: &Manifest) -> String {
    let mut s = String::new();
    s += &format!("format = {}\nnyams_version = {:?}\ncreated_epoch = {}\ninstall_dir = {:?}\nmedia_dir = {:?}\nincludes_media = {}\nrunning_services = {:?}\nconfig_only = {}\ntotal_bytes = {}\n",
        m.format, m.nyams_version, m.created_epoch, m.install_dir, m.media_dir, m.includes_media, m.running_services, m.config_only, m.total_bytes);
    for row in &m.matrix {
        s += &matrix_line(row);
    }
    for f in &m.files {
        s += &format!("file\t{}\t{}\t{}\t{:o}\n", f.path, f.size, f.sha256, f.mode);
    }
    s
}

/// Matrix tokens/service names: label charset only, so a crafted
/// manifest cannot smuggle tabs/newlines/paths through the matrix.
fn valid_matrix_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 64
        && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'(' | b')' | b'/'))
}

/// Inverse of `{:?}` manifest quoting (quotes/backslashes/newlines).
fn parse_quoted(v: &str) -> Result<String> {
    let v = v.trim();
    let inner = v.strip_prefix('"').and_then(|x| x.strip_suffix('"'))
        .ok_or_else(|| Error::Corrupt(format!("unquoted manifest string {v:?}")))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('u') => {
                let mut hex = String::new();
                match chars.next() {
                    Some('{') => {}
                    _ => return corrupt("bad \\u escape in manifest string"),
                }
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '}' { closed = true; break; }
                    hex.push(c);
                    if hex.len() > 6 { return corrupt("bad \\u escape in manifest string"); }
                }
                if !closed || hex.is_empty() {
                    return corrupt("bad \\u escape in manifest string");
                }
                let n = u32::from_str_radix(&hex, 16)
                    .map_err(|_| Error::Corrupt("bad \\u escape in manifest string".into()))?;
                out.push(char::from_u32(n)
                    .ok_or_else(|| Error::Corrupt("bad \\u escape in manifest string".into()))?);
            }
            _ => return corrupt("unknown escape in manifest string"),
        }
    }
    Ok(out)
}

/// `{:?}` Vec<String>: quoted items survive commas/quotes in names.
fn parse_quoted_list(v: &str) -> Result<Vec<String>> {
    let v = v.trim();
    let inner = v.strip_prefix('[').and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| Error::Corrupt(format!("bad manifest list {v:?}")))?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut rest = inner;
    loop {
        let bytes = rest.as_bytes();
        if bytes.first() != Some(&b'"') {
            return corrupt(format!("bad manifest list {v:?}"));
        }
        let mut i = 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => break,
                _ => i += 1,
            }
        }
        if i >= bytes.len() {
            return corrupt(format!("bad manifest list {v:?}"));
        }
        out.push(parse_quoted(&rest[..=i])?);
        rest = rest[i + 1..].trim_start();
        if rest.is_empty() {
            return Ok(out);
        }
        rest = rest.strip_prefix(',')
            .ok_or_else(|| Error::Corrupt(format!("bad manifest list {v:?}")))?
            .trim_start();
    }
}

/// Strict decimal: `parse` accepts `+`, writer never emits it.
fn parse_u64_strict(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

fn parse_manifest(text: &str) -> Result<Manifest> {
    let mut m = Manifest { format: 0, nyams_version: String::new(), created_epoch: 0,
        install_dir: String::new(), media_dir: String::new(), includes_media: false,
        running_services: Vec::new(), files: Vec::new(),
        config_only: false, total_bytes: 0, matrix: Vec::new() };
    let mut declared_total: Option<u64> = None;
    let mut seen_keys = std::collections::HashSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("file\t") {
            let p: Vec<&str> = rest.split('\t').collect();
            if p.len() != 4 { return corrupt(format!("bad manifest file line: {line:?}")); }
            let size: u64 = parse_u64_strict(p[1])
                .ok_or_else(|| Error::Corrupt(format!("bad size in manifest: {line:?}")))?;
            if p[2].len() != 64 || !p[2].bytes().all(|b| b.is_ascii_hexdigit()) {
                return corrupt(format!("bad sha256 in manifest: {line:?}"));
            }
            if p[3].is_empty() || !p[3].bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return corrupt(format!("bad mode in manifest: {line:?}"));
            }
            let mode = u32::from_str_radix(p[3], 8).map_err(|_| Error::Corrupt(format!("bad mode in manifest: {line:?}")))?;
            if mode & !0o777 != 0 { return corrupt(format!("mode with setuid/sticky in manifest: {line:?}")); }
            check_rel_path(p[0])?;
            m.files.push(FileEntry { path: p[0].into(), size,
                sha256: p[2].to_ascii_lowercase(), mode });
        } else if let Some(rest) = line.strip_prefix("matrix\t") {
            let p: Vec<&str> = rest.split('\t').collect();
            if p.len() != 4 || !valid_matrix_token(p[0]) {
                return corrupt(format!("bad manifest matrix line: {line:?}"));
            }
            let tokens = |field: &str| -> Result<Vec<String>> {
                if field.is_empty() {
                    return Ok(Vec::new());
                }
                let out: Vec<String> = field.split(',').map(str::to_string).collect();
                if out.iter().any(|t| !valid_matrix_token(t)) {
                    return corrupt(format!("bad manifest matrix token: {line:?}"));
                }
                Ok(out)
            };
            if m.matrix.iter().any(|r| r.service == p[0]) {
                return corrupt(format!("duplicate manifest matrix service {:?}", p[0]));
            }
            m.matrix.push(MatrixRow {
                service: p[0].into(),
                included: tokens(p[1])?,
                opt_in: tokens(p[2])?,
                never: tokens(p[3])?,
            });
        } else if let Some((k, v)) = line.split_once(" = ") {
            if !seen_keys.insert(k) {
                return corrupt(format!("duplicate manifest key {k:?}"));
            }
            match k {
                "format" => m.format = parse_u64_strict(v)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| Error::Corrupt("bad format".into()))?,
                "nyams_version" => m.nyams_version = parse_quoted(v)?,
                "created_epoch" => m.created_epoch = parse_u64_strict(v)
                    .ok_or_else(|| Error::Corrupt("bad created_epoch".into()))?,
                "install_dir" => m.install_dir = parse_quoted(v)?,
                "media_dir" => m.media_dir = parse_quoted(v)?,
                "includes_media" => m.includes_media = match v {
                    "true" => true,
                    "false" => false,
                    _ => return corrupt("bad includes_media"),
                },
                "running_services" => m.running_services = parse_quoted_list(v)?,
                "config_only" => m.config_only = match v {
                    "true" => true,
                    "false" => false,
                    _ => return corrupt("bad config_only"),
                },
                "total_bytes" => declared_total = Some(parse_u64_strict(v)
                    .ok_or_else(|| Error::Corrupt("bad total_bytes".into()))?),
                _ => return corrupt(format!("unknown manifest key {k:?}")),
            }
        } else if !line.is_empty() {
            return corrupt(format!("bad manifest line: {line:?}"));
        }
    }
    if m.format != 2 { return corrupt(format!("unsupported backup format {}", m.format)); }
    // All header keys required: missing must not default at restore.
    for key in ["format", "nyams_version", "created_epoch", "install_dir",
                "media_dir", "includes_media", "running_services"] {
        if !seen_keys.contains(key) {
            return corrupt(format!("manifest missing {key}"));
        }
    }
    if m.nyams_version.is_empty() || m.install_dir.is_empty() {
        return corrupt("manifest has empty nyams_version/install_dir");
    }
    let mut seen = std::collections::HashSet::new();
    let mut total: u64 = 0;
    for f in &m.files {
        if !seen.insert(&f.path) { return corrupt(format!("duplicate manifest path {}", f.path)); }
        if f.path == MANIFEST_NAME { return corrupt("manifest lists itself"); }
        total = total.checked_add(f.size)
            .ok_or_else(|| Error::Corrupt("manifest file sizes overflow".into()))?;
        // Config-only is strict on read too: a manifest claiming it
        // while listing metadata/images/cache under config/ is lying
        // about what restore would write. Media tree exempt, as at
        // create time.
        if m.config_only && config_only_excluded(&f.path, false) {
            return corrupt(format!(
                "manifest claims config_only but lists excluded path {}", f.path));
        }
    }
    if let Some(declared) = declared_total {
        if declared != total {
            return corrupt(format!(
                "manifest total_bytes {declared} != sum of file sizes {total}"));
        }
    }
    m.total_bytes = total;
    // A present matrix must cover nyams + every service with config
    // in the archive; a partial matrix is a crafted half-truth.
    // (Absent matrix = legacy manifest, allowed and reported.)
    if !m.matrix.is_empty() {
        let covered: std::collections::HashSet<&str> =
            m.matrix.iter().map(|r| r.service.as_str()).collect();
        if !covered.contains("nyams") {
            return corrupt("manifest matrix has no nyams row");
        }
        for f in &m.files {
            let mut parts = f.path.split('/');
            if let (Some("config"), Some(svc)) = (parts.next(), parts.next()) {
                if !covered.contains(svc) {
                    return corrupt(format!(
                        "manifest matrix does not cover service {svc} present in archive"));
                }
            }
        }
    }
    Ok(m)
}

pub(crate) fn check_rel_path(p: &str) -> Result<()> {
    if p.is_empty() || p.contains('\0') || p.starts_with('/') {
        return corrupt(format!("unsafe member path {p:?}"));
    }
    // Segment-exact: `a//b`,`a/./b`,`a/b/` normalize onto `a/b` and would
    // extract two manifest paths onto one file.
    if p.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return corrupt(format!("unsafe member path {p:?}"));
    }
    for c in Path::new(p).components() {
        if !matches!(c, Component::Normal(_)) {
            return corrupt(format!("unsafe member path {p:?}"));
        }
    }
    Ok(())
}

/// Tar numeric: octal if fits, else GNU base-256 (0x80+big-endian).
/// 12-byte octal tops out <8GiB (real media exceeds; panicked, stack
/// stopped); base-256 covers u64. Never panics.
fn write_numeric(buf: &mut [u8], val: u64) -> Result<()> {
    let octal_digits = buf.len() - 1;
    if octal_digits < 22 && val < 8u64.pow(octal_digits as u32) {
        let s = format!("{val:0width$o}\0", width = octal_digits);
        buf.copy_from_slice(s.as_bytes());
        return Ok(());
    }
    let capacity = buf.len() - 1;
    if capacity < 8 && val >= 256u64.pow(capacity as u32) {
        return Err(Error::Refused(format!(
            "value {val} does not fit a {}-byte tar field", buf.len())));
    }
    buf.fill(0);
    buf[0] = 0x80;
    let bytes = val.to_be_bytes();
    let take = capacity.min(8);
    buf[1 + capacity - take..].copy_from_slice(&bytes[8 - take..]);
    Ok(())
}
fn ustar_split(path: &str) -> Option<(&str, &str)> {
    if path.len() <= 100 {
        return Some((path, ""));
    }
    let mut split = None;
    for (i, _) in path.match_indices('/') {
        if i <= 155 && path.len() - i - 1 <= 100 { split = Some(i); }
    }
    split.map(|i| (&path[i + 1..], &path[..i]))
}

/// One pax record: "<len> path=<path>\n", len counts itself.
fn pax_path_record(path: &str) -> String {
    let mut len = path.len() + " path=\n".len() + 1;
    loop {
        let rec = format!("{len} path={path}\n");
        if rec.len() == len { return rec; }
        len = rec.len();
    }
}

fn tar_header_raw<W: Write>(w: &mut W, name: &str, prefix: &str, size: u64,
                            mode: u32, mtime: u64, typeflag: u8) -> Result<()> {
    let mut h = [0u8; BLOCK];
    h[..name.len()].copy_from_slice(name.as_bytes());
    write_numeric(&mut h[100..108], mode as u64)?;
    write_numeric(&mut h[108..116], 0)?; // uid
    write_numeric(&mut h[116..124], 0)?; // gid
    write_numeric(&mut h[124..136], size)?;
    write_numeric(&mut h[136..148], mtime)?;
    h[148..156].copy_from_slice(b"        ");
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u64 = h.iter().map(|&b| b as u64).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    w.write_all(&h).map_err(io_err("write tar header"))
}

fn tar_header<W: Write>(w: &mut W, path: &str, size: u64, mode: u32, mtime: u64) -> Result<()> {
    if let Some((name, prefix)) = ustar_split(path) {
        return tar_header_raw(w, name, prefix, size, mode, mtime, b'0');
    }
    // Path does not fit ustar name/prefix (e.g. one component >100
    // bytes): pax extended header carries the real path, file header
    // carries a truncated placeholder GNU tar/our reader override.
    let rec = pax_path_record(path);
    tar_header_raw(w, "PaxHeaders/nyams", "", rec.len() as u64, 0o600, mtime, b'x')?;
    w.write_all(rec.as_bytes()).map_err(io_err("write pax header"))?;
    tar_pad(w, rec.len() as u64)?;
    let mut end = 100.min(path.len());
    while !path.is_char_boundary(end) { end -= 1; }
    tar_header_raw(w, &path[..end], "", size, mode, mtime, b'0')
}

/// Strict parse of our pax header body: exactly one path record.
fn parse_pax_path(data: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(data)
        .map_err(|_| Error::Corrupt("pax header not utf8".into()))?;
    let (len_str, rest) = text.split_once(' ')
        .ok_or_else(|| Error::Corrupt("bad pax record".into()))?;
    let declared: usize = len_str.parse()
        .map_err(|_| Error::Corrupt("bad pax record length".into()))?;
    if declared != text.len() {
        return corrupt("pax record length mismatch");
    }
    let path = rest.strip_prefix("path=").and_then(|r| r.strip_suffix('\n'))
        .ok_or_else(|| Error::Corrupt("pax record is not a path record".into()))?;
    if path.len() > MAX_PATH_BYTES || path.contains('\n') {
        return corrupt("pax path out of bounds");
    }
    check_rel_path(path)?;
    // Writer only emits pax for ustar-unrepresentable paths; a pax
    // header renaming a short path is crafted and its bytes are not
    // charged to the stream bound, so refuse it outright.
    if ustar_split(path).is_some() {
        return corrupt("redundant pax header for ustar-representable path");
    }
    Ok(path.to_string())
}
fn tar_pad<W: Write>(w: &mut W, size: u64) -> Result<()> {
    let pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
    if pad > 0 { w.write_all(&vec![0u8; pad as usize]).map_err(io_err("write tar pad"))?; }
    Ok(())
}
fn copy_stream<R: Read, W: Write>(r: &mut R, w: &mut W, mut left: u64, hash: Option<&mut Sha256>) -> Result<()> {
    let mut buf = vec![0u8; BUF];
    let mut hash = hash;
    while left > 0 {
        let want = left.min(BUF as u64) as usize;
        let n = r.read(&mut buf[..want]).map_err(io_err("read member"))?;
        if n == 0 { return corrupt("unexpected end of stream"); }
        if let Some(h) = hash.as_deref_mut() { h.update(&buf[..n]); }
        w.write_all(&buf[..n]).map_err(io_err("write member"))?;
        left -= n as u64;
    }
    Ok(())
}

fn fsync_dir(dir: &Path) {
    if let Ok(f) = File::open(dir) { let _ = f.sync_all(); }
}

/// No-clobber rename: plain rename replaces planted destination.
/// renameat2(RENAME_NOREPLACE) is atomic; without it, re-check+rename
/// (narrow race only there, dest already proved absent twice).
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        #[cfg(target_arch = "x86_64")]
        const SYS_RENAMEAT2: i64 = 316;
        #[cfg(target_arch = "aarch64")]
        const SYS_RENAMEAT2: i64 = 276;
        #[cfg(target_arch = "riscv64")]
        const SYS_RENAMEAT2: i64 = 276;
        #[cfg(target_arch = "arm")]
        const SYS_RENAMEAT2: i64 = 382;
        #[cfg(target_arch = "x86")]
        const SYS_RENAMEAT2: i64 = 353;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64",
                  target_arch = "riscv64", target_arch = "arm", target_arch = "x86"))]
        {
            extern "C" { fn syscall(num: i64, ...) -> i64; }
            const AT_FDCWD: i32 = -100;
            const RENAME_NOREPLACE: u32 = 1;
            let mut cfrom = from.as_os_str().as_bytes().to_vec();
            cfrom.push(0);
            let mut cto = to.as_os_str().as_bytes().to_vec();
            cto.push(0);
            // SAFETY: NUL-terminated copies outlive call.
            let rc = unsafe {
                syscall(SYS_RENAMEAT2, AT_FDCWD, cfrom.as_ptr(),
                        AT_FDCWD, cto.as_ptr(), RENAME_NOREPLACE)
            };
            if rc == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            // ENOSYS/EINVAL/EPERM: no noreplace here, fall through.
            if e.raw_os_error() == Some(17) {
                return Err(e);
            }
            if !matches!(e.raw_os_error(), Some(38) | Some(22) | Some(1)) {
                return Err(e);
            }
        }
    }
    match fs::symlink_metadata(to) {
        Ok(_) => Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::rename(from, to),
        Err(e) => Err(e),
    }
}

/// O_EXCL marker write (0600, fsynced): a planted marker/symlink
/// fails instead of being followed or overwritten.
fn write_marker(path: &Path, body: &str) -> Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(path).map_err(io_err(format!(
            "create marker {} (already exists?)", path.display())))?;
    f.write_all(body.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(io_err(format!("write marker {}", path.display())))
}

/// Create backup; caller stops/restarts containers, this never touches
/// them. Destination must already be validated.
pub fn create_backup(opts: &BackupOptions) -> Result<Created> {
    validate_opts(opts)?;
    let (files, skipped) = collect_all(opts)?;
    for (rel, _, _) in &files {
        check_rel_path(rel).map_err(|_| Error::Refused(format!("unsafe backup path {rel:?}")))?;
        if rel.len() > MAX_PATH_BYTES {
            return Err(Error::Refused(format!("path too long to back up: {rel}")));
        }
    }
    let mut entries = Vec::with_capacity(files.len());
    for (rel, path, mode) in &files {
        let (sha, size) = sha256_file(path)?;
        entries.push(FileEntry { path: rel.clone(), size, sha256: sha, mode: *mode });
    }
    // Same fail-closed guards as preflight, re-checked here so a
    // caller that skipped preflight still cannot produce an
    // unrestorable config-only archive. Size is only summed for the
    // manifest report, never refused or warned about.
    let total_bytes: u64 = entries.iter().try_fold(0u64, |acc, e| acc.checked_add(e.size))
        .ok_or_else(|| Error::Refused("backup size overflow".into()))?;
    let paths: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
    guard_collected(opts, &paths)?;
    let matrix = matrix_rows(paths.iter().map(String::as_str), &opts.running_services);
    let manifest = Manifest { format: 2, nyams_version: opts.nyams_version.clone(),
        created_epoch: opts.epoch, install_dir: opts.install_dir.to_string_lossy().into(),
        media_dir: opts.media_dir.clone(), includes_media: opts.includes_media,
        running_services: opts.running_services.clone(), files: entries,
        config_only: opts.config_only, total_bytes, matrix };
    if manifest_text(&manifest).len() > MAX_MANIFEST_BYTES {
        return Err(Error::Refused(format!(
            "backup manifest exceeds {MAX_MANIFEST_BYTES} bytes ({} files); \
             refusing to create an unverifiable backup", manifest.files.len())));
    }
    let name = archive_name(opts);
    let final_path = opts.dest_dir.join(&name);
    let sidecar = opts.dest_dir.join(format!("{name}.sha256"));
    let started_marker = started_marker_path(&final_path);
    let complete_marker = complete_marker_path(&final_path);
    // Re-check after hashing: planted symlink/same-second name counts as
    // taken, never followed/overwritten.
    validate_opts(opts)?;
    // Reclaim orphan markers from a crashed/deleted earlier attempt
    // at this epoch (validate proved archive absent and any marker
    // present is a regular file; remove_file never follows links).
    let _ = fs::remove_file(&started_marker);
    let _ = fs::remove_file(&complete_marker);
    // STARTED first: a crash from here on leaves visible evidence of
    // an incomplete backup instead of a plausible-looking partial.
    write_marker(&started_marker, &format!(
        "state=STARTED\nepoch={}\npid={}\nfiles={}\ntotal_bytes={}\n\
         config_only={}\nincludes_media={}\n",
        opts.epoch, std::process::id(), manifest.files.len(),
        manifest.total_bytes, manifest.config_only, manifest.includes_media))?;
    // Pid-unique partial: crashed leftover must not block epoch forever;
    // O_EXCL refuses planted symlink.
    let partial = opts.dest_dir.join(format!("{name}.partial-{}", std::process::id()));
    let out = match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&partial) {
        Ok(out) => out,
        Err(e) => {
            let _ = fs::remove_file(&started_marker);
            return Err(io_err(format!("create {} (already exists?)", partial.display()))(e));
        }
    };
    let result = (|| -> Result<()> {
        let gz = flate2::write::GzEncoder::new(out, flate2::Compression::default());
        // GzBuilder default header: mtime=0 (deterministic).
        let mut gz = gz;
        let mtext = manifest_text(&manifest);
        tar_header(&mut gz, MANIFEST_NAME, mtext.len() as u64, 0o600, opts.epoch)?;
        gz.write_all(mtext.as_bytes()).map_err(io_err("write manifest"))?;
        tar_pad(&mut gz, mtext.len() as u64)?;
        for ((rel, path, mode), entry) in files.iter().zip(&manifest.files) {
            tar_header(&mut gz, rel, entry.size, *mode, opts.epoch)?;
            let mut f = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
            // Changed since preflight: abort, manifest must not lie.
            let mut h = Sha256::new();
            copy_stream(&mut f, &mut gz, entry.size, Some(&mut h))?;
            if hex(&h.finalize()) != entry.sha256 {
                return Err(Error::Refused(format!("{rel} changed during backup; aborting")));
            }
            // Grown file hash-matches prefix: size must match exactly.
            let now_size = fs::metadata(path).map(|m| m.len()).unwrap_or(u64::MAX);
            if now_size != entry.size {
                return Err(Error::Refused(format!(
                    "{rel} changed size during backup ({} -> {now_size}); aborting",
                    entry.size)));
            }
            tar_pad(&mut gz, entry.size)?;
        }
        gz.write_all(&[0u8; BLOCK * 2]).map_err(io_err("write tar end"))?;
        let out = gz.finish().map_err(io_err("finish gzip"))?;
        out.sync_all().map_err(io_err("fsync backup"))?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&partial);
        let _ = fs::remove_file(&started_marker);
        return Err(e);
    }
    // Sidecar + COMPLETE first O_EXCL: planted symlink fails, target
    // not truncated, archive unpublished. Hash .partial; rename keeps
    // bytes, so COMPLETE's sha256 already names the published archive.
    let publish = (|| -> Result<()> {
        let (sha, archive_bytes) = sha256_file(&partial)?;
        let mut sc = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(&sidecar).map_err(io_err(format!(
                "create sidecar {} (already exists?)", sidecar.display())))?;
        let written = writeln!(sc, "{sha}  {name}").and_then(|()| sc.sync_all());
        if let Err(e) = written {
            drop(sc);
            let _ = fs::remove_file(&sidecar);
            return Err(io_err("write sidecar")(e));
        }
        drop(sc);
        if let Err(e) = write_marker(&complete_marker, &format!(
            "state=COMPLETE\nepoch={}\nsha256={sha}\narchive_bytes={archive_bytes}\n\
             files={}\ntotal_bytes={}\n",
            opts.epoch, manifest.files.len(), manifest.total_bytes)) {
            let _ = fs::remove_file(&sidecar);
            return Err(e);
        }
        // Publish no-overwrite: hard-link, else no-replace rename (exFAT);
        // plain rename would clobber planted name/symlink.
        match fs::hard_link(&partial, &final_path) {
            Ok(()) => { let _ = fs::remove_file(&partial); }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&sidecar);
                let _ = fs::remove_file(&complete_marker);
                return Err(Error::Refused(format!(
                    "{} already exists; refusing to overwrite", final_path.display())));
            }
            Err(_) => match rename_noreplace(&partial, &final_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&sidecar);
                    let _ = fs::remove_file(&complete_marker);
                    return Err(Error::Refused(format!(
                        "{} already exists; refusing to overwrite", final_path.display())));
                }
                Err(e) => {
                    let _ = fs::remove_file(&sidecar);
                    let _ = fs::remove_file(&complete_marker);
                    return Err(io_err("rename backup into place")(e));
                }
            },
        }
        Ok(())
    })();
    if let Err(e) = publish {
        let _ = fs::remove_file(&partial);
        let _ = fs::remove_file(&started_marker);
        return Err(e);
    }
    // Published + COMPLETE: STARTED has served its purpose. Removal
    // failure is not fatal (COMPLETE+STARTED reads as crash-after-
    // publish and content verification decides), so don't fail a
    // good backup over it.
    let _ = fs::remove_file(&started_marker);
    fsync_dir(&opts.dest_dir);
    Ok(Created {
        archive: final_path,
        sidecar,
        complete_marker,
        manifest,
        skipped_symlinks: skipped,
    })
}

pub(crate) struct Crc32(u32);
impl Crc32 {
    pub(crate) fn new() -> Self { Crc32(0xffff_ffff) }
    pub(crate) fn update(&mut self, data: &[u8]) {
        // Table-driven: bit-by-bit over multi-GB verify too slow.
        const TABLE: [u32; 256] = {
            let mut table = [0u32; 256];
            let mut i = 0;
            while i < 256 {
                let mut crc = i as u32;
                let mut j = 0;
                while j < 8 {
                    crc = (crc >> 1) ^ (0xedb8_8320 & (0u32).wrapping_sub(crc & 1));
                    j += 1;
                }
                table[i] = crc;
                i += 1;
            }
            table
        };
        let mut crc = self.0;
        for &b in data {
            crc = TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
        }
        self.0 = crc;
    }
    pub(crate) fn finish(&self) -> u32 { self.0 ^ 0xffff_ffff }
}

struct Meter<R: Read> { inner: R, crc: Crc32, total: u64 }
impl<R: Read> Read for Meter<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.crc.update(&buf[..n]);
        self.total += n as u64;
        Ok(n)
    }
}

/// Strict gzip open: own header parse, flate2 deflate, trailer CRC/ISIZE
/// and nothing-after-member verified in `finish_gzip`.
fn open_gzip(path: &Path) -> Result<(Meter<flate2::read::DeflateDecoder<File>>, File)> {
    let mut f = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
    // Keep bounded header bytes so FHCRC is verified, not skipped.
    let mut header: Vec<u8> = Vec::new();
    let take = |f: &mut File, header: &mut Vec<u8>, n: usize| -> Result<()> {
        let start = header.len();
        header.resize(start + n, 0);
        f.read_exact(&mut header[start..])
            .map_err(|_| Error::Corrupt("truncated gzip header".into()))
    };
    take(&mut f, &mut header, 10)?;
    if header[0] != 0x1f || header[1] != 0x8b || header[2] != 8 {
        return corrupt("not a gzip file");
    }
    let flg = header[3];
    if flg & 0xe0 != 0 { return corrupt("reserved gzip flags set"); }
    if flg & 0x04 != 0 { // FEXTRA
        take(&mut f, &mut header, 2)?;
        let n = u16::from_le_bytes(header[header.len() - 2..].try_into().unwrap()) as usize;
        take(&mut f, &mut header, n)?;
    }
    for flag in [0x08u8, 0x10] { // FNAME, FCOMMENT: NUL-terminated, capped
        if flg & flag != 0 {
            let mut len = 0usize;
            loop {
                take(&mut f, &mut header, 1)?;
                if *header.last().unwrap() == 0 { break; }
                len += 1;
                if len > 64 * 1024 {
                    return corrupt("gzip name/comment implausibly large");
                }
            }
        }
    }
    if flg & 0x02 != 0 { // FHCRC: low 16 bits of header CRC32
        let mut crc = Crc32::new();
        crc.update(&header);
        let want = (crc.finish() & 0xffff) as u16;
        take(&mut f, &mut header, 2)?;
        let got = u16::from_le_bytes(header[header.len() - 2..].try_into().unwrap());
        if got != want {
            return corrupt("gzip header CRC16 mismatch");
        }
    }
    // Dup handle for deflate; trailer handle seeks in finish_gzip.
    let deflate_file = f.try_clone().map_err(io_err("dup backup file"))?;
    Ok((Meter { inner: flate2::read::DeflateDecoder::new(deflate_file), crc: Crc32::new(), total: 0 }, f))
}

fn finish_gzip<R: Read>(meter: &Meter<R>, decoder_total_in: u64, trailer: File, header_len: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let mut buf = [0u8; 8];
    trailer.read_exact_at(&mut buf, header_len + decoder_total_in)
        .map_err(|_| Error::Corrupt("truncated gzip trailer".into()))?;
    let crc = u32::from_le_bytes(buf[..4].try_into().unwrap());
    let isize = u32::from_le_bytes(buf[4..].try_into().unwrap());
    if crc != meter.crc.finish() { return corrupt("gzip CRC32 mismatch"); }
    if isize != (meter.total & 0xffff_ffff) as u32 { return corrupt("gzip ISIZE mismatch"); }
    let file_len = trailer.metadata().map_err(io_err("stat backup"))?.len();
    if file_len != header_len + decoder_total_in + 8 {
        return corrupt("trailing garbage after gzip member");
    }
    Ok(())
}

struct TarMember { path: String, size: u64, mode: u32, typeflag: u8 }
fn parse_octal(field: &[u8]) -> Result<u64> {
    // Base-256: accept only non-negative u64 (0xff.. = negative).
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        if field[0] != 0x80 {
            return corrupt("negative tar numeric field");
        }
        let mut val: u64 = 0;
        for &b in &field[1..] {
            val = val.checked_mul(256).and_then(|v| v.checked_add(b as u64))
                .ok_or_else(|| Error::Corrupt("tar numeric field overflows u64".into()))?;
        }
        return Ok(val);
    }
    let s = std::str::from_utf8(field).map_err(|_| Error::Corrupt("non-utf8 tar numeric field".into()))?;
    let s = s.trim_matches(['\0', ' ']);
    if s.is_empty() { return Ok(0); }
    u64::from_str_radix(s, 8).map_err(|_| Error::Corrupt(format!("bad tar octal {s:?}")))
}
fn read_header<R: Read>(r: &mut R) -> Result<Option<TarMember>> {
    let mut h = [0u8; BLOCK];
    let mut got = 0;
    while got < BLOCK {
        let n = r.read(&mut h[got..]).map_err(|e| Error::Corrupt(format!("read tar header: {e}")))?;
        if n == 0 { break; }
        got += n;
    }
    if got == 0 { return Ok(None); }
    if got < BLOCK { return corrupt("truncated tar header"); }
    if h.iter().all(|&b| b == 0) { return Ok(None); } // end blocks
    let stored = parse_octal(&h[148..156])?;
    let sum: u64 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { b' ' as u64 } else { b as u64 }).sum();
    if stored != sum { return corrupt("tar header checksum mismatch"); }
    if &h[257..262] != b"ustar" { return corrupt("not ustar archive"); }
    let name = cstr(&h[0..100])?;
    let prefix = cstr(&h[345..500])?;
    let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
    let mode = u32::try_from(parse_octal(&h[100..108])?)
        .map_err(|_| Error::Corrupt("tar mode out of range".into()))?;
    Ok(Some(TarMember { path, size: parse_octal(&h[124..136])?,
        mode, typeflag: h[156] }))
}
fn cstr(field: &[u8]) -> Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec()).map_err(|_| Error::Corrupt("non-utf8 tar path".into()))
}
fn skip_pad<R: Read>(r: &mut R, size: u64) -> Result<()> {
    let pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
    let mut left = pad;
    let mut buf = [0u8; BLOCK];
    while left > 0 {
        let n = r.read(&mut buf[..left as usize]).map_err(|e| Error::Corrupt(format!("read tar pad: {e}")))?;
        if n == 0 { return corrupt("truncated tar padding"); }
        left -= n as u64;
    }
    Ok(())
}

/// Any `.env` forced 0600; else recorded mode.
pub(crate) fn extract_mode(path: &str, recorded: u32) -> u32 {
    if Path::new(path).file_name().is_some_and(|n| n == ".env") {
        0o600
    } else {
        recorded & 0o777
    }
}

/// Create parents component-wise refusing symlink components:
/// create_dir_all would create through symlink outside staging.
pub(crate) fn ensure_parent(dir: &Path, member: &str) -> Result<()> {
    let Some(parent) = Path::new(member).parent() else { return Ok(()) };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let mut cur = dir.to_path_buf();
    for comp in parent.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(md) if md.file_type().is_symlink() => {
                return corrupt(format!(
                    "member {member:?} passes through symlinked dir {cur:?}"));
            }
            Ok(md) if md.is_dir() => {}
            Ok(_) => return corrupt(format!(
                "member {member:?} parent {cur:?} is not a directory")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(io_err(format!("mkdir {}", cur.display())))?;
            }
            Err(e) => return Err(io_err(format!("stat {}", cur.display()))(e)),
        }
    }
    let canon = fs::canonicalize(dir.join(parent)).map_err(io_err("canonicalize staging"))?;
    let dir_canon = fs::canonicalize(dir).map_err(io_err("canonicalize staging"))?;
    if !canon.starts_with(&dir_canon) {
        return corrupt(format!("member {member:?} escapes staging dir"));
    }
    Ok(())
}

/// Verify whole archive first; extract only in second pass. Nothing
/// written until hashes/member set/gzip trailer check out. Extract
/// re-verifies hashes + identical manifest, so archive swap between
/// passes cannot smuggle files. Pure read when extract_to=None.
pub fn verify_or_extract(path: &Path, extract_to: Option<&Path>) -> Result<Manifest> {
    if is_zip(path) {
        return zip_verify_or_extract(path, extract_to);
    }
    let manifest = verify_pass(path, None, None)?;
    if let Some(dir) = extract_to {
        verify_pass(path, Some(dir), Some(&manifest))?;
    }
    Ok(manifest)
}

/// One pass; extraction requires prior verify pass + its manifest.
fn verify_pass(path: &Path, extract_to: Option<&Path>, expect: Option<&Manifest>) -> Result<Manifest> {
    let (mut meter, trailer) = open_gzip(path)?;
    use std::io::Seek;
    let mut trailer = trailer;
    let header_len = trailer.stream_position().map_err(io_err("seek backup"))?;
    let first = read_header(&mut meter)?.ok_or_else(|| Error::Corrupt("empty archive".into()))?;
    if first.path != MANIFEST_NAME || !matches!(first.typeflag, b'0' | 0) {
        return corrupt(format!("first member is {:?}, expected {MANIFEST_NAME}", first.path));
    }
    if first.size > MAX_MANIFEST_BYTES as u64 { return corrupt("manifest implausibly large"); }
    let mut mtext = Vec::with_capacity(first.size as usize);
    copy_stream(&mut meter, &mut mtext, first.size, None)?;
    skip_pad(&mut meter, first.size)?;
    let manifest = parse_manifest(&String::from_utf8(mtext)
        .map_err(|_| Error::Corrupt("manifest not utf8".into()))?)?;
    // Archive must still be verified one, before writing any member.
    if let Some(expect) = expect {
        if *expect != manifest {
            return corrupt("archive changed between verify and extract passes");
        }
    }
    // Manifest bounds uncompressed stream; beyond = undeclared expansion.
    // Checked arithmetic: overflowing sizes are corrupt, not wrapped.
    let padded = |size: u64| size.checked_add(BLOCK as u64 - 1).map(|s| s / BLOCK as u64 * BLOCK as u64);
    let mut stream_bound: u64 = BLOCK as u64; // manifest header
    stream_bound = padded(first.size).and_then(|p| stream_bound.checked_add(p))
        .ok_or_else(|| Error::Corrupt("manifest declared sizes overflow".into()))?;
    for f in &manifest.files {
        stream_bound = padded(f.size)
            .and_then(|p| stream_bound.checked_add(BLOCK as u64)?.checked_add(p))
            .ok_or_else(|| Error::Corrupt("manifest declared sizes overflow".into()))?;
        if ustar_split(&f.path).is_none() {
            // Pax header block + padded record precede the member.
            let rec = pax_path_record(&f.path).len() as u64;
            stream_bound = padded(rec)
                .and_then(|p| stream_bound.checked_add(BLOCK as u64)?.checked_add(p))
                .ok_or_else(|| Error::Corrupt("manifest declared sizes overflow".into()))?;
        }
    }
    let expected: BTreeMap<&str, &FileEntry> = manifest.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut seen = std::collections::HashSet::new();
    let mut pending_path: Option<String> = None;
    while let Some(mut member) = read_header(&mut meter)? {
        if member.typeflag == b'x' {
            // Pax extended header: only our single path record, only
            // immediately before the member it renames.
            if pending_path.is_some() {
                return corrupt("consecutive pax headers");
            }
            if member.size > (MAX_PATH_BYTES + 64) as u64 {
                return corrupt("pax header implausibly large");
            }
            let mut data = Vec::with_capacity(member.size as usize);
            copy_stream(&mut meter, &mut data, member.size, None)?;
            skip_pad(&mut meter, member.size)?;
            pending_path = Some(parse_pax_path(&data)?);
            continue;
        }
        if let Some(p) = pending_path.take() {
            member.path = p;
        }
        if !matches!(member.typeflag, b'0' | 0) {
            return corrupt(format!("member {:?} has type {:?}; only regular files allowed",
                member.path, member.typeflag as char));
        }
        check_rel_path(&member.path)?;
        if member.mode & !0o777 != 0 {
            return corrupt(format!("member {:?} has setuid/sticky mode {:o}", member.path, member.mode));
        }
        let entry = expected.get(member.path.as_str())
            .ok_or_else(|| Error::Corrupt(format!("member {:?} not in manifest", member.path)))?;
        if entry.size != member.size {
            return corrupt(format!("member {:?} size {} != manifest {}", member.path, member.size, entry.size));
        }
        if entry.mode != member.mode {
            return corrupt(format!("member {:?} mode {:o} != manifest {:o}",
                member.path, member.mode, entry.mode));
        }
        if !seen.insert(entry.path.as_str()) {
            return corrupt(format!("duplicate member {:?}", member.path));
        }
        let mut h = Sha256::new();
        let mut extracted: Option<PathBuf> = None;
        let copied = match extract_to {
            Some(dir) => {
                let dest = dir.join(&member.path);
                match ensure_parent(dir, &member.path) {
                    Ok(()) => {}
                    Err(e) => return Err(e),
                }
                let mode = extract_mode(&member.path, entry.mode);
                // O_EXCL: never follow planted symlink / overwrite.
                match OpenOptions::new().write(true).create_new(true).mode(mode).open(&dest) {
                    Ok(mut out) => {
                        extracted = Some(dest.clone());
                        copy_stream(&mut meter, &mut out, member.size, Some(&mut h))
                            // Mode is umask-masked; set recorded exactly.
                            .and_then(|()| {
                                use std::os::unix::fs::PermissionsExt;
                                fs::set_permissions(&dest, fs::Permissions::from_mode(mode))
                                    .map_err(io_err("chmod extracted file"))
                            })
                            .and_then(|()| out.sync_all().map_err(io_err("fsync extracted file")))
                    }
                    Err(e) => Err(io_err(format!("create {}", dest.display()))(e)),
                }
            }
            None => copy_stream(&mut meter, &mut io::sink(), member.size, Some(&mut h)),
        };
        // Failed copy/re-hash must not linger as verified content.
        if let Err(e) = copied {
            if let Some(dest) = &extracted { let _ = fs::remove_file(dest); }
            return Err(e);
        }
        if hex(&h.finalize()) != entry.sha256 {
            if let Some(dest) = &extracted { let _ = fs::remove_file(dest); }
            return corrupt(format!("member {:?} sha256 mismatch", member.path));
        }
        skip_pad(&mut meter, member.size)?;
    }
    if pending_path.is_some() {
        return corrupt("pax header with no following member");
    }
    if seen.len() != manifest.files.len() {
        let missing: Vec<_> = manifest.files.iter().map(|f| &f.path).filter(|p| !seen.contains(p.as_str())).collect();
        return corrupt(format!("members missing from archive: {missing:?}"));
    }
    // Drain to EOF for CRC/ISIZE, capped at manifest bound + 1MiB tail
    // slack: past that is bomb, rejected without decompressing all.
    const MAX_TAR_TAIL: u64 = 1024 * 1024;
    let budget = stream_bound.saturating_add(MAX_TAR_TAIL).saturating_sub(meter.total);
    // Tail must be zero padding: member after end marker not verified.
    let mut drained: u64 = 0;
    let mut tail_buf = [0u8; 8192];
    loop {
        let want = (budget.saturating_add(1).saturating_sub(drained)).min(tail_buf.len() as u64) as usize;
        if want == 0 {
            break;
        }
        let n = meter.read(&mut tail_buf[..want])
            .map_err(|e| Error::Corrupt(format!("gzip stream: {e}")))?;
        if n == 0 {
            break;
        }
        if tail_buf[..n].iter().any(|&b| b != 0) {
            return corrupt("non-zero data after tar end-of-archive blocks");
        }
        drained += n as u64;
    }
    if drained > budget {
        return corrupt("uncompressed stream exceeds manifest-declared size");
    }
    let total_in = meter.inner.total_in();
    finish_gzip(&meter, total_in, trailer, header_len)?;
    Ok(manifest)
}

pub fn verify_backup(path: &Path) -> Result<Manifest> { verify_or_extract(path, None) }

/// One entry a restore would refuse, found by [`restore_dry_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeEntry {
    pub path: String,
    pub reason: String,
}

/// Restore dry-run report: everything restore's validation phase
/// would check, with zero mutation (archive only read; nothing
/// extracted, stopped, prompted or written).
#[derive(Debug, Clone)]
pub struct DryRun {
    /// Parsed manifest when the archive carries a valid one.
    pub manifest: Option<Manifest>,
    pub archive_bytes: u64,
    /// Unsafe entries, capped at 100 stored; `unsafe_count` is total.
    pub unsafe_entries: Vec<UnsafeEntry>,
    pub unsafe_count: usize,
    pub warnings: Vec<String>,
    pub marker: MarkerStatus,
    pub sidecar: Option<bool>,
}
impl DryRun {
    /// Safe to proceed to restore's staging/confirm phases.
    pub fn is_safe(&self) -> bool {
        self.unsafe_count == 0 && self.manifest.is_some()
    }
}

const MAX_UNSAFE_STORED: usize = 100;

fn push_unsafe(list: &mut Vec<UnsafeEntry>, count: &mut usize, path: &str, reason: String) {
    *count += 1;
    if list.len() < MAX_UNSAFE_STORED {
        list.push(UnsafeEntry { path: path.to_string(), reason });
    }
}

/// Validate an archive for restore without mutating anything:
/// sidecar + marker state, full content verification (hashes,
/// member set, gzip trailer), manifest parse, config-only strictness,
/// `.env` presence, and — when strict verification fails — a tolerant
/// rescan that enumerates and counts the unsafe entries instead of
/// stopping at the first one. Legacy `.zip` failures are reported as
/// one unsafe entry (its reader is fail-fast; noted in warnings).
pub fn restore_dry_run(path: &Path) -> Result<DryRun> {
    let archive_bytes = fs::metadata(path)
        .map_err(io_err(format!("stat {}", path.display())))?
        .len();
    let marker = marker_status(path);
    let sidecar = sidecar_status(path)?;
    let mut unsafe_entries: Vec<UnsafeEntry> = Vec::new();
    let mut unsafe_count = 0usize;
    let mut warnings: Vec<String> = Vec::new();

    if sidecar == Some(false) {
        push_unsafe(&mut unsafe_entries, &mut unsafe_count, "<sidecar>",
            "sha256 sidecar mismatch (archive changed or corrupt)".into());
    }
    if marker == MarkerStatus::StartedOnly {
        push_unsafe(&mut unsafe_entries, &mut unsafe_count, "<markers>",
            "STARTED marker without COMPLETE: backup never finished publishing".into());
    }
    // COMPLETE marker must name this archive's actual hash.
    let complete_path = complete_marker_path(path);
    if complete_path.exists() {
        match fs::read_to_string(&complete_path) {
            Ok(text) => {
                let recorded = text.lines()
                    .find_map(|l| l.strip_prefix("sha256="))
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                match sha256_file(path) {
                    Ok((actual, _)) if recorded == actual => {}
                    Ok(_) => push_unsafe(&mut unsafe_entries, &mut unsafe_count,
                        "<markers>", "COMPLETE marker sha256 does not match archive".into()),
                    Err(e) => push_unsafe(&mut unsafe_entries, &mut unsafe_count,
                        "<markers>", format!("cannot hash archive for COMPLETE check: {e}")),
                }
            }
            Err(e) => push_unsafe(&mut unsafe_entries, &mut unsafe_count,
                "<markers>", format!("COMPLETE marker unreadable: {e}")),
        }
    }

    let manifest = match verify_backup(path) {
        Ok(m) => Some(m),
        Err(e) => {
            if is_zip(path) {
                push_unsafe(&mut unsafe_entries, &mut unsafe_count, "<archive>", e.to_string());
                warnings.push(
                    "legacy .zip: unsafe-entry enumeration is fail-fast (first problem only)"
                        .into());
                None
            } else {
                let (m, found, found_count) = scan_tar_unsafe(path);
                if found_count == 0 {
                    // Scanner found nothing itemizable (e.g. gzip
                    // trailer): the strict error is the finding.
                    push_unsafe(&mut unsafe_entries, &mut unsafe_count,
                        "<archive>", e.to_string());
                } else {
                    // Scanner total may exceed stored cap; count it
                    // exactly, store only up to the cap.
                    unsafe_count += found_count;
                    for entry in found {
                        if unsafe_entries.len() < MAX_UNSAFE_STORED {
                            unsafe_entries.push(entry);
                        }
                    }
                }
                m
            }
        }
    };

    if let Some(m) = &manifest {
        if !m.files.iter().any(|f| f.path == ".env") {
            push_unsafe(&mut unsafe_entries, &mut unsafe_count, ".env",
                "backup contains no .env; not a complete nyams backup".into());
        }
        if m.matrix.is_empty() {
            warnings.push(
                "legacy manifest without included/opt-in/never matrix".into());
        }
        if !m.config_only && m.format == 2 {
            warnings.push(
                "manifest does not claim config-only; metadata/images may be inside".into());
        }
        if m.includes_media {
            warnings.push(
                "backup includes the media tree; restore replaces media too".into());
        }
    }
    if marker == MarkerStatus::Missing {
        warnings.push("no STARTED/COMPLETE markers (legacy backup)".into());
    }
    Ok(DryRun {
        manifest,
        archive_bytes,
        unsafe_entries,
        unsafe_count,
        warnings,
        marker,
        sidecar,
    })
}

/// Tolerant tar rescan for dry-run diagnosis: walk every member,
/// collecting problems instead of failing at the first. Bounded:
/// member data is hashed to a sink under a byte budget derived from
/// the manifest (or a fixed cap without one), so a crafted archive
/// cannot make the scan expand without limit. Read-only.
fn scan_tar_unsafe(path: &Path) -> (Option<Manifest>, Vec<UnsafeEntry>, usize) {
    let mut entries: Vec<UnsafeEntry> = Vec::new();
    let mut count = 0usize;
    let bad = |entries: &mut Vec<UnsafeEntry>, count: &mut usize, p: &str, r: String| {
        push_unsafe(entries, count, p, r);
    };
    let (mut meter, _trailer) = match open_gzip(path) {
        Ok(v) => v,
        Err(e) => {
            bad(&mut entries, &mut count, "<archive>", e.to_string());
            return (None, entries, count);
        }
    };
    let mut manifest: Option<Manifest> = None;
    let mut budget: u64 = 256 * 1024 * 1024;
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut pending_path: Option<String> = None;
    let mut first = true;
    loop {
        let mut member = match read_header(&mut meter) {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) => {
                bad(&mut entries, &mut count, "<archive>", e.to_string());
                break;
            }
        };
        if member.typeflag == b'x' {
            // Pax header: validate like the strict reader, then the
            // next member carries the real path.
            if member.size > (MAX_PATH_BYTES + 64) as u64 {
                bad(&mut entries, &mut count, &member.path,
                    "pax header implausibly large".into());
                break;
            }
            let mut data = Vec::with_capacity(member.size as usize);
            if copy_stream(&mut meter, &mut data, member.size, None).is_err()
                || skip_pad(&mut meter, member.size).is_err()
            {
                bad(&mut entries, &mut count, &member.path, "truncated pax header".into());
                break;
            }
            match parse_pax_path(&data) {
                Ok(p) => pending_path = Some(p),
                Err(e) => bad(&mut entries, &mut count, &member.path, e.to_string()),
            }
            continue;
        }
        if let Some(p) = pending_path.take() {
            member.path = p;
        }
        let is_manifest = first && member.path == MANIFEST_NAME;
        first = false;
        if member.size > budget {
            bad(&mut entries, &mut count, &member.path, format!(
                "member size {} exceeds dry-run scan budget; not scanned further",
                member.size));
            break;
        }
        budget -= member.size;
        // Read+hash the member whatever its problems are, so the
        // scan stays in sync for the next header.
        let mut body: Vec<u8> = Vec::new();
        let mut hash = Sha256::new();
        let read_ok = if is_manifest && member.size <= MAX_MANIFEST_BYTES as u64 {
            copy_stream(&mut meter, &mut body, member.size, Some(&mut hash)).is_ok()
        } else {
            copy_stream(&mut meter, &mut io::sink(), member.size, Some(&mut hash)).is_ok()
        };
        if !read_ok || skip_pad(&mut meter, member.size).is_err() {
            bad(&mut entries, &mut count, &member.path, "truncated member data".into());
            break;
        }
        if is_manifest {
            match String::from_utf8(body)
                .map_err(|_| Error::Corrupt("manifest not utf8".into()))
                .and_then(|text| parse_manifest(&text))
            {
                Ok(m) => {
                    budget = budget.max(m.total_bytes.saturating_add(16 * 1024 * 1024));
                    manifest = Some(m);
                }
                Err(e) => bad(&mut entries, &mut count, MANIFEST_NAME, e.to_string()),
            }
            continue;
        }
        if manifest.is_none() && seen.is_empty() {
            bad(&mut entries, &mut count, &member.path,
                format!("first member is not {MANIFEST_NAME}; no valid manifest"));
        }
        if !matches!(member.typeflag, b'0' | 0) {
            bad(&mut entries, &mut count, &member.path, format!(
                "member type {:?}; only regular files allowed", member.typeflag as char));
        }
        if let Err(e) = check_rel_path(&member.path) {
            bad(&mut entries, &mut count, &member.path, e.to_string());
        }
        if member.mode & !0o777 != 0 {
            bad(&mut entries, &mut count, &member.path, format!(
                "setuid/sticky mode {:o}", member.mode));
        }
        if !seen.insert(member.path.clone()) {
            bad(&mut entries, &mut count, &member.path, "duplicate member".into());
        }
        if let Some(m) = &manifest {
            match m.files.iter().find(|f| f.path == member.path) {
                None => bad(&mut entries, &mut count, &member.path,
                    "member not in manifest".into()),
                Some(entry) => {
                    if entry.size != member.size {
                        bad(&mut entries, &mut count, &member.path, format!(
                            "size {} != manifest {}", member.size, entry.size));
                    }
                    if entry.mode != member.mode {
                        bad(&mut entries, &mut count, &member.path, format!(
                            "mode {:o} != manifest {:o}", member.mode, entry.mode));
                    }
                    if hex(&hash.finalize()) != entry.sha256 {
                        bad(&mut entries, &mut count, &member.path,
                            "sha256 mismatch".into());
                    }
                    if m.config_only && config_only_excluded(&member.path, false) {
                        bad(&mut entries, &mut count, &member.path,
                            "config-only backup contains excluded path".into());
                    }
                }
            }
        }
    }
    if let Some(m) = &manifest {
        for f in &m.files {
            if !seen.contains(&f.path) {
                bad(&mut entries, &mut count, &f.path,
                    "listed in manifest but missing from archive".into());
            }
        }
    }
    (manifest, entries, count)
}

/// Ok(true)=matches, Ok(false)=mismatch, Ok(None)=no sidecar.
pub fn sidecar_status(archive: &Path) -> Result<Option<bool>> {
    // Always `<archive>.sha256`; with_extension would name a plantable
    // `x.tar.tar.gz.sha256` instead.
    let sidecar = PathBuf::from(format!("{}.sha256", archive.display()));
    if !sidecar.exists() { return Ok(None); }
    let mut text = String::new();
    File::open(&sidecar)
        .and_then(|f| {
            use std::io::Read as _;
            f.take(4096).read_to_string(&mut text)
        })
        .map_err(io_err("read sidecar"))?;
    let mut parts = text.split_whitespace();
    let want = parts.next().unwrap_or("").to_ascii_lowercase();
    // Named file must be this archive (basename; `*name` counts).
    if let Some(named) = parts.next() {
        let named = named.strip_prefix('*').unwrap_or(named);
        let named_base = Path::new(named).file_name().map(|n| n.to_string_lossy().into_owned());
        let actual = archive.file_name().map(|n| n.to_string_lossy().into_owned());
        if named_base != actual {
            return Ok(Some(false));
        }
    }
    let (got, _) = sha256_file(archive)?;
    Ok(Some(want == got))
}

#[derive(Debug)]
pub struct Listed {
    pub path: PathBuf,
    pub size: u64,
    pub sidecar: Option<bool>,
    pub marker: MarkerStatus,
}
pub fn list_backups(dir: &Path, check_hashes: bool) -> Result<Vec<Listed>> {
    let mut out = Vec::new();
    if !dir.exists() { return Ok(out); }
    for e in fs::read_dir(dir).map_err(io_err(format!("read {}", dir.display())))? {
        let e = e.map_err(io_err("read dir entry"))?;
        let p = e.path();
        let name = p.to_string_lossy();
        // Dir/dangling symlink named like backup is not one.
        let md = e.metadata().ok();
        if (name.ends_with(".tar.gz") || name.ends_with(".zip"))
            && md.as_ref().is_some_and(|m| m.is_file())
        {
            out.push(Listed { size: md.map(|m| m.len()).unwrap_or(0),
                sidecar: if check_hashes { sidecar_status(&p)? } else { None },
                marker: marker_status(&p), path: p });
        }
    }
    out.sort_by(|a, b| a.path.file_name().cmp(&b.path.file_name()));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_field_over_8gib_roundtrips_without_panic() {
        // >=8GiB overflowed octal and panicked: base-256 round-trips.
        for val in [0u64, 0o777, 8 * 1024 * 1024 * 1024 - 1, 8 * 1024 * 1024 * 1024,
                    9 * 1024 * 1024 * 1024 + 12345, u64::MAX] {
            let mut field = [0u8; 12];
            write_numeric(&mut field, val).unwrap();
            assert_eq!(parse_octal(&field).unwrap(), val, "val {val}");
        }
        let mut small = [0u8; 12];
        write_numeric(&mut small, 0o644).unwrap();
        assert_eq!(&small[..4], b"0000");
        let mut big = [0u8; 12];
        write_numeric(&mut big, 9 * 1024 * 1024 * 1024).unwrap();
        assert_eq!(big[0], 0x80, "base-256 marker");
    }

    #[test]
    fn manifest_quoted_values_roundtrip_escapes() {
        // Parser inverts {:?} incl. commas in running_services.
        let m = Manifest {
            format: 2,
            nyams_version: "0.2.9\"beta".into(),
            created_epoch: 42,
            install_dir: "/home/u/back\\slash\nline".into(),
            media_dir: "/media".into(),
            includes_media: true,
            running_services: vec!["a,b".into(), "quo\"te".into()],
            files: vec![FileEntry {
                path: "a.txt".into(), size: 1,
                sha256: "A".repeat(64), mode: 0o644,
            }],
            config_only: true, total_bytes: 1, matrix: vec![matrix_row("nyams")],
        };
        let parsed = parse_manifest(&manifest_text(&m)).unwrap();
        assert_eq!(parsed.nyams_version, m.nyams_version);
        assert_eq!(parsed.install_dir, m.install_dir);
        assert_eq!(parsed.running_services, m.running_services);
        assert_eq!(parsed.files[0].sha256, "a".repeat(64), "sha normalized");
        let bad = manifest_text(&m).replace("created_epoch = 42", "created_epoch = soon");
        assert!(parse_manifest(&bad).is_err());
        let bad = manifest_text(&m).replace("includes_media = true", "includes_media = yes");
        assert!(parse_manifest(&bad).is_err());
        let dup = format!("{}format = 2\n", manifest_text(&m));
        assert!(parse_manifest(&dup).is_err());
    }

    #[test]
    fn rel_path_segments_are_exact_and_crc32_known_vector() {
        for bad in ["a//b", "a/./b", "a/b/", "./a", "a/../b", "/a", ""] {
            assert!(check_rel_path(bad).is_err(), "{bad:?}");
        }
        assert!(check_rel_path("a/b.txt").is_ok());
        assert!(check_rel_path("a\\b.txt").is_ok(), "backslash is a filename char");
        let mut crc = Crc32::new();
        crc.update(b"123456789");
        assert_eq!(crc.finish(), 0xcbf4_3926);
    }

    #[test]
    fn rename_noreplace_never_clobbers() {
        let dir = std::env::temp_dir()
            .join(format!("nyams-bk-noreplace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("partial");
        fs::write(&src, "new backup").unwrap();
        // Existing dest untouched; source remains for cleanup.
        let dst = dir.join("archive.tar.gz");
        fs::write(&dst, "planted").unwrap();
        let e = rename_noreplace(&src, &dst).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&dst).unwrap(), "planted");
        assert_eq!(fs::read_to_string(&src).unwrap(), "new backup");
        let target = dir.join("important");
        fs::write(&target, "keep").unwrap();
        let link = dir.join("link.tar.gz");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(rename_noreplace(&src, &link).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        let free = dir.join("free.tar.gz");
        rename_noreplace(&src, &free).unwrap();
        assert_eq!(fs::read_to_string(&free).unwrap(), "new backup");
        assert!(!src.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_missing_keys_and_slack_numbers_rejected() {
        let m = Manifest {
            format: 2, nyams_version: "0.2.9".into(), created_epoch: 42,
            install_dir: "/home/u/nyams".into(), media_dir: "/media".into(),
            includes_media: false, running_services: vec![],
            files: vec![FileEntry { path: "a.txt".into(), size: 1,
                sha256: "a".repeat(64), mode: 0o644 }],
            config_only: false, total_bytes: 1, matrix: Vec::new(),
        };
        let text = manifest_text(&m);
        assert!(parse_manifest(&text).is_ok());
        for key in ["nyams_version", "created_epoch", "install_dir",
                    "media_dir", "includes_media", "running_services"] {
            let dropped: String = text.lines()
                .filter(|l| !l.starts_with(&format!("{key} =")))
                .map(|l| format!("{l}\n")).collect();
            assert!(parse_manifest(&dropped).is_err(), "missing {key}");
        }
        // `+` numbers/truncated \u: writer never emits, refused.
        assert!(parse_manifest(&text.replace("created_epoch = 42",
            "created_epoch = +42")).is_err());
        assert!(parse_manifest(&text.replace("\t1\t", "\t+1\t")).is_err());
        assert!(parse_quoted("\"\\u{41\"").is_err());
        assert_eq!(parse_quoted("\"\\u{41}\"").unwrap(), "A");
    }

    #[test]
    fn tar_header_with_huge_size_and_mtime() {
        let mut out = Vec::new();
        tar_header(&mut out, "media/movie.mkv", 12 * 1024 * 1024 * 1024, 0o644, u64::MAX / 2)
            .unwrap();
        assert_eq!(out.len(), BLOCK);
        assert_eq!(parse_octal(&out[124..136]).unwrap(), 12 * 1024 * 1024 * 1024);
        assert_eq!(parse_octal(&out[136..148]).unwrap(), u64::MAX / 2);
        let stored = parse_octal(&out[148..156]).unwrap();
        let sum: u64 = out
            .iter()
            .enumerate()
            .map(|(i, &b)| if (148..156).contains(&i) { b' ' as u64 } else { b as u64 })
            .sum();
        assert_eq!(stored, sum);
    }

    fn seed_install(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir()
            .join(format!("nyams-bk-matrix-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let install = root.join("install");
        let dest = root.join("backups");
        fs::create_dir_all(install.join("config/sonarr")).unwrap();
        fs::create_dir_all(install.join("config/jellyfin/metadata")).unwrap();
        fs::create_dir_all(&dest).unwrap();
        fs::write(install.join(".env"), "SECRET=x\n").unwrap();
        fs::write(install.join("config/sonarr/config.xml"), "<c/>").unwrap();
        fs::write(install.join("config/sonarr/sonarr.db"), "db").unwrap();
        fs::write(install.join("config/jellyfin/library.db"), "db").unwrap();
        fs::write(install.join("config/jellyfin/metadata/poster.jpg"), "jpg").unwrap();
        (root, install, dest)
    }
    fn opts(install: &Path, dest: &Path) -> BackupOptions {
        BackupOptions {
            install_dir: install.to_path_buf(),
            dest_dir: dest.to_path_buf(),
            media_dir: "/media".into(),
            includes_media: false,
            running_services: vec!["sonarr".into(), "jellyfin".into(), "radarr".into()],
            nyams_version: "test".into(),
            epoch: 1_700_000_100,
            exclude: vec!["backups".into()],
            config_only: true,
            media_root: None,
        }
    }

    #[test]
    fn moonbase_frontend_and_silo_postgres_never_enter_backup() {
        // Regression for the real 0.3.5 backup: 701 MiB uncompressed,
        // jellyfin 193 MiB (Moonbase plugin frontend; only .dll was
        // excluded) + silo 141 MiB (embedded Postgres data tree).
        let (root, install, dest) = seed_install("leaks");
        let junk = [
            "config/jellyfin/data/plugins/Moonbase_1.0.0.0/Moonbase.dll",
            "config/jellyfin/data/plugins/Moonbase_1.0.0.0/helper.exe",
            "config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/index.html",
            "config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/assets/app.js",
            "config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/assets/app.css",
            "config/jellyfin/data/plugins/Moonbase_1.0.0.0/frontend/assets/font.woff2",
            "config/plex/Plug-ins/Foo.bundle/Contents/Code/__init__.py",
            "config/silo/postgres/base/16384/2619",
            "config/silo/postgres/PG_VERSION",
            "config/silo/redis/dump.rdb",
            "config/silo/meilisearch/data.ms/index",
        ];
        let keep = [
            "config/jellyfin/data/plugins/configurations/Moonbase.xml",
            "config/jellyfin/data/library.db",
            "config/plex/Plug-in Support/Preferences/foo.xml",
            "config/silo/config.yaml",
            "config/silo/settings.json",
            "config/lidarr/lidarr.db",
        ];
        for rel in junk.iter().chain(keep.iter()) {
            let path = install.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "x".repeat(4096)).unwrap();
        }
        let created = create_backup(&opts(&install, &dest)).unwrap();
        for rel in junk {
            assert!(!created.manifest.files.iter().any(|f| f.path == rel),
                "leaked into backup: {rel}");
        }
        for rel in keep {
            assert!(created.manifest.files.iter().any(|f| f.path == rel),
                "config dropped from backup: {rel}");
        }
        // Silo matrix row must not claim database/users are included.
        let silo = matrix_row("silo");
        assert!(!silo.included.contains(&"database".to_string()));
        assert!(silo.never.contains(&"postgres-data".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn realistic_catalog_trees_backup_exactly_the_config() {
        // End-to-end leak test replacing the size guard: build a
        // realistic config tree for every catalog service (plus
        // gluetun/watchtower), back it up, and require the manifest
        // to contain EXACTLY the config/DB/secret files — any bloat
        // leak or dropped config fails by name. Walk pruning (whole
        // excluded dirs) is exercised, not just file classification.
        let root = std::env::temp_dir()
            .join(format!("nyams-bk-trees-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let install = root.join("install");
        let dest = root.join("backups");
        fs::create_dir_all(&dest).unwrap();
        // (service, kept, dropped), paths relative to config/<svc>/.
        let trees: &[(&str, &[&str], &[&str])] = &[
            ("jellyfin",
             &["config/system.xml", "data/library.db", "data/jellyfin.db-wal",
               "data/playlists/favs/playlist.xml",
               "data/plugins/configurations/Jellyfin.Plugin.Tmdb.xml",
               "data/plugins/Moonbase_1.0.0.0/meta.json"],
             &["metadata/library/poster.jpg", "data/trickplay/x.bif", "cache/x.jpg",
               "log/log_20261224.log", "transcodes/x.ts", "poster.svg",
               "data/plugins/Moonbase_1.0.0.0/Moonbase.dll",
               "data/plugins/Moonbase_1.0.0.0/frontend/index.html",
               "data/plugins/Moonbase_1.0.0.0/frontend/assets/app.js",
               "data/plugins/Moonbase_1.0.0.0/frontend/assets/app.js.gz"]),
            ("ferrofin",
             &["config/system.xml", "data/library.db"],
             &["metadata/poster.jpg", "data/trickplay/x.bif",
               "data/plugins/Foo/frontend/index.html", "log/ferrofin.log"]),
            ("emby",
             &["config/system.xml", "data/library.db", "plugins/configurations/Foo.xml"],
             &["metadata/poster.jpg", "logs/embyserver.txt", "transcoding-temp/x.ts",
               "plugins/Foo/Foo.dll", "plugins/Foo/web/plugin.js"]),
            ("plex",
             &["Library/Application Support/Plex Media Server/Preferences.xml",
               "Library/Application Support/Plex Media Server/Plug-in Support/Databases/com.plexapp.plugins.library.db",
               "Library/Application Support/Plex Media Server/Plug-in Support/Preferences/foo.xml"],
             &["Library/Application Support/Plex Media Server/Metadata/Movies/poster.jpg",
               "Library/Application Support/Plex Media Server/Media/localhost/abc.bundle/Contents/thumb.jpg",
               "Library/Application Support/Plex Media Server/Cache/PhotoTranscoder/x.jpg",
               "Library/Application Support/Plex Media Server/Logs/Plex Media Server.log",
               "Library/Application Support/Plex Media Server/Plug-ins/Foo.bundle/Contents/Code/__init__.py"]),
            ("silo",
             &["config.yaml", "settings.json", "secrets/api-key"],
             &["postgres/base/16384/2619", "postgres/PG_VERSION", "redis/dump.rdb",
               "redis/appendonlydir/appendonly.aof.1.incr.aof",
               "meilisearch/data.ms/index", "data.ms/index", "dump.rdb",
               "cache/x", "logs/silo.log", "metadata/poster.jpg", "trickplay/x.bif"]),
            ("sonarr",
             &["config.xml", "sonarr.db", "sonarr.db-wal"],
             &["MediaCover/1/poster.jpg", "MediaCover/1/fanart.jpg", "logs/sonarr.txt",
               "logs.db", "Backups/sonarr_backup.zip", "movie.mkv"]),
            ("radarr",
             &["config.xml", "radarr.db"],
             &["MediaCover/1/poster.jpg", "logs/radarr.txt", "logs.db", "Backups/x.zip"]),
            ("lidarr",
             &["config.xml", "lidarr.db"],
             &["MediaCover/1/poster.jpg", "logs/lidarr.txt", "logs.db", "song.flac"]),
            ("prowlarr",
             &["config.xml", "prowlarr.db"],
             &["logs/prowlarr.txt", "logs.db", "cache/x", "Backups/x.zip"]),
            ("bazarr",
             &["config/config.yaml", "db/bazarr.db"],
             &["cache/x", "log/bazarr.log", "restore/bazarr_backup.zip",
               "subtitles/ep.srt"]),
            ("seerr",
             &["settings.json", "db/db.sqlite3"],
             &["logs/seerr.log", "cache/x", "images/poster.jpg"]),
            ("qbittorrent",
             &["qBittorrent/qBittorrent.conf",
               "qBittorrent/data/BT_backup/abc.fastresume",
               "qBittorrent/data/BT_backup/abc.torrent"],
             &["qBittorrent/data/logs/qbittorrent.log",
               "qBittorrent/data/GeoDB/dbip-country-lite.mmdb",
               "qBittorrent/data/incomplete/movie.mkv"]),
            ("sabnzbd",
             &["sabnzbd.ini", "admin/history1.db", "admin/queue1.sab"],
             &["downloads/complete/readme.txt", "downloads/incomplete/x.part",
               "logs/sabnzbd.log", "cache/x"]),
            ("flaresolverr", &[], &["config.json", "cache/x", "anything.db"]),
            ("holyarrs",
             &["secrets/api-key", "secrets/tmdb-token", "settings.json", "holyarrs.db"],
             &["MediaCover/1/poster.jpg", "metadata/poster.jpg", "trickplay/x.bif",
               "logs/holyarrs.log", "plugins/Foo/frontend/assets/app.js"]),
            ("unarr",
             &["secrets/api-key", "settings.json", "unarr.db"],
             &["MediaCover/1/poster.jpg", "metadata/poster.jpg", "cache/x",
               "logs/unarr.log"]),
            ("scryer",
             &["secrets/admin-password", "settings.json", "scryer.db"],
             &["MediaCover/1/poster.jpg", "images/poster.png", "trickplay/x.bif",
               "logs/scryer.log"]),
            ("recyclarr",
             &["recyclarr.yml", "includes/quality.yml"],
             &["resources/sonarr/quality.json", "logs/recyclarr.log", "cache/x"]),
            ("unpackerr",
             &["unpackerr.conf"],
             &["logs/unpackerr.log", "cache/x"]),
            ("gluetun",
             &["wireguard/wg0.conf"],
             &["servers.json", "forwarded_port", "servers/nordvpn.json"]),
            ("watchtower", &[], &["config.json", "cache/x", "anything.db"]),
        ];
        let mut expected: std::collections::BTreeSet<String> =
            [".env".to_string()].into_iter().collect();
        let write = |rel: &str| {
            let path = install.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "x".repeat(2048)).unwrap();
        };
        write(".env");
        // Install-root scratch never enters a config-only backup.
        write("transcode/session/chunk.ts");
        write("cache/thumb.jpg");
        for (svc, keep, drop) in trees {
            for rel in *keep {
                let path = format!("config/{svc}/{rel}");
                write(&path);
                expected.insert(path);
            }
            for rel in *drop {
                write(&format!("config/{svc}/{rel}"));
            }
        }
        let mut o = opts(&install, &dest);
        o.running_services = trees.iter()
            .filter(|(svc, _, _)| !matches!(*svc, "gluetun" | "watchtower"))
            .map(|(svc, _, _)| svc.to_string()).collect();
        let pre = preflight_backup(&o).unwrap();
        assert_eq!(pre.file_count, expected.len(), "{:?}", pre.warnings);
        assert!(pre.warnings.is_empty(), "{:?}", pre.warnings);
        let created = create_backup(&o).unwrap();
        let got: std::collections::BTreeSet<String> =
            created.manifest.files.iter().map(|f| f.path.clone()).collect();
        assert_eq!(got, expected,
            "leaked: {:?}; dropped: {:?}",
            got.difference(&expected).collect::<Vec<_>>(),
            expected.difference(&got).collect::<Vec<_>>());
        // Matrix names every service with state; stateless/removed
        // services contribute no files.
        let services: Vec<&str> =
            created.manifest.matrix.iter().map(|r| r.service.as_str()).collect();
        for svc in ["nyams", "jellyfin", "silo", "sonarr", "qbittorrent",
                    "sabnzbd", "holyarrs", "flaresolverr"] {
            assert!(services.contains(&svc), "{svc} missing from {services:?}");
        }
        assert!(!services.contains(&"watchtower"), "{services:?}");
        let dry = restore_dry_run(&created.archive).unwrap();
        assert!(dry.is_safe() && dry.warnings.is_empty(), "{dry:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn matrix_stamped_and_config_only_strict() {
        let (root, install, dest) = seed_install("stamp");
        let pre = preflight_backup(&opts(&install, &dest)).unwrap();
        // radarr running but no config: warned, still in matrix.
        assert!(pre.warnings.iter().any(|w| w.contains("radarr")), "{:?}", pre.warnings);
        let created = create_backup(&opts(&install, &dest)).unwrap();
        let m = verify_backup(&created.archive).unwrap();
        assert!(m.config_only);
        assert_eq!(m.total_bytes, m.files.iter().map(|f| f.size).sum::<u64>());
        assert!(!m.files.iter().any(|f| f.path.contains("metadata")),
            "metadata must never enter a config-only backup");
        let services: Vec<&str> = m.matrix.iter().map(|r| r.service.as_str()).collect();
        assert_eq!(services, ["nyams", "jellyfin", "radarr", "sonarr"]);
        let sonarr = m.matrix.iter().find(|r| r.service == "sonarr").unwrap();
        assert!(sonarr.included.contains(&"database".to_string()));
        assert!(sonarr.opt_in.iter().any(|t| t.contains("--media")));
        assert!(sonarr.never.contains(&"metadata".to_string()));
        // Markers: COMPLETE present naming the archive, STARTED gone.
        assert_eq!(marker_status(&created.archive), MarkerStatus::Complete);
        assert!(created.complete_marker.is_file());
        assert!(!started_marker_path(&created.archive).exists());
        let marker = fs::read_to_string(&created.complete_marker).unwrap();
        assert!(marker.contains("state=COMPLETE"), "{marker}");
        // Dry-run of a good backup: safe, no mutation.
        let before = fs::read(&created.archive).unwrap();
        let dry = restore_dry_run(&created.archive).unwrap();
        assert!(dry.is_safe(), "{dry:?}");
        assert_eq!(dry.unsafe_count, 0);
        assert_eq!(fs::read(&created.archive).unwrap(), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_env_refused_but_oversized_backup_proceeds() {
        let (root, install, dest) = seed_install("guard");
        // Missing .env: unrestorable config-only backup refused.
        fs::remove_file(install.join(".env")).unwrap();
        let err = preflight_backup(&opts(&install, &dest)).unwrap_err();
        assert!(err.to_string().contains(".env"), "{err}");
        assert!(create_backup(&opts(&install, &dest)).is_err());
        assert!(fs::read_dir(&dest).unwrap().next().is_none());
        fs::write(install.join(".env"), "SECRET=<redacted>\n").unwrap();
        // No size guard: a config tree past the old 512 MiB cap (sparse
        // DB, e.g. a genuinely huge library database) preflights and
        // backs up with no refusal and no size warning; the size is
        // simply reported in preflight/manifest.
        let big = install.join("config/sonarr/huge.db");
        let f = File::create(&big).unwrap();
        f.set_len(513 * 1024 * 1024).unwrap();
        drop(f);
        let pre = preflight_backup(&opts(&install, &dest)).unwrap();
        assert!(pre.total_bytes > 512 * 1024 * 1024, "{}", pre.total_bytes);
        assert!(!pre.warnings.iter().any(|w| w.to_ascii_lowercase().contains("size")),
            "{:?}", pre.warnings);
        // Create itself also proceeds. Release-only: hashing+gzip of
        // 513 MiB in a debug build takes ~35 s, and preflight above
        // (where the CLI used to refuse) plus the shared
        // `guard_collected` already pin the no-guard behaviour.
        #[cfg(not(debug_assertions))]
        {
            let created = create_backup(&opts(&install, &dest)).unwrap();
            assert_eq!(created.manifest.total_bytes, pre.total_bytes);
            assert!(created.manifest.files.iter()
                .any(|f| f.path == "config/sonarr/huge.db" && f.size > 512 * 1024 * 1024));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dry_run_counts_unsafe_entries_without_mutating() {
        let (root, install, dest) = seed_install("dryrun");
        let created = create_backup(&opts(&install, &dest)).unwrap();
        // Craft a hostile archive: manifest lies about config-only,
        // lists a metadata file + missing .env is fine here; members
        // include ../evil, a symlink-type member and a hash lie.
        let evil: &[u8] = b"pwned";
        let sha = |d: &[u8]| hex(&Sha256::digest(d));
        let manifest = format!(
            "format = 2\nnyams_version = \"x\"\ncreated_epoch = 1\n\
             install_dir = \"/x\"\nmedia_dir = \"/m\"\nincludes_media = false\n\
             running_services = []\nconfig_only = true\ntotal_bytes = {}\n\
             matrix\tnyams\t.env\t\tbackups\n\
             file\t.env\t3\t{}\t600\n\
             file\tconfig/jellyfin/metadata/poster.jpg\t{}\t{}\t644\n\
             file\tgone.txt\t4\t{}\t644\n",
            3 + evil.len() + 4, sha(b"env"), evil.len(), sha(evil), sha(b"gone"));
        let mut tar = Vec::new();
        let member = |tar: &mut Vec<u8>, name: &str, data: &[u8], typeflag: u8, mode: u32| {
            tar_header_raw(tar, name, "", data.len() as u64, mode, 0, typeflag).unwrap();
            tar.extend_from_slice(data);
            tar_pad(tar, data.len() as u64).unwrap();
        };
        member(&mut tar, MANIFEST_NAME, manifest.as_bytes(), b'0', 0o600);
        member(&mut tar, ".env", b"env", b'0', 0o600);
        member(&mut tar, "config/jellyfin/metadata/poster.jpg", evil, b'0', 0o644);
        member(&mut tar, "../evil", evil, b'0', 0o600);
        member(&mut tar, "link", evil, b'2', 0o777);
        tar.extend_from_slice(&[0u8; BLOCK * 2]);
        let hostile = root.join("hostile.tar.gz");
        {
            let f = File::create(&hostile).unwrap();
            let mut gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            gz.write_all(&tar).unwrap();
            gz.finish().unwrap();
        }
        let before = fs::read(&hostile).unwrap();
        let dry = restore_dry_run(&hostile).unwrap();
        assert!(!dry.is_safe());
        // Manifest itself is corrupt (config-only lie) so members are
        // additionally unverifiable; at minimum the traversal, link
        // type and manifest problems are each counted, not just one.
        assert!(dry.unsafe_count >= 3, "{dry:?}");
        let reasons: Vec<&str> = dry.unsafe_entries.iter().map(|e| e.reason.as_str()).collect();
        assert!(reasons.iter().any(|r| r.contains("unsafe") || r.contains("config_only")
            || r.contains("excluded")), "{reasons:?}");
        assert_eq!(fs::read(&hostile).unwrap(), before, "dry-run must not mutate");
        // STARTED-only marker makes even a good archive unsafe.
        fs::write(started_marker_path(&created.archive), "state=STARTED\n").unwrap();
        fs::remove_file(&created.complete_marker).unwrap();
        let dry = restore_dry_run(&created.archive).unwrap();
        assert!(!dry.is_safe());
        assert!(dry.unsafe_entries.iter().any(|e| e.reason.contains("STARTED")), "{dry:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_matrix_tampering_rejected() {
        let m = Manifest {
            format: 2, nyams_version: "x".into(), created_epoch: 1,
            install_dir: "/x".into(), media_dir: "/m".into(), includes_media: false,
            running_services: vec![],
            files: vec![FileEntry { path: "config/sonarr/config.xml".into(), size: 1,
                sha256: "a".repeat(64), mode: 0o644 }],
            config_only: true, total_bytes: 1, matrix: vec![matrix_row("nyams")],
        };
        // Matrix does not cover sonarr present in archive.
        assert!(parse_manifest(&manifest_text(&m)).is_err());
        let mut m2 = m.clone();
        m2.matrix.push(matrix_row("sonarr"));
        assert!(parse_manifest(&manifest_text(&m2)).is_ok());
        // total_bytes lie.
        let text = manifest_text(&m2).replace("total_bytes = 1", "total_bytes = 2");
        assert!(parse_manifest(&text).is_err());
        // Config-only lie: excluded path listed.
        let mut m3 = m2.clone();
        m3.files[0].path = "config/sonarr/metadata/poster.jpg".into();
        assert!(parse_manifest(&manifest_text(&m3)).is_err());
        // Legacy manifest (no new keys) still parses, matrix empty.
        let legacy = "format = 2\nnyams_version = \"x\"\ncreated_epoch = 1\n\
            install_dir = \"/x\"\nmedia_dir = \"/m\"\nincludes_media = false\n\
            running_services = []\n";
        let parsed = parse_manifest(legacy).unwrap();
        assert!(parsed.matrix.is_empty() && !parsed.config_only);
    }
}
