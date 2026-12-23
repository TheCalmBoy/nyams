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
}

#[derive(Debug)]
pub struct Created { pub archive: PathBuf, pub sidecar: PathBuf, pub manifest: Manifest, pub skipped_symlinks: Vec<String> }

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
        // FlareSolverr is stateless; nothing legitimate persists.
        Some("config") if parts.get(1) == Some(&"flaresolverr") => return true,
        Some("config") => {}
        _ => return false,
    }
    // Directory components: every component of a dir, all but the
    // last of a file. The service name itself (parts[1]) is never a
    // policy word, so start after it when present.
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
    let dir_parts = if is_dir { &parts[..] } else { &parts[..parts.len() - 1] };
    if dir_parts.iter().skip(2).any(|part| nyams_config::backup_excluded_dir(part)) {
        return true;
    }
    !is_dir
        && parts
            .last()
            .is_some_and(|name| nyams_config::backup_excluded_config_file(name))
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
    // Exact manifest size: refuse oversize before stopping; create re-checks.
    let mut manifest_bytes = format!(
        "format = 2\nnyams_version = {:?}\ncreated_epoch = {}\ninstall_dir = {:?}\n\
         media_dir = {:?}\nincludes_media = {}\nrunning_services = {:?}\n",
        opts.nyams_version, opts.epoch,
        opts.install_dir.to_string_lossy(), opts.media_dir,
        opts.includes_media, opts.running_services).len();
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
    Ok(Preflight { file_count: files.len(), total_bytes: total, skipped_symlinks: skipped })
}

fn manifest_text(m: &Manifest) -> String {
    let mut s = String::new();
    s += &format!("format = {}\nnyams_version = {:?}\ncreated_epoch = {}\ninstall_dir = {:?}\nmedia_dir = {:?}\nincludes_media = {}\nrunning_services = {:?}\n",
        m.format, m.nyams_version, m.created_epoch, m.install_dir, m.media_dir, m.includes_media, m.running_services);
    for f in &m.files {
        s += &format!("file\t{}\t{}\t{}\t{:o}\n", f.path, f.size, f.sha256, f.mode);
    }
    s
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
        running_services: Vec::new(), files: Vec::new() };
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
    for f in &m.files {
        if !seen.insert(&f.path) { return corrupt(format!("duplicate manifest path {}", f.path)); }
        if f.path == MANIFEST_NAME { return corrupt("manifest lists itself"); }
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
    let manifest = Manifest { format: 2, nyams_version: opts.nyams_version.clone(),
        created_epoch: opts.epoch, install_dir: opts.install_dir.to_string_lossy().into(),
        media_dir: opts.media_dir.clone(), includes_media: opts.includes_media,
        running_services: opts.running_services.clone(), files: entries };
    if manifest_text(&manifest).len() > MAX_MANIFEST_BYTES {
        return Err(Error::Refused(format!(
            "backup manifest exceeds {MAX_MANIFEST_BYTES} bytes ({} files); \
             refusing to create an unverifiable backup", manifest.files.len())));
    }
    let name = archive_name(opts);
    let final_path = opts.dest_dir.join(&name);
    let sidecar = opts.dest_dir.join(format!("{name}.sha256"));
    // Re-check after hashing: planted symlink/same-second name counts as
    // taken, never followed/overwritten.
    validate_opts(opts)?;
    // Pid-unique partial: crashed leftover must not block epoch forever;
    // O_EXCL refuses planted symlink.
    let partial = opts.dest_dir.join(format!("{name}.partial-{}", std::process::id()));
    let out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&partial)
        .map_err(io_err(format!("create {} (already exists?)", partial.display())))?;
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
    if let Err(e) = result { let _ = fs::remove_file(&partial); return Err(e); }
    // Sidecar first O_EXCL: planted symlink fails, target not truncated,
    // archive unpublished. Hash .partial; rename keeps bytes.
    let publish = (|| -> Result<()> {
        let (sha, _) = sha256_file(&partial)?;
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
        // Publish no-overwrite: hard-link, else no-replace rename (exFAT);
        // plain rename would clobber planted name/symlink.
        match fs::hard_link(&partial, &final_path) {
            Ok(()) => { let _ = fs::remove_file(&partial); }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&sidecar);
                return Err(Error::Refused(format!(
                    "{} already exists; refusing to overwrite", final_path.display())));
            }
            Err(_) => match rename_noreplace(&partial, &final_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&sidecar);
                    return Err(Error::Refused(format!(
                        "{} already exists; refusing to overwrite", final_path.display())));
                }
                Err(e) => {
                    let _ = fs::remove_file(&sidecar);
                    return Err(io_err("rename backup into place")(e));
                }
            },
        }
        Ok(())
    })();
    if let Err(e) = publish { let _ = fs::remove_file(&partial); return Err(e); }
    fsync_dir(&opts.dest_dir);
    Ok(Created { archive: final_path, sidecar, manifest, skipped_symlinks: skipped })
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
pub struct Listed { pub path: PathBuf, pub size: u64, pub sidecar: Option<bool> }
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
                sidecar: if check_hashes { sidecar_status(&p)? } else { None }, path: p });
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
}
