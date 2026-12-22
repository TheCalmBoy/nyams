//! Nyams backup v2: deterministic tar.gz + manifest + sha256 sidecar.
//! Deps: flate2 + sha2 only. Tar (ustar) and gzip framing are hand-rolled
//! strict parsers: reject-by-default, streaming, constant memory.
//! Design: ~/workspace/nyams-rust-backup-restore-destroy.md §1.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

pub const MANIFEST_NAME: &str = "nyams-manifest.toml";
const BLOCK: usize = 512;
const BUF: usize = 64 * 1024;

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
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;
fn io_err(ctx: impl Into<String>) -> impl Fn(io::Error) -> Error {
    let ctx = ctx.into();
    move |source| Error::Io { ctx: ctx.clone(), source }
}
fn corrupt<T>(m: impl Into<String>) -> Result<T> { Err(Error::Corrupt(m.into())) }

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
    /// Deterministic timestamp (SOURCE_DATE_EPOCH or now, caller's choice).
    pub epoch: u64,
    /// Relative paths under install_dir to exclude (e.g. "backups", "media").
    pub exclude: Vec<String>,
}

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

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

/// Collect regular files under root, sorted. Symlinks: followed only when the
/// canonical target stays inside root (stored as regular file); escaping or
/// dangling links are returned in `skipped`. Unreadable files abort: a partial
/// backup claiming completeness is the worst failure class.
type Collected = (Vec<(String, PathBuf, u32)>, Vec<String>);
fn collect(root: &Path, exclude: &[String]) -> Result<Collected> {
    let root_canon = fs::canonicalize(root).map_err(io_err(format!("install dir {}", root.display())))?;
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut unreadable = Vec::new();
    fn walk(dir: &Path, root: &Path, root_canon: &Path, exclude: &[String],
            files: &mut Vec<(String, PathBuf, u32)>, skipped: &mut Vec<String>,
            unreadable: &mut Vec<String>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(io_err(format!("read dir {}", dir.display())))?
            .collect::<io::Result<_>>().map_err(io_err("read dir entry"))?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let path = e.path();
            let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if exclude.iter().any(|x| rel == *x || rel.starts_with(&format!("{x}/"))) { continue; }
            let md = fs::symlink_metadata(&path).map_err(io_err(format!("stat {}", path.display())))?;
            if md.file_type().is_symlink() {
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(root_canon) && target.is_file() => {
                        let mode = fs::metadata(&target).map(|m| m.mode() & 0o777).unwrap_or(0o600);
                        files.push((rel, target, mode));
                    }
                    _ => skipped.push(rel),
                }
            } else if md.is_dir() {
                walk(&path, root, root_canon, exclude, files, skipped, unreadable)?;
            } else if md.is_file() {
                if rel.contains(['\t', '\n']) {
                    return Err(Error::Refused(format!("path contains tab/newline, cannot back up safely: {rel:?}")));
                }
                // Preflight readability before anything is stopped/written.
                match File::open(&path) { Ok(_) => {}, Err(_) => unreadable.push(rel.clone()) }
                files.push((rel, path, md.mode() & 0o777));
            } else {
                skipped.push(rel); // fifo/device/socket: never stored
            }
        }
        Ok(())
    }
    walk(root, root, &root_canon, exclude, &mut files, &mut skipped, &mut unreadable)?;
    if !unreadable.is_empty() {
        return Err(Error::Refused(format!(
            "unreadable files (container-owned? try `podman unshare`): {}", unreadable.join(", "))));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((files, skipped))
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

fn parse_manifest(text: &str) -> Result<Manifest> {
    let mut m = Manifest { format: 0, nyams_version: String::new(), created_epoch: 0,
        install_dir: String::new(), media_dir: String::new(), includes_media: false,
        running_services: Vec::new(), files: Vec::new() };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("file\t") {
            let p: Vec<&str> = rest.split('\t').collect();
            if p.len() != 4 { return corrupt(format!("bad manifest file line: {line:?}")); }
            let size: u64 = p[1].parse().map_err(|_| Error::Corrupt(format!("bad size in manifest: {line:?}")))?;
            if p[2].len() != 64 || !p[2].bytes().all(|b| b.is_ascii_hexdigit()) {
                return corrupt(format!("bad sha256 in manifest: {line:?}"));
            }
            let mode = u32::from_str_radix(p[3], 8).map_err(|_| Error::Corrupt(format!("bad mode in manifest: {line:?}")))?;
            if mode & !0o777 != 0 { return corrupt(format!("mode with setuid/sticky in manifest: {line:?}")); }
            check_rel_path(p[0])?;
            m.files.push(FileEntry { path: p[0].into(), size, sha256: p[2].into(), mode });
        } else if let Some((k, v)) = line.split_once(" = ") {
            let unq = |v: &str| v.trim().trim_matches('"').to_string();
            match k {
                "format" => m.format = v.parse().map_err(|_| Error::Corrupt("bad format".into()))?,
                "nyams_version" => m.nyams_version = unq(v),
                "created_epoch" => m.created_epoch = v.parse().unwrap_or(0),
                "install_dir" => m.install_dir = unq(v),
                "media_dir" => m.media_dir = unq(v),
                "includes_media" => m.includes_media = v == "true",
                "running_services" => m.running_services = v.trim_matches(['[', ']'])
                    .split(',').map(|x| x.trim().trim_matches('"').to_string())
                    .filter(|x| !x.is_empty()).collect(),
                _ => return corrupt(format!("unknown manifest key {k:?}")),
            }
        } else if !line.is_empty() {
            return corrupt(format!("bad manifest line: {line:?}"));
        }
    }
    if m.format != 2 { return corrupt(format!("unsupported backup format {}", m.format)); }
    let mut seen = std::collections::HashSet::new();
    for f in &m.files {
        if !seen.insert(&f.path) { return corrupt(format!("duplicate manifest path {}", f.path)); }
        if f.path == MANIFEST_NAME { return corrupt("manifest lists itself"); }
    }
    Ok(m)
}

fn check_rel_path(p: &str) -> Result<()> {
    if p.is_empty() || p.contains('\0') || p.starts_with('/') {
        return corrupt(format!("unsafe member path {p:?}"));
    }
    for c in Path::new(p).components() {
        if !matches!(c, Component::Normal(_)) {
            return corrupt(format!("unsafe member path {p:?}"));
        }
    }
    Ok(())
}

// ---------- ustar writing ----------
fn octal(buf: &mut [u8], val: u64) {
    let s = format!("{:0width$o}\0", val, width = buf.len() - 1);
    buf.copy_from_slice(s.as_bytes());
}
fn tar_header<W: Write>(w: &mut W, path: &str, size: u64, mode: u32, mtime: u64) -> Result<()> {
    let (name, prefix) = if path.len() <= 100 { (path, "") } else {
        // ustar prefix split at a '/' so name<=100, prefix<=155
        let mut split = None;
        for (i, _) in path.match_indices('/') {
            if i <= 155 && path.len() - i - 1 <= 100 { split = Some(i); }
        }
        match split { Some(i) => (&path[i + 1..], &path[..i]),
            None => return Err(Error::Refused(format!("path too long for ustar: {path}"))) }
    };
    let mut h = [0u8; BLOCK];
    h[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut h[100..108], mode as u64);
    octal(&mut h[108..116], 0); // uid
    octal(&mut h[116..124], 0); // gid
    octal(&mut h[124..136], size);
    octal(&mut h[136..148], mtime);
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0'; // regular file, always
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u64 = h.iter().map(|&b| b as u64).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    w.write_all(&h).map_err(io_err("write tar header"))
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
        if n == 0 { return corrupt("unexpected end of archive"); }
        if let Some(h) = hash.as_deref_mut() { h.update(&buf[..n]); }
        w.write_all(&buf[..n]).map_err(io_err("write member"))?;
        left -= n as u64;
    }
    Ok(())
}

fn fsync_dir(dir: &Path) {
    if let Ok(f) = File::open(dir) { let _ = f.sync_all(); }
}

/// Create a backup. Caller stops/restarts containers (StackGuard lives with
/// the podman module); this fn never touches containers. Destination must
/// already be validated (exists, writable, outside install/media).
pub fn create_backup(opts: &BackupOptions) -> Result<Created> {
    let (files, skipped) = collect(&opts.install_dir, &opts.exclude)?;
    let mut entries = Vec::with_capacity(files.len());
    for (rel, path, mode) in &files {
        let (sha, size) = sha256_file(path)?;
        entries.push(FileEntry { path: rel.clone(), size, sha256: sha, mode: *mode });
    }
    let manifest = Manifest { format: 2, nyams_version: opts.nyams_version.clone(),
        created_epoch: opts.epoch, install_dir: opts.install_dir.to_string_lossy().into(),
        media_dir: opts.media_dir.clone(), includes_media: opts.includes_media,
        running_services: opts.running_services.clone(), files: entries };
    let name = format!("nyams-backup-{}{}.tar.gz", if opts.includes_media { "full-" } else { "" }, opts.epoch);
    let final_path = opts.dest_dir.join(&name);
    let sidecar = opts.dest_dir.join(format!("{name}.sha256"));
    // Refuse before writing anything if the (predictable, epoch-based)
    // archive or sidecar name is already taken — symlink_metadata so a
    // pre-planted symlink, even dangling, counts as taken and is never
    // followed/truncated, and a same-second rerun never overwrites the
    // previous backup.
    for taken in [&final_path, &sidecar] {
        match fs::symlink_metadata(taken) {
            Ok(_) => return Err(Error::Refused(format!(
                "{} already exists; refusing to overwrite", taken.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(format!("stat {}", taken.display()))(e)),
        }
    }
    let partial = opts.dest_dir.join(format!("{name}.partial"));
    let out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&partial)
        .map_err(io_err(format!("create {} (already exists?)", partial.display())))?;
    let result = (|| -> Result<()> {
        let gz = flate2::write::GzEncoder::new(out, flate2::Compression::default());
        // flate2 GzEncoder writes mtime=0 by default via GzBuilder default header.
        let mut gz = gz;
        let mtext = manifest_text(&manifest);
        tar_header(&mut gz, MANIFEST_NAME, mtext.len() as u64, 0o600, opts.epoch)?;
        gz.write_all(mtext.as_bytes()).map_err(io_err("write manifest"))?;
        tar_pad(&mut gz, mtext.len() as u64)?;
        for ((rel, path, mode), entry) in files.iter().zip(&manifest.files) {
            tar_header(&mut gz, rel, entry.size, *mode, opts.epoch)?;
            let mut f = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
            // Re-hash while copying: file changed since preflight => abort,
            // never ship an archive whose manifest lies.
            let mut h = Sha256::new();
            copy_stream(&mut f, &mut gz, entry.size, Some(&mut h))?;
            if hex(&h.finalize()) != entry.sha256 {
                return Err(Error::Refused(format!("{rel} changed during backup; aborting")));
            }
            tar_pad(&mut gz, entry.size)?;
        }
        gz.write_all(&[0u8; BLOCK * 2]).map_err(io_err("write tar end"))?;
        let out = gz.finish().map_err(io_err("finish gzip"))?;
        out.sync_all().map_err(io_err("fsync backup"))?;
        Ok(())
    })();
    if let Err(e) = result { let _ = fs::remove_file(&partial); return Err(e); }
    // Sidecar first, O_EXCL (create_new): a symlink planted at the sidecar
    // name after the preflight makes this fail instead of being followed
    // and truncating its target; the archive is not published either.
    // Hash the .partial — rename does not change the bytes.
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
        if let Err(e) = fs::rename(&partial, &final_path) {
            let _ = fs::remove_file(&sidecar);
            return Err(io_err("rename backup into place")(e));
        }
        Ok(())
    })();
    if let Err(e) = publish { let _ = fs::remove_file(&partial); return Err(e); }
    fsync_dir(&opts.dest_dir);
    Ok(Created { archive: final_path, sidecar, manifest, skipped_symlinks: skipped })
}

// ---------- strict gzip + tar reading ----------
struct Crc32(u32);
impl Crc32 {
    fn new() -> Self { Crc32(0xffff_ffff) }
    fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 { crc = (crc >> 1) ^ (0xedb8_8320 & (0u32).wrapping_sub(crc & 1)); }
        }
        self.0 = crc;
    }
    fn finish(&self) -> u32 { self.0 ^ 0xffff_ffff }
}

/// Reader wrapper counting + CRC-ing everything the tar parser consumes.
struct Meter<R: Read> { inner: R, crc: Crc32, total: u64 }
impl<R: Read> Read for Meter<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.crc.update(&buf[..n]);
        self.total += n as u64;
        Ok(n)
    }
}

/// Open a gzip file strictly: parse header ourselves, deflate via flate2,
/// verify trailer CRC32+ISIZE and that nothing follows the gzip member.
/// Returns metered tar stream + a finisher closure data (trailer bytes are
/// read by `finish_gzip` after tar parsing drains the stream).
fn open_gzip(path: &Path) -> Result<(Meter<flate2::read::DeflateDecoder<File>>, File)> {
    let mut f = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
    let mut hdr = [0u8; 10];
    f.read_exact(&mut hdr).map_err(|_| Error::Corrupt("truncated gzip header".into()))?;
    if hdr[0] != 0x1f || hdr[1] != 0x8b || hdr[2] != 8 {
        return corrupt("not a gzip file");
    }
    let flg = hdr[3];
    if flg & 0xe0 != 0 { return corrupt("reserved gzip flags set"); }
    let skip = |f: &mut File, n: usize| -> Result<()> {
        io::copy(&mut Read::by_ref(f).take(n as u64), &mut io::sink())
            .map_err(io_err("skip gzip header"))?;
        Ok(())
    };
    if flg & 0x04 != 0 { // FEXTRA
        let mut b = [0u8; 2];
        f.read_exact(&mut b).map_err(|_| Error::Corrupt("truncated gzip extra".into()))?;
        skip(&mut f, u16::from_le_bytes(b) as usize)?;
    }
    for flag in [0x08u8, 0x10] { // FNAME, FCOMMENT: NUL-terminated
        if flg & flag != 0 {
            let mut b = [0u8; 1];
            loop {
                f.read_exact(&mut b).map_err(|_| Error::Corrupt("truncated gzip name/comment".into()))?;
                if b[0] == 0 { break; }
            }
        }
    }
    if flg & 0x02 != 0 { skip(&mut f, 2)?; } // FHCRC (not verified; trailer CRC covers data)
    // DeflateDecoder needs its own handle; dup via try_clone, then seek the
    // trailer handle to wherever deflate ends in finish_gzip.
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
    Ok(Some(TarMember { path, size: parse_octal(&h[124..136])?,
        mode: parse_octal(&h[100..108])? as u32, typeflag: h[156] }))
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

/// Verify the whole archive first; only then, if `extract_to` is set,
/// extract in a second pass. Nothing is written to staging until every
/// member hash, the member set, and the gzip CRC/ISIZE/trailer have all
/// checked out — a corrupt or crafted archive leaves staging untouched
/// instead of half-populated with unverified contents. The extract pass
/// re-verifies each member hash while writing and requires the manifest
/// to be identical to the verified one, so swapping the archive between
/// passes cannot smuggle unverified files in either. Costs a second
/// decompress+hash of the archive; that is the price of not trusting
/// streaming extraction. Pure read when extract_to=None.
pub fn verify_or_extract(path: &Path, extract_to: Option<&Path>) -> Result<Manifest> {
    let manifest = verify_pass(path, None, None)?;
    if let Some(dir) = extract_to {
        verify_pass(path, Some(dir), Some(&manifest))?;
    }
    Ok(manifest)
}

/// One streaming pass over the archive. With `extract_to`, also extract
/// regular files there (staging dir, must exist, mode-masked, .env forced
/// 0600); callers must have completed a verify-only pass first (see
/// `verify_or_extract`), and pass its manifest as `expect`.
fn verify_pass(path: &Path, extract_to: Option<&Path>, expect: Option<&Manifest>) -> Result<Manifest> {
    let (mut meter, trailer) = open_gzip(path)?;
    // header_len = current offset of trailer handle
    use std::io::Seek;
    let mut trailer = trailer;
    let header_len = trailer.stream_position().map_err(io_err("seek backup"))?;
    // First member must be the manifest.
    let first = read_header(&mut meter)?.ok_or_else(|| Error::Corrupt("empty archive".into()))?;
    if first.path != MANIFEST_NAME || !matches!(first.typeflag, b'0' | 0) {
        return corrupt(format!("first member is {:?}, expected {MANIFEST_NAME}", first.path));
    }
    if first.size > 16 * 1024 * 1024 { return corrupt("manifest implausibly large"); }
    let mut mtext = Vec::with_capacity(first.size as usize);
    copy_stream(&mut meter, &mut mtext, first.size, None)?;
    skip_pad(&mut meter, first.size)?;
    let manifest = parse_manifest(&String::from_utf8(mtext)
        .map_err(|_| Error::Corrupt("manifest not utf8".into()))?)?;
    // Extract pass only: the archive must still be the one that verified,
    // checked before any member is written.
    if let Some(expect) = expect {
        if *expect != manifest {
            return corrupt("archive changed between verify and extract passes");
        }
    }
    // Member sizes must equal the manifest exactly (checked below), so the
    // manifest bounds the whole uncompressed stream: headers + padded
    // member data + a capped tar tail. Anything beyond that is undeclared
    // expansion (gzip bomb padding) and is rejected at the drain below.
    // Checked arithmetic: a manifest whose declared sizes overflow is
    // corrupt, not a wrapped-around small bound.
    let padded = |size: u64| size.checked_add(BLOCK as u64 - 1).map(|s| s / BLOCK as u64 * BLOCK as u64);
    let mut stream_bound: u64 = BLOCK as u64; // manifest header
    stream_bound = padded(first.size).and_then(|p| stream_bound.checked_add(p))
        .ok_or_else(|| Error::Corrupt("manifest declared sizes overflow".into()))?;
    for f in &manifest.files {
        stream_bound = padded(f.size)
            .and_then(|p| stream_bound.checked_add(BLOCK as u64)?.checked_add(p))
            .ok_or_else(|| Error::Corrupt("manifest declared sizes overflow".into()))?;
    }
    let expected: BTreeMap<&str, &FileEntry> = manifest.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut seen = std::collections::HashSet::new();
    while let Some(member) = read_header(&mut meter)? {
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
        if !seen.insert(member.path.clone()) {
            return corrupt(format!("duplicate member {:?}", member.path));
        }
        let mut h = Sha256::new();
        let mut extracted: Option<PathBuf> = None;
        let copied = match extract_to {
            Some(dir) => {
                let dest = dir.join(&member.path);
                // Create parent dirs component by component, refusing any
                // pre-planted symlink component: create_dir_all would
                // happily create directories through a symlink pointing
                // outside staging before a canonical check could object.
                if let Some(parent) = Path::new(&member.path).parent() {
                    let mut cur = dir.to_path_buf();
                    for comp in parent.components() {
                        cur.push(comp);
                        match fs::symlink_metadata(&cur) {
                            Ok(md) if md.file_type().is_symlink() => {
                                return corrupt(format!(
                                    "member {:?} passes through symlinked dir {:?}", member.path, cur));
                            }
                            Ok(md) if md.is_dir() => {}
                            Ok(_) => return corrupt(format!(
                                "member {:?} parent {:?} is not a directory", member.path, cur)),
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                fs::create_dir(&cur)
                                    .map_err(io_err(format!("mkdir {}", cur.display())))?;
                            }
                            Err(e) => return Err(io_err(format!("stat {}", cur.display()))(e)),
                        }
                    }
                    // Defense in depth: canonical parent must stay in staging.
                    let canon = fs::canonicalize(dir.join(parent))
                        .map_err(io_err("canonicalize staging"))?;
                    let dir_canon = fs::canonicalize(dir).map_err(io_err("canonicalize staging"))?;
                    if !canon.starts_with(&dir_canon) {
                        return corrupt(format!("member {:?} escapes staging dir", member.path));
                    }
                }
                let mode = if member.path == ".env" { 0o600 } else { entry.mode & 0o777 };
                // create_new = O_EXCL: never follow a pre-planted symlink
                // at the destination, never overwrite an existing file.
                let mut out = OpenOptions::new().write(true).create_new(true).mode(mode)
                    .open(&dest).map_err(io_err(format!("create {}", dest.display())))?;
                extracted = Some(dest);
                copy_stream(&mut meter, &mut out, member.size, Some(&mut h))
                    .and_then(|()| out.sync_all().map_err(io_err("fsync extracted file")))
            }
            None => copy_stream(&mut meter, &mut io::sink(), member.size, Some(&mut h)),
        };
        // A member that fails to copy or re-hash during extraction (archive
        // swapped mid-pass, disk error) must not linger in staging as if
        // it were verified content.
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
    if seen.len() != manifest.files.len() {
        let missing: Vec<_> = manifest.files.iter().map(|f| &f.path).filter(|p| !seen.contains(*p)).collect();
        return corrupt(format!("members missing from archive: {missing:?}"));
    }
    // Drain deflate stream (tar end blocks already consumed as zeros may
    // leave buffered tail; read to EOF so CRC/ISIZE cover everything).
    // Cap the drain at the manifest-derived stream bound plus slack for
    // tar end/blocking-factor padding (writers pad to 20 blocks; 1 MiB is
    // generous): undeclared expansion past that is a gzip bomb, rejected
    // without decompressing it all.
    const MAX_TAR_TAIL: u64 = 1024 * 1024;
    let budget = stream_bound.saturating_add(MAX_TAR_TAIL).saturating_sub(meter.total);
    let drained = io::copy(&mut Read::by_ref(&mut meter).take(budget.saturating_add(1)), &mut io::sink())
        .map_err(|e| Error::Corrupt(format!("gzip stream: {e}")))?;
    if drained > budget {
        return corrupt("uncompressed stream exceeds manifest-declared size");
    }
    let total_in = meter.inner.total_in();
    finish_gzip(&meter, total_in, trailer, header_len)?;
    Ok(manifest)
}

pub fn verify_backup(path: &Path) -> Result<Manifest> { verify_or_extract(path, None) }

/// Check detached sidecar. Ok(true)=matches, Ok(false)=mismatch,
/// Ok(None)=no sidecar.
pub fn sidecar_status(archive: &Path) -> Result<Option<bool>> {
    let sidecar = archive.with_extension("tar.gz.sha256");
    let sidecar = if sidecar.exists() { sidecar } else {
        PathBuf::from(format!("{}.sha256", archive.display()))
    };
    if !sidecar.exists() { return Ok(None); }
    let text = fs::read_to_string(&sidecar).map_err(io_err("read sidecar"))?;
    let want = text.split_whitespace().next().unwrap_or("");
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
        if p.to_string_lossy().ends_with(".tar.gz") {
            out.push(Listed { size: e.metadata().map(|m| m.len()).unwrap_or(0),
                sidecar: if check_hashes { sidecar_status(&p)? } else { None }, path: p });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}
