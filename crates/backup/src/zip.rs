//! Legacy `.zip` backup reading (strict; see below).

use super::{
    check_rel_path, corrupt, ensure_parent, extract_mode, hex, io_err, Crc32, Error,
    FileEntry, Manifest, Result, BUF,
};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

// Stored+deflate, zip64, central-directory driven; CRC/size verified
// full pass before extraction, re-verified while extracting (as tar).
// Encrypted/multi-disk/other codecs/symlink/unsafe paths refused.
// Manifest synthetic (format 1): hashes computed during verification.

pub(crate) fn is_zip(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && (&magic == b"PK\x03\x04" || &magic == b"PK\x05\x06" || &magic == b"PK\x07\x08")
}

struct ZipMember {
    path: String,
    method: u16,
    crc32: u32,
    compressed: u64,
    size: u64,
    mode: u32,
    local_offset: u64,
    is_dir: bool,
}

fn zip_u16(b: &[u8], off: usize) -> Result<u16> {
    b.get(off..off + 2)
        .map(|v| u16::from_le_bytes(v.try_into().unwrap()))
        .ok_or_else(|| Error::Corrupt("truncated zip structure".into()))
}
fn zip_u32(b: &[u8], off: usize) -> Result<u32> {
    b.get(off..off + 4)
        .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
        .ok_or_else(|| Error::Corrupt("truncated zip structure".into()))
}
fn zip_u64(b: &[u8], off: usize) -> Result<u64> {
    b.get(off..off + 8)
        .map(|v| u64::from_le_bytes(v.try_into().unwrap()))
        .ok_or_else(|| Error::Corrupt("truncated zip structure".into()))
}

fn read_at(f: &File, offset: u64, len: usize) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; len];
    f.read_exact_at(&mut buf, offset)
        .map_err(|_| Error::Corrupt("truncated zip archive".into()))?;
    Ok(buf)
}

fn zip_members(path: &Path) -> Result<Vec<ZipMember>> {
    let f = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
    let file_len = f.metadata().map_err(io_err("stat backup"))?.len();
    if file_len < 22 {
        return corrupt("zip archive too small");
    }
    // EOCD search: last 64KiB+22.
    let tail_len = file_len.min(65_557) as usize;
    let tail = read_at(&f, file_len - tail_len as u64, tail_len)?;
    let mut eocd = None;
    for i in (0..=tail_len - 22).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment = zip_u16(&tail, i + 20)? as usize;
            if i + 22 + comment == tail_len {
                eocd = Some(i);
                break;
            }
        }
    }
    let Some(eocd) = eocd else {
        return corrupt("zip end-of-central-directory not found");
    };
    let disk = zip_u16(&tail, eocd + 4)?;
    let cd_disk = zip_u16(&tail, eocd + 6)?;
    let mut count = zip_u16(&tail, eocd + 10)? as u64;
    let mut cd_size = zip_u32(&tail, eocd + 12)? as u64;
    let mut cd_offset = zip_u32(&tail, eocd + 16)? as u64;
    if disk != 0 || cd_disk != 0 {
        return corrupt("multi-disk zip archives are not supported");
    }
    if count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        let eocd_abs = file_len - tail_len as u64 + eocd as u64;
        if eocd_abs < 20 {
            return corrupt("zip64 locator missing");
        }
        let loc = read_at(&f, eocd_abs - 20, 20)?;
        if &loc[0..4] != b"PK\x06\x07" {
            return corrupt("zip64 locator missing");
        }
        if zip_u32(&loc, 4)? != 0 {
            return corrupt("multi-disk zip archives are not supported");
        }
        let rec_offset = zip_u64(&loc, 8)?;
        let rec = read_at(&f, rec_offset, 56)?;
        if &rec[0..4] != b"PK\x06\x06" {
            return corrupt("zip64 end-of-central-directory not found");
        }
        count = zip_u64(&rec, 32)?;
        cd_size = zip_u64(&rec, 40)?;
        cd_offset = zip_u64(&rec, 48)?;
    }
    if count > 1_000_000 {
        return corrupt("zip archive has implausibly many members");
    }
    if cd_offset.checked_add(cd_size).is_none_or(|end| end > file_len) {
        return corrupt("zip central directory out of bounds");
    }
    // CD larger than count entries explain = crafted allocation; bound
    // before read_at allocates.
    if cd_size < count * 46 || cd_size > count * (46 + 3 * 65_535) {
        return corrupt("zip central directory size does not match member count");
    }
    let cd = read_at(&f, cd_offset, cd_size as usize)?;
    let mut members = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut pos = 0usize;
    for _ in 0..count {
        if cd.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            return corrupt("bad zip central directory entry");
        }
        let flags = zip_u16(&cd, pos + 8)?;
        if flags & 0x1 != 0 {
            return corrupt("encrypted zip members are not supported");
        }
        let method = zip_u16(&cd, pos + 10)?;
        let crc32 = zip_u32(&cd, pos + 16)?;
        let mut compressed = zip_u32(&cd, pos + 20)? as u64;
        let mut size = zip_u32(&cd, pos + 24)? as u64;
        let name_len = zip_u16(&cd, pos + 28)? as usize;
        let extra_len = zip_u16(&cd, pos + 30)? as usize;
        let comment_len = zip_u16(&cd, pos + 32)? as usize;
        let disk_start = zip_u16(&cd, pos + 34)?;
        if disk_start != 0 {
            return corrupt("multi-disk zip archives are not supported");
        }
        let external_attr = zip_u32(&cd, pos + 38)?;
        let mut local_offset = zip_u32(&cd, pos + 42)? as u64;
        let name_bytes = cd
            .get(pos + 46..pos + 46 + name_len)
            .ok_or_else(|| Error::Corrupt("truncated zip member name".into()))?;
        let name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| Error::Corrupt("non-utf8 zip member name".into()))?;
        // Zip64 extra: values in order, only for 0xffffffff sentinels.
        let extra = cd
            .get(pos + 46 + name_len..pos + 46 + name_len + extra_len)
            .ok_or_else(|| Error::Corrupt("truncated zip extra field".into()))?;
        let mut epos = 0usize;
        while epos < extra.len() {
            if epos + 4 > extra.len() {
                return corrupt("truncated zip extra field");
            }
            let tag = zip_u16(extra, epos)?;
            let len = zip_u16(extra, epos + 2)? as usize;
            let body = extra
                .get(epos + 4..epos + 4 + len)
                .ok_or_else(|| Error::Corrupt("truncated zip extra field".into()))?;
            if tag == 0x0001 {
                let mut bpos = 0usize;
                for slot in [&mut size, &mut compressed, &mut local_offset] {
                    if *slot == 0xffff_ffff {
                        *slot = zip_u64(body, bpos)?;
                        bpos += 8;
                    }
                }
            }
            epos += 4 + len;
        }
        pos += 46 + name_len + extra_len + comment_len;
        // Backslash is not a zip separator (zipfile writes '/'), so such
        // members are crafted: literal extract restores flat file, other
        // extractors traverse. Refuse rather than guess.
        if name.contains('\\') {
            return corrupt(format!(
                "zip member {name:?} contains a backslash; refused"));
        }
        let is_dir = name.ends_with('/');
        let clean = name.trim_end_matches('/').to_string();
        check_rel_path(&clean)?;
        if !seen.insert(clean.clone()) {
            return corrupt(format!("duplicate zip member {clean:?}"));
        }
        // Unix mode in external attrs (0 = DOS-created).
        let unix_mode = external_attr >> 16;
        if unix_mode != 0 {
            let kind = unix_mode & 0o170000;
            if kind == 0o120000 {
                return corrupt(format!("zip member {clean:?} is a symlink; refused"));
            }
            if kind != 0 && kind != 0o100000 && kind != 0o040000 {
                return corrupt(format!("zip member {clean:?} is a special file; refused"));
            }
        }
        if is_dir && (size != 0 || compressed != 0) {
            return corrupt(format!("zip directory member {clean:?} carries data"));
        }
        if !is_dir && !matches!(method, 0 | 8) {
            return corrupt(format!(
                "zip member {clean:?} uses compression method {method}; only stored/deflate legacy backups are supported"
            ));
        }
        members.push(ZipMember {
            path: clean,
            method,
            crc32,
            compressed,
            size,
            mode: if unix_mode == 0 { 0o644 } else { unix_mode & 0o777 },
            local_offset,
            is_dir,
        });
    }
    if pos != cd.len() {
        return corrupt("zip central directory has trailing garbage");
    }
    if members.is_empty() {
        return corrupt("zip archive is empty");
    }
    let looks_like_nyams = members.iter().any(|m| {
        matches!(m.path.split('/').next(), Some(".env" | "podman-compose.yml" | "config"))
    });
    if !looks_like_nyams {
        return corrupt(
            "zip archive does not look like a nyams backup (no .env/podman-compose.yml/config at top level)",
        );
    }
    Ok(members)
}

/// Stream member to sink, verify size+CRC, return sha256. Bounded reader:
/// cannot expand past declared size.
fn zip_member_copy<W: Write>(
    f: &File,
    m: &ZipMember,
    sink: &mut W,
) -> Result<String> {
    let local = read_at(f, m.local_offset, 30)?;
    if &local[0..4] != b"PK\x03\x04" {
        return corrupt(format!("zip member {:?} has a bad local header", m.path));
    }
    // Local header must match validated central directory, else extractors
    // disagree on member identity.
    if zip_u16(&local, 8)? != m.method {
        return corrupt(format!(
            "zip member {:?} local method differs from central directory", m.path));
    }
    let name_len = zip_u16(&local, 26)? as u64;
    let extra_len = zip_u16(&local, 28)? as u64;
    let local_name_at = m
        .local_offset
        .checked_add(30)
        .ok_or_else(|| Error::Corrupt("zip member offset overflow".into()))?;
    let local_name = read_at(f, local_name_at, name_len as usize)?;
    if local_name != m.path.as_bytes() {
        return corrupt(format!(
            "zip member {:?} local name differs from central directory", m.path));
    }
    let data_offset = m
        .local_offset
        .checked_add(30 + name_len + extra_len)
        .ok_or_else(|| Error::Corrupt("zip member offset overflow".into()))?;
    struct RangeReader<'a> {
        f: &'a File,
        pos: u64,
        left: u64,
    }
    impl Read for RangeReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            use std::os::unix::fs::FileExt;
            if self.left == 0 {
                return Ok(0);
            }
            let want = (buf.len() as u64).min(self.left) as usize;
            let n = self.f.read_at(&mut buf[..want], self.pos)?;
            self.pos += n as u64;
            self.left -= n as u64;
            Ok(n)
        }
    }
    let range = RangeReader { f, pos: data_offset, left: m.compressed };
    enum MemberReader<'a> {
        Stored(RangeReader<'a>),
        Deflate(flate2::read::DeflateDecoder<RangeReader<'a>>),
    }
    impl Read for MemberReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self {
                MemberReader::Stored(r) => r.read(buf),
                MemberReader::Deflate(r) => r.read(buf),
            }
        }
    }
    let mut reader = match m.method {
        0 => MemberReader::Stored(range),
        8 => MemberReader::Deflate(flate2::read::DeflateDecoder::new(range)),
        _ => return corrupt(format!("unsupported zip method {}", m.method)),
    };
    let mut crc = Crc32::new();
    let mut hash = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; BUF];
    loop {
        let remaining = m.size.saturating_sub(total);
        let want = ((remaining + 1).min(BUF as u64)) as usize;
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| Error::Corrupt(format!("zip member {:?}: {e}", m.path)))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > m.size {
            return corrupt(format!("zip member {:?} expands past its declared size", m.path));
        }
        crc.update(&buf[..n]);
        hash.update(&buf[..n]);
        sink.write_all(&buf[..n]).map_err(io_err("write extracted member"))?;
    }
    if total != m.size {
        return corrupt(format!(
            "zip member {:?} size {total} != declared {}",
            m.path, m.size
        ));
    }
    // Consume compressed range exactly: trailing = undeclared data.
    let consumed = match &reader {
        MemberReader::Stored(r) => m.compressed - r.left,
        MemberReader::Deflate(r) => r.total_in(),
    };
    if consumed != m.compressed {
        return corrupt(format!(
            "zip member {:?} compressed size {consumed} != declared {}",
            m.path, m.compressed
        ));
    }
    if crc.finish() != m.crc32 {
        return corrupt(format!("zip member {:?} CRC32 mismatch", m.path));
    }
    Ok(hex(&hash.finalize()))
}

pub(crate) fn zip_verify_or_extract(path: &Path, extract_to: Option<&Path>) -> Result<Manifest> {
    let members = zip_members(path)?;
    let f = File::open(path).map_err(io_err(format!("open {}", path.display())))?;
    let mut files = Vec::new();
    for m in &members {
        if m.is_dir {
            continue;
        }
        let sha = zip_member_copy(&f, m, &mut io::sink())?;
        files.push(FileEntry { path: m.path.clone(), size: m.size, sha256: sha, mode: m.mode });
    }
    let total_bytes = files.iter().fold(0u64, |acc, e| acc.saturating_add(e.size));
    let manifest = Manifest {
        format: 1,
        nyams_version: "legacy (Python zip)".into(),
        created_epoch: 0,
        install_dir: String::new(),
        media_dir: String::new(),
        includes_media: files.iter().any(|e| e.path.starts_with("media/")),
        running_services: Vec::new(),
        files,
        // Legacy zip predates config-only/matrix: unknown, unenforced.
        config_only: false,
        total_bytes,
        matrix: Vec::new(),
    };
    // Pass 2 extract re-verifies; same symlinked-parent refusal as tar.
    if let Some(dir) = extract_to {
        let expect: std::collections::HashMap<&str, &str> = manifest
            .files
            .iter()
            .map(|e| (e.path.as_str(), e.sha256.as_str()))
            .collect();
        for m in &members {
            if m.is_dir {
                continue;
            }
            let dest = dir.join(&m.path);
            ensure_parent(dir, &m.path)?;
            let mode = extract_mode(&m.path, m.mode);
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&dest)
                .map_err(io_err(format!("create {}", dest.display())))?;
            let written = zip_member_copy(&f, m, &mut out)
                .and_then(|sha| {
                    if expect.get(m.path.as_str()).copied() != Some(sha.as_str()) {
                        return corrupt(format!(
                            "zip member {:?} changed between verify and extract passes",
                            m.path
                        ));
                    }
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&dest, fs::Permissions::from_mode(mode))
                        .map_err(io_err("chmod extracted file"))?;
                    out.sync_all().map_err(io_err("fsync extracted file"))
                });
            if let Err(e) = written {
                drop(out);
                let _ = fs::remove_file(&dest);
                return Err(e);
            }
        }
    }
    Ok(manifest)
}

