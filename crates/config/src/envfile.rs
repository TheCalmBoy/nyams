//! Strict `.env` parser and atomic writer.
//!
//! Grammar (dotenv-compatible subset, no interpolation):
//! ```text
//! line   := blank | comment | assign
//! assign := ws* ("export" ws+)? KEY ws* '=' ws* value
//! value  := '"' dq '"' | "'" sq "'" | unquoted
//! ```
//! Double-quoted: `\"` `\\` escapes, `$$` unescapes to `$` (compose compat).
//! Single-quoted: fully literal (escape hatch for passwords containing `$$`).
//! Unquoted: trimmed; ` #` starts an inline comment. `${...}` is an error
//! everywhere — no interpolation, ever.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

pub const MAX_FILE_BYTES: usize = 1 << 20;
pub const MAX_LINE_BYTES: usize = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: String,
    pub line: usize,
}

#[derive(Debug, Default)]
pub struct ParseOutcome {
    pub entries: Vec<Entry>,
    /// Comment and unknown-key lines, verbatim, in original order.
    /// Filled by the config layer for unknown keys; parser fills comments.
    pub preserved: Vec<String>,
    pub errors: Vec<String>,
}

fn valid_key(k: &str) -> bool {
    let mut chars = k.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn parse_env(text: &str, source: &str) -> ParseOutcome {
    let mut out = ParseOutcome::default();
    if text.len() > MAX_FILE_BYTES {
        out.errors
            .push(format!("{source}: file exceeds {MAX_FILE_BYTES} bytes"));
        return out;
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut seen: Vec<(&str, usize)> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.len() > MAX_LINE_BYTES {
            out.errors
                .push(format!("{source}:{lineno}: line exceeds {MAX_LINE_BYTES} bytes"));
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            out.preserved.push(line.to_string());
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some(eq) = body.find('=') else {
            out.errors
                .push(format!("{source}:{lineno}: expected KEY=value"));
            continue;
        };
        let key = body[..eq].trim();
        if !valid_key(key) {
            out.errors
                .push(format!("{source}:{lineno}: invalid key {key:?}"));
            continue;
        }
        if let Some((_, first)) = seen.iter().find(|(k, _)| *k == key) {
            out.errors.push(format!(
                "{source}:{lineno}: duplicate key {key} (first set on line {first})"
            ));
            continue;
        }
        seen.push((key, lineno));

        let raw_value = body[eq + 1..].trim_start();
        match parse_value(raw_value) {
            Ok(value) => {
                if value.contains("${") {
                    out.errors.push(format!(
                        "{source}:{lineno}:{key}: '${{...}}' interpolation is not supported; \
                         single-quote the value for a literal"
                    ));
                    continue;
                }
                if value.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
                    out.errors.push(format!(
                        "{source}:{lineno}:{key}: control characters are not allowed"
                    ));
                    continue;
                }
                out.entries.push(Entry {
                    key: key.to_string(),
                    value,
                    line: lineno,
                });
            }
            Err(msg) => out.errors.push(format!("{source}:{lineno}:{key}: {msg}")),
        }
    }
    out
}

fn parse_value(raw: &str) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix('\'') {
        // Single-quoted: literal until closing quote.
        let Some(end) = rest.find('\'') else {
            return Err("unterminated single-quoted value".into());
        };
        check_trailing(&rest[end + 1..])?;
        return Ok(rest[..end].to_string());
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut value = String::with_capacity(rest.len());
        let mut chars = rest.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    check_trailing(&rest[i + 1..])?;
                    return Ok(value);
                }
                '\\' => match chars.next() {
                    Some((_, '"')) => value.push('"'),
                    Some((_, '\\')) => value.push('\\'),
                    Some((_, other)) => {
                        return Err(format!("unsupported escape \\{other} in double-quoted value"))
                    }
                    None => return Err("unterminated double-quoted value".into()),
                },
                '$' => {
                    // $$ -> $ (podman-compose compat); lone $ stays literal.
                    let mut peek = chars.clone();
                    if matches!(peek.next(), Some((_, '$'))) {
                        chars = peek;
                    }
                    value.push('$');
                }
                _ => value.push(c),
            }
        }
        return Err("unterminated double-quoted value".into());
    }
    // Unquoted: inline comment starts at whitespace + '#'.
    let mut end = raw.len();
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && i > 0 && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            end = i;
            break;
        }
    }
    Ok(raw[..end].trim_end().replace("$$", "$"))
}

fn check_trailing(rest: &str) -> Result<(), String> {
    let rest = rest.trim();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err(format!("unexpected trailing characters after value: {rest:?}"))
    }
}

/// Quote a value for rendering. Double-quoted, `$` doubled for compose.
/// Rejects `${` and control characters (unrepresentable safely).
pub fn quote_value(value: &str) -> Result<String, String> {
    if value.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
        return Err("values may not contain control characters or newlines".into());
    }
    if value.contains("${") {
        return Err("values may not contain '${...}'".into());
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// Atomic write: same-dir temp (O_EXCL, 0600) -> fsync -> rename -> dir fsync.
/// Refuses to follow a symlinked target. No-op if content is unchanged.
pub fn atomic_write(path: &Path, content: &str) -> io::Result<bool> {
    if let Ok(existing) = fs::read_to_string(path) {
        if existing == content {
            return Ok(false);
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to write through symlinked file: {}", path.display()),
            ));
        }
    }
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();

    let mut tmp_path = None;
    let mut tmp_file = None;
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(".{name}.{}.{attempt}.tmp", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp_path, mut tmp_file) = match (tmp_path, tmp_file) {
        (Some(p), Some(f)) => (p, f),
        _ => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "temp file collision")),
    };
    let result = (|| -> io::Result<()> {
        tmp_file.write_all(content.as_bytes())?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        fs::rename(&tmp_path, path)?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result.map(|()| true)
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (line {})", self.key, self.line)
    }
}
