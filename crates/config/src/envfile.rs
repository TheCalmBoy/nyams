//! Strict `.env` parser and atomic writer.
//!
//! Grammar (dotenv-compatible subset, no interpolation):
//! ```text
//! line   := blank | comment | assign
//! assign := ws* ("export" ws+)? KEY ws* '=' ws* value
//! value  := '"' dq '"' | "'" sq "'" | unquoted
//! ```
//! Double-quoted: `\"` `\\` `\$` escapes, `$$` unescapes to `$`. This is
//! the only form the writer emits (it doubles every `$`), so it is the
//! only form where `$$` is an escape. Single-quoted and unquoted values
//! are literal: a hand-written legacy `pa$$word` stays `pa$$word`
//! (Python's loader collapsed it, silently changing the password).
//! Single-quoted is also the escape hatch for a literal `${...}`.
//! Unquoted: trimmed; ` #` starts an inline comment. Unescaped `${...}`
//! outside single quotes is an error — no interpolation, ever.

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
    /// Non-fatal problems (duplicate key: last wins, as in Python).
    pub warnings: Vec<String>,
    /// Keys assigned more than once, in the order the duplicate
    /// assignment was seen (one entry per duplicate assignment).
    /// Structured form of the duplicate warnings, so consumers
    /// (doctor) never re-parse warning text or re-implement the
    /// grammar to find duplicates.
    pub duplicate_keys: Vec<String>,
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
        // `export KEY=...` and legacy `export<TAB>KEY=...`.
        let body = match trimmed.strip_prefix("export") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ => trimmed,
        };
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
        // Duplicate keys: last wins (Python dotenv semantics), with a
        // warning — a legacy .env with a repeated key must not brick
        // every command.
        let duplicate_of = seen.iter().find(|(k, _)| *k == key).map(|(_, first)| *first);
        if duplicate_of.is_none() {
            seen.push((key, lineno));
        }

        let raw_value = body[eq + 1..].trim_start();
        match parse_value(raw_value) {
            Ok((value, literal_brace_ok)) => {
                if !literal_brace_ok && value.contains("${") {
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
                if let Some(first) = duplicate_of {
                    out.duplicate_keys.push(key.to_string());
                    out.warnings.push(format!(
                        "{source}:{lineno}: duplicate key {key} (first set on line {first}); \
                         last value wins"
                    ));
                    if let Some(prev) = out.entries.iter_mut().find(|e| e.key == key) {
                        prev.value = value;
                        prev.line = lineno;
                        continue;
                    }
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

/// Returns (value, literal `${` allowed). `${` is literal only where
/// the author clearly meant it literally: single-quoted, or escaped as
/// `$${` in double quotes (what the writer emits for a `${` value that
/// also contains a single quote).
fn parse_value(raw: &str) -> Result<(String, bool), String> {
    if let Some(rest) = raw.strip_prefix('\'') {
        // Single-quoted: fully literal until closing quote.
        let Some(end) = rest.find('\'') else {
            return Err("unterminated single-quoted value".into());
        };
        check_trailing(&rest[end + 1..])?;
        return Ok((rest[..end].to_string(), true));
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut value = String::with_capacity(rest.len());
        let mut chars = rest.char_indices().peekable();
        // True while every `${` in `value` so far came from `$${`/`\${`.
        let mut brace_escaped = true;
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    check_trailing(&rest[i + 1..])?;
                    return Ok((value, brace_escaped));
                }
                '\\' => match chars.next() {
                    Some((_, '"')) => value.push('"'),
                    Some((_, '\\')) => value.push('\\'),
                    Some((_, '$')) => value.push('$'),
                    Some((_, other)) => {
                        return Err(format!(
                            "unsupported escape \\{other} in double-quoted value; \
                             single-quote the value for a literal"
                        ))
                    }
                    None => return Err("unterminated double-quoted value".into()),
                },
                '$' => {
                    // $$ -> $ (the writer doubles every $; podman-compose
                    // does the same collapse). A lone $ stays literal, and
                    // a lone ${ is interpolation syntax: flag it so the
                    // caller rejects it instead of guessing.
                    if matches!(chars.peek(), Some((_, '$'))) {
                        chars.next();
                    } else if matches!(chars.peek(), Some((_, '{'))) {
                        brace_escaped = false;
                    }
                    value.push('$');
                }
                _ => value.push(c),
            }
        }
        return Err("unterminated double-quoted value".into());
    }
    // Unquoted: literal (no $$ collapse — see module docs); inline
    // comment starts at whitespace + '#'.
    let mut end = raw.len();
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && i > 0 && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            end = i;
            break;
        }
    }
    Ok((raw[..end].trim_end().to_string(), false))
}

fn check_trailing(rest: &str) -> Result<(), String> {
    let rest = rest.trim();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err(format!("unexpected trailing characters after value: {rest:?}"))
    }
}

/// Quote a value for rendering. Normally double-quoted with `$`
/// doubled (compose + our parser collapse `$$` back to `$`). A value
/// containing `${` is single-quoted literal when it has no single
/// quote; with both, double-quoting still round-trips because the
/// doubled `$` makes the `${` escaped, which the parser accepts.
/// Only control characters are unrepresentable.
pub fn quote_value(value: &str) -> Result<String, String> {
    if value.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
        return Err("values may not contain control characters or newlines".into());
    }
    if value.contains("${") && !value.contains('\'') {
        return Ok(format!("'{value}'"));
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
    // Symlink refusal first: the same-content check must not follow a
    // planted symlink and report success for a file we refuse to write.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to write through symlinked file: {}", path.display()),
            ));
        }
        // No-op if unchanged; only read when sizes already match, so a
        // huge existing file is never slurped just to compare.
        if meta.is_file() && meta.len() == content.len() as u64 {
            if let Ok(existing) = fs::read_to_string(path) {
                if existing == content {
                    return Ok(false);
                }
            }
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
