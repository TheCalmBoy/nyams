//! Detection of a host-local qBittorrent's `qBittorrent.conf` (Qt INI), so
//! start/doctor can compare `.env` against what qBittorrent will actually
//! do: WebUI username, port, bind address, localhost-auth bypass.
//!
//! Only `WebUI\Username`, `WebUI\LocalHostAuth`, `WebUI\Port`, and
//! `WebUI\Address` under `[Preferences]` are extracted. Any key whose name
//! contains `password` is skipped before its value is bound, copied, or
//! formatted anywhere — there is deliberately no field that could hold it.
//!
//! `WebUI\LocalHostAuth` is inverted vs the UI checkbox: `false` means
//! bypass ON (no credentials from loopback); `true`/absent means auth is
//! required. Use [`QbittorrentLocalConfig::bypass_localhost_auth`] for
//! user-facing wording, not the raw field.
//!
//! Best-effort diagnostics, not a strict parser: missing/unreadable/
//! non-regular/oversized file is `None`; a malformed value leaves that
//! field `None` plus a warning instead of failing detection.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::envfile::MAX_FILE_BYTES;

pub const QBITTORRENT_DEFAULT_WEBUI_USERNAME: &str = "admin";
pub const QBITTORRENT_DEFAULT_WEBUI_PORT: u16 = 8080;
pub const QBITTORRENT_DEFAULT_WEBUI_ADDRESS: &str = "*";

/// `None` = absent or malformed (see `warnings`); use `effective_*` for defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QbittorrentLocalConfig {
    pub path: PathBuf,
    pub username: Option<String>,
    /// Raw `WebUI\LocalHostAuth`, inverted: `false` is bypass-on.
    pub localhost_auth: Option<bool>,
    pub port: Option<u16>,
    pub address: Option<String>,
    /// Malformed/duplicate wanted keys. Never contains a password value.
    pub warnings: Vec<String>,
}

impl QbittorrentLocalConfig {
    /// True when localhost auth is bypassed (`LocalHostAuth=false`).
    /// Absent key = auth required, so false.
    pub fn bypass_localhost_auth(&self) -> bool {
        self.localhost_auth == Some(false)
    }

    pub fn effective_username(&self) -> &str {
        self.username
            .as_deref()
            .unwrap_or(QBITTORRENT_DEFAULT_WEBUI_USERNAME)
    }

    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(QBITTORRENT_DEFAULT_WEBUI_PORT)
    }

    pub fn effective_address(&self) -> &str {
        self.address
            .as_deref()
            .unwrap_or(QBITTORRENT_DEFAULT_WEBUI_ADDRESS)
    }

    /// Exact, case-sensitive, like qBittorrent's login check. Skip the
    /// comparison when the configured username is empty.
    pub fn username_matches(&self, expected: &str) -> bool {
        self.effective_username() == expected
    }

    pub fn port_matches(&self, expected: u16) -> bool {
        self.effective_port() == expected
    }
}

/// Candidate `qBittorrent.conf` locations, priority order (first readable
/// regular file wins): `$XDG_CONFIG_HOME/qBittorrent/` (only when absolute
/// — relative XDG values are ignored, as Qt does), `~/.config/qBittorrent/`
/// (checked even when XDG points elsewhere; `path` says what matched),
/// then the Flatpak equivalent. Duplicates removed.
pub fn qbittorrent_conf_candidates(
    home: Option<&Path>,
    xdg_config_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(xdg) = xdg_config_home.filter(|p| p.is_absolute()) {
        push(xdg.join("qBittorrent").join("qBittorrent.conf"));
    }
    // A relative/empty HOME must not turn into cwd-relative candidates.
    if let Some(home) = home.filter(|p| p.is_absolute()) {
        push(
            home.join(".config")
                .join("qBittorrent")
                .join("qBittorrent.conf"),
        );
        push(
            home.join(".var")
                .join("app")
                .join("org.qbittorrent.qBittorrent")
                .join("config")
                .join("qBittorrent")
                .join("qBittorrent.conf"),
        );
    }
    out
}

/// Detect from the process environment (`HOME`, `XDG_CONFIG_HOME`). `None`
/// when no candidate is readable — the normal case when qBittorrent only
/// runs in the nyams stack.
pub fn detect_qbittorrent_local_config() -> Option<QbittorrentLocalConfig> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    detect_qbittorrent_local_config_in(home.as_deref(), xdg.as_deref())
}

pub fn detect_qbittorrent_local_config_in(
    home: Option<&Path>,
    xdg_config_home: Option<&Path>,
) -> Option<QbittorrentLocalConfig> {
    qbittorrent_conf_candidates(home, xdg_config_home)
        .iter()
        .find_map(|path| load_qbittorrent_local_config(path))
}

/// Load one `qBittorrent.conf`. `None` when missing, unreadable, not a
/// regular file (never block on a FIFO/device), or over the size cap.
/// Decoding is lossy: invalid UTF-8 elsewhere does not fail detection.
pub fn load_qbittorrent_local_config(path: &Path) -> Option<QbittorrentLocalConfig> {
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_FILE_BYTES {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    Some(parse_qbittorrent_conf(&text, path))
}

/// Parse Qt INI text. Keys honored only under `[Preferences]` or before
/// any section header; matching is case-insensitive, duplicates last-wins
/// with a warning. Password-named keys are skipped before their value
/// is touched.
pub fn parse_qbittorrent_conf(text: &str, path: &Path) -> QbittorrentLocalConfig {
    let mut out = QbittorrentLocalConfig {
        path: path.to_path_buf(),
        username: None,
        localhost_auth: None,
        port: None,
        address: None,
        warnings: Vec::new(),
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut in_preferences: Option<bool> = None;
    let mut seen: Vec<&'static str> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_preferences = Some(section.trim().eq_ignore_ascii_case("Preferences"));
            continue;
        }
        if in_preferences == Some(false) {
            continue;
        }
        let Some(eq) = line.find('=') else {
            continue; // not an assignment; not our file to police
        };
        let key = line[..eq].trim();
        // Never bind/copy/format a password value; runs before the value
        // slice is taken, and the allowlist means other keys' values are
        // likewise never stored.
        if key.to_ascii_lowercase().contains("password") {
            continue;
        }
        let canonical: &'static str = if key.eq_ignore_ascii_case("WebUI\\Username") {
            "WebUI\\Username"
        } else if key.eq_ignore_ascii_case("WebUI\\LocalHostAuth") {
            "WebUI\\LocalHostAuth"
        } else if key.eq_ignore_ascii_case("WebUI\\Port") {
            "WebUI\\Port"
        } else if key.eq_ignore_ascii_case("WebUI\\Address") {
            "WebUI\\Address"
        } else {
            continue;
        };
        if seen.contains(&canonical) {
            out.warnings.push(format!(
                "{}:{line_no}: duplicate {canonical}, last value wins",
                path.display()
            ));
        } else {
            seen.push(canonical);
        }
        let value = unquote(line[eq + 1..].trim());
        match canonical {
            "WebUI\\Username" => {
                out.username = non_empty(value);
            }
            "WebUI\\Address" => {
                out.address = non_empty(value);
            }
            "WebUI\\LocalHostAuth" => match parse_bool(&value) {
                Some(b) => out.localhost_auth = Some(b),
                None => {
                    out.localhost_auth = None;
                    out.warnings.push(format!(
                        "{}:{line_no}: {canonical} is not a boolean: {:?}",
                        path.display(),
                        truncate(&value)
                    ));
                }
            },
            _ => match value.parse::<u16>() {
                Ok(p) if p != 0 => out.port = Some(p),
                _ => {
                    out.port = None;
                    out.warnings.push(format!(
                        "{}:{line_no}: {canonical} is not a valid port (1-65535): {:?}",
                        path.display(),
                        truncate(&value)
                    ));
                }
            },
        }
    }
    out
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" | "1" => Some(true),
        "false" | "off" | "no" | "0" => Some(false),
        _ => None,
    }
}

/// Qt INI values may be double-quoted with backslash escapes; unquoted
/// values are literal (so a username like `DOMAIN\user` survives).
fn unquote(value: &str) -> String {
    let Some(inner) = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
    else {
        return value.to_string();
    };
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
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

fn truncate(value: &str) -> String {
    const MAX: usize = 32;
    if value.chars().count() <= MAX {
        value.to_string()
    } else {
        let head: String = value.chars().take(MAX).collect();
        format!("{head}…")
    }
}
