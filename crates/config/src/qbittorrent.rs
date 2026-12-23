//! Detection of a host-local (external-mode) qBittorrent's own config,
//! `qBittorrent.conf` (Qt QSettings INI), so start/doctor can compare what
//! nyams' `.env` believes against what qBittorrent will actually do:
//! WebUI username, port, bind address, and localhost-auth bypass.
//!
//! Only four keys are ever extracted, all from `[Preferences]`:
//! `WebUI\Username`, `WebUI\LocalHostAuth`, `WebUI\Port`,
//! `WebUI\Address`. Everything else is ignored, and any key whose name
//! contains `password` (e.g. `WebUI\Password_PBKDF2`, the legacy
//! `WebUI\Password_ha1`) is skipped before its value is bound, copied, or
//! formatted anywhere — the hash is never stored, returned, or logged.
//! There is deliberately no field that could hold it.
//!
//! Semantics that are easy to get backwards: qBittorrent's "Bypass
//! authentication for clients on localhost" checkbox is stored inverted,
//! as `WebUI\LocalHostAuth=false`. `false` means bypass ON (no
//! credentials needed from loopback); `true` or an absent key (the
//! default) means authentication is required even from localhost. Use
//! [`QbittorrentLocalConfig::bypass_localhost_auth`], not the raw field,
//! when wording user-facing output.
//!
//! This is best-effort diagnostics, not a strict parser: a missing,
//! unreadable, non-regular, or oversized file is `None`, and a malformed
//! value for one of the four keys leaves that field `None` plus a warning
//! instead of failing the whole detection.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::envfile::MAX_FILE_BYTES;

/// qBittorrent's built-in WebUI defaults, used when the conf omits a key.
pub const QBITTORRENT_DEFAULT_WEBUI_USERNAME: &str = "admin";
pub const QBITTORRENT_DEFAULT_WEBUI_PORT: u16 = 8080;
pub const QBITTORRENT_DEFAULT_WEBUI_ADDRESS: &str = "*";

/// The four WebUI facts extracted from a local `qBittorrent.conf`.
/// `None` means the key was absent (or malformed — see `warnings`); use
/// the `effective_*` accessors for qBittorrent's defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QbittorrentLocalConfig {
    /// File the values were read from (for "found at …" messaging).
    pub path: PathBuf,
    /// `WebUI\Username`, if set and non-empty.
    pub username: Option<String>,
    /// Raw `WebUI\LocalHostAuth`. Inverted vs. the UI checkbox: `false`
    /// is bypass-on. Prefer [`Self::bypass_localhost_auth`].
    pub localhost_auth: Option<bool>,
    /// `WebUI\Port`, if set to a valid 1..=65535 port.
    pub port: Option<u16>,
    /// `WebUI\Address` (bind address, e.g. `*` or `127.0.0.1`), if set
    /// and non-empty.
    pub address: Option<String>,
    /// Malformed/duplicate wanted keys, `path:line: …`. Never contains
    /// a password value; the only values echoed are the non-secret
    /// bool/port strings that failed to parse.
    pub warnings: Vec<String>,
}

impl QbittorrentLocalConfig {
    /// True when qBittorrent bypasses WebUI authentication for clients
    /// on localhost (`WebUI\LocalHostAuth=false`): no credentials are
    /// needed from loopback. Absent key = qBittorrent default = auth
    /// required, so this is false.
    pub fn bypass_localhost_auth(&self) -> bool {
        self.localhost_auth == Some(false)
    }

    /// Username qBittorrent will expect (`admin` when unset).
    pub fn effective_username(&self) -> &str {
        self.username
            .as_deref()
            .unwrap_or(QBITTORRENT_DEFAULT_WEBUI_USERNAME)
    }

    /// WebUI port qBittorrent will listen on (8080 when unset).
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(QBITTORRENT_DEFAULT_WEBUI_PORT)
    }

    /// WebUI bind address qBittorrent will use (`*` when unset).
    pub fn effective_address(&self) -> &str {
        self.address
            .as_deref()
            .unwrap_or(QBITTORRENT_DEFAULT_WEBUI_ADDRESS)
    }

    /// Does the username nyams has (e.g. `QBITTORRENT_EXTERNAL_USERNAME`)
    /// match the one qBittorrent expects? Exact, case-sensitive, like
    /// qBittorrent's own login check. Callers should skip the comparison
    /// entirely when their username is empty (nothing configured yet).
    pub fn username_matches(&self, expected: &str) -> bool {
        self.effective_username() == expected
    }

    /// Does the port nyams probes (e.g. from `QBITTORRENT_EXTERNAL_URL`)
    /// match the port qBittorrent's WebUI listens on?
    pub fn port_matches(&self, expected: u16) -> bool {
        self.effective_port() == expected
    }
}

/// Candidate locations for a host-local `qBittorrent.conf`, in priority
/// order (first readable regular file wins):
///
/// 1. `$XDG_CONFIG_HOME/qBittorrent/qBittorrent.conf` — only when
///    `xdg_config_home` is absolute (the XDG spec says relative values
///    are ignored, and Qt does so).
/// 2. `~/.config/qBittorrent/qBittorrent.conf` — the default when
///    `XDG_CONFIG_HOME` is unset. Still checked when XDG points
///    elsewhere: this is diagnostics, and `path` in the result says
///    which file actually matched.
/// 3. `~/.var/app/org.qbittorrent.qBittorrent/config/qBittorrent/qBittorrent.conf`
///    — the Flatpak sandbox equivalent of (2).
///
/// Duplicates (e.g. XDG_CONFIG_HOME == ~/.config) are removed.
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

/// Detect a host-local qBittorrent config from the process environment
/// (`HOME`, `XDG_CONFIG_HOME`). `None` when no candidate is a readable
/// regular file within the size cap — the normal case when qBittorrent
/// only runs in the nyams stack, or was never run on this host.
pub fn detect_qbittorrent_local_config() -> Option<QbittorrentLocalConfig> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    detect_qbittorrent_local_config_in(home.as_deref(), xdg.as_deref())
}

/// [`detect_qbittorrent_local_config`] with injected paths, for tests
/// and for callers that already resolved the user's home.
pub fn detect_qbittorrent_local_config_in(
    home: Option<&Path>,
    xdg_config_home: Option<&Path>,
) -> Option<QbittorrentLocalConfig> {
    qbittorrent_conf_candidates(home, xdg_config_home)
        .iter()
        .find_map(|path| load_qbittorrent_local_config(path))
}

/// Load and parse one `qBittorrent.conf`. `None` when it is missing,
/// unreadable, not a regular file (never block reading a FIFO/device),
/// or larger than the config size cap. Invalid UTF-8 elsewhere in the
/// file (e.g. a torrent save path) does not fail detection: decoding is
/// lossy and the four wanted keys are ASCII-shaped.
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

/// Parse `qBittorrent.conf` text (Qt INI). Keys are honored only under
/// `[Preferences]` or before any section header (hand-seeded files);
/// same-named keys under other sections are ignored. Key matching is
/// case-insensitive (hand edits), duplicate wanted keys are last-wins
/// with a warning, and `;`/`#` comment and blank lines are skipped.
/// Password-named keys are skipped before their value is touched.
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
    // None = before any section header (accept), Some(true) =
    // [Preferences] (accept), Some(false) = other section (ignore).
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
        // Never bind, copy, or format a password value. This runs before
        // the value slice is taken, and the allowlist below means every
        // other unrecognized key's value is likewise never stored.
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

/// Bound the length of a non-secret value echoed into a warning.
fn truncate(value: &str) -> String {
    const MAX: usize = 32;
    if value.chars().count() <= MAX {
        value.to_string()
    } else {
        let head: String = value.chars().take(MAX).collect();
        format!("{head}…")
    }
}
