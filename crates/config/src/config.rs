//! Typed configuration: one schema table drives parse, cast, defaults,
//! render, and unknown-key detection, so an existing `.env` loads
//! unchanged. No silent defaults on error: port 0 and enum typos are
//! errors with line numbers, all reported at once.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use std::collections::{BTreeMap, BTreeSet};

use crate::envfile::{atomic_write, parse_env, quote_value, MAX_FILE_BYTES};
use crate::proxy::{cast_proxies, cast_service_proxies};
use crate::registry::{
    allocate_media_ports, parse_connections, parse_lan_services, render_connections,
    resolve_connections, service_spec, ConnectionChoice, ConnectionOverride, MediaServer,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Local,
    External,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Local => "local",
            Mode::External => "external",
        }
    }
}

/// Injected host facts so defaults are testable (no import-time IO).
#[derive(Debug, Clone)]
pub struct DefaultsCtx {
    pub home: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub tz: String,
}

impl DefaultsCtx {
    pub fn detect() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let (uid, gid) = proc_ids();
        DefaultsCtx {
            home,
            uid,
            gid,
            tz: detect_timezone(),
        }
    }
    pub fn install_path(&self) -> PathBuf {
        self.home.join(".config").join("nyams")
    }
}

fn proc_ids() -> (u32, u32) {
    // std-only uid/gid: /proc/self/status Uid:/Gid: first field is real id.
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return (1000, 1000);
    };
    let get = |name: &str| {
        status
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(1000)
    };
    (get("Uid:"), get("Gid:"))
}

pub fn detect_timezone() -> String {
    if let Ok(tz) = std::env::var("TZ") {
        let tz = tz.trim().trim_start_matches(':');
        if !tz.is_empty()
            && tz.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_/+-".contains(c))
        {
            return tz.to_string();
        }
    }
    if let Ok(target) = fs::read_link("/etc/localtime") {
        let s = target.to_string_lossy();
        if let Some((_, zone)) = s.split_once("zoneinfo/") {
            let zone = zone.trim_matches('/');
            if !zone.is_empty() && !zone.contains("..") {
                return zone.to_string();
            }
        }
    }
    "UTC".to_string()
}

#[derive(Debug)]
pub struct ConfigError(pub Vec<String>);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for e in &self.0 {
            writeln!(f, "{e}")?;
        }
        Ok(())
    }
}
impl std::error::Error for ConfigError {}


fn cast_bool(v: &str) -> Result<bool, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" | "1" => Ok(true),
        "false" | "off" | "no" | "0" => Ok(false),
        _ => Err(format!(
            "expected a boolean (true/false/on/off/yes/no/1/0), got {v:?}"
        )),
    }
}
fn cast_u32(v: &str) -> Result<u32, String> {
    v.trim()
        .parse::<u32>()
        .map_err(|_| format!("expected a non-negative integer, got {v:?}"))
}
fn cast_port(v: &str) -> Result<u16, String> {
    match cast_u32(v)? {
        0 => Err("port 0 would pick a random port; set an explicit port 1-65535".into()),
        n if n <= 65535 => Ok(n as u16),
        n => Err(format!("port {n} is out of range 1-65535")),
    }
}
fn cast_ttl(v: &str) -> Result<Option<u32>, String> {
    if v.trim().is_empty() {
        return Ok(None);
    }
    match cast_u32(v)? {
        n @ 1..=720 => Ok(Some(n)),
        n => Err(format!("session TTL {n}h is out of range 1-720")),
    }
}
fn cast_ttl_req(v: &str) -> Result<u32, String> {
    cast_ttl(v)?.ok_or_else(|| "expected session TTL hours 1-720".to_string())
}
fn cast_string(v: &str) -> Result<String, String> {
    Ok(v.to_string())
}
fn cast_path(v: &str) -> Result<PathBuf, String> {
    if v.trim().is_empty() {
        return Err("expected a non-empty path".into());
    }
    Ok(PathBuf::from(v))
}
fn cast_mode(v: &str) -> Result<Mode, String> {
    // Case-insensitive: legacy spellings must not brick load.
    match v.trim().to_ascii_lowercase().as_str() {
        "local" => Ok(Mode::Local),
        "external" => Ok(Mode::External),
        _ => Err(format!(
            "expected \"local\" or \"external\", got {:?}",
            v.trim()
        )),
    }
}
fn cast_media_service(v: &str) -> Result<String, String> {
    // Case-insensitive and registry-driven: every registered media
    // server is a real compose service.
    match MediaServer::from_name(v) {
        Some(server) => Ok(server.as_str().to_string()),
        None => Err(format!(
            "expected one of {}, got {:?}",
            MediaServer::ALL
                .iter()
                .map(|s| format!("{:?}", s.as_str()))
                .collect::<Vec<_>>()
                .join(", "),
            v.trim()
        )),
    }
}
/// VAAPI for Jellyfin/Ferrofin: `auto` (default) passes `/dev/dri` only
/// when the host has one, `on` forces, `off` never. Boolean spellings
/// normalize to on/off so one canonical value round-trips.
fn cast_vaapi(v: &str) -> Result<String, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok("auto".to_string()),
        "on" | "true" | "yes" | "1" => Ok("on".to_string()),
        "off" | "false" | "no" | "0" => Ok("off".to_string()),
        _ => Err(format!(
            "expected \"auto\", \"on\" or \"off\", got {:?}",
            v.trim()
        )),
    }
}
/// Enabled media-server set, registry names case-insensitive. Empty or
/// `none` alone = explicitly none; duplicates/empty entries are errors,
/// never a silently repaired set.
fn cast_media_servers(v: &str) -> Result<Option<Vec<MediaServer>>, String> {
    let names: Vec<&str> = v.split(',').map(str::trim).collect();
    if names.iter().all(|n| n.is_empty()) {
        return Ok(Some(Vec::new()));
    }
    if names.len() == 1 && names[0].eq_ignore_ascii_case("none") {
        return Ok(Some(Vec::new()));
    }
    let mut out: Vec<MediaServer> = Vec::new();
    for name in names {
        if name.is_empty() {
            return Err("empty entry in media-server list".into());
        }
        if name.eq_ignore_ascii_case("none") {
            return Err("\"none\" (no media servers) cannot be combined with names".into());
        }
        let server = MediaServer::from_name(name).ok_or_else(|| {
            format!(
                "unknown media server {name:?}; expected one of {}",
                MediaServer::ALL
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        if out.contains(&server) {
            return Err(format!("media server {:?} listed more than once", server.as_str()));
        }
        out.push(server);
    }
    Ok(Some(out))
}
/// Empty/`none` = unset (legacy `MEDIA_SERVICE` when enabled, else first).
fn cast_primary_media_server(v: &str) -> Result<Option<MediaServer>, String> {
    let v = v.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    MediaServer::from_name(v).map(Some).ok_or_else(|| {
        format!(
            "expected one of {}, got {v:?}",
            MediaServer::ALL
                .iter()
                .map(|s| format!("{:?}", s.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}
/// Persisted allocated host port: empty = unset, allocator fills it and
/// the next save persists it.
fn cast_opt_port(v: &str) -> Result<Option<u16>, String> {
    if v.trim().is_empty() {
        return Ok(None);
    }
    cast_port(v).map(Some)
}
fn cast_arr_stack(v: &str) -> Result<String, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        s @ ("arr" | "holyarrs" | "unarr" | "scryer") => Ok(s.to_string()),
        _ => Err(format!("expected arr, holyarrs, unarr or scryer, got {:?}", v.trim())),
    }
}
/// `CONNECTIONS` pins, stored canonicalized; empty = every dependent
/// follows its role default (primary / first enabled). Validation is
/// the registry's — static impossibilities error at load, a pin to a
/// disabled provider does not (kept for re-enable, resolver warns).
fn cast_connections(v: &str) -> Result<String, String> {
    Ok(render_connections(&parse_connections(v)?))
}
fn cast_holyarrs_metadata(v: &str) -> Result<String, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        s @ ("own" | "full") => Ok(s.to_string()),
        "off" => Err("HOLYARRS_METADATA_MODE=off is broken upstream (add/request/migrate silently create nothing); use own with HOLYARRS_TMDB_TOKEN, or full for hosted".into()),
        _ => Err(format!("expected own or full, got {:?}", v.trim())),
    }
}
fn cast_vpn_type(v: &str) -> Result<String, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        s @ ("openvpn" | "wireguard") => Ok(s.to_string()),
        _ => Err(format!(
            "expected \"openvpn\" or \"wireguard\", got {:?}",
            v.trim()
        )),
    }
}
fn cast_url(v: &str) -> Result<String, String> {
    let v = v.trim();
    if v.is_empty() {
        return Ok(String::new());
    }
    let rest = v
        .strip_prefix("http://")
        .or_else(|| v.strip_prefix("https://"))
        .ok_or_else(|| format!("expected an http:// or https:// URL, got {v:?}"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Userinfo check before any error that echoes the URL: an empty-host
    // URL can still carry a password.
    if host.contains('@') {
        return Err(
            "URL must not contain userinfo (user:password@host); \
             put credentials in the dedicated username/password/API-key fields instead"
                .to_string(),
        );
    }
    if host.is_empty() {
        return Err("URL has no host".to_string());
    }
    // Userinfo is rejected, never stripped or forwarded: downstream
    // parsers drop it, other paths would carry it into URLs/logs/errors.
    // Credentials belong in the dedicated fields. The error must not echo
    // the URL — it contains the secret being rejected. `@` in path/query
    // is not userinfo and stays legal.
    Ok(v.to_string())
}


fn r_bool(v: &bool) -> String {
    if *v { "true" } else { "false" }.to_string()
}
fn r_u32(v: &u32) -> String {
    v.to_string()
}
fn r_port(v: &u16) -> String {
    v.to_string()
}
#[allow(clippy::ptr_arg)]
fn r_str(v: &String) -> String {
    v.clone()
}
#[allow(clippy::ptr_arg)]
fn r_path(v: &PathBuf) -> String {
    v.to_string_lossy().into_owned()
}
fn r_mode(v: &Mode) -> String {
    v.as_str().to_string()
}
fn r_opt_u32(v: &Option<u32>) -> Option<String> {
    v.map(|n| n.to_string())
}
fn r_media_servers(v: &Option<Vec<MediaServer>>) -> Option<String> {
    v.as_ref().map(|set| {
        set.iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(",")
    })
}
fn r_primary_media_server(v: &Option<MediaServer>) -> Option<String> {
    v.map(|s| s.as_str().to_string())
}
fn r_opt_port(v: &Option<u16>) -> Option<String> {
    v.map(|n| n.to_string())
}
/// Unset optional string key: omitted on render, so adding the key
/// to the schema never rewrites an existing `.env` that lacks it.
#[allow(clippy::ptr_arg)]
fn r_opt_string(v: &String) -> Option<String> {
    if v.is_empty() { None } else { Some(v.clone()) }
}

// Schema table: field, KEY, type, default(ctx), cast, render, secret.
// Render returns None to omit an unset optional key.

macro_rules! schema {
    ($( $field:ident, $key:literal, $ty:ty, $default:expr, $cast:expr, $render:expr, $secret:literal );* $(;)?) => {
        #[derive(Clone, PartialEq)]
        pub struct Config {
            $( pub $field: $ty, )*
            pub unknown: Vec<(String, String, usize)>,
            pub comments: Vec<String>,
            pub warnings: Vec<String>,
            /// Process-env overrides applied at load. Runtime sees the env
            /// value; `render` writes the file value back, so a one-off shell
            /// export is never silently persisted by an unrelated save. An
            /// explicit change after load does persist.
            pub env_overrides: Vec<(String, Option<String>, Option<String>)>,
            /// Loaded `.env` still carried the legacy qBittorrent password
            /// alias: in-memory config holds the canonical field, but the
            /// file keeps the duplicate until the next save, so start/save
            /// persist the dedupe even when nothing else changed.
            pub legacy_qbittorrent_password_present: bool,
        }

        impl Config {
            pub fn defaults(ctx: &DefaultsCtx) -> Self {
                Config {
                    $( $field: { let d: $ty = $default(ctx); d }, )*
                    unknown: Vec::new(),
                    comments: Vec::new(),
                    warnings: Vec::new(),
                    env_overrides: Vec::new(),
                    legacy_qbittorrent_password_present: false,
                }
            }

            /// Every schema key, from the same table that drives parse/render
            /// — the single source other crates must use, not a stale copy.
            pub const KNOWN_KEYS: &'static [&'static str] = &[ $( $key, )* ];

            pub fn known_keys() -> &'static [&'static str] {
                Self::KNOWN_KEYS
            }

            /// Schema redaction flag for a key — the manifest's
            /// per-field `secret` must match this (tested), so the
            /// settings form can never render a secret unmasked.
            pub fn is_secret_key(key: &str) -> bool {
                match key {
                    $( $key => $secret, )*
                    _ => false,
                }
            }

            fn set(&mut self, key: &str, value: &str) -> Result<bool, String> {
                match key {
                    $( $key => { self.$field = ($cast)(value)?; Ok(true) } )*
                    _ => Ok(false),
                }
            }

            fn entries(&self) -> Vec<(&'static str, Option<String>, bool)> {
                vec![ $( ($key, ($render)(&self.$field), $secret), )* ]
            }
        }
    };
}

fn some<T>(f: fn(&T) -> String) -> impl Fn(&T) -> Option<String> {
    move |v| Some(f(v))
}

schema! {
    puid, "PUID", u32, |c: &DefaultsCtx| c.uid, cast_u32, some(r_u32), false;
    pgid, "PGID", u32, |c: &DefaultsCtx| c.gid, cast_u32, some(r_u32), false;
    tz, "TZ", String, |c: &DefaultsCtx| c.tz.clone(), cast_string, some(r_str), false;
    media_directory, "MEDIA_DIRECTORY", PathBuf, |c: &DefaultsCtx| c.home.join("media").join("nyams"), cast_path, some(r_path), false;
    install_directory, "INSTALL_DIRECTORY", PathBuf, |c: &DefaultsCtx| c.install_path(), cast_path, some(r_path), false;
    media_service, "MEDIA_SERVICE", String, |_: &DefaultsCtx| "jellyfin".into(), cast_media_service, some(r_str), false;
    // Enabled set + primary + persisted ports; `MEDIA_SERVICE` mirrors the
    // primary. Defaults are the migrated shape; `from_str` resets these to
    // unset so a legacy .env migrates from MEDIA_SERVICE instead.
    media_servers_enabled, "MEDIA_SERVERS_ENABLED", Option<Vec<MediaServer>>, |_: &DefaultsCtx| Some(vec![MediaServer::Jellyfin]), cast_media_servers, r_media_servers, false;
    primary_media_server, "PRIMARY_MEDIA_SERVER", Option<MediaServer>, |_: &DefaultsCtx| Some(MediaServer::Jellyfin), cast_primary_media_server, r_primary_media_server, false;
    jellyfin_port, "JELLYFIN_PORT", Option<u16>, |_: &DefaultsCtx| Some(8096), cast_opt_port, r_opt_port, false;
    ferrofin_port, "FERROFIN_PORT", Option<u16>, |_: &DefaultsCtx| None, cast_opt_port, r_opt_port, false;
    emby_port, "EMBY_PORT", Option<u16>, |_: &DefaultsCtx| None, cast_opt_port, r_opt_port, false;
    plex_port, "PLEX_PORT", Option<u16>, |_: &DefaultsCtx| None, cast_opt_port, r_opt_port, false;
    silo_port, "SILO_PORT", Option<u16>, |_: &DefaultsCtx| None, cast_opt_port, r_opt_port, false;
    media_server_enabled, "MEDIA_SERVER_ENABLED", bool, |_: &DefaultsCtx| true, cast_bool, some(r_bool), false;
    media_server_mode, "MEDIA_SERVER_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    media_server_external_url, "MEDIA_SERVER_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    ferrofin_admin_password, "FERROFIN_ADMIN_PASSWORD", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    media_vaapi, "MEDIA_VAAPI", String, |_: &DefaultsCtx| "auto".into(), cast_vaapi, some(r_str), false;
    silo_secret_key, "SILO_SECRET_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    prowlarr_mode, "PROWLARR_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    prowlarr_enabled, "PROWLARR_ENABLED", bool, |_: &DefaultsCtx| true, cast_bool, some(r_bool), false;
    external_prowlarr_url, "EXTERNAL_PROWLARR_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    external_prowlarr_api_key, "EXTERNAL_PROWLARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    sonarr_prowlarr_url, "SONARR_PROWLARR_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    radarr_prowlarr_url, "RADARR_PROWLARR_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    lidarr_prowlarr_url, "LIDARR_PROWLARR_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    sonarr_mode, "SONARR_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    sonarr_enabled, "SONARR_ENABLED", bool, |_: &DefaultsCtx| true, cast_bool, some(r_bool), false;
    sonarr_external_url, "SONARR_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    sonarr_external_api_key, "SONARR_EXTERNAL_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    radarr_mode, "RADARR_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    radarr_enabled, "RADARR_ENABLED", bool, |_: &DefaultsCtx| true, cast_bool, some(r_bool), false;
    radarr_external_url, "RADARR_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    radarr_external_api_key, "RADARR_EXTERNAL_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    lidarr_mode, "LIDARR_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    lidarr_enabled, "LIDARR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    lidarr_external_url, "LIDARR_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    lidarr_external_api_key, "LIDARR_EXTERNAL_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    bazarr_mode, "BAZARR_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    bazarr_enabled, "BAZARR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    bazarr_external_url, "BAZARR_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    bazarr_external_api_key, "BAZARR_EXTERNAL_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    qbittorrent_mode, "QBITTORRENT_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    qbittorrent_enabled, "QBITTORRENT_ENABLED", bool, |_: &DefaultsCtx| true, cast_bool, some(r_bool), false;
    qbittorrent_external_url, "QBITTORRENT_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    qbittorrent_external_username, "QBITTORRENT_EXTERNAL_USERNAME", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    qbittorrent_external_remote_path, "QBITTORRENT_EXTERNAL_REMOTE_PATH", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    qbittorrent_external_local_path, "QBITTORRENT_EXTERNAL_LOCAL_PATH", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    // ONE canonical qBittorrent password, both modes. The external-password
    // key is a legacy alias only: parsed/migrated in `from_str`, never a
    // schema field, never rendered back.
    qbittorrent_password, "QBITTORRENT_PASSWORD", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    sabnzbd_mode, "SABNZBD_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    sabnzbd_enabled, "SABNZBD_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    sabnzbd_external_url, "SABNZBD_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    sabnzbd_api_key, "SABNZBD_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    flaresolverr_mode, "FLARESOLVERR_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    flaresolverr_enabled, "FLARESOLVERR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    flaresolverr_external_url, "FLARESOLVERR_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
    watchtower_enabled, "WATCHTOWER_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    watchtower_opt_in, "WATCHTOWER_OPT_IN", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    seerr_enabled, "SEERR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    holyarrs_enabled, "HOLYARRS_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    unarr_enabled, "UNARR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    scryer_enabled, "SCRYER_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    primary_arr_stack, "PRIMARY_ARR_STACK", String, |_: &DefaultsCtx| "arr".into(), cast_arr_stack, some(r_str), false;
    // Per-dependent provider pins (`seerr.media-server=ferrofin`);
    // unset = follow primary/first-enabled. Omitted when empty, so
    // existing .env files render byte-identical and an older binary
    // preserves the key as unknown on rollback.
    connections, "CONNECTIONS", String, |_: &DefaultsCtx| String::new(), cast_connections, r_opt_string, false;
    holyarrs_port, "HOLYARRS_PORT", Option<u16>, |_: &DefaultsCtx| None, cast_opt_port, r_opt_port, false;
    scryer_port, "SCRYER_PORT", Option<u16>, |_: &DefaultsCtx| None, cast_opt_port, r_opt_port, false;
    holyarrs_metadata_mode, "HOLYARRS_METADATA_MODE", String, |_: &DefaultsCtx| "own".into(), cast_holyarrs_metadata, some(r_str), false;
    // Persisted once Clash fake-ip DNS is detected (provision), so
    // compose regeneration keeps emitting HOLYARRS_ALLOW_FAKEIP=1.
    holyarrs_allow_fakeip, "HOLYARRS_ALLOW_FAKEIP", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    holyarrs_tmdb_token, "HOLYARRS_TMDB_TOKEN", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    holyarrs_api_key, "HOLYARRS_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    holyarrs_owner_password, "HOLYARRS_OWNER_PASSWORD", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    scryer_admin_password, "SCRYER_ADMIN_PASSWORD", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    subtitle_languages, "SUBTITLE_LANGUAGES", String, |_: &DefaultsCtx| "en".into(), cast_string, some(r_str), false;
    jellyfin_api_key, "JELLYFIN_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    holyarrs_oldapp_sonarr_key, "HOLYARRS_OLDAPP_SONARR_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    holyarrs_oldapp_radarr_key, "HOLYARRS_OLDAPP_RADARR_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    scryer_api_key, "SCRYER_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    scryer_smg_ack, "SCRYER_SMG_ACK", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    unpackerr_enabled, "UNPACKERR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    recyclarr_enabled, "RECYCLARR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    recyclarr_api_key, "RECYCLARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    custom_services_disabled, "CUSTOM_SERVICES_DISABLED", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    lan_services, "LAN_SERVICES", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    proxies, "PROXIES", String, |_: &DefaultsCtx| String::new(), cast_proxies, some(r_str), true;
    service_proxies, "SERVICE_PROXIES", String, |_: &DefaultsCtx| String::new(), cast_service_proxies, some(r_str), false;
    image_overrides, "NYAMS_IMAGE_OVERRIDES", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    vpn_service, "VPN_SERVICE", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    vpn_type, "VPN_TYPE", String, |_: &DefaultsCtx| "openvpn".into(), cast_vpn_type, some(r_str), false;
    vpn_user, "VPN_USER", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    vpn_password, "VPN_PASSWORD", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    wireguard_private_key, "WIREGUARD_PRIVATE_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    vpn_port_forwarding, "VPN_PORT_FORWARDING", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    port_forwarding, "PORT_FORWARDING", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    vpn_port_forwarding_provider, "VPN_PORT_FORWARDING_PROVIDER", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    use_vpn, "USE_VPN", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    use_prowlarr_vpn, "USE_PROWLARR_VPN", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    use_sabnzbd_vpn, "USE_SABNZBD_VPN", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    podman_sock, "PODMAN_SOCK", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    sonarr_api_key, "SONARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    radarr_api_key, "RADARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    prowlarr_api_key, "PROWLARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    bazarr_api_key, "BAZARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    lidarr_api_key, "LIDARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    admin_password, "NYAMS_ADMIN_PASSWORD", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    dashboard_host, "NYAMS_DASHBOARD_HOST", String, |_: &DefaultsCtx| "127.0.0.1".into(), cast_string, some(r_str), false;
    dashboard_port, "NYAMS_DASHBOARD_PORT", u16, |_: &DefaultsCtx| 8765, cast_port, some(r_port), false;
    dashboard_session_ttl_hours, "NYAMS_DASHBOARD_SESSION_TTL_HOURS", Option<u32>, |_: &DefaultsCtx| None, cast_ttl, r_opt_u32, false;
    dashboard_token_ttl_hours, "NYAMS_DASHBOARD_TOKEN_TTL_HOURS", u32, |_: &DefaultsCtx| 24, cast_ttl_req, some(r_u32), false
}

/// Known `.env` keys that are not schema fields: legacy username (ignored,
/// password-only login), legacy derived qBittorrent-local key (compose now
/// derives it), dashboard autostart (owned elsewhere, rides in `unknown` —
/// a schema field would duplicate it on save), and the legacy qBittorrent
/// password alias. All known, not typos: no "unknown key" warnings. Legacy
/// keys are dropped on parse so the next save migrates them out.
pub const EXTRA_KNOWN_KEYS: &[&str] = &[
    "NYAMS_ADMIN_USERNAME",
    "NYAMS_DASHBOARD_AUTOSTART",
    "QBITTORRENT_LOCAL_ENABLED",
    "QBITTORRENT_EXTERNAL_PASSWORD",
];

/// Known `.env` key (schema or extra)? The one check doctor's lint uses.
pub fn is_known_key(key: &str) -> bool {
    Config::KNOWN_KEYS.contains(&key) || EXTRA_KNOWN_KEYS.contains(&key)
}

impl fmt::Debug for Config {
    /// Secrets are always redacted.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("Config");
        for (key, value, secret) in self.entries() {
            match value {
                Some(v) if secret && !v.is_empty() => dbg.field(key, &"***"),
                Some(v) => dbg.field(key, &v),
                None => dbg.field(key, &"<unset>"),
            };
        }
        dbg.field("unknown_keys", &self.unknown.len())
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl Config {
    /// Load from `path`. Missing file = defaults (fresh install); any other
    /// failure lists every problem — never silently reconfigure from a
    /// corrupt .env. Process-env overrides: `NYAMS_*` schema keys.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let ctx = DefaultsCtx::detect();
        // A dangling symlink is NOT missing: treating it as defaults then
        // refusing on save is a trap. Say so up front.
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut cfg = Config::defaults(&ctx);
                cfg.apply_env(std::env::vars())?;
                cfg.validate();
                return Ok(cfg);
            }
            Err(e) => {
                return Err(ConfigError(vec![format!(
                    "{}: cannot stat: {e}",
                    path.display()
                )]));
            }
            Ok(_) => {}
        }
        let text = read_env_file(path)?;
        let mut cfg = Self::from_str(&text, &path.display().to_string(), &ctx)?;
        cfg.apply_env(std::env::vars())?;
        cfg.validate();
        Ok(cfg)
    }

    pub fn from_str(
        text: &str,
        source: &str,
        ctx: &DefaultsCtx,
    ) -> Result<Config, ConfigError> {
        let outcome = parse_env(text, source);
        let mut errors = outcome.errors;
        let mut cfg = Config::defaults(ctx);
        // A parsed file starts from *unset* media keys so a legacy .env
        // with only MEDIA_SERVICE migrates from that key, not the default.
        cfg.media_servers_enabled = None;
        cfg.primary_media_server = None;
        cfg.jellyfin_port = None;
        cfg.ferrofin_port = None;
        cfg.emby_port = None;
        cfg.plex_port = None;
        cfg.silo_port = None;
        let mut media_key_lines: Vec<(&'static str, usize)> = Vec::new();
        cfg.comments = outcome.preserved;
        cfg.warnings = outcome.warnings;
        // Legacy password alias, resolved after the loop (line order must
        // not matter), last wins. The secret is moved into the canonical
        // field or dropped, never formatted into a warning/error.
        let mut legacy_qbit_password: Option<(String, usize)> = None;
        for entry in outcome.entries {
            // Legacy username: ignored. Password-only login.
            if entry.key == "NYAMS_ADMIN_USERNAME" {
                cfg.warnings.push(format!(
                    "{source}:{}: NYAMS_ADMIN_USERNAME is ignored; dashboard login is password-only",
                    entry.line
                ));
                continue;
            }
            // Legacy derived key: ignored whatever its value (derived data,
            // not user intent, never an error), dropped on save. It must
            // never map onto enabled/mode: legacy `false` usually means
            // "external", and a stale `true` must not override external mode.
            if entry.key == "QBITTORRENT_LOCAL_ENABLED" {
                cfg.warnings.push(format!(
                    "{source}:{}: QBITTORRENT_LOCAL_ENABLED is a legacy derived key and is ignored; QBITTORRENT_ENABLED + QBITTORRENT_MODE are authoritative",
                    entry.line
                ));
                continue;
            }
            if entry.key == "QBITTORRENT_EXTERNAL_PASSWORD" {
                legacy_qbit_password = Some((entry.value, entry.line));
                continue;
            }
            if let Some(key) = [
                "MEDIA_SERVICE",
                "MEDIA_SERVERS_ENABLED",
                "PRIMARY_MEDIA_SERVER",
                "LAN_SERVICES",
            ]
            .iter()
            .find(|k| **k == entry.key)
            {
                media_key_lines.retain(|(k, _)| k != key);
                media_key_lines.push((key, entry.line));
            }
            match cfg.set(&entry.key, &entry.value) {
                Ok(true) => {}
                Ok(false) => cfg.unknown.push((entry.key, entry.value, entry.line)),
                Err(msg) => errors.push(format!("{source}:{}:{}: {msg}", entry.line, entry.key)),
            }
        }
        if let Some((legacy, line)) = legacy_qbit_password {
            // Non-empty canonical password always wins; the alias is adopted
            // only when canonical is empty/absent. Either way the alias is
            // dropped, leaving exactly one password in `.env`.
            cfg.legacy_qbittorrent_password_present = true;
            if cfg.qbittorrent_password.is_empty() && !legacy.is_empty() {
                cfg.qbittorrent_password = legacy;
                cfg.warnings.push(format!(
                    "{source}:{line}: QBITTORRENT_EXTERNAL_PASSWORD is a legacy alias; \
                     adopted as QBITTORRENT_PASSWORD, the one canonical qBittorrent \
                     password, and dropped on next save"
                ));
            } else if !legacy.is_empty() && legacy != cfg.qbittorrent_password {
                cfg.warnings.push(format!(
                    "{source}:{line}: QBITTORRENT_EXTERNAL_PASSWORD differs from \
                     QBITTORRENT_PASSWORD; QBITTORRENT_PASSWORD wins (canonical, \
                     both modes) and the legacy alias is dropped on next save"
                ));
            } else {
                cfg.warnings.push(format!(
                    "{source}:{line}: QBITTORRENT_EXTERNAL_PASSWORD is a legacy \
                     duplicate of QBITTORRENT_PASSWORD; dropped on next save"
                ));
            }
        }
        if errors.is_empty() {
            let line_of = |key: &str| {
                media_key_lines
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, line)| *line)
            };
            if let Err(msg) = cfg.normalize_media_servers(
                line_of("MEDIA_SERVICE").is_some(),
                line_of("MEDIA_SERVERS_ENABLED").is_some(),
            ) {
                let key = if msg.starts_with("PRIMARY_MEDIA_SERVER") {
                    "PRIMARY_MEDIA_SERVER"
                } else {
                    "MEDIA_SERVERS_ENABLED"
                };
                match line_of(key).or_else(|| line_of("MEDIA_SERVERS_ENABLED")) {
                    Some(line) => errors.push(format!("{source}:{line}:{key}: {msg}")),
                    None => errors.push(format!("{source}: {msg}")),
                }
            }
            if let Err(msg) = cfg.effective_lan_services() {
                match line_of("LAN_SERVICES") {
                    Some(line) => {
                        errors.push(format!("{source}:{line}:LAN_SERVICES: {msg}"))
                    }
                    None => errors.push(format!("{source}: {msg}")),
                }
            }
        }
        if errors.is_empty() {
            cfg.migrate_legacy_watchtower();
            cfg.validate();
            Ok(cfg)
        } else {
            Err(ConfigError(errors))
        }
    }

    fn apply_env(
        &mut self,
        vars: impl Iterator<Item = (String, String)>,
    ) -> Result<(), ConfigError> {
        let mut errors = Vec::new();
        for (key, value) in vars {
            if key.starts_with("NYAMS_") && Self::known_keys().contains(&key.as_str()) {
                // Snapshot the file value so render can write it back.
                let file_value = self
                    .entries()
                    .into_iter()
                    .find(|(k, _, _)| *k == key)
                    .and_then(|(_, v, _)| v);
                match self.set(&key, &value) {
                    Ok(_) => {
                        let env_value = self
                            .entries()
                            .into_iter()
                            .find(|(k, _, _)| *k == key)
                            .and_then(|(_, v, _)| v);
                        self.env_overrides.push((key.clone(), env_value, file_value));
                        self.warnings.push(format!(
                            "{key} overridden by process environment (not saved to .env)"
                        ));
                    }
                    Err(msg) => errors.push(format!("environment:{key}: {msg}")),
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError(errors))
        }
    }

    fn validate(&mut self) {
        // validate() runs in from_str and again after apply_env: dedupe,
        // or every warning appeared twice in Settings.
        let mut seen = std::collections::HashSet::new();
        self.warnings.retain(|w| seen.insert(w.clone()));
        if self.puid == 0 {
            self.warnings
                .push("PUID=0 runs containers as root; set your user id".into());
        }
        if self.media_directory.is_relative() {
            self.warnings.push(format!(
                "MEDIA_DIRECTORY is relative ({}); use an absolute path",
                self.media_directory.display()
            ));
        }
        let pw = &self.admin_password;
        if !pw.is_empty() && pw != "changeme" && pw.chars().count() < 12 {
            self.warnings.push(
                "NYAMS_ADMIN_PASSWORD is shorter than 12 characters; login still works on loopback, consider a longer one".into(),
            );
        }
        // Media/Seerr LAN-by-default is deliberate; admin UIs named in
        // LAN_SERVICES get a plaintext-HTTP warning. Only an explicit list
        // can name an admin UI.
        {
            let lan: Vec<String> = self.lan_services.split(',')
                .map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty()).collect();
            let admin: Vec<&str> = lan.iter().map(|s| s.as_str())
                .filter(|n| service_spec(n).is_some_and(|s| s.lan_opt_in && !s.lan_by_default))
                .collect();
            if !admin.is_empty() {
                self.warnings.push(format!(
                    "LAN_SERVICES exposes admin UI(s) {} on the LAN over plaintext HTTP; anyone on the network can reach the login page",
                    admin.join(", ")));
            }
        }
            // Direct field mutation bypassing set_media_servers: warn,
            // effective accessors fall back.
        if let (Some(set), Some(primary)) =
            (&self.media_servers_enabled, self.primary_media_server)
        {
            if !set.contains(&primary) {
                self.warnings.push(format!(
                    "PRIMARY_MEDIA_SERVER={} is not in MEDIA_SERVERS_ENABLED;                      {} is treated as primary until this is fixed",
                    primary.as_str(),
                    self.effective_primary_media_server()
                        .map(|s| s.as_str())
                        .unwrap_or("none")
                ));
            }
        }
        if self.media_server_mode == Mode::External
            && self.effective_enabled_media_servers().len() > 1
        {
            self.warnings.push(
                "MEDIA_SERVER_MODE=external applies to the primary media server only;                  the other enabled media servers still run locally alongside it"
                    .into(),
            );
        }
        if let Some(primary) = self.effective_primary_media_server() {
            if let Some(port) = self.explicit_media_port(primary) {
                if port == self.dashboard_port {
                    self.warnings.push(format!(
                        "{}={port} collides with NYAMS_DASHBOARD_PORT;                          compose generation will fail until one moves",
                        primary.spec().port_key
                    ));
                }
            }
        }
        if self
            .effective_enabled_media_servers()
            .contains(&MediaServer::Ferrofin)
        {
            // Ferrofin runs no Jellyfin .NET plugins (AniDB, Trakt, … have
            // no counterpart). Metadata carries via DB adoption; new anime
            // ID and Trakt sync do not.
            self.warnings.push(
                "Ferrofin does not support Jellyfin plugins AniDB/AniSearch/Trakt/Bookshelf/Moonbase; existing metadata carries over, new anime identification falls back to TMDB and Trakt sync stops".into(),
            );
            // Floating :latest, but one-way DB migrations: the update path
            // is the safety net, and a pinned downgrade is the danger.
            self.warnings.push(
                "Ferrofin runs ghcr.io/mangoleaf/ferrofin:latest (floating, like Jellyfin); its database migrations are one-way, so nyams update backs up the config/ferrofin database subset before pulling/recreating it — do not downgrade Ferrofin (NYAMS_IMAGE_OVERRIDES pin) against a migrated database without restoring that backup".into(),
            );
            // Tested on v1.6.1: stream/subtitle URLs answer without auth
            // (deterministic item IDs); :latest may differ, keep assuming
            // it. LAN-only is the user's call; port-forwarding is not.
            self.warnings.push(
                "Ferrofin serves stream/subtitle URLs without authentication to anyone who can reach it (tested v1.6.1; :latest may differ); keep it LAN-only, never port-forward".into(),
            );
        }
        if self.media_vaapi == "on" {
            // VAAPI exists only for Jellyfin/Ferrofin: forcing it on with
            // neither enabled does nothing, and without /dev/dri it fails
            // container start.
            let enabled = self.effective_enabled_media_servers();
            if !enabled.contains(&MediaServer::Jellyfin)
                && !enabled.contains(&MediaServer::Ferrofin)
            {
                self.warnings.push(
                    "MEDIA_VAAPI=on but neither Jellyfin nor Ferrofin is enabled; VAAPI passthrough applies to Jellyfin/Ferrofin only and will do nothing".into(),
                );
            }
        }
        if !matches!(self.dashboard_host.as_str(), "127.0.0.1" | "::1" | "localhost") {
            self.warnings.push(format!(
                "NYAMS_DASHBOARD_HOST={} exposes the dashboard beyond loopback over plaintext HTTP",
                self.dashboard_host
            ));
        }
        // Degraded Connections resolution is a warning, never a load
        // failure: pins to disabled providers and unsupported
        // primaries must stay fixable from Settings.
        if let Ok(choices) = self.resolve_connections() {
            for choice in choices {
                if let Some(warning) = choice.warning {
                    self.warnings.push(warning);
                }
            }
        }
        for (key, _, line) in &self.unknown {
            if EXTRA_KNOWN_KEYS.contains(&key.as_str()) {
                continue; // known, owned elsewhere; not a typo
            }
            match did_you_mean(key) {
                Some(suggestion) => self.warnings.push(format!(
                    "unknown key {key} (line {line}) — did you mean {suggestion}?"
                )),
                None => self
                    .warnings
                    .push(format!("unknown key {key} (line {line}); preserved as-is")),
            }
        }
        let mut seen = std::collections::HashSet::new();
        self.warnings.retain(|w| seen.insert(w.clone()));
    }

    /// Legacy Watchtower migration: it defaulted on historically, so
    /// `WATCHTOWER_ENABLED=true` in an old `.env` is not evidence of choice
    /// — and it holds the podman socket. Force off unless the explicit
    /// opt-in marker is set. Idempotent; `render` stamps the marker when
    /// deliberately enabled after load, so the next load keeps it.
    pub fn migrate_legacy_watchtower(&mut self) -> bool {
        if self.watchtower_enabled && !self.watchtower_opt_in {
            self.watchtower_enabled = false;
            self.warnings.push(
                "WATCHTOWER_ENABLED=true migrated to false: legacy Watchtower \
                 (podman socket + auto-updates) is off unless deliberately \
                 opted in (WATCHTOWER_OPT_IN=true)"
                    .into(),
            );
            true
        } else {
            false
        }
    }



    /// Configured enabled set, migration resolved. The global toggle and
    /// external mode gate what runs locally without forgetting the set.
    pub fn effective_enabled_media_servers(&self) -> Vec<MediaServer> {
        match &self.media_servers_enabled {
            Some(set) => set.clone(),
            None => MediaServer::from_name(&self.media_service)
                .into_iter()
                .collect(),
        }
    }

    /// Media servers running as local containers: none while the global
    /// toggle is off (set remembered); in external mode only the primary
    /// is external, secondaries still run locally; else the whole set.
    pub fn local_media_servers(&self) -> Vec<MediaServer> {
        if !self.media_server_enabled {
            return Vec::new();
        }
        let enabled = self.effective_enabled_media_servers();
        if self.media_server_mode == Mode::External {
            let primary = self.effective_primary_media_server();
            enabled
                .into_iter()
                .filter(|server| Some(*server) != primary)
                .collect()
        } else {
            enabled
        }
    }

    /// Primary: explicit when enabled, else legacy selection, else first
    /// enabled. Seerr/reconcile wiring and the legacy mirror follow it.
    pub fn effective_primary_media_server(&self) -> Option<MediaServer> {
        let set = self.effective_enabled_media_servers();
        if let Some(primary) = self.primary_media_server {
            if set.contains(&primary) {
                return Some(primary);
            }
        }
        if let Some(legacy) = MediaServer::from_name(&self.media_service) {
            if set.contains(&legacy) && self.media_servers_enabled.is_none() {
                return Some(legacy);
            }
        }
        set.first().copied()
    }

    /// Persisted host port, including for a disabled server (reserved
    /// for re-enable).
    pub fn explicit_media_port(&self, server: MediaServer) -> Option<u16> {
        match server {
            MediaServer::Jellyfin => self.jellyfin_port,
            MediaServer::Ferrofin => self.ferrofin_port,
            MediaServer::Emby => self.emby_port,
            MediaServer::Plex => self.plex_port,
            MediaServer::Silo => self.silo_port,
        }
    }

    /// Resolved HolyArrs host port: persisted `HOLYARRS_PORT` when
    /// set, else canonical. The one resolution compose, verifier,
    /// doctor, dashboard and wiring share.
    pub fn holyarrs_host_port(&self) -> u16 {
        crate::resolved_host_port("holyarrs", self.holyarrs_port)
            .unwrap_or(crate::HOLYARRS_CANONICAL_HOST_PORT)
    }

    /// Resolved Scryer host port: persisted `SCRYER_PORT` when set,
    /// else canonical 8181 (container listens on 8080).
    pub fn scryer_host_port(&self) -> u16 {
        crate::resolved_host_port("scryer", self.scryer_port)
            .unwrap_or(crate::SCRYER_CANONICAL_HOST_PORT)
    }

    fn set_explicit_media_port(&mut self, server: MediaServer, port: Option<u16>) {
        match server {
            MediaServer::Jellyfin => self.jellyfin_port = port,
            MediaServer::Ferrofin => self.ferrofin_port = port,
            MediaServer::Emby => self.emby_port = port,
            MediaServer::Plex => self.plex_port = port,
            MediaServer::Silo => self.silo_port = port,
        }
    }

    /// Ports the allocator must not hand out: dashboard, enabled local
    /// non-media canonical ports (+ qBittorrent peer port), disabled media
    /// servers' persisted ports.
    fn reserved_ports(&self) -> BTreeSet<u16> {
        let mut reserved = BTreeSet::from([self.dashboard_port]);
        let local = |enabled: bool, mode: Mode| enabled && mode == Mode::Local;
        for (name, on) in [
            ("sonarr", local(self.sonarr_enabled, self.sonarr_mode)),
            ("radarr", local(self.radarr_enabled, self.radarr_mode)),
            ("lidarr", local(self.lidarr_enabled, self.lidarr_mode)),
            ("bazarr", local(self.bazarr_enabled, self.bazarr_mode)),
            ("prowlarr", local(self.prowlarr_enabled, self.prowlarr_mode)),
            ("qbittorrent", local(self.qbittorrent_enabled, self.qbittorrent_mode)),
            ("sabnzbd", local(self.sabnzbd_enabled, self.sabnzbd_mode)),
            ("flaresolverr", local(self.flaresolverr_enabled, self.flaresolverr_mode)),
            ("seerr", self.seerr_enabled),
        ] {
            if on {
                if let Some(port) = service_spec(name).and_then(|s| s.canonical_host_port) {
                    reserved.insert(port);
                }
            }
        }
        if local(self.qbittorrent_enabled, self.qbittorrent_mode) {
            reserved.insert(6881); // torrent peer port, tcp+udp
        }
        // Alt-Arr stacks publish their resolved (persisted or
        // canonical) host port; the media allocator must not hand
        // it to a clustered media server.
        if self.holyarrs_enabled {
            reserved.insert(self.holyarrs_host_port());
        }
        if self.scryer_enabled {
            reserved.insert(self.scryer_host_port());
        }
        let enabled = self.effective_enabled_media_servers();
        for server in MediaServer::ALL {
            if !enabled.contains(&server) {
                if let Some(port) = self.explicit_media_port(server) {
                    reserved.insert(port);
                }
            }
        }
        reserved
    }

    /// Effective host ports: persisted where recorded, else allocated.
    pub fn effective_media_server_ports(
        &self,
    ) -> Result<BTreeMap<MediaServer, u16>, String> {
        let enabled = self.effective_enabled_media_servers();
        let explicit: BTreeMap<MediaServer, u16> = MediaServer::ALL
            .iter()
            .filter_map(|s| self.explicit_media_port(*s).map(|p| (*s, p)))
            .collect();
        allocate_media_ports(
            &enabled,
            self.effective_primary_media_server(),
            &explicit,
            &self.reserved_ports(),
        )
    }

    pub fn media_server_port(&self, server: MediaServer) -> Option<u16> {
        if self.effective_enabled_media_servers().contains(&server) {
            self.effective_media_server_ports()
                .ok()
                .and_then(|ports| ports.get(&server).copied())
        } else {
            self.explicit_media_port(server)
        }
    }

    /// Effective LAN set (empty = media + Seerr, `none` = loopback only).
    pub fn effective_lan_services(&self) -> Result<BTreeSet<String>, String> {
        parse_lan_services(
            &self.lan_services,
            &self.effective_enabled_media_servers(),
            self.seerr_enabled,
        )
    }

    /// Validated `CONNECTIONS` pins. Errors only when the field was
    /// mutated directly to an invalid value, bypassing the cast.
    pub fn connection_overrides(&self) -> Result<Vec<ConnectionOverride>, String> {
        parse_connections(&self.connections)
    }

    /// Resolved provider per enabled dependent/role — the one
    /// resolver dashboard and reconcile share. Membership truth:
    /// media set only while the global toggle is on (dormant media
    /// provides nothing), non-media by their enabled flags
    /// (external-mode services still provide; reconcile wires them).
    pub fn resolve_connections(&self) -> Result<Vec<ConnectionChoice>, String> {
        let mut enabled: BTreeSet<&str> = BTreeSet::new();
        if self.media_server_enabled {
            for server in self.effective_enabled_media_servers() {
                enabled.insert(server.as_str());
            }
        }
        for (name, on) in [
            ("sonarr", self.sonarr_enabled),
            ("radarr", self.radarr_enabled),
            ("lidarr", self.lidarr_enabled),
            ("bazarr", self.bazarr_enabled),
            ("prowlarr", self.prowlarr_enabled),
            ("qbittorrent", self.qbittorrent_enabled),
            ("sabnzbd", self.sabnzbd_enabled),
            ("flaresolverr", self.flaresolverr_enabled),
            ("seerr", self.seerr_enabled),
            ("unpackerr", self.unpackerr_enabled),
            ("recyclarr", self.recyclarr_enabled),
            ("holyarrs", self.holyarrs_enabled),
            ("unarr", self.unarr_enabled),
            ("scryer", self.scryer_enabled),
        ] {
            if on {
                enabled.insert(name);
            }
        }
        let primary_media = if self.media_server_enabled {
            self.effective_primary_media_server().map(|s| s.as_str())
        } else {
            None
        };
        Ok(resolve_connections(
            &enabled,
            primary_media,
            &self.primary_arr_stack,
            &self.connection_overrides()?,
        ))
    }

    /// Normalize media keys and persist allocator assignments. Idempotent.
    /// A legacy single server becomes a one-element set, itself primary,
    /// seeded with its canonical port — compose stays byte-identical.
    pub fn migrate_media_servers(&mut self) -> Result<bool, String> {
        self.normalize_media_servers(
            self.media_servers_enabled.is_none() && self.primary_media_server.is_none(),
            self.media_servers_enabled.is_some(),
        )
    }

    fn normalize_media_servers(
        &mut self,
        legacy_present: bool,
        enabled_present: bool,
    ) -> Result<bool, String> {
        let before = (
            self.media_servers_enabled.clone(),
            self.primary_media_server,
            self.media_service.clone(),
            self.media_server_enabled,
            MediaServer::ALL.map(|s| self.explicit_media_port(s)),
        );
        let legacy = MediaServer::from_name(&self.media_service)
            .unwrap_or(MediaServer::Jellyfin);
        let (enabled, primary) = match (
            self.media_servers_enabled.clone(),
            self.primary_media_server,
        ) {
            (None, None) => (vec![legacy], Some(legacy)),
            (Some(set), None) => {
                // A legacy key present in the set was the old selection and
                // stays primary; otherwise first listed is primary.
                let primary = if legacy_present && set.contains(&legacy) {
                    Some(legacy)
                } else {
                    set.first().copied()
                };
                (set, primary)
            }
            (None, Some(primary)) => {
                if legacy_present && legacy != primary {
                    self.warnings.push(format!(
                        "PRIMARY_MEDIA_SERVER={} supersedes MEDIA_SERVICE={}; \
                         enabled media servers are now just {} \
                         (set MEDIA_SERVERS_ENABLED to run several)",
                        primary.as_str(),
                        legacy.as_str(),
                        primary.as_str()
                    ));
                }
                (vec![primary], Some(primary))
            }
            (Some(set), Some(primary)) => {
                if !set.contains(&primary) {
                    return Err(format!(
                        "PRIMARY_MEDIA_SERVER={} is not in MEDIA_SERVERS_ENABLED ({})",
                        primary.as_str(),
                        if set.is_empty() {
                            "none".to_string()
                        } else {
                            set.iter()
                                .map(|s| s.as_str())
                                .collect::<Vec<_>>()
                                .join(",")
                        }
                    ));
                }
                if legacy_present && legacy != primary {
                    self.warnings.push(format!(
                        "MEDIA_SERVICE={} is superseded by PRIMARY_MEDIA_SERVER={}; \
                         MEDIA_SERVICE now mirrors the primary for rollback",
                        legacy.as_str(),
                        primary.as_str()
                    ));
                }
                (set, Some(primary))
            }
        };
        if enabled.is_empty() {
            // Explicitly none: force the global toggle off too, so a
            // rollback binary cannot resurrect the last primary.
            if self.media_server_enabled && enabled_present {
                self.warnings.push(
                    "MEDIA_SERVERS_ENABLED is empty (no media servers); \
                     MEDIA_SERVER_ENABLED is forced off"
                        .into(),
                );
            }
            self.media_server_enabled = false;
        }
        self.media_servers_enabled = Some(enabled);
        self.primary_media_server = primary;
        if let Some(primary) = primary {
            self.media_service = primary.as_str().to_string();
        }
        // Persist assignments for enabled servers without a recorded port.
        // Existing persisted ports are never moved.
        let ports = self.effective_media_server_ports()?;
        for (server, port) in ports {
            if self.explicit_media_port(server).is_none() {
                self.set_explicit_media_port(server, Some(port));
            }
        }
        let after = (
            self.media_servers_enabled.clone(),
            self.primary_media_server,
            self.media_service.clone(),
            self.media_server_enabled,
            MediaServer::ALL.map(|s| self.explicit_media_port(s)),
        );
        Ok(before != after)
    }

    /// Replace enabled set + primary atomically: validates, mirrors the
    /// primary into `MEDIA_SERVICE`, allocates ports for newly enabled
    /// servers without moving existing ones. Empty set forces the global
    /// toggle off (rollback safety); otherwise it is left alone.
    pub fn set_media_servers(
        &mut self,
        enabled: Vec<MediaServer>,
        primary: Option<MediaServer>,
    ) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for server in &enabled {
            if !seen.insert(*server) {
                return Err(format!(
                    "media server {:?} is enabled more than once",
                    server.as_str()
                ));
            }
        }
        if let Some(p) = primary {
            if !enabled.contains(&p) {
                return Err(format!(
                    "PRIMARY_MEDIA_SERVER={} is not in the enabled media servers ({})",
                    p.as_str(),
                    enabled
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        self.media_servers_enabled = Some(enabled);
        self.primary_media_server = primary;
        self.normalize_media_servers(false, true)?;
        Ok(())
    }

    pub fn session_ttl_hours(&self) -> u32 {
        self.dashboard_session_ttl_hours
            .unwrap_or(self.dashboard_token_ttl_hours)
    }

    /// Existing custom layout, if any — mapped onto the compose generator
    /// instead of forcing the TRaSH tree onto an existing library.
    pub fn detected_layout(&self) -> Option<DetectedLayout> {
        detect_layout(&self.media_directory)
    }

    /// Generate the admin password once, on save/start — never on login.
    pub fn ensure_admin_password(&mut self) -> std::io::Result<bool> {
        if !self.admin_password.is_empty() && self.admin_password != "changeme" {
            return Ok(false);
        }
        self.admin_password = generate_password()?;
        Ok(true)
    }

    /// Deterministic render: schema order, then preserved comments/unknown.
    pub fn render(&self) -> Result<String, ConfigError> {
        let mut lines = Vec::new();
        let mut errors = Vec::new();
        for (key, value, _secret) in self.entries() {
            // Enabled in memory after load = deliberately enabled (legacy
            // true was migrated off): stamp the opt-in marker. An existing
            // marker is preserved even while disabled.
            let value = if key == "WATCHTOWER_OPT_IN" {
                Some(r_bool(&(self.watchtower_enabled || self.watchtower_opt_in)))
            } else if let Some((_, env_value, file_value)) =
                self.env_overrides.iter().find(|(k, _, _)| k == key)
            {
                // Still the env override: write the file value back.
                // Changed since load = explicit edit: persist it.
                if &value == env_value {
                    file_value.clone()
                } else {
                    value
                }
            } else {
                value
            };
            let Some(value) = value else { continue };
            match quote_value(&value) {
                Ok(quoted) => lines.push(format!("{key}={quoted}")),
                Err(msg) => errors.push(format!("{key}: {msg}")),
            }
        }
        if !errors.is_empty() {
            return Err(ConfigError(errors));
        }
        lines.extend(self.comments.iter().cloned());
        for (key, value, _) in &self.unknown {
            // Unknown values parsed literally; quote_value round-trips them.
            match quote_value(value) {
                Ok(quoted) => lines.push(format!("{key}={quoted}")),
                Err(msg) => errors.push(format!("{key}: {msg}")),
            }
        }
        if !errors.is_empty() {
            return Err(ConfigError(errors));
        }
        Ok(lines.join("\n") + "\n")
    }

    /// Render + atomic write (0600, symlink-refusing, no-op if unchanged).
    /// First write over an existing file keeps a one-time `.env.pre-rust`.
    pub fn save(&self, path: &Path) -> Result<bool, ConfigError> {
        let content = self.render()?;
        if path.exists() {
            // Append, don't with_extension: ".env" is a dotfile, so
            // with_extension would produce ".env.env.pre-rust".
            let mut backup = path.as_os_str().to_os_string();
            backup.push(".pre-rust");
            let backup = PathBuf::from(backup);
            // Bounded read: never slurp an oversized/FIFO .env to snapshot
            // it, never overwrite when the pre-rust copy could not be made.
            let current = read_env_file(path)?;
            if current != content && !backup.exists() {
                atomic_write(&backup, &current).map_err(|e| {
                    ConfigError(vec![format!(
                        "{}: cannot write pre-rust backup {}: {e}; original left untouched",
                        path.display(),
                        backup.display()
                    )])
                })?;
            }
        }
        atomic_write(path, &content)
            .map_err(|e| ConfigError(vec![format!("{}: cannot write: {e}", path.display())]))
    }
}

/// Read `.env` with the size cap enforced *before* reading and non-regular
/// files refused (FIFO blocks, huge file OOMs). Symlinks to a regular file
/// are followed for reading; writes still refuse them.
fn read_env_file(path: &Path) -> Result<String, ConfigError> {
    use std::io::Read as _;
    let meta = fs::metadata(path).map_err(|e| {
        ConfigError(vec![format!(
            "{}: cannot stat (dangling symlink?): {e}",
            path.display()
        )])
    })?;
    if !meta.is_file() {
        return Err(ConfigError(vec![format!(
            "{}: not a regular file (FIFO/device/directory?); refusing to read",
            path.display()
        )]));
    }
    if meta.len() > MAX_FILE_BYTES as u64 {
        return Err(ConfigError(vec![format!(
            "{}: file exceeds {MAX_FILE_BYTES} bytes; refusing to read",
            path.display()
        )]));
    }
    let mut file = fs::File::open(path).map_err(|e| {
        ConfigError(vec![format!("{}: cannot read: {e}", path.display())])
    })?;
    // Re-check on the open handle (path could have been swapped); read at
    // most cap+1 so growth during read is caught.
    let opened = file.metadata().map_err(|e| {
        ConfigError(vec![format!("{}: cannot stat: {e}", path.display())])
    })?;
    if !opened.is_file() || opened.len() > MAX_FILE_BYTES as u64 {
        return Err(ConfigError(vec![format!(
            "{}: not a regular file within {MAX_FILE_BYTES} bytes; refusing to read",
            path.display()
        )]));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.by_ref()
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ConfigError(vec![format!("{}: cannot read: {e}", path.display())]))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ConfigError(vec![format!(
            "{}: file exceeds {MAX_FILE_BYTES} bytes; refusing to read",
            path.display()
        )]));
    }
    String::from_utf8(bytes).map_err(|e| {
        ConfigError(vec![format!(
            "{}: invalid UTF-8 at byte {}",
            path.display(),
            e.utf8_error().valid_up_to()
        )])
    })
}

/// Existing media tree: on-disk directory names (case preserved),
/// relative to the media directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedLayout {
    pub tv: String,
    pub movies: String,
    pub music: String,
    pub downloads: String,
}

impl DetectedLayout {
    pub fn container_roots(&self) -> (String, String, String, String) {
        (
            format!("/data/{}", self.tv),
            format!("/data/{}", self.movies),
            format!("/data/{}", self.music),
            format!("/data/{}", self.downloads),
        )
    }

    pub fn host_roots(&self, media_directory: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        (
            media_directory.join(&self.tv),
            media_directory.join(&self.movies),
            media_directory.join(&self.music),
            media_directory.join(&self.downloads),
        )
    }
}

/// Detect a custom layout: a TV dir AND a movies dir directly under the
/// media directory. Both required; the TRaSH tree deliberately does not
/// match. Case-insensitive, on-disk name preserved. Never creates, moves,
/// or renames anything.
pub fn detect_layout(media_directory: &Path) -> Option<DetectedLayout> {
    let mut names: Vec<String> = fs::read_dir(media_directory)
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    let tv = find_dir(&names, &["Series", "TV", "TV Shows", "Shows", "Television"])?;
    let movies = find_dir(&names, &["Movies", "Movie", "Films", "Film"])?;
    let music = find_dir(&names, &["Music", "Audio", "Albums"])
        .unwrap_or_else(|| "music".to_string());
    let downloads = find_dir(&names, &["downloads", "Downloads", "Torrents", "Torrent"])
        .unwrap_or_else(|| "downloads".to_string());
    Some(DetectedLayout {
        tv,
        movies,
        music,
        downloads,
    })
}

fn find_dir(names: &[String], preferred: &[&str]) -> Option<String> {
    for want in preferred {
        if let Some(found) = names.iter().find(|n| n.as_str() == *want) {
            return Some(found.clone());
        }
    }
    for want in preferred {
        if let Some(found) = names.iter().find(|n| n.eq_ignore_ascii_case(want)) {
            return Some(found.clone());
        }
    }
    None
}

use std::io::Read as _;

/// 32-hex API key (Servarr's shape) from /dev/urandom, for first-run
/// provisioning of empty Arr/Bazarr/SABnzbd keys.
pub fn generate_api_key() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// 32-char base64url password (192 bits) from /dev/urandom.
pub fn generate_password() -> std::io::Result<String> {
    let mut bytes = [0u8; 24];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(base64url(&bytes))
}

/// HolyArrs seeded API key format: `hak_` + 43 base64url chars
/// (32 random bytes, no padding). A generic password-shaped key
/// is not the documented format.
pub fn generate_holyarrs_api_key() -> std::io::Result<String> {
    Ok(format!("hak_{}", base64url(&random_bytes::<32>()?)))
}

pub fn random_bytes<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

fn did_you_mean(key: &str) -> Option<&'static str> {
    Config::known_keys()
        .iter()
        .map(|known| (edit_distance(key, known), *known))
        .filter(|(dist, _)| *dist <= 2)
        .min_by_key(|(dist, _)| *dist)
        .map(|(_, known)| known)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur.push((prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost));
        }
        prev = cur;
    }
    prev[b.len()]
}
