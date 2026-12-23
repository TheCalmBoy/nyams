//! Typed nyams configuration: one schema table drives parse, cast, defaults,
//! render, and unknown-key detection. Same keys/defaults as the Python
//! version so an existing `~/.config/nyams/.env` loads unchanged — minus the
//! dumb bugs: no silent defaults on error, no username field, port 0 and
//! enum typos are errors with line numbers, all errors reported at once.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::envfile::{atomic_write, parse_env, quote_value, MAX_FILE_BYTES};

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

/// Best-effort IANA timezone: $TZ, then /etc/localtime symlink, else UTC.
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

// ---- cast helpers: every failure is an error, never a silent default ----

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
    // Case-insensitive: legacy `Local`/`EXTERNAL` must not brick load.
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
    // Case-insensitive, and emby is a real compose service: accepting
    // it here matches compose/toggle instead of bricking the load.
    match v.trim().to_ascii_lowercase().as_str() {
        s @ ("jellyfin" | "silo" | "plex" | "emby") => Ok(s.to_string()),
        _ => Err(format!(
            "expected \"jellyfin\", \"silo\", \"plex\" or \"emby\", got {:?}",
            v.trim()
        )),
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
    // Userinfo check before any error that echoes the URL: an
    // empty-host URL can still carry a password
    // (`http://admin:pass@/path`).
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
    // Userinfo (`http://user:pass@host`) is rejected, never silently
    // stripped or forwarded: downstream parsers drop it (so the
    // credential the user thinks is being used is not), while other
    // paths would carry it into request URLs, logs and error
    // excerpts. Credentials belong in the dedicated username /
    // password / API-key fields. The error must not echo the URL —
    // it contains the very secret being rejected. An `@` in the
    // path/query is not userinfo and stays legal.
    Ok(v.to_string())
}

// ---- render helpers ----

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

// ---- schema: field, KEY, type, default(ctx), cast, render, secret ----
// Render returns Option<String>: None = omit key (unset optional).

macro_rules! schema {
    ($( $field:ident, $key:literal, $ty:ty, $default:expr, $cast:expr, $render:expr, $secret:literal );* $(;)?) => {
        #[derive(Clone, PartialEq)]
        pub struct Config {
            $( pub $field: $ty, )*
            /// Unknown keys preserved verbatim: (key, value, line).
            pub unknown: Vec<(String, String, usize)>,
            /// Comment lines preserved verbatim for rewrite.
            pub comments: Vec<String>,
            /// Non-fatal problems (weak password, unknown-key typo, ...).
            pub warnings: Vec<String>,
            /// Process-env overrides applied at load:
            /// (key, rendered env value, rendered file value if any).
            /// Runtime sees the env value; `render` writes the file
            /// value back, so a one-off shell export is never silently
            /// persisted into `.env` by an unrelated save. An explicit
            /// change after load (value != env value) does persist.
            pub env_overrides: Vec<(String, Option<String>, Option<String>)>,
            /// True when the loaded `.env` still carried the legacy
            /// `QBITTORRENT_EXTERNAL_PASSWORD` alias (see `from_str`):
            /// in-memory config already holds the one canonical
            /// `QBITTORRENT_PASSWORD`, but the file still has the
            /// duplicate until the next save. Start/save paths check
            /// this to persist the dedupe even when nothing else
            /// changed. Never carries a secret value.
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

            /// Every schema key, generated from the same table that drives
            /// parse/render — the single source other crates (doctor) must
            /// use instead of keeping their own stale copy.
            pub const KNOWN_KEYS: &'static [&'static str] = &[ $( $key, )* ];

            pub fn known_keys() -> &'static [&'static str] {
                Self::KNOWN_KEYS
            }

            fn set(&mut self, key: &str, value: &str) -> Result<bool, String> {
                match key {
                    $( $key => { self.$field = ($cast)(value)?; Ok(true) } )*
                    _ => Ok(false),
                }
            }

            /// (key, rendered value, is_secret) in schema order.
            fn entries(&self) -> Vec<(&'static str, Option<String>, bool)> {
                vec![ $( ($key, ($render)(&self.$field), $secret), )* ]
            }
        }
    };
}

// Render adapters returning Option for the schema table.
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
    media_server_enabled, "MEDIA_SERVER_ENABLED", bool, |_: &DefaultsCtx| true, cast_bool, some(r_bool), false;
    media_server_mode, "MEDIA_SERVER_MODE", Mode, |_: &DefaultsCtx| Mode::Local, cast_mode, some(r_mode), false;
    media_server_external_url, "MEDIA_SERVER_EXTERNAL_URL", String, |_: &DefaultsCtx| String::new(), cast_url, some(r_str), false;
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
    // ONE canonical qBittorrent password, both modes: local container
    // (user `admin`) and external (user QBITTORRENT_EXTERNAL_USERNAME)
    // alike. `QBITTORRENT_EXTERNAL_PASSWORD` is a legacy alias only,
    // parsed and migrated in `from_str`, never a schema field, never
    // rendered back.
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
    unpackerr_enabled, "UNPACKERR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    recyclarr_enabled, "RECYCLARR_ENABLED", bool, |_: &DefaultsCtx| false, cast_bool, some(r_bool), false;
    recyclarr_api_key, "RECYCLARR_API_KEY", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), true;
    custom_services_disabled, "CUSTOM_SERVICES_DISABLED", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
    lan_services, "LAN_SERVICES", String, |_: &DefaultsCtx| String::new(), cast_string, some(r_str), false;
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

/// Known `.env` keys that are deliberately not schema fields:
/// `NYAMS_ADMIN_USERNAME` is legacy/ignored (password-only login),
/// `QBITTORRENT_LOCAL_ENABLED` is the legacy derived key the Python
/// version wrote (`QBITTORRENT_ENABLED && QBITTORRENT_MODE == local`,
/// for compose interpolation; compose now derives it itself), and
/// `NYAMS_DASHBOARD_AUTOSTART` is owned by the autostart module, which
/// reads/writes it through `Config::unknown` — making it a schema field
/// would duplicate it on save. `QBITTORRENT_EXTERNAL_PASSWORD` is the
/// legacy alias of the one canonical `QBITTORRENT_PASSWORD` (older
/// installs duplicate the same password under both keys). All are
/// known, not typos, so neither config nor doctor may warn "unknown
/// key" for them. The legacy keys are parsed and dropped (see
/// `from_str`), so the next save migrates them out of `.env`;
/// autostart rides along in `unknown`.
pub const EXTRA_KNOWN_KEYS: &[&str] = &[
    "NYAMS_ADMIN_USERNAME",
    "NYAMS_DASHBOARD_AUTOSTART",
    "QBITTORRENT_LOCAL_ENABLED",
    "QBITTORRENT_EXTERNAL_PASSWORD",
];

/// Is `key` a known `.env` key (schema field or extra known key)?
/// The one check doctor's env lint uses; no suffix heuristics.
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
    /// Load from `path`. Missing file = defaults (fresh install). Any other
    /// read/parse/cast failure is an error listing every problem — the stack
    /// must never silently reconfigure itself from a corrupt .env.
    /// Process-env overrides: schema keys starting with `NYAMS_`.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let ctx = DefaultsCtx::detect();
        // Missing file = fresh install defaults. A dangling symlink is
        // NOT missing: it is a broken install, and treating it as
        // defaults then refusing on save is a trap. Say so up front.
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
        cfg.comments = outcome.preserved;
        cfg.warnings = outcome.warnings;
        // Legacy qBittorrent password alias, resolved after the loop
        // (line order must not matter): (value, line), last wins like
        // every duplicate key. The value is a secret: it is moved
        // into the canonical field or dropped, never formatted into
        // a warning/error.
        let mut legacy_qbit_password: Option<(String, usize)> = None;
        for entry in outcome.entries {
            // Legacy username: parsed, ignored, noted. Password-only login.
            if entry.key == "NYAMS_ADMIN_USERNAME" {
                cfg.warnings.push(format!(
                    "{source}:{}: NYAMS_ADMIN_USERNAME is ignored; dashboard login is password-only",
                    entry.line
                ));
                continue;
            }
            // Legacy derived key: ignored whatever its value (empty
            // or junk included — it is derived data, not user
            // intent, so it is never an error), noted, dropped on
            // save. It must never map onto qbittorrent_enabled/mode:
            // `false` in a legacy .env usually means "external
            // qBittorrent", not "disabled", and a stale `true` must
            // not override an external mode. QBITTORRENT_ENABLED +
            // QBITTORRENT_MODE are authoritative; compose derives
            // the container env from them.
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
            match cfg.set(&entry.key, &entry.value) {
                Ok(true) => {}
                Ok(false) => cfg.unknown.push((entry.key, entry.value, entry.line)),
                Err(msg) => errors.push(format!("{source}:{}:{}: {msg}", entry.line, entry.key)),
            }
        }
        if let Some((legacy, line)) = legacy_qbit_password {
            // Precedence, in both modes: a non-empty canonical
            // QBITTORRENT_PASSWORD always wins; the legacy alias is
            // adopted only when the canonical field is empty/absent.
            // Either way the alias is dropped, so the next save
            // leaves exactly one qBittorrent password in `.env`.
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
                // Snapshot the file value before overriding so render
                // can write it back (see `env_overrides`).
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
        // validate() runs in from_str AND again in load() after
        // apply_env: without dedupe every warning (e.g. short
        // NYAMS_ADMIN_PASSWORD) appeared twice in Settings.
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
        if !matches!(self.dashboard_host.as_str(), "127.0.0.1" | "::1" | "localhost") {
            self.warnings.push(format!(
                "NYAMS_DASHBOARD_HOST={} exposes the dashboard beyond loopback over plaintext HTTP",
                self.dashboard_host
            ));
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

    /// Legacy Watchtower migration. The Python version defaulted
    /// Watchtower on, so `WATCHTOWER_ENABLED=true` in an old `.env` is
    /// not evidence the user chose it — and it holds the podman socket.
    /// Unless the explicit opt-in marker is also set, force it off and
    /// say so. Runs on load (`from_str`); stack code may also call it
    /// on start — it is idempotent and returns true only when it
    /// actually migrated. A deliberate enable after load is preserved:
    /// `render` stamps `WATCHTOWER_OPT_IN=true` whenever Watchtower is
    /// enabled in memory, so the next load keeps it.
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

    /// Effective session TTL: explicit new key wins, legacy key is fallback.
    pub fn session_ttl_hours(&self) -> u32 {
        self.dashboard_session_ttl_hours
            .unwrap_or(self.dashboard_token_ttl_hours)
    }

    /// Existing custom layout under `MEDIA_DIRECTORY`, if any
    /// (see [`detect_layout`]). Stack code maps this onto the compose
    /// generator's custom layout instead of forcing the TRaSH tree
    /// onto a library that already has Series/Movies/downloads.
    pub fn detected_layout(&self) -> Option<DetectedLayout> {
        detect_layout(&self.media_directory)
    }

    /// Generate the per-install admin password once. Call on save/start with
    /// a printed notice — never on a login attempt. Returns true if generated.
    pub fn ensure_admin_password(&mut self) -> std::io::Result<bool> {
        if !self.admin_password.is_empty() && self.admin_password != "changeme" {
            return Ok(false);
        }
        self.admin_password = generate_password()?;
        Ok(true)
    }

    /// Deterministic render: schema order, then preserved comments and
    /// unknown keys in original order.
    pub fn render(&self) -> Result<String, ConfigError> {
        let mut lines = Vec::new();
        let mut errors = Vec::new();
        for (key, value, _secret) in self.entries() {
            // Stamp the Watchtower opt-in marker on save: enabled in
            // memory after load means deliberately enabled (legacy
            // true was already migrated off), so persist the marker
            // that keeps it enabled across the next load. An existing
            // marker is preserved even while disabled.
            let value = if key == "WATCHTOWER_OPT_IN" {
                Some(r_bool(&(self.watchtower_enabled || self.watchtower_opt_in)))
            } else if let Some((_, env_value, file_value)) =
                self.env_overrides.iter().find(|(k, _, _)| k == key)
            {
                // Still exactly the env override: write the file value
                // back. Changed since load = explicit edit: persist it.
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
            // Unknown values were parsed literally; quote_value
            // round-trips them (single-quotes a literal `${`).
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
    /// First write over an existing file keeps a one-time `.env.pre-rust` copy.
    pub fn save(&self, path: &Path) -> Result<bool, ConfigError> {
        let content = self.render()?;
        if path.exists() {
            // Append, don't with_extension: ".env" is a dotfile with no
            // extension, so with_extension("env.pre-rust") would produce
            // ".env.env.pre-rust" instead of ".env.pre-rust".
            let mut backup = path.as_os_str().to_os_string();
            backup.push(".pre-rust");
            let backup = PathBuf::from(backup);
            // Bounded read: never slurp an oversized/FIFO .env just to
            // snapshot it, and never overwrite the original when the
            // one-time pre-rust copy could not be made.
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

/// Read a `.env` file with the size cap enforced *before* reading and
/// non-regular files refused: a FIFO would block forever, a huge file
/// would OOM before the parser's cap ever ran. Symlinks to a regular
/// file are followed for reading (writes still refuse symlinks).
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
    // Re-check on the open handle (the path could have been swapped),
    // then read at most cap+1 so growth during read is caught too.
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

/// An existing media tree detected under `MEDIA_DIRECTORY`: directory
/// names as they exist on disk (case preserved), relative to the media
/// directory. Field-for-field the compose generator's custom layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedLayout {
    pub tv: String,
    pub movies: String,
    pub music: String,
    pub downloads: String,
}

impl DetectedLayout {
    /// Container roots under the `/data` mount:
    /// (tv, movies, music, torrent save root).
    pub fn container_roots(&self) -> (String, String, String, String) {
        (
            format!("/data/{}", self.tv),
            format!("/data/{}", self.movies),
            format!("/data/{}", self.music),
            format!("/data/{}", self.downloads),
        )
    }

    /// Host roots under `media_directory`:
    /// (tv, movies, music, downloads).
    pub fn host_roots(&self, media_directory: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        (
            media_directory.join(&self.tv),
            media_directory.join(&self.movies),
            media_directory.join(&self.music),
            media_directory.join(&self.downloads),
        )
    }
}

/// Detect a pre-existing custom layout: a TV directory (`Series`, `TV`,
/// `Shows`, ...) AND a movies directory (`Movies`, `Films`, ...) directly
/// under `media_directory`. Both are required — one alone is not a
/// layout, and the TRaSH tree (`media/tv`, `media/movies`, `torrents`)
/// deliberately does not match. `downloads`/`music` use the existing
/// directory when present, else the conventional name. Matching is
/// case-insensitive; the on-disk name is preserved. Never creates,
/// moves, or renames anything.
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

/// First preferred name present, exact case before case-insensitive.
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

/// 32-hex-char API key (the shape Servarr itself generates), from
/// /dev/urandom. Used by first-run provisioning for local Arr/Bazarr/
/// SABnzbd keys that are empty in `.env`.
pub fn generate_api_key() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// 32-char base64url password (192 bits), from /dev/urandom. Used for
/// the admin password and the distinct local qBittorrent password.
pub fn generate_password() -> std::io::Result<String> {
    let mut bytes = [0u8; 24];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(base64url(&bytes))
}

/// Raw random bytes (e.g. a PBKDF2 salt for qBittorrent.conf seeding).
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
