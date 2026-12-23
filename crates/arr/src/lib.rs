//! Nyams Rust Arr / Prowlarr / qBittorrent clients + reconcile planner.
//!
//! Replaces Python `integrations.py` and the curl-in-init-scripts wiring.
//! Blocking IO only: no tokio, no reqwest. Transport is a trait so the
//! planner and clients are testable against a std-TcpListener mock with
//! zero mock crates; production transport is ureq (TLS feature-gated).
//!
//! Hard-won rules preserved from Python:
//! - Only `qBittorrent (NYAMS)` / `<App> (NYAMS)` objects are fully managed;
//!   foreign objects are never renamed or overwritten.
//! - This-machine-alias clients/mappings are adopted only when the entered
//!   qBittorrent is this machine; adopted clients keep name/category/
//!   credentials, host/port/useSsl/urlBase are corrected, and a disabled
//!   adopted client is re-enabled (it is the stack's client now; a
//!   disabled one reporting "already correct" downloads nothing).
//! - Redirects refused: API keys are never forwarded to a redirect target.
//! - Unknown Arr fields survive round-trips (PUT is full-object replace).
//!
//! Dumb bugs fixed, not ported: generic `HTTPError` (typed errors with
//! status + sanitized body), 401 readiness loop (fail fast), `addOnly`
//! Prowlarr sync (fullSync + categories), forced `/external-downloads`
//! localPath, external Arr "configure manually", qBit credential-stomp
//! ban loop (one login attempt, body-checked), qBittorrent 5.2+
//! login contract (204 empty body = success, 401 = wrong
//! credentials; older: 200 `Ok.` / 200 `Fails.`), and a regex
//! written into Servarr's `proxyBypassFilter` — that field is the
//! comma-separated Ignored Addresses wildcard list, not a regex,
//! so the regex never matched and Sonarr/Radarr's save-time
//! qBittorrent test went through the proxy and failed
//! "Unable to connect" while proxy-less Lidarr connected directly.

use serde_json::{json, Map, Value};
use std::fmt;
use std::net::{IpAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_BODY: usize = 4 * 1024 * 1024;
pub const MANAGED_CLIENT_NAME: &str = "qBittorrent (NYAMS)";

// ---------------------------------------------------------------- Secret

/// API key / password. Debug/Display redacted; bytes wiped on drop.
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}
impl Clone for Secret {
    fn clone(&self) -> Self {
        Secret(self.0.clone())
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        // Best-effort wipe; no zeroize crate for one string.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for b in bytes.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------- Errors

pub enum ApiError {
    /// Connect/DNS/timeout: service not reachable (yet).
    Unreachable { service: &'static str, url: String, source: String },
    /// 401/403 from an Arr app: API key mismatch. Fail fast, never retry-loop.
    Auth { service: &'static str, status: u16 },
    /// Any other non-2xx, with sanitized body excerpt (<=512B).
    Http { service: &'static str, status: u16, body: String },
    /// 3xx refused so the API key is never forwarded.
    Redirect { service: &'static str, status: u16 },
    /// Response was not the JSON shape the API promises.
    Malformed { service: &'static str, what: &'static str, detail: String },
    /// qBittorrent IP ban after failed logins (HTTP 403 with a
    /// "Your IP address has been banned" body). Reachable, but do
    /// not retry credentials until qBittorrent is restarted.
    Banned,
    /// qBittorrent login rejected (HTTP 200 `Fails.` body on old
    /// qBittorrent, HTTP 401 on 5.2+): the credentials are wrong.
    /// Reachable, and explicitly NOT a ban — one attempt was made
    /// and it is never retried automatically.
    LoginFailed,
    /// qBittorrent answered HTTP 403 without a ban body (or a
    /// non-login endpoint answered 401/403):
    /// reachable, but authentication is required or the Host header
    /// was rejected (host-header validation). Neither a ban nor
    /// "not reachable", and the credentials are not proven wrong.
    /// `body` is a sanitized excerpt, never the password.
    QbitForbidden { url: String, status: u16, body: String },
}

/// Manual `Debug`: a derived one would print `url`/`source`/`body`
/// verbatim, and a base URL can carry userinfo
/// (`https://user:pass@host`) while a transport error string can
/// echo the full URL. Every free-text field is redacted here, so
/// `{:?}` in a log line is as safe as `Display`.
impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unreachable { service, url, source } => f
                .debug_struct("Unreachable")
                .field("service", service)
                .field("url", &redact_credentials(url))
                .field("source", &redact_credentials(source))
                .finish(),
            ApiError::Auth { service, status } => f
                .debug_struct("Auth")
                .field("service", service)
                .field("status", status)
                .finish(),
            ApiError::Http { service, status, body } => f
                .debug_struct("Http")
                .field("service", service)
                .field("status", status)
                .field("body", &redact_credentials(body))
                .finish(),
            ApiError::Redirect { service, status } => f
                .debug_struct("Redirect")
                .field("service", service)
                .field("status", status)
                .finish(),
            ApiError::Malformed { service, what, detail } => f
                .debug_struct("Malformed")
                .field("service", service)
                .field("what", what)
                .field("detail", &redact_credentials(detail))
                .finish(),
            ApiError::Banned => f.write_str("Banned"),
            ApiError::LoginFailed => f.write_str("LoginFailed"),
            ApiError::QbitForbidden { url, status, body } => f
                .debug_struct("QbitForbidden")
                .field("url", &redact_credentials(url))
                .field("status", status)
                .field("body", &redact_credentials(body))
                .finish(),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unreachable { service, url, source } => {
                write!(
                    f,
                    "{service} unreachable at {}: {}",
                    redact_credentials(url),
                    redact_credentials(source)
                )
            }
            ApiError::Auth { service, status } => write!(
                f,
                "{service} rejected the API key (HTTP {status}); check the key in nyams config matches {service} Settings > General"
            ),
            ApiError::Http { service, status, body } => {
                write!(f, "{service} HTTP {status}: {}", redact_credentials(body))
            }
            ApiError::Redirect { service, status } => write!(
                f,
                "{service} returned a redirect (HTTP {status}); refusing to follow it with an API key — fix the configured URL"
            ),
            ApiError::Malformed { service, what, detail } => {
                write!(
                    f,
                    "{service} {what}: malformed response ({})",
                    redact_credentials(detail)
                )
            }
            ApiError::Banned => write!(
                f,
                "qBittorrent is reachable but has banned this IP after too many \
                 failed logins (HTTP 403, \"Your IP address has been banned\"); \
                 fix the username/password in nyams config first, restart \
                 qBittorrent to clear the ban, then run nyams start once — \
                 do not retry the login before restarting qBittorrent"
            ),
            ApiError::LoginFailed => write!(
                f,
                "qBittorrent is reachable but rejected the login (HTTP 200 \
                 \"Fails.\" on old qBittorrent, HTTP 401 on new): the \
                 username/password in nyams config are wrong \
                 — this is not an IP ban and qBittorrent is not unreachable; \
                 fix the credentials to match the qBittorrent Web UI login, \
                 then retry once (not retried automatically, because repeated \
                 failures cause an IP ban)"
            ),
            ApiError::QbitForbidden { url, status, body } => {
                let lower = body.to_ascii_lowercase();
                let fix = if lower.contains("host header") {
                    "the Host header was rejected: add the host name nyams/Arr \
                     use (e.g. host.containers.internal) to qBittorrent \
                     Options > Web UI > server domains, or turn off host \
                     header validation there"
                } else {
                    "authentication is required or the Host header was \
                     rejected: check qBittorrent Options > Web UI (bypass \
                     authentication / whitelisted subnets, and server domains \
                     for host header validation — add host.containers.internal \
                     if Arr reaches qBittorrent by that name)"
                };
                write!(
                    f,
                    "qBittorrent is reachable at {} but answered HTTP {status} \
                     without an IP-ban message ({}); this is not a ban, \
                     not unreachable, and does not prove the credentials are \
                     wrong — {fix}; do not retry the login repeatedly",
                    redact_credentials(url),
                    redact_credentials(body)
                )
            }
        }
    }
}
impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

/// Redact URL userinfo (`scheme://user:pass@host` ->
/// `scheme://<redacted>@host`) anywhere in text. An entered
/// external Arr/qBittorrent URL can carry credentials in the
/// authority, and transport error strings echo the full URL, so
/// every error surface runs through this (via
/// [`redact_credentials`]).
pub fn redact_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let after = &rest[i + 3..];
        // Authority ends at the first path/query/fragment/space/quote.
        let auth_len = after
            .find(['/', '?', '#', ' ', '"', '\'', '<', '>', '\n', '\r', '\t'])
            .unwrap_or(after.len());
        let authority = &after[..auth_len];
        match authority.rfind('@') {
            Some(at) if at > 0 => {
                out.push_str(&rest[..i + 3]);
                out.push_str("<redacted>@");
                rest = &after[at + 1..];
            }
            _ => {
                out.push_str(&rest[..i + 3]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Strip credential-looking values from text before display/log:
/// URL userinfo, labelled values (`password=…`, `"apiKey": "…"`,
/// a quoted password containing spaces), `Authorization: Bearer …`
/// / `Basic …`, and cookie pairs. A label only counts at a word
/// boundary and when followed by a separator, so `tokenCount`
/// and prose containing "considered" are left alone.
fn redact_credentials(text: &str) -> String {
    const KEYS: [&str; 18] = [
        "x-api-key", "client_secret", "access_token", "refresh_token",
        "api_key", "api-key", "apikey", "password", "passwd",
        "authorization", "set-cookie", "cookie", "secret", "token",
        "qbt_sid", "sid", "pwd", "auth",
    ];
    let text = redact_url_userinfo(text);
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        // Earliest valid labelled hit at or after i.
        let mut best: Option<(usize, &'static str)> = None;
        for key in KEYS {
            let mut from = i;
            while let Some(p) = lower[from..].find(key).map(|p| p + from) {
                let before_ok = p == 0
                    || !(bytes[p - 1].is_ascii_alphanumeric()
                        || bytes[p - 1] == b'_'
                        || bytes[p - 1] == b'-');
                let after = &text[p + key.len()..];
                let sep_len =
                    after.len() - after.trim_start_matches(['"', '\'', ':', '=', ' ']).len();
                // `sid`/`auth` are short: require an explicit `=`/`:`.
                let sep_ok = if key == "sid" || key == "auth" || key == "pwd" {
                    after.trim_start_matches(['"', '\'', ' '])
                        .starts_with(['=', ':'])
                } else {
                    sep_len > 0
                };
                if before_ok && sep_ok {
                    if best.is_none_or(|(bp, _)| p < bp) {
                        best = Some((p, key));
                    }
                    break;
                }
                from = p + key.len();
            }
        }
        let Some((p, key)) = best else {
            out.push_str(&text[i..]);
            break;
        };
        out.push_str(&text[i..p + key.len()]);
        let rest = &text[p + key.len()..];
        let sep = rest.len() - rest.trim_start_matches(['"', '\'', ':', '=', ' ']).len();
        out.push_str(&rest[..sep]);
        out.push_str("<redacted>");
        let val = &rest[sep..];
        let vlen = if sep > 0 && (rest.as_bytes()[sep - 1] == b'"' || rest.as_bytes()[sep - 1] == b'\'')
        {
            // Quoted value: redact to the closing quote, spaces and
            // all (a password may contain spaces).
            let quote = rest.as_bytes()[sep - 1] as char;
            val.find(quote).unwrap_or(val.len())
        } else if key == "authorization" || key == "cookie" || key == "set-cookie" {
            // `Bearer <token>` / `SID=…; path=/`: redact the whole
            // remainder of the line/segment, not just `Bearer`.
            val.find(['"', '\'', '\n', '\r', '}']).unwrap_or(val.len())
        } else {
            val.find(['"', '\'', ',', '}', ']', ' ', '\n', '\r', '&', ';'])
                .unwrap_or(val.len())
        };
        i = p + key.len() + sep + vlen;
    }
    out.trim().to_string()
}

/// Strip credential-looking values from an error body before display/log.
pub fn sanitize_body(body: &[u8]) -> String {
    redact_credentials(&String::from_utf8_lossy(&body[..body.len().min(512)]))
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{}…", cut.trim_end())
    }
}

/// Collect human error strings from a Servarr error body. Servarr
/// validation failures are a JSON list of
/// `{"propertyName":…,"errorMessage":…,"attemptedValue":…}`; other
/// failures use `{"message":…}` / `{"error":…}`, and ASP.NET model
/// state is `{"Host":["…"]}`. `attemptedValue` and credential-named
/// keys are never descended into (they echo what we sent, secrets
/// included).
fn collect_error_messages(value: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 6 || out.len() >= 10 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                collect_error_messages(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            // errorMessage is the actual validation text; message/error
            // are the generic wrappers. Property name gives context
            // ("Host: …") when Servarr provides it.
            let property = map
                .get("propertyName")
                .and_then(Value::as_str)
                .filter(|p| !p.trim().is_empty());
            for key in ["errorMessage", "error_message", "message", "error", "detail", "title"] {
                if let Some(msg) = map.get(key).and_then(Value::as_str) {
                    let msg = msg.trim();
                    if !msg.is_empty() {
                        out.push(match property {
                            Some(p) if key.starts_with("error") => format!("{p}: {msg}"),
                            _ => msg.to_string(),
                        });
                    }
                }
            }
            for (key, val) in map {
                let lower = key.to_ascii_lowercase();
                if lower == "attemptedvalue"
                    || lower.contains("apikey")
                    || lower.contains("password")
                    || lower.contains("token")
                    || lower.contains("secret")
                {
                    continue;
                }
                match val {
                    // ASP.NET model-state shape: {"Host": ["must not be empty"]}
                    Value::Array(items)
                        if !items.is_empty()
                            && items.iter().all(|i| i.as_str().is_some()) =>
                    {
                        for item in items {
                            if let Some(msg) = item.as_str() {
                                let msg = msg.trim();
                                if !msg.is_empty() {
                                    out.push(format!("{key}: {msg}"));
                                }
                            }
                        }
                    }
                    Value::Object(_) | Value::Array(_) => {
                        collect_error_messages(val, out, depth + 1)
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// One-line summary of an error body for reports: the `errorMessage`
/// fields Servarr actually sent, never a raw JSON dump. Falls back to
/// the top-level shape (keys / entry count) for unrecognized JSON, and
/// to a redacted excerpt for non-JSON bodies.
pub fn summarize_error_body(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    if text.is_empty() {
        return "(no response body)".to_string();
    }
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        let mut messages = Vec::new();
        collect_error_messages(&value, &mut messages, 0);
        let mut seen = std::collections::HashSet::new();
        messages.retain(|m| seen.insert(m.clone()));
        if !messages.is_empty() {
            let shown: Vec<String> = messages
                .iter()
                .take(5)
                .map(|m| truncate_chars(m, 240))
                .collect();
            let mut summary = shown.join("; ");
            if messages.len() > shown.len() {
                summary.push_str(&format!("; (+{} more)", messages.len() - shown.len()));
            }
            return truncate_chars(&redact_credentials(&summary), 512);
        }
        return match &value {
            Value::Object(map) => {
                let keys: Vec<String> = map
                    .keys()
                    .take(8)
                    .map(|k| {
                        let lower = k.to_ascii_lowercase();
                        if ["key", "password", "secret", "token", "auth"]
                            .iter()
                            .any(|s| lower.contains(s))
                        {
                            "<redacted>".to_string()
                        } else {
                            k.clone()
                        }
                    })
                    .collect();
                format!("unrecognized JSON error body (keys: {})", keys.join(", "))
            }
            Value::Array(items) => {
                format!("unrecognized JSON error body ({} entries, no errorMessage)", items.len())
            }
            _ => "unrecognized JSON error body".to_string(),
        };
    }
    truncate_chars(&redact_credentials(text), 512)
}

/// Errors a readiness poll may retry: not listening yet, or a
/// gateway/app-still-booting status. Auth, redirects, other 4xx
/// and malformed bodies are configuration/identity problems that
/// waiting cannot fix, so they fail fast.
fn is_transient_readiness_error(e: &ApiError) -> bool {
    match e {
        ApiError::Unreachable { .. } => true,
        ApiError::Http { status, .. } => matches!(status, 429 | 502 | 503 | 504),
        _ => false,
    }
}

fn check_status(service: &'static str, status: u16, body: &[u8]) -> ApiResult<()> {
    match status {
        200..=299 => Ok(()),
        301 | 302 | 303 | 307 | 308 => Err(ApiError::Redirect { service, status }),
        401 | 403 => Err(ApiError::Auth { service, status }),
        _ => Err(ApiError::Http { service, status, body: summarize_error_body(body) }),
    }
}

// ---------------------------------------------------------------- Transport

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One blocking HTTP request. Implementations must NOT follow redirects
/// and must cap the response body at MAX_BODY.
pub trait Transport: Send + Sync {
    fn request(
        &self,
        service: &'static str,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> ApiResult<Response>;
}

#[cfg(feature = "http")]
pub struct UreqTransport;

#[cfg(feature = "http")]
impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "http")]
impl UreqTransport {
    pub fn new() -> Self {
        UreqTransport
    }
}

/// Agent for service calls. `.proxy(None)` is load-bearing: ureq's
/// default config reads `http_proxy`/`ALL_PROXY`/… from the
/// environment, and on a desktop with a local proxy (e.g.
/// 127.0.0.1:7897) every loopback/LAN service call was routed through
/// it and died when it was not running. Nyams talks to its own
/// services directly, always; a proxy the user wants for indexer
/// traffic belongs in the Arr app's own host config, not in nyams'
/// environment.
#[cfg(feature = "http")]
fn build_agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(3)))
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .user_agent(concat!("nyams/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

#[cfg(feature = "http")]
impl Transport for UreqTransport {
    fn request(
        &self,
        service: &'static str,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> ApiResult<Response> {
        use std::io::Read;
        // Per-request agent so timeout_global is exact; construction is
        // cheap (no pool shared across reconcile calls by design).
        let agent = build_agent(timeout);
        let resp = match method {
            "GET" | "DELETE" => {
                let mut req = if method == "GET" { agent.get(url) } else { agent.delete(url) };
                for (k, v) in headers {
                    req = req.header(*k, *v);
                }
                req.call()
            }
            "POST" | "PUT" => {
                let mut req = if method == "POST" { agent.post(url) } else { agent.put(url) };
                for (k, v) in headers {
                    req = req.header(*k, *v);
                }
                req.send(body.unwrap_or(&[]))
            }
            other => {
                return Err(ApiError::Malformed {
                    service,
                    what: "request",
                    detail: format!("unsupported method {other}"),
                })
            }
        };
        let mut resp = resp.map_err(|e| ApiError::Unreachable {
            service,
            // The configured base may carry userinfo, and ureq's
            // error string echoes the URL: redact both at the
            // source, not only at display time.
            url: redact_url_userinfo(url),
            source: redact_credentials(&e.to_string()),
        })?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string())))
            .collect();
        let mut buf = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| ApiError::Unreachable {
                service,
                url: redact_url_userinfo(url),
                source: redact_credentials(&format!("read body: {e}")),
            })?;
        if buf.len() > MAX_BODY {
            return Err(ApiError::Malformed {
                service,
                what: "response",
                detail: "body exceeds 4MiB cap".into(),
            });
        }
        Ok(Response { status, headers, body: buf })
    }
}

// ---------------------------------------------------------------- Arr kinds

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArrKind {
    Sonarr,
    Radarr,
    Lidarr,
    Prowlarr,
}

impl ArrKind {
    pub fn name(self) -> &'static str {
        match self {
            ArrKind::Sonarr => "Sonarr",
            ArrKind::Radarr => "Radarr",
            ArrKind::Lidarr => "Lidarr",
            ArrKind::Prowlarr => "Prowlarr",
        }
    }
    pub fn api_version(self) -> &'static str {
        match self {
            ArrKind::Sonarr | ArrKind::Radarr => "v3",
            ArrKind::Lidarr | ArrKind::Prowlarr => "v1",
        }
    }
    pub fn default_port(self) -> u16 {
        match self {
            ArrKind::Sonarr => 8989,
            ArrKind::Radarr => 7878,
            ArrKind::Lidarr => 8686,
            ArrKind::Prowlarr => 9696,
        }
    }
    /// (field name in download-client payload, default category)
    pub fn category_field(self) -> (&'static str, &'static str) {
        match self {
            ArrKind::Sonarr => ("tvCategory", "tv"),
            ArrKind::Radarr => ("movieCategory", "movies"),
            ArrKind::Lidarr => ("musicCategory", "music"),
            ArrKind::Prowlarr => ("category", "prowlarr"),
        }
    }
    /// Prowlarr sync categories (Newznab/Torznab ids) for fullSync.
    pub fn sync_categories(self) -> &'static [i64] {
        match self {
            ArrKind::Sonarr => &[5000, 5010, 5020, 5030, 5040, 5045, 5050, 5060, 5070, 5080],
            ArrKind::Radarr => &[2000, 2010, 2020, 2030, 2040, 2045, 2050, 2060, 2070, 2080],
            ArrKind::Lidarr => &[3000, 3010, 3020, 3030, 3040],
            ArrKind::Prowlarr => &[],
        }
    }
    pub fn managed_app_name(self) -> String {
        format!("{} (NYAMS)", self.name())
    }
}

// ---------------------------------------------------------------- FieldBag

/// Arr `fields: [{name, value, ...}]` access. Merge preserves sibling
/// fields and unknown keys, because PUT replaces the whole object.
pub fn field_value<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.get("fields")?
        .as_array()?
        .iter()
        .find(|f| f.get("name").and_then(Value::as_str) == Some(name))?
        .get("value")
}

pub fn merge_fields(existing: Option<&Value>, updates: &[(&str, Value)]) -> Value {
    let mut fields: Vec<Value> = existing
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|f| f.is_object()).cloned().collect())
        .unwrap_or_default();
    for (name, value) in updates {
        if let Some(f) = fields
            .iter_mut()
            .find(|f| f.get("name").and_then(Value::as_str) == Some(name))
        {
            if let Some(obj) = f.as_object_mut() {
                obj.insert("value".into(), value.clone());
            }
        } else {
            fields.push(json!({"name": name, "value": value}));
        }
    }
    Value::Array(fields)
}

fn valid_id(obj: &Map<String, Value>) -> Option<i64> {
    // serde_json distinguishes bool from number (Python bool is an int).
    obj.get("id").and_then(Value::as_i64).filter(|id| *id > 0)
}

/// Lidarr `POST /rootfolder` payload. Unlike Sonarr/Radarr, Lidarr
/// requires a display name and default metadata/quality profile ids;
/// the ids must reference profiles that already exist, so the caller
/// fetches both profile lists first and this picks the first valid id
/// of each (API order: the built-in Standard/Any profiles come first
/// on a stock install). Name is the path basename (`/data/Music` ->
/// `Music`); a root-only path falls back to `Music`. No existing
/// profile of either kind is a typed error naming the fix, never a
/// guessed id (id 1 may not exist).
pub fn lidarr_root_folder_payload(
    path: &str,
    metadata_profiles: &[Map<String, Value>],
    quality_profiles: &[Map<String, Value>],
    existing_names: &[String],
) -> ApiResult<Value> {
    let first_id = |profiles: &[Map<String, Value>], what: &str| {
        profiles.iter().find_map(valid_id).ok_or_else(|| ApiError::Malformed {
            service: "Lidarr",
            what: "root folder profiles",
            detail: format!(
                "no {what} profile exists; create one in Lidarr Settings > Profiles, then retry"
            ),
        })
    };
    let base_name = path
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("Music");
    // Lidarr root-folder names are unique: an existing root with the
    // same display name (different path) would 400 the POST, so
    // suffix -2, -3, ... until free (case-insensitive: be safe).
    let mut name = base_name.to_string();
    let mut suffix = 2u32;
    while existing_names
        .iter()
        .any(|n| n.trim().eq_ignore_ascii_case(&name))
    {
        name = format!("{base_name}-{suffix}");
        suffix += 1;
    }
    Ok(json!({
        "name": name,
        "path": path,
        "defaultMetadataProfileId": first_id(metadata_profiles, "metadata")?,
        "defaultQualityProfileId": first_id(quality_profiles, "quality")?,
        "defaultTags": [],
    }))
}

fn json_list(service: &'static str, body: &[u8], what: &'static str) -> ApiResult<Vec<Map<String, Value>>> {
    let v: Value = serde_json::from_slice(body).map_err(|e| ApiError::Malformed {
        service,
        what,
        detail: format!("invalid JSON: {e}"),
    })?;
    let arr = v.as_array().ok_or_else(|| ApiError::Malformed {
        service,
        what,
        detail: "expected a JSON list".into(),
    })?;
    // Drop non-object entries rather than trusting them (Python parity).
    Ok(arr.iter().filter_map(|i| i.as_object().cloned()).collect())
}

fn json_object(service: &'static str, body: &[u8], what: &'static str) -> ApiResult<Map<String, Value>> {
    let v: Value = serde_json::from_slice(body).map_err(|e| ApiError::Malformed {
        service,
        what,
        detail: format!("invalid JSON: {e}"),
    })?;
    v.as_object().cloned().ok_or_else(|| ApiError::Malformed {
        service,
        what,
        detail: "expected a JSON object".into(),
    })
}

// ---------------------------------------------------------------- Arr client

pub struct ArrClient {
    transport: Arc<dyn Transport>,
    base: String, // no trailing slash, may include urlBase path
    api_key: Secret,
    pub kind: ArrKind,
}

impl ArrClient {
    pub fn new(
        transport: Arc<dyn Transport>,
        base: &str,
        api_key: Secret,
        kind: ArrKind,
    ) -> Self {
        ArrClient {
            transport,
            base: base.trim_end_matches('/').to_string(),
            api_key,
            kind,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/{}{}", self.base, self.kind.api_version(), path)
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> ApiResult<Response> {
        let payload = body.map(|b| serde_json::to_vec(b).expect("Value serializes"));
        let mut headers = vec![
            ("X-Api-Key", self.api_key.expose()),
            ("Accept", "application/json"),
        ];
        if payload.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
        // GETs are safe to retry once on connect error; writes never are
        // (a retried POST creates duplicates).
        let attempts = if method == "GET" { 2 } else { 1 };
        let mut last = None;
        for attempt in 0..attempts {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(250));
            }
            match self.transport.request(
                self.kind.name(),
                method,
                &self.url(path),
                &headers,
                payload.as_deref(),
                Duration::from_secs(15),
            ) {
                Ok(resp) => {
                    check_status(self.kind.name(), resp.status, &resp.body)?;
                    return Ok(resp);
                }
                Err(e @ ApiError::Unreachable { .. }) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.expect("attempts >= 1"))
    }

    /// Readiness: 200 = ready, 401/403 = Auth immediately (no 15x2s loop).
    pub fn system_status(&self) -> ApiResult<Map<String, Value>> {
        let resp = self.call("GET", "/system/status", None)?;
        json_object(self.kind.name(), &resp.body, "system status")
    }

    /// Poll until ready or deadline. Auth errors abort immediately
    /// (a wrong key never heals by waiting), as do redirects and
    /// other 4xx. Transient startup answers retry until the
    /// deadline: unreachable (container not listening yet) and
    /// 429/502/503/504 (Servarr/proxy up but the app still
    /// migrating/booting — a single 503 used to declare a
    /// just-started app "not ready" and skip its whole reconcile).
    /// The sleep is capped at the remaining deadline so the wait
    /// never overshoots it by a full poll interval.
    pub fn wait_ready(&self, deadline: Duration) -> ApiResult<Map<String, Value>> {
        let start = std::time::Instant::now();
        loop {
            match self.system_status() {
                Ok(s) => return Ok(s),
                Err(e) if is_transient_readiness_error(&e) => {
                    let elapsed = start.elapsed();
                    if elapsed >= deadline {
                        return Err(e);
                    }
                    std::thread::sleep(
                        Duration::from_millis(500).min(deadline - elapsed),
                    );
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn health(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/health", None)?;
        json_list(self.kind.name(), &resp.body, "health")
    }

    pub fn download_clients(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/downloadclient", None)?;
        json_list(self.kind.name(), &resp.body, "download clients")
    }

    pub fn download_client_schema(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/downloadclient/schema", None)?;
        json_list(self.kind.name(), &resp.body, "download client schema")
    }

    pub fn create_download_client(&self, payload: &Value) -> ApiResult<Map<String, Value>> {
        let resp = self.call("POST", "/downloadclient", Some(payload))?;
        json_object(self.kind.name(), &resp.body, "created download client")
    }

    pub fn update_download_client(&self, id: i64, payload: &Value) -> ApiResult<()> {
        self.call("PUT", &format!("/downloadclient/{id}"), Some(payload))?;
        Ok(())
    }

    /// Servarr's own connection test for a download-client payload
    /// (`POST /downloadclient/test`), without saving. This is the
    /// same test Servarr runs before a non-force save; running it
    /// explicitly lets a caller distinguish "Servarr cannot reach
    /// qBittorrent" (its proxy, its qBittorrent-login handling)
    /// from a save that never landed.
    pub fn test_download_client(&self, payload: &Value) -> ApiResult<()> {
        self.call("POST", "/downloadclient/test", Some(payload))?;
        Ok(())
    }

    /// Create with `?forceSave=true`: Servarr skips its save-time
    /// connection test. Only for a caller that has itself proven
    /// the qBittorrent login and routing (see
    /// [`qbit_verify_gate`]) and reports Servarr's test failure
    /// separately — force-saving unproven credentials, or
    /// reporting a force-save as a working client, would mask a
    /// real "Unable to connect". Never the default path.
    pub fn create_download_client_force_save(
        &self,
        payload: &Value,
    ) -> ApiResult<Map<String, Value>> {
        let resp = self.call("POST", "/downloadclient?forceSave=true", Some(payload))?;
        json_object(self.kind.name(), &resp.body, "created download client")
    }

    /// Update with `?forceSave=true`; same gating as
    /// [`ArrClient::create_download_client_force_save`]. This is
    /// what lands a corrected host when Servarr's own test is the
    /// broken part (persisted proxy bypass, or a Servarr build
    /// that does not yet handle qBittorrent 5.2+ 204 logins).
    pub fn update_download_client_force_save(
        &self,
        id: i64,
        payload: &Value,
    ) -> ApiResult<()> {
        self.call(
            "PUT",
            &format!("/downloadclient/{id}?forceSave=true"),
            Some(payload),
        )?;
        Ok(())
    }

    pub fn remote_path_mappings(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/remotepathmapping", None)?;
        json_list(self.kind.name(), &resp.body, "remote path mappings")
    }

    pub fn create_remote_path_mapping(&self, payload: &Value) -> ApiResult<()> {
        self.call("POST", "/remotepathmapping", Some(payload))?;
        Ok(())
    }

    pub fn update_remote_path_mapping(&self, id: i64, payload: &Value) -> ApiResult<()> {
        self.call("PUT", &format!("/remotepathmapping/{id}"), Some(payload))?;
        Ok(())
    }

    pub fn root_folders(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/rootfolder", None)?;
        json_list(self.kind.name(), &resp.body, "root folders")
    }

    /// Lidarr only: existing metadata profiles (`GET /metadataprofile`).
    pub fn metadata_profiles(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/metadataprofile", None)?;
        json_list(self.kind.name(), &resp.body, "metadata profiles")
    }

    /// Lidarr only: existing quality profiles (`GET /qualityprofile`).
    pub fn quality_profiles(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/qualityprofile", None)?;
        json_list(self.kind.name(), &resp.body, "quality profiles")
    }

    pub fn create_root_folder(&self, path: &str) -> ApiResult<()> {
        if self.kind != ArrKind::Lidarr {
            // Sonarr/Radarr accept a bare path; unchanged.
            self.call("POST", "/rootfolder", Some(&json!({"path": path})))?;
            return Ok(());
        }
        // Lidarr validates Name + DefaultMetadataProfileId +
        // DefaultQualityProfileId, so a bare {"path"} POST 400s.
        // Idempotent: an existing root for this path is success, and
        // no profile fetch / POST happens at all.
        let norm = |p: &str| {
            let p = p.trim_end_matches('/');
            if p.is_empty() { "/".to_string() } else { p.to_string() }
        };
        let existing = self.root_folders()?;
        if existing.iter().any(|f| {
            f.get("path")
                .and_then(Value::as_str)
                .is_some_and(|p| norm(p) == norm(path))
        }) {
            return Ok(());
        }
        let existing_names: Vec<String> = existing
            .iter()
            .filter_map(|f| f.get("name").and_then(Value::as_str).map(str::to_string))
            .collect();
        let payload = lidarr_root_folder_payload(
            path,
            &self.metadata_profiles()?,
            &self.quality_profiles()?,
            &existing_names,
        )?;
        self.call("POST", "/rootfolder", Some(&payload))?;
        Ok(())
    }

    pub fn host_config(&self) -> ApiResult<Map<String, Value>> {
        let resp = self.call("GET", "/config/host", None)?;
        json_object(self.kind.name(), &resp.body, "host config")
    }

    pub fn update_host_config(&self, payload: &Value) -> ApiResult<()> {
        // Servarr host config is a singleton (id 1), but use the id the
        // GET actually returned rather than assuming it.
        let id = payload
            .get("id")
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
            .unwrap_or(1);
        self.call("PUT", &format!("/config/host/{id}"), Some(payload))?;
        Ok(())
    }

    // ---- Prowlarr-only (kind == Prowlarr, api v1) ----

    pub fn applications(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/applications", None)?;
        json_list(self.kind.name(), &resp.body, "applications")
    }

    pub fn application_schema(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/applications/schema", None)?;
        json_list(self.kind.name(), &resp.body, "application schema")
    }

    pub fn create_application(&self, payload: &Value) -> ApiResult<()> {
        self.call("POST", "/applications", Some(payload))?;
        Ok(())
    }

    pub fn update_application(&self, id: i64, payload: &Value) -> ApiResult<()> {
        self.call("PUT", &format!("/applications/{id}"), Some(payload))?;
        Ok(())
    }

    /// `nyams sync-prowlarr`: works for local and external Prowlarr alike.
    pub fn trigger_indexer_sync(&self) -> ApiResult<()> {
        self.call(
            "POST",
            "/command",
            Some(&json!({"name": "ApplicationIndexerSync"})),
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------- Planner
//
// Pure diff: desired state (from config, local and external alike) vs
// actual objects fetched from the API. `--dry-run` prints the plan.
// Idempotent: applying a plan then re-planning yields all Noop.

#[derive(Clone, Debug)]
pub struct DesiredClient {
    /// Already resolved for the Arr network mode:
    /// host-net -> 127.0.0.1, bridge -> host.containers.internal,
    /// other machine -> as entered.
    pub host: String,
    pub port: u16,
    pub use_ssl: bool,
    pub url_base: String,
    pub username: String,
    pub password: Secret,
    pub category: String,
    /// True when the entered qBittorrent is on this machine; gates adoption.
    pub this_machine: bool,
}

#[derive(Clone, Debug)]
pub struct DesiredMapping {
    pub host: String,
    pub remote_path: String,
    /// Configured local path — never forced to /external-downloads.
    pub local_path: String,
    pub this_machine: bool,
}

/// Planner output. Payloads/fields carry plaintext secrets (qBittorrent
/// password, Prowlarr `apiKey`) because they are sent to the Arr API
/// as-is — so `Debug` is manual and redacts secret-named values
/// everywhere they can nest (see `redact_value`). A derived `Debug`
/// would print those secrets into any log line / panic / dry-run dump.
#[derive(PartialEq)]
pub enum Action {
    /// Create from the qBittorrent schema template with these field updates.
    CreateClient { fields: Vec<(String, Value)> },
    UpdateClient { id: i64, payload: Value, adopted: bool },
    CreateMapping { payload: Value },
    UpdateMapping { id: i64, payload: Value },
    CreateApplication { fields: Vec<(String, Value)> },
    UpdateApplication { id: i64, payload: Value },
    Noop { what: &'static str },
    /// Foreign object in the way; left untouched, reported to the user.
    Skip { reason: String },
}

/// True for field/key names whose values are credentials: `password`,
/// `apiKey`, `api_key`, `x-api-key`, `token`, … Matching is on the
/// alphanumeric-lowercased name and is substring-based, so a future
/// `refreshToken`/`clientSecret` is redacted without a code change;
/// over-redacting a harmless `tokenCount` in a debug dump is fine.
fn is_secret_field(name: &str) -> bool {
    let norm: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    [
        "password",
        "passwd",
        "apikey",
        "secret",
        "token",
        "privatekey",
        "authorization",
        "cookie",
        "credential",
    ]
    .iter()
    .any(|k| norm.contains(k))
}

/// Clone `value` with every secret-named value replaced by
/// `"<redacted>"`, at any depth. Covers both shapes secrets take in a
/// payload: direct keys (`{"apiKey": "…"}`) and Arr field objects
/// (`{"name": "password", "value": "…"}` inside a `fields` array —
/// the shape `apply_fields` actually produces for updates).
fn redact_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let field_is_secret = map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(is_secret_field);
            Value::Object(
                map.iter()
                    .map(|(k, v)| {
                        let v = if is_secret_field(k) || (field_is_secret && k == "value") {
                            Value::String("<redacted>".into())
                        } else {
                            redact_value(v)
                        };
                        (k.clone(), v)
                    })
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        other => other.clone(),
    }
}

fn redact_fields(fields: &[(String, Value)]) -> Vec<(String, Value)> {
    fields
        .iter()
        .map(|(name, value)| {
            let value = if is_secret_field(name) {
                Value::String("<redacted>".into())
            } else {
                redact_value(value)
            };
            (name.clone(), value)
        })
        .collect()
}

impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::CreateClient { fields } => f
                .debug_struct("CreateClient")
                .field("fields", &redact_fields(fields))
                .finish(),
            Action::UpdateClient { id, payload, adopted } => f
                .debug_struct("UpdateClient")
                .field("id", id)
                .field("payload", &redact_value(payload))
                .field("adopted", adopted)
                .finish(),
            Action::CreateMapping { payload } => f
                .debug_struct("CreateMapping")
                .field("payload", &redact_value(payload))
                .finish(),
            Action::UpdateMapping { id, payload } => f
                .debug_struct("UpdateMapping")
                .field("id", id)
                .field("payload", &redact_value(payload))
                .finish(),
            Action::CreateApplication { fields } => f
                .debug_struct("CreateApplication")
                .field("fields", &redact_fields(fields))
                .finish(),
            Action::UpdateApplication { id, payload } => f
                .debug_struct("UpdateApplication")
                .field("id", id)
                .field("payload", &redact_value(payload))
                .finish(),
            Action::Noop { what } => f.debug_struct("Noop").field("what", what).finish(),
            Action::Skip { reason } => {
                f.debug_struct("Skip").field("reason", reason).finish()
            }
        }
    }
}

const THIS_MACHINE_ALIASES: [&str; 5] = [
    "127.0.0.1",
    "localhost",
    "::1",
    "host.containers.internal",
    "host.docker.internal",
];

fn is_this_machine_alias(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if THIS_MACHINE_ALIASES.contains(&host.to_ascii_lowercase().as_str()) {
        return true;
    }
    // Any loopback (127.0.0.2, …) or the unspecified address entered as
    // a host means this machine.
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback() || ip.is_unspecified())
        .unwrap_or(false)
}

/// True for a loopback / RFC1918 / CGNAT / link-local / ULA IP
/// literal. Such an address entered for qBittorrent is only a
/// this-machine *candidate*, never proof: it may be a stale stored
/// LAN IP of this host (entered 192.168.100.46, host renumbered to
/// .50 by DHCP: loopback answers, the stored address times out) or
/// a genuinely other machine on the LAN (a NAS qBittorrent).
/// This-machine treatment (loopback verification, gateway wiring,
/// `.env` healing) requires evidence — proven own address, or the
/// entered host:port failing a TCP probe while loopback:port
/// answers; an entered address that answers is another machine and
/// is used verbatim, credentials included. See reconcile/doctor
/// `qbit_target`.
pub fn is_private_or_local_ip(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let o = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64/10
        }
        Ok(IpAddr::V6(ip)) => {
            let seg = ip.segments();
            ip.is_loopback()
                || ip.is_unspecified()
                || (seg[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
        Err(_) => false,
    }
}

/// This-machine candidate for qBittorrent specifically: loopback
/// alias or any private/local IP literal (see
/// [`is_private_or_local_ip`]). A candidate only earns a probe; it
/// does not by itself earn this-machine routing/verification/
/// healing, and it does not change [`is_this_machine`]'s
/// proven-only semantics.
pub fn is_qbit_this_machine_candidate(host: &str) -> bool {
    is_this_machine_alias(host) || is_private_or_local_ip(host)
}

/// Pure candidate check against a known own-IP set: candidate as
/// above, or an entered IP that is one of this machine's own
/// interface IPs (covers a public-IP own interface too).
pub fn is_qbit_this_machine_candidate_with_own_ips(
    entered: &str,
    own_ips: &[IpAddr],
) -> bool {
    is_qbit_this_machine_candidate(entered)
        || is_this_machine_with_own_ips(entered, own_ips)
}

/// Source IP the kernel would use to reach `dest`, via the UDP
/// connect trick: `connect` on a UDP socket sends nothing, it only
/// fixes the route, and `local_addr` then reveals the interface IP.
/// Std-only interface discovery — no getifaddrs crate.
fn udp_source_ip(dest: IpAddr) -> Option<IpAddr> {
    let bind: IpAddr = if dest.is_ipv6() {
        "::".parse().ok()?
    } else {
        "0.0.0.0".parse().ok()?
    };
    let socket = UdpSocket::bind((bind, 0)).ok()?;
    socket.connect((dest, 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

fn local_hostname() -> Option<String> {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

/// This machine's own interface IPs (primary LAN IP per address
/// family/route, plus whatever the local hostname resolves to).
/// Cached: reconcile asks per app and the answer does not change
/// mid-run. Secondary-interface IPs are covered separately in
/// [`is_this_machine`] by routing to the entered address itself.
pub fn own_interface_ips() -> Vec<IpAddr> {
    static CACHE: std::sync::OnceLock<Vec<IpAddr>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let mut ips: Vec<IpAddr> = Vec::new();
            let mut push = |ip: IpAddr| {
                if !ip.is_unspecified() && !ips.contains(&ip) {
                    ips.push(ip);
                }
            };
            // Well-known anycast + typical LAN gateways: connect sends
            // no packet, these only select routes/interfaces.
            for dest in [
                "8.8.8.8",
                "1.1.1.1",
                "192.168.1.1",
                "192.168.0.1",
                "10.0.0.1",
                "172.16.0.1",
                "2606:4700:4700::1111",
            ] {
                if let Ok(dest) = dest.parse::<IpAddr>() {
                    if let Some(ip) = udp_source_ip(dest) {
                        push(ip);
                    }
                }
            }
            if let Some(hostname) = local_hostname() {
                use std::net::ToSocketAddrs;
                if let Ok(addrs) = (hostname.as_str(), 80).to_socket_addrs() {
                    for addr in addrs {
                        push(addr.ip());
                    }
                }
            }
            ips
        })
        .clone()
}

/// Pure this-machine check against a known set of own IPs (the
/// testable core of [`is_this_machine`]): loopback/alias hosts, or an
/// entered IP that is one of this machine's own interface IPs — e.g.
/// qBittorrent entered as `192.168.100.46` when that is this host's
/// LAN address. A *different* RFC1918 address is another machine.
pub fn is_this_machine_with_own_ips(entered: &str, own_ips: &[IpAddr]) -> bool {
    if is_this_machine_alias(entered) {
        return true;
    }
    let host = entered.trim().trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(ip) => own_ips.contains(&ip),
        Err(_) => false,
    }
}

/// Proven this-machine host for adoption: a loopback/gateway alias
/// or a known own interface IP. A bare private IP is NOT proven —
/// it can be a foreign NAS client/mapping, so private-IP adoption
/// needs the extra evidence the planners check (same port for a
/// download client, same remotePath for a mapping).
fn host_is_this_machine(host: &str, extra_hosts: &[String]) -> bool {
    if is_this_machine_alias(host) {
        return true;
    }
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if extra_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host))
    {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => extra_hosts
            .iter()
            .any(|h| h.parse::<IpAddr>().map(|own| own == ip).unwrap_or(false)),
        Err(_) => false,
    }
}

/// Unproven private/local-IP host: adoptable only with corroborating
/// evidence (port / remotePath match), never on the address alone.
fn host_is_private_candidate(host: &str, extra_hosts: &[String]) -> bool {
    !host_is_this_machine(host, extra_hosts) && is_private_or_local_ip(host)
}

/// Existing download-client port field (number or numeric string).
fn client_port(obj: &Map<String, Value>) -> Option<u16> {
    match field_value(obj, "port") {
        Some(Value::Number(n)) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Servarr masks secret provider fields on GET as `********`.
/// A masked value is not a credential: it must never be adopted,
/// logged, or compared literally against the desired secret —
/// literal comparison made the managed client "drift" on every
/// start, so every start PUT it and re-ran Servarr's save-time
/// qBittorrent test (the failure that blocked Sonarr/Radarr).
pub fn is_masked_secret(value: &str) -> bool {
    value.len() >= 4 && value.chars().all(|c| c == '*')
}

/// Bare host for the Servarr download-client `host` field, which
/// expects a hostname/IP only — not a URL. A desired host entered
/// or derived as `http://host.containers.internal:8080/`,
/// `host.containers.internal:8080`, or with userinfo would make
/// Servarr's save-time test fail "Unable to connect" even though
/// the same host:port answers directly. IPv6 literals lose their
/// brackets (Servarr's field takes `::1`).
pub fn normalize_qbit_host_field(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix("http://")
        .or_else(|| host.strip_prefix("https://"))
        .unwrap_or(host);
    let host = host.split('/').next().unwrap_or(host);
    let host = host.rsplit('@').next().unwrap_or(host).trim();
    if let Some(stripped) = host.strip_prefix('[') {
        if let Some((inside, _)) = stripped.split_once(']') {
            return inside.trim().to_string();
        }
    }
    // host:port (single colon, numeric port): the port belongs in
    // the separate `port` field. A bare IPv6 literal has several
    // colons and is left alone.
    if host.matches(':').count() == 1 {
        if let Some((name, port)) = host.rsplit_once(':') {
            if !name.is_empty() && port.parse::<u16>().is_ok() {
                return name.trim().to_string();
            }
        }
    }
    host.to_string()
}

/// Servarr `urlBase` shape: empty, or a single leading slash with
/// no trailing slash (`qbit` / `/qbit/` -> `/qbit`). Servarr
/// concatenates host:port + urlBase, so a missing leading slash
/// produces a nonsense URL in its connection test.
fn normalize_url_base(url_base: &str) -> String {
    let trimmed = url_base.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

fn client_fields(kind: ArrKind, d: &DesiredClient, include_credentials: bool) -> Vec<(String, Value)> {
    let (cat_field, default_category) = kind.category_field();
    let category = if d.category.trim().is_empty() {
        default_category.to_string()
    } else {
        d.category.trim().to_string()
    };
    let mut fields = vec![
        ("host".into(), json!(normalize_qbit_host_field(&d.host))),
        ("port".into(), json!(d.port)),
        ("useSsl".into(), json!(d.use_ssl)),
        ("urlBase".into(), json!(normalize_url_base(&d.url_base))),
        (cat_field.into(), json!(category)),
    ];
    if include_credentials {
        fields.push(("username".into(), json!(d.username)));
        fields.push(("password".into(), json!(d.password.expose())));
    }
    fields
}

/// One field comparison, tolerant of the representations Servarr
/// round-trips (port as string, `useSsl` as `"false"`, urlBase
/// `/` vs empty, host case / URL spelling) and of masked secrets:
/// a masked stored secret counts as matching a non-empty desired
/// secret because Servarr will not reveal the stored value to
/// compare — the alternative is a PUT (and a save-time
/// connection test, and a credential re-test towards a ban) on
/// every start. Any real drift in a non-secret field still
/// updates, and that update payload carries the real desired
/// secret, so a changed password lands with the next real change
/// or when the stored field is ever returned unmasked.
fn field_values_match(name: &str, got: &Value, want: &Value) -> bool {
    if got == want {
        return true;
    }
    if is_secret_field(name) {
        if let (Some(got), Some(want)) = (got.as_str(), want.as_str()) {
            return is_masked_secret(got) && !want.is_empty();
        }
    }
    match name {
        "host" => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => normalize_qbit_host_field(g)
                .eq_ignore_ascii_case(&normalize_qbit_host_field(w)),
            _ => false,
        },
        "urlBase" => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => normalize_url_base(g) == normalize_url_base(w),
            _ => false,
        },
        "port" => {
            let num = |v: &Value| match v {
                Value::Number(n) => n.as_u64(),
                Value::String(s) => s.trim().parse().ok(),
                _ => None,
            };
            num(got).is_some() && num(got) == num(want)
        }
        "useSsl" => {
            let boolean = |v: &Value| match v {
                Value::Bool(b) => Some(*b),
                Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                },
                _ => None,
            };
            boolean(got).is_some() && boolean(got) == boolean(want)
        }
        "baseUrl" | "prowlarrUrl" => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => {
                g.trim().trim_end_matches('/') == w.trim().trim_end_matches('/')
            }
            _ => false,
        },
        _ => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => g.trim() == w.trim(),
            _ => false,
        },
    }
}

fn fields_match(obj: &Map<String, Value>, fields: &[(String, Value)]) -> bool {
    fields.iter().all(|(name, want)| match field_value(obj, name) {
        Some(got) => field_values_match(name, got, want),
        // Absent field with a default desired value (empty urlBase,
        // useSsl off) is already correct; Servarr omits defaults
        // in some schema/GET shapes.
        None => matches!(want, Value::Bool(false))
            || want.as_str().is_some_and(|s| s.is_empty()),
    })
}

fn apply_fields(obj: &Map<String, Value>, fields: &[(String, Value)]) -> Value {
    let mut payload = obj.clone();
    let updates: Vec<(&str, Value)> =
        fields.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
    let merged = merge_fields(payload.get("fields"), &updates);
    payload.insert("fields".into(), merged);
    Value::Object(payload)
}

/// Plan the qBittorrent download client for one Arr app.
pub fn plan_download_client(
    kind: ArrKind,
    desired: &DesiredClient,
    actual: &[Map<String, Value>],
) -> Action {
    plan_download_client_with_hosts(kind, desired, actual, &[])
}

/// As [`plan_download_client`], with this machine's own interface IPs
/// (as strings) also counting as this-machine hosts for adoption: an
/// existing client pointing at the host's LAN IP (192.168.100.46) is
/// the stale this-machine client, not a foreign one.
pub fn plan_download_client_with_hosts(
    kind: ArrKind,
    desired: &DesiredClient,
    actual: &[Map<String, Value>],
    this_machine_hosts: &[String],
) -> Action {
    let qbit: Vec<&Map<String, Value>> = actual
        .iter()
        .filter(|c| {
            c.get("implementation").and_then(Value::as_str) == Some("QBittorrent")
        })
        .collect();

    // 1. Managed client: full reconcile incl. credentials + category.
    if let Some(managed) = qbit
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some(MANAGED_CLIENT_NAME))
    {
        let fields = client_fields(kind, desired, true);
        let enable_ok = managed.get("enable").and_then(Value::as_bool) == Some(true);
        if enable_ok && fields_match(managed, &fields) {
            return Action::Noop { what: "download client" };
        }
        let Some(id) = valid_id(managed) else {
            return Action::Skip {
                reason: format!("{} has no valid id; fix it in {} manually", MANAGED_CLIENT_NAME, kind.name()),
            };
        };
        let mut payload = apply_fields(managed, &fields);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("enable".into(), json!(true));
        }
        return Action::UpdateClient { id, payload, adopted: false };
    }

    // 2. Adoption: alias-host client, only when qBit is this machine.
    //    Keeps name/category/credentials; corrects routing and
    //    re-enables a disabled client (see module docs).
    if desired.this_machine {
        fn host_of(c: &Map<String, Value>) -> &str {
            field_value(c, "host").and_then(Value::as_str).unwrap_or("")
        }
        // Identity evidence beyond the host spelling, strongest
        // first: 0 = port+useSsl+urlBase all match the desired
        // qBittorrent, 1 = port matches but scheme/urlBase differ
        // (another instance behind a proxy path), 2 = port differs
        // or is absent (a second qBittorrent on this machine, or a
        // stale port from before a move). Candidates are ranked by
        // this evidence, then proven-host before private-IP, then
        // enabled before disabled — never by list order alone, so a
        // foreign second instance listed first cannot be hijacked
        // ahead of the exact-match client listed second. A
        // private-IP client is eligible only with a matching port
        // (stale-DHCP spelling); a foreign NAS qBittorrent on
        // another port is never adopted.
        let identity_rank = |c: &Map<String, Value>| -> u8 {
            if client_port(c) != Some(desired.port) {
                return 2;
            }
            let routing = vec![
                ("useSsl".to_string(), json!(desired.use_ssl)),
                (
                    "urlBase".to_string(),
                    json!(normalize_url_base(&desired.url_base)),
                ),
            ];
            if fields_match(c, &routing) {
                0
            } else {
                1
            }
        };
        type Ranked<'a> = (u8, u8, u8, usize, &'a Map<String, Value>);
        let mut ranked: Vec<Ranked<'_>> = qbit
            .iter()
            .enumerate()
            .filter_map(|(index, c)| {
                let host = host_of(c);
                let host_class = if host_is_this_machine(host, this_machine_hosts) {
                    0
                } else if host_is_private_candidate(host, this_machine_hosts)
                    && client_port(c) == Some(desired.port)
                {
                    1
                } else {
                    return None;
                };
                let disabled =
                    u8::from(c.get("enable").and_then(Value::as_bool) != Some(true));
                Some((identity_rank(c), host_class, disabled, index, *c))
            })
            .collect();
        ranked.sort_by_key(|r| (r.0, r.1, r.2, r.3));
        // Ambiguity guard: imperfect identity evidence (rank > 0)
        // is adopted only when it is the *only* qBittorrent client
        // — the legacy stale-port/scheme correction. With several
        // clients, a wrong-port/scheme one is just as likely the
        // user's deliberate second instance, so leave every client
        // alone and create the managed one instead of hijacking it.
        let adoptable = ranked
            .first()
            .filter(|r| (r.0 == 0 && r.1 == 0) || qbit.len() == 1)
            .map(|r| r.4);
        if let Some(existing) = adoptable {
            let (cat_field, _) = kind.category_field();
            let mut fields = client_fields(kind, desired, false);
            fields.retain(|(n, _)| n != cat_field); // keep user's category
            let enable_ok =
                existing.get("enable").and_then(Value::as_bool) == Some(true);
            if enable_ok && fields_match(existing, &fields) {
                return Action::Noop { what: "download client (adopted)" };
            }
            let Some(id) = valid_id(existing) else {
                return Action::Skip {
                    reason: "existing qBittorrent client has no valid id".into(),
                };
            };
            // Disabled adopted client: routing may already match,
            // but nothing downloads while it is disabled, so the
            // update must flip enable on (managed clients already
            // force enable=true; adopted ones now do too).
            let mut payload = apply_fields(existing, &fields);
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("enable".into(), json!(true));
            }
            return Action::UpdateClient {
                id,
                payload,
                adopted: true,
            };
        }
    }

    // 3. Nothing usable: create managed client from schema.
    Action::CreateClient { fields: client_fields(kind, desired, true) }
}

/// Build a create payload from the schema's QBittorrent template.
pub fn build_create_client(
    schema: &[Map<String, Value>],
    fields: &[(String, Value)],
) -> Option<Value> {
    let template = schema
        .iter()
        .find(|c| c.get("implementation").and_then(Value::as_str) == Some("QBittorrent"))?;
    let mut payload = apply_fields(template, fields);
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("id");
        obj.insert("name".into(), json!(MANAGED_CLIENT_NAME));
        obj.insert("enable".into(), json!(true));
    }
    Some(payload)
}

fn norm_path(p: &str) -> String {
    let t = p.trim();
    if t.len() > 1 {
        t.trim_end_matches('/').to_string()
    } else {
        t.to_string()
    }
}

/// Plan the remote path mapping for one Arr app.
pub fn plan_remote_path_mapping(
    desired: &DesiredMapping,
    actual: &[Map<String, Value>],
) -> Action {
    plan_remote_path_mapping_with_hosts(desired, actual, &[])
}

/// As [`plan_remote_path_mapping`], with own interface IPs counting
/// as this-machine mapping hosts for stale-mapping adoption.
pub fn plan_remote_path_mapping_with_hosts(
    desired: &DesiredMapping,
    actual: &[Map<String, Value>],
    this_machine_hosts: &[String],
) -> Action {
    let get = |m: &Map<String, Value>, k: &str| {
        m.get(k).and_then(Value::as_str).unwrap_or("").to_string()
    };
    // Exact host+remote: fix localPath if it drifted (Python preserved a
    // wrong localPath forever).
    if let Some(m) = actual.iter().find(|m| {
        get(m, "host") == desired.host
            && norm_path(&get(m, "remotePath")) == norm_path(&desired.remote_path)
    }) {
        if norm_path(&get(m, "localPath")) == norm_path(&desired.local_path) {
            return Action::Noop { what: "remote path mapping" };
        }
        let Some(id) = valid_id(m) else {
            return Action::Skip { reason: "remote path mapping has no valid id".into() };
        };
        let mut payload = m.clone();
        payload.insert("localPath".into(), json!(desired.local_path));
        return Action::UpdateMapping { id, payload: Value::Object(payload) };
    }
    // Stale this-machine mapping (old host alias or old drive path):
    // adopt and correct it instead of piling up mappings.
    if desired.this_machine {
        // Rank by path evidence, never list order alone: remotePath
        // match (0) beats localPath match (1) beats neither (2),
        // proven host before private-IP within a rank. A private-IP
        // mapping is eligible only with a matching remotePath — a
        // foreign NAS mapping for a different remote tree is left
        // alone. Ambiguity guard: a mapping matching neither path
        // is adopted only when it is the *only* mapping (the legacy
        // stale-host-and-drive correction); with several mappings
        // it is just as likely another download client's mapping,
        // so create the desired one instead of hijacking it.
        let mut ranked: Vec<(u8, u8, usize, &Map<String, Value>)> = actual
            .iter()
            .enumerate()
            .filter_map(|(index, m)| {
                let host = get(m, "host");
                let remote_match =
                    norm_path(&get(m, "remotePath")) == norm_path(&desired.remote_path);
                let host_class = if host_is_this_machine(&host, this_machine_hosts) {
                    0
                } else if host_is_private_candidate(&host, this_machine_hosts)
                    && remote_match
                {
                    1
                } else {
                    return None;
                };
                let rank = if remote_match {
                    0
                } else if norm_path(&get(m, "localPath"))
                    == norm_path(&desired.local_path)
                {
                    1
                } else {
                    2
                };
                Some((rank, host_class, index, m))
            })
            .collect();
        ranked.sort_by_key(|r| (r.0, r.1, r.2));
        let adoptable = ranked
            .first()
            .filter(|r| (r.0 < 2 && r.1 == 0) || actual.len() == 1)
            .map(|r| r.3);
        if let Some(m) = adoptable {
            let Some(id) = valid_id(m) else {
                return Action::Skip { reason: "remote path mapping has no valid id".into() };
            };
            let mut payload = m.clone();
            payload.insert("host".into(), json!(desired.host));
            payload.insert("remotePath".into(), json!(desired.remote_path));
            payload.insert("localPath".into(), json!(desired.local_path));
            return Action::UpdateMapping { id, payload: Value::Object(payload) };
        }
    }
    Action::CreateMapping {
        payload: json!({
            "host": desired.host,
            "remotePath": desired.remote_path,
            "localPath": desired.local_path,
        }),
    }
}

#[derive(Clone, Debug)]
pub struct DesiredApplication {
    pub kind: ArrKind, // Sonarr/Radarr/Lidarr as seen from Prowlarr
    /// URL Prowlarr uses to reach the app (service DNS on nyams network).
    pub app_url: String,
    /// URL the app uses to reach Prowlarr.
    pub prowlarr_url: String,
    pub api_key: Secret,
}

/// Plan one Prowlarr application registration. fullSync + categories,
/// never addOnly (that caused the empty-indexer RSS/Automatic bug).
pub fn plan_application(
    desired: &DesiredApplication,
    actual: &[Map<String, Value>],
) -> Action {
    let managed_name = desired.kind.managed_app_name();
    let fields: Vec<(String, Value)> = vec![
        ("prowlarrUrl".into(), json!(desired.prowlarr_url)),
        ("baseUrl".into(), json!(desired.app_url)),
        ("apiKey".into(), json!(desired.api_key.expose())),
        ("syncCategories".into(), json!(desired.kind.sync_categories())),
    ];
    if let Some(app) = actual
        .iter()
        .find(|a| a.get("name").and_then(Value::as_str) == Some(managed_name.as_str()))
    {
        let sync_ok =
            app.get("syncLevel").and_then(Value::as_str) == Some("fullSync");
        if sync_ok && fields_match(app, &fields) {
            return Action::Noop { what: "prowlarr application" };
        }
        let Some(id) = valid_id(app) else {
            return Action::Skip {
                reason: format!("{managed_name} has no valid id"),
            };
        };
        let mut payload = apply_fields(app, &fields);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("syncLevel".into(), json!("fullSync"));
        }
        return Action::UpdateApplication { id, payload };
    }
    Action::CreateApplication { fields }
}

pub fn build_create_application(
    schema: &[Map<String, Value>],
    desired: &DesiredApplication,
    fields: &[(String, Value)],
) -> Option<Value> {
    let impl_name = desired.kind.name();
    let template = schema
        .iter()
        .find(|a| a.get("implementation").and_then(Value::as_str) == Some(impl_name))?;
    let mut payload = apply_fields(template, fields);
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("id");
        obj.insert("name".into(), json!(desired.kind.managed_app_name()));
        obj.insert("syncLevel".into(), json!("fullSync"));
    }
    Some(payload)
}

// ---------------------------------------------------------------- qBittorrent

/// True only for qBittorrent's IP-ban body ("Your IP address has
/// been banned after too many failed authentication attempts.").
/// A bare 403 is NOT a ban: qBittorrent also answers 403 for
/// auth-required and Host-header-validation rejections, and calling
/// those a ban sends the user restarting qBittorrent for nothing
/// while the real fix (credentials / server domains) goes unmade.
pub fn qbit_body_is_ban(body: &[u8]) -> bool {
    String::from_utf8_lossy(body)
        .to_ascii_lowercase()
        .contains("banned")
}

/// Classification of one qBittorrent login response. The cases
/// users actually hit must never collapse into each other, across
/// both login contracts: qBittorrent <5.2 answers 200 `Ok.` /
/// 200 `Fails.`; 5.2+ answers 204 with an empty body on success
/// and 401 on wrong credentials. 403 + ban body = IP ban,
/// 403 otherwise = auth required or Host header rejected
/// (reachable, credentials unproven), and no response at all =
/// unreachable (transport error, not this enum). Treating the
/// 204 empty body as malformed (the old code) reported a
/// successful login as a generic failure, which then let
/// unproven credentials be written to Arr and masked the real
/// Sonarr/Radarr failure behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QbitLoginOutcome {
    /// 204 empty body (5.2+) or HTTP 200 `Ok.` (older): logged in
    /// (session cookie still to be collected when one is issued).
    Ok,
    /// HTTP 200 `Fails.` (older) or HTTP 401 (5.2+): wrong
    /// username/password.
    WrongCredentials,
    /// HTTP 403 with the ban body: restart qBittorrent, don't retry.
    Banned,
    /// HTTP 403 without a ban body: auth required / Host header.
    Forbidden,
    /// Anything else (redirect, 5xx, unexpected 200 body): neither
    /// success nor proof about the credentials.
    Unexpected { status: u16 },
}

/// Pure login-response classification, shared by `verify_login` and
/// doctor/wiring reporting so every surface names the same case.
pub fn classify_qbit_login_response(status: u16, body: &[u8]) -> QbitLoginOutcome {
    let text = String::from_utf8_lossy(body);
    match status {
        // 204 No Content is the 5.2+ success answer; it has no
        // body by definition, so there is nothing to check.
        204 => QbitLoginOutcome::Ok,
        200 if text.trim() == "Ok." => QbitLoginOutcome::Ok,
        200 if text.trim() == "Fails." => QbitLoginOutcome::WrongCredentials,
        401 | 403 if qbit_body_is_ban(body) => QbitLoginOutcome::Banned,
        // 5.2+ wrong credentials. A 401 here is the login endpoint
        // rejecting the pair, not a generic auth-required: the
        // credentials were presented and refused.
        401 => QbitLoginOutcome::WrongCredentials,
        403 => QbitLoginOutcome::Forbidden,
        _ => QbitLoginOutcome::Unexpected { status },
    }
}

/// What a `verify_login` result proves, for gating Arr writes.
/// Only [`QbitVerifyGate::Proven`] may PUT those credentials into
/// a managed download client: on a generic verify error
/// (unreachable, forbidden, malformed, 5xx) the pair is unproven,
/// and writing it stomps the Arr-stored pair and makes Servarr
/// re-test it towards an IP ban. Routing-only correction of an
/// adopted client (stored credentials preserved) is not gated by
/// this. Callers in reconcile own the gate; this is the shared
/// classification so no surface re-derives it wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QbitVerifyGate {
    /// Login accepted (204 / 200 `Ok.`): credentials proven.
    Proven,
    /// Login rejected (`Fails.` / 401): credentials wrong.
    Rejected,
    /// IP banned: do not retry, do not write credentials.
    Banned,
    /// Anything else: reachable-or-not is known, credentials are
    /// not proven either way. Do not PUT them to Arr.
    Unproven,
}

pub fn qbit_verify_gate(result: &ApiResult<String>) -> QbitVerifyGate {
    match result {
        Ok(_) => QbitVerifyGate::Proven,
        Err(ApiError::LoginFailed) => QbitVerifyGate::Rejected,
        Err(ApiError::Banned) => QbitVerifyGate::Banned,
        Err(_) => QbitVerifyGate::Unproven,
    }
}

/// Sanitized one-line excerpt of a qBittorrent error body for
/// `QbitForbidden`: credential-looking values redacted, and the
/// exact password (raw and form-encoded) scrubbed even if the
/// server echoed it bare. The password is never logged.
fn qbit_error_excerpt(body: &[u8], password: Option<&Secret>) -> String {
    let mut excerpt = summarize_error_body(body);
    if let Some(password) = password {
        for needle in [password.expose().to_string(), form_encode(password.expose())] {
            if !needle.is_empty() {
                excerpt = excerpt.replace(&needle, "<redacted>");
            }
        }
    }
    excerpt
}

/// Minimal qBittorrent WebUI client: credential verification + doctor.
/// Ban avoidance is correctness: exactly one login attempt per call;
/// success is 204 empty (5.2+) or the `Ok.` body (older), failure
/// is 401 (5.2+) or `Fails.` with HTTP 200 (older).
pub struct QbitClient {
    transport: Arc<dyn Transport>,
    base: String,
}

impl QbitClient {
    pub fn new(transport: Arc<dyn Transport>, base: &str) -> Self {
        // Verbatim: the caller decides the base from evidence
        // (reconcile `qbit_target`). Healing a private-IP base to
        // loopback here would send another machine's credentials to
        // whatever answers on loopback.
        QbitClient {
            transport,
            base: base.trim().trim_end_matches('/').to_string(),
        }
    }

    /// Base verification actually goes to (for report lines).
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Exactly ONE login attempt, never retried: repeated failures
    /// ban the IP, and a second attempt could turn wrong
    /// credentials into a ban. Returns the session cookie pair on
    /// success (empty when qBittorrent issued none, e.g. auth
    /// bypass for whitelisted subnets — the 204/`Ok.` answer is
    /// the proof, a missing cookie does not un-prove it). A transport failure stays `Unreachable` (the only
    /// "not reachable" case); every HTTP answer is classified by
    /// status + body via [`classify_qbit_login_response`].
    pub fn verify_login(&self, username: &str, password: &Secret) -> ApiResult<String> {
        let form = format!(
            "username={}&password={}",
            form_encode(username),
            form_encode(password.expose())
        );
        let referer = format!("{}/", self.base);
        let resp = self.transport.request(
            "qBittorrent",
            "POST",
            &format!("{}/api/v2/auth/login", self.base),
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Referer", &referer),
            ],
            Some(form.as_bytes()),
            Duration::from_secs(10),
        )?;
        match classify_qbit_login_response(resp.status, &resp.body) {
            QbitLoginOutcome::Ok => {}
            QbitLoginOutcome::WrongCredentials => return Err(ApiError::LoginFailed),
            QbitLoginOutcome::Banned => return Err(ApiError::Banned),
            QbitLoginOutcome::Forbidden => {
                return Err(ApiError::QbitForbidden {
                    url: redact_url_userinfo(&self.base),
                    status: resp.status,
                    body: qbit_error_excerpt(&resp.body, Some(password)),
                })
            }
            QbitLoginOutcome::Unexpected { status } => {
                // Redirects are refused (credentials never forwarded);
                // an unexpected 200 body is not proof the credentials
                // are wrong, so it is not LoginFailed either.
                return Err(match status {
                    200..=299 => ApiError::Malformed {
                        service: "qBittorrent",
                        what: "login",
                        detail: format!(
                            "HTTP {status} with unexpected body ({}), expected \
                             204 (empty), \"Ok.\" or \"Fails.\"",
                            qbit_error_excerpt(&resp.body, Some(password))
                        ),
                    },
                    301 | 302 | 303 | 307 | 308 => ApiError::Redirect {
                        service: "qBittorrent",
                        status,
                    },
                    _ => ApiError::Http {
                        service: "qBittorrent",
                        status,
                        body: qbit_error_excerpt(&resp.body, Some(password)),
                    },
                })
            }
        }
        // Cookie is SID, newer qBit QBT_SID_<port>: replay the
        // session pair whichever name the server chose (the port
        // in the name is qBittorrent's own WebUI port, so it cannot
        // be derived from the base URL). Prefer a session-named
        // cookie over any other Set-Cookie that rode along; fall
        // back to the first pair; no cookie at all (auth bypass)
        // is still a proven login and returns an empty pair.
        let pairs: Vec<String> = resp
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, v)| v.split(';').next())
            .map(|c| c.trim().to_string())
            .filter(|c| c.contains('='))
            .collect();
        let cookie = pairs
            .iter()
            .find(|c| {
                let name = c.split('=').next().unwrap_or("");
                name == "SID" || name.starts_with("QBT_SID")
            })
            .or_else(|| pairs.first())
            .cloned()
            .unwrap_or_default();
        Ok(cookie)
    }

    pub fn version(&self, cookie: &str) -> ApiResult<String> {
        let resp = self.transport.request(
            "qBittorrent",
            "GET",
            &format!("{}/api/v2/app/version", self.base),
            &[("Cookie", cookie)],
            None,
            Duration::from_secs(10),
        )?;
        // Same 403 split as login: ban body = Banned, any other
        // 401/403 = reachable but auth required / Host header
        // rejected (QbitForbidden), never a bare "not reachable".
        match resp.status {
            403 if qbit_body_is_ban(&resp.body) => return Err(ApiError::Banned),
            401 | 403 => {
                return Err(ApiError::QbitForbidden {
                    url: redact_url_userinfo(&self.base),
                    status: resp.status,
                    body: qbit_error_excerpt(&resp.body, None),
                })
            }
            _ => {}
        }
        check_status("qBittorrent", resp.status, &resp.body)?;
        Ok(String::from_utf8_lossy(&resp.body).trim().to_string())
    }

    /// One authenticated (session-cookie) request; never logs in
    /// itself — callers reuse the cookie from the single
    /// `verify_login` attempt, so category work cannot burn another
    /// login towards a ban. Same 401/403 split as `version`.
    fn authed(
        &self,
        cookie: &str,
        method: &str,
        path: &str,
        form: Option<&str>,
    ) -> ApiResult<Response> {
        let referer = format!("{}/", self.base);
        let mut headers: Vec<(&str, &str)> =
            vec![("Cookie", cookie), ("Referer", &referer)];
        if form.is_some() {
            headers.push(("Content-Type", "application/x-www-form-urlencoded"));
        }
        let resp = self.transport.request(
            "qBittorrent",
            method,
            &format!("{}{path}", self.base),
            &headers,
            form.map(str::as_bytes),
            Duration::from_secs(10),
        )?;
        match resp.status {
            403 if qbit_body_is_ban(&resp.body) => Err(ApiError::Banned),
            401 | 403 => Err(ApiError::QbitForbidden {
                url: redact_url_userinfo(&self.base),
                status: resp.status,
                body: qbit_error_excerpt(&resp.body, None),
            }),
            _ => {
                check_status("qBittorrent", resp.status, &resp.body)?;
                Ok(resp)
            }
        }
    }

    /// Existing categories: name -> savePath ("" when qBittorrent
    /// stores none, i.e. the category inherits the default save
    /// path instead of its own subdirectory).
    pub fn categories(
        &self,
        cookie: &str,
    ) -> ApiResult<std::collections::BTreeMap<String, String>> {
        let resp = self.authed(cookie, "GET", "/api/v2/torrents/categories", None)?;
        let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            ApiError::Malformed {
                service: "qBittorrent",
                what: "categories",
                detail: e.to_string(),
            }
        })?;
        let obj = parsed.as_object().ok_or_else(|| ApiError::Malformed {
            service: "qBittorrent",
            what: "categories",
            detail: "expected a JSON object".into(),
        })?;
        Ok(obj
            .iter()
            .map(|(name, v)| {
                let save = v
                    .get("savePath")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                (name.clone(), save)
            })
            .collect())
    }

    /// Create a category with its own save path.
    pub fn create_category(
        &self,
        cookie: &str,
        category: &str,
        save_path: &str,
    ) -> ApiResult<()> {
        let form = format!(
            "category={}&savePath={}",
            form_encode(category),
            form_encode(save_path)
        );
        self.authed(cookie, "POST", "/api/v2/torrents/createCategory", Some(&form))?;
        Ok(())
    }

    /// Set an existing category's save path. Callers only use this
    /// for a category with no save path of its own; a user's
    /// explicit non-empty path is never overwritten by reconcile.
    pub fn edit_category(
        &self,
        cookie: &str,
        category: &str,
        save_path: &str,
    ) -> ApiResult<()> {
        let form = format!(
            "category={}&savePath={}",
            form_encode(category),
            form_encode(save_path)
        );
        self.authed(cookie, "POST", "/api/v2/torrents/editCategory", Some(&form))?;
        Ok(())
    }
}

fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Resolve the qBit host an Arr container should use, from network
/// mode, for a *proven* this-machine host (loopback alias or own
/// interface IP) -> 127.0.0.1 on host-net,
/// host.containers.internal on bridge (a bridge container's
/// 127.0.0.1 is itself). A bare private IP is not proof (it may be
/// a NAS, or a stale DHCP address): it passes through verbatim
/// here; callers that probed and proved the stale-LAN-IP case pass
/// the gateway/loopback spelling themselves.
pub fn resolve_qbit_host(entered: &str, arr_host_network: bool) -> String {
    if is_this_machine(entered) {
        if arr_host_network {
            "127.0.0.1".to_string()
        } else {
            "host.containers.internal".to_string()
        }
    } else {
        entered.to_string()
    }
}

/// Pure core of [`resolve_qbit_host`] against a known own-IP set.
pub fn resolve_qbit_host_with_own_ips(
    entered: &str,
    arr_host_network: bool,
    own_ips: &[IpAddr],
) -> String {
    if is_this_machine_with_own_ips(entered, own_ips) {
        if arr_host_network {
            "127.0.0.1".to_string()
        } else {
            "host.containers.internal".to_string()
        }
    } else {
        entered.to_string()
    }
}

/// Minimal http(s) URL split for qBit healing: (scheme, host, port,
/// path-without-trailing-slash). None when unparseable.
fn split_qbit_url(url: &str) -> Option<(String, String, Option<u16>, String)> {
    let (scheme, rest) = url.trim().trim_end_matches('/').split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() => Some(p.parse().ok()?),
            _ => None,
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, p)) => (host.to_string(), Some(p.parse().ok()?)),
            None => (authority.to_string(), None),
        }
    };
    if host.trim().is_empty() {
        return None;
    }
    Some((
        scheme,
        host.trim().to_string(),
        port,
        path.trim_end_matches('/').to_string(),
    ))
}

/// Normalize a qBit base URL for verification from this host: only
/// a proven loopback/gateway alias becomes 127.0.0.1, same port
/// and urlBase. A private-IP base passes through verbatim — it may
/// be another machine, and credentials must never be redirected to
/// loopback on a guess (the stale-LAN-IP heal is evidence-gated in
/// reconcile, which builds the loopback base itself). https and
/// hostname/public bases pass through verbatim too.
pub fn heal_qbit_base(base: &str) -> String {
    let trimmed = base.trim().trim_end_matches('/');
    match split_qbit_url(trimmed) {
        Some((scheme, host, port, path))
            if scheme == "http" && is_this_machine_alias(&host) =>
        {
            format!("http://127.0.0.1:{}{path}", port.unwrap_or(80))
        }
        _ => trimmed.to_string(),
    }
}

/// Base URL nyams itself should verify qBit login against:
/// loopback only for a proven loopback/gateway alias, entered host
/// otherwise (a private IP may be another machine; the
/// evidence-gated stale-LAN-IP case is decided by reconcile's
/// probe, not here).
pub fn qbit_verify_base(
    entered_host: &str,
    port: u16,
    use_ssl: bool,
    url_base: &str,
) -> String {
    let base = url_base.trim().trim_matches('/');
    let suffix = if base.is_empty() {
        String::new()
    } else {
        format!("/{base}")
    };
    if !use_ssl && is_this_machine_alias(entered_host) {
        format!("http://127.0.0.1:{port}{suffix}")
    } else if use_ssl {
        format!("https://{}{suffix}", authority_host_port(entered_host, port))
    } else {
        format!("http://{}{suffix}", authority_host_port(entered_host, port))
    }
}

fn authority_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The `.env` value `QBITTORRENT_EXTERNAL_URL` should be healed to,
/// when evidence proved qBit is on this machine (entered host:port
/// probe failed, loopback login verified) but the
/// stored URL still carries a LAN/private IP: loopback, same port
/// and urlBase (`http://192.168.100.46:8080` ->
/// `http://127.0.0.1:8080`). None when already loopback/hostname/
/// https, or that proof is absent (never rewrite config on a
/// guess; an entered address that answers is another machine).
/// Callers must also gate on external mode — a dormant URL in
/// local mode is not healed. Persistence itself lives in
/// reconcile/config (outside this crate).
pub fn healed_external_qbit_url(
    entered_url: &str,
    loopback_qbit_ok: bool,
) -> Option<String> {
    if !loopback_qbit_ok {
        return None;
    }
    let (scheme, host, port, path) = split_qbit_url(entered_url)?;
    if scheme != "http"
        || !is_private_or_local_ip(&host)
        || is_this_machine_alias(&host)
    {
        return None;
    }
    Some(format!("http://127.0.0.1:{}{path}", port.unwrap_or(80)))
}

// ------------------------------------------------------- qBit diagnosis
//
// One classification for start/doctor messages, so "down", "stale
// LAN IP", "proxy hijack", "ban" and "bind/firewall" are never
// collapsed into a bare timeout. Probes are inputs (pure): callers
// probe loopback and, for a private entered host, the entered
// address — always bypassing any proxy (ureq `.proxy(None)`, doctor
// raw TcpStream, wiring curl `--noproxy '*'`).

/// Outcome of one unauthenticated qBit version probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QbitProbe {
    /// 200 with a qBittorrent version string.
    Qbit(String),
    /// 403 with the ban body: IP ban after failed logins.
    Banned,
    /// 401/403 without a ban body: reachable, but auth required or
    /// the Host header was rejected. Not a ban, not down.
    Forbidden,
    /// Connection refused: nothing listening there.
    Refused,
    /// Connect/read timed out: stale IP, firewall drop, or a proxy
    /// hijacking the request (for proxy-respecting clients).
    Timeout,
    /// Answered, but not qBittorrent (other service / other status).
    Other(String),
}

/// Classify one HTTP response to the unauthenticated version probe
/// (`GET /api/v2/app/version`). A 403 is split by body exactly like
/// login: ban body = [`QbitProbe::Banned`], anything else =
/// [`QbitProbe::Forbidden`] (reachable; auth/Host header). Callers
/// map connect errors themselves: refused = [`QbitProbe::Refused`],
/// timeout = [`QbitProbe::Timeout`] — the only "not reachable"
/// cases, so a reachable-but-403 qBit is never reported as down.
pub fn qbit_probe_from_http(status: u16, body: &[u8]) -> QbitProbe {
    match status {
        200 => {
            let text = String::from_utf8_lossy(body);
            let version = text.trim();
            // qBit answers a bare version ("v5.0.3"); a login page or
            // another service's 200 is not qBittorrent.
            let digits = version.strip_prefix('v').unwrap_or(version);
            if !digits.is_empty()
                && digits.chars().all(|c| c.is_ascii_digit() || c == '.')
                && digits.contains('.')
            {
                QbitProbe::Qbit(version.to_string())
            } else {
                QbitProbe::Other(format!(
                    "HTTP 200 with non-version body ({})",
                    summarize_error_body(body)
                ))
            }
        }
        403 if qbit_body_is_ban(body) => QbitProbe::Banned,
        401 | 403 => QbitProbe::Forbidden,
        _ => QbitProbe::Other(format!(
            "HTTP {status} ({})",
            summarize_error_body(body)
        )),
    }
}

/// Classified qBit reachability, with a user-facing message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QbitDiagnosis {
    /// qBit answers where expected.
    Healthy { version: String },
    /// Entered LAN IP is stale/wrong but loopback qBit is up:
    /// routing healed to loopback / host.containers.internal and
    /// the stored URL should be rewritten to loopback.
    StaleLanIpHealed { entered: String, healed_url: String },
    /// Loopback qBit up, entered LAN address times out while a proxy
    /// env is set and no_proxy does not cover the LAN address:
    /// proxy-respecting clients (curl, browsers) are hijacked.
    ProxyHijack { entered: String },
    /// Nothing listening on loopback (refused): qBit down / wrong port.
    Down { port: u16 },
    /// 403 with the ban body: IP ban. Restart qBittorrent to clear
    /// it; never retry logins before that.
    Banned,
    /// 401/403 without a ban body at `entered`: reachable, but auth
    /// required or Host header rejected. Not a ban, not unreachable.
    Forbidden { entered: String },
    /// Answers on the entered LAN address but refused on loopback,
    /// or times out even on loopback: bound to one interface only,
    /// or a firewall is dropping it.
    BindOrFirewall { entered: String, port: u16 },
    /// Something else is on the port.
    NotQbit { detail: String },
}

impl QbitDiagnosis {
    pub fn message(&self) -> String {
        match self {
            QbitDiagnosis::Healthy { version } => {
                format!("qBittorrent {version} reachable")
            }
            QbitDiagnosis::StaleLanIpHealed { entered, healed_url } => format!(
                "qBittorrent is up on 127.0.0.1 but the stored external URL host {entered}                  does not answer (stale LAN IP after DHCP renumbering, or firewall): healed —                  Arr uses host.containers.internal, verification uses loopback, and                  QBITTORRENT_EXTERNAL_URL should be {healed_url} (never store a LAN IP for                  an own service)"
            ),
            QbitDiagnosis::ProxyHijack { entered } => format!(
                "qBittorrent is up on 127.0.0.1 but {entered} times out even bypassing                  the proxy (nyams probes bypass it; firewall/bind on the LAN interface),                  and a proxy environment variable is set whose no_proxy does not cover                  {entered}, so the proxy may also hijack curl/browser requests to it;                  add the LAN range to no_proxy or use 127.0.0.1 / host.containers.internal"
            ),
            QbitDiagnosis::Down { port } => format!(
                "qBittorrent not reachable on 127.0.0.1:{port} (connection refused):                  qBittorrent is down or its Web UI port is not {port}; start qBittorrent                  and check the Web UI port"
            ),
            QbitDiagnosis::Banned => {
                "qBittorrent is reachable but answered HTTP 403 \"Your IP address \
                 has been banned\" after too many failed logins: fix the \
                 username/password in nyams config first, restart qBittorrent \
                 to clear the ban, then run nyams start once — do not retry \
                 the login before restarting qBittorrent"
                    .to_string()
            }
            QbitDiagnosis::Forbidden { entered } => format!(
                "qBittorrent is reachable at {entered} but answered HTTP 403 \
                 without an IP-ban message: authentication is required or the \
                 Host header was rejected — this is not a ban and qBittorrent \
                 is not unreachable; check qBittorrent Options > Web UI \
                 (bypass authentication / whitelisted subnets, and server \
                 domains for host header validation — add \
                 host.containers.internal if Arr reaches qBittorrent by that \
                 name), and do not retry the login repeatedly"
            ),
            QbitDiagnosis::BindOrFirewall { entered, port } => format!(
                "qBittorrent answers at {entered}:{port} but not on 127.0.0.1:{port}                  (or times out even on loopback): it is bound to one interface only or a                  firewall is dropping it; set the qBittorrent Web UI bind address to *                  (all interfaces) and check `ss -tlnp` / firewall rules for {port}"
            ),
            QbitDiagnosis::NotQbit { detail } => format!(
                "the qBittorrent port answered but is not qBittorrent ({detail});                  another service is on that port"
            ),
        }
    }
}

/// Classify qBit reachability. `entered_probe` is the probe of the
/// entered host when it differs from loopback; `own_ips` distinguishes
/// a still-ours LAN IP (proxy/firewall) from a stale one (DHCP moved
/// the host). `proxy_env`/`no_proxy_covers_entered` describe the
/// process proxy environment (see [`proxy_env_present`],
/// [`proxy_bypasses_host`]).
#[allow(clippy::too_many_arguments)]
pub fn diagnose_qbit(
    entered_host: &str,
    port: u16,
    own_ips: &[IpAddr],
    loopback: &QbitProbe,
    entered_probe: Option<&QbitProbe>,
    proxy_env: bool,
    no_proxy_covers_entered: bool,
) -> QbitDiagnosis {
    let entered = authority_host_port(entered_host, port);
    match loopback {
        // Reachable on loopback: ban vs auth/Host-header is decided
        // by the 403 body (see qbit_probe_from_http), never merged.
        QbitProbe::Banned => QbitDiagnosis::Banned,
        QbitProbe::Forbidden => QbitDiagnosis::Forbidden {
            entered: authority_host_port("127.0.0.1", port),
        },
        QbitProbe::Qbit(version) => {
            let private_entered =
                is_private_or_local_ip(entered_host) && !is_this_machine_alias(entered_host);
            if !private_entered {
                return QbitDiagnosis::Healthy { version: version.clone() };
            }
            let entered_is_own = entered_host
                .parse::<IpAddr>()
                .map(|ip| own_ips.contains(&ip))
                .unwrap_or(false);
            match entered_probe {
                // Entered address answers: a live endpoint (this
                // machine's LAN spelling or another machine), not
                // a stale address to heal away. Healthy.
                Some(QbitProbe::Qbit(_))
                | Some(QbitProbe::Banned)
                | Some(QbitProbe::Forbidden)
                | Some(QbitProbe::Other(_)) => {
                    QbitDiagnosis::Healthy { version: version.clone() }
                }
                // Still-ours LAN IP timing out under a proxy env that
                // does not bypass it: the curl/browser hijack case.
                Some(QbitProbe::Timeout)
                    if entered_is_own && proxy_env && !no_proxy_covers_entered =>
                {
                    QbitDiagnosis::ProxyHijack { entered }
                }
                // Entered does not answer (timeout/refused) while
                // loopback qBit is up: stale DHCP address. Heal.
                _ => QbitDiagnosis::StaleLanIpHealed {
                    healed_url: format!("http://127.0.0.1:{port}"),
                    entered,
                },
            }
        }
        QbitProbe::Refused => match entered_probe {
            Some(QbitProbe::Qbit(_)) => {
                QbitDiagnosis::BindOrFirewall { entered, port }
            }
            Some(QbitProbe::Banned) => QbitDiagnosis::Banned,
            // Reachable at the entered address, just forbidden:
            // never "down / not reachable".
            Some(QbitProbe::Forbidden) => QbitDiagnosis::Forbidden { entered },
            _ => QbitDiagnosis::Down { port },
        },
        QbitProbe::Timeout => QbitDiagnosis::BindOrFirewall { entered, port },
        QbitProbe::Other(detail) => {
            QbitDiagnosis::NotQbit { detail: detail.clone() }
        }
    }
}

/// Is a proxy set in this process environment? (nyams service calls
/// bypass it regardless; this only feeds diagnosis messages.)
pub fn proxy_env_present() -> bool {
    [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ]
    .iter()
    .any(|k| std::env::var(k).map(|v| !v.trim().is_empty()).unwrap_or(false))
}

/// Does a `no_proxy`/`NO_PROXY` value bypass `host`? Entries may be
/// exact hosts, `.suffix` domains, `*`, or CIDR-ish `192.168.0.0/16`
/// / wildcard `192.168.*` spellings.
pub fn proxy_bypasses_host(no_proxy: &str, host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    no_proxy.split(',').any(|raw| {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            return false;
        }
        if entry == "*" || entry == host {
            return true;
        }
        if let Some(suffix) = entry.strip_prefix('.') {
            return host == suffix || host.ends_with(&entry);
        }
        if let Some(prefix) = entry.strip_suffix(".*") {
            return host.starts_with(&format!("{prefix}."));
        }
        if let Some((net, bits)) = entry.split_once('/') {
            if let (Ok(net), Ok(bits), Ok(ip)) = (
                net.parse::<std::net::Ipv4Addr>(),
                bits.parse::<u32>(),
                host.parse::<std::net::Ipv4Addr>(),
            ) {
                if bits <= 32 {
                    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                    return (u32::from(net) & mask) == (u32::from(ip) & mask);
                }
            }
        }
        false
    })
}

/// Is the entered host this machine? Loopback aliases, the local
/// hostname (or `<hostname>.local`), an own interface IP, or any IP
/// the kernel routes to itself (secondary interfaces: UDP-connecting
/// to an own address yields that same address as the source).
/// Arbitrary hostnames are deliberately not resolved — no DNS/mDNS
/// stalls in reconcile, and a name we cannot prove is ours is treated
/// as another machine.
pub fn is_this_machine(entered: &str) -> bool {
    if is_this_machine_with_own_ips(entered, &own_interface_ips()) {
        return true;
    }
    let host = entered.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return udp_source_ip(ip) == Some(ip);
    }
    if let Some(hostname) = local_hostname() {
        let entered_lower = host.to_ascii_lowercase();
        let stem = entered_lower
            .strip_suffix(".local")
            .unwrap_or(&entered_lower);
        let hostname_stem = hostname.split('.').next().unwrap_or(&hostname);
        return stem == hostname || stem == hostname_stem;
    }
    false
}

// ---------------------------------------------------------------- Host proxy
//
// A persisted Servarr proxy (Settings > General > Proxy, e.g.
// 127.0.0.1:7897 from a host-native install) is dead inside a bridge
// container: its loopback is the container, not the host. Every
// outbound Arr connection (qBittorrent test, Prowlarr sync) then
// fails. Reconcile repairs the host config defensively: only a
// loopback/gateway-alias proxy host is rewritten to the address
// that reaches the host from this container's network mode (a
// private-IP proxy host may be a deliberate LAN proxy on another
// machine and is preserved verbatim), local addresses bypass the
// proxy — both the boolean `proxyBypassLocalAddresses` and the
// `proxyBypassFilter` ignored-addresses list — and everything
// else (type, port, credentials, the user's own ignored
// addresses, any hostname proxy the user chose) is preserved.
//
// `proxyBypassFilter` is NOT a regex. In the Servarr UI it is
// "Ignored Addresses": a comma-separated list of hostnames/IPs
// with `*` wildcards (`192.168.*`, `*.local`, `qbittorrent`).
// An earlier nyams wrote an anchored regex into it; Servarr
// treated that whole string as one wildcard entry that matches
// no real host, so `host.containers.internal` was never bypassed
// and Sonarr/Radarr (persisted proxy enabled) sent their
// save-time qBittorrent test through the proxy, which cannot
// resolve/connect back to the host gateway — "Unable to connect
// to qBittorrent" — while Lidarr (no persisted proxy) updated
// the same host:port successfully. The planner now writes the
// comma-separated wildcard list and heals the old regex value
// wherever it was persisted.

/// Host patterns that must always bypass a persisted Servarr
/// proxy, in Servarr's ignored-addresses wildcard syntax: own
/// services are never proxied (a LAN/private target through a
/// 127.0.0.1:7897-style proxy times out or is refused when the
/// bypass list does not cover it, and a bare service name is not
/// something the local-address check recognises).
pub const PROXY_BYPASS_HOSTS: [&str; 17] = [
    "host.containers.internal",
    "host.docker.internal",
    "192.168.*",
    "10.*",
    "localhost",
    "127.0.0.1",
    "127.*",
    "::1",
    "sonarr",
    "radarr",
    "lidarr",
    "prowlarr",
    "qbittorrent",
    "bazarr",
    "jellyfin",
    "seerr",
    "flaresolverr",
];

/// The core [`PROXY_BYPASS_HOSTS`] as one comma-separated
/// ignored-addresses value. The full merged list additionally
/// enumerates the 172.16.0.0/12 and CGNAT 100.64.0.0/10 ranges
/// (`172.16.*` … `172.31.*`, `100.64.*` … `100.127.*`): wildcard
/// entries cannot express a range, and `172.*` / `100.*` would
/// bypass public addresses too.
pub const PROXY_BYPASS_FILTER: &str = "host.containers.internal,host.docker.internal,192.168.*,10.*,localhost,127.0.0.1,127.*,::1,sonarr,radarr,lidarr,prowlarr,qbittorrent,bazarr,jellyfin,seerr,flaresolverr";

/// The regex an earlier nyams persisted into `proxyBypassFilter`.
/// Kept only to recognise and replace it; never written again.
const OLD_PROXY_BYPASS_REGEX: &str = r"^(host\.containers\.internal|192\.168\..*|10\..*|172\.(1[6-9]|2[0-9]|3[01])\..*|localhost|127\.0\.0\.1|::1|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\..*|sonarr|radarr|lidarr|prowlarr|qbittorrent|bazarr|jellyfin|seerr|flaresolverr)$";

/// Every required ignored-address entry: the core hosts plus the
/// enumerated private/CGNAT ranges.
fn proxy_bypass_entries() -> Vec<String> {
    let mut entries: Vec<String> =
        PROXY_BYPASS_HOSTS.iter().map(|h| h.to_string()).collect();
    entries.extend((16..=31).map(|n| format!("172.{n}.*")));
    entries.extend((64..=127).map(|n| format!("100.{n}.*")));
    entries
}

/// A regex-shaped entry is never a valid ignored address
/// (hostnames, IPs, and `*` wildcards only). Such an entry —
/// above all our own old regex — matches nothing in Servarr and
/// must be removed, not preserved.
fn is_regex_shaped_entry(entry: &str) -> bool {
    entry.contains(['\\', '^', '$', '|', '(', ')', '[', ']', '{', '}', '+', '?'])
}

/// The user's own ignored-address entries, with our old regex
/// (bare, or merged as `(user terms)|(old regex)`) stripped out
/// and any other regex-shaped entry dropped. Plain entries are
/// preserved verbatim and in order.
fn preserved_bypass_entries(existing: &str) -> Vec<String> {
    let mut text = existing.trim().to_string();
    if text.contains(OLD_PROXY_BYPASS_REGEX) {
        // Old shapes: the bare regex, `(regex)`, and the merged
        // `(user terms)|(regex)`. Strip the regex and its merge
        // scaffolding, keeping the user's plain terms.
        text = text.replace(&format!(")|({OLD_PROXY_BYPASS_REGEX})"), "");
        text = text.replace(&format!("({OLD_PROXY_BYPASS_REGEX})"), "");
        text = text.replace(OLD_PROXY_BYPASS_REGEX, "");
        text = text.replace(")|()", "").replace("|()", "").replace("()", "");
        text = text.trim().trim_matches('|').trim().to_string();
        if let Some(stripped) = text.strip_prefix('(') {
            text = stripped.trim().to_string();
        }
        if text.ends_with(')') && !text.contains('(') {
            text = text.trim_end_matches(')').trim().to_string();
        }
    }
    text.split(',')
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty() && !is_regex_shaped_entry(e))
        .collect()
}

/// Does a persisted ignored-addresses list already cover the
/// local hosts? Strict: every required entry present as its own
/// comma-separated entry (a loose substring inside another entry
/// is a false positive), and no regex-shaped entry left behind —
/// the old regex alone never counts as covering, which is what
/// forces the healing update on configs that carry it.
fn proxy_bypass_filter_covers(filter: &str) -> bool {
    let entries: Vec<&str> = filter.split(',').map(str::trim).collect();
    if entries.iter().any(|e| is_regex_shaped_entry(e)) {
        return false;
    }
    if entries.contains(&"*") {
        return true;
    }
    proxy_bypass_entries()
        .iter()
        .all(|want| entries.iter().any(|e| e.eq_ignore_ascii_case(want)))
}

/// Merge the required entries into the user's ignored-addresses
/// list, preserving their plain entries and dropping regex-shaped
/// ones (see [`preserved_bypass_entries`]).
fn merged_proxy_bypass_filter(existing: &str) -> String {
    let mut entries = preserved_bypass_entries(existing);
    for want in proxy_bypass_entries() {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(&want)) {
            entries.push(want);
        }
    }
    entries.join(",")
}

/// Merge the required entries into a comma-separated ignored-
/// addresses list under whichever field name a build exposes.
fn merged_ignored_addresses(existing: &str) -> String {
    merged_proxy_bypass_filter(existing)
}

#[derive(PartialEq)]
pub enum HostProxyPlan {
    /// Proxy disabled or already correct; write nothing.
    Noop { reason: String },
    /// PUT this full host-config object (unknown fields preserved).
    Update { payload: Value, description: String },
    /// Enabled proxy we cannot safely repair; report, touch nothing.
    Skip { reason: String },
}

impl fmt::Debug for HostProxyPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostProxyPlan::Noop { reason } => {
                f.debug_struct("Noop").field("reason", reason).finish()
            }
            // Payload can carry proxyPassword: redact like Action does.
            HostProxyPlan::Update { payload, description } => f
                .debug_struct("Update")
                .field("payload", &redact_value(payload))
                .field("description", description)
                .finish(),
            HostProxyPlan::Skip { reason } => {
                f.debug_struct("Skip").field("reason", reason).finish()
            }
        }
    }
}

fn config_bool(map: &Map<String, Value>, keys: &[&str]) -> Option<bool> {
    for key in keys {
        match map.get(*key) {
            Some(Value::Bool(b)) => return Some(*b),
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" => return Some(true),
                "false" => return Some(false),
                _ => {}
            },
            _ => {}
        }
    }
    None
}

/// Plan the host-config proxy repair for one local Servarr app.
/// `arr_host_network` is the container's network mode. Only call this
/// for local containers: an external Arr's loopback proxy is that
/// machine's own and must not be rewritten to our container gateway.
pub fn plan_host_proxy_fix(
    actual: &Map<String, Value>,
    arr_host_network: bool,
) -> HostProxyPlan {
    // Canonical Servarr field names (HostConfig resource), with
    // defensive fallbacks for spelling variants across apps/versions.
    const ENABLED_KEYS: [&str; 2] = ["proxyEnabled", "proxyEnable"];
    const HOST_KEYS: [&str; 3] = ["proxyHostname", "proxyHost", "proxyAddress"];
    const BYPASS_KEYS: [&str; 2] = ["proxyBypassLocalAddresses", "proxyBypassLocalAddress"];

    if config_bool(actual, &ENABLED_KEYS) != Some(true) {
        return HostProxyPlan::Noop {
            reason: "proxy disabled".to_string(),
        };
    }
    let host_key = HOST_KEYS.iter().find(|k| actual.contains_key(**k));
    let Some(host_key) = host_key else {
        return HostProxyPlan::Skip {
            reason: "proxy is enabled but host config has no proxyHostname field; \
                     fix the proxy in Settings > General manually"
                .to_string(),
        };
    };
    let host = actual
        .get(*host_key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if host.is_empty() {
        return HostProxyPlan::Skip {
            reason: "proxy is enabled but proxyHostname is empty; \
                     fix the proxy in Settings > General manually"
                .to_string(),
        };
    }

    // The address that reaches a host-side proxy from this container.
    // host.containers.internal is meaningless on host-net (and vice
    // versa loopback is the container itself on bridge), so only
    // loopback/gateway-alias spellings are normalized to the mode's
    // address. A private-IP proxy host is preserved verbatim: it
    // may be a deliberate proxy on another LAN machine, and there
    // is no probe evidence here to call it stale. Hostname proxies
    // are likewise the user's explicit choice.
    let this_machine_proxy = is_this_machine_alias(&host);
    let wanted_host = if this_machine_proxy {
        if arr_host_network {
            "127.0.0.1"
        } else {
            "host.containers.internal"
        }
    } else {
        host.as_str()
    };
    let bypass_key = BYPASS_KEYS
        .iter()
        .find(|k| actual.contains_key(**k))
        .copied()
        .unwrap_or("proxyBypassLocalAddresses");
    let bypass_on = config_bool(actual, &BYPASS_KEYS) == Some(true);
    // Bypass list: Servarr's field is proxyBypassFilter, the
    // comma-separated Ignored Addresses wildcard list (not a
    // regex — see the section comment). Some builds/forks expose
    // an ignored-addresses list instead or as well; merge into
    // whichever fields actually exist, and create
    // proxyBypassFilter when neither does.
    const FILTER_KEYS: [&str; 2] = ["proxyBypassFilter", "proxyBypassFilters"];
    const IGNORED_KEYS: [&str; 3] = [
        "proxyIgnoredAddresses",
        "ignoredAddresses",
        "proxyBypassList",
    ];
    let filter_key = FILTER_KEYS
        .iter()
        .find(|k| actual.contains_key(**k))
        .copied();
    let existing_filter = filter_key
        .and_then(|k| actual.get(k))
        .and_then(Value::as_str)
        .unwrap_or("");
    let filter_ok = proxy_bypass_filter_covers(existing_filter);
    let ignored_key = IGNORED_KEYS
        .iter()
        .find(|k| actual.contains_key(**k))
        .copied();
    let existing_ignored = ignored_key
        .and_then(|k| actual.get(k))
        .and_then(Value::as_str)
        .unwrap_or("");
    let ignored_ok =
        ignored_key.is_none() || proxy_bypass_filter_covers(existing_ignored);

    if wanted_host == host && bypass_on && filter_ok && ignored_ok {
        return HostProxyPlan::Noop {
            reason: format!("proxy {host} already reachable with local bypass on"),
        };
    }

    let mut payload = actual.clone();
    let mut changes: Vec<String> = Vec::new();
    if wanted_host != host {
        payload.insert(host_key.to_string(), json!(wanted_host));
        changes.push(format!("proxy host {host} -> {wanted_host}"));
    }
    if !bypass_on {
        payload.insert(bypass_key.to_string(), json!(true));
        changes.push("bypass proxy for local addresses".to_string());
    }
    if !filter_ok {
        payload.insert(
            filter_key.unwrap_or("proxyBypassFilter").to_string(),
            json!(merged_proxy_bypass_filter(existing_filter)),
        );
        changes.push(
            if existing_filter.contains(OLD_PROXY_BYPASS_REGEX) {
                "proxy ignored addresses replaced the old regex-shaped                  bypass filter (Servarr treats proxyBypassFilter as a                  comma-separated wildcard list, so the regex never                  matched and local hosts went through the proxy) with                  entries covering host.containers.internal,                  private/CGNAT ranges, localhost/loopback, and service                  DNS names"
                    .to_string()
            } else {
                "proxy ignored addresses cover host.containers.internal,                  private/CGNAT ranges, localhost/loopback, and service                  DNS names"
                    .to_string()
            },
        );
    }
    if !ignored_ok {
        if let Some(key) = ignored_key {
            payload.insert(key.to_string(), json!(merged_ignored_addresses(existing_ignored)));
            changes.push("proxy ignored addresses cover local/LAN hosts".to_string());
        }
    }
    // Port/type/credentials/filter are preserved by construction
    // (full-object clone); say so, with the port when known.
    let port_note = actual
        .get("proxyPort")
        .and_then(Value::as_i64)
        .map(|p| format!("; proxy port {p} and credentials preserved"))
        .unwrap_or_else(|| "; proxy settings preserved".to_string());
    HostProxyPlan::Update {
        payload: Value::Object(payload),
        description: format!("{}{}", changes.join(", "), port_note),
    }
}

// ---------------------------------------------------------------- Retry
//
// Prowlarr validates an application by connecting to the Arr app.
// Right after `start`, the Arr container may answer nyams (wait_ready)
// a moment before Prowlarr can reach it, or DNS may lag: the create/
// update then fails validation with connection-refused. That is
// transient by definition, so retry with backoff for up to a minute
// instead of reporting a failure the user would fix by re-running.

/// Is this error a transient connection failure worth retrying?
/// Covers Servarr validation bodies (summarized, so the errorMessage
/// text is what we match) and direct transport failures.
///
/// Deliberately narrow — only unambiguous refused/DNS evidence,
/// where the far end provably never received a login attempt:
/// - Generic Servarr validation text ("unable to connect",
///   "failed to connect") is NOT retryable for credential-bearing
///   writes: its real cause can be auth/host-header/proxy, and
///   every retried download-client PUT/POST makes Servarr log
///   into qBittorrent again — a handful of retries inside the
///   window is exactly qBittorrent's IP-ban threshold.
/// - "connection reset" / "timed out" are ambiguous outcomes for
///   a create: the request may have landed and only the response
///   was lost, so retrying the POST can duplicate the managed
///   client/application (planners only ever find the first).
///
/// A refused/DNS validation body still retries ("Unable to
/// connect to Sonarr, Connection refused" matches on the refused
/// phrase), which is the still-coming-up case this exists for.
pub fn is_connection_refused_error(err: &ApiError) -> bool {
    let text = match err {
        ApiError::Http { body, .. } => body.to_ascii_lowercase(),
        ApiError::Unreachable { source, .. } => source.to_ascii_lowercase(),
        _ => return false,
    };
    [
        "connection refused",
        "actively refused",
        "no connection could be made",
        "name or service not known",
        "temporary failure in name resolution",
        "no such host",
        "nodename nor servname",
        "failed to lookup address",
    ]
    .iter()
    .any(|p| text.contains(p))
}

/// Backoff before retry `attempt` (0-based): 1s, 2s, 4s, … capped 30s.
pub fn connection_refused_backoff(attempt: u32) -> Duration {
    let secs = 1u64.checked_shl(attempt.min(5)).unwrap_or(30).min(30);
    Duration::from_secs(secs)
}

/// Run `op`, retrying connection-refused failures with backoff until
/// `deadline` of total sleep is spent. Sleep is injected so tests run
/// on a fake clock. Non-transient errors return immediately; the
/// final error is the last attempt's, unchanged.
pub fn retry_connection_refused<T, F, S>(
    deadline: Duration,
    mut sleep: S,
    mut op: F,
) -> ApiResult<T>
where
    F: FnMut() -> ApiResult<T>,
    S: FnMut(Duration),
{
    let mut slept = Duration::ZERO;
    let mut attempt: u32 = 0;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) => {
                if !is_connection_refused_error(&err) || slept >= deadline {
                    return Err(err);
                }
                let wait = connection_refused_backoff(attempt).min(deadline - slept);
                sleep(wait);
                slept += wait;
                attempt += 1;
            }
        }
    }
}

// ---------------------------------------------------------------- Paths
//
// MEDIA_DIRECTORY is mounted at /data in every nyams container. A
// host path under it (what the user enters for external qBittorrent,
// e.g. /mnt/disk1/Entertainment/downloads) is /data/downloads inside
// an Arr container, and vice versa for a host-native Arr. Mapping
// localPaths and root folders must be translated to the side that
// reads them; an untranslated host path points nowhere in-container.

fn clean_abs_path(path: &str) -> Option<String> {
    let path = path.trim();
    if !path.starts_with('/') || path.split('/').any(|c| c == "..") {
        return None;
    }
    let cleaned = path.trim_end_matches('/');
    Some(if cleaned.is_empty() {
        "/".to_string()
    } else {
        cleaned.to_string()
    })
}

/// Host path under `media_directory` -> container path under /data.
/// None when the path is not under the media directory (boundary
/// checked: /mnt/media2 is not under /mnt/media).
pub fn translate_host_path_to_container(path: &str, media_directory: &str) -> Option<String> {
    let path = clean_abs_path(path)?;
    let media = clean_abs_path(media_directory)?;
    if path == media {
        return Some("/data".to_string());
    }
    if media == "/" {
        return Some(format!("/data{path}"));
    }
    path.strip_prefix(&format!("{media}/"))
        .map(|rest| format!("/data/{rest}"))
}

/// Container path under /data -> host path under `media_directory`.
pub fn translate_container_path_to_host(path: &str, media_directory: &str) -> Option<String> {
    let path = clean_abs_path(path)?;
    let media = clean_abs_path(media_directory)?;
    if path == "/data" {
        return Some(media);
    }
    path.strip_prefix("/data/").map(|rest| {
        if media == "/" {
            format!("/{rest}")
        } else {
            format!("{media}/{rest}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desired() -> DesiredClient {
        DesiredClient {
            host: "127.0.0.1".into(),
            port: 8080,
            use_ssl: false,
            url_base: String::new(),
            username: "pedi".into(),
            password: Secret::new("hunter2"),
            category: "tv".into(),
            this_machine: true,
        }
    }

    fn adopted_client(enable: bool) -> Map<String, Value> {
        json!({
            "id": 7, "name": "My qBit", "enable": enable,
            "implementation": "QBittorrent",
            "fields": [
                {"name": "host", "value": "127.0.0.1"},
                {"name": "port", "value": 8080},
                {"name": "useSsl", "value": false},
                {"name": "urlBase", "value": ""},
                {"name": "tvCategory", "value": "my-tv"},
                {"name": "username", "value": "mine"},
                {"name": "password", "value": "mine-pass"}
            ]
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn adopted_disabled_client_is_reenabled_not_noop() {
        // Routing already correct but disabled: must update with
        // enable=true, never report already-correct.
        match plan_download_client(ArrKind::Sonarr, &desired(), &[adopted_client(false)]) {
            Action::UpdateClient { id, payload, adopted } => {
                assert_eq!(id, 7);
                assert!(adopted);
                assert_eq!(payload["enable"], json!(true));
                // Name/category/credentials still kept.
                let m = payload.as_object().unwrap();
                assert_eq!(field_value(m, "tvCategory").unwrap(), "my-tv");
                assert_eq!(field_value(m, "password").unwrap(), "mine-pass");
            }
            other => panic!("disabled adopted client must update, got {other:?}"),
        }
        // Enabled + routing correct stays a no-op.
        assert!(matches!(
            plan_download_client(ArrKind::Sonarr, &desired(), &[adopted_client(true)]),
            Action::Noop { .. }
        ));
    }

    #[test]
    fn retry_only_unambiguous_refused_or_dns() {
        let http = |body: &str| ApiError::Http {
            service: "Sonarr",
            status: 400,
            body: body.into(),
        };
        // Still-coming-up evidence retries.
        assert!(is_connection_refused_error(&http(
            "Host: Unable to connect to qBittorrent, Connection refused"
        )));
        assert!(is_connection_refused_error(&http(
            "Host: No such host is known"
        )));
        // Generic validation text must not retry a credential-bearing
        // write (each attempt is another qBittorrent login -> ban).
        assert!(!is_connection_refused_error(&http(
            "Host: Unable to connect to qBittorrent"
        )));
        assert!(!is_connection_refused_error(&http(
            "Host: Failed to connect to qBittorrent"
        )));
        // Ambiguous create outcomes must not retry (duplicate risk).
        assert!(!is_connection_refused_error(&ApiError::Unreachable {
            service: "Sonarr",
            url: "http://127.0.0.1:8989".into(),
            source: "connection reset by peer".into(),
        }));
        assert!(!is_connection_refused_error(&ApiError::Unreachable {
            service: "Sonarr",
            url: "http://127.0.0.1:8989".into(),
            source: "connection timed out".into(),
        }));
    }
}
