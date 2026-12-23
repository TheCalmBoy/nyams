use serde_json::Value;
use std::fmt;

pub const MAX_BODY: usize = 4 * 1024 * 1024;
pub const MANAGED_CLIENT_NAME: &str = "qBittorrent (NYAMS)";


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


pub enum ApiError {
    Unreachable { service: &'static str, url: String, source: String },
    Auth { service: &'static str, status: u16 },
    /// Other non-2xx, sanitized body excerpt (<=512B).
    Http { service: &'static str, status: u16, body: String },
    Redirect { service: &'static str, status: u16 },
    Malformed { service: &'static str, what: &'static str, detail: String },
    /// qBittorrent IP ban (403 + banned body). Do not retry credentials
    /// until qBittorrent is restarted.
    Banned,
    /// Login rejected (200 `Fails.` old, 401 on 5.2+): credentials
    /// wrong, NOT a ban; the one attempt is never retried.
    LoginFailed,
    /// 403 without ban body (or non-login 401/403): auth required or
    /// Host header rejected. Neither ban nor unreachable; credentials
    /// unproven. `body` is sanitized, never the password.
    QbitForbidden { url: String, status: u16, body: String },
}

/// Manual `Debug`: derived would print url/source/body verbatim
/// (userinfo, echoed URLs). Every free-text field is redacted, so
/// `{:?}` is as safe as `Display`.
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

/// Redact URL userinfo anywhere in text; entered URLs can carry
/// credentials and transport errors echo full URLs.
pub fn redact_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let after = &rest[i + 3..];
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

/// Strip credential-looking values before display/log: URL userinfo,
/// labelled values, `Authorization: Bearer/Basic`, cookies. Labels
/// need a word boundary + separator (`tokenCount`, prose left alone).
pub(super) fn redact_credentials(text: &str) -> String {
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
            // Quoted value: redact to closing quote (spaces included).
            let quote = rest.as_bytes()[sep - 1] as char;
            val.find(quote).unwrap_or(val.len())
        } else if key == "authorization" || key == "cookie" || key == "set-cookie" {
            // Bearer/cookie: redact whole remainder, not just the label.
            val.find(['"', '\'', '\n', '\r', '}']).unwrap_or(val.len())
        } else {
            val.find(['"', '\'', ',', '}', ']', ' ', '\n', '\r', '&', ';'])
                .unwrap_or(val.len())
        };
        i = p + key.len() + sep + vlen;
    }
    out.trim().to_string()
}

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

/// Collect error strings from a Servarr body (validation list,
/// `{message}`/`{error}`, ASP.NET model state). Never descend into
/// `attemptedValue`/credential keys — they echo secrets sent.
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
            // errorMessage is the validation text; property name = context.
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

/// One-line error-body summary: Servarr `errorMessage`s, never raw
/// JSON; shape fallback for unknown JSON, redacted excerpt otherwise.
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

/// Retryable readiness errors: not listening yet / booting gateway.
/// Auth, redirects, other 4xx, malformed bodies fail fast.
pub(super) fn is_transient_readiness_error(e: &ApiError) -> bool {
    match e {
        ApiError::Unreachable { .. } => true,
        ApiError::Http { status, .. } => matches!(status, 429 | 502 | 503 | 504),
        _ => false,
    }
}

pub(super) fn check_status(service: &'static str, status: u16, body: &[u8]) -> ApiResult<()> {
    match status {
        200..=299 => Ok(()),
        301 | 302 | 303 | 307 | 308 => Err(ApiError::Redirect { service, status }),
        401 | 403 => Err(ApiError::Auth { service, status }),
        _ => Err(ApiError::Http { service, status, body: summarize_error_body(body) }),
    }
}
