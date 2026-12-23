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
//!   qBittorrent is this machine; adopted objects keep name/enable/category/
//!   credentials, only host/port/useSsl/urlBase are corrected.
//! - Redirects refused: API keys are never forwarded to a redirect target.
//! - Unknown Arr fields survive round-trips (PUT is full-object replace).
//!
//! Dumb bugs fixed, not ported: generic `HTTPError` (typed errors with
//! status + sanitized body), 401 readiness loop (fail fast), `addOnly`
//! Prowlarr sync (fullSync + categories), forced `/external-downloads`
//! localPath, external Arr "configure manually", qBit credential-stomp
//! ban loop (one login attempt, body-checked).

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

#[derive(Debug)]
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
    /// qBittorrent IP ban after failed logins. Do not retry credentials.
    Banned,
    /// qBittorrent login rejected (`Fails.` body) — one attempt was made.
    LoginFailed,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unreachable { service, url, source } => {
                write!(f, "{service} unreachable at {url}: {source}")
            }
            ApiError::Auth { service, status } => write!(
                f,
                "{service} rejected the API key (HTTP {status}); check the key in nyams config matches {service} Settings > General"
            ),
            ApiError::Http { service, status, body } => {
                write!(f, "{service} HTTP {status}: {body}")
            }
            ApiError::Redirect { service, status } => write!(
                f,
                "{service} returned a redirect (HTTP {status}); refusing to follow it with an API key — fix the configured URL"
            ),
            ApiError::Malformed { service, what, detail } => {
                write!(f, "{service} {what}: malformed response ({detail})")
            }
            ApiError::Banned => write!(
                f,
                "qBittorrent has banned this IP after failed logins; restart qBittorrent or wait for the ban to expire, then fix the credentials before retrying"
            ),
            ApiError::LoginFailed => {
                write!(f, "qBittorrent login failed; check username/password (not retried, to avoid an IP ban)")
            }
        }
    }
}
impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

/// Strip credential-looking values from text before display/log.
fn redact_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let lower = text.to_ascii_lowercase();
    let mut i = 0;
    while i < text.len() {
        let hit = ["apikey", "api_key", "password", "x-api-key"]
            .iter()
            .filter_map(|k| lower[i..].find(k).map(|p| (p, k.len())))
            .min_by_key(|(p, _)| *p);
        match hit {
            None => {
                out.push_str(&text[i..]);
                break;
            }
            Some((p, klen)) => {
                out.push_str(&text[i..i + p + klen]);
                // Skip `": "` / `=` separators, then the value token.
                let rest = &text[i + p + klen..];
                let sep = rest.len() - rest.trim_start_matches(['"', '\'', ':', '=', ' ']).len();
                out.push_str(&rest[..sep]);
                out.push_str("<redacted>");
                let val = &rest[sep..];
                let vlen = val
                    .find(['"', '\'', ',', '}', ' ', '\n'])
                    .unwrap_or(val.len());
                i += p + klen + sep + vlen;
            }
        }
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
            url: url.to_string(),
            source: e.to_string(),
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
                url: url.to_string(),
                source: format!("read body: {e}"),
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

    /// Poll until ready or deadline. Auth errors abort immediately.
    pub fn wait_ready(&self, deadline: Duration) -> ApiResult<Map<String, Value>> {
        let start = std::time::Instant::now();
        loop {
            match self.system_status() {
                Ok(s) => return Ok(s),
                Err(ApiError::Unreachable { .. }) if start.elapsed() < deadline => {
                    std::thread::sleep(Duration::from_millis(500));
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

    pub fn create_root_folder(&self, path: &str) -> ApiResult<()> {
        self.call("POST", "/rootfolder", Some(&json!({"path": path})))?;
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

/// Is `host` this machine, allowing extra known-this-machine hosts
/// (own interface IPs as strings) beyond the static aliases? Used by
/// the adoption planners, which must stay pure.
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

fn client_fields(kind: ArrKind, d: &DesiredClient, include_credentials: bool) -> Vec<(String, Value)> {
    let (cat_field, _) = kind.category_field();
    let mut fields = vec![
        ("host".into(), json!(d.host)),
        ("port".into(), json!(d.port)),
        ("useSsl".into(), json!(d.use_ssl)),
        ("urlBase".into(), json!(d.url_base)),
        (cat_field.into(), json!(d.category)),
    ];
    if include_credentials {
        fields.push(("username".into(), json!(d.username)));
        fields.push(("password".into(), json!(d.password.expose())));
    }
    fields
}

fn fields_match(obj: &Map<String, Value>, fields: &[(String, Value)]) -> bool {
    fields.iter().all(|(name, want)| {
        field_value(obj, name).map(|got| got == want).unwrap_or(false)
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
    //    Keeps name/enable/category/credentials; corrects routing only.
    if desired.this_machine {
        let adoptable = qbit.iter().find(|c| {
            field_value(c, "host")
                .and_then(Value::as_str)
                .map(|h| host_is_this_machine(h, this_machine_hosts))
                .unwrap_or(false)
        });
        if let Some(existing) = adoptable {
            let (cat_field, _) = kind.category_field();
            let mut fields = client_fields(kind, desired, false);
            fields.retain(|(n, _)| n != cat_field); // keep user's category
            if fields_match(existing, &fields) {
                return Action::Noop { what: "download client (adopted)" };
            }
            let Some(id) = valid_id(existing) else {
                return Action::Skip {
                    reason: "existing qBittorrent client has no valid id".into(),
                };
            };
            return Action::UpdateClient {
                id,
                payload: apply_fields(existing, &fields),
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
        if let Some(m) = actual
            .iter()
            .find(|m| host_is_this_machine(&get(m, "host"), this_machine_hosts))
        {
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

/// Minimal qBittorrent WebUI client: credential verification + doctor.
/// Ban avoidance is correctness: exactly one login attempt per call,
/// success is the `Ok.` body (failure is `Fails.` with HTTP 200).
pub struct QbitClient {
    transport: Arc<dyn Transport>,
    base: String,
}

impl QbitClient {
    pub fn new(transport: Arc<dyn Transport>, base: &str) -> Self {
        QbitClient { transport, base: base.trim_end_matches('/').to_string() }
    }

    /// One login attempt. Returns the session cookie pair on success.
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
        if resp.status == 403 {
            // qBit bans the IP after repeated failures; body says so.
            return Err(ApiError::Banned);
        }
        check_status("qBittorrent", resp.status, &resp.body)?;
        let body = String::from_utf8_lossy(&resp.body);
        if body.trim() != "Ok." {
            return Err(ApiError::LoginFailed);
        }
        // Cookie is SID, newer qBit QBT_SID_<port>: replay whatever came.
        let cookie = resp
            .header("set-cookie")
            .and_then(|c| c.split(';').next())
            .map(|c| c.trim().to_string())
            .ok_or_else(|| ApiError::Malformed {
                service: "qBittorrent",
                what: "login",
                detail: "Ok. body but no session cookie".into(),
            })?;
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
        if resp.status == 403 {
            return Err(ApiError::Banned);
        }
        check_status("qBittorrent", resp.status, &resp.body)?;
        Ok(String::from_utf8_lossy(&resp.body).trim().to_string())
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

/// Resolve the qBit host an Arr container should use, from network mode.
/// This machine (loopback alias or own LAN IP) -> 127.0.0.1 on
/// host-net, host.containers.internal on bridge (a bridge container's
/// 127.0.0.1 is itself, and the host LAN IP is not guaranteed
/// routable from the bridge). Other machine -> as entered.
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
// fails. Reconcile repairs the host config defensively: a loopback
// proxy host is rewritten to the address that reaches the host from
// this container's network mode, local addresses bypass the proxy,
// and everything else — type, port, credentials, bypass filter, and
// any non-loopback proxy host the user chose — is preserved exactly.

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
    // versa loopback is the container itself on bridge), so both
    // this-machine spellings are normalized to the mode's address.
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

    if wanted_host == host && bypass_on {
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
        "connection reset",
        "unable to connect",
        "failed to connect",
        "connection timed out",
        "name or service not known",
        "temporary failure in name resolution",
        "no such host",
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
