use super::{Ctx, Outcome, Section};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const S: Section = Section::Api;

/// Local qBittorrent WebUI port. Must match compose `WEBUI_PORT=8081`
/// (8080 is SABnzbd); wiring probes share this constant so the two
/// cannot drift apart again.
pub const QBIT_WEBUI_PORT: u16 = 8081;

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Minimal HTTP/1.1 GET over TcpStream. Loopback only by construction
/// of callers; redirects are never followed (API-key leak prevention).
pub fn http_get(host: &str, port: u16, path: &str, headers: &[(&str, &str)], timeout: Duration) -> Option<HttpResponse> {
    let addr = format!("{host}:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = String::new();
    stream.take(256 * 1024).read_to_string(&mut raw).ok()?;
    parse_response(&raw)
}

pub fn parse_response(raw: &str) -> Option<HttpResponse> {
    let mut parts = raw.splitn(2, "\r\n\r\n");
    let head = parts.next()?;
    let body = parts.next().unwrap_or("").to_string();
    let status: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
    Some(HttpResponse { status, body })
}

/// Extract a top-level-ish string field from JSON without a JSON dep.
/// Good enough for identity fields (`appName`); never used for secrets.
pub fn json_string(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let start = body.find(&pat)? + pat.len();
    let rest = body[start..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

pub struct ArrService {
    pub name: &'static str,
    pub port: u16,
    pub api: &'static str,
    pub key_env: &'static str,
}

pub const ARR: &[ArrService] = &[
    ArrService { name: "sonarr", port: 8989, api: "v3", key_env: "SONARR_API_KEY" },
    ArrService { name: "radarr", port: 7878, api: "v3", key_env: "RADARR_API_KEY" },
    ArrService { name: "lidarr", port: 8686, api: "v1", key_env: "LIDARR_API_KEY" },
    ArrService { name: "prowlarr", port: 9696, api: "v1", key_env: "PROWLARR_API_KEY" },
];

/// Identity + health, not port-open. 401 fails fast (no retry loop —
/// Python's 15x2s "not reachable" hid API-key mismatch).
pub fn arr_outcome(svc: &ArrService, resp: Option<HttpResponse>) -> Outcome {
    let id = format!("api.{}", svc.name);
    match resp {
        None => Outcome::fail(
            id,
            S,
            format!("{} not reachable on 127.0.0.1:{}", svc.name, svc.port),
            format!("nyams logs {} ; nyams restart", svc.name),
        ),
        Some(r) if r.status == 401 || r.status == 403 => Outcome::fail(
            id,
            S,
            format!("{} {} API key mismatch", svc.name, r.status),
            "nyams reconcile (rewrites API key from .env)",
        ),
        Some(r) if r.status == 200 => {
            match json_string(&r.body, "appName") {
                Some(app) if app.eq_ignore_ascii_case(svc.name) => {
                    Outcome::pass(id, S, format!("{} API ok", svc.name))
                }
                Some(app) => Outcome::fail(
                    id,
                    S,
                    format!("port {} is {app}, expected {}", svc.port, svc.name),
                    "check port assignments in dashboard Configuration",
                ),
                None => Outcome::warn(
                    id,
                    S,
                    format!("{} answered 200 without appName identity", svc.name),
                    "check the service on that port is really the Arr app",
                ),
            }
        }
        Some(r) => Outcome::fail(
            id,
            S,
            format!("{} HTTP {} from system/status", svc.name, r.status),
            format!("nyams logs {}", svc.name),
        ),
    }
}

pub fn arr_services(ctx: &Ctx) -> Vec<Outcome> {
    // Parallel probes, 2s each, bounded total.
    std::thread::scope(|scope| {
        let handles: Vec<_> = ARR
            .iter()
            .map(|svc| {
                scope.spawn(move || {
                    let key = ctx.get(svc.key_env).unwrap_or("");
                    let path = format!("/api/{}/system/status", svc.api);
                    let resp = http_get(
                        "127.0.0.1",
                        svc.port,
                        &path,
                        &[("X-Api-Key", key)],
                        ctx.probe_timeout,
                    );
                    arr_outcome(svc, resp)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

/// qBit: unauthenticated version probe first. Doctor makes at most
/// ONE login attempt ever (ban avoidance is correctness); a 403 ban
/// is reported, never retried.
pub fn qbit_outcome(resp: Option<HttpResponse>) -> Outcome {
    match resp {
        None => Outcome::fail(
            "api.qbit",
            S,
            format!("qBittorrent not reachable on 127.0.0.1:{QBIT_WEBUI_PORT}"),
            format!("start qBittorrent, check Web UI port {QBIT_WEBUI_PORT}"),
        ),
        Some(r) if r.status == 403 => Outcome::fail(
            "api.qbit",
            S,
            "qBittorrent IP-banned this host after failed logins",
            "restart qBittorrent to clear ban, fix credentials in .env first",
        ),
        // Identity, not just 200: the version endpoint answers a bare
        // version string ("v5.0.0"); anything else is some other
        // service squatting the port, not qBittorrent.
        Some(r) if r.status == 200 && is_qbit_version(r.body.trim()) => {
            Outcome::pass("api.qbit", S, format!("qBittorrent {}", r.body.trim()))
        }
        Some(r) if r.status == 200 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "port {QBIT_WEBUI_PORT} answered 200 but not a qBittorrent version; \
                 another service is on the qBittorrent WebUI port"
            ),
            "check port assignments in dashboard Configuration",
        ),
        Some(r) => Outcome::warn(
            "api.qbit",
            S,
            format!("qBittorrent HTTP {} on version probe (auth required?)", r.status),
            "enable bypass-auth-for-localhost in qBittorrent Web UI settings",
        ),
    }
}

fn is_qbit_version(body: &str) -> bool {
    let v = body.strip_prefix('v').unwrap_or(body);
    let mut parts = v.split('.');
    matches!(parts.next(), Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && matches!(parts.next(), Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn qbit(ctx: &Ctx) -> Vec<Outcome> {
    vec![qbit_outcome(http_get(
        "127.0.0.1",
        QBIT_WEBUI_PORT,
        "/api/v2/app/version",
        &[],
        ctx.probe_timeout,
    ))]
}

pub fn dashboard(ctx: &Ctx) -> Vec<Outcome> {
    let port: u16 = ctx
        .get("NYAMS_DASHBOARD_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(8765);
    match http_get("127.0.0.1", port, "/login", &[], ctx.probe_timeout) {
        Some(r) if r.status == 200 => {
            vec![Outcome::pass("api.dashboard", S, format!("dashboard on 127.0.0.1:{port}"))]
        }
        Some(r) => vec![Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard port {port} answered HTTP {}", r.status),
            "restart dashboard: nyams dashboard",
        )],
        None => vec![Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard not running on 127.0.0.1:{port}"),
            "nyams autostart enable (systemd user service)",
        )],
    }
}
