use super::{Ctx, Outcome, Section};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const S: Section = Section::Api;

/// Local (container) qBittorrent WebUI port. Must match compose
/// `WEBUI_PORT=8081` (8080 is SABnzbd). Only the local-mode default:
/// external qBit is probed at its configured URL — see [`qbit_target`],
/// the one derivation the API probe and the wiring probe share, same
/// rules as reconcile.
pub const QBIT_WEBUI_PORT: u16 = 8081;

/// Where qBittorrent actually is, derived from config exactly as
/// reconcile derives it: local container on [`QBIT_WEBUI_PORT`], or
/// the external URL as entered (this-machine external qBit is commonly
/// `http://127.0.0.1:8080` — probing 8081 there checks the wrong
/// service and wiring to `host.containers.internal:8081` never lands).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QbitTarget {
    /// Host as entered (`127.0.0.1` for local qBit).
    pub entered_host: String,
    /// Host doctor itself probes from the host: loopback for a
    /// this-machine target, the entered host for another machine.
    pub probe_host: String,
    pub port: u16,
    pub use_ssl: bool,
    /// qBit urlBase without surrounding slashes ("" if none).
    pub url_base: String,
    pub this_machine: bool,
    pub external: bool,
}

impl QbitTarget {
    fn local() -> Self {
        QbitTarget {
            entered_host: "127.0.0.1".to_string(),
            probe_host: "127.0.0.1".to_string(),
            port: QBIT_WEBUI_PORT,
            use_ssl: false,
            url_base: String::new(),
            this_machine: true,
            external: false,
        }
    }

    pub fn probe_authority(&self) -> String {
        authority(&self.probe_host, self.port)
    }

    pub fn version_path(&self) -> String {
        if self.url_base.is_empty() {
            "/api/v2/app/version".to_string()
        } else {
            format!("/{}/api/v2/app/version", self.url_base)
        }
    }

    /// Host an Arr container must use for this target, from its
    /// network mode — reconcile's rule: this-machine qBit is
    /// `127.0.0.1` from a host-net Arr and
    /// `host.containers.internal` from a bridge Arr; another
    /// machine is used as entered either way.
    pub fn host_for_arr(&self, network_mode: &str) -> String {
        if !self.this_machine {
            self.entered_host.clone()
        } else if network_mode == "host" {
            "127.0.0.1".to_string()
        } else {
            "host.containers.internal".to_string()
        }
    }
}

/// `host:port`, bracketing IPv6 hosts.
pub fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Same this-machine aliases reconcile/arr use.
pub fn is_this_machine(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "host.containers.internal" | "host.docker.internal"
    )
}

/// Derive the qBit target from `.env`. `Ok(None)` = disabled;
/// `Err(reason)` = enabled but unusable config (bad mode, external
/// without a URL, malformed URL) — reported, never probed at a
/// guessed 8081.
pub fn qbit_target(ctx: &Ctx) -> Result<Option<QbitTarget>, String> {
    if !ctx.enabled("QBITTORRENT_ENABLED", true) {
        return Ok(None);
    }
    match ctx
        .get("QBITTORRENT_MODE")
        .map(|m| m.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("" | "local") => Ok(Some(QbitTarget::local())),
        Some("external") => {
            let url = ctx.get("QBITTORRENT_EXTERNAL_URL").unwrap_or("").trim();
            if url.is_empty() {
                return Err(
                    "QBITTORRENT_MODE=external but QBITTORRENT_EXTERNAL_URL is not set"
                        .to_string(),
                );
            }
            let (host, port, use_ssl, url_base) =
                parse_qbit_url(url).map_err(|e| format!("QBITTORRENT_EXTERNAL_URL: {e}"))?;
            let this_machine = is_this_machine(&host);
            Ok(Some(QbitTarget {
                probe_host: if this_machine {
                    "127.0.0.1".to_string()
                } else {
                    host.clone()
                },
                entered_host: host,
                port,
                use_ssl,
                url_base,
                this_machine,
                external: true,
            }))
        }
        Some(other) => Err(format!(
            "QBITTORRENT_MODE={other:?} is not \"local\" or \"external\""
        )),
    }
}

/// (host, port, use_ssl, url_base) from an http(s) URL; port defaults
/// to 80/443 by scheme, as reconcile does.
fn parse_qbit_url(url: &str) -> Result<(String, u16, bool, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url:?} is not an http:// or https:// URL"))?;
    let use_ssl = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return Err(format!("{url:?} is not an http:// or https:// URL")),
    };
    let (authority_part, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority_part = authority_part.rsplit('@').next().unwrap_or(authority_part);
    let (host, port) = if let Some(stripped) = authority_part.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("{url:?} has a malformed IPv6 host"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() => Some(parse_port(url, p)?),
            _ => None,
        };
        (host.to_string(), port)
    } else if authority_part.matches(':').count() > 1 {
        return Err(format!(
            "{url:?} has a malformed host (IPv6 addresses need [brackets])"
        ));
    } else {
        match authority_part.rsplit_once(':') {
            Some((host, p)) => (host.to_string(), Some(parse_port(url, p)?)),
            None => (authority_part.to_string(), None),
        }
    };
    if host.trim().is_empty() {
        return Err(format!("{url:?} has no host"));
    }
    let url_base = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/')
        .to_string();
    Ok((
        host.trim().to_string(),
        port.unwrap_or(if use_ssl { 443 } else { 80 }),
        use_ssl,
        url_base,
    ))
}

fn parse_port(url: &str, p: &str) -> Result<u16, String> {
    p.parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| format!("{url:?} has an invalid port {p:?}"))
}

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Minimal HTTP/1.1 GET over TcpStream. Redirects are never followed
/// (API-key leak prevention). Hostnames resolve (external qBit on
/// another machine); each resolved address gets one connect attempt.
pub fn http_get(host: &str, port: u16, path: &str, headers: &[(&str, &str)], timeout: Duration) -> Option<HttpResponse> {
    let addrs: Vec<_> = (host, port).to_socket_addrs().ok()?.collect();
    let mut stream = None;
    for addr in &addrs {
        if let Ok(s) = TcpStream::connect_timeout(addr, timeout) {
            stream = Some(s);
            break;
        }
    }
    let mut stream = stream?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        authority(host, port)
    );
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
    pub enabled_env: &'static str,
    pub default_enabled: bool,
    pub mode_env: &'static str,
    pub external_url_env: &'static str,
    pub external_key_env: &'static str,
}

pub const ARR: &[ArrService] = &[
    ArrService {
        name: "sonarr", port: 8989, api: "v3", key_env: "SONARR_API_KEY",
        enabled_env: "SONARR_ENABLED", default_enabled: true,
        mode_env: "SONARR_MODE", external_url_env: "SONARR_EXTERNAL_URL",
        external_key_env: "SONARR_EXTERNAL_API_KEY",
    },
    ArrService {
        name: "radarr", port: 7878, api: "v3", key_env: "RADARR_API_KEY",
        enabled_env: "RADARR_ENABLED", default_enabled: true,
        mode_env: "RADARR_MODE", external_url_env: "RADARR_EXTERNAL_URL",
        external_key_env: "RADARR_EXTERNAL_API_KEY",
    },
    ArrService {
        name: "lidarr", port: 8686, api: "v1", key_env: "LIDARR_API_KEY",
        enabled_env: "LIDARR_ENABLED", default_enabled: false,
        mode_env: "LIDARR_MODE", external_url_env: "LIDARR_EXTERNAL_URL",
        external_key_env: "LIDARR_EXTERNAL_API_KEY",
    },
    ArrService {
        name: "prowlarr", port: 9696, api: "v1", key_env: "PROWLARR_API_KEY",
        enabled_env: "PROWLARR_ENABLED", default_enabled: true,
        mode_env: "PROWLARR_MODE", external_url_env: "EXTERNAL_PROWLARR_URL",
        external_key_env: "EXTERNAL_PROWLARR_API_KEY",
    },
];

/// Where one Arr app is probed, derived from config. Disabled apps are
/// never probed (Lidarr defaults disabled: probing it FAILed every
/// correct default install); external apps are probed at their
/// configured URL, never at the local container port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrTarget {
    Disabled,
    Local,
    External { host: String, port: u16, use_ssl: bool, url_base: String },
    /// Enabled but unusable config; reported, never probed at a guess.
    Broken(String),
}

pub fn arr_target(ctx: &Ctx, svc: &ArrService) -> ArrTarget {
    if !ctx.enabled(svc.enabled_env, svc.default_enabled) {
        return ArrTarget::Disabled;
    }
    match ctx.get(svc.mode_env).map(|m| m.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "local") => ArrTarget::Local,
        Some("external") => {
            let url = ctx.get(svc.external_url_env).unwrap_or("").trim();
            if url.is_empty() {
                return ArrTarget::Broken(format!(
                    "{}=external but {} is not set", svc.mode_env, svc.external_url_env
                ));
            }
            match parse_qbit_url(url) {
                Ok((host, port, use_ssl, url_base)) => {
                    let host = if is_this_machine(&host) { "127.0.0.1".to_string() } else { host };
                    ArrTarget::External { host, port, use_ssl, url_base }
                }
                Err(e) => ArrTarget::Broken(format!("{}: {e}", svc.external_url_env)),
            }
        }
        Some(other) => ArrTarget::Broken(format!(
            "{}={other:?} is not \"local\" or \"external\"", svc.mode_env
        )),
    }
}

/// Identity + health, not port-open. 401 fails fast (no retry loop —
/// Python's 15x2s "not reachable" hid API-key mismatch).
pub fn arr_outcome(svc: &ArrService, resp: Option<HttpResponse>) -> Outcome {
    arr_outcome_at(svc, resp, &authority("127.0.0.1", svc.port))
}

pub fn arr_outcome_at(svc: &ArrService, resp: Option<HttpResponse>, at: &str) -> Outcome {
    let id = format!("api.{}", svc.name);
    match resp {
        None => Outcome::fail(
            id,
            S,
            format!("{} not reachable on {at}", svc.name),
            format!("nyams logs {} ; nyams start", svc.name),
        ),
        Some(r) if r.status == 401 || r.status == 403 => Outcome::fail(
            id,
            S,
            format!("{} {} API key mismatch", svc.name, r.status),
            "nyams start (auto-reconcile rewrites the API key from .env)",
        ),
        Some(r) if r.status == 200 => {
            match json_string(&r.body, "appName") {
                Some(app) if app.eq_ignore_ascii_case(svc.name) => {
                    Outcome::pass(id, S, format!("{} API ok", svc.name))
                }
                Some(app) => Outcome::fail(
                    id,
                    S,
                    format!("{at} is {app}, expected {}", svc.name),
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
    // Parallel probes, 2s each, bounded total. Disabled = SKIP row,
    // external = probed at the external URL with the external key.
    std::thread::scope(|scope| {
        let handles: Vec<_> = ARR
            .iter()
            .map(|svc| {
                scope.spawn(move || {
                    let id = format!("api.{}", svc.name);
                    match arr_target(ctx, svc) {
                        ArrTarget::Disabled => Outcome::skip(
                            id, S,
                            format!("{} disabled ({}=false)", svc.name, svc.enabled_env),
                        ),
                        ArrTarget::Broken(reason) => Outcome::fail(
                            id, S, reason,
                            "fix the mode/URL in dashboard Configuration, then nyams start",
                        ),
                        ArrTarget::Local => {
                            let key = ctx.get(svc.key_env).unwrap_or("");
                            let path = format!("/api/{}/system/status", svc.api);
                            let resp = http_get(
                                "127.0.0.1", svc.port, &path,
                                &[("X-Api-Key", key)], ctx.probe_timeout,
                            );
                            arr_outcome(svc, resp)
                        }
                        ArrTarget::External { host, port, use_ssl, url_base } => {
                            let at = authority(&host, port);
                            if use_ssl {
                                // Doctor's probe is plain HTTP; a TLS
                                // endpoint would only produce a misleading
                                // "not reachable" (reconcile talks TLS).
                                return Outcome::skip(
                                    id, S,
                                    format!("external {} at https://{at} not probed from host (no TLS in doctor)", svc.name),
                                );
                            }
                            let key = ctx.get(svc.external_key_env).unwrap_or("");
                            let base = if url_base.is_empty() { String::new() } else { format!("/{url_base}") };
                            let path = format!("{base}/api/{}/system/status", svc.api);
                            let resp = http_get(
                                &host, port, &path,
                                &[("X-Api-Key", key)], ctx.probe_timeout,
                            );
                            arr_outcome_at(svc, resp, &at)
                        }
                    }
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

/// qBit: unauthenticated version probe first. Doctor makes at most
/// ONE login attempt ever (ban avoidance is correctness); a 403 ban
/// is reported, never retried. Local-target wrapper kept for callers
/// that have no config; config-aware code uses [`qbit_outcome_for`].
pub fn qbit_outcome(resp: Option<HttpResponse>) -> Outcome {
    qbit_outcome_for(resp, &QbitTarget::local())
}

pub fn qbit_outcome_for(resp: Option<HttpResponse>, target: &QbitTarget) -> Outcome {
    match resp {
        None => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent not reachable on {}",
                target.probe_authority()
            ),
            if target.external {
                "check the external qBittorrent is running and \
                 QBITTORRENT_EXTERNAL_URL points at its Web UI"
                    .to_string()
            } else {
                format!("start qBittorrent, check Web UI port {}", target.port)
            },
        ),
        Some(r) if r.status == 403 => Outcome::fail(
            "api.qbit",
            S,
            "qBittorrent answered 403 (IP-banned after failed logins, or auth required)",
            "restart qBittorrent to clear ban, fix credentials in .env first",
        ),
        // Identity, not just 200: the version endpoint answers a bare
        // version string ("v5.0.0"); anything else is some other
        // service squatting the port, not qBittorrent.
        Some(r) if r.status == 200 && is_qbit_version(r.body.trim()) => Outcome::pass(
            "api.qbit",
            S,
            format!(
                "qBittorrent {} at {}",
                r.body.trim(),
                target.probe_authority()
            ),
        ),
        Some(r) if r.status == 200 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "port {} answered 200 but not a qBittorrent version; \
                 another service is on the qBittorrent WebUI port",
                target.port
            ),
            "check port assignments in dashboard Configuration",
        ),
        Some(r) => Outcome::warn(
            "api.qbit",
            S,
            format!(
                "qBittorrent HTTP {} on version probe at {} (auth required?)",
                r.status,
                target.probe_authority()
            ),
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
    let target = match qbit_target(ctx) {
        Ok(None) => {
            return vec![Outcome::skip(
                "api.qbit",
                S,
                "qBittorrent disabled (QBITTORRENT_ENABLED=false)",
            )]
        }
        Ok(Some(target)) => target,
        Err(reason) => {
            return vec![Outcome::fail(
                "api.qbit",
                S,
                reason,
                "fix QBITTORRENT_MODE / QBITTORRENT_EXTERNAL_URL in dashboard Configuration",
            )]
        }
    };
    if target.use_ssl {
        // Doctor's probe is plain HTTP; a TLS endpoint would only
        // produce a misleading "not reachable". Wiring still probes
        // it from inside the Arr containers via curl.
        return vec![Outcome::skip(
            "api.qbit",
            S,
            format!(
                "external qBittorrent at https://{} not probed from host (no TLS in doctor)",
                target.probe_authority()
            ),
        )];
    }
    vec![qbit_outcome_for(
        http_get(
            &target.probe_host,
            target.port,
            &target.version_path(),
            &[],
            ctx.probe_timeout,
        ),
        &target,
    )]
}

/// Dashboard identity, not just any HTTP 200 on the port: the login
/// page must carry the NYAMS marker. A foreign service squatting the
/// dashboard port FAILs instead of PASSing as "dashboard".
pub fn dashboard_outcome(port: u16, resp: Option<HttpResponse>) -> Outcome {
    match resp {
        Some(r) if r.status == 200 && is_nyams_login(&r.body) => {
            Outcome::pass("api.dashboard", S, format!("nyams dashboard on 127.0.0.1:{port}"))
        }
        Some(r) if r.status == 200 => Outcome::fail(
            "api.dashboard",
            S,
            format!("port {port} answered 200 but is not the nyams dashboard login page; another service is on the dashboard port"),
            "stop the other service, or change NYAMS_DASHBOARD_PORT in .env",
        ),
        Some(r) => Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard port {port} answered HTTP {}", r.status),
            "restart dashboard: nyams dashboard",
        ),
        None => Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard not running on 127.0.0.1:{port}"),
            "nyams autostart enable (systemd user service)",
        ),
    }
}

fn is_nyams_login(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("nyams") && (lower.contains("password") || lower.contains("nyams_admin_password"))
}

pub fn dashboard(ctx: &Ctx) -> Vec<Outcome> {
    let port: u16 = ctx
        .get("NYAMS_DASHBOARD_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(8765);
    // Probe where it actually binds: a specific configured host is
    // probed there; wildcard binds are probed via loopback.
    let host = match ctx.get("NYAMS_DASHBOARD_HOST").map(str::trim) {
        Some(h) if !h.is_empty() && h != "0.0.0.0" && h != "::" => h,
        _ => "127.0.0.1",
    };
    vec![dashboard_outcome(
        port,
        http_get(host, port, "/login", &[], ctx.probe_timeout),
    )]
}
