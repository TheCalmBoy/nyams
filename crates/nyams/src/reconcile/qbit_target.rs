use crate::App;
use nyams_arr::{is_private_or_local_ip, is_this_machine};
use nyams_compose::DesiredState;
use nyams_config::Mode;
use std::time::Duration;
use super::{LOCAL_QBIT_PORT, LOCAL_QBIT_USER, service_enabled};

pub(super) struct ParsedUrl {
    pub(super) scheme: String,
    pub(super) host: String,
    pub(super) port: Option<u16>,
    /// Path without surrounding slashes (qBit/Arr urlBase).
    pub(super) url_base: String,
}

pub(super) fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url:?} is not an http:// or https:// URL"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("{url:?} is not an http:// or https:// URL"));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // Strip any userinfo; credentials belong in the dedicated fields.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("{url:?} has a malformed IPv6 host"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() => Some(
                p.parse::<u16>()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or_else(|| format!("{url:?} has an invalid port {p:?}"))?,
            ),
            _ => None,
        };
        (host.to_string(), port)
    } else if authority.matches(':').count() > 1 {
        return Err(format!(
            "{url:?} has a malformed host (IPv6 addresses need [brackets])"
        ));
    } else {
        match authority.rsplit_once(':') {
            Some((host, p)) => (
                host.to_string(),
                Some(
                    p.parse::<u16>()
                        .ok()
                        .filter(|port| *port > 0)
                        .ok_or_else(|| format!("{url:?} has an invalid port {p:?}"))?,
                ),
            ),
            None => (authority.to_string(), None),
        }
    };
    if host.trim().is_empty() {
        return Err(format!("{url:?} has no host"));
    }
    Ok(ParsedUrl {
        scheme,
        host: host.trim().to_string(),
        port,
        url_base: path.trim_matches('/').to_string(),
    })
}

pub(super) struct QbitTarget {
    pub(super) entered_host: String,
    pub(super) port: u16,
    pub(super) use_ssl: bool,
    pub(super) url_base: String,
    pub(super) username: String,
    pub(super) password: String,
    pub(super) this_machine: bool,
    pub(super) verify_base: String,
    /// Remote/local path mapping paths; None = skip mapping with reason.
    pub(super) mapping: Result<(String, String), String>,
    pub(super) local: bool,
    /// Session cookie from the single proven login (empty when auth is
    /// bypassed); `None` until proven. Reused for category reconcile
    /// instead of a second login attempt. Never logged.
    pub(super) session_cookie: Option<String>,
}

/// Manual `Debug`: the password must never reach a log line, panic
/// message or test dump. A derived impl would print it verbatim.
impl std::fmt::Debug for QbitTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QbitTarget")
            .field("entered_host", &self.entered_host)
            .field("port", &self.port)
            .field("use_ssl", &self.use_ssl)
            .field("url_base", &self.url_base)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("this_machine", &self.this_machine)
            .field("verify_base", &self.verify_base)
            .field("mapping", &self.mapping)
            .field("local", &self.local)
            .field(
                "session_cookie",
                &self.session_cookie.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Base URL nyams verifies the login against. Only an evidence-
/// proven this-machine external qBit is verified via loopback;
/// anything else at the entered URL verbatim, so its credentials
/// are never sent to loopback. HTTPS always as entered (cert name).
pub(super) fn verify_base_for(parsed: &ParsedUrl, entered_url: &str, this_machine: bool) -> String {
    if this_machine && parsed.scheme == "http" {
        let port = parsed.port.unwrap_or(80);
        if parsed.url_base.is_empty() {
            format!("http://127.0.0.1:{port}")
        } else {
            format!("http://127.0.0.1:{port}/{}", parsed.url_base)
        }
    } else {
        entered_url.trim().trim_end_matches('/').to_string()
    }
}

/// TCP probe for the evidence gate. Raw socket, so no proxy env
/// can hijack it; IP literals only.
pub(super) fn tcp_answers(host: &str, port: u16) -> bool {
    use std::net::{IpAddr, SocketAddr, TcpStream};
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_millis(1500))
        .is_ok()
}

/// Evidence gate for private-IP external qBit. This-machine
/// treatment (loopback verify, gateway wiring, `.env` heal) only
/// when (a) proven this machine (loopback alias / own IP / hostname)
/// over http, or (b) http private-IP candidate whose entered probe
/// FAILS while loopback answers — stale DHCP address, qBit up on
/// loopback. An entered address that answers is another machine
/// (NAS): verbatim. HTTPS never rewritten. Probes injected (pure).
pub(super) fn external_qbit_this_machine(
    scheme: &str,
    host: &str,
    port: u16,
    proven_this_machine: bool,
    entered_answers: impl FnOnce(&str, u16) -> bool,
    loopback_answers: impl FnOnce(&str, u16) -> bool,
) -> bool {
    if scheme != "http" {
        return false;
    }
    if proven_this_machine {
        return true;
    }
    if !is_private_or_local_ip(host) {
        return false;
    }
    if entered_answers(host, port) {
        return false;
    }
    let loopback = if host.contains(':') { "::1" } else { "127.0.0.1" };
    loopback_answers(loopback, port)
}

/// Stale-LAN-IP `.env` heal gate: external mode only, evidence-
/// proven this machine, not the local container target.
pub(super) fn heal_env_allowed(mode: Mode, this_machine: bool, local: bool) -> bool {
    mode == Mode::External && this_machine && !local
}

pub(super) fn qbit_target(app: &App, desired: &DesiredState) -> Result<QbitTarget, String> {
    let c = &app.cfg;
    if !service_enabled(app, "qbittorrent") {
        return Err("qBittorrent is disabled (not in the enabled set)".to_string());
    }
    match c.qbittorrent_mode {
        Mode::Local => Ok(QbitTarget {
            entered_host: "127.0.0.1".to_string(),
            port: LOCAL_QBIT_PORT,
            use_ssl: false,
            url_base: String::new(),
            username: LOCAL_QBIT_USER.to_string(),
            password: c.qbittorrent_password.clone(),
            this_machine: true,
            verify_base: format!("http://127.0.0.1:{LOCAL_QBIT_PORT}"),
            // Identical /data mount in qBit and every Arr container:
            // identity mapping, which also corrects stale alias mappings.
            mapping: Ok((
                desired.torrent_save_root.clone(),
                desired.torrent_save_root.clone(),
            )),
            local: true,
            session_cookie: None,
        }),
        Mode::External => {
            if c.qbittorrent_external_url.trim().is_empty() {
                return Err(
                    "QBITTORRENT_EXTERNAL_URL is not set; cannot configure qBittorrent"
                        .to_string(),
                );
            }
            let parsed = parse_url(&c.qbittorrent_external_url)
                .map_err(|e| format!("QBITTORRENT_EXTERNAL_URL: {e}"))?;
            let use_ssl = parsed.scheme == "https";
            let port = parsed.port.unwrap_or(if use_ssl { 443 } else { 80 });
            let remote = c.qbittorrent_external_remote_path.trim().trim_end_matches('/');
            let local = c.qbittorrent_external_local_path.trim().trim_end_matches('/');
            let mapping = if remote.is_empty() || local.is_empty() {
                Err(
                    "QBITTORRENT_EXTERNAL_REMOTE_PATH / QBITTORRENT_EXTERNAL_LOCAL_PATH \
                     not both set; remote path mapping skipped (no path is forced)"
                        .to_string(),
                )
            } else {
                Ok((remote.to_string(), local.to_string()))
            };
            let this_machine = external_qbit_this_machine(
                &parsed.scheme,
                &parsed.host,
                port,
                is_this_machine(&parsed.host),
                tcp_answers,
                tcp_answers,
            );
            Ok(QbitTarget {
                this_machine,
                verify_base: verify_base_for(
                    &parsed,
                    &c.qbittorrent_external_url,
                    this_machine,
                ),
                entered_host: parsed.host,
                port,
                use_ssl,
                url_base: parsed.url_base,
                username: c.qbittorrent_external_username.clone(),
                password: c.qbittorrent_password.clone(),
                mapping,
                local: false,
                session_cookie: None,
            })
        }
    }
}
