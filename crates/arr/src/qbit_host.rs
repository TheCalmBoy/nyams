use std::net::IpAddr;

use super::error::summarize_error_body;
use super::host::{
    is_private_or_local_ip, is_this_machine, is_this_machine_alias, is_this_machine_with_own_ips,
};
use super::qbit_client::qbit_body_is_ban;

/// Arr-side qBit host for a *proven* this-machine host: host-net
/// 127.0.0.1, bridge gateway (container loopback is itself). Bare
/// private IP passes verbatim — not proof (NAS or stale DHCP).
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

/// Minimal URL split for qBit healing; None when unparseable.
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

/// Normalize base for verification: only proven alias -> 127.0.0.1.
/// Private-IP/https/hostname bases verbatim — credentials never
/// redirected to loopback on a guess.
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

/// Verification base: loopback only for proven alias, else as entered.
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

/// `host:port`, bracketing bare IPv6; shared with doctor.
pub fn authority_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Healed external URL when evidence proved this-machine but stored
/// URL carries a LAN IP: loopback, same port/urlBase. None without
/// that proof or if already loopback/hostname/https; caller gates on
/// external mode. Persistence lives in reconcile/config.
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

// qBit diagnosis: one classification so down/stale-IP/proxy/ban/bind
// never collapse into a bare timeout. Probes are inputs; callers
// always bypass proxy.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QbitProbe {
    Qbit(String),
    Banned,
    /// 401/403 without ban body: auth/Host-header. Not ban, not down.
    Forbidden,
    Refused,
    /// Timeout: stale IP, firewall drop, or proxy hijack.
    Timeout,
    Other(String),
}

/// Classify version-probe response; 403 split by ban body as login.
/// Callers map refused/timeout — the only "not reachable" cases.
pub fn qbit_probe_from_http(status: u16, body: &[u8]) -> QbitProbe {
    match status {
        200 => {
            let text = String::from_utf8_lossy(body);
            let version = text.trim();
            // Bare version only; login page/other 200 is not qBittorrent.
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QbitDiagnosis {
    Healthy { version: String },
    /// Stale entered IP, loopback up: heal routing + stored URL.
    StaleLanIpHealed { entered: String, healed_url: String },
    /// Entered times out under proxy env not bypassing it: hijack case.
    ProxyHijack { entered: String },
    Down { port: u16 },
    /// IP ban: restart qBittorrent; never retry logins before that.
    Banned,
    /// Auth/Host-header at entered: not ban, not unreachable.
    Forbidden { entered: String },
    /// LAN-only answer or loopback timeout: single-interface bind/firewall.
    BindOrFirewall { entered: String, port: u16 },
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

/// Classify reachability from entered/loopback probes, own IPs, and
/// proxy-env evidence (see [`super::proxy::proxy_env_present`]).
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
        // Ban vs auth decided by 403 body, never merged.
        QbitProbe::Banned => QbitDiagnosis::Banned,
        QbitProbe::Forbidden => QbitDiagnosis::Forbidden {
            entered: authority_host_port("127.0.0.1", port),
        },
        QbitProbe::Qbit(version) => {
            // Entered answering broken is the verdict (no PASS-on-broken):
            // banned/forbidden/squatter configured endpoint never PASSes
            // via loopback. Only version/dead entered can heal.
            match entered_probe {
                Some(QbitProbe::Banned) => return QbitDiagnosis::Banned,
                Some(QbitProbe::Forbidden) => {
                    return QbitDiagnosis::Forbidden { entered };
                }
                Some(QbitProbe::Other(detail)) => {
                    return QbitDiagnosis::NotQbit {
                        detail: detail.clone(),
                    };
                }
                _ => {}
            }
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
                // Entered version answer = live endpoint, not stale.
                Some(QbitProbe::Qbit(_)) => {
                    QbitDiagnosis::Healthy { version: version.clone() }
                }
                // Still-ours IP + non-bypassing proxy = hijack case.
                Some(QbitProbe::Timeout)
                    if entered_is_own && proxy_env && !no_proxy_covers_entered =>
                {
                    QbitDiagnosis::ProxyHijack { entered }
                }
                // Dead entered + loopback up = stale DHCP. Heal.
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
            Some(QbitProbe::Forbidden) => QbitDiagnosis::Forbidden { entered },
            Some(QbitProbe::Other(detail)) => QbitDiagnosis::NotQbit {
                detail: detail.clone(),
            },
            _ => QbitDiagnosis::Down { port },
        },
        QbitProbe::Timeout => QbitDiagnosis::BindOrFirewall { entered, port },
        QbitProbe::Other(detail) => {
            QbitDiagnosis::NotQbit { detail: detail.clone() }
        }
    }
}
