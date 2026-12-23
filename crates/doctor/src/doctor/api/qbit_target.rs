use super::super::Ctx;
use nyams_arr::authority_host_port;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Local qBittorrent WebUI port; must match compose `WEBUI_PORT=8081`
/// (8080 is SABnzbd). Local-mode default only — external qBit is
/// probed at its configured URL via [`qbit_target`], as reconcile.
pub const QBIT_WEBUI_PORT: u16 = 8081;

/// Where qBittorrent is, derived as reconcile derives it: local
/// container, or external URL as entered (probing local 8081 for an
/// external this-machine qBit on 8080 checks the wrong service).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct QbitTarget {
    pub entered_host: String,
    /// Host doctor probes: loopback if this-machine, else as entered.
    pub probe_host: String,
    pub port: u16,
    pub use_ssl: bool,
    pub url_base: String,
    pub this_machine: bool,
    pub external: bool,
    /// Private/local IP literal: this-machine candidate (stored LAN IP
    /// may be stale after DHCP renumber) or another machine. Doctor
    /// probes entered + loopback; `this_machine` only when proven.
    pub entered_private_ip: bool,
}

impl QbitTarget {
    pub(super) fn local() -> Self {
        QbitTarget {
            entered_host: "127.0.0.1".to_string(),
            probe_host: "127.0.0.1".to_string(),
            port: QBIT_WEBUI_PORT,
            use_ssl: false,
            url_base: String::new(),
            this_machine: true,
            external: false,
            entered_private_ip: false,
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

    pub fn login_path(&self) -> String {
        if self.url_base.is_empty() {
            "/api/v2/auth/login".to_string()
        } else {
            format!("/{}/api/v2/auth/login", self.url_base)
        }
    }

    /// WebUI root for the unauthenticated identity probe: its login
    /// page carries qBittorrent markers a bare 401/403 does not.
    pub fn root_path(&self) -> String {
        if self.url_base.is_empty() {
            "/".to_string()
        } else {
            format!("/{}/", self.url_base)
        }
    }

    /// Referer for the login POST: qBittorrent CSRF/host validation
    /// rejects a Referer host != Host header, so build from exact host.
    pub fn referer_for(&self, host: &str) -> String {
        if self.url_base.is_empty() {
            format!("http://{}/", authority(host, self.port))
        } else {
            format!("http://{}/{}/", authority(host, self.port), self.url_base)
        }
    }

    /// Host an Arr must use, reconcile's rule: local container by
    /// service DNS from bridge (gluetun alias under VPN; gateway may
    /// not answer under rootless pasta), external this-machine via
    /// `host.containers.internal`, host-net 127.0.0.1, other machine
    /// as entered.
    pub fn host_for_arr(&self, network_mode: &str) -> String {
        if !self.this_machine {
            self.entered_host.clone()
        } else if network_mode == "host" {
            "127.0.0.1".to_string()
        } else if self.external {
            "host.containers.internal".to_string()
        } else {
            "qbittorrent".to_string()
        }
    }
}

pub fn authority(host: &str, port: u16) -> String {
    authority_host_port(host, port)
}

/// Proven this-machine spelling (nyams-arr loopback/gateway alias).
/// NOT arr's broader `is_this_machine`: doctor proves own-IP/hostname
/// separately, and a LAN-IP external Arr is probed as entered.
pub fn is_this_machine(host: &str) -> bool {
    nyams_arr::is_this_machine_alias(host)
}

/// Private/local IP literal (nyams-arr, shared). For qBittorrent a
/// candidate, never proof: stale DHCP address or a NAS. This-machine
/// treatment needs evidence (own address, or entered fails while
/// loopback answers); an answering entered address is used verbatim.
pub fn is_private_or_local_ip(host: &str) -> bool {
    nyams_arr::is_private_or_local_ip(host)
}

pub fn is_qbit_this_machine_candidate(host: &str) -> bool {
    nyams_arr::is_qbit_this_machine_candidate(host)
}

/// Is `ip` one of this host's addresses? UDP-connect trick (sends
/// nothing, fixes route; source == destination means ours).
/// Distinguishes still-ours (proxy/firewall) from stale (DHCP).
pub fn ip_is_own(ip: IpAddr) -> bool {
    nyams_arr::udp_source_ip(ip) == Some(ip)
}

/// Proxy variables in a (name, value) list — pure, fixture-tested core.
pub fn proxy_env_set<'a>(vars: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
    vars.into_iter().any(|(k, v)| {
        matches!(
            k,
            "http_proxy" | "https_proxy" | "all_proxy"
                | "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY"
        ) && !v.trim().is_empty()
    })
}

/// Proxy in process env? Probes always bypass it (`.proxy(None)`);
/// this only feeds diagnosis. Shared with reconcile.
pub fn proxy_env_present() -> bool {
    nyams_arr::proxy_env_present()
}

pub fn no_proxy_value() -> String {
    ["no_proxy", "NO_PROXY"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn proxy_bypasses_host(no_proxy: &str, host: &str) -> bool {
    nyams_arr::proxy_bypasses_host(no_proxy, host)
}

/// Derive qBit target from `.env`: `Ok(None)` disabled, `Err` enabled
/// but unusable — reported, never probed at a guessed 8081.
/// TCP connect probe for the evidence gate (raw socket, proxy-proof).
fn tcp_answers(host: &str, port: u16) -> bool {
    let addrs: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(_) => return false,
    };
    addrs
        .iter()
        .any(|addr| TcpStream::connect_timeout(addr, Duration::from_millis(1500)).is_ok())
}

pub fn qbit_target(ctx: &Ctx) -> Result<Option<QbitTarget>, String> {
    qbit_target_with_probes(ctx, &tcp_answers)
}

/// [`qbit_target`] with probe injected, for socket-free tests.
pub fn qbit_target_with_probes(
    ctx: &Ctx,
    answers: &dyn Fn(&str, u16) -> bool,
) -> Result<Option<QbitTarget>, String> {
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
            // Evidence gate (as reconcile): this-machine only if proven
            // over http, or entered private-IP probe fails while loopback
            // answers (stale DHCP). Answering entered = other machine.
            // https never rewritten (TLS name validation).
            let proven = is_this_machine(&host)
                || host.parse::<IpAddr>().is_ok_and(ip_is_own);
            let this_machine = if use_ssl {
                false
            } else if proven {
                true
            } else if is_private_or_local_ip(&host) && !answers(&host, port) {
                let loopback = if host.contains(':') { "::1" } else { "127.0.0.1" };
                answers(loopback, port)
            } else {
                false
            };
            let entered_private_ip =
                !use_ssl && is_private_or_local_ip(&host) && !is_this_machine(&host);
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
                entered_private_ip,
            }))
        }
        // Never echo raw value: a secret in the wrong field must not
        // land in doctor output pasted into bug reports.
        Some(_other) => Err(
            "QBITTORRENT_MODE is not \"local\" or \"external\"".to_string(),
        ),
    }
}

/// Parse http(s) URL to (host, port, use_ssl, url_base). Doctor's own
/// parser (not arr's lossy healing helper): malformed config must
/// yield a specific reason, never a guessed target. Errors never
/// echo the URL (userinfo/token); callers prefix the .env key.
pub(super) fn parse_qbit_url(url: &str) -> Result<(String, u16, bool, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "configured URL is not an http:// or https:// URL".to_string())?;
    let use_ssl = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return Err("configured URL is not an http:// or https:// URL".to_string()),
    };
    let (authority_part, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority_part = authority_part.rsplit('@').next().unwrap_or(authority_part);
    let (host, port) = if let Some(stripped) = authority_part.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| "configured URL has a malformed IPv6 host".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() => Some(parse_port(p)?),
            _ => None,
        };
        (host.to_string(), port)
    } else if authority_part.matches(':').count() > 1 {
        return Err(
            "configured URL has a malformed host (IPv6 addresses need [brackets])"
                .to_string(),
        );
    } else {
        match authority_part.rsplit_once(':') {
            Some((host, p)) => (host.to_string(), Some(parse_port(p)?)),
            None => (authority_part.to_string(), None),
        }
    };
    if host.trim().is_empty() {
        return Err("configured URL has no host".to_string());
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

fn parse_port(p: &str) -> Result<u16, String> {
    // No echo: segment after colon may be a password, not a port.
    p.parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| "configured URL has an invalid port".to_string())
}
