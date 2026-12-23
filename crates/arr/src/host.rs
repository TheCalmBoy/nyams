use serde_json::{Map, Value};
use std::net::{IpAddr, UdpSocket};

use super::client::field_value;

const THIS_MACHINE_ALIASES: [&str; 5] = [
    "127.0.0.1",
    "localhost",
    "::1",
    "host.containers.internal",
    "host.docker.internal",
];

/// Loopback/gateway alias: proven this-machine spelling, shared with
/// doctor. Broader own-IP/hostname proof is [`is_this_machine`].
pub fn is_this_machine_alias(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if THIS_MACHINE_ALIASES.contains(&host.to_ascii_lowercase().as_str()) {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback() || ip.is_unspecified())
        .unwrap_or(false)
}

/// Private/local IP literal. For qBittorrent a candidate, never
/// proof (stale DHCP address or a NAS). This-machine treatment needs
/// evidence (own address, or entered probe fails while loopback
/// answers); an answering entered address is used verbatim.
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

/// qBittorrent this-machine candidate: earns a probe only, not
/// routing/verification/healing; [`is_this_machine`] stays proven-only.
pub fn is_qbit_this_machine_candidate(host: &str) -> bool {
    is_this_machine_alias(host) || is_private_or_local_ip(host)
}

/// Candidate check vs known own IPs (covers public-IP own interface).
pub fn is_qbit_this_machine_candidate_with_own_ips(
    entered: &str,
    own_ips: &[IpAddr],
) -> bool {
    is_qbit_this_machine_candidate(entered)
        || is_this_machine_with_own_ips(entered, own_ips)
}

/// Source IP for `dest` via UDP connect (sends nothing, fixes route;
/// `local_addr` reveals interface IP). Std-only, shared with doctor.
pub fn udp_source_ip(dest: IpAddr) -> Option<IpAddr> {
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

/// Own interface IPs (primary per family/route + hostname), cached
/// per run. Secondary interfaces covered via [`is_this_machine`].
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
            // Anycast/gateway destinations only select routes; no packet sent.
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

/// This-machine check vs known own IPs: loopback/alias or own
/// interface IP. A different private address is another machine.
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

/// Proven host for adoption (alias/own IP). Bare private IP is NOT
/// proven (foreign NAS); adoption needs port/remotePath evidence.
pub(super) fn host_is_this_machine(host: &str, extra_hosts: &[String]) -> bool {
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

/// Unproven private host: adoptable only with corroborating evidence.
pub(super) fn host_is_private_candidate(host: &str, extra_hosts: &[String]) -> bool {
    !host_is_this_machine(host, extra_hosts) && is_private_or_local_ip(host)
}

pub(super) fn client_port(obj: &Map<String, Value>) -> Option<u16> {
    match field_value(obj, "port") {
        Some(Value::Number(n)) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Entered host is this machine? Loopback, local hostname, own IP, or
/// kernel-routed-to-self. Arbitrary hostnames never resolved (no DNS
/// stalls; unprovable name = another machine).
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
