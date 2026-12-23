//! Per-service proxy routing: named proxies + assignment.
//!
//! `PROXIES=main=http://127.0.0.1:7897;backup=socks5://user:pass@host:1080`
//! (secret: URLs may carry credentials, never echoed in errors/logs/UI).
//! `SERVICE_PROXIES=sonarr=main,prowlarr=main,jellyfin=none`
//! Unassigned service = direct (existing behaviour preserved).
//! A loopback proxy host means the *host machine* proxy: inside a
//! container 127.0.0.1 is the container itself, so compose/Arr values
//! rewrite it to host.containers.internal. Doctor probes the original.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    pub name: String,
    pub scheme: String, // http | https | socks5 | socks5h
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Proxy {
    /// URL with credentials (secret — container env / Arr settings only).
    pub fn url(&self) -> String {
        self.url_for_host(&self.host)
    }
    /// URL as seen from inside a container (loopback -> host gateway).
    pub fn container_url(&self) -> String {
        self.url_for_host(&container_host(&self.host))
    }
    fn url_for_host(&self, host: &str) -> String {
        let auth = if self.username.is_empty() {
            String::new()
        } else if self.password.is_empty() {
            format!("{}@", pct_encode(&self.username))
        } else {
            format!("{}:{}@", pct_encode(&self.username), pct_encode(&self.password))
        };
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        format!("{}://{auth}{host}:{}", self.scheme, self.port)
    }
    /// Redacted display: scheme://host:port, never credentials.
    pub fn redacted(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }
    pub fn is_socks(&self) -> bool {
        self.scheme.starts_with("socks")
    }
}

pub fn container_host(host: &str) -> String {
    match host.to_ascii_lowercase().as_str() {
        "127.0.0.1" | "localhost" | "::1" | "[::1]" => "host.containers.internal".into(),
        _ => host.to_string(),
    }
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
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
fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Services that may be assigned a proxy (built-ins + media set).
pub const PROXY_SERVICES: &[&str] = &[
    "jellyfin", "ferrofin", "emby", "plex", "silo", "seerr", "sonarr", "radarr",
    "lidarr", "bazarr", "prowlarr", "qbittorrent", "sabnzbd", "flaresolverr",
    "unpackerr", "recyclarr", "holyarrs", "unarr", "scryer",
];

/// NO_PROXY injected with every assigned proxy: loopback, service DNS,
/// host gateway and private LAN ranges never go through the proxy.
pub const NO_PROXY: &str = "localhost,127.0.0.1,::1,host.containers.internal,host.docker.internal,.local,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,jellyfin,ferrofin,emby,plex,silo,seerr,sonarr,radarr,lidarr,bazarr,prowlarr,qbittorrent,sabnzbd,flaresolverr,unpackerr,recyclarr,holyarrs,unarr,scryer,gluetun";

pub fn parse_proxies(raw: &str) -> Result<BTreeMap<String, Proxy>, String> {
    let mut out = BTreeMap::new();
    for entry in raw.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let (name, url) = entry
            .split_once('=')
            .ok_or("PROXIES entry must be name=url (semicolon-separated)")?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || name == "none"
        {
            return Err(format!("invalid proxy name {name:?} (letters/digits/-/_)"));
        }
        let proxy = parse_proxy_url(&name, url.trim())?;
        if out.insert(name.clone(), proxy).is_some() {
            return Err(format!("proxy {name:?} defined more than once"));
        }
    }
    Ok(out)
}

fn parse_proxy_url(name: &str, url: &str) -> Result<Proxy, String> {
    // Errors never echo the URL: it may carry a password.
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("proxy URL must be scheme://host:port")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks5" | "socks5h") {
        return Err(format!(
            "proxy {name:?}: scheme must be http, https, socks5 or socks5h"
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if rest.len() > authority.len() && !matches!(&rest[authority.len()..], "/" | "") {
        return Err(format!("proxy {name:?}: URL must not have a path"));
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (username, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((a, b)) => (pct_decode(a), pct_decode(b)),
            None => (pct_decode(u), String::new()),
        },
        None => (String::new(), String::new()),
    };
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or(format!("proxy {name:?}: expected [ipv6]:port"))?;
        (h.to_string(), p)
    } else {
        let (h, p) = hostport
            .rsplit_once(':')
            .ok_or(format!("proxy {name:?}: expected host:port"))?;
        (h.to_string(), p)
    };
    if host.is_empty() {
        return Err(format!("proxy {name:?}: empty host"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("proxy {name:?}: port must be 1-65535"))?;
    if port == 0 {
        return Err(format!("proxy {name:?}: port 0 is invalid"));
    }
    Ok(Proxy { name: name.to_string(), scheme, host, port, username, password })
}

/// `service=proxyname` pairs; `none`/empty assignment = direct.
pub fn parse_service_proxies(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (svc, proxy) = entry
            .split_once('=')
            .ok_or("SERVICE_PROXIES entry must be service=proxyname")?;
        let svc = svc.trim().to_ascii_lowercase();
        let proxy = proxy.trim().to_ascii_lowercase();
        if !PROXY_SERVICES.contains(&svc.as_str()) {
            return Err(format!(
                "SERVICE_PROXIES: unknown service {svc:?}; allowed: {}",
                PROXY_SERVICES.join(", ")
            ));
        }
        if proxy.is_empty() || proxy == "none" {
            continue;
        }
        if out.insert(svc.clone(), proxy).is_some() {
            return Err(format!("SERVICE_PROXIES: {svc} assigned more than once"));
        }
    }
    Ok(out)
}

/// Resolve assignments to proxies; unknown proxy name is an error.
pub fn resolve_service_proxies(
    proxies_raw: &str,
    assignments_raw: &str,
) -> Result<BTreeMap<String, Proxy>, String> {
    let proxies = parse_proxies(proxies_raw)?;
    let assignments = parse_service_proxies(assignments_raw)?;
    let mut out = BTreeMap::new();
    for (svc, name) in assignments {
        let proxy = proxies.get(&name).ok_or_else(|| {
            format!("SERVICE_PROXIES: {svc} uses undefined proxy {name:?} (define it in PROXIES)")
        })?;
        out.insert(svc, proxy.clone());
    }
    Ok(out)
}

pub fn cast_proxies(v: &str) -> Result<String, String> {
    parse_proxies(v)?;
    Ok(v.trim().to_string())
}
pub fn cast_service_proxies(v: &str) -> Result<String, String> {
    parse_service_proxies(v)?;
    Ok(v.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_and_container_rewrite() {
        let p = parse_proxies("main=http://127.0.0.1:7897;bk=socks5://u:p%40ss@proxy.lan:1080").unwrap();
        assert_eq!(p["main"].container_url(), "http://host.containers.internal:7897");
        assert_eq!(p["bk"].password, "p@ss");
        assert_eq!(p["bk"].url(), "socks5://u:p%40ss@proxy.lan:1080");
        assert_eq!(p["bk"].redacted(), "socks5://proxy.lan:1080");
    }
    #[test]
    fn errors_never_echo_password() {
        let e = parse_proxies("x=ftp://u:secretpw@h:21").unwrap_err();
        assert!(!e.contains("secretpw"), "{e}");
        assert!(parse_proxies("x=http://h").is_err());
        assert!(parse_service_proxies("nope=main").is_err());
        assert!(resolve_service_proxies("", "sonarr=main").is_err());
        assert_eq!(parse_service_proxies("sonarr=none").unwrap().len(), 0);
    }
}
