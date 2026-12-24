use std::collections::BTreeSet;

use super::enabled::{EnabledSet, BUILTIN_SERVICES, MEDIA_SERVERS};
use super::recovery::builtin_web_port;

/// Primary endpoint from consumer's viewpoint. One derivation for
/// reconcile/provision/state so external-primary semantics cannot
/// drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrimaryMediaEndpoint {
    pub service: String,
    pub host: String,
    pub port: u16,
    pub ssl: bool,
    /// Path prefix without surrounding slashes ("" = none).
    pub url_base: String,
    pub external: bool,
}

impl PrimaryMediaEndpoint {
    pub fn url(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let base = if self.url_base.is_empty() {
            String::new()
        } else {
            format!("/{}", self.url_base)
        };
        format!(
            "{}://{}:{}{}",
            if self.ssl { "https" } else { "http" },
            host,
            self.port,
            base
        )
    }
}

/// Primary endpoint for a consumer container. `Ok(None)` = no
/// effective primary. Local: service DNS + container port (bridge)
/// or loopback + published port (host-net). External: URL verbatim,
/// except this-machine http -> gateway/loopback (may publish
/// loopback-only); https keeps entered host (TLS name).
pub(crate) fn primary_media_endpoint(
    cfg: &nyams_config::Config,
    set: &EnabledSet,
    consumer_host_network: bool,
) -> Result<Option<PrimaryMediaEndpoint>, String> {
    let Some(primary) = set.primary_media.as_deref() else {
        return Ok(None);
    };
    if set.external_primary(cfg).is_none() {
        let (_, container_port) = builtin_web_port(primary)
            .ok_or_else(|| format!("{primary} has no web port"))?;
        return Ok(Some(if consumer_host_network {
            PrimaryMediaEndpoint {
                service: primary.to_string(),
                host: "127.0.0.1".into(),
                port: media_host_port(cfg, set, primary).unwrap_or(container_port),
                ssl: false,
                url_base: String::new(),
                external: false,
            }
        } else {
            PrimaryMediaEndpoint {
                service: primary.to_string(),
                host: primary.to_string(),
                port: container_port,
                ssl: false,
                url_base: String::new(),
                external: false,
            }
        }));
    }
    let raw = cfg.media_server_external_url.trim();
    if raw.is_empty() {
        return Err(format!(
            "primary media server {primary} is external \
             (MEDIA_SERVER_MODE=external) but MEDIA_SERVER_EXTERNAL_URL \
             is not set"
        ));
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| format!("MEDIA_SERVER_EXTERNAL_URL={raw:?} is not an http(s) URL"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "MEDIA_SERVER_EXTERNAL_URL={raw:?} is not an http(s) URL"
        ));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("MEDIA_SERVER_EXTERNAL_URL={raw:?} has a malformed IPv6 host"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() => Some(
                p.parse::<u16>()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or_else(|| {
                        format!("MEDIA_SERVER_EXTERNAL_URL={raw:?} has an invalid port {p:?}")
                    })?,
            ),
            _ => None,
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, p)) => (
                host.to_string(),
                Some(p.parse::<u16>().ok().filter(|port| *port > 0).ok_or_else(
                    || format!("MEDIA_SERVER_EXTERNAL_URL={raw:?} has an invalid port {p:?}"),
                )?),
            ),
            None => (authority.to_string(), None),
        }
    };
    if host.trim().is_empty() {
        return Err(format!("MEDIA_SERVER_EXTERNAL_URL={raw:?} has no host"));
    }
    let ssl = scheme == "https";
    let host = if !ssl && nyams_arr::is_this_machine(&host) {
        if consumer_host_network {
            "127.0.0.1".to_string()
        } else {
            "host.containers.internal".to_string()
        }
    } else {
        host.trim().to_string()
    };
    Ok(Some(PrimaryMediaEndpoint {
        service: primary.to_string(),
        host,
        port: port.unwrap_or(if ssl { 443 } else { 80 }),
        ssl,
        url_base: path.trim_matches('/').to_string(),
        external: true,
    }))
}

/// Published host port per config allocator: persisted `*_PORT`
/// wins and never moves, primary/lone keeps canonical port, others
/// cluster from 8096 skipping reserved. Runs over this set's
/// servers so legacy files render same ports pre/post migration.
pub(crate) fn media_host_port(
    cfg: &nyams_config::Config,
    set: &EnabledSet,
    service: &str,
) -> Option<u16> {
    let (canonical, _) = builtin_web_port(service)?;
    let server = nyams_config::MediaServer::from_name(service)?;
    if !set.contains(service) {
        // Disabled: its persisted reservation, if any.
        return cfg.explicit_media_port(server).or(Some(canonical));
    }
    let enabled: Vec<nyams_config::MediaServer> = set
        .media_servers()
        .iter()
        .filter_map(|name| nyams_config::MediaServer::from_name(name))
        .collect();
    let explicit: std::collections::BTreeMap<nyams_config::MediaServer, u16> =
        nyams_config::MediaServer::ALL
            .iter()
            .filter_map(|s| cfg.explicit_media_port(*s).map(|p| (*s, p)))
            .collect();
    // Reserved: dashboard, enabled local non-media canonical ports
    // (+ qBit peer port), persisted ports of disabled media servers.
    let mut reserved: BTreeSet<u16> = BTreeSet::from([cfg.dashboard_port]);
    for name in BUILTIN_SERVICES {
        if MEDIA_SERVERS.contains(name) || !set.contains(name) {
            continue;
        }
        // Alt-Arr reservations follow the resolved persisted port,
        // not the canonical the compose file may not publish.
        let host = match *name {
            "holyarrs" => Some(cfg.holyarrs_host_port()),
            "scryer" => Some(cfg.scryer_host_port()),
            _ => builtin_web_port(name).map(|(host, _)| host),
        };
        if let Some(host) = host {
            reserved.insert(host);
        }
    }
    if set.contains("qbittorrent") {
        reserved.insert(6881);
    }
    for other in nyams_config::MediaServer::ALL {
        if !enabled.contains(&other) {
            if let Some(port) = cfg.explicit_media_port(other) {
                reserved.insert(port);
            }
        }
    }
    let primary = set
        .primary_media
        .as_deref()
        .and_then(nyams_config::MediaServer::from_name);
    nyams_config::allocate_media_ports(&enabled, primary, &explicit, &reserved)
        .ok()
        .and_then(|ports| ports.get(&server).copied())
        .or(Some(canonical))
}

/// LAN-published set: registry rules (empty = media + Seerr,
/// `none` = loopback-only, explicit validated) over this set.
pub(crate) fn effective_lan_services(
    cfg: &nyams_config::Config,
    set: &EnabledSet,
) -> Result<BTreeSet<String>, String> {
    let media: Vec<nyams_config::MediaServer> = set
        .media_servers()
        .iter()
        .filter_map(|name| nyams_config::MediaServer::from_name(name))
        .collect();
    nyams_config::parse_lan_services(&cfg.lan_services, &media, set.contains("seerr"))
}

#[cfg(test)]
mod tests;
