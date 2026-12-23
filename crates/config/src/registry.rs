//! Service registry: the one catalog config parsing, the port allocator,
//! and LAN defaults derive from. The compose crate carries the same table
//! (zero-dependency crates, no shared dep); both crates' tests pin the
//! identical literal table so the copies cannot drift silently.
//!
//! Media servers are an enabled *set* with one primary. `MEDIA_SERVICE`
//! stays as the legacy/rollback key and always mirrors the primary.

use std::collections::{BTreeMap, BTreeSet};

/// Registry order is canonical everywhere (rendered set, allocator
/// tie-breaking, dashboard listing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MediaServer {
    Jellyfin,
    Ferrofin,
    Emby,
    Plex,
    Silo,
}

impl MediaServer {
    pub const ALL: [MediaServer; 5] = [
        MediaServer::Jellyfin,
        MediaServer::Ferrofin,
        MediaServer::Emby,
        MediaServer::Plex,
        MediaServer::Silo,
    ];

    pub fn as_str(self) -> &'static str {
        self.spec().name
    }

    pub fn spec(self) -> &'static MediaServerSpec {
        MEDIA_SERVER_REGISTRY
            .iter()
            .find(|s| s.server == self)
            .expect("every MediaServer is in the registry")
    }

    pub fn from_name(name: &str) -> Option<MediaServer> {
        let name = name.trim().to_ascii_lowercase();
        MEDIA_SERVER_REGISTRY
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.server)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaServerSpec {
    pub server: MediaServer,
    pub name: &'static str,
    pub label: &'static str,
    /// Lone-install host port; migration seeds the persisted port from
    /// this so a single server's compose stays byte-identical.
    pub canonical_host_port: u16,
    /// Container listen port. Only the host port moves when several
    /// servers run at once.
    pub container_port: u16,
    pub port_key: &'static str,
    /// LAN-published unless `LAN_SERVICES` says otherwise.
    pub lan_by_default: bool,
}

pub const MEDIA_SERVER_REGISTRY: &[MediaServerSpec] = &[
    MediaServerSpec {
        server: MediaServer::Jellyfin,
        name: "jellyfin",
        label: "Jellyfin",
        canonical_host_port: 8096,
        container_port: 8096,
        port_key: "JELLYFIN_PORT",
        lan_by_default: true,
    },
    MediaServerSpec {
        server: MediaServer::Ferrofin,
        name: "ferrofin",
        label: "Ferrofin",
        canonical_host_port: 8096,
        container_port: 8096,
        port_key: "FERROFIN_PORT",
        lan_by_default: true,
    },
    MediaServerSpec {
        server: MediaServer::Emby,
        name: "emby",
        label: "Emby",
        canonical_host_port: 8096,
        container_port: 8096,
        port_key: "EMBY_PORT",
        lan_by_default: true,
    },
    MediaServerSpec {
        server: MediaServer::Plex,
        name: "plex",
        label: "Plex",
        // 32400 is the ecosystem-standard Plex port; never clustered.
        canonical_host_port: 32400,
        container_port: 32400,
        port_key: "PLEX_PORT",
        lan_by_default: true,
    },
    MediaServerSpec {
        server: MediaServer::Silo,
        name: "silo",
        label: "Silo",
        // Lone Silo publishes 8090 (8080 is SABnzbd's); listens on 8080.
        canonical_host_port: 8090,
        container_port: 8080,
        port_key: "SILO_PORT",
        lan_by_default: true,
    },
];

pub fn media_server_spec(name: &str) -> Option<&'static MediaServerSpec> {
    MediaServer::from_name(name).map(|s| s.spec())
}

/// Cluster base for additional media servers' host ports.
pub const MEDIA_PORT_CLUSTER_BASE: u16 = 8096;

/// Allocate media host ports. Persisted ports always win and never move
/// (bookmarks/client configs survive disable/re-enable and reordering;
/// callers pass disabled servers' persisted ports in `reserved`). The
/// primary/lone server keeps its canonical port when free (byte-identical
/// migration), Plex keeps 32400, others cluster from 8096 skipping
/// `reserved`. Order: primary first, then registry order. Duplicate
/// explicit ports and a primary outside the set are errors, never
/// silently repaired by moving a persisted port.
pub fn allocate_media_ports(
    enabled: &[MediaServer],
    primary: Option<MediaServer>,
    explicit: &BTreeMap<MediaServer, u16>,
    reserved: &BTreeSet<u16>,
) -> Result<BTreeMap<MediaServer, u16>, String> {
    let mut seen = BTreeSet::new();
    for server in enabled {
        if !seen.insert(*server) {
            return Err(format!(
                "media server {:?} is enabled more than once",
                server.as_str()
            ));
        }
    }
    if let Some(p) = primary {
        if !enabled.contains(&p) {
            return Err(format!(
                "PRIMARY_MEDIA_SERVER={} is not in the enabled media servers ({})",
                p.as_str(),
                enabled
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    let mut explicit_owner: BTreeMap<u16, MediaServer> = BTreeMap::new();
    for (server, port) in explicit {
        if *port == 0 {
            return Err(format!(
                "{}=0 would pick a random port; set an explicit port 1-65535",
                server.spec().port_key
            ));
        }
        if let Some(other) = explicit_owner.insert(*port, *server) {
            return Err(format!(
                "{} and {} both persist host port {port}; persisted media-server ports must be unique",
                other.spec().port_key,
                server.spec().port_key
            ));
        }
    }

    let primary = primary.or_else(|| enabled.first().copied());
    let mut order: Vec<MediaServer> = Vec::with_capacity(enabled.len());
    if let Some(p) = primary {
        order.push(p);
    }
    for server in MediaServer::ALL {
        if enabled.contains(&server) && Some(server) != primary {
            order.push(server);
        }
    }

    let mut used: BTreeSet<u16> = reserved.clone();
    // Explicit ports are taken even before their allocation turn.
    for server in enabled {
        if let Some(port) = explicit.get(server) {
            used.insert(*port);
        }
    }
    let mut out = BTreeMap::new();
    for server in order {
        if let Some(port) = explicit.get(&server) {
            out.insert(server, *port);
            continue;
        }
        let spec = server.spec();
        let start = if Some(server) == primary
            || enabled.len() == 1
            || server == MediaServer::Plex
        {
            spec.canonical_host_port
        } else {
            MEDIA_PORT_CLUSTER_BASE
        };
        let mut port = start;
        while used.contains(&port) {
            port = port.checked_add(1).ok_or_else(|| {
                format!(
                    "no free host port at or above {start} for {}",
                    spec.name
                )
            })?;
        }
        used.insert(port);
        out.insert(server, port);
    }
    Ok(out)
}

/// Non-media row: canonical host port (allocator reservation) + LAN
/// policy. Media servers are in [`MEDIA_SERVER_REGISTRY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: &'static str,
    pub canonical_host_port: Option<u16>,
    pub lan_opt_in: bool,
    pub lan_by_default: bool,
}

pub const SERVICE_REGISTRY: &[ServiceSpec] = &[
    ServiceSpec { name: "seerr", canonical_host_port: Some(5055), lan_opt_in: true, lan_by_default: true },
    // Admin UIs: loopback by default, LAN only when named explicitly
    // (plaintext HTTP).
    ServiceSpec { name: "sonarr", canonical_host_port: Some(8989), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "radarr", canonical_host_port: Some(7878), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "lidarr", canonical_host_port: Some(8686), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "bazarr", canonical_host_port: Some(6767), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "prowlarr", canonical_host_port: Some(9696), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "qbittorrent", canonical_host_port: Some(8081), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "sabnzbd", canonical_host_port: Some(8080), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "flaresolverr", canonical_host_port: Some(8191), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "holyarrs", canonical_host_port: Some(6262), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "unarr", canonical_host_port: Some(18989), lan_opt_in: true, lan_by_default: false },
    ServiceSpec { name: "scryer", canonical_host_port: Some(8181), lan_opt_in: true, lan_by_default: false },
    // Never published, never LAN.
    ServiceSpec { name: "unpackerr", canonical_host_port: None, lan_opt_in: false, lan_by_default: false },
    ServiceSpec { name: "recyclarr", canonical_host_port: None, lan_opt_in: false, lan_by_default: false },
    ServiceSpec { name: "watchtower", canonical_host_port: None, lan_opt_in: false, lan_by_default: false },
    ServiceSpec { name: "gluetun", canonical_host_port: None, lan_opt_in: false, lan_by_default: false },
];

pub fn service_spec(name: &str) -> Option<&'static ServiceSpec> {
    SERVICE_REGISTRY.iter().find(|s| s.name == name)
}

pub fn lan_opt_in_services() -> Vec<&'static str> {
    MEDIA_SERVER_REGISTRY
        .iter()
        .map(|s| s.name)
        .chain(
            SERVICE_REGISTRY
                .iter()
                .filter(|s| s.lan_opt_in)
                .map(|s| s.name),
        )
        .collect()
}

/// Resolve `LAN_SERVICES`. Empty/unset = enabled media servers plus Seerr
/// when enabled; `none` = loopback-only. An explicit list is taken
/// verbatim (validated); naming a disabled server applies on re-enable.
pub fn parse_lan_services(
    raw: &str,
    enabled_media: &[MediaServer],
    seerr_enabled: bool,
) -> Result<BTreeSet<String>, String> {
    let names: Vec<String> = raw
        .split(',')
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        let mut out: BTreeSet<String> = enabled_media
            .iter()
            .filter(|s| s.spec().lan_by_default)
            .map(|s| s.as_str().to_string())
            .collect();
        if seerr_enabled {
            out.insert("seerr".to_string());
        }
        return Ok(out);
    }
    if names == ["none"] {
        return Ok(BTreeSet::new());
    }
    let allowed = lan_opt_in_services();
    let mut out = BTreeSet::new();
    for name in names {
        if name == "none" {
            return Err(
                "LAN_SERVICES=none (loopback-only) cannot be combined with service names"
                    .into(),
            );
        }
        if !allowed.contains(&name.as_str()) {
            return Err(format!(
                "LAN_SERVICES entry {name:?} is not a known service; allowed: {}, or none",
                allowed.join(", ")
            ));
        }
        out.insert(name);
    }
    Ok(out)
}
