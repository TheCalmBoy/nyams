//! Service registry: the one catalog config parsing, the port allocator,
//! and LAN defaults derive from. The compose crate carries the same table
//! (zero-dependency crates, no shared dep); both crates' tests pin the
//! identical literal table so the copies cannot drift silently.
//!
//! Media servers are an enabled *set* with one primary. `MEDIA_SERVICE`
//! stays as the legacy/rollback key and always mirrors the primary.
//!
//! Roles/Connections (Umbrel model, clean-room): every catalog service
//! declares the roles it `implements` and the roles it `dependencies`
//! on. "Primary" is only the *default* provider per role; a dependent
//! may pin a different provider via the `CONNECTIONS` config key
//! (`seerr.media-server=ferrofin`). [`resolve_connections`] is the one
//! pure resolver dashboard/reconcile must share, so the UI never shows
//! a wiring the reconciler would not do — including its refusals: an
//! unsupported primary (Silo for Seerr) resolves to *no* provider with
//! a warning, never a silent substitution of a secondary.

use std::collections::{BTreeMap, BTreeSet};


/// A wiring role a service can provide or consume. Names are the
/// stable kebab-case spellings used in `CONNECTIONS` overrides and
/// shown in the dashboard Connections UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    MediaServer,
    ArrStack,
    DownloadClient,
    Indexer,
    Subtitles,
    Requests,
}

impl Role {
    pub const ALL: [Role; 6] = [
        Role::MediaServer,
        Role::ArrStack,
        Role::DownloadClient,
        Role::Indexer,
        Role::Subtitles,
        Role::Requests,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Role::MediaServer => "media-server",
            Role::ArrStack => "arr-stack",
            Role::DownloadClient => "download-client",
            Role::Indexer => "indexer",
            Role::Subtitles => "subtitles",
            Role::Requests => "requests",
        }
    }

    pub fn from_name(name: &str) -> Option<Role> {
        let name = name.trim().to_ascii_lowercase();
        Role::ALL.iter().copied().find(|r| r.as_str() == name)
    }
}

/// One role a service consumes. `supported` restricts which providers
/// nyams can actually wire this dependent to (empty = every provider
/// of the role); it encodes real reconcile limits (Seerr has no Silo
/// integration, Recyclarr is generated only for the original Arr),
/// not upstream marketing. `required` = the dependent cannot do its
/// job in nyams without a provider; optional dependencies resolve to
/// `None` quietly when no provider is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dependency {
    pub role: Role,
    pub required: bool,
    pub supported: &'static [&'static str],
    /// When the primary provider is unsupported for this dependent,
    /// may resolution fall back to another enabled supported
    /// provider (with a warning)? True where reconcile already does
    /// exactly that (Bazarr/Recyclarr/Unpackerr/Prowlarr keep wiring
    /// the original Arr under a HolyArrs/Scryer primary); false where
    /// reconcile explicitly refuses substitution (Seerr, and Bazarr's
    /// media integration) — those resolve to no provider instead.
    pub substitute_primary: bool,
}

const fn dep(role: Role, required: bool, supported: &'static [&'static str]) -> Dependency {
    Dependency { role, required, supported, substitute_primary: false }
}

const fn dep_sub(role: Role, required: bool, supported: &'static [&'static str]) -> Dependency {
    Dependency { role, required, supported, substitute_primary: true }
}

/// One selectable provider of a role. Provider names are what
/// `CONNECTIONS` values and primary keys name; `services` are the
/// catalog containers backing the choice. Only `arr` groups several
/// containers (Sonarr+Radarr+Lidarr are one stack, not three
/// competing providers); every other provider is its one service.
/// Table order is the deterministic default order for roles with no
/// primary key (download-client, indexer, subtitles, requests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleProvider {
    pub role: Role,
    pub provider: &'static str,
    pub services: &'static [&'static str],
}

pub const ROLE_PROVIDERS: &[RoleProvider] = &[
    RoleProvider { role: Role::MediaServer, provider: "jellyfin", services: &["jellyfin"] },
    RoleProvider { role: Role::MediaServer, provider: "ferrofin", services: &["ferrofin"] },
    RoleProvider { role: Role::MediaServer, provider: "emby", services: &["emby"] },
    RoleProvider { role: Role::MediaServer, provider: "plex", services: &["plex"] },
    RoleProvider { role: Role::MediaServer, provider: "silo", services: &["silo"] },
    RoleProvider { role: Role::ArrStack, provider: "arr", services: &["sonarr", "radarr", "lidarr"] },
    RoleProvider { role: Role::ArrStack, provider: "holyarrs", services: &["holyarrs"] },
    RoleProvider { role: Role::ArrStack, provider: "unarr", services: &["unarr"] },
    RoleProvider { role: Role::ArrStack, provider: "scryer", services: &["scryer"] },
    RoleProvider { role: Role::DownloadClient, provider: "qbittorrent", services: &["qbittorrent"] },
    RoleProvider { role: Role::DownloadClient, provider: "sabnzbd", services: &["sabnzbd"] },
    RoleProvider { role: Role::Indexer, provider: "prowlarr", services: &["prowlarr"] },
    // Unarr's personalities include a Prowlarr-compatible indexer.
    RoleProvider { role: Role::Indexer, provider: "unarr", services: &["unarr"] },
    RoleProvider { role: Role::Subtitles, provider: "bazarr", services: &["bazarr"] },
    // HolyArrs/Scryer subtitle engines are built in, not add-ons.
    RoleProvider { role: Role::Subtitles, provider: "holyarrs", services: &["holyarrs"] },
    RoleProvider { role: Role::Subtitles, provider: "scryer", services: &["scryer"] },
    RoleProvider { role: Role::Requests, provider: "seerr", services: &["seerr"] },
];

pub fn providers_for(role: Role) -> Vec<&'static RoleProvider> {
    ROLE_PROVIDERS.iter().filter(|p| p.role == role).collect()
}

pub fn role_provider(role: Role, provider: &str) -> Option<&'static RoleProvider> {
    ROLE_PROVIDERS
        .iter()
        .find(|p| p.role == role && p.provider == provider)
}

/// Every built-in service the catalog may offer, canonical order.
/// Watchtower (removed, never started) and Gluetun (derived from the
/// VPN flags) are in the port/LAN registry but are not catalog
/// services and have no manifest.
pub const CATALOG_SERVICES: &[&str] = &[
    "jellyfin", "ferrofin", "emby", "plex", "silo", "sonarr", "radarr",
    "lidarr", "bazarr", "prowlarr", "qbittorrent", "sabnzbd",
    "flaresolverr", "seerr", "unpackerr", "recyclarr", "holyarrs",
    "unarr", "scryer",
];

/// `(implements, dependencies)` for any registry service, media or
/// not. `None` for unknown names.
pub fn service_roles(
    name: &str,
) -> Option<(&'static [Role], &'static [Dependency])> {
    if let Some(spec) = media_server_spec(name) {
        return Some((spec.implements, spec.dependencies));
    }
    service_spec(name).map(|spec| (spec.implements, spec.dependencies))
}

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
    pub implements: &'static [Role],
    pub dependencies: &'static [Dependency],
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
        implements: &[Role::MediaServer],
        dependencies: &[],
    },
    MediaServerSpec {
        server: MediaServer::Ferrofin,
        name: "ferrofin",
        label: "Ferrofin",
        canonical_host_port: 8096,
        container_port: 8096,
        port_key: "FERROFIN_PORT",
        lan_by_default: true,
        implements: &[Role::MediaServer],
        dependencies: &[],
    },
    MediaServerSpec {
        server: MediaServer::Emby,
        name: "emby",
        label: "Emby",
        canonical_host_port: 8096,
        container_port: 8096,
        port_key: "EMBY_PORT",
        lan_by_default: true,
        implements: &[Role::MediaServer],
        dependencies: &[],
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
        implements: &[Role::MediaServer],
        dependencies: &[],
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
        implements: &[Role::MediaServer],
        dependencies: &[],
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

/// Canonical host ports for the alt-Arr stacks whose host port is
/// persisted in `.env` (`HOLYARRS_PORT` / `SCRYER_PORT`, empty =
/// canonical). Compose generation, the start verifier, doctor,
/// dashboard and wiring must all resolve through
/// [`resolved_host_port`] / `Config::scryer_host_port` — a stale
/// hardcoded copy (Scryer 8082 in the verifier/doctor/wiring vs
/// 8181 in compose) made every `nyams start` exit 1 with all
/// containers up.
pub const HOLYARRS_CANONICAL_HOST_PORT: u16 = 6262;
pub const SCRYER_CANONICAL_HOST_PORT: u16 = 8181;

/// Resolved host port for a non-media service: the persisted
/// allocation when recorded (never moved), else the registry
/// canonical port. `None` for services that publish nothing.
pub fn resolved_host_port(service: &str, persisted: Option<u16>) -> Option<u16> {
    persisted
        .filter(|port| *port != 0)
        .or_else(|| service_spec(service).and_then(|s| s.canonical_host_port))
}

/// Non-media row: canonical host port (allocator reservation) + LAN
/// policy. Media servers are in [`MEDIA_SERVER_REGISTRY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: &'static str,
    pub canonical_host_port: Option<u16>,
    pub lan_opt_in: bool,
    pub lan_by_default: bool,
    pub implements: &'static [Role],
    pub dependencies: &'static [Dependency],
}

pub const SERVICE_REGISTRY: &[ServiceSpec] = &[
    ServiceSpec { name: "seerr", canonical_host_port: Some(5055), lan_opt_in: true, lan_by_default: true, implements: &[Role::Requests], dependencies: &[dep(Role::MediaServer, true, &["jellyfin", "ferrofin", "emby", "plex"]), dep(Role::ArrStack, true, &["arr", "holyarrs", "unarr"])] },
    // Admin UIs: loopback by default, LAN only when named explicitly
    // (plaintext HTTP).
    ServiceSpec { name: "sonarr", canonical_host_port: Some(8989), lan_opt_in: true, lan_by_default: false, implements: &[Role::ArrStack], dependencies: &[dep(Role::DownloadClient, false, &[]), dep(Role::Indexer, false, &[])] },
    ServiceSpec { name: "radarr", canonical_host_port: Some(7878), lan_opt_in: true, lan_by_default: false, implements: &[Role::ArrStack], dependencies: &[dep(Role::DownloadClient, false, &[]), dep(Role::Indexer, false, &[])] },
    ServiceSpec { name: "lidarr", canonical_host_port: Some(8686), lan_opt_in: true, lan_by_default: false, implements: &[Role::ArrStack], dependencies: &[dep(Role::DownloadClient, false, &[]), dep(Role::Indexer, false, &[])] },
    ServiceSpec { name: "bazarr", canonical_host_port: Some(6767), lan_opt_in: true, lan_by_default: false, implements: &[Role::Subtitles], dependencies: &[dep_sub(Role::ArrStack, true, &["arr", "unarr"]), dep(Role::MediaServer, false, &["jellyfin", "ferrofin", "plex"])] },
    ServiceSpec { name: "prowlarr", canonical_host_port: Some(9696), lan_opt_in: true, lan_by_default: false, implements: &[Role::Indexer], dependencies: &[dep_sub(Role::ArrStack, false, &["arr", "unarr"])] },
    ServiceSpec { name: "qbittorrent", canonical_host_port: Some(8081), lan_opt_in: true, lan_by_default: false, implements: &[Role::DownloadClient], dependencies: &[] },
    ServiceSpec { name: "sabnzbd", canonical_host_port: Some(8080), lan_opt_in: true, lan_by_default: false, implements: &[Role::DownloadClient], dependencies: &[] },
    ServiceSpec { name: "flaresolverr", canonical_host_port: Some(8191), lan_opt_in: true, lan_by_default: false, implements: &[], dependencies: &[] },
    ServiceSpec { name: "holyarrs", canonical_host_port: Some(HOLYARRS_CANONICAL_HOST_PORT), lan_opt_in: true, lan_by_default: false, implements: &[Role::ArrStack, Role::Subtitles], dependencies: &[dep(Role::DownloadClient, false, &[]), dep(Role::Indexer, false, &["prowlarr"]), dep(Role::MediaServer, false, &["jellyfin", "ferrofin", "emby", "plex"])] },
    ServiceSpec { name: "unarr", canonical_host_port: Some(18989), lan_opt_in: true, lan_by_default: false, implements: &[Role::ArrStack, Role::Indexer], dependencies: &[dep(Role::DownloadClient, false, &[])] },
    ServiceSpec { name: "scryer", canonical_host_port: Some(SCRYER_CANONICAL_HOST_PORT), lan_opt_in: true, lan_by_default: false, implements: &[Role::ArrStack, Role::Subtitles], dependencies: &[dep(Role::DownloadClient, false, &["qbittorrent"]), dep(Role::Indexer, false, &["prowlarr"]), dep(Role::MediaServer, false, &["jellyfin", "ferrofin"])] },
    // Never published, never LAN.
    ServiceSpec { name: "unpackerr", canonical_host_port: None, lan_opt_in: false, lan_by_default: false, implements: &[], dependencies: &[dep_sub(Role::ArrStack, true, &["arr"]), dep(Role::DownloadClient, true, &[])] },
    ServiceSpec { name: "recyclarr", canonical_host_port: None, lan_opt_in: false, lan_by_default: false, implements: &[], dependencies: &[dep_sub(Role::ArrStack, true, &["arr"])] },
    ServiceSpec { name: "watchtower", canonical_host_port: None, lan_opt_in: false, lan_by_default: false, implements: &[], dependencies: &[] },
    ServiceSpec { name: "gluetun", canonical_host_port: None, lan_opt_in: false, lan_by_default: false, implements: &[], dependencies: &[] },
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

// ---------------------------------------------------------- Connections
//
// Per-dependent provider choice. The `CONNECTIONS` config value is a
// comma list of `<dependent>.<role>=<provider>` pins, e.g.
// `seerr.media-server=ferrofin,bazarr.arr-stack=arr`. Unpinned
// dependents follow the role default: the primary media server /
// primary Arr stack, else the first enabled provider in
// `ROLE_PROVIDERS` order. A pin naming a disabled provider is kept
// (it applies on re-enable, like a declared-but-disabled primary)
// and resolution falls back to the default with a warning — it never
// bricks the stack and is never silently dropped.

/// One validated `CONNECTIONS` pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionOverride {
    pub dependent: &'static str,
    pub role: Role,
    pub provider: &'static str,
}

/// Parse + validate a `CONNECTIONS` value. Static impossibilities
/// (unknown dependent/role, a role the dependent does not consume, a
/// provider that does not implement the role or that nyams cannot
/// wire this dependent to, duplicates) are errors; a provider merely
/// being disabled is not — that is resolver state, not syntax.
pub fn parse_connections(raw: &str) -> Result<Vec<ConnectionOverride>, String> {
    let mut out: Vec<ConnectionOverride> = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            if raw.trim().is_empty() {
                continue;
            }
            return Err("CONNECTIONS has an empty entry".into());
        }
        let (lhs, provider) = entry.split_once('=').ok_or_else(|| {
            format!("CONNECTIONS entry {entry:?} is not <dependent>.<role>=<provider>")
        })?;
        let (dependent, role_name) = lhs.trim().split_once('.').ok_or_else(|| {
            format!("CONNECTIONS entry {entry:?} is not <dependent>.<role>=<provider>")
        })?;
        let dependent = dependent.trim().to_ascii_lowercase();
        let provider_name = provider.trim().to_ascii_lowercase();
        let Some((_, dependencies)) = service_roles(&dependent) else {
            return Err(format!(
                "CONNECTIONS dependent {dependent:?} is not a known service; allowed: {}",
                CATALOG_SERVICES.join(", ")
            ));
        };
        // Canonical &'static spelling of the dependent.
        let dependent: &'static str = CATALOG_SERVICES
            .iter()
            .copied()
            .find(|n| *n == dependent)
            .ok_or_else(|| {
                format!("CONNECTIONS dependent {dependent:?} is not a catalog service")
            })?;
        let role = Role::from_name(role_name).ok_or_else(|| {
            format!(
                "CONNECTIONS role {:?} is unknown; allowed: {}",
                role_name.trim(),
                Role::ALL.iter().map(|r| r.as_str()).collect::<Vec<_>>().join(", ")
            )
        })?;
        let Some(dependency) = dependencies.iter().find(|d| d.role == role) else {
            return Err(format!(
                "{dependent} does not depend on {}; its dependencies: {}",
                role.as_str(),
                if dependencies.is_empty() {
                    "none".to_string()
                } else {
                    dependencies
                        .iter()
                        .map(|d| d.role.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ));
        };
        let providers = providers_for(role);
        let Some(provider) = providers.iter().find(|p| p.provider == provider_name) else {
            return Err(format!(
                "CONNECTIONS provider {provider_name:?} does not implement {}; providers: {}",
                role.as_str(),
                providers
                    .iter()
                    .map(|p| p.provider)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        };
        if !dependency.supported.is_empty()
            && !dependency.supported.contains(&provider.provider)
        {
            return Err(format!(
                "nyams cannot wire {dependent} to {} provider {:?}; supported: {}",
                role.as_str(),
                provider.provider,
                dependency.supported.join(", ")
            ));
        }
        if out
            .iter()
            .any(|o: &ConnectionOverride| o.dependent == dependent && o.role == role)
        {
            return Err(format!(
                "CONNECTIONS pins {}.{} more than once",
                dependent,
                role.as_str()
            ));
        }
        out.push(ConnectionOverride {
            dependent,
            role,
            provider: provider.provider,
        });
    }
    Ok(out)
}

/// Canonical `CONNECTIONS` spelling (catalog order, then dependency
/// order) so render is deterministic regardless of entry order.
pub fn render_connections(overrides: &[ConnectionOverride]) -> String {
    let mut sorted: Vec<&ConnectionOverride> = overrides.iter().collect();
    sorted.sort_by_key(|o| {
        (
            CATALOG_SERVICES.iter().position(|n| *n == o.dependent).unwrap_or(usize::MAX),
            o.role,
        )
    });
    sorted
        .iter()
        .map(|o| format!("{}.{}={}", o.dependent, o.role.as_str(), o.provider))
        .collect::<Vec<_>>()
        .join(",")
}

/// Where a resolved provider came from — shown in the UI so a pin, a
/// primary-follow, and a first-enabled default never look alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionSource {
    /// Explicit `CONNECTIONS` pin, provider enabled.
    Override,
    /// The role's primary (media server / Arr stack).
    Primary,
    /// First enabled provider (roles without a primary key, or a
    /// primary that is not enabled).
    FirstEnabled,
    /// No provider resolved.
    None,
}

impl ConnectionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectionSource::Override => "override",
            ConnectionSource::Primary => "primary",
            ConnectionSource::FirstEnabled => "first-enabled",
            ConnectionSource::None => "none",
        }
    }
}

/// One dependent's resolved provider for one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionChoice {
    pub dependent: &'static str,
    pub role: Role,
    pub required: bool,
    pub provider: Option<&'static str>,
    pub source: ConnectionSource,
    /// Set when resolution degraded: pin to a disabled provider,
    /// unsupported/disabled primary, or a required role with no
    /// enabled provider. Optional role with no provider is quiet.
    pub warning: Option<String>,
}

fn provider_enabled(provider: &RoleProvider, enabled: &BTreeSet<&str>) -> bool {
    // `arr` is enabled when any member runs (Sonarr-only and
    // Radarr-only installs are real); single-service providers need
    // that service. External-mode services count as enabled — the
    // caller passes membership, not local containers.
    provider.services.iter().any(|s| enabled.contains(s))
}

/// Resolve every enabled catalog dependent's dependencies.
///
/// `enabled` is membership (external-mode services included, dormant
/// media excluded — the caller owns that truth), `primary_media` the
/// effective primary media server name, `primary_arr` the
/// `PRIMARY_ARR_STACK` value (`arr`/`holyarrs`/`unarr`/`scryer`).
///
/// Rules, in order: an enabled pin wins; a pin to a disabled
/// provider warns and falls back to the default; the media/Arr
/// default is the primary, and a primary this dependent cannot use
/// (Silo→Seerr, Scryer→Seerr) resolves to no provider with a warning
/// rather than substituting a secondary the user did not choose —
/// matching reconcile; a primary that is not enabled warns and falls
/// back to the first enabled supported provider (matching the
/// primary-Arr reconcile warning); other roles default to the first
/// enabled supported provider.
pub fn resolve_connections(
    enabled: &BTreeSet<&str>,
    primary_media: Option<&str>,
    primary_arr: &str,
    overrides: &[ConnectionOverride],
) -> Vec<ConnectionChoice> {
    let mut out = Vec::new();
    for dependent in CATALOG_SERVICES {
        if !enabled.contains(dependent) {
            continue;
        }
        let (_, dependencies) = service_roles(dependent).expect("catalog service");
        for dependency in dependencies {
            out.push(resolve_one(
                dependent,
                dependency,
                enabled,
                primary_media,
                primary_arr,
                overrides,
            ));
        }
    }
    out
}

fn resolve_one(
    dependent: &'static str,
    dependency: &Dependency,
    enabled: &BTreeSet<&str>,
    primary_media: Option<&str>,
    primary_arr: &str,
    overrides: &[ConnectionOverride],
) -> ConnectionChoice {
    let role = dependency.role;
    let supported = |p: &RoleProvider| {
        dependency.supported.is_empty() || dependency.supported.contains(&p.provider)
    };
    let first_enabled = || {
        providers_for(role)
            .into_iter()
            .find(|p| supported(p) && provider_enabled(p, enabled))
    };
    let mut warnings: Vec<String> = Vec::new();

    if let Some(pin) = overrides
        .iter()
        .find(|o| o.dependent == dependent && o.role == role)
    {
        if let Some(provider) = role_provider(role, pin.provider) {
            if provider_enabled(provider, enabled) {
                return ConnectionChoice {
                    dependent,
                    role,
                    required: dependency.required,
                    provider: Some(provider.provider),
                    source: ConnectionSource::Override,
                    warning: None,
                };
            }
            warnings.push(format!(
                "CONNECTIONS pins {dependent}.{}={} but {} is not enabled; \
                 the pin is kept for re-enable and the default is used meanwhile",
                role.as_str(),
                pin.provider,
                pin.provider
            ));
        }
    }

    let primary_name: Option<&str> = match role {
        Role::MediaServer => primary_media,
        Role::ArrStack => Some(primary_arr),
        _ => None,
    };
    if let Some(primary_name) = primary_name {
        if let Some(primary) = role_provider(role, primary_name) {
            if provider_enabled(primary, enabled) {
                if supported(primary) {
                    return ConnectionChoice {
                        dependent,
                        role,
                        required: dependency.required,
                        provider: Some(primary.provider),
                        source: ConnectionSource::Primary,
                        warning: join_warnings(warnings),
                    };
                }
                if dependency.substitute_primary {
                    if let Some(fallback) = first_enabled() {
                        warnings.push(format!(
                            "primary {} {primary_name} cannot be wired into {dependent} \
                             (supported: {}); following {} meanwhile — pin it with \
                             CONNECTIONS={dependent}.{}={} to make the choice explicit",
                            role.as_str(),
                            dependency.supported.join(", "),
                            fallback.provider,
                            role.as_str(),
                            fallback.provider
                        ));
                        return ConnectionChoice {
                            dependent,
                            role,
                            required: dependency.required,
                            provider: Some(fallback.provider),
                            source: ConnectionSource::FirstEnabled,
                            warning: join_warnings(warnings),
                        };
                    }
                }
                // Unsupported primary: no silent substitution.
                warnings.push(format!(
                    "primary {} {primary_name} cannot be wired into {dependent} \
                     (supported: {}); pin one with CONNECTIONS={dependent}.{}=<provider> \
                     or change the primary — no secondary is substituted",
                    role.as_str(),
                    dependency.supported.join(", "),
                    role.as_str()
                ));
                return ConnectionChoice {
                    dependent,
                    role,
                    required: dependency.required,
                    provider: None,
                    source: ConnectionSource::None,
                    warning: join_warnings(warnings),
                };
            }
            warnings.push(format!(
                "primary {} {primary_name} is not enabled; {dependent} follows \
                 the first enabled {} provider meanwhile",
                role.as_str(),
                role.as_str()
            ));
        }
    }

    match first_enabled() {
        Some(provider) => ConnectionChoice {
            dependent,
            role,
            required: dependency.required,
            provider: Some(provider.provider),
            source: ConnectionSource::FirstEnabled,
            warning: join_warnings(warnings),
        },
        None => {
            if dependency.required {
                warnings.push(format!(
                    "{dependent} needs a {} provider but none is enabled{}",
                    role.as_str(),
                    if dependency.supported.is_empty() {
                        String::new()
                    } else {
                        format!(" (supported: {})", dependency.supported.join(", "))
                    }
                ));
            }
            ConnectionChoice {
                dependent,
                role,
                required: dependency.required,
                provider: None,
                source: ConnectionSource::None,
                warning: join_warnings(warnings),
            }
        }
    }
}

fn join_warnings(warnings: Vec<String>) -> Option<String> {
    if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("; "))
    }
}
