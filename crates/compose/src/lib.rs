//! Compose generation: pure `render(&Config) -> Result<Rendered, Error>`.
//! Host facts (paths, uid, rootless) arrive in `Config`; no podman, clock,
//! or process-env reads. The one fs touch canonicalizes existing custom-
//! volume bind sources, so a symlink cannot smuggle a secret mount past
//! the lexical allowlist. Validation runs before any byte is produced.
//!
//! Invariants: explicit `networks.nyams` with service-name DNS; loopback
//! binds unless a service is named in `LAN_SERVICES` (custom services are
//! always loopback); identical `${MEDIA_DIRECTORY}:/data` in every media
//! container; healthchecks everywhere, gluetun tenants health-gated;
//! `nyams.install-id` labels everywhere; `stop_grace_period: 30s` so
//! Jellyfin/Arr flush databases before SIGKILL. Media servers are an
//! enabled set with one primary: concurrent servers get allocated host
//! ports, container ports never move, a lone legacy server renders
//! byte-identical. Ferrofin floats on `:latest` like Jellyfin; its
//! one-way DB migrations are guarded by `nyams update`'s pre-upgrade
//! backup, and an image-override pin warns. Jellyfin/Ferrofin share
//! VAAPI `/dev/dri` wiring when the caller resolved `MEDIA_VAAPI`.

pub mod yaml;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use yaml::Yaml;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Local,
    External,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MediaService {
    Jellyfin,
    Ferrofin,
    Emby,
    Plex,
    Silo,
    None,
}

/// Mirrors nyams-config's `MEDIA_SERVER_REGISTRY` (no shared dep between
/// zero-dependency crates); both crates' tests pin the identical table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaServerSpec {
    pub service: MediaService,
    pub name: &'static str,
    pub label: &'static str,
    pub canonical_host_port: u16,
    /// Port inside the container; never moves when host ports are
    /// allocated around a concurrent server.
    pub container_port: u16,
    pub port_key: &'static str,
    pub lan_by_default: bool,
}

pub const MEDIA_SERVER_REGISTRY: &[MediaServerSpec] = &[
    MediaServerSpec { service: MediaService::Jellyfin, name: "jellyfin", label: "Jellyfin", canonical_host_port: 8096, container_port: 8096, port_key: "JELLYFIN_PORT", lan_by_default: true },
    MediaServerSpec { service: MediaService::Ferrofin, name: "ferrofin", label: "Ferrofin", canonical_host_port: 8096, container_port: 8096, port_key: "FERROFIN_PORT", lan_by_default: true },
    MediaServerSpec { service: MediaService::Emby, name: "emby", label: "Emby", canonical_host_port: 8096, container_port: 8096, port_key: "EMBY_PORT", lan_by_default: true },
    // 32400 is the ecosystem-standard Plex port; never clustered.
    MediaServerSpec { service: MediaService::Plex, name: "plex", label: "Plex", canonical_host_port: 32400, container_port: 32400, port_key: "PLEX_PORT", lan_by_default: true },
    // Lone Silo publishes 8090 (8080 is SABnzbd's); it listens on
    // 8080 inside the container.
    MediaServerSpec { service: MediaService::Silo, name: "silo", label: "Silo", canonical_host_port: 8090, container_port: 8080, port_key: "SILO_PORT", lan_by_default: true },
];

/// Cluster base for additional media servers' host ports.
pub const MEDIA_PORT_CLUSTER_BASE: u16 = 8096;

/// Canonical alt-Arr host ports (mirror of nyams-config's
/// `HOLYARRS_CANONICAL_HOST_PORT` / `SCRYER_CANONICAL_HOST_PORT`;
/// zero-dep crates, nyams tests pin equality). Callers pass the
/// resolved persisted-or-canonical port in `Config`; these are
/// only the defaults when nothing was persisted.
pub const HOLYARRS_CANONICAL_HOST_PORT: u16 = 6262;
pub const SCRYER_CANONICAL_HOST_PORT: u16 = 8181;

pub const KNOWN_SERVICES: &[&str] = &[
    "jellyfin","ferrofin","emby","plex","silo","seerr","sonarr","radarr","lidarr","bazarr",
    "prowlarr","qbittorrent","sabnzbd","flaresolverr","unpackerr","recyclarr","watchtower","holyarrs","unarr","scryer",
    "gluetun","holyarrs","unarr","scryer",
];
/// Local/LAN bypass injected with every per-service proxy (mirror of
/// nyams-config NO_PROXY; zero-dep crates, tests pin equality by value).
pub const NO_PROXY: &str = "localhost,127.0.0.1,::1,host.containers.internal,host.docker.internal,.local,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,jellyfin,ferrofin,emby,plex,silo,seerr,sonarr,radarr,lidarr,bazarr,prowlarr,qbittorrent,sabnzbd,flaresolverr,unpackerr,recyclarr,holyarrs,unarr,scryer,gluetun";

pub const LAN_OPT_IN_SERVICES: &[&str] = &[
    "jellyfin", "ferrofin", "emby", "plex", "silo", "seerr", "sonarr", "radarr", "lidarr",
    "bazarr", "prowlarr", "qbittorrent", "sabnzbd", "flaresolverr", "holyarrs", "unarr", "scryer",
];

impl MediaService {
    pub const ALL: [MediaService; 5] = [
        MediaService::Jellyfin,
        MediaService::Ferrofin,
        MediaService::Emby,
        MediaService::Plex,
        MediaService::Silo,
    ];

    pub fn spec(self) -> Option<&'static MediaServerSpec> {
        MEDIA_SERVER_REGISTRY.iter().find(|s| s.service == self)
    }
    pub fn name(self) -> Option<&'static str> {
        self.spec().map(|s| s.name)
    }
    pub fn from_name(name: &str) -> Option<MediaService> {
        let name = name.trim().to_ascii_lowercase();
        MEDIA_SERVER_REGISTRY
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.service)
    }
    pub fn canonical_host_port(self) -> Option<u16> {
        self.spec().map(|s| s.canonical_host_port)
    }
    pub fn container_port(self) -> Option<u16> {
        self.spec().map(|s| s.container_port)
    }
}

/// Default LAN set when `LAN_SERVICES` is unset/empty: enabled media
/// servers plus Seerr. `render` takes the LAN set explicitly (loopback
/// unless named), so callers resolve the default here / in nyams-config.
pub fn default_lan_services(
    enabled_media: &[MediaService],
    seerr_enabled: bool,
) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = enabled_media
        .iter()
        .filter_map(|s| s.spec())
        .filter(|s| s.lan_by_default)
        .map(|s| s.name.to_string())
        .collect();
    if seerr_enabled {
        out.insert("seerr".to_string());
    }
    out
}

/// Allocate media host ports (same rules as nyams-config; tests pin both):
/// persisted ports never move; primary/lone server keeps its canonical
/// port when free, Plex keeps 32400, others cluster from 8096 skipping
/// `reserved`. Order: primary first, then registry order.
pub fn allocate_media_ports(
    enabled: &[MediaService],
    primary: Option<MediaService>,
    explicit: &BTreeMap<MediaService, u16>,
    reserved: &BTreeSet<u16>,
) -> Result<BTreeMap<MediaService, u16>, Error> {
    let mut seen = BTreeSet::new();
    for server in enabled {
        if server.spec().is_none() {
            return err("MediaService::None cannot be in the enabled media-server set");
        }
        if !seen.insert(*server) {
            return err(format!(
                "media server {:?} is enabled more than once",
                server.name().unwrap_or_default()
            ));
        }
    }
    if let Some(p) = primary {
        if !enabled.contains(&p) {
            return err(format!(
                "primary media server {:?} is not in the enabled media servers ({})",
                p.name().unwrap_or_default(),
                enabled
                    .iter()
                    .filter_map(|s| s.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    let mut explicit_owner: BTreeMap<u16, MediaService> = BTreeMap::new();
    for (server, port) in explicit {
        let Some(spec) = server.spec() else {
            return err("persisted port for MediaService::None is invalid");
        };
        if *port == 0 {
            return err(format!(
                "{}=0 would pick a random port; set an explicit port 1-65535",
                spec.port_key
            ));
        }
        if let Some(other) = explicit_owner.insert(*port, *server) {
            return err(format!(
                "{} and {} both persist host port {port}; persisted media-server ports must be unique",
                other.spec().map(|s| s.port_key).unwrap_or_default(),
                spec.port_key
            ));
        }
    }
    let primary = primary.or_else(|| enabled.first().copied());
    let mut order: Vec<MediaService> = Vec::with_capacity(enabled.len());
    if let Some(p) = primary {
        order.push(p);
    }
    for server in MediaService::ALL {
        if enabled.contains(&server) && Some(server) != primary {
            order.push(server);
        }
    }
    let mut used: BTreeSet<u16> = reserved.clone();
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
        let spec = server.spec().expect("enabled servers are real");
        let start = if Some(server) == primary
            || enabled.len() == 1
            || server == MediaService::Plex
        {
            spec.canonical_host_port
        } else {
            MEDIA_PORT_CLUSTER_BASE
        };
        let mut port = start;
        while used.contains(&port) {
            port = port.checked_add(1).ok_or_else(|| {
                Error(format!(
                    "no free host port at or above {start} for {}",
                    spec.name
                ))
            })?;
        }
        used.insert(port);
        out.insert(server, port);
    }
    Ok(out)
}

/// TRaSH layout or the user's existing tree, mapped under /data.
/// Never moves user media; root folders/categories derive from this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    Trash,
    Custom {
        tv: String,
        movies: String,
        music: String,
        downloads: String,
    },
}

impl Layout {
    pub fn paths(&self) -> (String, String, String, String) {
        match self {
            Layout::Trash => (
                "/data/media/tv".into(),
                "/data/media/movies".into(),
                "/data/media/music".into(),
                "/data/torrents".into(),
            ),
            Layout::Custom {
                tv,
                movies,
                music,
                downloads,
            } => (
                format!("/data/{tv}"),
                format!("/data/{movies}"),
                format!("/data/{music}"),
                format!("/data/{downloads}"),
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpec {
    /// None = bare spec; only valid for built-ins we construct ourselves.
    /// Custom services must set this to a loopback address.
    pub host_ip: Option<String>,
    pub host: u16,
    pub container: u16,
    pub udp: bool,
}

impl PortSpec {
    fn loopback(port: u16) -> Self {
        PortSpec {
            host_ip: Some("127.0.0.1".into()),
            host: port,
            container: port,
            udp: false,
        }
    }
    fn render(&self, lan: bool) -> String {
        let ip = if lan {
            "0.0.0.0"
        } else {
            self.host_ip.as_deref().unwrap_or("127.0.0.1")
        };
        let proto = if self.udp { "/udp" } else { "" };
        // IPv6 host_ip (::1, the only non-127.0.0.1 loopback custom
        // services may use) must be bracketed or compose parses the
        // colons as port separators.
        if ip.contains(':') {
            format!("[{ip}]:{}:{}{proto}", self.host, self.container)
        } else {
            format!("{ip}:{}:{}{proto}", self.host, self.container)
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CustomService {
    pub name: String,
    pub image: String,
    pub ports: Vec<PortSpec>,
    pub volumes: Vec<String>,
    pub environment: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub media_directory: String,
    pub install_directory: String,
    pub install_id: String,
    /// `nyams` for the default install (bare names, no migration);
    /// `nyams-<hash>` otherwise, prefixing container/network names so
    /// installs cannot collide. Derived by nyams-podman, never user input.
    pub project_name: String,
    pub puid: u32,
    pub pgid: u32,
    pub tz: String,
    /// Rootless podman: PUID/PGID rewritten to 0 all-or-none.
    pub rootless: bool,
    /// Legacy single selection, used only when `media_services` is `None`.
    pub media_service: MediaService,
    /// Enabled set. `None` = legacy `media_service`; `Some(vec![])` = none.
    pub media_services: Option<Vec<MediaService>>,
    /// Primary (Seerr/reconcile wiring, legacy mirror); must be enabled.
    /// `None` = legacy selection, else first enabled.
    pub primary_media_service: Option<MediaService>,
    /// Persisted allocated host ports, incl. disabled servers' reservations.
    /// Missing entries are allocated at render; present ones never move.
    pub media_server_ports: BTreeMap<MediaService, u16>,
    pub sonarr: Mode,
    pub radarr: Mode,
    pub lidarr: Mode,
    pub bazarr: Mode,
    pub prowlarr: Mode,
    pub qbittorrent: Mode,
    pub sabnzbd: Mode,
    pub flaresolverr: Mode,
    pub seerr: bool,
    pub holyarrs: bool,
    pub unarr: bool,
    pub scryer: bool,
    pub holyarrs_port: u16,
    pub scryer_port: u16,
    pub holyarrs_metadata_mode: String,
    /// Emit HOLYARRS_ALLOW_FAKEIP=1 (Clash fake-ip DNS detected /
    /// persisted in .env): HolyArrs' SSRF guard otherwise refuses
    /// fake-ip answers for its metadata hosts.
    pub holyarrs_allow_fakeip: bool,
    /// A TMDB token is configured (secret file will exist). The
    /// FILE__HOLYARRS_TMDB_KEY env is emitted only then: pointing
    /// at a never-seeded file is a dangling secret reference.
    pub holyarrs_tmdb_token_set: bool,
    pub unpackerr: bool,
    pub recyclarr: bool,
    pub watchtower: bool,
    pub use_vpn: bool,
    pub use_prowlarr_vpn: bool,
    pub use_sabnzbd_vpn: bool,
    pub vpn_has_credentials: bool,
    pub layout: Layout,
    pub lan_services: BTreeSet<String>,
    pub dashboard_port: u16,
    pub image_overrides: String,
    pub custom_services: Vec<CustomService>,
    pub disabled_custom_services: BTreeSet<String>,
    pub external_qbit_save_path: Option<String>,
    /// VAAPI passthrough, already resolved by the caller from
    /// `MEDIA_VAAPI` against the host's `/dev/dri` — render is pure and
    /// must never stat the host, so `auto` without `/dev/dri` arrives
    /// as `false` and the compose stays startable there.
    pub vaapi_passthrough: bool,
    /// `group_add` for the render node when VAAPI is on. Prefer host
    /// numeric GIDs: a group *name* is looked up in the container image
    /// (a slim image may lack `render`), a numeric GID always works.
    pub vaapi_group_add: Vec<String>,
    /// Per-service proxy container URL (loopback already rewritten to
    /// host gateway by caller). Injected as HTTP(S)_PROXY/ALL_PROXY +
    /// NO_PROXY local bypass. May carry credentials: compose file is
    /// written 0600 when any proxy is assigned.
    pub service_proxies: BTreeMap<String, String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            media_directory: "/srv/media".into(),
            install_directory: "/home/test/.config/nyams".into(),
            install_id: "test-install".into(),
            project_name: "nyams".into(),
            puid: 1000,
            pgid: 1000,
            tz: "Europe/Berlin".into(),
            rootless: true,
            media_service: MediaService::Jellyfin,
            media_services: None,
            primary_media_service: None,
            media_server_ports: BTreeMap::new(),
            sonarr: Mode::Local,
            radarr: Mode::Local,
            lidarr: Mode::Local,
            bazarr: Mode::Local,
            prowlarr: Mode::Local,
            qbittorrent: Mode::Local,
            sabnzbd: Mode::Disabled,
            flaresolverr: Mode::Local,
            seerr: false,
            holyarrs: false,
            unarr: false,
            scryer: false,
            holyarrs_port: HOLYARRS_CANONICAL_HOST_PORT,
            scryer_port: SCRYER_CANONICAL_HOST_PORT,
            holyarrs_metadata_mode: "own".into(),
            holyarrs_allow_fakeip: false,
            holyarrs_tmdb_token_set: false,
            unpackerr: false,
            recyclarr: false,
            watchtower: false,
            use_vpn: false,
            use_prowlarr_vpn: false,
            use_sabnzbd_vpn: false,
            vpn_has_credentials: false,
            layout: Layout::Trash,
            lan_services: BTreeSet::new(),
            dashboard_port: 8765,
            image_overrides: String::new(),
            custom_services: Vec::new(),
            disabled_custom_services: BTreeSet::new(),
            external_qbit_save_path: None,
            vaapi_passthrough: false,
            vaapi_group_add: vec!["render".into(), "video".into()],
            service_proxies: BTreeMap::new(),
        }
    }
}

impl Config {
    pub fn enabled_media_servers(&self) -> Vec<MediaService> {
        match &self.media_services {
            Some(set) => set.clone(),
            None => match self.media_service {
                MediaService::None => Vec::new(),
                server => vec![server],
            },
        }
    }

    pub fn effective_primary_media_server(&self) -> Option<MediaService> {
        let set = self.enabled_media_servers();
        if let Some(primary) = self.primary_media_service {
            if set.contains(&primary) {
                return Some(primary);
            }
        }
        if self.media_services.is_none() && set.len() == 1 {
            return set.first().copied();
        }
        set.first().copied()
    }

    /// Ports the allocator must not hand out (dashboard, custom, enabled
    /// local non-media, disabled media servers' persisted ports).
    fn reserved_ports(&self) -> BTreeSet<u16> {
        let mut reserved = BTreeSet::from([self.dashboard_port]);
        for (mode, port) in [
            (self.sonarr, 8989),
            (self.radarr, 7878),
            (self.lidarr, 8686),
            (self.bazarr, 6767),
            (self.prowlarr, 9696),
            (self.qbittorrent, 8081),
            (self.sabnzbd, 8080),
            (self.flaresolverr, 8191),
        ] {
            if mode == Mode::Local {
                reserved.insert(port);
            }
        }
        if self.qbittorrent == Mode::Local {
            reserved.insert(6881); // torrent peer port, tcp+udp
        }
        if self.seerr {
            reserved.insert(5055);
        }
        for custom in &self.custom_services {
            if self.disabled_custom_services.contains(&custom.name) {
                continue;
            }
            for port in &custom.ports {
                reserved.insert(port.host);
            }
        }
        let enabled = self.enabled_media_servers();
        for (server, port) in &self.media_server_ports {
            if !enabled.contains(server) {
                reserved.insert(*port);
            }
        }
        reserved
    }

    pub fn allocated_media_server_ports(
        &self,
    ) -> Result<BTreeMap<MediaService, u16>, Error> {
        allocate_media_ports(
            &self.enabled_media_servers(),
            self.effective_primary_media_server(),
            &self.media_server_ports,
            &self.reserved_ports(),
        )
    }
}

/// Shared with API reconcile: one desired state, no second derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredState {
    pub tv_root: String,
    pub movies_root: String,
    pub music_root: String,
    pub torrent_save_root: String,
    pub categories: BTreeMap<String, String>,
    pub services: Vec<String>,
    pub lan_exposed: Vec<String>,
    pub media_servers: Vec<String>,
    pub primary_media_server: Option<String>,
    pub media_server_ports: BTreeMap<String, u16>,
}

#[derive(Debug, Clone)]
pub struct Rendered {
    pub compose_yaml: String,
    pub warnings: Vec<String>,
    pub desired: DesiredState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error(msg.into()))
}


fn valid_container_name(name: &str) -> bool {
    // Also blocks flag injection: "--all" must never reach podman argv.
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn valid_image_ref(image: &str) -> bool {
    // repository[:tag][@sha256:digest]; lowercase repo, no interpolation,
    // whitespace, or leading '-' (flag injection into podman pull).
    if image.is_empty() || image.starts_with('-') || image.contains(['$', ' ', '\t', '\n']) {
        return false;
    }
    let (name_tag, digest) = match image.split_once("@sha256:") {
        Some((n, d)) => (n, Some(d)),
        None => (image, None),
    };
    if let Some(d) = digest {
        if d.len() != 64 || !d.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return false;
        }
    }
    let (repo, tag) = match name_tag.rfind(':') {
        Some(i) if !name_tag[i..].contains('/') => (&name_tag[..i], Some(&name_tag[i + 1..])),
        _ => (name_tag, None),
    };
    if let Some(t) = tag {
        if t.is_empty()
            || t.len() > 128
            || !t.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return false;
        }
    }
    let mut parts = repo.split('/');
    let host = parts.next().unwrap_or("");
    let host_name = host.split(':').next().unwrap_or("");
    if host_name.is_empty()
        || !host_name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
    {
        return false;
    }
    if let Some(port) = host.split(':').nth(1) {
        if port.parse::<u16>().is_err() {
            return false;
        }
    }
    let rest: Vec<&str> = parts.collect();
    !rest.is_empty()
        && rest.iter().all(|p| {
            !p.is_empty()
                && p.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        })
}

/// Parse `service=image,...`; errors name the entry (no generic failure).
pub fn parse_image_overrides(raw: &str) -> Result<BTreeMap<String, String>, Error> {
    let mut out = BTreeMap::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((service, image)) = entry.split_once('=') else {
            return err(format!(
                "NYAMS_IMAGE_OVERRIDES entry {entry:?}: expected service=image"
            ));
        };
        let (service, image) = (service.trim(), image.trim());
        if !valid_container_name(service) {
            return err(format!(
                "NYAMS_IMAGE_OVERRIDES entry {entry:?}: invalid service name {service:?}"
            ));
        }
        if out.contains_key(service) {
            return err(format!("NYAMS_IMAGE_OVERRIDES: duplicate override for {service:?}"));
        }
        if !valid_image_ref(image) {
            return err(format!(
                "NYAMS_IMAGE_OVERRIDES: invalid image reference for {service:?}: {image:?} \
                 (want registry/name:tag or registry/name@sha256:<64 hex>)"
            ));
        }
        out.insert(service.to_owned(), image.to_owned());
    }
    Ok(out)
}

fn validate_config(cfg: &Config) -> Result<(), Error> {
    if !cfg.media_directory.starts_with('/') {
        return err(format!(
            "MEDIA_DIRECTORY {:?} must be an absolute path",
            cfg.media_directory
        ));
    }
    if !cfg.install_directory.starts_with('/') {
        return err(format!(
            "INSTALL_DIRECTORY {:?} must be an absolute path",
            cfg.install_directory
        ));
    }
    // Media/install overlap: every media container mounts
    // MEDIA_DIRECTORY at /data, so media == install (or media an
    // ancestor of install, e.g. media=$HOME) hands /data/.env —
    // every API key and the admin password — to every container.
    // Reject lexically-normalized and canonicalized spellings
    // (../, //, trailing slash, symlinked ancestor) alike. The
    // reverse (media inside install) does not mount .env and
    // stays allowed.
    {
        fn normalized(path: &str) -> PathBuf {
            let mut out = PathBuf::from("/");
            for part in path.split('/') {
                match part {
                    "" | "." => {}
                    ".." => { out.pop(); }
                    _ => out.push(part),
                }
            }
            out
        }
        let media_lex = normalized(&cfg.media_directory);
        let install_lex = normalized(&cfg.install_directory);
        let media_canon = canonical_nearest(&media_lex);
        let install_canon = canonical_nearest(&install_lex);
        if install_lex.starts_with(&media_lex) || install_canon.starts_with(&media_canon) {
            return err(format!(
                "MEDIA_DIRECTORY {:?} contains INSTALL_DIRECTORY {:?}: media containers \
                 mount MEDIA_DIRECTORY at /data, which would expose the install \
                 directory's .env secrets inside every container; choose a media \
                 directory outside the install directory",
                cfg.media_directory, cfg.install_directory
            ));
        }
    }
    if cfg.puid == 0 || cfg.pgid == 0 {
        return err(format!(
            "PUID/PGID must not be 0 (root), got {}/{}",
            cfg.puid, cfg.pgid
        ));
    }
    if cfg.project_name.is_empty()
        || cfg.project_name.len() > 48
        || !cfg.project_name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        || !cfg
            .project_name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return err(format!("project name {:?} is invalid", cfg.project_name));
    }
    if cfg.dashboard_port == 0 {
        return err("dashboard port 0 would bind a random port; set a fixed port");
    }
    if let Layout::Custom {
        tv,
        movies,
        music,
        downloads,
    } = &cfg.layout
    {
        for (field, value) in [
            ("tv", tv),
            ("movies", movies),
            ("music", music),
            ("downloads", downloads),
        ] {
            if value.is_empty()
                || value.starts_with('/')
                || value.split('/').any(|p| p == ".." || p.is_empty())
            {
                return err(format!(
                    "layout.{field} {value:?} must be a relative path inside /data without '..'"
                ));
            }
        }
    }
    {
        let enabled = cfg.enabled_media_servers();
        let mut seen = BTreeSet::new();
        for server in &enabled {
            if server.spec().is_none() {
                return err(
                    "MediaService::None cannot be in the enabled media-server set;                      use an empty set for no media server",
                );
            }
            if !seen.insert(*server) {
                return err(format!(
                    "media server {:?} is enabled more than once",
                    server.name().unwrap_or_default()
                ));
            }
        }
        if let Some(primary) = cfg.primary_media_service {
            if !enabled.contains(&primary) {
                return err(format!(
                    "primary media server {:?} is not in the enabled media servers ({})",
                    primary.name().unwrap_or_default(),
                    enabled
                        .iter()
                        .filter_map(|s| s.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        // Persisted-port shape (uniqueness is the allocator's job).
        for (server, port) in &cfg.media_server_ports {
            let Some(spec) = server.spec() else {
                return err("persisted port for MediaService::None is invalid");
            };
            if *port == 0 {
                return err(format!(
                    "{}=0 would pick a random port; set an explicit port 1-65535",
                    spec.port_key
                ));
            }
        }
    }
    if cfg.use_vpn && !cfg.vpn_has_credentials {
        return err("USE_VPN is on but no VPN credentials are configured");
    }
    if cfg.use_prowlarr_vpn && !cfg.use_vpn {
        return err("USE_PROWLARR_VPN requires USE_VPN");
    }
    if cfg.use_sabnzbd_vpn && !cfg.use_vpn {
        return err("USE_SABNZBD_VPN requires USE_VPN");
    }
    Ok(())
}


struct Service {
    image: String,
    environment: BTreeMap<String, String>,
    volumes: Vec<String>,
    ports: Vec<PortSpec>,
    healthcheck_url: Option<String>,
    /// Full healthcheck test argv override for images without curl
    /// (Ferrofin: bash /dev/tcp HTTP probe). Wins over healthcheck_url.
    healthcheck_cmd: Option<Vec<String>>,
    depends_on_healthy: Vec<String>,
    network_mode: Option<String>,
    /// Extra DNS names on the nyams bridge (gluetun carries its netns
    /// tenants' names so service DNS keeps working under VPN).
    network_aliases: Vec<String>,
    cap_add: Vec<String>,
    devices: Vec<String>,
    group_add: Vec<String>,
    user: Option<String>,
    media_mount: bool,
}

impl Service {
    fn new(image: &str) -> Self {
        Service {
            image: image.into(),
            environment: BTreeMap::new(),
            volumes: Vec::new(),
            ports: Vec::new(),
            healthcheck_url: None,
            healthcheck_cmd: None,
            depends_on_healthy: Vec::new(),
            network_mode: None,
            network_aliases: Vec::new(),
            cap_add: Vec::new(),
            devices: Vec::new(),
            group_add: Vec::new(),
            user: None,
            media_mount: false,
        }
    }
    fn env(mut self, pairs: &[(&str, &str)]) -> Self {
        for (k, v) in pairs {
            self.environment.insert((*k).into(), (*v).into());
        }
        self
    }
    fn linuxserver(self, cfg: &Config, name: &str, port: u16, health_path: &str) -> Self {
        self.linuxserver_host_port(cfg, name, port, port, health_path)
    }
    /// As `linuxserver`, but the published host port may differ
    /// from the container port (concurrent media servers: only the
    /// host side moves; the healthcheck stays on the container
    /// port, inside the container's netns).
    fn linuxserver_host_port(
        mut self,
        cfg: &Config,
        name: &str,
        host_port: u16,
        container_port: u16,
        health_path: &str,
    ) -> Self {
        let (puid, pgid) = ids(cfg);
        self.environment.insert("PUID".into(), puid);
        self.environment.insert("PGID".into(), pgid);
        self.environment.insert("TZ".into(), "${TZ}".into());
        self.volumes.push("/etc/localtime:/etc/localtime:ro".into());
        self.volumes.push("${MEDIA_DIRECTORY}:/data".into());
        self.media_mount = true;
        self.volumes
            .push(format!("${{INSTALL_DIRECTORY}}/config/{name}:/config"));
        self.ports.push(PortSpec {
            host_ip: Some("127.0.0.1".into()),
            host: host_port,
            container: container_port,
            udp: false,
        });
        self.healthcheck_url =
            Some(format!("http://127.0.0.1:{container_port}{health_path}"));
        self
    }
}

fn ids(cfg: &Config) -> (String, String) {
    if cfg.rootless {
        ("0".into(), "0".into())
    } else {
        (cfg.puid.to_string(), cfg.pgid.to_string())
    }
}

// Secrets are never injected into any container's environment — not the
// dashboard password, not API keys (not even a service's own). First-run
// provisioning seeds each key/password into that service's own config
// file and reconcile wires Prowlarr over the API, so an env copy would
// only widen exposure (`podman inspect`, a compromised container,
// child-process env) for zero function. Env keeps only what the image
// itself consumes (Silo SECRET_KEY, gluetun VPN credentials).

/// VAAPI wiring, identical for Jellyfin and Ferrofin (switching or
/// running both must not silently lose the iGPU). Only when the caller
/// resolved `MEDIA_VAAPI` on — never unconditional, a missing `/dev/dri`
/// would fail container start. Emby/Plex/Silo are deliberately not wired.
fn apply_vaapi(cfg: &Config, svc: &mut Service) {
    if cfg.vaapi_passthrough {
        svc.devices.push("/dev/dri:/dev/dri".into());
        svc.group_add.extend(cfg.vaapi_group_add.iter().cloned());
    }
}

/// Ferrofin floats on `:latest` like Jellyfin. Its DB migrations are
/// one-way, so the safety net is `nyams update`'s pre-upgrade backup,
/// not a pin; a user pin via `NYAMS_IMAGE_OVERRIDES` warns in `render`.
pub const FERROFIN_IMAGE: &str = "ghcr.io/mangoleaf/ferrofin:latest";

/// One media server at its allocated host port. Concurrency moves only
/// the published host port, so a lone server renders as before.
fn build_media_service(
    cfg: &Config,
    server: MediaService,
    host_port: u16,
    user: &str,
) -> Service {
    let (puid, pgid) = ids(cfg);
    match server {
        MediaService::Jellyfin => {
            let mut svc = Service::new("lscr.io/linuxserver/jellyfin:latest")
                .env(&[("VERSION", "docker")])
                .linuxserver_host_port(cfg, "jellyfin", host_port, 8096, "/health");
            apply_vaapi(cfg, &mut svc);
            svc
        }
        MediaService::Ferrofin => {
            // Official GHCR image, floating :latest like Jellyfin;
            // one-way DB migrations are guarded by `nyams update`'s
            // backup (see update.rs). Not linuxserver: no PUID/PGID
            // handling, runs as uid 1000, so compose `user:` carries
            // PUID:PGID (rootless 0:0 maps to the host user). State at
            // /config, media stays /data so adopted Jellyfin library
            // paths remain valid. Admin password seeded from the distinct
            // FERROFIN_ADMIN_PASSWORD (fresh DB only, never the dashboard
            // password). No curl/wget: healthcheck is a bash /dev/tcp probe
            // (explicit `bash` — the slim image's sh is dash, no /dev/tcp).
            // FERROFIN_PORT here is the container port (8096 always); the
            // persisted .env FERROFIN_PORT is the host port, not interpolated.
            let mut svc = Service::new(FERROFIN_IMAGE).env(&[
                ("TZ", "${TZ}"),
                ("FERROFIN_DATA_DIR", "/config"),
                ("FERROFIN_PORT", "8096"),
                ("FERROFIN_ADMIN_USER", "admin"),
                ("FERROFIN_ADMIN_PASSWORD", "${FERROFIN_ADMIN_PASSWORD}"),
                ("FERROFIN_LOG_FORMAT", "text"),
            ]);
            svc.user = Some(user.to_string());
            svc.volumes.push("/etc/localtime:/etc/localtime:ro".into());
            svc.volumes.push("${MEDIA_DIRECTORY}:/data".into());
            svc.media_mount = true;
            svc.volumes
                .push("${INSTALL_DIRECTORY}/config/ferrofin:/config".into());
            svc.ports.push(PortSpec {
                host_ip: Some("127.0.0.1".into()),
                host: host_port,
                container: 8096,
                udp: false,
            });
            apply_vaapi(cfg, &mut svc);
            svc.healthcheck_cmd = Some(vec![
                "CMD".into(),
                "bash".into(),
                "-c".into(),
                "exec 3<>/dev/tcp/127.0.0.1/8096 && printf 'GET /health/ready HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && head -1 <&3 | grep -q ' 200'".into(),
            ]);
            svc
        }
        MediaService::Emby => Service::new("lscr.io/linuxserver/emby:latest")
            .env(&[("VERSION", "docker")])
            .linuxserver_host_port(cfg, "emby", host_port, 8096, "/"),
        MediaService::Plex => {
            let mut svc = Service::new("lscr.io/linuxserver/plex:latest")
                .env(&[("VERSION", "docker")])
                .linuxserver_host_port(cfg, "plex", host_port, 32400, "/identity");
            svc.volumes
                .push("${INSTALL_DIRECTORY}/transcode/plex:/transcode".into());
            svc
        }
        MediaService::Silo => {
            let mut svc = Service::new("ghcr.io/silo-server/silo-server:latest").env(&[
                ("PORT", "8080"),
                ("JF_PORT", "8096"),
                ("PUID", &puid),
                ("PGID", &pgid),
                ("TZ", "${TZ}"),
                ("SECRET_KEY", "${SILO_SECRET_KEY}"),
                ("ENABLE_REDIS", "true"),
                ("ENABLE_MEILISEARCH", "false"),
            ]);
            svc.volumes
                .push("${INSTALL_DIRECTORY}/config/silo:/config".into());
            svc.volumes.push("${MEDIA_DIRECTORY}:/data".into());
            svc.media_mount = true;
            svc.ports.push(PortSpec {
                host_ip: Some("127.0.0.1".into()),
                host: host_port,
                container: 8080,
                udp: false,
            });
            svc.healthcheck_url = Some("http://127.0.0.1:8080/".into());
            svc
        }
        MediaService::None => unreachable!("None is never in the enabled set"),
    }
}

fn build_services(
    cfg: &Config,
    media_ports: &BTreeMap<MediaService, u16>,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, Service> {
    let mut s: BTreeMap<String, Service> = BTreeMap::new();
    let (puid, pgid) = ids(cfg);
    let user = format!("{puid}:{pgid}");

    for server in cfg.enabled_media_servers() {
        let name = server.name().expect("enabled servers are real");
        let host_port = media_ports[&server];
        s.insert(
            name.to_string(),
            build_media_service(cfg, server, host_port, &user),
        );
    }

    if cfg.qbittorrent == Mode::Local {
        let mut svc = Service::new("lscr.io/linuxserver/qbittorrent:latest")
            .env(&[("WEBUI_PORT", "8081")])
            .linuxserver(cfg, "qbittorrent", 8081, "/");
        // Torrent peer port: LAN-facing by necessity; doctor notes it.
        svc.ports.push(PortSpec {
            host_ip: Some("0.0.0.0".into()),
            host: 6881,
            container: 6881,
            udp: false,
        });
        svc.ports.push(PortSpec {
            host_ip: Some("0.0.0.0".into()),
            host: 6881,
            container: 6881,
            udp: true,
        });
        s.insert("qbittorrent".into(), svc);
    }
    if cfg.sabnzbd == Mode::Local {
        let svc = Service::new("lscr.io/linuxserver/sabnzbd:latest")
            .linuxserver(cfg, "sabnzbd", 8080, "/");
        s.insert("sabnzbd".into(), svc);
    }

    let qbit_local = cfg.qbittorrent == Mode::Local;
    for (name, mode, image, port) in [
        ("sonarr", cfg.sonarr, "lscr.io/linuxserver/sonarr:latest", 8989),
        ("radarr", cfg.radarr, "lscr.io/linuxserver/radarr:latest", 7878),
        ("lidarr", cfg.lidarr, "lscr.io/linuxserver/lidarr:latest", 8686),
    ] {
        if mode == Mode::Local {
            let svc = Service::new(image)
                .env(&[(
                    "QBITTORRENT_LOCAL_ENABLED",
                    if qbit_local { "true" } else { "false" },
                )])
                .linuxserver(cfg, name, port, "/ping");
            s.insert(name.into(), svc);
        }
    }

    if cfg.prowlarr == Mode::Local {
        let mut svc = Service::new("lscr.io/linuxserver/prowlarr:latest")
            .linuxserver(cfg, "prowlarr", 9696, "/ping");
        svc.volumes.retain(|v| !v.ends_with(":/data"));
        svc.media_mount = false;
        s.insert("prowlarr".into(), svc);
    }
    if cfg.bazarr == Mode::Local {
        let svc = Service::new("lscr.io/linuxserver/bazarr:latest")
            .linuxserver(cfg, "bazarr", 6767, "/");
        s.insert("bazarr".into(), svc);
    }
    if cfg.flaresolverr == Mode::Local {
        // Enabled means enabled; reconcile decides who uses it.
        let mut svc = Service::new("ghcr.io/flaresolverr/flaresolverr:latest").env(&[
            ("LOG_LEVEL", "info"),
            ("TZ", "${TZ}"),
        ]);
        svc.volumes
            .push("${INSTALL_DIRECTORY}/config/flaresolverr:/config".into());
        svc.ports.push(PortSpec::loopback(8191));
        svc.healthcheck_url = Some("http://127.0.0.1:8191/".into());
        s.insert("flaresolverr".into(), svc);
    }
    if cfg.seerr {
        let mut svc = Service::new("ghcr.io/seerr-team/seerr:latest")
            .env(&[("TZ", "${TZ}"), ("PORT", "5055")]);
        svc.user = Some(user.clone());
        svc.volumes
            .push("${INSTALL_DIRECTORY}/config/seerr:/app/config".into());
        svc.ports.push(PortSpec::loopback(5055));
        // No curl in the Seerr image (curl healthcheck marked it
        // unhealthy while its API answered 200); official docs use
        // wget against the public settings endpoint.
        svc.healthcheck_cmd = Some(vec![
            "CMD".into(), "wget".into(), "--no-verbose".into(),
            "--tries=1".into(), "--spider".into(),
            "http://127.0.0.1:5055/api/v1/settings/public".into(),
        ]);
        s.insert("seerr".into(), svc);
    }
    if cfg.holyarrs {
        // Own-metadata locked by default; secrets via files provisioned
        // under config/holyarrs/secrets, never env values.
        let mut svc = Service::new("docker.io/holyarrs/holyarrs:latest").env(&[
            ("TZ", "${TZ}"), ("PUID", &puid), ("PGID", &pgid), ("UMASK", "002"),
            ("HOLYARRS_METADATA_MODE", &cfg.holyarrs_metadata_mode),
            ("HOLYARRS_OWNER_NAME", "admin"),
            ("HOLYARRS_OWNER_PASSWORD_FILE", "/config/secrets/owner-password"),
            ("HOLYARRS_API_KEY_FILE", "/config/secrets/api-key"),
            ("HOLYARRS_UPDATES", "off"), ("HOLYARRS_UPDATE_CHECK", "off"),
            ("HOLYARRS_IP_CHECK", "off"),
        ]);
        if cfg.holyarrs_tmdb_token_set {
            svc.environment.insert(
                "FILE__HOLYARRS_TMDB_KEY".into(),
                "/config/secrets/tmdb-token".into(),
            );
        }
        if cfg.holyarrs_allow_fakeip {
            svc.environment
                .insert("HOLYARRS_ALLOW_FAKEIP".into(), "1".into());
        }
        svc.volumes.push("${INSTALL_DIRECTORY}/config/holyarrs:/config".into());
        svc.volumes.push("${MEDIA_DIRECTORY}:/data".into());
        svc.media_mount = true;
        svc.ports.push(PortSpec { host_ip: Some("127.0.0.1".into()), host: cfg.holyarrs_port, container: 6262, udp: false });
        svc.healthcheck_cmd = Some(vec!["CMD".into(), "/holyarrs".into(), "-healthcheck".into()]);
        s.insert("holyarrs".into(), svc);
    }
    if cfg.unarr {
        // Trial ports canonical+10000 so originals keep theirs side-by-side.
        let mut svc = Service::new("ghcr.io/unarr-hq/unarr:latest").env(&[
            ("TZ", "${TZ}"), ("UNARR_PERSONALITIES", "sonarr,radarr,prowlarr,lidarr"),
        ]);
        svc.user = Some(user.clone());
        svc.volumes.push("${INSTALL_DIRECTORY}/config/unarr:/config".into());
        svc.volumes.push("${MEDIA_DIRECTORY}:/data".into());
        svc.media_mount = true;
        for (host, container) in [(18989,8989),(17878,7878),(19696,9696),(18686,8686)] {
            svc.ports.push(PortSpec { host_ip: Some("127.0.0.1".into()), host, container, udp: false });
        }
        svc.healthcheck_cmd = Some(vec!["CMD".into(), "unarrd".into(), "healthcheck".into()]);
        s.insert("unarr".into(), svc);
    }
    if cfg.scryer {
        let mut svc = Service::new("ghcr.io/scryer-media/scryer:latest").env(&[
            ("TZ", "${TZ}"), ("PUID", &puid), ("PGID", &pgid), ("UMASK", "002"),
            ("SCRYER_ADMIN_USERNAME", "admin"),
            ("SCRYER_ADMIN_PASSWORD_FILE", "/config/secrets/admin-password"),
            ("SCRYER_AUTH_ENABLED", "true"), ("SCRYER_BIND", "0.0.0.0:8080"),
            ("SCRYER_MCP_ENABLED", "false"),
        ]);
        svc.volumes.push("${INSTALL_DIRECTORY}/config/scryer:/config".into());
        svc.volumes.push("${MEDIA_DIRECTORY}:/data".into());
        svc.media_mount = true;
        svc.ports.push(PortSpec { host_ip: Some("127.0.0.1".into()), host: cfg.scryer_port, container: 8080, udp: false });
        // No curl in the Scryer image either. wget (busybox) is
        // the in-image tool; bash /dev/tcp is the fallback if a
        // future image drops wget but keeps bash.
        svc.healthcheck_cmd = Some(vec![
            "CMD-SHELL".into(),
            "wget -q -O /dev/null http://127.0.0.1:8080/health 2>/dev/null || bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf \'GET /health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n\' >&3 && head -1 <&3 | grep -q \' 200\''".into(),
        ]);
        s.insert("scryer".into(), svc);
    }
    if cfg.unpackerr {
        let mut svc = Service::new("golift/unpackerr:latest").env(&[
            ("TZ", "${TZ}"),
            ("UN_INTERVAL", "2m"),
            // Webserver unpublished: unauthenticated metrics stay inside.
            ("UN_WEBSERVER_LISTEN_ADDR", "127.0.0.1:5656"),
        ]);
        svc.user = Some(user.clone());
        svc.volumes
            .push("${INSTALL_DIRECTORY}/config/unpackerr:/config".into());
        svc.volumes.push("${MEDIA_DIRECTORY}:/data".into());
        svc.media_mount = true;
        s.insert("unpackerr".into(), svc);
    }
    if cfg.recyclarr {
        let mut svc = Service::new("ghcr.io/recyclarr/recyclarr:9")
            .env(&[("TZ", "${TZ}")]);
        svc.user = Some(user.clone());
        svc.volumes
            .push("${INSTALL_DIRECTORY}/config/recyclarr:/config".into());
        // No ports: nothing listens on recyclarr's old 7982.
        s.insert("recyclarr".into(), svc);
    }
    if cfg.watchtower {
        let mut svc = Service::new("docker.io/nickfedor/watchtower:latest").env(&[
            ("WATCHTOWER_CLEANUP", "true"),
            ("WATCHTOWER_LABEL_ENABLE", "true"),
        ]);
        svc.volumes
            .push("${PODMAN_SOCK}:/var/run/docker.sock".into());
        s.insert("watchtower".into(), svc);
    }
    if cfg.use_vpn {
        let mut gluetun = Service::new("docker.io/qmcgaw/gluetun:latest").env(&[
            ("VPN_SERVICE_PROVIDER", "${VPN_SERVICE}"),
            ("VPN_TYPE", "${VPN_TYPE}"),
            ("OPENVPN_USER", "${VPN_USER:-}"),
            ("OPENVPN_PASSWORD", "${VPN_PASSWORD:-}"),
            ("WIREGUARD_PRIVATE_KEY", "${WIREGUARD_PRIVATE_KEY:-}"),
        ]);
        gluetun.cap_add.push("NET_ADMIN".into());
        gluetun.devices.push("/dev/net/tun:/dev/net/tun".into());
        gluetun
            .volumes
            .push("${INSTALL_DIRECTORY}/config/gluetun:/gluetun".into());
        gluetun.healthcheck_url = Some("http://127.0.0.1:9999/".into());
        s.insert("gluetun".into(), gluetun);

        let mut tenants = vec!["qbittorrent"];
        if cfg.use_prowlarr_vpn {
            tenants.push("prowlarr");
        }
        if cfg.use_sabnzbd_vpn {
            tenants.push("sabnzbd");
        }
        let mut moved: Vec<PortSpec> = Vec::new();
        let mut aliases: Vec<String> = Vec::new();
        for name in tenants {
            if let Some(svc) = s.get_mut(name) {
                // LAN opt-in names the tenant, but its ports publish from
                // gluetun: carry the bind decision on the moved ports, or
                // LAN_SERVICES=<tenant> under VPN silently renders loopback
                // while lan_exposed claims exposure. host_ip is the truth.
                let tenant_lan = cfg.lan_services.contains(name);
                for port in &mut svc.ports {
                    if tenant_lan {
                        port.host_ip = Some("0.0.0.0".into());
                    }
                }
                moved.append(&mut svc.ports);
                svc.network_mode = Some("service:gluetun".into());
                svc.depends_on_healthy.push("gluetun".into());
                // Tenants share gluetun's netns and leave the bridge, so
                // their names would stop resolving for bridge peers.
                // Registering each tenant name as a gluetun network alias
                // makes `qbittorrent:8081` etc. resolve to the right netns.
                aliases.push(name.to_string());
            } else {
                warnings.push(format!(
                    "VPN routing requested for {name} but it is not a local service; ignored"
                ));
            }
        }
        if let Some(g) = s.get_mut("gluetun") {
            g.network_aliases = aliases;
            for p in moved {
                if !g.ports.contains(&p) {
                    g.ports.push(p);
                }
            }
        }
    }
    s
}


/// `.env` secret keys. A custom service may not interpolate any nyams
/// key except TZ/PUID/PGID: compose interpolation reads the project
/// `.env`, so `${SONARR_API_KEY}` would hand that credential to an
/// arbitrary image.
const CUSTOM_SECRET_KEYS: &[&str] = &[
    "NYAMS_ADMIN_PASSWORD",
    "QBITTORRENT_PASSWORD",
    // Legacy alias of QBITTORRENT_PASSWORD: migrated out of `.env`
    // on start/save, but scrubbed here too while a pre-migration
    // `.env` may still carry it.
    "QBITTORRENT_EXTERNAL_PASSWORD",
    "SONARR_API_KEY",
    "RADARR_API_KEY",
    "LIDARR_API_KEY",
    "PROWLARR_API_KEY",
    "BAZARR_API_KEY",
    "SABNZBD_API_KEY",
    "RECYCLARR_API_KEY",
    "SILO_SECRET_KEY",
    "FERROFIN_ADMIN_PASSWORD",
    "VPN_PASSWORD",
    "WIREGUARD_PRIVATE_KEY",
    "EXTERNAL_PROWLARR_API_KEY",
    "SONARR_EXTERNAL_API_KEY",
    "RADARR_EXTERNAL_API_KEY",
    "LIDARR_EXTERNAL_API_KEY",
    "BAZARR_EXTERNAL_API_KEY",
];

/// Interpolation variables a custom service may use in environment
/// values. Volume sources additionally allow the two directory roots.
const CUSTOM_ALLOWED_INTERPOLATION: &[&str] = &["TZ", "PUID", "PGID"];

/// Every `$VAR` / `${VAR...}` reference in `value` with its byte
/// position (`$$` is an escaped literal dollar in compose and is
/// skipped).
fn interpolation_refs_pos(value: &str) -> Vec<(usize, String)> {
    let bytes = value.as_bytes();
    let mut refs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'$') {
            i += 2;
            continue;
        }
        let start = if bytes.get(i + 1) == Some(&b'{') {
            i + 2
        } else {
            i + 1
        };
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end > start {
            refs.push((i, value[start..end].to_string()));
            i = end;
        } else {
            i += 1;
        }
    }
    refs
}

fn interpolation_refs(value: &str) -> Vec<String> {
    interpolation_refs_pos(value)
        .into_iter()
        .map(|(_, var)| var)
        .collect()
}

fn validate_custom_environment(cfg: &Config, custom: &CustomService) -> Result<(), Error> {
    let _ = cfg;
    for (key, value) in &custom.environment {
        // Keys are emitted as raw YAML map keys: an unvalidated key can
        // inject arbitrary compose keys (e.g. `privileged: true`),
        // bypassing the custom-service allowlist. Identifiers only.
        let valid_key = !key.is_empty()
            && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_key {
            return err(format!(
                "custom service {:?}: environment key {key:?} is invalid; keys must \
                 match [A-Za-z_][A-Za-z0-9_]*",
                custom.name
            ));
        }
        if CUSTOM_SECRET_KEYS.contains(&key.as_str()) {
            return err(format!(
                "custom service {:?}: environment {key:?} would inject a nyams \\
                 secret into the container; use a service-specific name/value",
                custom.name
            ));
        }
        for var in interpolation_refs(value) {
            if !CUSTOM_ALLOWED_INTERPOLATION.contains(&var.as_str()) {
                return err(format!(
                    "custom service {:?}: environment {key:?} interpolates ${{{var}}} \\
                     from nyams configuration; only TZ/PUID/PGID may be interpolated \\
                     (secrets never enter custom containers)",
                    custom.name
                ));
            }
        }
    }
    if let Some(var) = interpolation_refs(&custom.image).into_iter().next() {
        return err(format!(
            "custom service {:?}: image interpolates ${{{var}}}; write the image \\
             reference literally",
            custom.name
        ));
    }
    Ok(())
}

/// Path components with empty/`.` dropped (`..` rejected by the caller),
/// so `//config`, `./config` etc. cannot spell past the denylist.
fn volume_components(rest: &str) -> Vec<&str> {
    rest.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect()
}

/// Why an install-relative volume source is denied, if it is: the install
/// root, other services' `config/`/`data/` (own `config/<name>` /
/// `data/<name>` allowed), `backups/`/`tmp_backup/` (archives contain
/// `.env`), `.env*`, and nyams' state/compose files. Mirrors the loader
/// in nyams' `custom_services`; both layers enforce it.
fn install_rest_denied(service: &str, rest: &[&str]) -> Option<String> {
    let Some(first) = rest.first() else {
        return Some("mounts the whole install directory (contains .env secrets)".into());
    };
    match *first {
        "config" | "data" => {
            // A custom service named like a built-in (sonarr with
            // Sonarr disabled/external, so no name collision at
            // render) must not claim that built-in's config/data
            // as its "own" directory.
            const BUILTIN_DIRS: &[&str] = &[
                "jellyfin", "ferrofin", "emby", "plex", "silo", "qbittorrent", "sabnzbd", "sonarr",
                "radarr", "lidarr", "prowlarr", "bazarr", "flaresolverr", "seerr",
                "unpackerr", "recyclarr", "watchtower", "gluetun",
            ];
            if rest.get(1).is_some_and(|d| BUILTIN_DIRS.contains(d)) {
                return Some(format!(
                    "mounts {first}/{} (a built-in service's config/data holds API \
                     keys and databases); secrets never enter custom containers",
                    rest[1]
                ));
            }
            if rest.get(1) != Some(&service) {
                return Some(format!(
                    "mounts {first}/ outside its own {first}/{service} directory \
                     (other services' config/data holds API keys and databases); \
                     secrets never enter custom containers"
                ));
            }
        }
        "backups" | "tmp_backup" => {
            return Some(
                "mounts the backups directory (archives contain .env secrets); \
                 secrets never enter custom containers"
                    .into(),
            );
        }
        "jobs.json" | "qbit-state.json" | "podman-compose.yml" | "custom-services.yml"
        | ".nyams-install" => {
            return Some("mounts a nyams state/config file".into());
        }
        f if f.starts_with(".env") || f.starts_with(".jobs") => {
            return Some(
                "mounts a secrets file (.env*); secrets never enter custom containers"
                    .into(),
            );
        }
        f if f.starts_with("dashboard.log") => {
            return Some("mounts a nyams state/config file".into());
        }
        _ => {}
    }
    None
}

/// Canonical form, resolving symlinks in the nearest existing ancestor
/// when the tail does not exist yet. A dangling symlink ancestor is
/// resolved through its target too: canonicalize fails on it, but a bind
/// mount would follow it (and create the target), so treating it as a
/// plain in-tree name would let `install/mine -> /etc/…` escape.
/// Depth-capped: a symlink loop fails closed, not a hang.
fn canonical_nearest(path: &Path) -> PathBuf {
    fn inner(path: &Path, depth: u32) -> PathBuf {
        if depth > 40 {
            return path.to_path_buf();
        }
        let mut anc = path.to_path_buf();
        let mut suffix: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if let Ok(meta) = std::fs::symlink_metadata(&anc) {
                if meta.file_type().is_symlink() {
                    if let Ok(target) = std::fs::read_link(&anc) {
                        let mut resolved = if target.is_absolute() {
                            target
                        } else {
                            anc.parent()
                                .map(|p| p.join(&target))
                                .unwrap_or(target)
                        };
                        for part in suffix.iter().rev() {
                            resolved.push(part);
                        }
                        return inner(&resolved, depth + 1);
                    }
                }
            }
            if let Ok(canon) = anc.canonicalize() {
                let mut out = canon;
                for part in suffix.iter().rev() {
                    out.push(part);
                }
                return out;
            }
            match anc.file_name() {
                Some(name) => {
                    suffix.push(name.to_os_string());
                    anc.pop();
                }
                None => return path.to_path_buf(),
            }
        }
    }
    inner(path, 0)
}

/// On-disk volume check: the canonicalized source must stay under its
/// canonicalized root, and any source resolving into the install tree
/// must pass the secret-mount denylist on its resolved rest (e.g.
/// `config/<own>` symlinked to `../backups`).
fn check_resolved_volume(
    cfg: &Config,
    custom: &CustomService,
    volume: &str,
    resolved: &Path,
    root: &Path,
    root_name: &str,
) -> Result<(), Error> {
    let reject = |why: String| {
        err(format!(
            "custom service {:?}: volume {volume:?} {why}",
            custom.name
        ))
    };
    if resolved != root && !resolved.starts_with(root) {
        return reject(format!(
            "resolves to {}, outside the {root_name} directory {} \
             (symlink escape); refusing",
            resolved.display(),
            root.display()
        ));
    }
    let install_canon = canonical_nearest(Path::new(&cfg.install_directory));
    // Equal to, or an ancestor of, the install dir (media root
    // above the install, `${MEDIA_DIRECTORY}:/x`): mounting it
    // exposes the whole install tree, .env included.
    if install_canon.starts_with(resolved) {
        return reject(
            "mounts the whole install directory (contains .env secrets)".into(),
        );
    }
    if let Ok(rest) = resolved.strip_prefix(&install_canon) {
        let rest: Vec<&str> = rest
            .components()
            .map(|c| c.as_os_str().to_str().unwrap_or(""))
            .collect();
        if let Some(why) = install_rest_denied(&custom.name, &rest) {
            return reject(why);
        }
    }
    Ok(())
}

/// Custom volumes are an allowlist: a named volume, or a bind under
/// MEDIA_DIRECTORY / INSTALL_DIRECTORY outside the secret areas, never
/// through a symlink out of the tree or back into them. `/:/host`, the
/// podman socket, `/etc`, `$HOME` are rejected by construction.
fn validate_custom_volume(cfg: &Config, custom: &CustomService, volume: &str) -> Result<(), Error> {
    let reject = |why: &str| {
        err(format!(
            "custom service {:?}: volume {volume:?} {why}",
            custom.name
        ))
    };
    // source:target[:mode]; target absolute. Splitting on ':' is safe:
    // no Windows paths/IPv6 in accepted specs, extra ':' hits mode check.
    let mut parts: Vec<&str> = volume.split(':').collect();
    if matches!(
        parts.last(),
        Some(&"ro" | &"rw" | &"z" | &"Z" | &"U" | &"shared" | &"slave" | &"private"
            | &"rshared" | &"rslave" | &"rprivate" | &"nocopy")
    ) {
        parts.pop();
    }
    if parts.len() != 2 {
        return reject("must be source:target[:ro|rw]");
    }
    let (source, target) = (parts[0], parts[1]);
    if !target.starts_with('/') || target.split('/').any(|c| c == "..") {
        return reject("has a non-absolute or escaping container target");
    }
    if source.is_empty() || source.contains('\0') {
        return reject("has an empty/invalid source");
    }
    let lower = source.to_ascii_lowercase();
    if lower.contains("podman.sock") || lower.contains("docker.sock") {
        return reject("mounts the container-runtime socket (host control)");
    }
    // Compose interpolates the WHOLE volume string: only the root at
    // position 0 is legal. A secret in target/suffix would land in the
    // mount path, visible in /proc/mounts and inspect.
    for (pos, var) in interpolation_refs_pos(volume) {
        let root_ok = pos == 0
            && matches!(var.as_str(), "MEDIA_DIRECTORY" | "INSTALL_DIRECTORY")
            && (source.starts_with(&format!("${{{var}}}"))
                || source.starts_with(&format!("${var}")));
        if !root_ok {
            return reject(&format!(
                "interpolates ${{{var}}}; only a ${{MEDIA_DIRECTORY}}/${{INSTALL_DIRECTORY}} \\
                 source root may be interpolated (secrets never enter custom containers)"
            ));
        }
    }
    if !source.contains('/') && !source.contains('$') && !source.starts_with('.') {
        if valid_container_name(source) {
            return Ok(());
        }
        return reject("has an invalid volume name");
    }
    if source.split('/').any(|c| c == "..") {
        return reject("escapes its allowed folder with '..'");
    }
    for (var, is_install) in [("MEDIA_DIRECTORY", false), ("INSTALL_DIRECTORY", true)] {
        for prefix in [format!("${{{var}}}"), format!("${var}")] {
            if source == prefix || source.starts_with(&format!("{prefix}/")) {
                let rest = source[prefix.len()..].trim_start_matches('/');
                if is_install {
                    if let Some(why) =
                        install_rest_denied(&custom.name, &volume_components(rest))
                    {
                        return reject(&why);
                    }
                }
                let root_dir = if is_install {
                    &cfg.install_directory
                } else {
                    &cfg.media_directory
                };
                let root = canonical_nearest(Path::new(root_dir));
                let resolved = canonical_nearest(&Path::new(root_dir).join(rest));
                return check_resolved_volume(
                    cfg,
                    custom,
                    volume,
                    &resolved,
                    &root,
                    if is_install { "install" } else { "media" },
                );
            }
        }
    }
    // Literal absolute path: must live under the media tree, or
    // under (not equal to) the install directory outside its secret
    // areas — lexically and after symlink resolution.
    if source.starts_with('/') {
        let media = cfg.media_directory.trim_end_matches('/');
        let install = cfg.install_directory.trim_end_matches('/');
        let (root_dir, root_name) =
            if source == media || source.starts_with(&format!("{media}/")) {
                (media, "media")
            } else if source == install {
                return reject("mounts the whole install directory (contains .env secrets)");
            } else if let Some(rest) = source.strip_prefix(&format!("{install}/")) {
                if let Some(why) =
                    install_rest_denied(&custom.name, &volume_components(rest))
                {
                    return reject(&why);
                }
                (install, "install")
            } else {
                return reject(
                    "is outside MEDIA_DIRECTORY/INSTALL_DIRECTORY; custom services may \\
                     only mount those trees or named volumes (no /, /etc, $HOME, sockets)",
                );
            };
        let root = canonical_nearest(Path::new(root_dir));
        let resolved = canonical_nearest(Path::new(source));
        return check_resolved_volume(cfg, custom, volume, &resolved, &root, root_name);
    }
    reject("must be a named volume or an absolute/${MEDIA_DIRECTORY}/${INSTALL_DIRECTORY} path")
}


pub fn render(cfg: &Config) -> Result<Rendered, Error> {
    validate_config(cfg)?;
    // Allocate media host ports before building anything: a
    // duplicate persisted port fails here, before any byte exists.
    let media_ports = cfg.allocated_media_server_ports()?;
    let mut warnings = Vec::new();
    let mut services = build_services(cfg, &media_ports, &mut warnings);

    // Custom services validated every render; loopback host_ip required
    // in every port form.
    for custom in &cfg.custom_services {
        if cfg.disabled_custom_services.contains(&custom.name) {
            continue;
        }
        if !valid_container_name(&custom.name) {
            return err(format!("custom service name {:?} is invalid", custom.name));
        }
        if services.contains_key(&custom.name) {
            return err(format!(
                "custom service name {:?} collides with a NYAMS service",
                custom.name
            ));
        }
        if !valid_image_ref(&custom.image) {
            return err(format!(
                "custom service {:?}: invalid image reference {:?}",
                custom.name, custom.image
            ));
        }
        validate_custom_environment(cfg, custom)?;
        for volume in &custom.volumes {
            validate_custom_volume(cfg, custom, volume)?;
        }
        for p in &custom.ports {
            match p.host_ip.as_deref() {
                Some("127.0.0.1") | Some("::1") => {}
                Some(other) => {
                    return err(format!(
                        "custom service {:?}: port {} binds {other:?}; only loopback \
                         (127.0.0.1) publishing is allowed",
                        custom.name, p.host
                    ))
                }
                None => {
                    return err(format!(
                        "custom service {:?}: port {} has no host_ip and would bind \
                         0.0.0.0; set host_ip to 127.0.0.1",
                        custom.name, p.host
                    ))
                }
            }
            if p.host == 0 || p.container == 0 {
                return err(format!("custom service {:?}: port 0 is invalid", custom.name));
            }
        }
        let mut svc = Service::new(&custom.image);
        svc.environment = custom.environment.clone();
        svc.volumes = custom.volumes.clone();
        svc.ports = custom.ports.clone();
        services.insert(custom.name.clone(), svc);
    }

    // Per-service proxy env. Assigned-but-absent warns (applies on
    // re-enable); unknown name errors (typo would silently go direct).
    for (name, url) in &cfg.service_proxies {
        if name == "holyarrs" && services.contains_key(name) {
            warnings.push("proxy for holyarrs ignored: HolyArrs ignores proxy env by design (SSRF guard); set per-source proxy in its UI".into());
        } else if let Some(svc) = services.get_mut(name) {
            for key in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy"] {
                svc.environment.insert(key.into(), url.clone());
            }
            for key in ["NO_PROXY","no_proxy"] {
                svc.environment.insert(key.into(), NO_PROXY.into());
            }
        } else if KNOWN_SERVICES.contains(&name.as_str()) {
            warnings.push(format!("proxy for {name} ignored: service not in generated compose (disabled or external)"));
        } else {
            return err(format!("proxy assignment for unknown service {name:?}"));
        }
    }

    // Image overrides: unknown service = error (typo), known-but-absent
    // = warning. Applied before validation of final port set.
    let overrides = parse_image_overrides(&cfg.image_overrides)?;
    const KNOWN: &[&str] = &[
        "jellyfin", "ferrofin", "emby", "plex", "silo", "qbittorrent", "sabnzbd", "sonarr", "radarr",
        "lidarr", "prowlarr", "bazarr", "flaresolverr", "seerr", "unpackerr", "recyclarr",
        "watchtower", "gluetun",
    ];
    for (name, image) in &overrides {
        if let Some(svc) = services.get_mut(name) {
            svc.image = image.clone();
            if name == "ferrofin" && image != FERROFIN_IMAGE {
                // Any non-:latest Ferrofin override is a pin, and applying
                // it after newer :latest code ran is a downgrade against a
                // one-way-migrated DB. Tags/digests can't be ordered against
                // :latest, so warn on every pin rather than guessing.
                warnings.push(format!(
                    "ferrofin image override {image} replaces {FERROFIN_IMAGE}: \
                     Ferrofin database migrations are one-way, so running an older \
                     Ferrofin against a database a newer one migrated can fail or \
                     corrupt it (downgrade). Only pin/downgrade with the \
                     pre-upgrade database backup from `nyams update` \
                     (backups/ferrofin-pre-update-*) restored, or accept the risk"
                ));
            }
        } else if KNOWN.contains(&name.as_str())
            || cfg.custom_services.iter().any(|c| &c.name == name)
        {
            warnings.push(format!(
                "image override for {name} ignored: service not in generated compose \
                 (disabled or external)"
            ));
        } else {
            return err(format!(
                "image override for unknown service {name:?}; check the service name"
            ));
        }
    }

    // Port collisions incl. dashboard. LAN opt-in changes bind, not port.
    let mut seen: BTreeMap<(u16, bool), String> = BTreeMap::new();
    seen.insert((cfg.dashboard_port, false), "nyams dashboard".into());
    for (name, svc) in &services {
        for p in &svc.ports {
            if let Some(other) = seen.insert((p.host, p.udp), name.clone()) {
                return err(format!(
                    "port collision: {name} and {other} both publish host port {}{}",
                    p.host,
                    if p.udp { "/udp" } else { "" }
                ));
            }
        }
    }
    // Known-but-absent is fine: an explicit LAN list may name a
    // currently-disabled media server (it applies on re-enable).
    // Unknown = typo.
    for name in &cfg.lan_services {
        if !LAN_OPT_IN_SERVICES.contains(&name.as_str())
            && !services.contains_key(name)
            && !cfg.custom_services.iter().any(|c| &c.name == name)
        {
            return err(format!("LAN opt-in for unknown service {name:?}"));
        }
    }

    // External qBit save path: inside media tree = /data identity, no
    // mapping mount; outside = warning, reconcile generates mapping.
    if cfg.qbittorrent == Mode::External {
        if let Some(save) = &cfg.external_qbit_save_path {
            let media = cfg.media_directory.trim_end_matches('/');
            if !(save == media || save.starts_with(&format!("{media}/"))) {
                warnings.push(format!(
                    "external qBittorrent save path {save:?} is outside MEDIA_DIRECTORY \
                     {media:?}: imports will copy instead of hardlink"
                ));
            }
        }
    }

    let mut root = BTreeMap::new();
    let mut svc_map = BTreeMap::new();
    let mut lan_exposed = Vec::new();
    for (name, svc) in &services {
        // LAN opt-in applies only to built-ins that publish ports.
        // Custom services are loopback-only by contract — naming one in
        // LAN_SERVICES must not flip an arbitrary image to 0.0.0.0.
        // Ignored opt-ins warn and stay out of lan_exposed, so desired
        // state never claims exposure that does not exist.
        let is_custom = cfg.custom_services.iter().any(|c| &c.name == name);
        let vpn_tenant = svc.network_mode.as_deref() == Some("service:gluetun");
        let lan_named = cfg.lan_services.contains(name);
        let lan = lan_named
            && !is_custom
            && LAN_OPT_IN_SERVICES.contains(&name.as_str())
            && (!svc.ports.is_empty() || vpn_tenant);
        if lan_named && !lan {
            warnings.push(format!(
                "LAN opt-in for {name} ignored: {}",
                if is_custom {
                    "custom services publish loopback-only"
                } else if name == "gluetun" {
                    "name the VPN tenant service (e.g. qbittorrent) instead"
                } else {
                    "service publishes no ports to expose"
                }
            ));
        }
        if lan {
            lan_exposed.push(name.clone());
        }
        let mut m = BTreeMap::new();
        // Default project keeps bare names (existing installs);
        // suffixed projects prefix so a second install's containers
        // cannot collide with the first install's.
        let container_name = if cfg.project_name == "nyams" {
            name.clone()
        } else {
            format!("{}-{name}", cfg.project_name)
        };
        m.insert("container_name".into(), Yaml::from(container_name.as_str()));
        m.insert("image".into(), Yaml::from(svc.image.as_str()));
        // install-id always; watchtower label scoped (never gluetun,
        // watchtower itself, or custom services).
        let mut labels = BTreeMap::new();
        labels.insert("nyams.install-id".into(), Yaml::from(cfg.install_id.as_str()));
        if cfg.watchtower && !matches!(name.as_str(), "watchtower" | "gluetun") && !is_custom {
            labels.insert(
                "com.centurylinklabs.watchtower.enable".into(),
                Yaml::from("true"),
            );
        }
        m.insert("labels".into(), Yaml::Map(labels));
        if !svc.environment.is_empty() {
            let env: BTreeMap<String, Yaml> = svc
                .environment
                .iter()
                .map(|(k, v)| (k.clone(), Yaml::from(v.as_str())))
                .collect();
            m.insert("environment".into(), Yaml::Map(env));
        }
        if !svc.volumes.is_empty() {
            let mut vols = svc.volumes.clone();
            vols.sort();
            vols.dedup();
            m.insert(
                "volumes".into(),
                Yaml::List(vols.into_iter().map(Yaml::from).collect()),
            );
        }
        if !svc.ports.is_empty() {
            let mut ports: Vec<String> = svc.ports.iter().map(|p| p.render(lan)).collect();
            ports.sort();
            m.insert(
                "ports".into(),
                Yaml::List(ports.into_iter().map(Yaml::from).collect()),
            );
        }
        if svc.healthcheck_cmd.is_some() || svc.healthcheck_url.is_some() {
            let mut hc = BTreeMap::new();
            let test: Vec<Yaml> = match &svc.healthcheck_cmd {
                Some(cmd) => cmd.iter().map(|c| Yaml::from(c.as_str())).collect(),
                None => vec![
                    Yaml::from("CMD"),
                    Yaml::from("curl"),
                    Yaml::from("-fsS"),
                    Yaml::from("--max-time"),
                    Yaml::from("5"),
                    Yaml::from(svc.healthcheck_url.as_deref().unwrap_or_default()),
                ],
            };
            hc.insert("test".into(), Yaml::List(test));
            hc.insert("interval".into(), Yaml::from("30s"));
            hc.insert("timeout".into(), Yaml::from("6s"));
            hc.insert("retries".into(), Yaml::Int(3));
            hc.insert("start_period".into(), Yaml::from("60s"));
            m.insert("healthcheck".into(), Yaml::Map(hc));
        }
        if !svc.depends_on_healthy.is_empty() {
            let deps: BTreeMap<String, Yaml> = svc
                .depends_on_healthy
                .iter()
                .map(|d| {
                    let mut cond = BTreeMap::new();
                    cond.insert("condition".into(), Yaml::from("service_healthy"));
                    (d.clone(), Yaml::Map(cond))
                })
                .collect();
            m.insert("depends_on".into(), Yaml::Map(deps));
        }
        if let Some(nm) = &svc.network_mode {
            m.insert("network_mode".into(), Yaml::from(nm.as_str()));
        } else if svc.network_aliases.is_empty() {
            m.insert(
                "networks".into(),
                Yaml::List(vec![Yaml::from("nyams")]),
            );
        } else {
            let mut net = BTreeMap::new();
            net.insert(
                "aliases".into(),
                Yaml::List(
                    svc.network_aliases
                        .iter()
                        .map(|a| Yaml::from(a.as_str()))
                        .collect(),
                ),
            );
            let mut nets = BTreeMap::new();
            nets.insert("nyams".into(), Yaml::Map(net));
            m.insert("networks".into(), Yaml::Map(nets));
        }
        if !svc.cap_add.is_empty() {
            m.insert(
                "cap_add".into(),
                Yaml::List(svc.cap_add.iter().map(|c| Yaml::from(c.as_str())).collect()),
            );
        }
        if !svc.devices.is_empty() {
            m.insert(
                "devices".into(),
                Yaml::List(svc.devices.iter().map(|c| Yaml::from(c.as_str())).collect()),
            );
        }
        if !svc.group_add.is_empty() {
            m.insert(
                "group_add".into(),
                Yaml::List(svc.group_add.iter().map(|c| Yaml::from(c.as_str())).collect()),
            );
        }
        if let Some(user) = &svc.user {
            m.insert("user".into(), Yaml::from(user.as_str()));
        }
        m.insert("restart".into(), Yaml::from("unless-stopped"));
        // Every service, custom ones included: databases (Jellyfin,
        // Sonarr/Radarr/Lidarr/Prowlarr) need longer than the 10s
        // default to shut down cleanly before SIGKILL.
        m.insert("stop_grace_period".into(), Yaml::from("30s"));
        svc_map.insert(name.clone(), Yaml::Map(m));
    }
    root.insert("services".into(), Yaml::Map(svc_map));
    let mut networks = BTreeMap::new();
    let mut nyams_net = BTreeMap::new();
    nyams_net.insert("name".into(), Yaml::from(cfg.project_name.as_str()));
    networks.insert("nyams".into(), Yaml::Map(nyams_net));
    root.insert("networks".into(), Yaml::Map(networks));

    let (tv_root, movies_root, music_root, torrent_save_root) = cfg.layout.paths();
    let mut categories = BTreeMap::new();
    for cat in ["tv", "movies", "music", "books"] {
        categories.insert(cat.into(), format!("{torrent_save_root}/{cat}"));
    }
    Ok(Rendered {
        compose_yaml: yaml::render(&Yaml::Map(root)),
        warnings,
        desired: DesiredState {
            tv_root,
            movies_root,
            music_root,
            torrent_save_root,
            categories,
            services: services.keys().cloned().collect(),
            lan_exposed,
            media_servers: cfg
                .enabled_media_servers()
                .iter()
                .filter_map(|s| s.name().map(str::to_string))
                .collect(),
            primary_media_server: cfg
                .effective_primary_media_server()
                .and_then(|s| s.name().map(str::to_string)),
            media_server_ports: media_ports
                .iter()
                .filter_map(|(s, port)| s.name().map(|n| (n.to_string(), *port)))
                .collect(),
        },
    })
}
