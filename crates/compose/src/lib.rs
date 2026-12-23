//! Nyams compose generation (Rust rewrite, squad B).
//!
//! Pure function: `render(&Config) -> Result<Rendered, Error>`.
//! No podman, no clock, no process-env reads — every host fact
//! (paths, uid, rootless) arrives in `Config`, so golden tests catch
//! host leakage. The one fs touch is custom-service volume
//! validation canonicalizing existing bind sources, so a symlink
//! inside the media/install tree cannot smuggle a secret mount past
//! the lexical allowlist (S1-6). Validation runs before any byte is
//! produced; on error the caller writes nothing.
//!
//! Fixes vs the Python template+dict-mutation base (design:
//! nyams-rust-compose-trash-design.md):
//! - explicit `networks.nyams`, service-name DNS; no pasta extra_hosts,
//!   no Seerr `network_mode: host` exemption (bridge + loopback default)
//! - identical `${MEDIA_DIRECTORY}:/data` in every media container
//!   (Silo was `/mnt/media`, external qBit added `/external-downloads`)
//! - qBit torrent port 6881 tcp+udp published (was missing: no peers)
//! - recyclarr 7982 dead port removed; unpackerr webserver unpublished
//! - healthcheck on every service; gluetun health-gated depends_on
//! - custom-service ports require loopback host_ip in every form
//!   (dict-without-host_ip / bare string bound 0.0.0.0 in Python)
//! - port collisions validated incl. dashboard port, before write
//! - labels: `nyams.install-id` everywhere (destroy/remove safety),
//!   watchtower label scoped, never gluetun/watchtower/custom
//! - `stop_grace_period: 30s` on every service: Jellyfin/Arr flush
//!   databases on SIGTERM and the 10s compose default SIGKILLs them
//!   mid-write

pub mod yaml;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use yaml::Yaml;

// ---------------------------------------------------------------- types

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Local,
    External,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaService {
    Jellyfin,
    Emby,
    Plex,
    Silo,
    None,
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
    /// Container paths: (tv root, movies root, music root, torrent save root)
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
    /// Compose project name. `nyams` for the default install (bare
    /// container names, network `nyams` — no migration); a suffixed
    /// `nyams-<hash>` for other installs, which also prefixes
    /// container names and renames the network so installs cannot
    /// collide. Derived by nyams-podman, never user input.
    pub project_name: String,
    pub puid: u32,
    pub pgid: u32,
    pub tz: String,
    /// Rootless podman: PUID/PGID rewritten to 0 all-or-none.
    pub rootless: bool,
    pub media_service: MediaService,
    pub sonarr: Mode,
    pub radarr: Mode,
    pub lidarr: Mode,
    pub bazarr: Mode,
    pub prowlarr: Mode,
    pub qbittorrent: Mode,
    pub sabnzbd: Mode,
    pub flaresolverr: Mode,
    pub seerr: bool,
    pub unpackerr: bool,
    pub recyclarr: bool,
    pub watchtower: bool,
    pub use_vpn: bool,
    pub use_prowlarr_vpn: bool,
    pub use_sabnzbd_vpn: bool,
    pub vpn_has_credentials: bool,
    pub layout: Layout,
    /// Services explicitly opted into LAN publishing (0.0.0.0).
    pub lan_services: BTreeSet<String>,
    pub dashboard_port: u16,
    /// Raw `NYAMS_IMAGE_OVERRIDES` value; parsed+validated here.
    pub image_overrides: String,
    pub custom_services: Vec<CustomService>,
    pub disabled_custom_services: BTreeSet<String>,
    /// External qBit save path on host, if external mode.
    pub external_qbit_save_path: Option<String>,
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
            sonarr: Mode::Local,
            radarr: Mode::Local,
            lidarr: Mode::Local,
            bazarr: Mode::Local,
            prowlarr: Mode::Local,
            qbittorrent: Mode::Local,
            sabnzbd: Mode::Disabled,
            flaresolverr: Mode::Local,
            seerr: false,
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
        }
    }
}

/// Shared with API reconcile: one desired state, no second derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredState {
    pub tv_root: String,
    pub movies_root: String,
    pub music_root: String,
    pub torrent_save_root: String,
    /// qBit/SAB category -> save path.
    pub categories: BTreeMap<String, String>,
    pub services: Vec<String>,
    pub lan_exposed: Vec<String>,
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

// ------------------------------------------------------------ validation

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
    // Split tag: colon after last '/'.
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
    // Repo: host[:port]/path... at least one '/', lowercase components.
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

// --------------------------------------------------------------- catalog

struct Service {
    image: String,
    environment: BTreeMap<String, String>,
    volumes: Vec<String>,
    ports: Vec<PortSpec>,
    healthcheck_url: Option<String>,
    depends_on_healthy: Vec<String>,
    network_mode: Option<String>,
    /// Extra DNS names on the nyams bridge (gluetun carries its netns
    /// tenants' names so service DNS keeps working under VPN).
    network_aliases: Vec<String>,
    cap_add: Vec<String>,
    devices: Vec<String>,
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
            depends_on_healthy: Vec::new(),
            network_mode: None,
            network_aliases: Vec::new(),
            cap_add: Vec::new(),
            devices: Vec::new(),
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
    fn linuxserver(mut self, cfg: &Config, name: &str, port: u16, health_path: &str) -> Self {
        let (puid, pgid) = ids(cfg);
        self.environment.insert("PUID".into(), puid);
        self.environment.insert("PGID".into(), pgid);
        self.environment.insert("TZ".into(), "${TZ}".into());
        self.volumes.push("/etc/localtime:/etc/localtime:ro".into());
        self.volumes.push("${MEDIA_DIRECTORY}:/data".into());
        self.media_mount = true;
        self.volumes
            .push(format!("${{INSTALL_DIRECTORY}}/config/{name}:/config"));
        self.ports.push(PortSpec::loopback(port));
        self.healthcheck_url = Some(format!("http://127.0.0.1:{port}{health_path}"));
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

// NYAMS_ADMIN_PASSWORD is the dashboard credential and is deliberately
// never injected into any container's environment: a compromised media
// container / `podman inspect` must not yield control of the whole stack.
// First-run provisioning (nyams crate `provision`) pre-seeds each local
// service's own config file (Servarr config.xml ApiKey, qBittorrent.conf
// PBKDF2 hash of the distinct QBITTORRENT_PASSWORD) before first start,
// so no init scripts are mounted and no service needs the dashboard
// password. API keys are likewise never injected into any
// container's environment — not even a service's own, and never
// another service's (Prowlarr/Bazarr used to receive the Arr keys):
// provisioning seeds each key into that service's own config file
// (Servarr config.xml, Bazarr config.yaml incl. its Sonarr/Radarr
// wiring) and reconcile registers Prowlarr applications over the
// API, so no container reads a key from its environment. An env
// copy would only widen exposure (`podman inspect`, a compromised
// container, child-process env) for zero function. Secrets that
// stay in env are the ones the image itself consumes (Silo
// SECRET_KEY, gluetun VPN credentials).

fn build_services(cfg: &Config, warnings: &mut Vec<String>) -> BTreeMap<String, Service> {
    let mut s: BTreeMap<String, Service> = BTreeMap::new();
    let (puid, pgid) = ids(cfg);
    let user = format!("{puid}:{pgid}");

    // Media server: exactly one (XOR by construction of the enum).
    match cfg.media_service {
        MediaService::Jellyfin => {
            let svc = Service::new("lscr.io/linuxserver/jellyfin:latest")
                .env(&[("VERSION", "docker")])
                .linuxserver(cfg, "jellyfin", 8096, "/health");
            s.insert("jellyfin".into(), svc);
        }
        MediaService::Emby => {
            let svc = Service::new("lscr.io/linuxserver/emby:latest")
                .env(&[("VERSION", "docker")])
                .linuxserver(cfg, "emby", 8096, "/");
            s.insert("emby".into(), svc);
        }
        MediaService::Plex => {
            let mut svc = Service::new("lscr.io/linuxserver/plex:latest")
                .env(&[("VERSION", "docker")])
                .linuxserver(cfg, "plex", 32400, "/identity");
            svc.volumes
                .push("${INSTALL_DIRECTORY}/transcode/plex:/transcode".into());
            s.insert("plex".into(), svc);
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
            // Was /mnt/media:ro — broke /data identity. Now identical.
            svc.volumes.push("${MEDIA_DIRECTORY}:/data".into());
            svc.media_mount = true;
            svc.ports.push(PortSpec {
                host_ip: Some("127.0.0.1".into()),
                host: 8090,
                container: 8080,
                udp: false,
            });
            svc.healthcheck_url = Some("http://127.0.0.1:8080/".into());
            s.insert("silo".into(), svc);
        }
        MediaService::None => {}
    }

    if cfg.qbittorrent == Mode::Local {
        let mut svc = Service::new("lscr.io/linuxserver/qbittorrent:latest")
            .env(&[("WEBUI_PORT", "8081")])
            .linuxserver(cfg, "qbittorrent", 8081, "/");
        // Torrent peer port: LAN-facing by necessity, doctor notes it.
        // Python never published it — no incoming peers.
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
        // Bridge network + service DNS. Python's pasta:--map-host-loopback
        // hack and stale extra_hosts are deleted.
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
        // Python silently deleted flaresolverr when prowlarr was external.
        // Kept: enabled means enabled; reconcile decides who uses it.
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
        // Bridge + loopback; host-net exemption deleted. LAN via opt-in.
        let mut svc = Service::new("ghcr.io/seerr-team/seerr:latest")
            .env(&[("TZ", "${TZ}"), ("PORT", "5055")]);
        svc.user = Some(user.clone());
        svc.volumes
            .push("${INSTALL_DIRECTORY}/config/seerr:/app/config".into());
        svc.ports.push(PortSpec::loopback(5055));
        svc.healthcheck_url = Some("http://127.0.0.1:5055/".into());
        s.insert("seerr".into(), svc);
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
        // No ports: 7982 was dead (nothing listens there).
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

        // Move published ports of netns tenants onto gluetun, health-gate.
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
                moved.append(&mut svc.ports);
                svc.network_mode = Some("service:gluetun".into());
                svc.depends_on_healthy.push("gluetun".into());
                // Tenants leave the bridge (they share gluetun's
                // netns), so their service names would stop resolving
                // for bridge peers (Sonarr -> qbittorrent/prowlarr).
                // Gluetun IS on the bridge and the tenants listen in
                // its netns, so registering each tenant name as a
                // gluetun network alias makes `qbittorrent:8081` /
                // `prowlarr:9696` resolve to the right netns:port.
                // Tenants resolving bridge peers (prowlarr -> sonarr)
                // use the bridge DNS server in gluetun's netns.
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


/// `.env` keys whose values are secrets. A custom service may not
/// interpolate any of them (or any other nyams key except the harmless
/// TZ/PUID/PGID) into its environment, image, or volumes: compose
/// interpolation reads the project `.env`, so `${SONARR_API_KEY}` in a
/// custom service would hand that credential to an arbitrary image.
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
    "VPN_PASSWORD",
    "WIREGUARD_PRIVATE_KEY",
    "EXTERNAL_PROWLARR_API_KEY",
    "SONARR_EXTERNAL_API_KEY",
    "RADARR_EXTERNAL_API_KEY",
    "LIDARR_EXTERNAL_API_KEY",
    "BAZARR_EXTERNAL_API_KEY",
];

/// Interpolation variables a custom service may use in environment
/// values (mirrors the Python allowlist). Volume sources additionally
/// allow the two directory roots, handled in `validate_custom_volume`.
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

/// Path components of an install-/media-relative rest with empty
/// and `.` dropped (`..` is rejected by the caller before this is
/// trusted), so `//config`, `./config` and `config/./sonarr` cannot
/// spell their way past the secret-mount denylist.
fn volume_components(rest: &str) -> Vec<&str> {
    rest.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect()
}

/// Why an install-relative volume source is denied, if it is: the
/// install root and everything secret-bearing in it — other
/// services' `config/`/`data/` (Arr API keys, databases; a service
/// may mount only its own `config/<name>` / `data/<name>`),
/// `backups/`/`tmp_backup/` (archives contain `.env`), `.env*`
/// (incl. `.env.pre-rust`), and nyams' own state/compose files.
/// Mirrors `check_install_rest` in nyams' `custom_services` loader;
/// both layers enforce it so direct `render` callers are covered.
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
                "jellyfin", "emby", "plex", "silo", "qbittorrent", "sabnzbd", "sonarr",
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

/// Canonical form of `path`, resolving symlinks in the nearest
/// existing ancestor when the tail does not exist yet (a volume
/// source dir is often created by the container on first start).
/// A dangling symlink ancestor is resolved through its target too:
/// canonicalize fails on it, but a bind mount would still follow it
/// (and create the target), so treating it as a plain in-tree name
/// would let `install/mine -> /etc/…` escape. Depth-capped so a
/// symlink loop fails closed as an out-of-root path, not a hang.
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

/// On-disk half of volume validation: the canonicalized source
/// must stay under its canonicalized root (symlink escape), and
/// wherever it came from — media root inside/above the install,
/// literal path, own-name symlink — a source resolving into the
/// install tree must pass the secret-mount denylist on its
/// resolved rest (e.g. `config/<own>` symlinked to `../backups`).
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

/// Custom-service volumes are an allowlist, not a denylist: a named
/// volume, or a bind under MEDIA_DIRECTORY / INSTALL_DIRECTORY —
/// never the install root, its `.env*`, `backups/`, or another
/// service's `config/`/`data/` (see `install_rest_denied`), and
/// never through a symlink out of the tree or back into those
/// secret areas (see `check_resolved_volume`). `/:/host`, the
/// podman/docker socket, `/etc`, `$HOME`, … are rejected by
/// construction because they are under neither root.
fn validate_custom_volume(cfg: &Config, custom: &CustomService, volume: &str) -> Result<(), Error> {
    let reject = |why: &str| {
        err(format!(
            "custom service {:?}: volume {volume:?} {why}",
            custom.name
        ))
    };
    // source:target[:mode]; target must be absolute. Splitting on ':'
    // is safe here because Windows paths / IPv6 do not occur in volume
    // specs we accept, and any extra ':' lands in the mode check.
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
    // Compose interpolates the WHOLE volume string: the only legal
    // reference is the media/install root at position 0. A secret in
    // the target (`mine-data:/${SONARR_API_KEY}`) or suffix would
    // land in the mount path, visible in /proc/mounts and inspect.
    // Checked before the named-volume return for exactly that case.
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
    // Named volume: no path separators, no interpolation.
    if !source.contains('/') && !source.contains('$') && !source.starts_with('.') {
        if valid_container_name(source) {
            return Ok(());
        }
        return reject("has an invalid volume name");
    }
    if source.split('/').any(|c| c == "..") {
        return reject("escapes its allowed folder with '..'");
    }
    // ${MEDIA_DIRECTORY}/... and ${INSTALL_DIRECTORY}/... forms.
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

// ---------------------------------------------------------------- render

pub fn render(cfg: &Config) -> Result<Rendered, Error> {
    validate_config(cfg)?;
    let mut warnings = Vec::new();
    let mut services = build_services(cfg, &mut warnings);

    // Custom services: validated every render, loopback host_ip required
    // in every port form (the Python 0.0.0.0 bypass).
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

    // Image overrides: unknown service = error (typo), known-but-absent
    // = warning. Applied before validation of final port set.
    let overrides = parse_image_overrides(&cfg.image_overrides)?;
    const KNOWN: &[&str] = &[
        "jellyfin", "emby", "plex", "silo", "qbittorrent", "sabnzbd", "sonarr", "radarr",
        "lidarr", "prowlarr", "bazarr", "flaresolverr", "seerr", "unpackerr", "recyclarr",
        "watchtower", "gluetun",
    ];
    for (name, image) in &overrides {
        if let Some(svc) = services.get_mut(name) {
            svc.image = image.clone();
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
    for name in &cfg.lan_services {
        if !services.contains_key(name) {
            return err(format!("LAN opt-in for unknown/absent service {name:?}"));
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

    // ---- emit
    let mut root = BTreeMap::new();
    let mut svc_map = BTreeMap::new();
    let mut lan_exposed = Vec::new();
    for (name, svc) in &services {
        let lan = cfg.lan_services.contains(name);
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
        // Labels: install-id always; watchtower scoped (never gluetun,
        // watchtower itself, or custom services).
        let mut labels = BTreeMap::new();
        labels.insert("nyams.install-id".into(), Yaml::from(cfg.install_id.as_str()));
        let is_custom = cfg.custom_services.iter().any(|c| &c.name == name);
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
        if let Some(url) = &svc.healthcheck_url {
            let mut hc = BTreeMap::new();
            hc.insert(
                "test".into(),
                Yaml::List(vec![
                    Yaml::from("CMD"),
                    Yaml::from("curl"),
                    Yaml::from("-fsS"),
                    Yaml::from("--max-time"),
                    Yaml::from("5"),
                    Yaml::from(url.as_str()),
                ]),
            );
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
        },
    })
}
