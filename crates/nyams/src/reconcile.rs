//! Auto-reconcile: Arr download clients / remote path mappings / root
//! folders and Prowlarr applications, applied on start/save so the user
//! never edits Sonarr/Radarr/Lidarr/Prowlarr by hand.
//!
//! Rules carried over from the Python version and the arr crate:
//! - Local and external Arr/Prowlarr alike; external is not
//!   "configure manually" anymore.
//! - qBittorrent host is resolved from the Arr container's network mode
//!   (`podman.is_host_network`): host-net -> 127.0.0.1, bridge ->
//!   host.containers.internal, other machine -> as entered. "This
//!   machine" includes the host's own LAN IP, and login verification
//!   for such an external qBit goes via 127.0.0.1.
//! - A persisted Servarr proxy that is dead in a local container
//!   (loopback proxy host on bridge) is repaired in host config
//!   before any outbound-testing write; non-loopback user proxies are
//!   preserved, local addresses bypass the proxy.
//! - Root folders follow the detected media tree (Series/Movies ->
//!   /data/Series, /data/Movies; else TRaSH /data/media/*), missing
//!   dirs are created under the mount, media is never moved. Mapping
//!   localPaths/root folders are translated between host paths under
//!   MEDIA_DIRECTORY and container /data paths per endpoint.
//! - Prowlarr application writes retry connection-refused validation
//!   failures with backoff for up to 60s (Arr still coming up).
//! - Local qBittorrent credentials are `admin` / QBITTORRENT_PASSWORD
//!   (generated distinct from the dashboard password and pre-seeded
//!   into qBittorrent.conf by `crate::provision`; port 8081). The
//!   dashboard password is never reused as a service credential, and
//!   no default password is ever invented.
//! - qBittorrent login is verified exactly once per `reconcile_all`,
//!   never per app and never retried: repeated failed logins get the IP
//!   banned. A ban / failed login is reported and blocks download-client
//!   writes (saving a client makes Servarr test the login again), while
//!   mappings, root folders and Prowlarr still reconcile.
//! - Every failure is reported with its real HTTP status and body via
//!   `ApiError`'s Display; there is no generic error label.
//! - Nothing here panics: each app runs in its own scoped thread and a
//!   panic or error in one app becomes that app's report line.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use nyams_arr::{
    build_create_application, build_create_client, healed_external_qbit_url,
    is_private_or_local_ip, is_this_machine, own_interface_ips, plan_application,
    plan_download_client_with_hosts, plan_host_proxy_fix,
    plan_remote_path_mapping_with_hosts, retry_connection_refused,
    translate_container_path_to_host, translate_host_path_to_container, Action, ApiError,
    ArrClient, ArrKind, DesiredApplication, DesiredClient, DesiredMapping, HostProxyPlan,
    QbitClient, Secret, Transport, UreqTransport,
};
use nyams_compose::DesiredState;
use nyams_config::Mode;

use crate::stack::detect_layout;
#[cfg(test)]
use crate::stack::detect_layout_from_names;
use crate::App;

/// Short readiness wait: long enough for a just-started container to
/// answer, short enough that `start` does not hang on a dead app.
/// Auth errors abort immediately inside `wait_ready`.
const WAIT_READY: Duration = Duration::from_secs(10);
/// Local qBittorrent WebUI port (WEBUI_PORT in the compose template).
const LOCAL_QBIT_PORT: u16 = 8081;
const LOCAL_QBIT_USER: &str = "admin";

fn transport() -> Arc<dyn Transport> {
    Arc::new(UreqTransport::new())
}

// ---------------------------------------------------------------- endpoints

struct Endpoint {
    kind: ArrKind,
    /// Container/service name, e.g. "sonarr".
    service: &'static str,
    local: bool,
    base: String,
    api_key: String,
}

impl Endpoint {
    fn client(&self, t: &Arc<dyn Transport>) -> ArrClient {
        ArrClient::new(t.clone(), &self.base, Secret::new(self.api_key.clone()), self.kind)
    }
}

/// (kind, service, enabled, mode, external_url, external_key, local_key,
/// local key env name, external url env name, external key env name)
#[allow(clippy::type_complexity)]
fn arr_specs(app: &App) -> Vec<(ArrKind, &'static str, bool, Mode, &str, &str, &str, &'static str, &'static str, &'static str)> {
    let c = &app.cfg;
    vec![
        (ArrKind::Sonarr, "sonarr", c.sonarr_enabled, c.sonarr_mode,
         &c.sonarr_external_url, &c.sonarr_external_api_key, &c.sonarr_api_key,
         "SONARR_API_KEY", "SONARR_EXTERNAL_URL", "SONARR_EXTERNAL_API_KEY"),
        (ArrKind::Radarr, "radarr", c.radarr_enabled, c.radarr_mode,
         &c.radarr_external_url, &c.radarr_external_api_key, &c.radarr_api_key,
         "RADARR_API_KEY", "RADARR_EXTERNAL_URL", "RADARR_EXTERNAL_API_KEY"),
        (ArrKind::Lidarr, "lidarr", c.lidarr_enabled, c.lidarr_mode,
         &c.lidarr_external_url, &c.lidarr_external_api_key, &c.lidarr_api_key,
         "LIDARR_API_KEY", "LIDARR_EXTERNAL_URL", "LIDARR_EXTERNAL_API_KEY"),
    ]
}

/// Enabled Arr endpoint, or the exact reason it cannot be reconciled.
fn arr_endpoint(
    kind: ArrKind,
    service: &'static str,
    mode: Mode,
    external_url: &str,
    external_key: &str,
    local_key: &str,
    local_key_name: &str,
    external_url_name: &str,
    external_key_name: &str,
) -> Result<Endpoint, String> {
    match mode {
        Mode::Local => {
            if local_key.trim().is_empty() {
                return Err(format!(
                    "{local_key_name} is not set; cannot talk to local {}",
                    kind.name()
                ));
            }
            Ok(Endpoint {
                kind,
                service,
                local: true,
                base: format!("http://127.0.0.1:{}", kind.default_port()),
                api_key: local_key.to_string(),
            })
        }
        Mode::External => {
            if external_url.trim().is_empty() {
                return Err(format!(
                    "{external_url_name} is not set; cannot talk to external {}",
                    kind.name()
                ));
            }
            if external_key.trim().is_empty() {
                return Err(format!(
                    "{external_key_name} is not set; cannot talk to external {}",
                    kind.name()
                ));
            }
            Ok(Endpoint {
                kind,
                service,
                local: false,
                base: external_url.trim().trim_end_matches('/').to_string(),
                api_key: external_key.to_string(),
            })
        }
    }
}

fn prowlarr_endpoint(app: &App) -> Result<Endpoint, String> {
    let c = &app.cfg;
    if !c.prowlarr_enabled {
        return Err("Prowlarr is disabled (PROWLARR_ENABLED=false)".to_string());
    }
    arr_endpoint(
        ArrKind::Prowlarr,
        "prowlarr",
        c.prowlarr_mode,
        &c.external_prowlarr_url,
        &c.external_prowlarr_api_key,
        &c.prowlarr_api_key,
        "PROWLARR_API_KEY",
        "EXTERNAL_PROWLARR_URL",
        "EXTERNAL_PROWLARR_API_KEY",
    )
}

// ---------------------------------------------------------------- desired state

/// Create missing layout directories under MEDIA_DIRECTORY (the /data
/// mount) so root folders / torrent categories exist before the Arr
/// apps validate them. Only ever creates directories inside the
/// mount, never moves or deletes anything, and only when a local
/// container will actually use them. Returns a report line when
/// something was created or failed.
fn ensure_layout_dirs(app: &App, desired: &DesiredState) -> Option<String> {
    let c = &app.cfg;
    let any_local = (c.sonarr_enabled && c.sonarr_mode == Mode::Local)
        || (c.radarr_enabled && c.radarr_mode == Mode::Local)
        || (c.lidarr_enabled && c.lidarr_mode == Mode::Local)
        || (c.prowlarr_enabled && c.prowlarr_mode == Mode::Local)
        || (c.qbittorrent_enabled && c.qbittorrent_mode == Mode::Local);
    if !any_local || !c.media_directory.is_dir() {
        return None;
    }
    let mut created: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let roots = [
        &desired.tv_root,
        &desired.movies_root,
        &desired.music_root,
        &desired.torrent_save_root,
    ];
    for root in roots {
        let Some(rel) = root.strip_prefix("/data/") else {
            continue;
        };
        if rel.is_empty()
            || std::path::Path::new(rel)
                .components()
                .any(|comp| !matches!(comp, std::path::Component::Normal(_)))
        {
            continue;
        }
        let host_path = c.media_directory.join(rel);
        if host_path.is_dir() {
            continue;
        }
        match std::fs::create_dir_all(&host_path) {
            Ok(()) => created.push(root.clone()),
            Err(e) => failed.push(format!("{root}: {e}")),
        }
    }
    if created.is_empty() && failed.is_empty() {
        None
    } else {
        let mut line = String::new();
        if !created.is_empty() {
            line.push_str(&format!(
                "Layout: created missing directories {}",
                created.join(", ")
            ));
        }
        if !failed.is_empty() {
            if !line.is_empty() {
                line.push_str("; ");
            }
            line.push_str(&format!(
                "Layout: could not create {}",
                failed.join(", ")
            ));
        }
        Some(line)
    }
}

/// Root folders/categories come from compose's DesiredState (one
/// derivation, shared with the generated compose file), with the
/// layout detected from the user's existing media tree. If rendering
/// fails for an unrelated reason (bad PUID, port collision, ...), fall
/// back to the detected layout's paths and say so, instead of
/// skipping root folders.
fn desired_state(app: &App) -> (DesiredState, Option<String>) {
    // One shared config->compose mapping (stack::compose_config):
    // detected layout, LAN opt-ins, custom services and VPN rules
    // are identical to the generated compose file by construction.
    // If mapping/rendering fails for an unrelated reason (bad PUID,
    // port collision, invalid custom-services.yml, ...), fall back
    // to the detected layout's paths and say so, instead of
    // skipping root folders.
    let rendered = crate::stack::compose_config(app)
        .and_then(|c| nyams_compose::render(&c).map_err(|e| e.to_string()));
    match rendered {
        Ok(rendered) => (rendered.desired, None),
        Err(e) => {
            let layout = detect_layout(&app.cfg.media_directory);
            let (tv_root, movies_root, music_root, torrent_save_root) = layout.paths();
            let mut categories = std::collections::BTreeMap::new();
            for cat in ["tv", "movies", "music", "books"] {
                categories.insert(cat.to_string(), format!("{torrent_save_root}/{cat}"));
            }
            (
                DesiredState {
                    tv_root,
                    movies_root,
                    music_root,
                    torrent_save_root,
                    categories,
                    services: Vec::new(),
                    lan_exposed: Vec::new(),
                },
                Some(format!(
                    "compose render failed ({e}); using detected layout paths for root folders"
                )),
            )
        }
    }
}

fn root_for(kind: ArrKind, desired: &DesiredState) -> &str {
    match kind {
        ArrKind::Sonarr => &desired.tv_root,
        ArrKind::Radarr => &desired.movies_root,
        ArrKind::Lidarr => &desired.music_root,
        ArrKind::Prowlarr => &desired.torrent_save_root,
    }
}

// ---------------------------------------------------------------- qBittorrent

struct ParsedUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    /// Path without surrounding slashes (qBit urlBase / Arr urlBase).
    url_base: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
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
        // [::1]:8080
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

/// What reconcile wants from qBittorrent, before per-Arr host resolution.
struct QbitTarget {
    /// Host as entered (127.0.0.1 for local qBit).
    entered_host: String,
    port: u16,
    use_ssl: bool,
    url_base: String,
    username: String,
    password: String,
    this_machine: bool,
    /// Base URL nyams itself uses for the one login verification.
    verify_base: String,
    /// Remote/local path mapping paths; None = skip mapping with reason.
    mapping: Result<(String, String), String>,
    local: bool,
}

/// Base URL nyams itself verifies the qBittorrent login against.
/// Only an evidence-proven this-machine external qBit (see
/// [`external_qbit_this_machine`]) is verified via loopback;
/// anything else — including a private IP that answers, i.e.
/// another machine — is verified at the entered URL verbatim, so
/// its credentials are never sent to loopback. HTTPS is always
/// left as entered (the certificate names the entered host).
fn verify_base_for(parsed: &ParsedUrl, entered_url: &str, this_machine: bool) -> String {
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

/// TCP connect probe for the evidence gate: does anything answer
/// at `host:port`? Raw socket, so no proxy env can hijack it.
/// IP literals only (the candidate check already ensured that for
/// the entered host; loopback is a literal too).
fn tcp_answers(host: &str, port: u16) -> bool {
    use std::net::{IpAddr, SocketAddr, TcpStream};
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_millis(1500))
        .is_ok()
}

/// Evidence gate for private-IP external qBittorrent. This-machine
/// treatment (loopback verification, gateway wiring, `.env` heal)
/// only when (a) the host is proven this machine (loopback alias /
/// own interface IP / own hostname) over http, or (b) it is an
/// http private-IP candidate whose entered host:port TCP probe
/// FAILS while loopback:port answers — the stale-DHCP-address
/// case (stored 192.168.100.46, host now .50, qBit up on loopback
/// 8080, entered times out). An entered address that answers is
/// another machine (NAS): verbatim, credentials never loopback.
/// HTTPS is never rewritten. Pure core: probes are injected.
fn external_qbit_this_machine(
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

/// `.env` stale-LAN-IP heal gate: external mode only (never a
/// dormant URL in local mode), evidence-proven this machine, and
/// not the local container target.
fn heal_env_allowed(mode: Mode, this_machine: bool, local: bool) -> bool {
    mode == Mode::External && this_machine && !local
}

fn qbit_target(app: &App, desired: &DesiredState) -> Result<QbitTarget, String> {
    let c = &app.cfg;
    if !c.qbittorrent_enabled {
        return Err("qBittorrent is disabled (QBITTORRENT_ENABLED=false)".to_string());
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
                password: c.qbittorrent_external_password.clone(),
                mapping,
                local: false,
            })
        }
    }
}

/// Whether download-client writes may proceed after the login check.
enum QbitGate {
    Proceed,
    /// Definitive credential problem: writing the client would make
    /// Servarr test the same bad login again and deepen a ban.
    BlockClientWrites(String),
}

/// Verify the qBittorrent login exactly once. Returns the report line
/// and the gate for download-client writes. Never retries: one attempt
/// is the whole point (failed logins ban the IP).
fn verify_qbit_once(target: &Result<QbitTarget, String>, t: &Arc<dyn Transport>) -> (String, QbitGate) {
    let target = match target {
        Ok(target) => target,
        Err(reason) => return (format!("qBittorrent: skipped ({reason})"), QbitGate::Proceed),
    };
    if target.local && target.password.is_empty() {
        return (
            "qBittorrent: login not verified (QBITTORRENT_PASSWORD is not set; \
             no default password is tried)"
                .to_string(),
            QbitGate::BlockClientWrites(
                "QBITTORRENT_PASSWORD is not set, so the local qBittorrent password \
                 is unknown and will not be overwritten with an empty one"
                    .to_string(),
            ),
        );
    }
    if target.username.is_empty() || target.password.is_empty() {
        // External qBit may legitimately have auth bypassed; an empty
        // login attempt would only count towards an IP ban.
        return (
            "qBittorrent: login not verified (external username/password not both set)"
                .to_string(),
            QbitGate::Proceed,
        );
    }
    let client = QbitClient::new(t.clone(), &target.verify_base);
    match client.verify_login(&target.username, &Secret::new(target.password.clone())) {
        Ok(_cookie) => (
            format!(
                "qBittorrent: login verified at {} (one attempt)",
                target.verify_base
            ),
            QbitGate::Proceed,
        ),
        Err(e @ (ApiError::Banned | ApiError::LoginFailed)) => (
            format!("qBittorrent: {e}"),
            QbitGate::BlockClientWrites(format!(
                "qBittorrent login check failed ({e}); download client left untouched \
                 so Servarr does not re-test the same credentials"
            )),
        ),
        // Unreachable / HTTP error from here does not prove the Arr
        // container cannot reach qBittorrent; still reconcile.
        Err(e) => (
            format!(
                "qBittorrent: login check failed ({e}); continuing, the Arr apps may still reach it"
            ),
            QbitGate::Proceed,
        ),
    }
}

// ---------------------------------------------------------------- Arr reconcile

fn norm_path(p: &str) -> &str {
    let t = p.trim();
    if t.len() > 1 {
        t.trim_end_matches('/')
    } else {
        t
    }
}

/// Own interface IPs as strings, for this-machine adoption checks.
fn own_hosts() -> Vec<String> {
    own_interface_ips().iter().map(|ip| ip.to_string()).collect()
}

/// Is this endpoint on this machine? Local containers always are; an
/// external endpoint is when its URL host is loopback/own-LAN-IP.
fn endpoint_this_machine(ep: &Endpoint) -> bool {
    ep.local
        || parse_url(&ep.base)
            .map(|p| is_this_machine(&p.host))
            .unwrap_or(false)
}

/// Translate a path to the side that reads it: a local Arr container
/// sees MEDIA_DIRECTORY at /data, a host-native Arr on this machine
/// sees the host path. Paths already on the right side, paths outside
/// the media tree, and other-machine Arr paths pass through unchanged
/// (the user's entered path is never second-guessed beyond the mount
/// translation we can prove).
fn path_for_endpoint(ep: &Endpoint, media_directory: &str, path: &str) -> String {
    if ep.local {
        translate_host_path_to_container(path, media_directory)
            .unwrap_or_else(|| path.to_string())
    } else if endpoint_this_machine(ep) {
        translate_container_path_to_host(path, media_directory)
            .unwrap_or_else(|| path.to_string())
    } else {
        path.to_string()
    }
}

/// Repair a persisted Servarr proxy that is dead inside this local
/// container (loopback proxy host on bridge, local addresses not
/// bypassed). Runs before any write that makes Servarr connect
/// outbound (download-client test, Prowlarr application validation).
/// External endpoints are never touched: their loopback is theirs.
/// Returns a report fragment only when something changed or failed.
fn apply_host_proxy_fix(app: &App, ep: &Endpoint, client: &ArrClient) -> Option<String> {
    if !ep.local {
        return None;
    }
    let mut note = String::new();
    let host_network = match app.podman.is_host_network(ep.service) {
        Ok(v) => v,
        Err(e) => {
            note = format!(" (network mode of {} unknown: {e}; assumed bridge)", ep.service);
            false
        }
    };
    let actual = match client.host_config() {
        Ok(v) => v,
        Err(e) => return Some(format!("proxy fix failed: {e}")),
    };
    match plan_host_proxy_fix(&actual, host_network) {
        HostProxyPlan::Noop { .. } => None,
        HostProxyPlan::Skip { reason } => Some(format!("proxy fix skipped: {reason}")),
        HostProxyPlan::Update { payload, description } => {
            match client.update_host_config(&payload) {
                Ok(()) => Some(format!("proxy corrected ({description}){note}")),
                Err(e) => Some(format!("proxy fix failed: {e}")),
            }
        }
    }
}

fn apply_download_client(
    client: &ArrClient,
    kind: ArrKind,
    desired: &DesiredClient,
) -> String {
    let actual = match client.download_clients() {
        Ok(v) => v,
        Err(e) => return format!("download client failed: {e}"),
    };
    match plan_download_client_with_hosts(kind, desired, &actual, &own_hosts()) {
        Action::Noop { .. } => format!(
            "download client already correct ({}:{})",
            desired.host, desired.port
        ),
        Action::Skip { reason } => format!("download client skipped: {reason}"),
        Action::CreateClient { fields } => {
            let schema = match client.download_client_schema() {
                Ok(v) => v,
                Err(e) => return format!("download client failed: {e}"),
            };
            let Some(payload) = build_create_client(&schema, &fields) else {
                return format!(
                    "download client failed: {} download client schema has no QBittorrent template",
                    kind.name()
                );
            };
            match client.create_download_client(&payload) {
                Ok(_) => format!(
                    "download client created (qBittorrent (NYAMS) -> {}:{})",
                    desired.host, desired.port
                ),
                Err(e) => format!("download client failed: {e}"),
            }
        }
        Action::UpdateClient { id, payload, adopted } => {
            match client.update_download_client(id, &payload) {
                Ok(()) => format!(
                    "download client {} (-> {}:{})",
                    if adopted { "adopted and corrected" } else { "updated" },
                    desired.host,
                    desired.port
                ),
                Err(e) => format!("download client failed: {e}"),
            }
        }
        other => format!("download client skipped: unexpected plan {other:?}"),
    }
}

fn apply_mapping(client: &ArrClient, desired: &DesiredMapping) -> String {
    let actual = match client.remote_path_mappings() {
        Ok(v) => v,
        Err(e) => return format!("remote path mapping failed: {e}"),
    };
    match plan_remote_path_mapping_with_hosts(desired, &actual, &own_hosts()) {
        Action::Noop { .. } => format!(
            "remote path mapping already correct ({} -> {})",
            desired.remote_path, desired.local_path
        ),
        Action::Skip { reason } => format!("remote path mapping skipped: {reason}"),
        Action::CreateMapping { payload } => match client.create_remote_path_mapping(&payload) {
            Ok(()) => format!(
                "remote path mapping created ({} -> {})",
                desired.remote_path, desired.local_path
            ),
            Err(e) => format!("remote path mapping failed: {e}"),
        },
        Action::UpdateMapping { id, payload } => {
            match client.update_remote_path_mapping(id, &payload) {
                Ok(()) => format!(
                    "remote path mapping corrected ({} -> {})",
                    desired.remote_path, desired.local_path
                ),
                Err(e) => format!("remote path mapping failed: {e}"),
            }
        }
        other => format!("remote path mapping skipped: unexpected plan {other:?}"),
    }
}

fn apply_root_folder(client: &ArrClient, root: &str) -> String {
    let actual = match client.root_folders() {
        Ok(v) => v,
        Err(e) => return format!("root folder failed: {e}"),
    };
    let present = actual.iter().any(|f| {
        f.get("path")
            .and_then(serde_json::Value::as_str)
            .map(|p| norm_path(p) == norm_path(root))
            .unwrap_or(false)
    });
    if present {
        return format!("root folder already present ({root})");
    }
    // Add the desired root; foreign roots are never deleted.
    match client.create_root_folder(root) {
        Ok(()) => format!("root folder created ({root})"),
        Err(e) => format!("root folder failed: {e}"),
    }
}

/// Reconcile one Sonarr/Radarr/Lidarr. Always returns one report line.
fn reconcile_arr(
    app: &App,
    ep: &Endpoint,
    desired_state: &DesiredState,
    qbit: &Result<QbitTarget, String>,
    gate: &QbitGate,
    t: &Arc<dyn Transport>,
) -> String {
    let name = ep.kind.name();
    let client = ep.client(t);
    if let Err(e) = client.wait_ready(WAIT_READY) {
        return format!("{name}: not ready, skipped: {e}");
    }
    let mut parts: Vec<String> = Vec::new();

    // Dead persisted proxy first: it breaks every outbound test
    // Servarr runs while saving the objects below.
    if let Some(part) = apply_host_proxy_fix(app, ep, &client) {
        parts.push(part);
    }

    match qbit {
        Err(reason) => parts.push(format!("download client skipped: {reason}")),
        Ok(target) => {
            // Host resolution: only a local Arr container has a network
            // mode to ask Podman about. An external Arr gets the entered
            // host as-is (127.0.0.1 for local qBit = same machine).
            let mut note = String::new();
            let host = if ep.local && target.local {
                // Local Arr -> local qBittorrent by service DNS:
                // `qbittorrent` resolves on the nyams bridge, and
                // under VPN gluetun carries it as a network alias
                // (qBit listens in gluetun's netns). This replaces
                // host.containers.internal + the loopback-published
                // port, which may not answer on the gateway address
                // under rootless pasta. Legacy host-net Arr containers
                // still get loopback.
                let host_network = app.podman.is_host_network(ep.service).unwrap_or(false);
                if host_network {
                    "127.0.0.1".to_string()
                } else {
                    "qbittorrent".to_string()
                }
            } else if ep.local && target.this_machine {
                let host_network = match app.podman.is_host_network(ep.service) {
                    Ok(v) => v,
                    Err(e) => {
                        note = format!(
                            " (network mode of {} unknown: {e}; assumed bridge)",
                            ep.service
                        );
                        false
                    }
                };
                // this_machine is evidence-proven (see qbit_target):
                // gateway on bridge, loopback on host-net — never
                // the entered (possibly stale) LAN IP.
                if host_network {
                    "127.0.0.1".to_string()
                } else {
                    "host.containers.internal".to_string()
                }
            } else {
                target.entered_host.clone()
            };

            let client_part = parts.len();
            match gate {
                QbitGate::BlockClientWrites(reason) => {
                    parts.push(format!("download client skipped: {reason}"))
                }
                QbitGate::Proceed => {
                    let desired_client = DesiredClient {
                        host: host.clone(),
                        port: target.port,
                        use_ssl: target.use_ssl,
                        url_base: target.url_base.clone(),
                        username: target.username.clone(),
                        password: Secret::new(target.password.clone()),
                        category: ep.kind.category_field().1.to_string(),
                        this_machine: target.this_machine,
                    };
                    parts.push(apply_download_client(&client, ep.kind, &desired_client));
                }
            }

            match &target.mapping {
                Ok((remote_path, local_path)) => {
                    // localPath is read by the Arr side: a host path
                    // under MEDIA_DIRECTORY becomes /data/... inside a
                    // local container (and back for a host-native Arr).
                    let media = app.cfg.media_directory.to_string_lossy();
                    let desired_mapping = DesiredMapping {
                        host,
                        remote_path: remote_path.clone(),
                        local_path: path_for_endpoint(ep, &media, local_path),
                        this_machine: target.this_machine,
                    };
                    parts.push(apply_mapping(&client, &desired_mapping));
                }
                Err(reason) => parts.push(format!("remote path mapping skipped: {reason}")),
            }
            if !note.is_empty() {
                if let Some(part) = parts.get_mut(client_part) {
                    part.push_str(&note);
                }
            }
        }
    }

    // Root folder in the path space the Arr side reads: /data/Series
    // in a local container, MEDIA_DIRECTORY/Series for a host-native
    // Arr on this machine.
    let media = app.cfg.media_directory.to_string_lossy();
    let root = path_for_endpoint(ep, &media, root_for(ep.kind, desired_state));
    parts.push(apply_root_folder(&client, &root));
    format!("{name}: {}", parts.join("; "))
}

// ---------------------------------------------------------------- Prowlarr

struct ProwlarrReport {
    lines: Vec<String>,
    /// Nothing could be done (disabled / unconfigured / unreachable).
    fatal: Option<String>,
    /// At least one application or the indexer sync failed.
    any_error: bool,
    /// Enabled Arr apps whose application is correct/created/updated.
    synced: usize,
    /// Enabled Arr apps skipped (missing key/URL, unexpected plan).
    skipped: usize,
}

/// Same URL with a different host (scheme/port/urlBase preserved).
fn rewrite_url_host(parsed: &ParsedUrl, host: &str) -> String {
    let port = parsed
        .port
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    if parsed.url_base.is_empty() {
        format!("{}://{host}{port}", parsed.scheme)
    } else {
        format!("{}://{host}{port}/{}", parsed.scheme, parsed.url_base)
    }
}

/// Desired Prowlarr application for one enabled Arr, or skip reason.
fn desired_application(
    app: &App,
    prowlarr: &Endpoint,
    kind: ArrKind,
    service: &'static str,
    mode: Mode,
    external_url: &str,
    external_key: &str,
    local_key: &str,
) -> Result<DesiredApplication, String> {
    let c = &app.cfg;
    let prowlarr_url_override = match kind {
        ArrKind::Sonarr => c.sonarr_prowlarr_url.as_str(),
        ArrKind::Radarr => c.radarr_prowlarr_url.as_str(),
        ArrKind::Lidarr => c.lidarr_prowlarr_url.as_str(),
        ArrKind::Prowlarr => "",
    };
    let (mut app_url, api_key) = match mode {
        Mode::Local => {
            if local_key.trim().is_empty() {
                return Err(format!("{} API key is not set", kind.name()));
            }
            let url = if !prowlarr_url_override.trim().is_empty() {
                prowlarr_url_override.trim().trim_end_matches('/').to_string()
            } else if prowlarr.local {
                // Service DNS on the nyams bridge network.
                format!("http://{service}:{}", kind.default_port())
            } else if endpoint_this_machine(prowlarr) {
                // Host-native Prowlarr on this machine reaches the
                // Arr container's loopback-published port directly.
                format!("http://127.0.0.1:{}", kind.default_port())
            } else {
                // External Prowlarr on another machine cannot reach a
                // loopback/container address; the user must give it a
                // reachable URL.
                return Err(format!(
                    "{}_PROWLARR_URL is not set; external Prowlarr has no URL to reach local {}",
                    service.to_ascii_uppercase(),
                    kind.name()
                ));
            };
            (url, local_key.to_string())
        }
        Mode::External => {
            if external_url.trim().is_empty() || external_key.trim().is_empty() {
                return Err(format!(
                    "external {} URL/API key not both set",
                    kind.name()
                ));
            }
            (
                external_url.trim().trim_end_matches('/').to_string(),
                external_key.to_string(),
            )
        }
    };
    // Local Prowlarr container -> host-native Arr entered by LAN IP:
    // the LAN IP may not reach a loopback-bound Arr from the bridge;
    // the container-gateway/loopback spelling for its network mode
    // does.
    if prowlarr.local && mode == Mode::External {
        if let Ok(parsed) = parse_url(&app_url) {
            if parsed.scheme == "http" && is_this_machine(&parsed.host) {
                let host_network =
                    app.podman.is_host_network("prowlarr").unwrap_or(false);
                app_url = rewrite_url_host(
                    &parsed,
                    if host_network {
                        "127.0.0.1"
                    } else {
                        "host.containers.internal"
                    },
                );
            }
        }
    }
    // URL the Arr app uses to reach Prowlarr.
    let prowlarr_url = if !prowlarr.local {
        // Local Arr container -> host-native Prowlarr on this
        // machine: same gateway/loopback rewrite as above.
        match parse_url(&prowlarr.base) {
            Ok(parsed)
                if mode == Mode::Local
                    && parsed.scheme == "http"
                    && is_this_machine(&parsed.host) =>
            {
                let host_network = app.podman.is_host_network(service).unwrap_or(false);
                rewrite_url_host(
                    &parsed,
                    if host_network {
                        "127.0.0.1"
                    } else {
                        "host.containers.internal"
                    },
                )
            }
            _ => prowlarr.base.clone(),
        }
    } else if mode == Mode::Local {
        "http://prowlarr:9696".to_string()
    } else {
        // External Arr + local Prowlarr: same-machine loopback is the
        // only address nyams can offer (Prowlarr publishes on loopback).
        "http://127.0.0.1:9696".to_string()
    };
    Ok(DesiredApplication {
        kind,
        app_url,
        prowlarr_url,
        api_key: Secret::new(api_key),
    })
}

/// How long Prowlarr application create/update retries a
/// connection-refused validation failure. Prowlarr validates by
/// connecting to the Arr app, which may still be coming up (or its
/// DNS may lag) right after `start` even though it answered nyams.
const PROWLARR_RETRY_DEADLINE: Duration = Duration::from_secs(60);

/// Run a Prowlarr application write with connection-refused backoff;
/// returns the result and how many attempts it took.
fn prowlarr_write_with_retry<F>(mut op: F) -> (Result<(), ApiError>, u32)
where
    F: FnMut() -> Result<(), ApiError>,
{
    let attempts = std::cell::Cell::new(0u32);
    let result = retry_connection_refused(
        PROWLARR_RETRY_DEADLINE,
        std::thread::sleep,
        || {
            attempts.set(attempts.get() + 1);
            op()
        },
    );
    (result, attempts.get())
}

fn retry_note(attempts: u32) -> String {
    if attempts > 1 {
        format!(" (after {attempts} attempts; the Arr app was still coming up)")
    } else {
        String::new()
    }
}

fn prowlarr_report(app: &App, t: &Arc<dyn Transport>) -> ProwlarrReport {
    let ep = match prowlarr_endpoint(app) {
        Ok(ep) => ep,
        Err(reason) => {
            return ProwlarrReport {
                lines: vec![format!("Prowlarr: skipped ({reason})")],
                fatal: Some(reason),
                any_error: false,
                synced: 0,
                skipped: 0,
            }
        }
    };
    let client = ep.client(t);
    if let Err(e) = client.wait_ready(WAIT_READY) {
        let line = format!("Prowlarr: not ready, skipped: {e}");
        return ProwlarrReport {
            fatal: Some(line.clone()),
            lines: vec![line],
            any_error: true,
            synced: 0,
            skipped: 0,
        };
    }
    let mut lines = Vec::new();
    // Prowlarr's own persisted proxy breaks its validation
    // connections to the Arr apps; repair before writing applications.
    if let Some(part) = apply_host_proxy_fix(app, &ep, &client) {
        lines.push(format!("Prowlarr: {part}"));
    }
    let actual = match client.applications() {
        Ok(v) => v,
        Err(e) => {
            let line = format!("Prowlarr: could not list applications: {e}");
            lines.push(line.clone());
            return ProwlarrReport {
                fatal: Some(line),
                lines,
                any_error: true,
                synced: 0,
                skipped: 0,
            };
        }
    };
    let mut any_error = false;
    let (mut synced, mut skipped) = (0usize, 0usize);
    // Fetched lazily, once, only if an application must be created.
    let mut schema: Option<Result<Vec<serde_json::Map<String, serde_json::Value>>, String>> = None;

    for (kind, service, enabled, mode, external_url, external_key, local_key, ..) in arr_specs(app) {
        if !enabled {
            continue;
        }
        let desired = match desired_application(
            app, &ep, kind, service, mode, external_url, external_key, local_key,
        ) {
            Ok(d) => d,
            Err(reason) => {
                skipped += 1;
                lines.push(format!("Prowlarr/{}: skipped ({reason})", kind.name()));
                continue;
            }
        };
        let cats = kind
            .sync_categories()
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        match plan_application(&desired, &actual) {
            Action::Noop { .. } => {
                synced += 1;
                lines.push(format!(
                    "Prowlarr/{}: application already correct (fullSync, categories {cats})",
                    kind.name()
                ));
            }
            Action::Skip { reason } => {
                skipped += 1;
                lines.push(format!("Prowlarr/{}: skipped: {reason}", kind.name()));
            }
            Action::CreateApplication { fields } => {
                if schema.is_none() {
                    schema = Some(
                        client
                            .application_schema()
                            .map_err(|e| e.to_string()),
                    );
                }
                let schema_maps = match &schema {
                    Some(Ok(maps)) => maps.clone(),
                    Some(Err(e)) => {
                        any_error = true;
                        lines.push(format!(
                            "Prowlarr/{}: application failed: {e}",
                            kind.name()
                        ));
                        continue;
                    }
                    None => Vec::new(),
                };
                let Some(payload) = build_create_application(&schema_maps, &desired, &fields)
                else {
                    any_error = true;
                    lines.push(format!(
                        "Prowlarr/{}: application failed: Prowlarr application schema has no {} template",
                        kind.name(),
                        kind.name()
                    ));
                    continue;
                };
                let (result, attempts) =
                    prowlarr_write_with_retry(|| client.create_application(&payload));
                match result {
                    Ok(()) => {
                        synced += 1;
                        lines.push(format!(
                            "Prowlarr/{}: application created (fullSync, categories {cats}){}",
                            kind.name(),
                            retry_note(attempts)
                        ));
                    }
                    Err(e) => {
                        any_error = true;
                        lines.push(format!("Prowlarr/{}: application failed: {e}", kind.name()));
                    }
                }
            }
            Action::UpdateApplication { id, payload } => {
                let (result, attempts) =
                    prowlarr_write_with_retry(|| client.update_application(id, &payload));
                match result {
                    Ok(()) => {
                        synced += 1;
                        lines.push(format!(
                            "Prowlarr/{}: application updated (fullSync, categories {cats}){}",
                            kind.name(),
                            retry_note(attempts)
                        ));
                    }
                    Err(e) => {
                        any_error = true;
                        lines.push(format!("Prowlarr/{}: application failed: {e}", kind.name()));
                    }
                }
            }
            other => {
                skipped += 1;
                lines.push(format!(
                    "Prowlarr/{}: skipped: unexpected plan {other:?}",
                    kind.name()
                ));
            }
        }
    }

    if synced > 0 {
        match client.trigger_indexer_sync() {
            Ok(()) => lines.push("Prowlarr: indexer sync triggered".to_string()),
            Err(e) => {
                any_error = true;
                lines.push(format!("Prowlarr: indexer sync failed: {e}"));
            }
        }
    } else {
        lines.push("Prowlarr: indexer sync not triggered (no application synced)".to_string());
    }

    ProwlarrReport {
        lines,
        fatal: None,
        any_error,
        synced,
        skipped,
    }
}

/// `nyams sync-prowlarr`: register/update every enabled Arr in Prowlarr
/// (local or external) with fullSync + sync categories, then trigger an
/// indexer sync. Err carries the full report when Prowlarr itself is
/// disabled/unconfigured/unreachable or any application failed, so no
/// detail is lost either way.
pub fn sync_prowlarr(app: &App) -> Result<String, String> {
    let t = transport();
    let report = match catch_unwind(AssertUnwindSafe(|| prowlarr_report(app, &t))) {
        Ok(r) => r,
        Err(_) => return Err("Prowlarr: internal error while reconciling (no changes reported)".to_string()),
    };
    let mut text = report.lines.join("\n");
    // All enabled apps skipped (or none enabled) synced nothing:
    // that is a failure, not a success with skipped lines.
    if report.fatal.is_none() && report.synced == 0 {
        text.push_str(&format!(
            "\nProwlarr: nothing synced ({} enabled app(s) skipped); set the missing API keys/URLs, then run `nyams sync-prowlarr` again",
            report.skipped
        ));
        return Err(text);
    }
    if report.fatal.is_some() || report.any_error {
        Err(text)
    } else {
        Ok(text)
    }
}

/// Did auto-reconcile fail for a core (enabled) service? Drives the
/// `nyams start`/`restart`/`recycle` exit code: containers up but
/// wiring failed is exit 1 with the report, never silent success.
/// Disabled apps, an external qBit with auth bypassed (login not
/// verified), and an unconfigured remote-path mapping are legitimate
/// skips and do not count.
pub fn report_has_core_failure(report: &str) -> bool {
    report.lines().any(|line| {
        let l = line.to_ascii_lowercase();
        if l.contains("disabled, skipped") || l.contains("login not verified (external") {
            return false;
        }
        // Legitimate sub-skips share a line with real failures
        // ("download client skipped: X; remote path mapping
        // skipped: Y"), so neutralise them instead of exempting
        // the whole line.
        let l = l
            .replace("remote path mapping skipped", "remote path mapping omitted")
            .replace("proxy fix skipped", "proxy fix omitted");
        l.contains("failed")
            || l.contains("not ready")
            || l.contains("internal error")
            || l.contains(": skipped")
            || l.contains(" skipped:")
            || l.contains("skipped (")
            || l.contains("login not verified (qbittorrent_password")
    })
}

// ---------------------------------------------------------------- entry point

fn clone_app(app: &App) -> App {
    App {
        cfg: app.cfg.clone(),
        install_dir: app.install_dir.clone(),
        env_path: app.env_path.clone(),
        podman: app.podman.clone(),
    }
}

/// Reconcile everything: provision secrets, qBittorrent login check
/// (exactly once), then Sonarr/Radarr/Lidarr/Prowlarr in parallel.
/// Returns one line per app (plus provisioning/qBittorrent lines);
/// never panics and never fails wholesale — a dead app is its own
/// line, the others still reconcile.
pub fn reconcile_all(app: &App) -> String {
    // Safety net for entry points that did not provision first
    // (sync-prowlarr, dashboard actions): generate/adopt local
    // service secrets before reading any API key/password. On the
    // start path this is a no-op (already provisioned pre-up).
    let (provisioned_app, provision_notes) = match crate::provision::provision(app) {
        Ok(v) => v,
        Err(e) => (clone_app(app), vec![format!("Provisioning failed: {e}")]),
    };
    let app = &provisioned_app;
    let t = transport();
    let (desired, desired_warning) = match catch_unwind(AssertUnwindSafe(|| desired_state(app))) {
        Ok(v) => v,
        Err(_) => {
            let (tv_root, movies_root, music_root, torrent_save_root) =
                detect_layout(&app.cfg.media_directory).paths();
            (
                DesiredState {
                    tv_root,
                    movies_root,
                    music_root,
                    torrent_save_root,
                    categories: std::collections::BTreeMap::new(),
                    services: Vec::new(),
                    lan_exposed: Vec::new(),
                },
                Some("internal error deriving desired state; using detected layout paths".to_string()),
            )
        }
    };
    let qbit = qbit_target(app, &desired);
    // Missing layout dirs under the /data mount, before root folders
    // are validated by the Arr apps. Never moves existing media.
    let layout_line = match catch_unwind(AssertUnwindSafe(|| ensure_layout_dirs(app, &desired))) {
        Ok(line) => line,
        Err(_) => Some("Layout: internal error creating layout directories".to_string()),
    };

    // Exactly one login attempt, before any download-client writes.
    let (qbit_line, gate) = match catch_unwind(AssertUnwindSafe(|| verify_qbit_once(&qbit, &t))) {
        Ok(v) => v,
        Err(_) => (
            "qBittorrent: internal error during login check (not retried)".to_string(),
            QbitGate::BlockClientWrites(
                "qBittorrent login check errored internally; download client left untouched"
                    .to_string(),
            ),
        ),
    };

    // Auto-heal stale own-LAN-IP external qBit URL in .env once the
    // evidence gate proved this machine and loopback login verified.
    // External mode only: a dormant external URL in local mode is
    // the user's saved config, not ours to rewrite. An entered
    // address that answered (another machine) is never healed.
    let heal_env = matches!(&qbit, Ok(t) if heal_env_allowed(
        app.cfg.qbittorrent_mode, t.this_machine, t.local));
    let qbit_line = if heal_env && qbit_line.contains("login verified") {
        match healed_external_qbit_url(&app.cfg.qbittorrent_external_url, true) {
            Some(healed) => {
                let mut cfg = app.cfg.clone();
                cfg.qbittorrent_external_url = healed.clone();
                match cfg.save(&app.env_path) {
                    Ok(_) => format!("{qbit_line}; stale LAN IP healed in .env -> {healed}"),
                    Err(e) => format!("{qbit_line}; stale LAN IP heal save failed: {e}"),
                }
            }
            None => qbit_line,
        }
    } else {
        qbit_line
    };

    // Per-app work in parallel; results collected in fixed app order.
    let specs = arr_specs(app);
    let (arr_lines, prowlarr_lines) = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (kind, service, enabled, mode, external_url, external_key, local_key, lk, eu, ek) in
            &specs
        {
            let (kind, service, enabled, mode) = (*kind, *service, *enabled, *mode);
            let (external_url, external_key, local_key) = (*external_url, *external_key, *local_key);
            let (lk, eu, ek) = (*lk, *eu, *ek);
            let desired = &desired;
            let qbit = &qbit;
            let gate = &gate;
            let t = &t;
            handles.push(scope.spawn(move || {
                if !enabled {
                    return format!("{}: disabled, skipped", kind.name());
                }
                let ep = match arr_endpoint(
                    kind, service, mode, external_url, external_key, local_key, lk, eu, ek,
                ) {
                    Ok(ep) => ep,
                    Err(reason) => return format!("{}: skipped ({reason})", kind.name()),
                };
                match catch_unwind(AssertUnwindSafe(|| {
                    reconcile_arr(app, &ep, desired, qbit, gate, t)
                })) {
                    Ok(line) => line,
                    Err(_) => format!(
                        "{}: internal error while reconciling (other apps unaffected)",
                        kind.name()
                    ),
                }
            }));
        }
        let prowlarr_handle = scope.spawn(|| {
            match catch_unwind(AssertUnwindSafe(|| prowlarr_report(app, &t))) {
                Ok(report) => report.lines,
                Err(_) => vec![
                    "Prowlarr: internal error while reconciling (other apps unaffected)"
                        .to_string(),
                ],
            }
        });

        let arr_lines: Vec<String> = handles
            .into_iter()
            .zip(specs.iter())
            .map(|(handle, spec)| match handle.join() {
                Ok(line) => line,
                Err(_) => format!(
                    "{}: internal error while reconciling (other apps unaffected)",
                    spec.0.name()
                ),
            })
            .collect();
        let prowlarr_lines = prowlarr_handle.join().unwrap_or_else(|_| {
            vec!["Prowlarr: internal error while reconciling (other apps unaffected)".to_string()]
        });
        (arr_lines, prowlarr_lines)
    });

    let mut lines: Vec<String> = provision_notes;
    lines.push(qbit_line);
    if let Some(warning) = desired_warning {
        lines.push(format!("Desired state: {warning}"));
    }
    if let Some(line) = layout_line {
        lines.push(line);
    }
    lines.extend(arr_lines);
    lines.extend(prowlarr_lines);
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyams_compose::Layout;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn core_failure_classifier() {
        // Clean + legitimate skips: no failure.
        assert!(!report_has_core_failure(
            "qBittorrent: login verified at http://127.0.0.1:8081 (one attempt)\n\
             Sonarr: download client already correct; root folder already present (/data/Series)\n\
             Lidarr: disabled, skipped\n\
             Prowlarr/Sonarr: application already correct (fullSync, categories 5000)\n\
             Prowlarr: indexer sync triggered"
        ));
        assert!(!report_has_core_failure(
            "qBittorrent: login not verified (external username/password not both set)"
        ));
        // Core failures count.
        assert!(report_has_core_failure("Sonarr: not ready, skipped: connection refused"));
        assert!(report_has_core_failure("Prowlarr: skipped (PROWLARR_API_KEY is not set)"));
        assert!(report_has_core_failure("Prowlarr/Radarr: skipped (RADARR_API_KEY is not set)"));
        assert!(report_has_core_failure("Radarr: download client failed: HTTP 401"));
        assert!(report_has_core_failure(
            "qBittorrent: login not verified (QBITTORRENT_PASSWORD is not set)"
        ));
    }

    #[test]
    fn root_layout_detection_series_movies_tree() {
        // User's existing tree: Series/ + Movies/ at the top.
        let layout = detect_layout_from_names(&names(&["Series", "Movies", "downloads"]), &[]);
        assert_eq!(
            layout.paths(),
            (
                "/data/Series".to_string(),
                "/data/Movies".to_string(),
                "/data/Music".to_string(),
                "/data/downloads".to_string()
            )
        );
        // Only Series exists: siblings follow its capitalized style,
        // actual on-disk spelling is preserved.
        let layout = detect_layout_from_names(&names(&["SERIES"]), &[]);
        assert_eq!(layout.paths().0, "/data/SERIES");
        assert_eq!(layout.paths().1, "/data/Movies");
        // Music variants count as an existing tree too.
        let layout = detect_layout_from_names(&names(&["Music", "torrents"]), &[]);
        assert_eq!(layout.paths().2, "/data/Music");
        assert_eq!(layout.paths().3, "/data/torrents");
        // Lowercase tree stays lowercase.
        let layout = detect_layout_from_names(&names(&["tv", "movies"]), &[]);
        assert_eq!(layout.paths().0, "/data/tv");
        assert_eq!(layout.paths().1, "/data/movies");
        assert_eq!(layout.paths().2, "/data/music");
    }

    #[test]
    fn root_layout_detection_trash_and_fresh() {
        // Existing TRaSH tree.
        let layout =
            detect_layout_from_names(&names(&["media", "torrents"]), &names(&["tv", "movies"]));
        assert_eq!(layout, Layout::Trash);
        assert_eq!(layout.paths().0, "/data/media/tv");
        // Fresh install: nothing there yet.
        let layout = detect_layout_from_names(&[], &[]);
        assert_eq!(layout, Layout::Trash);
        // Downloads alone does not make a custom library tree.
        let layout = detect_layout_from_names(&names(&["downloads"]), &[]);
        assert_eq!(layout, Layout::Trash);
    }

    #[test]
    fn root_layout_detection_from_disk() {
        let base = std::env::temp_dir().join(format!(
            "nyams-layout-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("Series")).unwrap();
        std::fs::create_dir_all(base.join("Movies")).unwrap();
        // A file named Music is not a directory and must not count.
        std::fs::write(base.join("Music"), b"not a dir").unwrap();
        let layout = detect_layout(&base);
        assert_eq!(layout.paths().0, "/data/Series");
        assert_eq!(layout.paths().1, "/data/Movies");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn external_qbit_this_machine_evidence_gate() {
        use std::cell::Cell;
        // User case: stored .46 stale (entered probe fails), own
        // host now .50, qBit loopback 8080 up -> this machine.
        assert!(external_qbit_this_machine(
            "http", "192.168.100.46", 8080, false,
            |h, p| { assert_eq!((h, p), ("192.168.100.46", 8080)); false },
            |h, p| { assert_eq!((h, p), ("127.0.0.1", 8080)); true },
        ));
        // Entered answers (NAS qBit): other machine, verbatim;
        // loopback is not even probed, credentials stay entered.
        let loopback_probed = Cell::new(false);
        assert!(!external_qbit_this_machine(
            "http", "192.168.100.99", 8080, false,
            |_, _| true,
            |_, _| { loopback_probed.set(true); true },
        ));
        assert!(!loopback_probed.get());
        // Entered fails and loopback fails: no evidence, no heal.
        assert!(!external_qbit_this_machine(
            "http", "192.168.100.46", 8080, false, |_, _| false, |_, _| false,
        ));
        // Proven own address over http: this machine, no probes.
        assert!(external_qbit_this_machine(
            "http", "192.168.100.50", 8080, true,
            |_, _| panic!("proven host must not be probed"),
            |_, _| panic!("proven host must not be probed"),
        ));
        // HTTPS never rewritten, proven or candidate.
        for proven in [true, false] {
            assert!(!external_qbit_this_machine(
                "https", "192.168.100.46", 8443, proven,
                |_, _| panic!("https must not be probed"),
                |_, _| panic!("https must not be probed"),
            ));
        }
        // Hostname / public IP: other machine, no probes.
        for host in ["nas.local", "203.0.113.9"] {
            assert!(!external_qbit_this_machine(
                "http", host, 8080, false,
                |_, _| panic!("non-candidate must not be probed"),
                |_, _| panic!("non-candidate must not be probed"),
            ));
        }
    }

    #[test]
    fn heal_env_only_external_this_machine() {
        assert!(heal_env_allowed(Mode::External, true, false));
        // Dormant external URL in local mode: never healed.
        assert!(!heal_env_allowed(Mode::Local, true, false));
        assert!(!heal_env_allowed(Mode::Local, true, true));
        // Answered entered address (other machine): never healed.
        assert!(!heal_env_allowed(Mode::External, false, false));
        assert!(!heal_env_allowed(Mode::External, true, true));
    }

    #[test]
    fn verify_base_this_machine_lan_ip_uses_loopback() {
        let parsed = parse_url("http://192.168.100.46:8080").unwrap();
        assert_eq!(
            verify_base_for(&parsed, "http://192.168.100.46:8080", true),
            "http://127.0.0.1:8080"
        );
        let parsed = parse_url("http://192.168.100.46:8080/qbit").unwrap();
        assert_eq!(
            verify_base_for(&parsed, "http://192.168.100.46:8080/qbit", true),
            "http://127.0.0.1:8080/qbit"
        );
        // Other machine and HTTPS keep the entered URL.
        let parsed = parse_url("http://192.168.100.47:8080").unwrap();
        assert_eq!(
            verify_base_for(&parsed, "http://192.168.100.47:8080/", false),
            "http://192.168.100.47:8080"
        );
        let parsed = parse_url("https://192.168.100.46:8443").unwrap();
        assert_eq!(
            verify_base_for(&parsed, "https://192.168.100.46:8443", true),
            "https://192.168.100.46:8443"
        );
    }

    fn endpoint(local: bool, base: &str) -> Endpoint {
        Endpoint {
            kind: ArrKind::Sonarr,
            service: "sonarr",
            local,
            base: base.to_string(),
            api_key: "k".to_string(),
        }
    }

    #[test]
    fn mapping_local_path_translated_per_endpoint() {
        let media = "/mnt/disk1/pedram/Entertainment";
        let host_path = "/mnt/disk1/pedram/Entertainment/downloads";
        // Local container: host path -> /data path.
        let ep = endpoint(true, "http://127.0.0.1:8989");
        assert_eq!(path_for_endpoint(&ep, media, host_path), "/data/downloads");
        assert_eq!(path_for_endpoint(&ep, media, "/data/downloads"), "/data/downloads");
        assert_eq!(path_for_endpoint(&ep, media, "/data/Series"), "/data/Series");
        // Host-native Arr on this machine: /data path -> host path.
        let ep = endpoint(false, "http://127.0.0.1:8989");
        assert_eq!(path_for_endpoint(&ep, media, "/data/Series"), format!("{media}/Series"));
        assert_eq!(path_for_endpoint(&ep, media, host_path), host_path);
        // Other-machine Arr: entered path is that machine's, untouched.
        let ep = endpoint(false, "http://192.0.2.10:8989");
        assert_eq!(path_for_endpoint(&ep, media, host_path), host_path);
        assert_eq!(path_for_endpoint(&ep, media, "/data/Series"), "/data/Series");
    }
    #[test]
    fn rewrite_url_host_preserves_port_and_base() {
        let parsed = parse_url("http://192.168.100.46:8989/sonarr").unwrap();
        assert_eq!(
            rewrite_url_host(&parsed, "host.containers.internal"),
            "http://host.containers.internal:8989/sonarr"
        );
        let parsed = parse_url("http://192.168.100.46:9696").unwrap();
        assert_eq!(rewrite_url_host(&parsed, "127.0.0.1"), "http://127.0.0.1:9696");
    }
}
