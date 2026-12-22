//! Auto-reconcile: Arr download clients / remote path mappings / root
//! folders and Prowlarr applications, applied on start/save so the user
//! never edits Sonarr/Radarr/Lidarr/Prowlarr by hand.
//!
//! Rules carried over from the Python version and the arr crate:
//! - Local and external Arr/Prowlarr alike; external is not
//!   "configure manually" anymore.
//! - qBittorrent host is resolved from the Arr container's network mode
//!   (`podman.is_host_network`): host-net -> 127.0.0.1, bridge ->
//!   host.containers.internal, other machine -> as entered.
//! - Local qBittorrent credentials are `admin` / NYAMS_ADMIN_PASSWORD
//!   (qbittorrent-init.sh hashes that password; sonarr-init.sh etc. use
//!   username `admin`, port 8081). No default password is ever invented.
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
    build_create_application, build_create_client, is_this_machine, plan_application,
    plan_download_client, plan_remote_path_mapping, resolve_qbit_host, Action, ApiError,
    ArrClient, ArrKind, DesiredApplication, DesiredClient, DesiredMapping, QbitClient, Secret,
    Transport, UreqTransport,
};
use nyams_compose::{DesiredState, Layout};
use nyams_config::Mode;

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

fn compose_mode(enabled: bool, mode: Mode) -> nyams_compose::Mode {
    if !enabled {
        nyams_compose::Mode::Disabled
    } else {
        match mode {
            Mode::Local => nyams_compose::Mode::Local,
            Mode::External => nyams_compose::Mode::External,
        }
    }
}

/// Root folders/categories come from compose's DesiredState (one
/// derivation, shared with the generated compose file). If rendering
/// fails for an unrelated reason (bad PUID, port collision, ...), fall
/// back to the TRaSH layout paths — the only layout the config schema
/// currently expresses — and say so, instead of skipping root folders.
fn desired_state(app: &App) -> (DesiredState, Option<String>) {
    let c = &app.cfg;
    let media_service = if !c.media_server_enabled || c.media_server_mode == Mode::External {
        nyams_compose::MediaService::None
    } else {
        match c.media_service.as_str() {
            "silo" => nyams_compose::MediaService::Silo,
            "plex" => nyams_compose::MediaService::Plex,
            _ => nyams_compose::MediaService::Jellyfin,
        }
    };
    let compose_cfg = nyams_compose::Config {
        media_directory: c.media_directory.to_string_lossy().into_owned(),
        install_directory: app.install_dir.to_string_lossy().into_owned(),
        puid: c.puid,
        pgid: c.pgid,
        tz: c.tz.clone(),
        media_service,
        sonarr: compose_mode(c.sonarr_enabled, c.sonarr_mode),
        radarr: compose_mode(c.radarr_enabled, c.radarr_mode),
        lidarr: compose_mode(c.lidarr_enabled, c.lidarr_mode),
        bazarr: compose_mode(c.bazarr_enabled, c.bazarr_mode),
        prowlarr: compose_mode(c.prowlarr_enabled, c.prowlarr_mode),
        qbittorrent: compose_mode(c.qbittorrent_enabled, c.qbittorrent_mode),
        sabnzbd: compose_mode(c.sabnzbd_enabled, c.sabnzbd_mode),
        flaresolverr: compose_mode(c.flaresolverr_enabled, c.flaresolverr_mode),
        seerr: c.seerr_enabled,
        unpackerr: c.unpackerr_enabled,
        recyclarr: c.recyclarr_enabled,
        watchtower: c.watchtower_enabled,
        use_vpn: c.use_vpn,
        use_prowlarr_vpn: c.use_prowlarr_vpn,
        vpn_has_credentials: !c.vpn_user.trim().is_empty()
            || !c.vpn_password.is_empty()
            || !c.wireguard_private_key.is_empty(),
        dashboard_port: c.dashboard_port,
        image_overrides: c.image_overrides.clone(),
        external_qbit_save_path: if c.qbittorrent_enabled
            && c.qbittorrent_mode == Mode::External
            && !c.qbittorrent_external_remote_path.trim().is_empty()
        {
            Some(c.qbittorrent_external_remote_path.clone())
        } else {
            None
        },
        ..Default::default()
    };
    match nyams_compose::render(&compose_cfg) {
        Ok(rendered) => (rendered.desired, None),
        Err(e) => {
            let (tv_root, movies_root, music_root, torrent_save_root) = Layout::Trash.paths();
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
                    "compose render failed ({e}); using default TRaSH layout paths for root folders"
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
            password: c.admin_password.clone(),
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
            Ok(QbitTarget {
                this_machine: is_this_machine(&parsed.host),
                entered_host: parsed.host,
                port,
                use_ssl,
                url_base: parsed.url_base,
                username: c.qbittorrent_external_username.clone(),
                password: c.qbittorrent_external_password.clone(),
                verify_base: c
                    .qbittorrent_external_url
                    .trim()
                    .trim_end_matches('/')
                    .to_string(),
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
            "qBittorrent: login not verified (NYAMS_ADMIN_PASSWORD is not set; \
             no default password is tried)"
                .to_string(),
            QbitGate::BlockClientWrites(
                "NYAMS_ADMIN_PASSWORD is not set, so the local qBittorrent password \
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

fn apply_download_client(
    client: &ArrClient,
    kind: ArrKind,
    desired: &DesiredClient,
) -> String {
    let actual = match client.download_clients() {
        Ok(v) => v,
        Err(e) => return format!("download client failed: {e}"),
    };
    match plan_download_client(kind, desired, &actual) {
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
    match plan_remote_path_mapping(desired, &actual) {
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

fn apply_root_folder(client: &ArrClient, kind: ArrKind, desired: &DesiredState) -> String {
    let root = root_for(kind, desired);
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

    match qbit {
        Err(reason) => parts.push(format!("download client skipped: {reason}")),
        Ok(target) => {
            // Host resolution: only a local Arr container has a network
            // mode to ask Podman about. An external Arr gets the entered
            // host as-is (127.0.0.1 for local qBit = same machine).
            let mut note = String::new();
            let host = if ep.local && target.this_machine {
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
                resolve_qbit_host(&target.entered_host, host_network)
            } else {
                target.entered_host.clone()
            };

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
                    let desired_mapping = DesiredMapping {
                        host,
                        remote_path: remote_path.clone(),
                        local_path: local_path.clone(),
                        this_machine: target.this_machine,
                    };
                    parts.push(apply_mapping(&client, &desired_mapping));
                }
                Err(reason) => parts.push(format!("remote path mapping skipped: {reason}")),
            }
            if !note.is_empty() {
                if let Some(first) = parts.first_mut() {
                    first.push_str(&note);
                }
            }
        }
    }

    parts.push(apply_root_folder(&client, ep.kind, desired_state));
    format!("{name}: {}", parts.join("; "))
}

// ---------------------------------------------------------------- Prowlarr

struct ProwlarrReport {
    lines: Vec<String>,
    /// Nothing could be done (disabled / unconfigured / unreachable).
    fatal: Option<String>,
    /// At least one application or the indexer sync failed.
    any_error: bool,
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
    let (app_url, api_key) = match mode {
        Mode::Local => {
            if local_key.trim().is_empty() {
                return Err(format!("{} API key is not set", kind.name()));
            }
            let url = if !prowlarr_url_override.trim().is_empty() {
                prowlarr_url_override.trim().trim_end_matches('/').to_string()
            } else if prowlarr.local {
                // Service DNS on the nyams bridge network.
                format!("http://{service}:{}", kind.default_port())
            } else {
                // External Prowlarr cannot reach a loopback/container
                // address; the user must give it a reachable URL.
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
    // URL the Arr app uses to reach Prowlarr.
    let prowlarr_url = if !prowlarr.local {
        prowlarr.base.clone()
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

fn prowlarr_report(app: &App, t: &Arc<dyn Transport>) -> ProwlarrReport {
    let ep = match prowlarr_endpoint(app) {
        Ok(ep) => ep,
        Err(reason) => {
            return ProwlarrReport {
                lines: vec![format!("Prowlarr: skipped ({reason})")],
                fatal: Some(reason),
                any_error: false,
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
        };
    }
    let actual = match client.applications() {
        Ok(v) => v,
        Err(e) => {
            let line = format!("Prowlarr: could not list applications: {e}");
            return ProwlarrReport {
                fatal: Some(line.clone()),
                lines: vec![line],
                any_error: true,
            };
        }
    };

    let mut lines = Vec::new();
    let mut any_error = false;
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
            Action::Noop { .. } => lines.push(format!(
                "Prowlarr/{}: application already correct (fullSync, categories {cats})",
                kind.name()
            )),
            Action::Skip { reason } => {
                lines.push(format!("Prowlarr/{}: skipped: {reason}", kind.name()))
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
                match client.create_application(&payload) {
                    Ok(()) => lines.push(format!(
                        "Prowlarr/{}: application created (fullSync, categories {cats})",
                        kind.name()
                    )),
                    Err(e) => {
                        any_error = true;
                        lines.push(format!("Prowlarr/{}: application failed: {e}", kind.name()));
                    }
                }
            }
            Action::UpdateApplication { id, payload } => {
                match client.update_application(id, &payload) {
                    Ok(()) => lines.push(format!(
                        "Prowlarr/{}: application updated (fullSync, categories {cats})",
                        kind.name()
                    )),
                    Err(e) => {
                        any_error = true;
                        lines.push(format!("Prowlarr/{}: application failed: {e}", kind.name()));
                    }
                }
            }
            other => lines.push(format!(
                "Prowlarr/{}: skipped: unexpected plan {other:?}",
                kind.name()
            )),
        }
    }

    match client.trigger_indexer_sync() {
        Ok(()) => lines.push("Prowlarr: indexer sync triggered".to_string()),
        Err(e) => {
            any_error = true;
            lines.push(format!("Prowlarr: indexer sync failed: {e}"));
        }
    }

    ProwlarrReport {
        lines,
        fatal: None,
        any_error,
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
    let text = report.lines.join("\n");
    if report.fatal.is_some() || report.any_error {
        Err(text)
    } else {
        Ok(text)
    }
}

// ---------------------------------------------------------------- entry point

/// Reconcile everything: qBittorrent login check (exactly once), then
/// Sonarr/Radarr/Lidarr/Prowlarr in parallel. Returns one line per app
/// (plus the qBittorrent line); never panics and never fails wholesale —
/// a dead app is its own line, the others still reconcile.
pub fn reconcile_all(app: &App) -> String {
    let t = transport();
    let (desired, desired_warning) = match catch_unwind(AssertUnwindSafe(|| desired_state(app))) {
        Ok(v) => v,
        Err(_) => {
            let (tv_root, movies_root, music_root, torrent_save_root) = Layout::Trash.paths();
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
                Some("internal error deriving desired state; using default TRaSH layout paths".to_string()),
            )
        }
    };
    let qbit = qbit_target(app, &desired);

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

    let mut lines = vec![qbit_line];
    if let Some(warning) = desired_warning {
        lines.push(format!("Desired state: {warning}"));
    }
    lines.extend(arr_lines);
    lines.extend(prowlarr_lines);
    lines.join("\n")
}
