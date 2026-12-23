//! Auto-reconcile: Arr download clients / remote path mappings / root
//! folders and Prowlarr applications, applied on start/save so the user
//! never edits Sonarr/Radarr/Lidarr/Prowlarr by hand.
//!
//! Rules carried over from the Python version and the arr crate:
//! - Local and external Arr/Prowlarr alike; external is not
//!   "configure manually" anymore.
//! - qBittorrent host is resolved from the Arr container's network mode
//!   (`podman.is_host_network`): host-net -> 127.0.0.1, bridge ->
//!   `qbittorrent` service DNS for the local container /
//!   host.containers.internal for an external this-machine qBit,
//!   other machine -> as entered. "This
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
//! - qBittorrent credentials are ONE canonical password,
//!   QBITTORRENT_PASSWORD, in both modes: local user `admin`,
//!   external user QBITTORRENT_EXTERNAL_USERNAME. The legacy
//!   QBITTORRENT_EXTERNAL_PASSWORD alias is migrated at config load
//!   (canonical wins when both differ; alias adopted only when
//!   canonical is empty) and never read here.
//! - Local qBittorrent credentials are `admin` / QBITTORRENT_PASSWORD
//!   (generated distinct from the dashboard password and pre-seeded
//!   into qBittorrent.conf by `crate::provision`; port 8081). The
//!   dashboard password is never reused as a service credential, and
//!   no default password is ever invented.
//! - qBittorrent login is verified exactly once per `reconcile_all`
//!   with the `.env` credentials, never per app and never retried:
//!   repeated failed logins get the IP banned. The one exception is
//!   credential reconciliation: when that login is rejected (`Fails.`)
//!   — not banned, not unreachable — the credentials a local-mode
//!   Arr app (this machine) already stores for this qBittorrent
//!   (strongest evidence across Sonarr/Radarr/Lidarr, that order
//!   breaking ties; one candidate only) get exactly one login
//!   attempt. External-mode
//!   Arr apps are never read for adoption, even when their URL
//!   spells this machine: which machine an external Arr runs on is
//!   not proven by its address, and a foreign Arr's stored
//!   credentials must never be sent to (or adopted for) this
//!   qBittorrent. If they work they are adopted into `.env` and
//!   reconcile proceeds; if they fail or ban, everything stops
//!   there (no second candidate, no brute force). A ban never
//!   triggers an
//!   adoption attempt. A ban / failed login blocks download-client
//!   writes (saving a client makes Servarr test the login again),
//!   while mappings, root folders and Prowlarr still reconcile.
//!   Passwords are never logged or shown in `Debug` output.
//! - Login failures/bans persist across runs (`crate::qbit_state`):
//!   the same credentials are not re-tried inside the cooldown
//!   (rejected 15m, banned 60m), so repeated `nyams start` cannot
//!   burn the remaining attempts and re-ban. A credential/URL
//!   change bypasses the cooldown; a proven login clears it.
//! - Only proven credentials are written to an Arr app: a blocked
//!   gate (rejected, banned, cooldown, unreachable, or unset) still
//!   allows the read-only already-correct check, but never a
//!   create/update carrying unproven credentials.
//! - Sonarr/Radarr (API v3) mask the stored client password in GET
//!   (`********`) and Prowlarr masks application API keys, so the
//!   planner alone would PUT those managed objects on every start
//!   (each PUT makes Servarr re-test the connection/login — the
//!   "Unable to connect" that Lidarr, whose v1 GET returns the
//!   password readable and therefore no-ops, never triggers). The
//!   last-applied fingerprint in qbit-state.json lets a masked
//!   object whose readable fields all match skip the PUT; any
//!   desired change forces a real write. A connection-failure
//!   write is retried with backoff (proxy correction / container
//!   DNS may lag the first validation attempt).
//! - Every failure is reported with its real HTTP status and body via
//!   `ApiError`'s Display; there is no generic error label.
//! - Bazarr wiring lives in its config.yaml, which Bazarr reads only
//!   at startup: a changed file auto-restarts a running Bazarr
//!   container and verifies its API answers (no change = no restart,
//!   stopped/absent = applies on next start, failure = `failed`
//!   line with the fix). Never "restart it yourself to apply".
//! - Nothing here panics: each app runs in its own scoped thread and a
//!   panic or error in one app becomes that app's report line.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nyams_arr::{
    build_create_application, build_create_client, field_value, healed_external_qbit_url,
    is_masked_secret, is_private_or_local_ip, is_this_machine, own_interface_ips, plan_application,
    plan_download_client_with_hosts, plan_host_proxy_fix,
    plan_remote_path_mapping_with_hosts, retry_connection_refused,
    translate_container_path_to_host, translate_host_path_to_container, Action, ApiError,
    ArrClient, ArrKind, DesiredApplication, DesiredClient, DesiredMapping, HostProxyPlan,
    QbitClient, Secret, Transport, UreqTransport, MANAGED_CLIENT_NAME,
};
use nyams_compose::DesiredState;
use nyams_config::Mode;

use crate::provision::secret_fingerprint;
use crate::qbit_state::{now_unix, LoginFailureKind, QbitState};
use crate::stack::{detect_layout, restart_running_service, ConfigRestart};
#[cfg(test)]
use crate::stack::detect_layout_from_names;
use crate::App;

/// qBit state shared by the parallel per-app reconcile threads
/// (applied-client fingerprints); login records are written in the
/// sequential verify phase before the threads start.
type SharedQbitState = Arc<Mutex<QbitState>>;

fn shared_qbit_state(app: &App) -> SharedQbitState {
    Arc::new(Mutex::new(QbitState::load(&app.install_dir)))
}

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
    // Roots plus every category save path: a category pointing at
    // a not-yet-existing /data/torrents/<cat> fails qBittorrent's
    // save (or lands in the default path) on a fresh install.
    let mut roots = vec![
        &desired.tv_root,
        &desired.movies_root,
        &desired.music_root,
        &desired.torrent_save_root,
    ];
    roots.extend(desired.categories.values());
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
    /// Session cookie from the single proven login (empty string
    /// when auth is bypassed and none was issued); `None` until a
    /// login is proven. Lets local-category reconcile reuse that
    /// login instead of spending a second attempt. Never logged.
    session_cookie: Option<String>,
}

/// Manual `Debug`: the password must never reach a log line, panic
/// message or test dump. A derived impl would print it verbatim.
impl std::fmt::Debug for QbitTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QbitTarget")
            .field("entered_host", &self.entered_host)
            .field("port", &self.port)
            .field("use_ssl", &self.use_ssl)
            .field("url_base", &self.url_base)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("this_machine", &self.this_machine)
            .field("verify_base", &self.verify_base)
            .field("mapping", &self.mapping)
            .field("local", &self.local)
            .field(
                "session_cookie",
                &self.session_cookie.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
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
            session_cookie: None,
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
                password: c.qbittorrent_password.clone(),
                mapping,
                local: false,
                session_cookie: None,
            })
        }
    }
}

/// Whether download-client writes may proceed after the login check.
/// `Proceed` means the credentials are *proven* (login verified, or
/// adopted after a verified login): unproven credentials — rejected,
/// banned, in cooldown, unreachable, or unset — are never written
/// to an Arr app. A blocked gate still allows the read-only
/// already-correct check, so a client that already matches is
/// reported as such instead of as a skip.
#[derive(Debug, PartialEq, Eq)]
enum QbitGate {
    Proceed,
    BlockClientWrites(String),
}

/// Fingerprint of one login attempt's identity: same qBittorrent,
/// same credentials. Any config change (URL, username, password)
/// produces a different fingerprint and bypasses the cooldown.
fn login_fingerprint(verify_base: &str, username: &str, password: &str) -> String {
    secret_fingerprint("nyams-qbit-login-v1", &[verify_base, username, password])
}

/// Doctor-recorded ban cooldown remaining, from `qbit-state.json`
/// text. Doctor (std-only, no credential fingerprint) records a
/// proven ban as a `doctor:<verifyBase>` fingerprint; a ban is
/// IP-level, so reconcile honours it by verifyBase regardless of
/// credentials — logging in (or adoption-logging in) inside it
/// only deepens the ban. Doctor-recorded *rejected* records are
/// doctor's own cooldown only: reconcile's fingerprint check
/// below is the credential-exact gate for starts.
fn doctor_ban_remaining_in_state(text: &str, bases: &[String], now: u64) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let records = value.get("loginFailures")?.as_array()?;
    records
        .iter()
        .filter(|record| {
            record
                .get("fingerprint")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|fp| fp.starts_with("doctor:"))
                && record.get("kind").and_then(serde_json::Value::as_str)
                    == Some("banned")
                && record
                    .get("verifyBase")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|base| bases.iter().any(|b| b == base))
        })
        .filter_map(|record| record.get("atUnix").and_then(serde_json::Value::as_u64))
        .filter(|at| *at <= now.saturating_add(300))
        .map(|at| {
            LoginFailureKind::Banned
                .cooldown_secs()
                .saturating_sub(now.saturating_sub(at))
        })
        .filter(|remaining| *remaining > 0)
        .max()
}

fn doctor_ban_cooldown(app: &App, target: &QbitTarget) -> Option<u64> {
    let text =
        std::fs::read_to_string(app.install_dir.join("qbit-state.json")).ok()?;
    let scheme = if target.use_ssl { "https" } else { "http" };
    let entered_host = if target.entered_host.contains(':') {
        format!("[{}]", target.entered_host)
    } else {
        target.entered_host.clone()
    };
    let mut bases = vec![
        target.verify_base.clone(),
        format!("{scheme}://{entered_host}:{}", target.port),
    ];
    if !target.url_base.is_empty() {
        bases.push(format!(
            "{scheme}://{entered_host}:{}/{}",
            target.port, target.url_base
        ));
        bases.push(format!(
            "http://127.0.0.1:{}/{}",
            target.port, target.url_base
        ));
    }
    if target.this_machine {
        bases.push(format!("http://127.0.0.1:{}", target.port));
    }
    doctor_ban_remaining_in_state(&text, &bases, now_unix())
}

/// Human cooldown remainder: `14m`, `45s`.
fn cooldown_text(remaining_secs: u64) -> String {
    if remaining_secs >= 60 {
        format!("{}m", remaining_secs.div_ceil(60))
    } else {
        format!("{remaining_secs}s")
    }
}

/// Is this stored secret field a Servarr mask (`********`) —
/// i.e. unverifiable from a GET, not a readable value? Empty,
/// absent, or a short all-`*` value is NOT masked: it is
/// verifiably wrong (a cleared password/API key), and treating
/// it as masked made the masked-noop check skip the repairing
/// PUT forever. Same definition as the planner's
/// `is_masked_secret` (>= 4 stars), so the two can never drift.
fn secret_field_masked(value: Option<&serde_json::Value>) -> bool {
    value
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_masked_secret)
}

/// Local qBittorrent.conf facts worth surfacing when the login
/// fails: the conf is the other half of the credential pair, and
/// these are the settings that silently break WebUI login from
/// nyams/Arr containers. Pure over the conf text; never includes
/// the stored hash. Empty = nothing suspicious found.
fn qbit_conf_value<'a>(conf: &'a str, key: &str) -> Option<&'a str> {
    conf.lines().find_map(|line| {
        line.trim()
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|v| v.trim().trim_matches('"'))
    })
}

fn qbit_conf_hints(conf: &str, expected_port: u16) -> Vec<String> {
    let mut hints = Vec::new();
    let value = |key: &str| qbit_conf_value(conf, key);
    if value("WebUI\\Password_PBKDF2").is_none() {
        hints.push(
            "no WebUI\\Password_PBKDF2 stored (temporary-password state; \
             the .env password is not what qBittorrent expects)"
                .to_string(),
        );
    }
    if let Some(user) = value("WebUI\\Username") {
        if user != LOCAL_QBIT_USER {
            hints.push(format!(
                "WebUI\\Username is {user:?}, not \"admin\" (local qBittorrent \
                 has no username setting in .env)"
            ));
        }
    }
    if let Some(port) = value("WebUI\\Port").and_then(|p| p.parse::<u16>().ok()) {
        if port != expected_port {
            hints.push(format!(
                "WebUI\\Port is {port}, nyams/Arr containers expect {expected_port}"
            ));
        }
    }
    if value("WebUI\\HostHeaderValidation")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        hints.push(
            "WebUI\\HostHeaderValidation=true (logins via host.containers.internal \
             / service DNS are rejected unless WebUI\\ServerDomains covers them)"
                .to_string(),
        );
    }
    if value("WebUI\\AuthSubnetWhitelistEnabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        hints.push(
            "WebUI\\AuthSubnetWhitelistEnabled=true (whitelisted subnets skip \
             login, so a verified login may not prove the password)"
                .to_string(),
        );
    }
    hints
}

/// `; qBittorrent.conf (path): hint; hint` suffix for a local-qBit
/// login failure line, or empty when not local / nothing to say.
/// A missing conf is itself the hint (qBit never ran / wrong dir).
fn qbit_conf_hint_suffix(app: &App, target: &QbitTarget) -> String {
    if !target.local {
        return String::new();
    }
    let path = app
        .install_dir
        .join("config/qbittorrent/qBittorrent/qBittorrent.conf");
    match std::fs::read_to_string(&path) {
        Ok(conf) => {
            let hints = qbit_conf_hints(&conf, target.port);
            if hints.is_empty() {
                String::new()
            } else {
                format!("; qBittorrent.conf ({}): {}", path.display(), hints.join("; "))
            }
        }
        Err(_) => format!(
            "; qBittorrent.conf not found at {} (qBittorrent has not created \
             it yet, or its config directory moved)",
            path.display()
        ),
    }
}

/// `.env` keys holding the credentials `qbit_target` actually uses.
/// There is no `QBITTORRENT_USERNAME` setting: the local container's
/// WebUI user is `admin` (seeded by `crate::provision`), and an
/// external qBittorrent's username is `QBITTORRENT_EXTERNAL_USERNAME`.
/// The password is the one canonical `QBITTORRENT_PASSWORD` in both
/// modes (legacy `QBITTORRENT_EXTERNAL_PASSWORD` alias migrated at
/// config load), so adoption writes exactly that key. Writing an
/// invented key instead would leave the next start reading the same
/// wrong credentials and burning another failed login.
fn qbit_env_keys(local: bool) -> &'static str {
    if local {
        "QBITTORRENT_PASSWORD"
    } else {
        "QBITTORRENT_EXTERNAL_USERNAME / QBITTORRENT_PASSWORD"
    }
}

/// Exact ban recovery, per where qBittorrent actually runs. A ban is
/// cleared by restarting qBittorrent; nyams can only do that for the
/// local container.
fn qbit_ban_restart_hint(local: bool) -> &'static str {
    if local {
        "restart qBittorrent to clear the ban: run `nyams restart qbittorrent`, \
         then `nyams start`"
    } else {
        "restart qBittorrent on the machine it runs on to clear the ban, \
         then run `nyams start` again"
    }
}

/// Credentials an Arr app already stores for this qBittorrent,
/// candidate for adoption into `.env`. The password lives in a
/// `Secret` (redacted `Debug`, wiped on drop) and is never put in a
/// report line.
struct AdoptCandidate {
    source: ArrKind,
    /// Evidence rank, lower is stronger: (host tier, managed,
    /// disabled). Compared across apps too — the single adoption
    /// login goes to the strongest candidate anywhere, not merely
    /// the first app that has one.
    rank: (u8, u8, u8),
    username: String,
    password: Secret,
}

impl std::fmt::Debug for AdoptCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdoptCandidate")
            .field("source", &self.source)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// How strongly a stored download client's host/port identify it as
/// *this* qBittorrent (lower is stronger), or `None` when it points
/// somewhere else — adopting another instance's credentials would
/// send them to the wrong server and burn a login towards a ban.
/// Mirrors the planner's adoption evidence: exact entered host, then
/// proven this-machine spellings, then a private-IP host only with a
/// matching port (the stale-DHCP-address legacy client). The port
/// must be present and equal the target's: a different (or missing)
/// port is a different instance, full stop.
fn stored_client_tier(
    host: &str,
    port: Option<u16>,
    target: &QbitTarget,
    own_hosts: &[String],
) -> Option<u8> {
    if port != Some(target.port) {
        return None;
    }
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let entered = target
        .entered_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.eq_ignore_ascii_case(entered) {
        return Some(0);
    }
    if !target.this_machine {
        // Another machine's qBittorrent: only a client pointing at
        // the entered host itself stores its credentials.
        return None;
    }
    if is_this_machine(host)
        || own_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
        || (target.local && host.eq_ignore_ascii_case("qbittorrent"))
    {
        return Some(1);
    }
    // Port already proven equal above: the stale-DHCP spelling.
    if is_private_or_local_ip(host) {
        return Some(2);
    }
    None
}

/// Pick the adoptable stored credentials from one local Arr app's
/// download clients, or the reason there are none. Pure: no login is
/// attempted here. A candidate must point at this qBittorrent (see
/// [`stored_client_tier`]) with the same `useSsl`/`urlBase` — same
/// host:port behind a different scheme or reverse-proxy path is a
/// different instance — carry a non-empty username/password
/// (a masked `********` password is not a credential), and differ
/// from the `.env` pair — retrying the pair qBittorrent just rejected
/// only counts towards a ban. Among candidates the strongest host
/// evidence wins; a foreign (user-created) client beats the nyams
/// managed one at equal evidence, because the managed client was
/// written from `.env` and is the likelier copy of the wrong pair,
/// and an enabled client beats a disabled one (a disabled client's
/// stored pair is the likelier stale copy).
fn stored_qbit_candidate(
    source: ArrKind,
    clients: &[serde_json::Map<String, serde_json::Value>],
    target: &QbitTarget,
    own_hosts: &[String],
) -> Result<AdoptCandidate, &'static str> {
    fn field_str<'a>(
        obj: &'a serde_json::Map<String, serde_json::Value>,
        name: &str,
    ) -> &'a str {
        field_value(obj, name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    }
    let mut ranked: Vec<((u8, u8, u8), usize, AdoptCandidate)> = Vec::new();
    let (mut saw_qbit, mut saw_host_match, mut saw_identical, mut saw_incomplete) =
        (false, false, false, false);
    for (index, client) in clients.iter().enumerate() {
        if client.get("implementation").and_then(serde_json::Value::as_str)
            != Some("QBittorrent")
        {
            continue;
        }
        saw_qbit = true;
        let port = match field_value(client, "port") {
            Some(serde_json::Value::Number(n)) => {
                n.as_u64().and_then(|p| u16::try_from(p).ok())
            }
            Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
            _ => None,
        };
        let Some(tier) = stored_client_tier(field_str(client, "host"), port, target, own_hosts)
        else {
            continue;
        };
        // Same host:port, different scheme or urlBase: a different
        // qBittorrent (e.g. another instance behind a reverse-proxy
        // path). Absent fields take the Servarr defaults
        // (http, no base); a present field of the wrong type is
        // not evidence of identity and fails closed.
        let use_ssl = match field_value(client, "useSsl") {
            None => Some(false),
            Some(serde_json::Value::Bool(b)) => Some(*b),
            Some(_) => None,
        };
        let url_base = match field_value(client, "urlBase") {
            None => Some(""),
            Some(serde_json::Value::String(s)) => Some(s.trim().trim_matches('/')),
            Some(_) => None,
        };
        if use_ssl != Some(target.use_ssl)
            || url_base != Some(target.url_base.trim().trim_matches('/'))
        {
            continue;
        }
        saw_host_match = true;
        let username = field_str(client, "username").trim().to_string();
        let password = field_str(client, "password");
        if username.is_empty()
            || password.is_empty()
            || password.chars().all(|c| c == '*')
        {
            saw_incomplete = true;
            continue;
        }
        if username == target.username && password == target.password {
            saw_identical = true;
            continue;
        }
        let managed = client.get("name").and_then(serde_json::Value::as_str)
            == Some(MANAGED_CLIENT_NAME);
        let disabled =
            client.get("enable").and_then(serde_json::Value::as_bool) != Some(true);
        let rank = (tier, u8::from(managed), u8::from(disabled));
        ranked.push((
            rank,
            index,
            AdoptCandidate {
                source,
                rank,
                username,
                password: Secret::new(password.to_string()),
            },
        ));
    }
    ranked.sort_by_key(|a| (a.0, a.1));
    if let Some((_, _, candidate)) = ranked.into_iter().next() {
        return Ok(candidate);
    }
    Err(if !saw_qbit {
        "no qBittorrent download client stored"
    } else if !saw_host_match {
        "no stored qBittorrent client points at this qBittorrent (host/port/useSsl/urlBase)"
    } else if saw_identical && !saw_incomplete {
        "stored credentials are identical to .env, so they were not retried"
    } else {
        "stored qBittorrent credentials are empty or masked"
    })
}

/// Strongest adoptable stored credentials across Sonarr, Radarr
/// and Lidarr (that order breaks ties). The one adoption login is
/// spent on the best evidence anywhere: a stale-private-IP
/// candidate in Sonarr must not burn it when Radarr holds an
/// exact-host foreign enabled client. An optimal candidate
/// (exact host, foreign, enabled) returns immediately without
/// reading later apps; anything weaker keeps looking.
/// Local-mode Arr apps only: an external-mode Arr may run on another machine (its URL
/// spelling this machine proves nothing — it can be a forwarded or
/// stale address), and its stored download-client credentials
/// belong to whatever qBittorrent that machine uses. Sending them
/// to this qBittorrent, or adopting them into `.env`, would leak a
/// foreign credential to the wrong server and burn a login towards
/// a ban, so external-mode apps are skipped without even being
/// read. Read-only Arr calls; the caller makes the single
/// qBittorrent login attempt with the returned candidate and never
/// asks for a second one. Each app gets the normal readiness wait
/// — on the `start` path the Arr apps may still be coming up, and
/// declaring Sonarr "absent" because it needed three more seconds
/// would adopt from the wrong app or not at all.
/// Disabled/external/unconfigured/unreachable apps are noted and
/// the next app is tried; the notes become the report when no app
/// yields a candidate.
fn fetch_adopt_candidate(
    app: &App,
    target: &QbitTarget,
    t: &Arc<dyn Transport>,
) -> Result<AdoptCandidate, String> {
    let mut notes: Vec<String> = Vec::new();
    let mut best: Option<AdoptCandidate> = None;
    for (kind, service, enabled, mode, external_url, external_key, local_key, lk, eu, ek) in
        arr_specs(app)
    {
        if !enabled {
            notes.push(format!("{} disabled", kind.name()));
            continue;
        }
        if mode != Mode::Local {
            // Never even read: see the doc comment. The gate is the
            // mode, not the URL — an external Arr entered by a
            // this-machine address is still not proven to run here.
            notes.push(format!(
                "{} external, not read for credential adoption \
                 (only local Arr apps on this machine are)",
                kind.name()
            ));
            continue;
        }
        let ep = match arr_endpoint(
            kind, service, mode, external_url, external_key, local_key, lk, eu, ek,
        ) {
            Ok(ep) => ep,
            Err(reason) => {
                notes.push(format!("{}: {reason}", kind.name()));
                continue;
            }
        };
        let client = ep.client(t);
        if let Err(e) = client.wait_ready(WAIT_READY) {
            notes.push(format!("{} not ready: {e}", kind.name()));
            continue;
        }
        let clients = match client.download_clients() {
            Ok(v) => v,
            Err(e) => {
                notes.push(format!(
                    "{} download clients could not be read: {e}",
                    kind.name()
                ));
                continue;
            }
        };
        match stored_qbit_candidate(kind, &clients, target, &own_hosts()) {
            Ok(candidate) => {
                // Nothing can beat exact-host + foreign + enabled:
                // stop here, later apps are not even read.
                if candidate.rank == (0, 0, 0) {
                    return Ok(candidate);
                }
                if best.as_ref().is_none_or(|b| candidate.rank < b.rank) {
                    best = Some(candidate);
                }
            }
            Err(reason) => notes.push(format!("{}: {reason}", kind.name())),
        }
    }
    match best {
        Some(candidate) => Ok(candidate),
        None => Err(notes.join("; ")),
    }
}

/// Persist proven adopted credentials to `.env` through the existing
/// `Config::save` (atomic same-dir temp + rename, 0600,
/// symlink-refusing) and into the in-memory config, so later saves in
/// this run (the stale-LAN-IP heal) cannot write the old pair back.
/// The in-memory update happens even when the save fails: the
/// credentials are proven for this run either way.
fn persist_adopted_credentials(
    app: &mut App,
    local: bool,
    candidate: &AdoptCandidate,
) -> Result<(), String> {
    if local {
        // Local WebUI user is `admin`; only the canonical password
        // has a key.
        app.cfg.qbittorrent_password = candidate.password.expose().to_string();
    } else {
        app.cfg.qbittorrent_external_username = candidate.username.clone();
        // One canonical password field, both modes: adoption writes
        // QBITTORRENT_PASSWORD only; Config::save renders no legacy
        // QBITTORRENT_EXTERNAL_PASSWORD duplicate.
        app.cfg.qbittorrent_password = candidate.password.expose().to_string();
    }
    app.cfg
        .save(&app.env_path)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Why adoption is being tried: the `.env` pair was rejected
/// (`Fails.`), was rejected on a previous start and is still in
/// login cooldown (not retried — adoption is then the only login
/// this run may make, and only with a candidate that is not itself
/// in cooldown), or `.env` holds no pair to try at all (adoption
/// then costs the only login attempt instead of a second one).
#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvLogin {
    Rejected,
    RejectedCooldown { remaining_secs: u64 },
    NotSet,
}

/// Credential reconciliation after the `.env` login was rejected (or
/// no `.env` pair exists): fetch the first stored candidate and make
/// exactly one login attempt with it. Success adopts it into `.env`
/// and the target and lets reconcile proceed; any failure stops —
/// no second candidate from another app, no retry, ever (failed
/// logins ban the IP). Download-client writes stay blocked on every
/// failure path: the `.env` pair is known-bad or unknown, and
/// writing it would stomp the Arr-stored pair and make Servarr
/// re-test it.
fn adopt_stored_credentials(
    app: &mut App,
    target: &mut QbitTarget,
    t: &Arc<dyn Transport>,
    env_login: EnvLogin,
    state: &mut QbitState,
) -> (String, QbitGate) {
    let env_state = match env_login {
        EnvLogin::Rejected => ".env credentials rejected (Fails.)".to_string(),
        EnvLogin::RejectedCooldown { remaining_secs } => format!(
            ".env credentials rejected on a previous start (login cooldown \
             {} left; not retried, to avoid an IP ban)",
            cooldown_text(remaining_secs)
        ),
        EnvLogin::NotSet => ".env credentials not set".to_string(),
    };
    let candidate = match fetch_adopt_candidate(app, target, t) {
        Ok(candidate) => candidate,
        Err(notes) => {
            // Nothing to adopt: credentials stay unproven, so
            // download-client writes are blocked in every case
            // (an already-correct client still reports as such;
            // unset external credentials are never written over a
            // stored pair on the guess that auth is bypassed).
            return match (env_login, target.local) {
                (EnvLogin::NotSet, false) => (
                    format!(
                        "qBittorrent: login not verified (external username/password \
                         not both set); no stored credentials to adopt ({notes})"
                    ),
                    QbitGate::BlockClientWrites(
                        "qBittorrent credentials are not set in .env, so they are \
                         unproven and will not be written to the Arr apps; set \
                         QBITTORRENT_EXTERNAL_USERNAME / QBITTORRENT_PASSWORD, \
                         then run `nyams start` again"
                            .to_string(),
                    ),
                ),
                (EnvLogin::NotSet, true) => (
                    format!(
                        "qBittorrent: login not verified (QBITTORRENT_PASSWORD is not \
                         set; no default password is tried); no stored credentials \
                         to adopt ({notes})"
                    ),
                    QbitGate::BlockClientWrites(
                        "QBITTORRENT_PASSWORD is not set, so the local qBittorrent \
                         password is unknown and will not be overwritten with an \
                         empty one"
                            .to_string(),
                    ),
                ),
                (EnvLogin::Rejected, _) | (EnvLogin::RejectedCooldown { .. }, _) => (
                    format!(
                        "qBittorrent: {env_state}; no stored credentials to \
                         adopt ({notes}); fix {} in .env to match qBittorrent, then \
                         run `nyams start` again (no further login attempted, to \
                         avoid an IP ban)",
                        qbit_env_keys(target.local)
                    ),
                    QbitGate::BlockClientWrites(
                        "qBittorrent login check failed (credentials rejected); \
                         download client left untouched so Servarr does not re-test \
                         the same credentials"
                            .to_string(),
                    ),
                ),
            };
        }
    };

    let source = candidate.source.name();
    // The candidate itself may be the pair that failed/banned on a
    // previous start: do not spend another login on it inside its
    // cooldown, even though the `.env` pair was not retried either.
    let candidate_fingerprint = login_fingerprint(
        &target.verify_base,
        &candidate.username,
        candidate.password.expose(),
    );
    if let Some((kind, remaining)) =
        state.cooldown_remaining(&candidate_fingerprint, now_unix())
    {
        return (
            format!(
                "qBittorrent: {env_state}; the credentials stored in {source} \
                 {} on a previous start (login cooldown {} left; no login \
                 attempted, to avoid an IP ban); fix {} in .env and the \
                 {source} download client to match qBittorrent — a config \
                 change clears the cooldown — or delete {} to retry now",
                match kind {
                    LoginFailureKind::Rejected => "were also rejected",
                    LoginFailureKind::Banned => "hit an IP ban",
                },
                cooldown_text(remaining),
                qbit_env_keys(target.local),
                state.path().display()
            ),
            QbitGate::BlockClientWrites(
                "qBittorrent credentials are unproven and in login cooldown; \
                 download client left untouched so Servarr does not re-test them"
                    .to_string(),
            ),
        );
    }
    let client = QbitClient::new(t.clone(), &target.verify_base);
    match client.verify_login(&candidate.username, &candidate.password) {
        Ok(cookie) => {
            target.session_cookie = Some(cookie);
            // Proven: clear every failure record for this
            // qBittorrent (env pair + candidate alike).
            state.clear_logins_for(&target.verify_base);
            let saved = persist_adopted_credentials(app, target.local, &candidate);
            target.username = candidate.username.clone();
            target.password = candidate.password.expose().to_string();
            let mut line = format!(
                "qBittorrent: {env_state}; adopted the credentials stored in {source} \
                 (one login attempt, verified at {})",
                target.verify_base
            );
            match saved {
                Ok(()) => line.push_str(&format!(
                    "; updated {} in .env",
                    qbit_env_keys(target.local)
                )),
                Err(e) => line.push_str(&format!(
                    "; updating {} in .env failed: {e} (adopted credentials used \
                     for this run only; fix .env, then run `nyams start` again)",
                    qbit_env_keys(target.local)
                )),
            }
            if target.local && candidate.username != LOCAL_QBIT_USER {
                line.push_str(
                    "; note: the adopted username is not `admin` and local \
                     qBittorrent has no username setting in .env, so only the \
                     password was saved — set the qBittorrent WebUI username \
                     back to `admin` to stop re-adopting on every start",
                );
            }
            (line, QbitGate::Proceed)
        }
        Err(ApiError::Banned) => {
            state.record_failure(
                &candidate_fingerprint,
                &target.verify_base,
                LoginFailureKind::Banned,
                now_unix(),
            );
            (
                format!(
                    "qBittorrent: {env_state}; the one adoption attempt with the \
                     credentials stored in {source} hit an IP ban (HTTP 403); no \
                     further logins attempted; repeated starts will not re-login \
                     for {} (delete {} after restarting qBittorrent to retry \
                     immediately); {}",
                    cooldown_text(LoginFailureKind::Banned.cooldown_secs()),
                    state.path().display(),
                    qbit_ban_restart_hint(target.local)
                ),
                QbitGate::BlockClientWrites(
                    "qBittorrent has banned this IP; download client left untouched \
                     so Servarr does not deepen the ban"
                        .to_string(),
                ),
            )
        }
        Err(ApiError::LoginFailed) => {
            state.record_failure(
                &candidate_fingerprint,
                &target.verify_base,
                LoginFailureKind::Rejected,
                now_unix(),
            );
            (
                format!(
                    "qBittorrent: {env_state} and the credentials stored in {source} \
                     were also rejected (one adoption attempt; no further logins \
                     attempted, to avoid an IP ban); fix {} in .env and the {source} \
                     download client to match qBittorrent, then run `nyams start` \
                     again (a config change clears the {} login cooldown)",
                    qbit_env_keys(target.local),
                    cooldown_text(LoginFailureKind::Rejected.cooldown_secs())
                ),
                QbitGate::BlockClientWrites(
                    "qBittorrent login check failed (credentials rejected); download \
                     client left untouched so Servarr does not re-test the same \
                     credentials"
                        .to_string(),
                ),
            )
        }
        Err(e) => (
            format!(
                "qBittorrent: {env_state}; the one adoption attempt with the \
                 credentials stored in {source} failed ({e}); no further logins \
                 attempted"
            ),
            QbitGate::BlockClientWrites(format!(
                "qBittorrent credentials are unproven ({e}); download client left \
                 untouched so the stored credentials are not overwritten"
            )),
        ),
    }
}

/// Verify the qBittorrent login: exactly one attempt with the `.env`
/// credentials, plus — only when that attempt is rejected with
/// `Fails.`, or `.env` holds no credentials to attempt — exactly one
/// adoption attempt with Arr-stored credentials (see
/// [`adopt_stored_credentials`]). A ban or an unreachable qBittorrent
/// never triggers adoption: a ban must not be deepened, and
/// unreachable proves nothing about the credentials.
///
/// Cross-run: a rejected/banned pair is persisted in qbit-state.json
/// and not re-tried inside its cooldown, so repeated `nyams start`
/// cannot burn the remaining failed attempts and re-ban. The
/// cooldown is keyed by credential fingerprint, so fixing `.env`
/// (or the URL) retries immediately; a proven login clears the
/// records. During a rejected-cooldown, adoption may still run
/// with a candidate that is not itself in cooldown. Returns the
/// report line and the gate for download-client writes; on adoption
/// success the target (and `.env`) carry the adopted pair, so the
/// reconcile that follows writes the proven credentials. Every
/// non-proven outcome blocks client writes (unproven credentials
/// are never written to an Arr app), while the read-only
/// already-correct check still runs.
fn verify_qbit_with_adoption(
    app: &mut App,
    target: &mut Result<QbitTarget, String>,
    t: &Arc<dyn Transport>,
) -> (String, QbitGate) {
    let target = match target {
        Ok(target) => target,
        Err(reason) => return (format!("qBittorrent: skipped ({reason})"), QbitGate::Proceed),
    };
    let mut state = QbitState::load(&app.install_dir);
    let (line, gate) = verify_qbit_inner(app, target, t, &mut state);
    // Local qBit: the conf is the other half of the pair; surface
    // its suspicious settings on every blocked outcome.
    if matches!(gate, QbitGate::BlockClientWrites(_)) {
        let suffix = qbit_conf_hint_suffix(app, target);
        if !suffix.is_empty() {
            return (format!("{line}{suffix}"), gate);
        }
    }
    (line, gate)
}

fn verify_qbit_inner(
    app: &mut App,
    target: &mut QbitTarget,
    t: &Arc<dyn Transport>,
    state: &mut QbitState,
) -> (String, QbitGate) {
    if target.username.is_empty() || target.password.is_empty() {
        // A doctor-recorded IP ban blocks even the adoption login.
        if let Some(remaining) = doctor_ban_cooldown(app, target) {
            return (
                format!(
                    "qBittorrent: IP banned after failed logins at {}; login not retried (ban cooldown {} left, recorded by doctor); {}",
                    target.verify_base,
                    cooldown_text(remaining),
                    qbit_ban_restart_hint(target.local)
                ),
                QbitGate::BlockClientWrites(
                    "qBittorrent has banned this IP; download client left untouched so Servarr does not deepen the ban"
                        .to_string(),
                ),
            );
        }
        // No `.env` pair to attempt (an empty login would only count
        // towards a ban; external auth may also be bypassed). Stored
        // Arr credentials, if any, get the single attempt instead.
        return adopt_stored_credentials(app, target, t, EnvLogin::NotSet, state);
    }
    let fingerprint =
        login_fingerprint(&target.verify_base, &target.username, &target.password);
    // Credential-exact cooldown, or a doctor-recorded IP ban for
    // this qBittorrent (credential-independent).
    let cooldown = state
        .cooldown_remaining(&fingerprint, now_unix())
        .or_else(|| {
            doctor_ban_cooldown(app, target)
                .map(|remaining| (LoginFailureKind::Banned, remaining))
        });
    if let Some((kind, remaining)) = cooldown {
        match kind {
            LoginFailureKind::Banned => {
                return (
                    format!(
                        "qBittorrent: IP banned after failed logins at {}; login not retried (ban cooldown {} left; repeated starts do not re-login and re-ban); fix {} in .env — a config change clears the cooldown — or delete {} after restarting qBittorrent to retry immediately; {}",
                        target.verify_base,
                        cooldown_text(remaining),
                        qbit_env_keys(target.local),
                        state.path().display(),
                        qbit_ban_restart_hint(target.local)
                    ),
                    QbitGate::BlockClientWrites(
                        "qBittorrent has banned this IP; download client left untouched so Servarr does not deepen the ban"
                            .to_string(),
                    ),
                );
            }
            LoginFailureKind::Rejected => {
                // Same pair already rejected recently: do not burn
                // another attempt towards a ban. Adoption with a
                // different stored pair may still heal this run.
                return adopt_stored_credentials(
                    app,
                    target,
                    t,
                    EnvLogin::RejectedCooldown {
                        remaining_secs: remaining,
                    },
                    state,
                );
            }
        }
    }
    let client = QbitClient::new(t.clone(), &target.verify_base);
    match client.verify_login(&target.username, &Secret::new(target.password.clone())) {
        Ok(cookie) => {
            target.session_cookie = Some(cookie);
            state.clear_logins_for(&target.verify_base);
            (
                format!(
                    "qBittorrent: login verified at {} (one attempt)",
                    target.verify_base
                ),
                QbitGate::Proceed,
            )
        }
        Err(ApiError::LoginFailed) => {
            state.record_failure(
                &fingerprint,
                &target.verify_base,
                LoginFailureKind::Rejected,
                now_unix(),
            );
            adopt_stored_credentials(app, target, t, EnvLogin::Rejected, state)
        }
        Err(ApiError::Banned) => {
            state.record_failure(
                &fingerprint,
                &target.verify_base,
                LoginFailureKind::Banned,
                now_unix(),
            );
            (
                format!(
                    "qBittorrent: IP banned after failed logins (HTTP 403) at {}; no credential adoption attempted; repeated starts will not re-login for {} (delete {} after restarting qBittorrent to retry immediately); {}",
                    target.verify_base,
                    cooldown_text(LoginFailureKind::Banned.cooldown_secs()),
                    state.path().display(),
                    qbit_ban_restart_hint(target.local)
                ),
                QbitGate::BlockClientWrites(
                    "qBittorrent has banned this IP; download client left untouched so Servarr does not deepen the ban"
                        .to_string(),
                ),
            )
        }
        // Unreachable / HTTP error proves nothing about the
        // credentials, so they are unproven and must not be written
        // to an Arr app (overwriting a stored pair that may work
        // from the Arr container). No cooldown record: reachability
        // can heal without a config change, and no login reached
        // qBittorrent to count towards a ban. Never adopt either:
        // a candidate login would hit the same wall.
        Err(e) => (
            format!(
                "qBittorrent: login check failed ({e}); credentials unproven, so download clients are left untouched (an already-correct client is still reported as such); fix reachability, then run `nyams start` again"
            ),
            QbitGate::BlockClientWrites(format!(
                "qBittorrent credentials are unproven ({e}); download client left untouched so unproven credentials are not written"
            )),
        ),
    }
}

/// Local qBittorrent categories for the enabled Arr apps
/// (tv/movies/music -> their DesiredState save paths), created
/// with the session cookie from the single proven login — never a
/// second login attempt, and never for an external qBittorrent
/// (its categories/paths are that machine's business). A missing
/// category is created with its save path; a category with no
/// save path of its own (inherits the default, so downloads land
/// in the torrent root instead of the category subdir) is pointed
/// at the desired path; a user's explicit non-empty save path is
/// kept and noted, never overwritten. Without this the desired
/// categories were dead state: Servarr set the category on add
/// and qBittorrent saved wherever its default pointed.
fn ensure_qbit_categories(
    app: &App,
    target: &QbitTarget,
    desired: &DesiredState,
    t: &Arc<dyn Transport>,
) -> Option<String> {
    if !target.local {
        return None;
    }
    let cookie = target.session_cookie.as_deref()?;
    let wanted: Vec<(&str, &String)> = [
        ("tv", app.cfg.sonarr_enabled),
        ("movies", app.cfg.radarr_enabled),
        ("music", app.cfg.lidarr_enabled),
    ]
    .iter()
    .filter(|(_, enabled)| *enabled)
    .filter_map(|(cat, _)| desired.categories.get(*cat).map(|path| (*cat, path)))
    .collect();
    if wanted.is_empty() {
        return None;
    }
    let client = QbitClient::new(t.clone(), &target.verify_base);
    let existing = match client.categories(cookie) {
        Ok(v) => v,
        Err(e) => return Some(format!("qBittorrent categories failed: {e}")),
    };
    let (mut done, mut kept, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    for (cat, path) in wanted {
        let result = match existing.get(cat) {
            None => client
                .create_category(cookie, cat, path)
                .map(|_| format!("created {cat} -> {path}")),
            Some(save) if save.trim().is_empty() => client
                .edit_category(cookie, cat, path)
                .map(|_| format!("set {cat} save path -> {path}")),
            Some(save) if save.trim().trim_end_matches('/') == path.trim_end_matches('/') => {
                continue;
            }
            Some(save) => {
                kept.push(format!("kept existing save path for {cat} ({save})"));
                continue;
            }
        };
        match result {
            Ok(note) => done.push(note),
            Err(e) => failed.push(format!("{cat}: {e}")),
        }
    }
    if done.is_empty() && kept.is_empty() && failed.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if !done.is_empty() {
        parts.push(done.join(", "));
    }
    parts.extend(kept);
    if failed.is_empty() {
        Some(format!("qBittorrent categories: {}", parts.join("; ")))
    } else {
        parts.push(format!("failed for {}", failed.join(", ")));
        Some(format!("qBittorrent categories: {}", parts.join("; ")))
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

/// This-machine hosts for planner adoption of a client/mapping
/// whose desired host is `desired_host`: own interface IPs, plus
/// the `qbittorrent` service-DNS name when that is the desired
/// host. Reconcile only derives that host for a local Arr talking
/// to the local qBittorrent container on the bridge (gluetun alias
/// under VPN), so an existing client/mapping already pointing at
/// `qbittorrent` is this stack's own and must be adopted/corrected
/// — not duplicated with a managed client. An external Arr never
/// gets this spelling as desired host with `this_machine` set, so
/// a foreign stack's `qbittorrent` service is never adopted.
fn adoption_hosts(desired_host: &str) -> Vec<String> {
    let mut hosts = own_hosts();
    if desired_host.eq_ignore_ascii_case("qbittorrent") {
        hosts.push("qbittorrent".to_string());
    }
    hosts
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

/// Fingerprint of the desired managed download client, recorded
/// after a successful write (or an already-correct read) so a
/// masked-password GET can still no-op next start.
fn desired_client_fingerprint(kind: ArrKind, desired: &DesiredClient) -> String {
    secret_fingerprint(
        "nyams-download-client-v1",
        &[
            kind.name(),
            &desired.host,
            &desired.port.to_string(),
            if desired.use_ssl { "ssl" } else { "plain" },
            &desired.url_base,
            &desired.username,
            desired.password.expose(),
            &desired.category,
        ],
    )
}

fn applied_client_key(kind: ArrKind) -> String {
    format!("download-client:{}", kind.name())
}

/// Managed client whose every readable field already matches the
/// desired client and whose password field is masked in the
/// GET (Sonarr/Radarr v3 mask it as `********`; Lidarr v1 returns
/// it readable, which is why Lidarr no-ops and Sonarr/Radarr used
/// to PUT — and re-test the connection — on every start). The
/// caller additionally requires the recorded applied fingerprint
/// to match, so a password changed in `.env` (or a stored password
/// nyams never wrote) still forces one real PUT.
fn managed_client_masked_noop(
    kind: ArrKind,
    desired: &DesiredClient,
    actual: &[serde_json::Map<String, serde_json::Value>],
) -> bool {
    let Some(managed) = actual.iter().find(|c| {
        c.get("implementation").and_then(serde_json::Value::as_str) == Some("QBittorrent")
            && c.get("name").and_then(serde_json::Value::as_str) == Some(MANAGED_CLIENT_NAME)
    }) else {
        return false;
    };
    if managed.get("enable").and_then(serde_json::Value::as_bool) != Some(true) {
        return false;
    }
    let (cat_field, _) = kind.category_field();
    let text = |name: &str| {
        field_value(managed, name).and_then(serde_json::Value::as_str)
    };
    let port = match field_value(managed, "port") {
        Some(serde_json::Value::Number(n)) => {
            n.as_u64().and_then(|p| u16::try_from(p).ok())
        }
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    };
    text("host") == Some(desired.host.as_str())
        && port == Some(desired.port)
        && field_value(managed, "useSsl").and_then(serde_json::Value::as_bool)
            == Some(desired.use_ssl)
        && text("urlBase").unwrap_or("") == desired.url_base
        && text(cat_field) == Some(desired.category.as_str())
        && text("username") == Some(desired.username.as_str())
        && secret_field_masked(field_value(managed, "password"))
}

/// How long a download-client create/update retries a connection
/// failure. Servarr validates by connecting to qBittorrent; right
/// after `start` that can fail transiently — qBit/container DNS
/// still coming up, or the proxy correction applied moments
/// earlier in this same reconcile not yet in effect for the
/// validation request. Auth failures are not connection failures
/// and are never retried (each would burn a login towards a ban).
const CLIENT_WRITE_RETRY_DEADLINE: Duration = Duration::from_secs(20);

fn client_write_with_retry<F, S>(
    deadline: Duration,
    sleep: S,
    mut op: F,
) -> (Result<(), ApiError>, u32)
where
    F: FnMut() -> Result<(), ApiError>,
    S: FnMut(Duration),
{
    let attempts = std::cell::Cell::new(0u32);
    let result = retry_connection_refused(deadline, sleep, || {
        attempts.set(attempts.get() + 1);
        op()
    });
    (result, attempts.get())
}

fn apply_download_client(
    client: &ArrClient,
    kind: ArrKind,
    desired: &DesiredClient,
    gate: &QbitGate,
    state: &SharedQbitState,
) -> String {
    apply_download_client_inner(
        client,
        kind,
        desired,
        gate,
        state,
        CLIENT_WRITE_RETRY_DEADLINE,
        std::thread::sleep,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_download_client_inner<S>(
    client: &ArrClient,
    kind: ArrKind,
    desired: &DesiredClient,
    gate: &QbitGate,
    state: &SharedQbitState,
    retry_deadline: Duration,
    sleep: S,
) -> String
where
    S: FnMut(Duration),
{
    let actual = match client.download_clients() {
        Ok(v) => v,
        Err(e) => return format!("download client failed: {e}"),
    };
    let fingerprint = desired_client_fingerprint(kind, desired);
    let key = applied_client_key(kind);
    let record_applied = |state: &SharedQbitState| {
        if let Ok(mut guard) = state.lock() {
            guard.record_applied(&key, &fingerprint);
        }
    };
    // Blocked gate: unproven credentials are never written. The
    // read-only already-correct checks below still run, so a
    // client that already matches reports as correct, not skipped.
    let blocked = match gate {
        QbitGate::Proceed => None,
        QbitGate::BlockClientWrites(reason) => Some(reason.as_str()),
    };
    match plan_download_client_with_hosts(kind, desired, &actual, &adoption_hosts(&desired.host)) {
        Action::Noop { .. } => {
            // Masked-password rotation: planner no-ops because
            // Servarr masks the stored password, but the recorded
            // last-applied fingerprint proves desired changed
            // (e.g. password rotated in .env). Force one PUT with
            // the real password; first sight (no record) no-ops
            // and records, so steady state never PUTs.
            if blocked.is_none() && managed_client_masked_noop(kind, desired, &actual) {
                let recorded = state
                    .lock()
                    .ok()
                    .and_then(|guard| guard.applied_fingerprint(&key).map(str::to_string));
                if let Some(recorded) = recorded {
                    if recorded != fingerprint {
                        if let Some(managed) = actual.iter().find(|c| {
                            c.get("implementation").and_then(serde_json::Value::as_str)
                                == Some("QBittorrent")
                                && c.get("name").and_then(serde_json::Value::as_str)
                                    == Some(MANAGED_CLIENT_NAME)
                        }) {
                            let id = managed
                                .get("id")
                                .and_then(serde_json::Value::as_i64)
                                .unwrap_or(0);
                            let mut payload = serde_json::Value::Object(managed.clone());
                            if let Some(fields) =
                                payload.get_mut("fields").and_then(serde_json::Value::as_array_mut)
                            {
                                for field in fields.iter_mut() {
                                    if field.get("name").and_then(serde_json::Value::as_str)
                                        == Some("password")
                                    {
                                        field["value"] = serde_json::Value::String(
                                            desired.password.expose().to_string(),
                                        );
                                    }
                                }
                            }
                            let (result, attempts) =
                                client_write_with_retry(retry_deadline, sleep, || {
                                    client.update_download_client(id, &payload)
                                });
                            return match result {
                                Ok(()) => {
                                    record_applied(state);
                                    format!(
                                        "download client updated (-> {}:{}){}",
                                        desired.host,
                                        desired.port,
                                        retry_note(attempts)
                                    )
                                }
                                Err(e) => format!(
                                    "download client failed: {e}{}",
                                    retry_note(attempts)
                                ),
                            };
                        }
                    }
                }
            }
            record_applied(state);
            format!(
                "download client already correct ({}:{})",
                desired.host, desired.port
            )
        }
        Action::Skip { reason } => format!("download client skipped: {reason}"),
        Action::CreateClient { fields } => {
            if let Some(reason) = blocked {
                return format!("download client skipped: {reason}");
            }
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
            // Duplicate guard: before any retry POST, re-list — if
            // the first create actually landed (response lost), the
            // managed client exists and re-POSTing would duplicate
            // it (planners only ever find the first).
            let create_attempts = std::cell::Cell::new(0u32);
            let (result, attempts) = client_write_with_retry(retry_deadline, sleep, || {
                create_attempts.set(create_attempts.get() + 1);
                if create_attempts.get() > 1 {
                    if let Ok(existing) = client.download_clients() {
                        if existing.iter().any(|c| {
                            c.get("implementation")
                                .and_then(serde_json::Value::as_str)
                                == Some("QBittorrent")
                                && c.get("name").and_then(serde_json::Value::as_str)
                                    == Some(MANAGED_CLIENT_NAME)
                        }) {
                            return Ok(());
                        }
                    }
                }
                client.create_download_client(&payload).map(|_| ())
            });
            match result {
                Ok(()) => {
                    record_applied(state);
                    format!(
                        "download client created (qBittorrent (NYAMS) -> {}:{}){}",
                        desired.host,
                        desired.port,
                        retry_note(attempts)
                    )
                }
                Err(e) => format!("download client failed: {e}{}", retry_note(attempts)),
            }
        }
        Action::UpdateClient { id, payload, adopted } => {
            // Masked-password no-op: the planner wants a PUT only
            // because the GET password is `********`. When every
            // readable field matches and this exact desired client
            // is what nyams last successfully wrote, the PUT would
            // change nothing and only make Servarr re-test the
            // connection/login. Skip it — even under a blocked
            // gate, since nothing is written.
            if !adopted && managed_client_masked_noop(kind, desired, &actual) {
                let recorded = state
                    .lock()
                    .ok()
                    .and_then(|guard| guard.applied_fingerprint(&key).map(str::to_string));
                if recorded.as_deref() == Some(fingerprint.as_str()) {
                    return format!(
 "download client already correct ({}:{}; stored password is masked by {}, last-applied fingerprint matches)",
                        desired.host,
                        desired.port,
                        kind.name()
                    );
                }
            }
            if let Some(reason) = blocked {
                return format!("download client skipped: {reason}");
            }
            let (result, attempts) = client_write_with_retry(retry_deadline, sleep, || {
                client.update_download_client(id, &payload)
            });
            match result {
                Ok(()) => {
                    if !adopted {
                        record_applied(state);
                    }
                    format!(
                        "download client {} (-> {}:{}){}",
                        if adopted { "adopted and corrected" } else { "updated" },
                        desired.host,
                        desired.port,
                        retry_note(attempts)
                    )
                }
                Err(e) => format!("download client failed: {e}{}", retry_note(attempts)),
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
    match plan_remote_path_mapping_with_hosts(desired, &actual, &adoption_hosts(&desired.host)) {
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
    state: &SharedQbitState,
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
                // still get loopback. An unknown network mode is
                // noted, not silently assumed (a wrong guess here is
                // exactly an "Unable to connect" with no explanation).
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
            // The gate travels into apply: blocked = read-only
            // already-correct check, never a write of unproven
            // credentials.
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
            parts.push(apply_download_client(
                &client,
                ep.kind,
                &desired_client,
                gate,
                state,
            ));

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

/// Fingerprint of the desired Prowlarr application (incl. API key),
/// recorded after a successful write / already-correct read.
fn desired_application_fingerprint(desired: &DesiredApplication) -> String {
    let cats = desired
        .kind
        .sync_categories()
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    secret_fingerprint(
        "nyams-prowlarr-application-v1",
        &[
            desired.kind.name(),
            &desired.app_url,
            &desired.prowlarr_url,
            desired.api_key.expose(),
            &cats,
            "fullSync",
        ],
    )
}

/// Managed Prowlarr application whose readable fields match and
/// whose API key is masked in the GET (`********`): the planner
/// would PUT on every start, making Prowlarr re-validate against
/// the Arr app each time. Caller also requires the recorded
/// applied fingerprint to match.
fn managed_application_masked_noop(
    desired: &DesiredApplication,
    actual: &[serde_json::Map<String, serde_json::Value>],
) -> bool {
    let managed_name = desired.kind.managed_app_name();
    let Some(app) = actual
        .iter()
        .find(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(managed_name.as_str()))
    else {
        return false;
    };
    if app.get("syncLevel").and_then(serde_json::Value::as_str) != Some("fullSync") {
        return false;
    }
    let text = |name: &str| field_value(app, name).and_then(serde_json::Value::as_str);
    let cats_match = field_value(app, "syncCategories")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|values| {
            values.iter().filter_map(serde_json::Value::as_i64).collect::<Vec<_>>()
                == desired.kind.sync_categories()
        });
    text("prowlarrUrl") == Some(desired.prowlarr_url.as_str())
        && text("baseUrl") == Some(desired.app_url.as_str())
        && cats_match
        && secret_field_masked(field_value(app, "apiKey"))
}

/// Indexer sync is a side effect, not a no-op: trigger it only
/// when an application was actually created/updated this run.
fn prowlarr_should_trigger_sync(synced: usize, changed: usize) -> bool {
    synced > 0 && changed > 0
}

fn prowlarr_report(
    app: &App,
    t: &Arc<dyn Transport>,
    state: &SharedQbitState,
) -> ProwlarrReport {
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
    // Applications actually created/updated this run. The indexer
    // sync fires only when something changed: firing it on every
    // all-already-correct start queues a full sync (and fullSync
    // can stomp Arr-side indexer edits) on a no-op run.
    let mut changed = 0usize;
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
        let app_key = format!("prowlarr-app:{}", kind.name());
        let app_fingerprint = desired_application_fingerprint(&desired);
        let record_applied = |state: &SharedQbitState| {
            if let Ok(mut guard) = state.lock() {
                guard.record_applied(&app_key, &app_fingerprint);
            }
        };
        match plan_application(&desired, &actual) {
            Action::Noop { .. } => {
                record_applied(state);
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
                // Duplicate guard, as for download clients: re-list
                // before any retry POST; if the managed application
                // already landed, do not create a second one.
                let create_attempts = std::cell::Cell::new(0u32);
                let managed_name = kind.managed_app_name();
                let (result, attempts) = prowlarr_write_with_retry(|| {
                    create_attempts.set(create_attempts.get() + 1);
                    if create_attempts.get() > 1 {
                        if let Ok(existing) = client.applications() {
                            if existing.iter().any(|a| {
                                a.get("name").and_then(serde_json::Value::as_str)
                                    == Some(managed_name.as_str())
                            }) {
                                return Ok(());
                            }
                        }
                    }
                    client.create_application(&payload)
                });
                match result {
                    Ok(()) => {
                        record_applied(state);
                        synced += 1;
                        changed += 1;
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
                // Masked-API-key no-op (see
                // managed_application_masked_noop): skip the PUT
                // that would only re-validate the same application.
                if managed_application_masked_noop(&desired, &actual) {
                    let recorded = state.lock().ok().and_then(|guard| {
                        guard.applied_fingerprint(&app_key).map(str::to_string)
                    });
                    if recorded.as_deref() == Some(app_fingerprint.as_str()) {
                        synced += 1;
                        lines.push(format!(
                            "Prowlarr/{}: application already correct (fullSync, \
                             categories {cats}; stored API key is masked by \
                             Prowlarr, last-applied fingerprint matches)",
                            kind.name()
                        ));
                        continue;
                    }
                }
                let (result, attempts) =
                    prowlarr_write_with_retry(|| client.update_application(id, &payload));
                match result {
                    Ok(()) => {
                        record_applied(state);
                        synced += 1;
                        changed += 1;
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

    // A skipped enabled app is an error even when others synced:
    // sync-prowlarr must not exit 0 with an enabled app unwired.
    if skipped > 0 {
        any_error = true;
    }
    if prowlarr_should_trigger_sync(synced, changed) {
        match client.trigger_indexer_sync() {
            Ok(()) => lines.push("Prowlarr: indexer sync triggered".to_string()),
            Err(e) => {
                any_error = true;
                lines.push(format!("Prowlarr: indexer sync failed: {e}"));
            }
        }
    } else if synced > 0 {
        lines.push(
            "Prowlarr: indexer sync not triggered (applications already correct; nothing changed)"
                .to_string(),
        );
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
/// indexer sync only if an application changed. Err carries the full
/// report when Prowlarr itself is disabled/unconfigured/unreachable
/// or any enabled application failed/was skipped, so no detail is
/// lost either way. No enabled Arr apps is a deliberate config, not
/// a missing-keys failure.
pub fn sync_prowlarr(app: &App) -> Result<String, String> {
    let t = transport();
    let state = shared_qbit_state(app);
    let report = match catch_unwind(AssertUnwindSafe(|| prowlarr_report(app, &t, &state))) {
        Ok(r) => r,
        Err(_) => return Err("Prowlarr: internal error while reconciling (no changes reported)".to_string()),
    };
    let mut text = report.lines.join("\n");
    // All enabled apps skipped synced nothing: that is a failure,
    // not a success with skipped lines. None enabled at all is a
    // deliberate configuration and succeeds with nothing to do.
    if report.fatal.is_none() && report.synced == 0 && report.skipped > 0 {
        text.push_str(&format!(
            "\nProwlarr: nothing synced ({} enabled app(s) skipped); set the missing API keys/URLs, then run `nyams sync-prowlarr` again",
            report.skipped
        ));
        return Err(text);
    }
    if report.fatal.is_none() && report.synced == 0 && report.skipped == 0 {
        text.push_str("\nProwlarr: nothing to sync (no enabled Arr apps)");
        return Ok(text);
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
            .replace("proxy fix skipped", "proxy fix omitted")
            // Disabled qBittorrent/Prowlarr/Arr is a user choice,
            // not a core failure: "qBittorrent: skipped (qBittorrent
            // is disabled...)", "download client skipped:
            // qBittorrent is disabled...".
            .replace("skipped (qbittorrent is disabled", "omitted (qbittorrent is disabled")
            .replace("skipped (prowlarr is disabled", "omitted (prowlarr is disabled")
            .replace("download client skipped: qbittorrent is disabled", "download client omitted: qbittorrent is disabled");
        l.contains("failed")
            || l.contains("not ready")
            || l.contains("internal error")
            || l.contains(": skipped")
            || l.contains(" skipped:")
            || l.contains("skipped (")
            || l.contains("login not verified (qbittorrent_password")
            // Credential-reconciliation dead ends. A successful
            // adoption line ("adopted the credentials stored in
            // Sonarr ... updated ... in .env") contains none of
            // these, so a healed start still exits 0.
            || l.contains("ip ban")
            || l.contains("were also rejected")
            || l.contains("no stored credentials to adopt")
    })
}

// ---------------------------------------------------------------- entry point

// ---------------------------------------------------------------- Bazarr

/// YAML single-quoted scalar (apostrophes doubled). Seed values
/// were unquoted, so an adopted key containing `:`/`#`/a leading
/// special character corrupted the seed; managed values are
/// always quoted now.
fn yaml_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Desired Bazarr `config.yaml` sections: `(section, [(key,
/// yaml-formatted value)])`. Bazarr wiring used to be seed-once
/// in provision (always local Sonarr/Radarr by DNS with the
/// then-current local keys), so a rotated Arr key, an
/// external/disabled Arr, or a mode switch silently left dead
/// subtitles with a successful start. Reconcile now manages the
/// `general.use_*` flags and the `sonarr:`/`radarr:` sections
/// from the same endpoint derivation as the Arr apps, every run.
#[allow(clippy::type_complexity)]
fn bazarr_desired_sections(
    app: &App,
    bazarr_host_network: bool,
) -> Result<Vec<(String, Vec<(String, String)>)>, String> {
    let mut general: Vec<(String, String)> = Vec::new();
    let mut sections: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for (kind, service, enabled, mode, external_url, external_key, local_key, ..) in
        arr_specs(app)
    {
        if !matches!(kind, ArrKind::Sonarr | ArrKind::Radarr) {
            continue;
        }
        general.push((
            format!("use_{service}"),
            if enabled { "true" } else { "false" }.to_string(),
        ));
        if !enabled {
            // use_*=false makes the stale section inert; leave the
            // user's values there for when it is re-enabled.
            continue;
        }
        let (ip, port, apikey, base_url, ssl) = match mode {
            Mode::Local => {
                if local_key.trim().is_empty() {
                    return Err(format!(
                        "{} API key is not set; cannot wire Bazarr to it",
                        kind.name()
                    ));
                }
                (
                    if bazarr_host_network {
                        "127.0.0.1".to_string()
                    } else {
                        service.to_string()
                    },
                    kind.default_port(),
                    local_key.trim().to_string(),
                    String::new(),
                    false,
                )
            }
            Mode::External => {
                if external_url.trim().is_empty() || external_key.trim().is_empty() {
                    return Err(format!(
                        "external {} URL/API key not both set; cannot wire Bazarr to it",
                        kind.name()
                    ));
                }
                let parsed = parse_url(external_url)
                    .map_err(|e| format!("external {} URL: {e}", kind.name()))?;
                let ssl = parsed.scheme == "https";
                let port = parsed.port.unwrap_or(if ssl { 443 } else { 80 });
                // Host-native Arr on this machine, seen from the
                // Bazarr container: gateway (bridge) or loopback
                // (host-net). HTTPS keeps the entered host (TLS
                // name validation); another machine is verbatim.
                let ip = if !ssl && is_this_machine(&parsed.host) {
                    if bazarr_host_network {
                        "127.0.0.1".to_string()
                    } else {
                        "host.containers.internal".to_string()
                    }
                } else {
                    parsed.host.clone()
                };
                let base_url = if parsed.url_base.is_empty() {
                    String::new()
                } else {
                    format!("/{}", parsed.url_base)
                };
                (ip, port, external_key.trim().to_string(), base_url, ssl)
            }
        };
        sections.push((
            service.to_string(),
            vec![
                ("ip".into(), yaml_quote(&ip)),
                ("port".into(), port.to_string()),
                ("apikey".into(), yaml_quote(&apikey)),
                ("base_url".into(), yaml_quote(&base_url)),
                ("ssl".into(), if ssl { "true" } else { "false" }.to_string()),
            ],
        ));
    }
    let mut out = vec![("general".to_string(), general)];
    out.extend(sections);
    Ok(out)
}

/// Apply managed sections to existing YAML text, preserving every
/// other line (Bazarr fills in and owns the rest of the file).
/// Line-based on purpose: the managed shape is flat
/// `section:` + indented `key: value`, and a full YAML round-trip
/// would reformat/drop comments in a user-owned file.
fn update_yaml_sections(
    yaml: &str,
    sections: &[(String, Vec<(String, String)>)],
) -> String {
    fn top_level_name(line: &str) -> Option<&str> {
        if line.is_empty()
            || line.starts_with(|ch: char| ch.is_whitespace())
            || line.starts_with('#')
        {
            return None;
        }
        line.split_once(':').map(|(name, _)| name.trim())
    }
    let mut lines: Vec<String> = yaml.lines().map(str::to_string).collect();
    for (section, keys) in sections {
        // Locate (or append) the section, then each key inside it;
        // recomputed per key because inserts shift indices.
        if !lines.iter().any(|l| top_level_name(l) == Some(section.as_str())) {
            if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push(format!("{section}:"));
        }
        for (key, value) in keys {
            let start = lines
                .iter()
                .position(|l| top_level_name(l) == Some(section.as_str()))
                .expect("section just ensured");
            // `section: {}` / inline value: normalise to a block
            // header so keys can live under it.
            if lines[start].trim_end() != format!("{section}:") {
                lines[start] = format!("{section}:");
            }
            let end = (start + 1..lines.len())
                .find(|&i| top_level_name(&lines[i]).is_some())
                .unwrap_or(lines.len());
            let existing = (start + 1..end).find(|&i| {
                let trimmed = lines[i].trim_start();
                trimmed
                    .split_once(':')
                    .is_some_and(|(name, _)| name.trim() == key)
                    && lines[i].starts_with(|ch: char| ch.is_whitespace())
            });
            match existing {
                Some(i) => {
                    let indent_len = lines[i].len() - lines[i].trim_start().len();
                    let indent = lines[i][..indent_len].to_string();
                    lines[i] = format!("{indent}{key}: {value}");
                }
                None => {
                    // Insert at the section end, before trailing
                    // blank lines that separate it from the next.
                    let mut at = end;
                    while at > start + 1 && lines[at - 1].trim().is_empty() {
                        at -= 1;
                    }
                    lines.insert(at, format!("  {key}: {value}"));
                }
            }
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Local Bazarr WebUI/API port (compose template; loopback-published
/// on bridge, loopback itself on host-net — either way 127.0.0.1).
const BAZARR_PORT: u16 = 6767;
/// How long to wait for Bazarr's API after an auto-restart. Bazarr
/// (Python, linuxserver image) is slower to answer than the Servarr
/// apps' [`WAIT_READY`]; 30s still bounds a crash-looping container.
const BAZARR_API_WAIT: Duration = Duration::from_secs(30);

/// Why the post-restart Bazarr API probe did not pass.
enum BazarrProbe {
    /// Bazarr is answering but rejected `BAZARR_API_KEY` (401/403):
    /// the restart worked, the key in `.env` does not match
    /// `auth.apikey` in config.yaml. Terminal — polling will not
    /// change it.
    AuthRejected(u16),
    /// No 200 from `/api/system/status` before the deadline; carries
    /// the last status/error seen, for the report line.
    NotReady(String),
}

/// Poll Bazarr's API until it answers 200 on `/api/system/status`
/// (authenticated with `BAZARR_API_KEY` when set) or `deadline`
/// passes. At least one attempt is always made.
fn bazarr_api_ready(
    t: &Arc<dyn Transport>,
    api_key: &str,
    deadline: Duration,
) -> Result<(), BazarrProbe> {
    let url = format!("http://127.0.0.1:{BAZARR_PORT}/api/system/status");
    let key = api_key.trim();
    let headers: Vec<(&str, &str)> = if key.is_empty() {
        Vec::new()
    } else {
        vec![("X-API-KEY", key)]
    };
    let start = std::time::Instant::now();
    loop {
        let last = match t.request(
            "Bazarr",
            "GET",
            &url,
            &headers,
            None,
            Duration::from_secs(2),
        ) {
            Ok(resp) if resp.status == 200 => return Ok(()),
            Ok(resp) if matches!(resp.status, 401 | 403) => {
                return Err(BazarrProbe::AuthRejected(resp.status));
            }
            Ok(resp) => format!("HTTP {}", resp.status),
            Err(e) => e.to_string(),
        };
        let elapsed = start.elapsed();
        if elapsed >= deadline {
            return Err(BazarrProbe::NotReady(last));
        }
        std::thread::sleep(Duration::from_millis(500).min(deadline - elapsed));
    }
}

/// Reconcile local Bazarr's Sonarr/Radarr wiring in its
/// config.yaml. External Bazarr's config is not ours to edit;
/// that is reported, not silently claimed wired.
///
/// A changed config.yaml is applied, not handed back to the user:
/// Bazarr only reads it at startup, so a running Bazarr container
/// is restarted automatically and its API verified answering
/// before success is claimed. No change = no restart. A stopped or
/// absent container is left alone (the new wiring applies on its
/// next start); a paused one is reported, not auto-restarted. A
/// failed restart or API verification is a `failed` line (core
/// failure, exit 1) with the exact fix, never a silent success.
fn reconcile_bazarr_with(
    app: &App,
    t: &Arc<dyn Transport>,
    api_deadline: Duration,
) -> Option<String> {
    let c = &app.cfg;
    if !c.bazarr_enabled {
        return None;
    }
    if c.bazarr_mode == Mode::External {
        return Some(
            "Bazarr: external; its Sonarr/Radarr wiring is not managed by nyams \
             (check Bazarr settings point at the configured Sonarr/Radarr)"
                .to_string(),
        );
    }
    let path = app
        .install_dir
        .join("config/bazarr/config/config.yaml");
    let existing = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => {
            return Some(format!(
                "Bazarr: wiring failed: cannot read {}: {e}",
                path.display()
            ))
        }
    };
    let (host_network, note) = match app.podman.is_host_network("bazarr") {
        Ok(v) => (v, String::new()),
        Err(e) => (
            false,
            format!(" (network mode of bazarr unknown: {e}; assumed bridge)"),
        ),
    };
    let sections = match bazarr_desired_sections(app, host_network) {
        Ok(s) => s,
        Err(reason) => return Some(format!("Bazarr: wiring failed: {reason}")),
    };
    let updated = update_yaml_sections(&existing, &sections);
    if updated == existing {
        return Some(format!(
            "Bazarr: Sonarr/Radarr wiring already correct{note}"
        ));
    }
    match nyams_config::atomic_write(&path, &updated) {
        // Unchanged on disk (raced with an identical write): the
        // running Bazarr already has this wiring; no restart.
        Ok(false) => Some(format!(
            "Bazarr: Sonarr/Radarr wiring already correct{note}"
        )),
        Err(e) => Some(format!(
            "Bazarr: wiring failed: cannot write {}: {e}",
            path.display()
        )),
        Ok(true) => Some(bazarr_apply_after_write(app, t, api_deadline, &note)),
    }
}

/// Apply a just-written Bazarr config.yaml: restart the container
/// if (and only if) it is running, then verify its API answers.
/// Every outcome is one honest report line; failures carry the
/// word `failed` so `report_has_core_failure` fails the command.
fn bazarr_apply_after_write(
    app: &App,
    t: &Arc<dyn Transport>,
    api_deadline: Duration,
    note: &str,
) -> String {
    let updated = format!("Bazarr: Sonarr/Radarr wiring updated in config.yaml{note}");
    match restart_running_service(app, "bazarr") {
        Ok(ConfigRestart::Restarted) => {
            match bazarr_api_ready(t, &app.cfg.bazarr_api_key, api_deadline) {
                Ok(()) => format!(
                    "{updated}; restarted Bazarr to apply and its API is \
                     answering on 127.0.0.1:{BAZARR_PORT}"
                ),
                Err(BazarrProbe::AuthRejected(status)) => format!(
                    "{updated}; restarted Bazarr to apply and it is answering, \
                     but API verification failed: HTTP {status} (BAZARR_API_KEY \
                     rejected); fix: make BAZARR_API_KEY in .env match \
                     auth.apikey in config.yaml, then run `nyams start` again"
                ),
                Err(BazarrProbe::NotReady(last)) => format!(
                    "{updated}; restarted Bazarr to apply, but API \
                     verification failed: not answering on \
                     127.0.0.1:{BAZARR_PORT} within {}s ({last}); fix: check \
                     `nyams logs bazarr`, then run `nyams restart bazarr`",
                    api_deadline.as_secs()
                ),
            }
        }
        Ok(ConfigRestart::NotRunning(None)) => format!(
            "{updated}; Bazarr container is not created, so no restart was \
             needed — the new wiring applies when it next starts"
        ),
        Ok(ConfigRestart::NotRunning(Some(nyams_podman::ContainerState::Paused))) => {
            format!(
                "{updated}; Bazarr container is paused, so it was not \
                 auto-restarted — restart it to apply: nyams restart bazarr"
            )
        }
        Ok(ConfigRestart::NotRunning(Some(state))) => format!(
            "{updated}; Bazarr container is {state} (not running), so no \
             restart was needed — the new wiring applies when it next starts"
        ),
        Err(e) => format!(
            "{updated}, but auto-restart failed: {e}; fix: run \
             `nyams restart bazarr` to apply the new wiring"
        ),
    }
}

fn clone_app(app: &App) -> App {
    App {
        cfg: app.cfg.clone(),
        install_dir: app.install_dir.clone(),
        env_path: app.env_path.clone(),
        podman: app.podman.clone(),
    }
}

/// Reconcile everything: provision secrets, qBittorrent login check
/// (one `.env` attempt, plus at most one Arr-stored adoption attempt
/// when that is rejected), then Sonarr/Radarr/Lidarr/Prowlarr in
/// parallel.
/// Returns one line per app (plus provisioning/qBittorrent lines);
/// never panics and never fails wholesale — a dead app is its own
/// line, the others still reconcile.
pub fn reconcile_all(app: &App) -> String {
    // Safety net for entry points that did not provision first
    // (sync-prowlarr, dashboard actions): generate/adopt local
    // service secrets before reading any API key/password. On the
    // start path this is a no-op (already provisioned pre-up).
    let (mut provisioned_app, provision_notes) = match crate::provision::provision(app) {
        Ok(v) => v,
        Err(e) => (clone_app(app), vec![format!("Provisioning failed: {e}")]),
    };
    let t = transport();
    let (desired, desired_warning) =
        match catch_unwind(AssertUnwindSafe(|| desired_state(&provisioned_app))) {
            Ok(v) => v,
            Err(_) => {
            let (tv_root, movies_root, music_root, torrent_save_root) =
                detect_layout(&provisioned_app.cfg.media_directory).paths();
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
                    Some(
                        "internal error deriving desired state; using detected layout paths"
                            .to_string(),
                    ),
                )
            }
        };
    let mut qbit = qbit_target(&provisioned_app, &desired);
    // Missing layout dirs under the /data mount, before root folders
    // are validated by the Arr apps. Never moves existing media.
    let layout_line = match catch_unwind(AssertUnwindSafe(|| {
        ensure_layout_dirs(&provisioned_app, &desired)
    })) {
        Ok(line) => line,
        Err(_) => Some("Layout: internal error creating layout directories".to_string()),
    };

    // One `.env` login attempt (plus at most one Arr-stored adoption
    // attempt when it is rejected), before any download-client
    // writes. Mutable app/target: a proven adoption updates both, so
    // the reconcile below and any later `.env` save in this run use
    // the adopted pair instead of writing the rejected one back.
    let (qbit_line, gate) = match catch_unwind(AssertUnwindSafe(|| {
        verify_qbit_with_adoption(&mut provisioned_app, &mut qbit, &t)
    })) {
        Ok(v) => v,
        Err(_) => (
            "qBittorrent: internal error during login check (not retried)".to_string(),
            QbitGate::BlockClientWrites(
                "qBittorrent login check errored internally; download client left untouched"
                    .to_string(),
            ),
        ),
    };

    let app = &provisioned_app;
    // Auto-heal stale own-LAN-IP external qBit URL in .env once the
    // evidence gate proved this machine and the loopback login
    // verified (directly, or via adopted Arr-stored credentials).
    // External mode only: a dormant external URL in local mode is
    // the user's saved config, not ours to rewrite. An entered
    // address that answered (another machine) is never healed.
    let heal_env = matches!(&qbit, Ok(t) if heal_env_allowed(
        app.cfg.qbittorrent_mode, t.this_machine, t.local));
    let login_proven = qbit_line.contains("login verified")
        || qbit_line.contains("adopted the credentials stored in");
    let qbit_line = if heal_env && login_proven {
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

    // Local qBit categories (tv/movies/music save paths) with the
    // proven login's session cookie, before the Arr apps add
    // anything. No cookie (login unproven) or external qBit: skip.
    let category_line = match &qbit {
        Ok(target) => match catch_unwind(AssertUnwindSafe(|| {
            ensure_qbit_categories(app, target, &desired, &t)
        })) {
            Ok(line) => line,
            Err(_) => Some(
                "qBittorrent categories: internal error (not retried)".to_string(),
            ),
        },
        Err(_) => None,
    };

    // Shared applied-fingerprint state for the parallel threads,
    // loaded after the verify phase persisted any login records.
    let state = shared_qbit_state(app);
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
            let state = &state;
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
                    reconcile_arr(app, &ep, desired, qbit, gate, t, state)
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
            match catch_unwind(AssertUnwindSafe(|| prowlarr_report(app, &t, &state))) {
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
    if let Some(line) = category_line {
        lines.push(line);
    }
    if let Some(warning) = desired_warning {
        lines.push(format!("Desired state: {warning}"));
    }
    if let Some(line) = layout_line {
        lines.push(line);
    }
    lines.extend(arr_lines);
    lines.extend(prowlarr_lines);
    // Bazarr Sonarr/Radarr wiring (managed config.yaml sections;
    // provision only seeds the file once). A changed file
    // auto-restarts a running Bazarr and verifies its API.
    match catch_unwind(AssertUnwindSafe(|| {
        reconcile_bazarr_with(app, &t, BAZARR_API_WAIT)
    })) {
        Ok(Some(line)) => lines.push(line),
        Ok(None) => {}
        Err(_) => lines.push(
            "Bazarr: internal error while reconciling wiring (other apps unaffected)"
                .to_string(),
        ),
    }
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
        // Disabled qBittorrent/Prowlarr is a user choice, not failure.
        assert!(!report_has_core_failure(
            "qBittorrent: skipped (qBittorrent is disabled in config)\n\
             Sonarr: download client skipped: qBittorrent is disabled; root folder already present (/data/Series)\n\
             Prowlarr: skipped (Prowlarr is disabled in config)"
        ));
        // Core failures count.
        assert!(report_has_core_failure("Sonarr: not ready, skipped: connection refused"));
        assert!(report_has_core_failure("Prowlarr: skipped (PROWLARR_API_KEY is not set)"));
        assert!(report_has_core_failure("Prowlarr/Radarr: skipped (RADARR_API_KEY is not set)"));
        assert!(report_has_core_failure("Radarr: download client failed: HTTP 401"));
        assert!(report_has_core_failure(
            "qBittorrent: login not verified (QBITTORRENT_PASSWORD is not set)"
        ));
        // Credential reconciliation: healed adoption is success,
        // ban / also-rejected / nothing-to-adopt are failures.
        assert!(!report_has_core_failure(
            "qBittorrent: .env credentials rejected; adopted the credentials stored in Sonarr (one login attempt, verified at http://127.0.0.1:8080); updated QBITTORRENT_EXTERNAL_USERNAME / QBITTORRENT_PASSWORD in .env"
        ));
        assert!(report_has_core_failure(
            "qBittorrent: IP banned after failed logins (HTTP 403) at http://127.0.0.1:8080; no credential adoption attempted; restart qBittorrent on the machine it runs on to clear the ban, then run `nyams start` again"
        ));
        assert!(report_has_core_failure(
            "qBittorrent: .env credentials rejected and the credentials stored in Sonarr were also rejected (one adoption attempt; no further logins attempted, to avoid an IP ban)"
        ));
        assert!(report_has_core_failure(
            "qBittorrent: .env credentials rejected (Fails.); no stored credentials to adopt (Sonarr: no qBittorrent download client stored)"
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
        // Partial tree (only SERIES, only Music): TRaSH, never flip
        // roots onto invented siblings (upgrade audit S1-3).
        let layout = detect_layout_from_names(&names(&["SERIES"]), &[]);
        assert_eq!(layout, Layout::Trash);
        let layout = detect_layout_from_names(&names(&["Music", "torrents"]), &[]);
        assert_eq!(layout, Layout::Trash);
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

    // ------------------------------------------------ credential adoption

    use std::path::PathBuf;
    use std::sync::Mutex;

    /// Scripted Transport: qBittorrent login accepts exactly one
    /// username/password pair (everything else is `Fails.`, or 403
    /// from a chosen attempt), Arr system/status + downloadclient
    /// answer per port substring. Every request is recorded so tests
    /// can count login attempts — the ban-avoidance contract.
    struct MockTransport {
        requests: Mutex<Vec<(String, String, String)>>,
        accept: (String, String),
        ban_from_attempt: Option<usize>,
        qbit_unreachable: bool,
        /// (URL substring, downloadclient JSON body)
        clients: Vec<(&'static str, String)>,
        /// URL substrings whose Arr answers 401 (bad API key).
        auth_down: Vec<&'static str>,
        /// Remaining download-client writes that fail validation
        /// with Servarr's "Unable to connect to qBittorrent".
        client_write_failures: Mutex<usize>,
        /// qBittorrent categories JSON body.
        categories_json: String,
    }

    impl MockTransport {
        fn new(accept_user: &str, accept_pass: &str) -> Self {
            MockTransport {
                requests: Mutex::new(Vec::new()),
                accept: (accept_user.to_string(), accept_pass.to_string()),
                ban_from_attempt: None,
                qbit_unreachable: false,
                clients: Vec::new(),
                auth_down: Vec::new(),
                client_write_failures: Mutex::new(0),
                categories_json: "{}".to_string(),
            }
        }
        fn with_clients(mut self, clients: Vec<(&'static str, String)>) -> Self {
            self.clients = clients;
            self
        }
        fn with_categories(mut self, json: &str) -> Self {
            self.categories_json = json.to_string();
            self
        }
        fn login_attempts(&self) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, url, _)| url.contains("/api/v2/auth/login"))
                .count()
        }
        fn requested(&self, needle: &str) -> bool {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .any(|(_, url, _)| url.contains(needle))
        }
        fn client_writes(&self) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(method, url, _)| {
                    method.as_str() != "GET" && url.contains("/downloadclient")
                })
                .count()
        }
    }

    impl Transport for MockTransport {
        fn request(
            &self,
            service: &'static str,
            method: &str,
            url: &str,
            _headers: &[(&str, &str)],
            body: Option<&[u8]>,
            _timeout: Duration,
        ) -> Result<nyams_arr::Response, ApiError> {
            let body = String::from_utf8_lossy(body.unwrap_or(&[])).to_string();
            let attempt = {
                let mut requests = self.requests.lock().unwrap();
                requests.push((method.to_string(), url.to_string(), body.clone()));
                requests
                    .iter()
                    .filter(|(_, u, _)| u.contains("/api/v2/auth/login"))
                    .count()
            };
            let resp = |status: u16, text: &str| nyams_arr::Response {
                status,
                headers: vec![("Set-Cookie".to_string(), "SID=abc; HttpOnly".to_string())],
                body: text.as_bytes().to_vec(),
            };
            if url.contains("/api/v2/auth/login") {
                if self.qbit_unreachable {
                    return Err(ApiError::Unreachable {
                        service: "qBittorrent",
                        url: url.to_string(),
                        source: "connection refused".to_string(),
                    });
                }
                if self.ban_from_attempt.is_some_and(|from| attempt >= from) {
                    return Ok(resp(403, "Your IP address has been banned"));
                }
                // Test credentials are form-encode-safe by construction.
                let want = format!("username={}&password={}", self.accept.0, self.accept.1);
                return Ok(if body == want {
                    resp(200, "Ok.")
                } else {
                    resp(200, "Fails.")
                });
            }
            if self.auth_down.iter().any(|needle| url.contains(needle)) {
                return Ok(resp(401, "{}"));
            }
            if url.contains("/api/v2/torrents/categories") {
                return Ok(resp(200, &self.categories_json.clone()));
            }
            if url.contains("/api/v2/torrents/createCategory")
                || url.contains("/api/v2/torrents/editCategory")
            {
                return Ok(resp(200, ""));
            }
            if url.contains("/system/status") {
                return Ok(resp(200, "{}"));
            }
            if url.contains("/downloadclient") {
                if method != "GET" {
                    let mut failures = self.client_write_failures.lock().unwrap();
                    if *failures > 0 {
                        *failures -= 1;
                        return Ok(resp(
                            400,
                            r#"[{"propertyName":"Host","errorMessage":"Unable to connect to qBittorrent, Connection refused (host.containers.internal:8080)","attemptedValue":"host.containers.internal","severity":"error","errorCode":""}]"#,
                        ));
                    }
                    return Ok(resp(200, "{}"));
                }
                for (needle, json) in &self.clients {
                    if url.contains(needle) {
                        return Ok(resp(200, json));
                    }
                }
                return Ok(resp(200, "[]"));
            }
            let _ = service;
            Ok(resp(404, "{}"))
        }
    }

    fn client_json(name: &str, host: &str, port: u16, user: &str, pass: &str) -> String {
        serde_json::json!({
            "id": 7, "name": name, "enable": true, "implementation": "QBittorrent",
            "fields": [
                {"name": "host", "value": host},
                {"name": "port", "value": port},
                {"name": "useSsl", "value": false},
                {"name": "urlBase", "value": ""},
                {"name": "username", "value": user},
                {"name": "password", "value": pass},
                {"name": "tvCategory", "value": "tv"},
                {"name": "movieCategory", "value": "movies"},
                {"name": "musicCategory", "value": "music"},
            ]
        })
        .to_string()
    }

    fn clients_json(clients: &[String]) -> String {
        format!("[{}]", clients.join(","))
    }

    /// App in the user's shape: external qBittorrent, duplicate
    /// identical passwords in both fields, all three Arr apps on.
    fn adopt_app(tag: &str) -> (App, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "nyams-adopt-test-{}-{tag}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "UTC".into(),
        };
        let mut cfg = nyams_config::Config::defaults(&ctx);
        cfg.media_directory = dir.join("media");
        cfg.install_directory = dir.clone();
        cfg.sonarr_enabled = true;
        cfg.radarr_enabled = true;
        cfg.lidarr_enabled = true;
        cfg.sonarr_api_key = "sonarr-key".into();
        cfg.radarr_api_key = "radarr-key".into();
        cfg.lidarr_api_key = "lidarr-key".into();
        cfg.qbittorrent_mode = Mode::External;
        cfg.qbittorrent_external_url = "http://192.168.100.46:8080".into();
        cfg.qbittorrent_external_username = "wrong-user".into();
        cfg.qbittorrent_password = "wrong-pass".into();
        let app = App {
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::new(dir.clone())
                .with_binary("/nonexistent/podman-nyams-test"),
            cfg,
            install_dir: dir.clone(),
        };
        (app, dir)
    }

    /// External this-machine target matching `adopt_app` (stale LAN
    /// IP entered, verification via loopback).
    fn external_target() -> QbitTarget {
        QbitTarget {
            entered_host: "192.168.100.46".into(),
            port: 8080,
            use_ssl: false,
            url_base: String::new(),
            username: "wrong-user".into(),
            password: "wrong-pass".into(),
            this_machine: true,
            verify_base: "http://127.0.0.1:8080".into(),
            mapping: Err("no mapping in test".into()),
            local: false,
            session_cookie: None,
        }
    }

    fn local_target() -> QbitTarget {
        QbitTarget {
            entered_host: "127.0.0.1".into(),
            port: LOCAL_QBIT_PORT,
            use_ssl: false,
            url_base: String::new(),
            username: LOCAL_QBIT_USER.into(),
            password: "wrong-pass".into(),
            this_machine: true,
            verify_base: format!("http://127.0.0.1:{LOCAL_QBIT_PORT}"),
            mapping: Ok(("/data/downloads".into(), "/data/downloads".into())),
            local: true,
            session_cookie: None,
        }
    }

    #[test]
    fn user_scenario_adopts_sonarr_stored_credentials() {
        // .env pair rejected; Sonarr holds a managed client with the
        // same wrong pair (written by nyams from .env) plus the
        // user's legacy client with the working pair. Radarr also
        // has a candidate and must never even be read: Sonarr first,
        // one candidate, one adoption attempt.
        let (mut app, dir) = adopt_app("user");
        let mock = Arc::new(
            MockTransport::new("stored-user", "stored-pass-xyz").with_clients(vec![
                (
                    "127.0.0.1:8989",
                    clients_json(&[
                        client_json(
                            MANAGED_CLIENT_NAME,
                            "host.containers.internal",
                            8080,
                            "wrong-user",
                            "wrong-pass",
                        ),
                        client_json(
                            "My qBit",
                            "192.168.100.46",
                            8080,
                            "stored-user",
                            "stored-pass-xyz",
                        ),
                    ]),
                ),
                (
                    "127.0.0.1:7878",
                    clients_json(&[client_json(
                        "Radarr qBit",
                        "192.168.100.46",
                        8080,
                        "radarr-user",
                        "radarr-pass",
                    )]),
                ),
            ]),
        );
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);

        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("adopted the credentials stored in Sonarr"), "{line}");
        assert!(!line.contains("stored-pass-xyz"), "password in report: {line}");
        assert!(!report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 2, "one .env attempt + one adoption");
        assert!(!mock.requested("127.0.0.1:7878"), "Radarr read after Sonarr hit");
        let target = target.unwrap();
        assert_eq!(target.username, "stored-user");
        assert_eq!(target.password, "stored-pass-xyz");
        // Canonical password + username updated; no legacy duplicate.
        assert_eq!(app.cfg.qbittorrent_external_username, "stored-user");
        assert_eq!(app.cfg.qbittorrent_password, "stored-pass-xyz");
        let env = std::fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("QBITTORRENT_EXTERNAL_USERNAME=\"stored-user\""), "{env}");
        assert!(!env.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{env}");
        assert!(env.contains("QBITTORRENT_PASSWORD=\"stored-pass-xyz\""), "{env}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(".env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, ".env mode {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sonarr_absent_falls_to_radarr_then_lidarr() {
        // Sonarr disabled: Radarr is the source.
        let (mut app, dir) = adopt_app("radarr");
        app.cfg.sonarr_enabled = false;
        let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
            vec![(
                "127.0.0.1:7878",
                clients_json(&[client_json(
                    "qBit",
                    "host.containers.internal",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("stored in Radarr"), "{line}");
        assert_eq!(mock.login_attempts(), 2);
        let _ = std::fs::remove_dir_all(&dir);

        // Sonarr has no qBit client, Radarr's API key is rejected:
        // Lidarr is the source. Reading further apps is free; the
        // login attempt is still exactly one.
        let (mut app, dir) = adopt_app("lidarr");
        let mut mock = MockTransport::new("stored-user", "stored-pass").with_clients(vec![
            ("127.0.0.1:8989", "[]".to_string()),
            (
                "127.0.0.1:8686",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            ),
        ]);
        mock.auth_down = vec!["127.0.0.1:7878"];
        let mock = Arc::new(mock);
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("stored in Lidarr"), "{line}");
        assert_eq!(mock.login_attempts(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adoption_login_goes_to_strongest_candidate_across_apps() {
        // Sonarr holds only a stale-private-IP candidate (tier 2,
        // wrong pair); Radarr holds the exact-entered-host foreign
        // enabled client (tier 0, working pair). The single
        // adoption login must go to Radarr's candidate, not burn
        // itself on Sonarr's weaker one just for being first.
        let (mut app, dir) = adopt_app("ranking");
        let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
            vec![
                (
                    "127.0.0.1:8989",
                    clients_json(&[client_json(
                        "qBit",
                        "192.168.100.99",
                        8080,
                        "stale-user",
                        "stale-pass",
                    )]),
                ),
                (
                    "127.0.0.1:7878",
                    clients_json(&[client_json(
                        "qBit",
                        "192.168.100.46",
                        8080,
                        "stored-user",
                        "stored-pass",
                    )]),
                ),
            ],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("stored in Radarr"), "{line}");
        assert_eq!(mock.login_attempts(), 2, "one .env attempt + one adoption");
        assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_qbit_categories_created_edited_and_custom_kept() {
        // tv missing -> created with save path; movies present
        // with no save path -> edited; music has a user's explicit
        // path -> kept, never overwritten. No login is spent: the
        // proven session cookie is reused.
        let (app, dir) = adopt_app("categories");
        let mock = Arc::new(
            MockTransport::new("admin", "stored-pass").with_categories(
                r#"{"movies":{"name":"movies","savePath":""},"music":{"name":"music","savePath":"/custom/music"}}"#,
            ),
        );
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = local_target();
        target.session_cookie = Some("SID=abc".to_string());
        let mut categories = std::collections::BTreeMap::new();
        for cat in ["tv", "movies", "music"] {
            categories.insert(cat.to_string(), format!("/data/torrents/{cat}"));
        }
        let desired = DesiredState {
            tv_root: "/data/media/tv".into(),
            movies_root: "/data/media/movies".into(),
            music_root: "/data/media/music".into(),
            torrent_save_root: "/data/torrents".into(),
            categories,
            services: Vec::new(),
            lan_exposed: Vec::new(),
        };
        let line = ensure_qbit_categories(&app, &target, &desired, &t)
            .expect("category line");
        assert!(line.contains("created tv -> /data/torrents/tv"), "{line}");
        assert!(line.contains("set movies save path"), "{line}");
        assert!(line.contains("kept existing save path for music (/custom/music)"), "{line}");
        assert_eq!(mock.login_attempts(), 0, "cookie reused, no second login");
        assert!(mock.requested("/api/v2/torrents/createCategory"));
        assert!(mock.requested("/api/v2/torrents/editCategory"));
        // External qBit / unproven login: categories untouched.
        let mut external = external_target();
        external.session_cookie = Some("SID=abc".to_string());
        assert!(ensure_qbit_categories(&app, &external, &desired, &t).is_none());
        target.session_cookie = None;
        assert!(ensure_qbit_categories(&app, &target, &desired, &t).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_arr_credentials_are_never_read_or_adopted() {
        // All three Arr apps external (another machine), each
        // storing a perfect candidate for the entered host with
        // credentials qBittorrent would accept. None may even be
        // read: a foreign Arr's stored pair must never be sent to
        // or adopted for this qBittorrent.
        let (mut app, dir) = adopt_app("external-arr");
        app.cfg.sonarr_mode = Mode::External;
        app.cfg.sonarr_external_url = "http://nas.local:8989".into();
        app.cfg.sonarr_external_api_key = "nas-sonarr-key".into();
        app.cfg.radarr_mode = Mode::External;
        app.cfg.radarr_external_url = "http://nas.local:7878".into();
        app.cfg.radarr_external_api_key = "nas-radarr-key".into();
        app.cfg.lidarr_mode = Mode::External;
        app.cfg.lidarr_external_url = "http://nas.local:8686".into();
        app.cfg.lidarr_external_api_key = "nas-lidarr-key".into();
        let candidate = clients_json(&[client_json(
            "qBit",
            "192.168.100.46",
            8080,
            "stored-user",
            "stored-pass-xyz",
        )]);
        let mock = Arc::new(
            MockTransport::new("stored-user", "stored-pass-xyz").with_clients(vec![
                ("nas.local:8989", candidate.clone()),
                ("nas.local:7878", candidate.clone()),
                ("nas.local:8686", candidate),
            ]),
        );
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(
            line.contains("Sonarr external, not read for credential adoption"),
            "{line}"
        );
        assert!(!line.contains("stored-pass-xyz"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 1, "only the .env attempt");
        assert!(!mock.requested("nas.local"), "external Arr was read");
        assert!(!mock.requested("/downloadclient"), "external Arr was read");
        assert_eq!(app.cfg.qbittorrent_password, "wrong-pass");
        assert!(!dir.join(".env").exists(), "foreign credentials saved");
        let _ = std::fs::remove_dir_all(&dir);

        // The gate is the mode, not the URL: an external-mode Arr
        // entered by a loopback address is still not proven to run
        // on this machine and is not read either.
        let (mut app, dir) = adopt_app("external-loopback-arr");
        app.cfg.sonarr_mode = Mode::External;
        app.cfg.sonarr_external_url = "http://127.0.0.1:8989".into();
        app.cfg.sonarr_external_api_key = "sonarr-key".into();
        app.cfg.radarr_enabled = false;
        app.cfg.lidarr_enabled = false;
        let mock = Arc::new(
            MockTransport::new("stored-user", "stored-pass").with_clients(vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            )]),
        );
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert_eq!(mock.login_attempts(), 1, "only the .env attempt");
        assert!(
            !mock.requested("127.0.0.1:8989"),
            "external-mode Arr read despite loopback URL"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_sonarr_skipped_local_radarr_still_adopts() {
        // Mixed stack: Sonarr external with a candidate that would
        // be accepted, Radarr local with the real one. Sonarr is
        // not read; adoption falls through to the local app.
        let (mut app, dir) = adopt_app("external-mixed");
        app.cfg.sonarr_mode = Mode::External;
        app.cfg.sonarr_external_url = "http://nas.local:8989".into();
        app.cfg.sonarr_external_api_key = "nas-sonarr-key".into();
        let mock = Arc::new(
            MockTransport::new("stored-user", "stored-pass").with_clients(vec![
                (
                    "nas.local:8989",
                    clients_json(&[client_json(
                        "qBit",
                        "192.168.100.46",
                        8080,
                        "stored-user",
                        "stored-pass",
                    )]),
                ),
                (
                    "127.0.0.1:7878",
                    clients_json(&[client_json(
                        "qBit",
                        "host.containers.internal",
                        8080,
                        "stored-user",
                        "stored-pass",
                    )]),
                ),
            ]),
        );
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("adopted the credentials stored in Radarr"), "{line}");
        assert_eq!(mock.login_attempts(), 2, "one .env attempt + one adoption");
        assert!(!mock.requested("nas.local"), "external Sonarr was read");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stored_candidate_requires_same_port_ssl_and_url_base() {
        // Same host, but a different scheme, a different
        // reverse-proxy path, or no port at all: a different
        // qBittorrent instance, whose credentials must not be
        // tried against this one.
        let variant = |port: Option<u16>, use_ssl: bool, url_base: &str| {
            let clients: Vec<serde_json::Map<String, serde_json::Value>> =
                serde_json::from_value(serde_json::json!([{
                    "id": 7, "name": "qBit", "enable": true,
                    "implementation": "QBittorrent",
                    "fields": [
                        {"name": "host", "value": "192.168.100.46"},
                        {"name": "port", "value": port},
                        {"name": "useSsl", "value": use_ssl},
                        {"name": "urlBase", "value": url_base},
                        {"name": "username", "value": "stored-user"},
                        {"name": "password", "value": "stored-pass"},
                    ]
                }]))
                .unwrap();
            stored_qbit_candidate(ArrKind::Sonarr, &clients, &external_target(), &[])
        };
        for (port, use_ssl, url_base) in [
            (Some(8080), true, ""),
            (Some(8080), false, "/other-qbit"),
            (None, false, ""),
        ] {
            let err = variant(port, use_ssl, url_base).unwrap_err();
            assert!(
                err.contains("points at this qBittorrent"),
                "port={port:?} useSsl={use_ssl} urlBase={url_base:?}: {err}"
            );
        }
        // Control: identical identity (a lone "/" base is no base)
        // is still adoptable.
        assert!(variant(Some(8080), false, "/").is_ok());
    }

    #[test]
    fn adopted_credentials_rejected_stops_no_second_candidate() {
        let (mut app, dir) = adopt_app("rejected");
        let mock = Arc::new(
            MockTransport::new("nobody", "no-pass").with_clients(vec![
                (
                    "127.0.0.1:8989",
                    clients_json(&[client_json(
                        "qBit",
                        "192.168.100.46",
                        8080,
                        "stored-user",
                        "stored-pass-xyz",
                    )]),
                ),
                (
                    "127.0.0.1:7878",
                    clients_json(&[client_json(
                        "qBit",
                        "192.168.100.46",
                        8080,
                        "radarr-user",
                        "radarr-pass",
                    )]),
                ),
            ]),
        );
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("were also rejected"), "{line}");
        assert!(line.contains("no further logins attempted"), "{line}");
        assert!(!line.contains("stored-pass-xyz"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 2, "no brute force across apps");
        assert!(!mock.requested("127.0.0.1:7878"));
        // Nothing adopted, nothing saved.
        assert_eq!(app.cfg.qbittorrent_password, "wrong-pass");
        assert!(!dir.join(".env").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopted_attempt_banned_stops_with_exact_restart() {
        let (mut app, dir) = adopt_app("adopt-ban");
        let mut mock = MockTransport::new("stored-user", "stored-pass").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        )]);
        mock.ban_from_attempt = Some(2);
        let mock = Arc::new(mock);
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("IP ban"), "{line}");
        assert!(
            line.contains("restart qBittorrent on the machine it runs on"),
            "{line}"
        );
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn initial_ban_never_attempts_adoption() {
        // External: exact restart instruction for its machine, and
        // the Arr apps are not even read for credentials.
        let (mut app, dir) = adopt_app("ban");
        let mut mock = MockTransport::new("stored-user", "stored-pass").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        )]);
        mock.ban_from_attempt = Some(1);
        let mock = Arc::new(mock);
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("no credential adoption attempted"), "{line}");
        assert!(
            line.contains("restart qBittorrent on the machine it runs on"),
            "{line}"
        );
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 1);
        assert!(!mock.requested("/downloadclient"), "Arr read despite ban");
        let _ = std::fs::remove_dir_all(&dir);

        // Local container: the exact nyams command.
        let (mut app, dir) = adopt_app("ban-local");
        app.cfg.qbittorrent_mode = Mode::Local;
        let mut mock = MockTransport::new("admin", "stored-pass");
        mock.ban_from_attempt = Some(1);
        let mock = Arc::new(mock);
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(local_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("run `nyams restart qbittorrent`"), "{line}");
        assert_eq!(mock.login_attempts(), 1);
        assert!(!mock.requested("/downloadclient"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn initial_unreachable_never_attempts_adoption() {
        let (mut app, dir) = adopt_app("unreachable");
        let mut mock = MockTransport::new("stored-user", "stored-pass");
        mock.qbit_unreachable = true;
        let mock = Arc::new(mock);
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        // Unreachable proves nothing about credentials: unproven
        // credentials are never written to an Arr app, no adoption
        // is attempted, and no cooldown is recorded (reachability
        // can heal without a config change, so the next start
        // retries the login).
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("credentials unproven"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 1);
        assert!(!mock.requested("/downloadclient"));
        let (line2, gate2) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate2, QbitGate::BlockClientWrites(_)), "{line2}");
        assert_eq!(mock.login_attempts(), 2, "unreachable is not cooled down");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identical_or_foreign_stored_credentials_are_not_tried() {
        // Stored pair identical to .env: retrying it only counts
        // towards a ban.
        let (mut app, dir) = adopt_app("identical");
        let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "wrong-user",
                    "wrong-pass",
                )]),
            )],
        ));
        // Radarr/Lidarr have nothing either.
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("identical to .env"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 1);
        let _ = std::fs::remove_dir_all(&dir);

        // A client for a different qBittorrent (other host, or the
        // entered host on another port) never donates credentials.
        let (mut app, dir) = adopt_app("foreign");
        let mut target = external_target();
        target.entered_host = "nas.local".into();
        target.this_machine = false;
        target.verify_base = "http://nas.local:8080".into();
        let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[
                    client_json("NAS qBit", "192.168.1.99", 8080, "stored-user", "stored-pass"),
                    client_json("Other port", "nas.local", 9999, "stored-user", "stored-pass"),
                ]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(target);
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert_eq!(mock.login_attempts(), 1);
        let _ = std::fs::remove_dir_all(&dir);

        // Masked/empty stored passwords are not credentials.
        let clients: Vec<serde_json::Map<String, serde_json::Value>> =
            serde_json::from_str(&clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "********",
            )]))
            .unwrap();
        let err = stored_qbit_candidate(
            ArrKind::Sonarr,
            &clients,
            &external_target(),
            &[],
        )
        .unwrap_err();
        assert!(err.contains("empty or masked"), "{err}");
    }

    #[test]
    fn empty_env_credentials_adopt_with_the_single_attempt() {
        let (mut app, dir) = adopt_app("empty-env");
        app.cfg.qbittorrent_external_username = String::new();
        app.cfg.qbittorrent_password = String::new();
        let mut target = external_target();
        target.username = String::new();
        target.password = String::new();
        let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(target);
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert_eq!(mock.login_attempts(), 1, "adoption is the only attempt");
        assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
        let _ = std::fs::remove_dir_all(&dir);

        // No candidate + empty external pair: zero logins burned,
        // and the unset (unproven) credentials block client writes
        // instead of being written over a stored pair on the guess
        // that auth is bypassed.
        let (mut app, dir) = adopt_app("empty-none");
        let mut target = external_target();
        target.username = String::new();
        target.password = String::new();
        let mock = Arc::new(MockTransport::new("stored-user", "stored-pass"));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(target);
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(
            line.contains("login not verified (external username/password not both set)"),
            "{line}"
        );
        assert!(!report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_adoption_updates_canonical_password_only() {
        let (mut app, dir) = adopt_app("local");
        app.cfg.qbittorrent_mode = Mode::Local;
        app.cfg.qbittorrent_password = "wrong-pass".into();
        let mock = Arc::new(MockTransport::new("admin", "stored-pass").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "qbittorrent",
                LOCAL_QBIT_PORT,
                "admin",
                "stored-pass",
            )]),
        )]));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(local_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("updated QBITTORRENT_PASSWORD in .env"), "{line}");
        assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
        assert_eq!(mock.login_attempts(), 2);
        let _ = std::fs::remove_dir_all(&dir);

        // Non-admin WebUI user: adopted for this run, password
        // saved, and the report says why it will re-adopt.
        let (mut app, dir) = adopt_app("local-user");
        app.cfg.qbittorrent_mode = Mode::Local;
        let mock = Arc::new(MockTransport::new("pedi", "stored-pass").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "127.0.0.1",
                LOCAL_QBIT_PORT,
                "pedi",
                "stored-pass",
            )]),
        )]));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(local_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("adopted username is not `admin`"), "{line}");
        assert_eq!(target.unwrap().username, "pedi");
        assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adoption_save_failure_proceeds_with_proven_credentials() {
        let (mut app, dir) = adopt_app("save-fail");
        app.env_path = dir.clone(); // a directory: save must fail
        let mock = Arc::new(
            MockTransport::new("stored-user", "stored-pass-xyz").with_clients(vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass-xyz",
                )]),
            )]),
        );
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert!(line.contains("in .env failed"), "{line}");
        assert!(!line.contains("stored-pass-xyz"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(target.unwrap().password, "stored-pass-xyz");
        assert_eq!(app.cfg.qbittorrent_password, "stored-pass-xyz");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_password_fields_unify_to_canonical() {
        // Config load is the one place the legacy alias is resolved:
        // canonical QBITTORRENT_PASSWORD wins when both are set and
        // differ (external mode too), the alias is adopted only when
        // canonical is empty/absent, and qbit_target then reads the
        // canonical field alone.
        let (mut app, dir) = adopt_app("precedence");
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "UTC".into(),
        };
        let desired = DesiredState {
            tv_root: "/data/Series".into(),
            movies_root: "/data/Movies".into(),
            music_root: "/data/Music".into(),
            torrent_save_root: "/data/downloads".into(),
            categories: std::collections::BTreeMap::new(),
            services: Vec::new(),
            lan_exposed: Vec::new(),
        };
        for (env, want) in [
            (
                "QBITTORRENT_EXTERNAL_PASSWORD=same-pass\nQBITTORRENT_PASSWORD=same-pass\n",
                "same-pass",
            ),
            (
                "QBITTORRENT_EXTERNAL_PASSWORD=external-pass\nQBITTORRENT_PASSWORD=canonical-pass\n",
                "canonical-pass",
            ),
            ("QBITTORRENT_EXTERNAL_PASSWORD=external-pass\n", "external-pass"),
            ("QBITTORRENT_PASSWORD=canonical-pass\n", "canonical-pass"),
        ] {
            let text = format!(
                "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
                 QBITTORRENT_EXTERNAL_USERNAME=pedi\n{env}"
            );
            app.cfg = nyams_config::Config::from_str(&text, ".env", &ctx).unwrap();
            let target = qbit_target(&app, &desired).unwrap();
            assert_eq!(target.password, want, "{env}");
            assert_eq!(target.username, "pedi");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adoption_debug_output_redacts_passwords() {
        let target = external_target();
        let debug = format!("{target:?}");
        assert!(!debug.contains("wrong-pass"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        let candidate = AdoptCandidate {
            source: ArrKind::Sonarr,
            rank: (0, 0, 0),
            username: "stored-user".into(),
            password: Secret::new("stored-pass-xyz"),
        };
        let debug = format!("{candidate:?}");
        assert!(!debug.contains("stored-pass-xyz"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }

    #[test]
    fn repeated_starts_do_not_relogin_or_reban() {
        // Start 1: .env pair rejected, stored candidate also
        // rejected. Start 2 (same config): zero qBit logins — the
        // persisted cooldown covers both pairs. Fixing .env
        // (config change) retries immediately and clears state.
        let (mut app, dir) = adopt_app("cooldown");
        let mock = Arc::new(MockTransport::new("real-user", "real-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert_eq!(mock.login_attempts(), 2, "env + one adoption attempt");
        assert!(
            crate::qbit_state::state_path(&dir).exists(),
            "failure state persisted"
        );

        // Second start, unchanged config: no login at all.
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("login cooldown"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(mock.login_attempts(), 2, "cooldown must not re-login");

        // Config change: corrected .env pair logs in at once,
        // succeeds, and clears the records for this qBittorrent.
        let mut fixed = external_target();
        fixed.username = "real-user".into();
        fixed.password = "real-pass".into();
        let mut target = Ok(fixed);
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert_eq!(gate, QbitGate::Proceed, "{line}");
        assert_eq!(mock.login_attempts(), 3);
        let state = QbitState::load(&dir);
        let fp = login_fingerprint("http://127.0.0.1:8080", "wrong-user", "wrong-pass");
        assert!(state.cooldown_remaining(&fp, now_unix()).is_none());
        let _ = std::fs::remove_dir_all(&dir);

        // Ban: second start does not even read Arr clients, let
        // alone log in; the line names the escape hatch.
        let (mut app, dir) = adopt_app("cooldown-ban");
        let mut mock = MockTransport::new("stored-user", "stored-pass");
        mock.ban_from_attempt = Some(1);
        let mock = Arc::new(mock);
        let t: Arc<dyn Transport> = mock.clone();
        let mut target = Ok(external_target());
        let (line, _) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(line.contains("IP banned"), "{line}");
        let mut target = Ok(external_target());
        let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
        assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
        assert!(line.contains("ban cooldown"), "{line}");
        assert!(line.contains("qbit-state.json"), "{line}");
        assert_eq!(mock.login_attempts(), 1, "banned pair never retried");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn desired_client(kind: ArrKind) -> DesiredClient {
        DesiredClient {
            host: "host.containers.internal".into(),
            port: 8080,
            use_ssl: false,
            url_base: String::new(),
            username: "pedi".into(),
            password: Secret::new("proven-pass"),
            category: kind.category_field().1.to_string(),
            this_machine: true,
        }
    }

    #[test]
    fn masked_managed_client_skips_put_every_start() {
        // Sonarr v3 shape: stored password masked in GET. First
        // apply PUTs once and records the fingerprint; the second
        // start no-ops with zero writes. A desired change (new
        // password) forces a real PUT again.
        let (app, dir) = adopt_app("masked-noop");
        let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    MANAGED_CLIENT_NAME,
                    "host.containers.internal",
                    8080,
                    "pedi",
                    "********",
                )]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let client = ArrClient::new(
            t,
            "http://127.0.0.1:8989",
            Secret::new("sonarr-key"),
            ArrKind::Sonarr,
        );
        let state = shared_qbit_state(&app);
        let desired = desired_client(ArrKind::Sonarr);
        let line = apply_download_client_inner(
            &client,
            ArrKind::Sonarr,
            &desired,
            &QbitGate::Proceed,
            &state,
            Duration::ZERO,
            |_| {},
        );
        assert!(line.contains("already correct"), "{line}");
        assert_eq!(mock.client_writes(), 0, "masked planner no-op, no PUT");

        let line = apply_download_client_inner(
            &client,
            ArrKind::Sonarr,
            &desired,
            &QbitGate::Proceed,
            &state,
            Duration::ZERO,
            |_| {},
        );
        assert!(line.contains("already correct"), "{line}");
        assert_eq!(mock.client_writes(), 0, "no PUT on later starts");

        // Password rotation in .env: fingerprint differs, PUT again.
        let mut rotated = desired_client(ArrKind::Sonarr);
        rotated.password = Secret::new("rotated-pass");
        let line = apply_download_client_inner(
            &client,
            ArrKind::Sonarr,
            &rotated,
            &QbitGate::Proceed,
            &state,
            Duration::ZERO,
            |_| {},
        );
        assert!(line.contains("updated"), "{line}");
        assert_eq!(mock.client_writes(), 1, "rotation forces one PUT");

        // Readable-but-different stored password (Lidarr shape)
        // is never masked-no-opped, fingerprint or not.
        let actual: Vec<serde_json::Map<String, serde_json::Value>> =
            serde_json::from_str(&clients_json(&[client_json(
                MANAGED_CLIENT_NAME,
                "host.containers.internal",
                8080,
                "pedi",
                "someone-elses-pass",
            )]))
            .unwrap();
        assert!(!managed_client_masked_noop(
            ArrKind::Sonarr,
            &desired,
            &actual
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocked_gate_never_writes_unproven_credentials() {
        // Drifted managed client + blocked gate: no PUT, skip line
        // carries the reason. Already-correct client + blocked
        // gate: reported correct, still no write.
        let (app, dir) = adopt_app("blocked-gate");
        let gate = QbitGate::BlockClientWrites("unproven in test".to_string());
        let state = shared_qbit_state(&app);
        let desired = desired_client(ArrKind::Sonarr);

        let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    MANAGED_CLIENT_NAME,
                    "192.168.100.46",
                    8080,
                    "pedi",
                    "********",
                )]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let client = ArrClient::new(
            t,
            "http://127.0.0.1:8989",
            Secret::new("sonarr-key"),
            ArrKind::Sonarr,
        );
        let line = apply_download_client_inner(
            &client,
            ArrKind::Sonarr,
            &desired,
            &gate,
            &state,
            Duration::ZERO,
            |_| {},
        );
        assert!(line.contains("skipped: unproven in test"), "{line}");
        assert_eq!(mock.client_writes(), 0, "unproven creds never written");

        let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    MANAGED_CLIENT_NAME,
                    "host.containers.internal",
                    8080,
                    "pedi",
                    "proven-pass",
                )]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let client = ArrClient::new(
            t,
            "http://127.0.0.1:8989",
            Secret::new("sonarr-key"),
            ArrKind::Sonarr,
        );
        let line = apply_download_client_inner(
            &client,
            ArrKind::Sonarr,
            &desired,
            &gate,
            &state,
            Duration::ZERO,
            |_| {},
        );
        assert!(line.contains("already correct"), "{line}");
        assert_eq!(mock.client_writes(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_write_retries_unable_to_connect_then_succeeds() {
        // Proxy correction / DNS lag: first validation PUT fails
        // "Unable to connect", the retry lands. No real sleeping.
        let (app, dir) = adopt_app("client-retry");
        let mock = MockTransport::new("pedi", "proven-pass").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                MANAGED_CLIENT_NAME,
                "192.168.100.46",
                8080,
                "pedi",
                "********",
            )]),
        )]);
        *mock.client_write_failures.lock().unwrap() = 1;
        let mock = Arc::new(mock);
        let t: Arc<dyn Transport> = mock.clone();
        let client = ArrClient::new(
            t,
            "http://127.0.0.1:8989",
            Secret::new("sonarr-key"),
            ArrKind::Sonarr,
        );
        let state = shared_qbit_state(&app);
        let line = apply_download_client_inner(
            &client,
            ArrKind::Sonarr,
            &desired_client(ArrKind::Sonarr),
            &QbitGate::Proceed,
            &state,
            CLIENT_WRITE_RETRY_DEADLINE,
            |_| {},
        );
        assert!(line.contains("updated"), "{line}");
        assert!(line.contains("after 2 attempts"), "{line}");
        assert_eq!(mock.client_writes(), 2, "failed attempt plus retry");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn qbit_conf_hints_surface_login_breakers() {
        let healthy = "[Preferences]\nWebUI\\Username=admin\n            WebUI\\Password_PBKDF2=\"@ByteArray(c2FsdA==:aGFzaA==)\"\n            WebUI\\Port=8081\nWebUI\\HostHeaderValidation=false\n";
        assert!(qbit_conf_hints(healthy, 8081).is_empty());

        let broken = "[Preferences]\nWebUI\\Username=pedi\n            WebUI\\Port=9999\nWebUI\\HostHeaderValidation=true\n            WebUI\\AuthSubnetWhitelistEnabled=true\n";
        let hints = qbit_conf_hints(broken, 8081).join("; ");
        assert!(hints.contains("Password_PBKDF2"), "{hints}");
        assert!(hints.contains("Username is"), "{hints}");
        assert!(hints.contains("Port is 9999"), "{hints}");
        assert!(hints.contains("HostHeaderValidation"), "{hints}");
        assert!(hints.contains("AuthSubnetWhitelist"), "{hints}");
        assert!(!hints.contains("aGFzaA"), "hash never shown: {hints}");
    }

    #[test]
    fn masked_prowlarr_application_is_noop_candidate() {
        let desired = DesiredApplication {
            kind: ArrKind::Sonarr,
            app_url: "http://sonarr:8989".into(),
            prowlarr_url: "http://prowlarr:9696".into(),
            api_key: Secret::new("sonarr-key"),
        };
        let actual: Vec<serde_json::Map<String, serde_json::Value>> =
            serde_json::from_value(serde_json::json!([{
                "id": 3,
                "name": "Sonarr (NYAMS)",
                "syncLevel": "fullSync",
                "fields": [
                    {"name": "prowlarrUrl", "value": "http://prowlarr:9696"},
                    {"name": "baseUrl", "value": "http://sonarr:8989"},
                    {"name": "apiKey", "value": "********"},
                    {"name": "syncCategories", "value": [5000, 5010, 5020, 5030, 5040, 5045, 5050, 5060, 5070, 5080]},
                ]
            }]))
            .unwrap();
        assert!(managed_application_masked_noop(&desired, &actual));
        // A readable different key, or drifted URL, is not a no-op.
        let mut drifted = desired_application_fingerprint(&desired);
        drifted.push('x');
        assert_ne!(drifted, desired_application_fingerprint(&desired));
    }

    #[test]
    fn empty_secret_is_not_masked() {
        let value = |s: &str| serde_json::Value::String(s.to_string());
        assert!(secret_field_masked(Some(&value("********"))));
        // Cleared/short/absent secrets are verifiably wrong, not
        // masked: they must force the repairing PUT.
        assert!(!secret_field_masked(Some(&value(""))));
        assert!(!secret_field_masked(Some(&value("*"))));
        assert!(!secret_field_masked(Some(&value("***"))));
        assert!(!secret_field_masked(Some(&value("hunter2"))));
        assert!(!secret_field_masked(None));
    }

    #[test]
    fn doctor_recorded_ban_cooldown_is_honoured() {
        let now = 1_700_000_000;
        let bases = vec!["http://127.0.0.1:8081".to_string()];
        let banned = r#"{"loginFailures":[{"fingerprint":"doctor:http://127.0.0.1:8081","verifyBase":"http://127.0.0.1:8081","kind":"banned","atUnix":1699999940}]}"#;
        assert_eq!(
            doctor_ban_remaining_in_state(banned, &bases, now),
            Some(60 * 60 - 60)
        );
        // Doctor rejected records are doctor's cooldown only;
        // reconcile's fingerprint gate handles starts.
        let rejected = banned.replace("banned", "rejected");
        assert_eq!(doctor_ban_remaining_in_state(&rejected, &bases, now), None);
        // Expired / other base / corrupt: no block.
        assert_eq!(
            doctor_ban_remaining_in_state(banned, &bases, now + 60 * 60),
            None
        );
        assert_eq!(
            doctor_ban_remaining_in_state(
                banned,
                &["http://nas.local:8080".to_string()],
                now
            ),
            None
        );
        assert_eq!(doctor_ban_remaining_in_state("garbage", &bases, now), None);
    }

    #[test]
    fn prowlarr_indexer_sync_only_when_changed() {
        assert!(prowlarr_should_trigger_sync(1, 1));
        assert!(prowlarr_should_trigger_sync(3, 1));
        // All already correct: no sync side effect on a no-op run.
        assert!(!prowlarr_should_trigger_sync(3, 0));
        assert!(!prowlarr_should_trigger_sync(0, 0));
    }

    #[test]
    fn bazarr_yaml_sections_heal_rotation_and_preserve_rest() {
        // Seed-once shape with a rotated-away Sonarr key, wrong
        // use flags, and user-owned sections that must survive.
        let yaml = "auth:\n  apikey: bazarr-key\n  type: null\ngeneral:\n  use_sonarr: true\n  use_radarr: true\n  theme: dark\nsonarr:\n  ip: sonarr\n  port: 8989\n  apikey: old-rotated-key\n  base_url: ''\n  ssl: false\nradarr:\n  ip: radarr\n  port: 7878\n  apikey: radarr-key\n  base_url: ''\n  ssl: false\nsubtitles:\n  language: en\n";
        let sections = vec![
            (
                "general".to_string(),
                vec![
                    ("use_sonarr".to_string(), "true".to_string()),
                    ("use_radarr".to_string(), "false".to_string()),
                ],
            ),
            (
                "sonarr".to_string(),
                vec![
                    ("ip".to_string(), yaml_quote("nas.local")),
                    ("port".to_string(), "8990".to_string()),
                    ("apikey".to_string(), yaml_quote("new:key#1")),
                    ("base_url".to_string(), yaml_quote("/sonarr")),
                    ("ssl".to_string(), "true".to_string()),
                ],
            ),
        ];
        let updated = update_yaml_sections(yaml, &sections);
        assert!(updated.contains("apikey: 'new:key#1'"), "{updated}");
        assert!(!updated.contains("old-rotated-key"), "{updated}");
        assert!(updated.contains("use_radarr: false"), "{updated}");
        assert!(updated.contains("theme: dark"), "{updated}");
        assert!(updated.contains("language: en"), "{updated}");
        assert!(updated.contains("apikey: bazarr-key"), "{updated}");
        // Idempotent: applying again changes nothing.
        assert_eq!(update_yaml_sections(&updated, &sections), updated);
        // Missing section is appended; missing keys are inserted.
        let sparse = "general:\n  use_sonarr: false\n";
        let updated = update_yaml_sections(sparse, &sections);
        assert!(updated.contains("use_sonarr: true"), "{updated}");
        assert!(updated.contains("sonarr:\n  ip: 'nas.local'"), "{updated}");
        assert_eq!(update_yaml_sections(&updated, &sections), updated);
    }

    #[test]
    fn bazarr_desired_sections_external_and_disabled() {
        let (mut app, dir) = adopt_app("bazarr-desired");
        app.cfg.sonarr_mode = Mode::External;
        app.cfg.sonarr_external_url = "https://nas.local:8990/sonarr".into();
        app.cfg.sonarr_external_api_key = "ext-sonarr-key".into();
        app.cfg.radarr_enabled = false;
        let sections = bazarr_desired_sections(&app, false).unwrap();
        let general = &sections[0].1;
        assert!(general.contains(&("use_sonarr".into(), "true".into())));
        assert!(general.contains(&("use_radarr".into(), "false".into())));
        // External Sonarr wired verbatim (https host kept), disabled
        // Radarr gets no managed section.
        assert_eq!(sections.len(), 2, "{sections:?}");
        let sonarr = &sections[1].1;
        assert!(sonarr.contains(&("ip".into(), "'nas.local'".into())));
        assert!(sonarr.contains(&("port".into(), "8990".into())));
        assert!(sonarr.contains(&("apikey".into(), "'ext-sonarr-key'".into())));
        assert!(sonarr.contains(&("base_url".into(), "'/sonarr'".into())));
        assert!(sonarr.contains(&("ssl".into(), "true".into())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------ Bazarr auto-restart

    /// Scripted Bazarr API: `Some(status)` answers it, `None` is
    /// unreachable. Records (url, headers) per probe.
    struct BazarrTransport {
        status: Option<u16>,
        seen: Mutex<Vec<(String, String)>>,
    }

    impl BazarrTransport {
        fn new(status: Option<u16>) -> Arc<Self> {
            Arc::new(BazarrTransport {
                status,
                seen: Mutex::new(Vec::new()),
            })
        }
        fn probes(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    impl Transport for BazarrTransport {
        fn request(
            &self,
            _service: &'static str,
            _method: &str,
            url: &str,
            headers: &[(&str, &str)],
            _body: Option<&[u8]>,
            _timeout: Duration,
        ) -> Result<nyams_arr::Response, ApiError> {
            self.seen.lock().unwrap().push((
                url.to_string(),
                headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
            match self.status {
                Some(status) => Ok(nyams_arr::Response {
                    status,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                }),
                None => Err(ApiError::Unreachable {
                    service: "Bazarr",
                    url: url.to_string(),
                    source: "connection refused".to_string(),
                }),
            }
        }
    }

    fn bazarr_ps_json(state: &str) -> String {
        format!(
            r#"[{{"Id":"bz1","Names":["/bazarr"],"State":"{state}","Status":"x","Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"bazarr"}}}}]"#
        )
    }

    /// Local enabled Bazarr with stale wiring on disk and a fake
    /// podman serving `state` (`None` = no container) and logging
    /// every argv. Marker files in the install dir steer the fake:
    /// `restart-fails` makes `compose restart` exit 1,
    /// `ps-after.json` replaces the ps output after a restart.
    fn bazarr_app(tag: &str, state: Option<&str>) -> (App, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let (mut app, dir) = adopt_app(tag);
        app.cfg.bazarr_enabled = true;
        app.cfg.bazarr_mode = Mode::Local;
        app.cfg.bazarr_api_key = "bazarr-key".into();
        let config_dir = dir.join("config/bazarr/config");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.yaml"),
            "auth:\n  apikey: bazarr-key\ngeneral:\n  use_sonarr: false\n  \
             use_radarr: false\nsonarr:\n  ip: sonarr\n  port: 8989\n  \
             apikey: old-sonarr-key\n  base_url: ''\n  ssl: false\nradarr:\n  \
             ip: radarr\n  port: 7878\n  apikey: old-radarr-key\n  \
             base_url: ''\n  ssl: false\n",
        )
        .unwrap();
        std::fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
        std::fs::write(
            dir.join("ps.json"),
            state.map(bazarr_ps_json).unwrap_or_else(|| "[]".to_string()),
        )
        .unwrap();
        let script = dir.join("podman");
        let body = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{log}\"\n\
             case \"$1\" in\n\
             \x20 ps) cat \"{ps}\";;\n\
             \x20 inspect) echo bridge;;\n\
             \x20 compose)\n\
             \x20   if [ -f \"{dir}/restart-fails\" ]; then\n\
             \x20     echo 'Error: restart boom' >&2; exit 1\n\
             \x20   fi\n\
             \x20   if [ -f \"{dir}/ps-after.json\" ]; then\n\
             \x20     cp \"{dir}/ps-after.json\" \"{ps}\"\n\
             \x20   fi;;\n\
             esac\n",
            log = dir.join("podman.log").display(),
            ps = dir.join("ps.json").display(),
            dir = dir.display(),
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
        (app, dir)
    }

    fn bazarr_restarts(dir: &std::path::Path) -> usize {
        std::fs::read_to_string(dir.join("podman.log"))
            .unwrap_or_default()
            .matches("restart bazarr")
            .count()
    }

    #[test]
    fn bazarr_changed_running_restarts_and_verifies_api() {
        let (app, dir) = bazarr_app("bazarr-restart-ok", Some("running"));
        let api = BazarrTransport::new(Some(200));
        let t: Arc<dyn Transport> = api.clone();
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("wiring updated in config.yaml"), "{line}");
        assert!(line.contains("restarted Bazarr to apply"), "{line}");
        assert!(line.contains("API is answering on 127.0.0.1:6767"), "{line}");
        // Never the old hand-it-back-to-the-user instruction.
        assert!(!line.contains("restart Bazarr to apply:"), "{line}");
        assert!(!report_has_core_failure(&line), "{line}");
        assert_eq!(bazarr_restarts(&dir), 1);
        // API verified at the real endpoint with the Bazarr key.
        let seen = api.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].0, "http://127.0.0.1:6767/api/system/status");
        assert!(seen[0].1.contains("X-API-KEY: bazarr-key"), "{seen:?}");
        drop(seen);
        let yaml =
            std::fs::read_to_string(dir.join("config/bazarr/config/config.yaml")).unwrap();
        assert!(yaml.contains("sonarr-key"), "{yaml}");
        assert!(!yaml.contains("old-sonarr-key"), "{yaml}");

        // Unchanged on the next run: already correct, NO restart,
        // no API probe.
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("already correct"), "{line}");
        assert_eq!(bazarr_restarts(&dir), 1, "unchanged must not restart");
        assert_eq!(api.probes(), 1, "unchanged must not probe");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bazarr_changed_not_running_never_restarts() {
        // Exited: left stopped; wiring applies on next start.
        let (app, dir) = bazarr_app("bazarr-exited", Some("exited"));
        let api = BazarrTransport::new(Some(200));
        let t: Arc<dyn Transport> = api.clone();
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("wiring updated"), "{line}");
        assert!(line.contains("exited (not running)"), "{line}");
        assert!(line.contains("applies when it next starts"), "{line}");
        assert!(!report_has_core_failure(&line), "{line}");
        assert_eq!(bazarr_restarts(&dir), 0);
        assert_eq!(api.probes(), 0);
        let _ = std::fs::remove_dir_all(&dir);

        // Absent container: same, named as not created.
        let (app, dir) = bazarr_app("bazarr-absent", None);
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("not created"), "{line}");
        assert!(line.contains("applies when it next starts"), "{line}");
        assert_eq!(bazarr_restarts(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);

        // Paused: only a running container is auto-restarted; the
        // paused process still holds the old wiring, so say so.
        let (app, dir) = bazarr_app("bazarr-paused", Some("paused"));
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("paused"), "{line}");
        assert!(line.contains("nyams restart bazarr"), "{line}");
        assert_eq!(bazarr_restarts(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bazarr_restart_and_api_failures_are_honest_core_failures() {
        // Restart command itself fails.
        let (app, dir) = bazarr_app("bazarr-restart-fails", Some("running"));
        std::fs::write(dir.join("restart-fails"), "").unwrap();
        let api = BazarrTransport::new(Some(200));
        let t: Arc<dyn Transport> = api.clone();
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("wiring updated"), "{line}");
        assert!(line.contains("auto-restart failed"), "{line}");
        assert!(line.contains("restart boom"), "{line}");
        assert!(line.contains("fix: run `nyams restart bazarr`"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(api.probes(), 0, "no API probe when restart failed");
        let _ = std::fs::remove_dir_all(&dir);

        // Restart issued but the container is exited afterwards:
        // state verification catches it before any API claim.
        let (app, dir) = bazarr_app("bazarr-exits-after", Some("running"));
        std::fs::write(dir.join("ps-after.json"), bazarr_ps_json("exited")).unwrap();
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("auto-restart failed"), "{line}");
        assert!(line.contains("exited after restart"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(api.probes(), 0);
        let _ = std::fs::remove_dir_all(&dir);

        // Restarted and running, but the API never answers.
        let (app, dir) = bazarr_app("bazarr-api-down", Some("running"));
        let api = BazarrTransport::new(None);
        let t: Arc<dyn Transport> = api.clone();
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("restarted Bazarr to apply"), "{line}");
        assert!(line.contains("API verification failed"), "{line}");
        assert!(line.contains("connection refused"), "{line}");
        assert!(line.contains("nyams logs bazarr"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(bazarr_restarts(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);

        // API answering but rejecting the key: terminal, one probe,
        // exact fix; not claimed as verified.
        let (app, dir) = bazarr_app("bazarr-api-401", Some("running"));
        let api = BazarrTransport::new(Some(401));
        let t: Arc<dyn Transport> = api.clone();
        let line = reconcile_bazarr_with(&app, &t, Duration::from_secs(30)).unwrap();
        assert!(line.contains("API verification failed: HTTP 401"), "{line}");
        assert!(line.contains("BAZARR_API_KEY"), "{line}");
        assert!(report_has_core_failure(&line), "{line}");
        assert_eq!(api.probes(), 1, "auth rejection must not poll");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bazarr_disabled_or_external_never_restarts() {
        let api = BazarrTransport::new(Some(200));
        let t: Arc<dyn Transport> = api.clone();
        let (mut app, dir) = bazarr_app("bazarr-disabled", Some("running"));
        app.cfg.bazarr_enabled = false;
        assert_eq!(reconcile_bazarr_with(&app, &t, Duration::ZERO), None);
        assert_eq!(bazarr_restarts(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);

        let (mut app, dir) = bazarr_app("bazarr-external", Some("running"));
        app.cfg.bazarr_mode = Mode::External;
        let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
        assert!(line.contains("external"), "{line}");
        assert_eq!(bazarr_restarts(&dir), 0);
        assert_eq!(api.probes(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

}
