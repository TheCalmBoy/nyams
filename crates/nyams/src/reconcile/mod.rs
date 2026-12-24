//! Auto-reconcile Arr download clients / remote path mappings / root
//! folders, Prowlarr applications, and Bazarr/Seerr primary wiring on
//! start/save, so the user never edits those apps by hand. Local and
//! external endpoints alike.
//!
//! Invariants:
//! - qBit host is resolved from the Arr container's network mode:
//!   host-net -> 127.0.0.1; bridge -> `qbittorrent` service DNS (local)
//!   or host.containers.internal (external this-machine); other machine
//!   -> as entered. "This machine" includes the host's own LAN IP;
//!   login verification for such an external qBit goes via 127.0.0.1,
//!   but only on evidence (see `external_qbit_this_machine`) — an
//!   entered address that answers is another machine, verbatim.
//! - A persisted Servarr proxy dead in a local container (loopback
//!   proxy host on bridge) is repaired before any outbound-testing
//!   write; non-loopback user proxies are preserved, local addresses
//!   bypass the proxy. External endpoints are never touched.
//! - Root folders follow the detected media tree (Series/Movies ->
//!   /data/Series, /data/Movies; else TRaSH /data/media/*); missing
//!   dirs are created under the mount, media is never moved. Paths
//!   are translated between host MEDIA_DIRECTORY and container /data
//!   per endpoint side.
//! - One canonical qBit password, QBITTORRENT_PASSWORD, both modes
//!   (local user `admin`, external QBITTORRENT_EXTERNAL_USERNAME;
//!   legacy alias migrated at config load, never read here). Local
//!   password is generated distinct from the dashboard password and
//!   pre-seeded by `crate::provision`; no default is ever invented,
//!   passwords are never logged or shown in `Debug`.
//! - Login is verified exactly once per `reconcile_all`, never per
//!   app, never retried: repeated failures get the IP banned. Sole
//!   exception: on rejection (`Fails.`) or no `.env` pair, credentials
//!   a *local-mode* Arr stores for this qBit (strongest evidence, one
//!   candidate) get one attempt; success adopts into `.env`, failure
//!   stops. External-mode Arr apps are never read for adoption — a
//!   foreign Arr's credentials must never be sent to this qBit. A ban
//!   never triggers adoption and blocks client writes (saving makes
//!   Servarr re-test the login); mappings/roots/Prowlarr still run.
//! - Failures/bans persist (`crate::qbit_state`): same credentials
//!   are not re-tried in cooldown (rejected 15m, banned 60m); a
//!   credential/URL change bypasses, a proven login clears. Only
//!   proven credentials are written to an Arr; a blocked gate still
//!   allows the read-only already-correct check.
//! - Sonarr/Radarr v3 and Prowlarr mask stored secrets in GET
//!   (`********`; Lidarr v1 returns it readable), so the planner
//!   alone would PUT — and Servarr re-test — on every start. The
//!   last-applied fingerprint lets a masked object with matching
//!   readable fields skip the PUT; it is recorded only after a
//!   successful write or readable-secret Noop, never on masked
//!   first sight (stored secret may be an old one). Connection-
//!   failure writes retry with backoff (proxy/DNS may lag);
//!   Prowlarr application writes retry refused validation up to 60s.
//! - Bazarr/Seerr config files are read only at startup: a changed
//!   file auto-restarts a running container and verifies its API
//!   (no change = no restart; stopped/absent applies next start).
//!   They follow the one effective primary; secondaries are never
//!   substituted, an unintegrable primary (silo/emby) is named, and
//!   an unconfigured Seerr is never fabricated into a configured one.
//! - Enabled gates read the shared canonical set
//!   (`crate::stack::enabled_set`); a dropped service is skipped and
//!   its stored wiring left untouched (disable keeps data).
//! - Nothing panics: each app runs in its own scoped thread; a panic
//!   or error becomes that app's report line, with real HTTP status
//!   and body via `ApiError`, never a generic label.

use crate::App;
use crate::qbit_state::QbitState;
use crate::stack::detect_layout;
use nyams_arr::{Transport, UreqTransport, healed_external_qbit_url};
use nyams_compose::DesiredState;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(test)]
use crate::stack::detect_layout_from_names;

mod endpoints;
mod qbit_target;
mod qbit_verify;
mod qbit_adopt;
mod arr_apply;
mod primary_arr;
mod prowlarr;
mod bazarr;
mod seerr;

#[allow(unused_imports)]
use self::endpoints::{
    Endpoint, arr_endpoint, arr_specs, desired_state, ensure_layout_dirs, prowlarr_endpoint,
    root_for,
};
#[allow(unused_imports)]
use self::qbit_target::{
    ParsedUrl, QbitTarget, external_qbit_this_machine, heal_env_allowed, parse_url, qbit_target,
    verify_base_for,
};
#[allow(unused_imports)]
use self::qbit_verify::{
    QbitGate, cooldown_text, doctor_ban_cooldown, doctor_ban_remaining_in_state,
    ensure_qbit_categories, login_fingerprint, qbit_ban_restart_hint, qbit_conf_hints,
    qbit_env_keys, secret_field_masked, verify_qbit_with_adoption,
};
#[allow(unused_imports)]
use self::qbit_adopt::{AdoptCandidate, EnvLogin, adopt_stored_credentials, stored_qbit_candidate};
#[allow(unused_imports)]
use self::arr_apply::{
    CLIENT_WRITE_RETRY_DEADLINE, applied_client_key, apply_download_client_inner,
    apply_host_proxy_fix, desired_client_fingerprint,
    disable_fallback_download_clients, endpoint_this_machine,
    managed_client_masked_noop, own_hosts, path_for_endpoint, reconcile_arr,
};
#[allow(unused_imports)]
use self::prowlarr::{
    changed_note, desired_application_fingerprint, managed_application_masked_noop,
    prowlarr_report, prowlarr_should_trigger_sync, retry_note, rewrite_url_host,
};
#[allow(unused_imports)]
use self::bazarr::{
    BAZARR_API_WAIT, bazarr_desired_sections, reconcile_bazarr_with, update_yaml_sections,
    yaml_quote,
};
#[allow(unused_imports)]
use self::seerr::{SEERR_API_WAIT, reconcile_seerr_with};

pub use self::prowlarr::sync_prowlarr;

/// qBit state shared by parallel per-app threads (applied-client
/// fingerprints); login records are written in the sequential verify
/// phase before threads start.
type SharedQbitState = Arc<Mutex<QbitState>>;

fn shared_qbit_state(app: &App) -> SharedQbitState {
    Arc::new(Mutex::new(QbitState::load(&app.install_dir)))
}

/// Readiness wait: enough for a just-started container, short enough
/// not to hang `start` on a dead app. Auth errors abort immediately.
const WAIT_READY: Duration = Duration::from_secs(10);
const LOCAL_QBIT_PORT: u16 = 8081;
const LOCAL_QBIT_USER: &str = "admin";

fn transport() -> Arc<dyn Transport> {
    Arc::new(UreqTransport::new())
}

/// Invalid enabled set enables nothing here: provision (run first)
/// already reports the error, and guessing could wire services the
/// user disabled.
fn service_enabled(app: &App, service: &str) -> bool {
    crate::stack::enabled_set(&app.cfg)
        .map(|set| set.contains(service))
        .unwrap_or(false)
}

/// Core reconcile failure? Drives start/restart/recycle exit code:
/// containers up but wiring failed is exit 1, never silent success.
/// Disabled apps, auth-bypassed external qBit, and unconfigured
/// mapping are legitimate skips.
pub fn report_has_core_failure(report: &str) -> bool {
    report.lines().any(|line| {
        let l = line.to_ascii_lowercase();
        // Warnings are reported, not fatal: a trial stack or proxy
        // warning must not fail Apply while the primary stack runs.
        if l.starts_with("warning:") || l.starts_with("info:") {
            return false;
        }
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

/// Primary-media summary only when Bazarr on without Seerr (its
/// line covers Seerr) and there is a choice/problem to name, so a
/// secondary is never mistaken for the wired one.
fn primary_media_line(app: &App) -> Option<String> {
    let set = crate::stack::enabled_set(&app.cfg).ok()?;
    if set.contains("seerr") || !set.contains("bazarr") {
        return None;
    }
    let media = set.media_servers();
    match &set.primary_media {
        Some(primary) if media.len() > 1 => {
            let secondary: Vec<&str> =
                media.iter().copied().filter(|m| m != primary).collect();
            Some(format!(
                "Bazarr: primary media server is {primary}; secondary \
                 media server(s) {} run alongside but are not wired \
                 into Bazarr",
                secondary.join(", ")
            ))
        }
        _ => None,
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

/// Provision, one qBit login check (+ at most one adoption), then
/// Arr/Prowlarr in parallel, Bazarr/Seerr wiring. One line per app;
/// never panics or fails wholesale — a dead app is its own line.
pub fn reconcile_all(app: &App) -> String {
    // Parallel service operations must not reconcile concurrently:
    // API wiring mutations (and the single qBit login) serialize.
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reconcile_all_locked(app)
}

/// Symmetric fallback disabling the per-app threads cannot cover:
/// Unarr primary wires its personalities in the threads, so the
/// original containers are disabled here; Unarr enabled but not
/// primary has its personalities' clients disabled here (the
/// threads wire the original stack). HolyArrs/Scryer trial
/// downloaders are handled in `primary_arr`.
fn fallback_disable_lines(app: &App, t: &Arc<dyn Transport>) -> Vec<String> {
    use nyams_arr::ArrKind;
    use nyams_config::Mode;
    let c = &app.cfg;
    let mut lines = Vec::new();
    type Original<'a> = (
        ArrKind,
        &'static str,
        Mode,
        &'a str,
        &'a str,
        &'a str,
        &'static str,
        &'static str,
        &'static str,
    );
    let originals: [Original<'_>; 3] = [
        (ArrKind::Sonarr, "sonarr", c.sonarr_mode, &c.sonarr_external_url, &c.sonarr_external_api_key, &c.sonarr_api_key, "SONARR_API_KEY", "SONARR_EXTERNAL_URL", "SONARR_EXTERNAL_API_KEY"),
        (ArrKind::Radarr, "radarr", c.radarr_mode, &c.radarr_external_url, &c.radarr_external_api_key, &c.radarr_api_key, "RADARR_API_KEY", "RADARR_EXTERNAL_URL", "RADARR_EXTERNAL_API_KEY"),
        (ArrKind::Lidarr, "lidarr", c.lidarr_mode, &c.lidarr_external_url, &c.lidarr_external_api_key, &c.lidarr_api_key, "LIDARR_API_KEY", "LIDARR_EXTERNAL_URL", "LIDARR_EXTERNAL_API_KEY"),
    ];
    if c.primary_arr_stack == "unarr" && service_enabled(app, "unarr") {
        for (kind, service, mode, eu, ek, lk, lkn, eun, ekn) in originals {
            if !service_enabled(app, service) {
                continue;
            }
            match arr_endpoint(kind, service, mode, eu, ek, lk, lkn, eun, ekn) {
                Ok(ep) => lines.push(disable_fallback_download_clients(app, &ep, t, "unarr")),
                Err(reason) => lines.push(format!(
                    "{}: fallback download-client disable failed: {reason}; \
                     it may still grab alongside unarr",
                    kind.name()
                )),
            }
        }
    } else if service_enabled(app, "unarr") {
        // Unarr trial/fallback: personalities must not grab.
        let primary = if endpoints::fallback_arr(app) {
            c.primary_arr_stack.clone()
        } else {
            "arr".to_string()
        };
        for (kind, _service, _mode, _eu, _ek, lk, ..) in originals {
            if lk.trim().is_empty() {
                continue;
            }
            let ep = Endpoint {
                kind,
                service: "unarr",
                local: true,
                base: format!("http://127.0.0.1:{}", kind.default_port() + 10000),
                api_key: lk.to_string(),
            };
            lines.push(disable_fallback_download_clients(app, &ep, t, &primary));
        }
    }
    lines
}

fn reconcile_all_locked(app: &App) -> String {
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
                    media_servers: Vec::new(),
                    primary_media_server: None,
                    media_server_ports: std::collections::BTreeMap::new(),
                },
                    Some(
                        "internal error deriving desired state; using detected layout paths"
                            .to_string(),
                    ),
                )
            }
        };
    let mut qbit = qbit_target(&provisioned_app, &desired);
    // Layout dirs before Arr root-folder validation; never moves media.
    let layout_line = match catch_unwind(AssertUnwindSafe(|| {
        ensure_layout_dirs(&provisioned_app, &desired)
    })) {
        Ok(line) => line,
        Err(_) => Some("Layout: internal error creating layout directories".to_string()),
    };

    // One login attempt (+ at most one adoption) before client writes.
    // Adoption updates app/target so later `.env` saves cannot write
    // the rejected pair back.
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
    // Heal stale own-LAN-IP qBit URL once evidence + loopback login
    // prove this machine. External mode only (dormant URL is saved
    // config, not ours); an answered entered address is never healed.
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

    let state = shared_qbit_state(app);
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
            let fallback = endpoints::fallback_arr(app);
            let primary_stack = app.cfg.primary_arr_stack.clone();
            handles.push(scope.spawn(move || {
                if !enabled {
                    if fallback && service_enabled(app, service) {
                        // Enabled fallback: actively disable its
                        // download clients (stored wiring alone
                        // would keep grabbing while it runs).
                        return match arr_endpoint(
                            kind, service, mode, external_url, external_key,
                            local_key, lk, eu, ek,
                        ) {
                            Ok(ep) => disable_fallback_download_clients(
                                app, &ep, t, &primary_stack,
                            ),
                            Err(reason) => format!(
                                "{}: fallback download-client disable failed: \
                                 {reason}; it may still grab alongside \
                                 {primary_stack}",
                                kind.name()
                            ),
                        };
                    }
                    if fallback {
                        return format!(
                            "{}: fallback ({} is primary) — not wired, so it                              cannot grab; data kept, switch primary back to re-wire",
                            kind.name(),
                            primary_stack
                        );
                    }
                    return format!("{}: disabled, skipped", kind.name());
                }
                let ep = match arr_endpoint(
                    kind, service, mode, external_url, external_key, local_key, lk, eu, ek,
                ) {
                    Ok(mut ep) => {
                        if app.cfg.primary_arr_stack=="unarr" {
                            ep.service="unarr";
                            ep.base=format!("http://127.0.0.1:{}", kind.default_port()+10000);
                        }
                        ep
                    }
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
    match catch_unwind(AssertUnwindSafe(|| fallback_disable_lines(app, &t))) {
        Ok(extra) => lines.extend(extra),
        Err(_) => lines.push(
            "Fallback Arr: internal error disabling download clients \
             (other apps unaffected)"
                .to_string(),
        ),
    }
    lines.extend(prowlarr_lines);
    match catch_unwind(AssertUnwindSafe(|| primary_arr::reconcile_primary_arr(app, &desired, &t))) {
        Ok(Some(line)) => lines.push(line),
        Ok(None) => {}
        Err(_) => lines.push("Primary Arr stack: internal error while reconciling (other apps unaffected)".into()),
    }
    if let Some(l)=primary_arr::recyclarr_config(app){lines.push(l);}
    // Primary-Arr reconcile may have minted+persisted keys this pass
    // (HolyArrs old-app keys, Scryer API key). Bazarr/Seerr must see
    // them in the SAME pass, not the next start: reload cfg from
    // .env. Load failure keeps the in-memory cfg (Seerr then reports
    // the empty key honestly instead of claiming wired).
    let reloaded_app;
    let app = match nyams_config::Config::load(&app.env_path) {
        Ok(cfg) => {
            reloaded_app = App { cfg, ..clone_app(app) };
            &reloaded_app
        }
        Err(_) => app,
    };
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
    match catch_unwind(AssertUnwindSafe(|| {
        reconcile_seerr_with(app, &t, SEERR_API_WAIT)
    })) {
        Ok(Some(line)) => lines.push(line),
        Ok(None) => {}
        Err(_) => lines.push(
            "Seerr: internal error while reconciling media server wiring              (other apps unaffected)"
                .to_string(),
        ),
    }
    // Bazarr-only primary summary (Seerr's line covers Seerr).
    match catch_unwind(AssertUnwindSafe(|| primary_media_line(app))) {
        Ok(Some(line)) => lines.push(line),
        Ok(None) => {}
        Err(_) => lines.push(
            "Bazarr: internal error resolving the primary media server"
                .to_string(),
        ),
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests;
