use super::api::{
    authority, is_qbit_banned_body, qbit_conf_hints, qbit_login_verdict, qbit_target,
    QbitTarget, QBIT_BAN_FIX, QBIT_WEBUI_PORT,
};
use super::{Ctx, Outcome, Section};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const S: Section = Section::Wiring;

/// qBit host an Arr must use for the *local container* qBit,
/// derived from network mode every run. Host-net -> 127.0.0.1,
/// bridge -> `qbittorrent` service DNS (reconcile's wiring; the
/// loopback-published port may not answer on the gateway under
/// rootless pasta). One value, no flip-flopping. For a configured
/// target (external URL, other machine) use [`qbit_host_for_arr`]:
/// an external this-machine qBit is `host.containers.internal`
/// from bridge, not the service name.
pub fn expected_qbit_host(network_mode: &str) -> &'static str {
    if network_mode == "host" {
        "127.0.0.1"
    } else {
        "qbittorrent"
    }
}

/// Host an Arr container must use for `target`: local container by
/// service DNS, external this-machine qBit on 8080 is
/// `host.containers.internal:8080` from a bridge Arr (not the local
/// container's 8081); another machine is used as entered.
pub fn qbit_host_for_arr(target: &QbitTarget, network_mode: &str) -> String {
    target.host_for_arr(network_mode)
}

/// Local-target wrapper kept for callers that have no config;
/// config-aware code uses [`wiring_outcome_for`] with the derived
/// target's port.
pub fn wiring_outcome(app: &str, host: &str, http_code: Option<&str>) -> Outcome {
    wiring_outcome_for(app, host, QBIT_WEBUI_PORT, http_code)
}

pub fn wiring_outcome_for(app: &str, host: &str, port: u16, http_code: Option<&str>) -> Outcome {
    // Code-only callers cannot prove identity; 200 is taken at face
    // value here, the real probe uses wiring_outcome_body.
    let body = if http_code == Some("200") { Some("v0.0") } else { None };
    wiring_outcome_body(app, host, port, http_code.map(|c| (c, body.unwrap_or(""))))
}

/// Identity, not any HTTP answer: PASS only when the version endpoint
/// returns a qBittorrent version string. This probe is
/// unauthenticated and never logs in (doctor's one login attempt
/// belongs to api.qbit), so a plain 403/401 proves reachability +
/// auth-required but not identity: WARN. A 403 with the banned body
/// proves the container's source IP is banned and Arr login will
/// fail until qBittorrent restarts: FAIL. Neither is ever reported
/// as unreachable — an HTTP answer was received.
pub fn wiring_outcome_body(
    app: &str,
    host: &str,
    port: u16,
    code_body: Option<(&str, &str)>,
) -> Outcome {
    wiring_outcome_body_verified(app, host, port, code_body, false)
}

/// [`wiring_outcome_body`] with api.qbit's login verdict for the
/// same target: when doctor's one login was verified (200 `Ok.`
/// or 204) against this qBittorrent, a container-side 401/403 is
/// proven identity + auth-required from a reachable container —
/// PASS, not a permanent "identity unproven" WARN on every
/// correct auth-required setup. A banned body still FAILs (the
/// container's source IP can be banned while the host's is not),
/// and no answer still FAILs (bind/firewall can block the bridge
/// while loopback login works).
pub fn wiring_outcome_body_verified(
    app: &str,
    host: &str,
    port: u16,
    code_body: Option<(&str, &str)>,
    login_verified: bool,
) -> Outcome {
    let id = format!("wiring.{app}_qbit");
    let target = authority(host, port);
    match code_body {
        Some(("200", body)) if is_version(body.trim()) => Outcome::pass(
            id,
            S,
            format!("{app} reaches qBittorrent {} at {target}", body.trim()),
        ),
        Some(("200", _)) => Outcome::fail(
            id,
            S,
            format!("{app} -> {target} answered 200 but not a qBittorrent version; another service is there"),
            "nyams start (auto-reconcile fixes the download client host); check port assignments",
        ),
        Some(("403", body)) if is_qbit_banned_body(body) => Outcome::fail(
            id,
            S,
            format!(
                "{app} reaches qBittorrent at {target} but this IP is banned \
                 (403 banned after too many failed logins); Arr login will fail"
            ),
            QBIT_BAN_FIX,
        ),
        Some((code @ ("403" | "401"), _)) if login_verified => Outcome::pass(
            id,
            S,
            format!(
                "{app} reaches qBittorrent at {target} (answered {code}, auth \
                 required; identity and credentials verified by api.qbit login)"
            ),
        ),
        Some((code @ ("403" | "401"), _)) => Outcome::warn(
            id,
            S,
            format!(
                "{app} reaches {target} but qBittorrent answered {code} \
                 (auth required, no ban notice); identity unproven by this \
                 unauthenticated probe — see api.qbit for the login verdict"
            ),
            "no action if Arr login works with the credentials in dashboard/.env; \
             if login fails, fix the qBittorrent credentials in dashboard/.env, \
             then nyams start",
        ),
        Some((code, _)) => Outcome::fail(
            id,
            S,
            format!("{app} reaches {target} but the qBittorrent version probe answered HTTP {code}"),
            "nyams start (auto-reconcile fixes the download client host for the network mode)",
        ),
        None => Outcome::fail(
            id,
            S,
            format!(
                "{app} cannot reach qBittorrent at {target} from inside container \
                 (probe already bypasses any proxy with --noproxy '*'; check qBittorrent \
                 Web UI binds * and the firewall allows the bridge)"
            ),
            // Start does it all: regenerates compose (bridge network,
            // replacing any host-net legacy layout) and auto-reconciles
            // the download client host. No manual re-save/restart.
            "run `nyams start` (after updating nyams): it regenerates compose \
             and auto-reconciles the download client host",
        ),
    }
}

fn is_version(body: &str) -> bool {
    let v = body.strip_prefix('v').unwrap_or(body);
    let mut parts = v.split('.');
    matches!(parts.next(), Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && matches!(parts.next(), Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Curl argv for the in-container probe. `--noproxy '*'` is
/// load-bearing: a proxy env leaked into the container
/// (http_proxy=...:7897, no_proxy covering localhost but not
/// host.containers.internal / LAN ranges) would hijack the probe
/// and report a healthy qBit unreachable. Own services are never
/// proxied. Bounded connect/total time so a stale address cannot
/// stall doctor.
pub fn wiring_curl_args(app: &str, url: &str) -> Vec<String> {
    [
        "exec",
        app,
        "curl",
        "-s",
        "--noproxy",
        "*",
        "--connect-timeout",
        "3",
        "--max-time",
        "4",
        "-w",
        "\n%{http_code}",
        url,
    ]
    .iter()
    .map(|a| (*a).to_string())
    .collect()
}

/// Run the in-container curl probe, capturing stdout even when
/// curl exits non-zero (connect failure prints `000` via `-w` and
/// exits 7; discarding stdout on non-zero exit conflated that
/// with podman-exec failure / missing curl / timeout, and every
/// case was reported as "cannot reach qBittorrent"). `None` =
/// the probe itself could not run or produced no output.
fn run_wiring_probe(args: &[String], timeout: Duration) -> Option<String> {
    let mut command = Command::new("podman");
    command.args(args).stdout(Stdio::piped()).stderr(Stdio::null());
    // Own group: a timeout kills the exec/curl tree, not just podman.
    super::host::own_process_group(&mut command);
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let mut s = String::new();
                child.stdout.take()?.read_to_string(&mut s).ok()?;
                if s.trim().is_empty() {
                    return None;
                }
                return Some(s);
            }
            Ok(None) => {
                if Instant::now() > deadline {
                    super::host::kill_process_group(&mut child);
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

/// Reachability from inside each Arr container: proves network mode
/// and host value together, the original user bug class. The target
/// (host, port, scheme, urlBase) comes from config via
/// [`qbit_target`], same derivation as reconcile: external qBit is
/// probed at its configured address, never assumed local 8081.
#[allow(clippy::too_many_lines)]
pub fn arr_to_qbit(ctx: &Ctx) -> Vec<Outcome> {
    // qBit target first: disabled/misconfigured qBit is the skip
    // reason even when no Arr container is running (the old order
    // reported "no running Arr containers" for a disabled qBit).
    let target = match qbit_target(ctx) {
        Ok(None) => {
            return vec![Outcome::skip(
                "wiring.arr_qbit",
                S,
                "qBittorrent disabled (QBITTORRENT_ENABLED=false)",
            )]
        }
        Ok(Some(target)) => target,
        Err(reason) => {
            return vec![Outcome::fail(
                "wiring.arr_qbit",
                S,
                reason,
                "fix QBITTORRENT_MODE / QBITTORRENT_EXTERNAL_URL in dashboard Configuration",
            )]
        }
    };
    let rows = super::containers::parse_ps(&ctx.ps_snapshot);
    let apps = [
        ("sonarr", "SONARR_ENABLED", true, "SONARR_MODE"),
        ("radarr", "RADARR_ENABLED", true, "RADARR_MODE"),
        ("lidarr", "LIDARR_ENABLED", false, "LIDARR_MODE"),
    ];
    // External Arr apps have no local container to probe from;
    // say so per app instead of silently omitting their wiring.
    let mut out: Vec<Outcome> = apps
        .iter()
        .filter(|(_, enabled_env, default, mode_env)| {
            ctx.enabled(enabled_env, *default)
                && matches!(
                    ctx.get(mode_env).map(|m| m.trim().to_ascii_lowercase()).as_deref(),
                    Some("external")
                )
        })
        .map(|(app, ..)| {
            Outcome::skip(
                format!("wiring.{app}_qbit"),
                S,
                format!(
                    "{app} is external; Arr->qBittorrent wiring not probed \
                     (no local {app} container to probe from)"
                ),
            )
        })
        .collect();
    // This install's containers by compose container_name, never
    // a bare-name foreign container (prefixed installs probed
    // from the wrong container, or none).
    let running: Vec<_> = apps
        .iter()
        .filter(|(_, enabled_env, default, mode_env)| {
            ctx.enabled(enabled_env, *default)
                && matches!(
                    ctx.get(mode_env).map(|m| m.trim().to_ascii_lowercase()).as_deref(),
                    None | Some("" | "local")
                )
        })
        .map(|(app, ..)| app)
        .filter_map(|app| {
            super::containers::find_container(ctx, &rows, app)
                .filter(|row| row.state.eq_ignore_ascii_case("running"))
                .map(|row| (*app, row))
        })
        .collect();
    if running.is_empty() {
        out.push(Outcome::skip(
            "wiring.arr_qbit",
            S,
            "no running Arr containers to probe from",
        ));
        return out;
    }
    let scheme = if target.use_ssl { "https" } else { "http" };
    // api.qbit's verified-login verdict for this same target
    // (run_all sequences api.qbit first and hands it over): a
    // container-side 401/403 then PASSes instead of WARNing
    // "identity unproven" about a proven qBittorrent.
    let login_verified = qbit_login_verdict().is_some_and(|v| v.covers(&target));
    // Host-local qBittorrent.conf mismatch hints (username / port
    // / bind / localhost bypass; never the password hash) for
    // non-PASS rows, external this-machine qBittorrent only.
    let conf = if target.external && target.this_machine {
        nyams_config::detect_qbittorrent_local_config()
    } else {
        None
    };
    out.extend(running.iter().map(|(app, row)| {
            let host = qbit_host_for_arr(&target, &row.network);
            let url = format!(
                "{scheme}://{}{}",
                authority(&host, target.port),
                target.version_path()
            );
            // Exec into this install's actual container name.
            let args = wiring_curl_args(&row.name, &url);
            let raw = run_wiring_probe(&args, Duration::from_secs(5));
            // Body, then the code on its own last line. curl prints
            // 000 when it never got an HTTP answer.
            let parsed = raw.as_deref().and_then(|text| {
                let (body, code) = text.rsplit_once('\n')?;
                let code = code.trim();
                if code.is_empty() || code == "000" {
                    None
                } else {
                    Some((code, body.trim()))
                }
            });
            // No output at all = the probe itself could not run
            // (podman exec failed, curl missing in the container,
            // timeout): wiring is unverified, which is a different
            // finding from "cannot reach qBittorrent" (curl 000).
            let mut outcome = if raw.is_none() {
                Outcome::fail(
                    format!("wiring.{app}_qbit"),
                    S,
                    format!(
                        "{app} wiring probe could not run (podman exec into {} \
                         produced no output: exec failure, curl missing in the \
                         container, or timeout); Arr->qBittorrent reachability \
                         unverified",
                        row.name
                    ),
                    "check podman exec works and curl exists in the Arr container, \
                     then re-run nyams doctor",
                )
            } else {
                wiring_outcome_body_verified(app, &host, target.port, parsed, login_verified)
            };
            if outcome.status != super::Status::Pass {
                if let Some(conf) = &conf {
                    let auth = matches!(parsed, Some(("401" | "403", _)));
                    let hints = qbit_conf_hints(
                        conf,
                        &target,
                        ctx.get("QBITTORRENT_EXTERNAL_USERNAME"),
                        auth,
                    );
                    if !hints.is_empty() {
                        outcome.detail.push_str("; ");
                        outcome.detail.push_str(&hints.join("; "));
                    }
                }
            }
            outcome
        }));
    out
}
