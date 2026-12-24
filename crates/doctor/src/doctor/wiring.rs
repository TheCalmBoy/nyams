use super::api::{
    authority, is_qbit_banned_body, is_qbit_version, qbit_conf_hints, qbit_login_verdict,
    qbit_target, QbitTarget, QBIT_BAN_FIX, QBIT_WEBUI_PORT,
};
use super::{Ctx, Outcome, Section};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const S: Section = Section::Wiring;

/// qBit host an Arr must use for the *local container* qBit: host-net
/// -> 127.0.0.1, bridge -> `qbittorrent` DNS (loopback-published port
/// may not answer on the gateway under rootless pasta). Configured
/// targets use [`qbit_host_for_arr`] (external this-machine = gateway).
pub fn expected_qbit_host(network_mode: &str) -> &'static str {
    if network_mode == "host" {
        "127.0.0.1"
    } else {
        "qbittorrent"
    }
}

/// Host an Arr must use for `target`: local by service DNS, external
/// this-machine via `host.containers.internal`, other machine as entered.
pub fn qbit_host_for_arr(target: &QbitTarget, network_mode: &str) -> String {
    target.host_for_arr(network_mode)
}

/// Local-target wrapper for callers with no config.
pub fn wiring_outcome(app: &str, host: &str, http_code: Option<&str>) -> Outcome {
    wiring_outcome_for(app, host, QBIT_WEBUI_PORT, http_code)
}

pub fn wiring_outcome_for(app: &str, host: &str, port: u16, http_code: Option<&str>) -> Outcome {
    // Code-only callers cannot prove identity; 200 is taken at face
    // value here, the real probe uses wiring_outcome_body.
    let body = if http_code == Some("200") { Some("v0.0") } else { None };
    wiring_outcome_body(app, host, port, http_code.map(|c| (c, body.unwrap_or(""))))
}

/// PASS only on a qBittorrent version string. Unauthenticated (never
/// logs in): 401/403 = reachable+auth-required, identity unproven
/// (WARN); 403 banned body = container IP banned (FAIL). An HTTP
/// answer is never "unreachable".
pub fn wiring_outcome_body(
    app: &str,
    host: &str,
    port: u16,
    code_body: Option<(&str, &str)>,
) -> Outcome {
    wiring_outcome_body_verified(app, host, port, code_body, false)
}

/// With api.qbit's verified login for this target, container-side
/// 401/403 is proven identity (PASS, not permanent WARN). Banned body
/// still FAILs (container IP can be banned when host's is not); no
/// answer still FAILs (bridge can be blocked while loopback works).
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
        Some(("200", body)) if is_qbit_version(body) => Outcome::pass(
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
            "run `nyams start` (after updating nyams): it regenerates compose \
             and auto-reconciles the download client host",
        ),
    }
}


/// In-container probe argv. `--noproxy '*'` is load-bearing: leaked
/// proxy env would hijack it and report healthy qBit unreachable;
/// own services are never proxied. Time-bounded against stale addrs.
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

/// Capture stdout even on non-zero curl exit (connect failure prints
/// `000`, exits 7 — discarding it conflated unreachable with exec
/// failure/missing curl/timeout). `None` = probe could not run.
fn run_wiring_probe(args: &[String], timeout: Duration) -> Option<String> {
    let mut command = Command::new("podman");
    command.args(args).stdout(Stdio::piped()).stderr(Stdio::null());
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

/// Reachability from inside each Arr container (network mode + host
/// together). Target from config via [`qbit_target`], as reconcile:
/// external qBit at its configured address, never assumed local 8081.
#[allow(clippy::too_many_lines)]
pub fn arr_to_qbit(ctx: &Ctx) -> Vec<Outcome> {
    // Target first: disabled/misconfigured qBit is the skip reason
    // even with no Arr running.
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
    // Fallback original Arr: its qBit wiring is deliberately
    // disabled by reconcile; probing/PASSing it would claim the
    // fallback can grab. Skip with the truth instead.
    let primary = super::containers::effective_primary_arr(ctx);
    if primary != "arr" {
        return ["sonarr", "radarr", "lidarr"]
            .iter()
            .map(|app| {
                Outcome::skip(
                    format!("wiring.{app}_qbit"),
                    S,
                    format!(
                        "{app} fallback ({primary} is primary); download                          clients disabled by reconcile, wiring not probed"
                    ),
                )
            })
            .collect();
    }
    let apps = [
        ("sonarr", "SONARR_ENABLED", true, "SONARR_MODE"),
        ("radarr", "RADARR_ENABLED", true, "RADARR_MODE"),
        ("lidarr", "LIDARR_ENABLED", false, "LIDARR_MODE"),
    ];
    // External Arr: no local container to probe from; say so per app.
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
    // This install's containers by compose name, never foreign bare names.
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
    // api.qbit's verdict for this target: container 401/403 then PASSes.
    let login_verified = qbit_login_verdict().is_some_and(|v| v.covers(&target));
    // Host-local conf mismatch hints (never the password hash),
    // external this-machine qBittorrent only.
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
            let args = wiring_curl_args(&row.name, &url);
            let raw = run_wiring_probe(&args, Duration::from_secs(5));
            // Body, then code on last line; curl prints 000 for no HTTP answer.
            let parsed = raw.as_deref().and_then(|text| {
                let (body, code) = text.rsplit_once('\n')?;
                let code = code.trim();
                if code.is_empty() || code == "000" {
                    None
                } else {
                    Some((code, body.trim()))
                }
            });
            // No output = probe could not run (exec/curl/timeout):
            // unverified, distinct from "cannot reach" (curl 000).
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
