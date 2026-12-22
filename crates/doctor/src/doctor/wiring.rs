use super::api::QBIT_WEBUI_PORT;
use super::host::run_timeout;
use super::{Ctx, Outcome, Section};
use std::time::Duration;

const S: Section = Section::Wiring;

/// qBit host an Arr must use, derived from network mode every run.
/// Host-net -> 127.0.0.1, bridge -> host.containers.internal.
/// One value, no flip-flopping.
pub fn expected_qbit_host(network_mode: &str) -> &'static str {
    if network_mode == "host" {
        "127.0.0.1"
    } else {
        "host.containers.internal"
    }
}

pub fn wiring_outcome(app: &str, host: &str, http_code: Option<&str>) -> Outcome {
    let id = format!("wiring.{app}_qbit");
    match http_code {
        Some("200") | Some("403") => Outcome::pass(
            id,
            S,
            format!("{app} reaches qBittorrent at {host}:{QBIT_WEBUI_PORT}"),
        ),
        Some(code) => Outcome::fail(
            id,
            S,
            format!("{app} -> qBittorrent {host}:{QBIT_WEBUI_PORT} answered HTTP {code}"),
            "nyams reconcile (fixes download client host for network mode)",
        ),
        None => Outcome::fail(
            id,
            S,
            format!("{app} cannot reach qBittorrent at {host}:{QBIT_WEBUI_PORT} from inside container"),
            "nyams reconcile; if host-net legacy, re-save setup then nyams restart",
        ),
    }
}

/// Reachability from inside each Arr container — proves network mode
/// + host value together, the original user bug class.
pub fn arr_to_qbit(ctx: &Ctx) -> Vec<Outcome> {
    let rows = super::containers::parse_ps(&ctx.ps_snapshot);
    let mut out = Vec::new();
    for app in ["sonarr", "radarr", "lidarr"] {
        let Some(row) = rows.iter().find(|r| r.name == app) else {
            continue;
        };
        if !row.state.eq_ignore_ascii_case("running") {
            continue; // container check already FAILs it
        }
        let host = expected_qbit_host(&row.network);
        let url = format!("http://{host}:{QBIT_WEBUI_PORT}/api/v2/app/version");
        let code = run_timeout(
            "podman",
            &["exec", app, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", &url],
            Duration::from_secs(5),
        );
        out.push(wiring_outcome(app, host, code.as_deref().map(str::trim)));
    }
    if out.is_empty() {
        out.push(Outcome::skip("wiring.arr_qbit", S, "no running Arr containers to probe from"));
    }
    out
}
