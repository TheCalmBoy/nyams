use super::{Ctx, Outcome, Section};

const S: Section = Section::Containers;

#[derive(Debug, PartialEq)]
pub struct ContainerRow {
    pub name: String,
    pub state: String,
    pub network: String,
    pub ports: String,
}

/// Parse snapshot captured once as:
/// `podman ps -a --format "{{.Names}}\t{{.State}}\t{{.Networks}}\t{{.Ports}}"`
/// (Networks may be empty for host-net in some podman versions; the
/// inspect batch fills network mode in the full implementation.)
pub fn parse_ps(snapshot: &str) -> Vec<ContainerRow> {
    snapshot
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut it = l.split('\t');
            ContainerRow {
                name: it.next().unwrap_or("").trim().to_string(),
                state: it.next().unwrap_or("").trim().to_string(),
                network: it.next().unwrap_or("").trim().to_string(),
                ports: it.next().unwrap_or("").trim().to_string(),
            }
        })
        .collect()
}

pub const STACK: &[&str] = &[
    "jellyfin", "sonarr", "radarr", "lidarr", "prowlarr", "bazarr",
    "seerr", "flaresolverr", "watchtower", "gluetun", "sabnzbd",
];

pub fn states(ctx: &Ctx) -> Vec<Outcome> {
    if ctx.ps_snapshot.is_empty() {
        return vec![Outcome::skip("containers", S, "no podman snapshot captured")];
    }
    let rows = parse_ps(&ctx.ps_snapshot);
    let mut out = Vec::new();
    for row in rows.iter().filter(|r| STACK.contains(&r.name.as_str())) {
        let id = format!("container.{}", row.name);
        if row.state.eq_ignore_ascii_case("running") {
            if row.network == "host" {
                out.push(Outcome::warn(
                    id,
                    S,
                    format!("{} running but host-networked (legacy compose), ports LAN-exposed", row.name),
                    "re-save setup in dashboard, then nyams restart",
                ));
            } else if row.ports.contains("0.0.0.0:") {
                out.push(Outcome::warn(
                    id,
                    S,
                    format!("{} running, port bound 0.0.0.0 (LAN): {}", row.name, row.ports),
                    "bind 127.0.0.1 unless LAN access is deliberate",
                ));
            } else {
                out.push(Outcome::pass(id, S, format!("{} running", row.name)));
            }
        } else {
            out.push(Outcome::fail(
                id,
                S,
                format!("{} not running (state: {})", row.name, row.state),
                format!("nyams logs {} ; then nyams restart", row.name),
            ));
        }
    }
    if out.is_empty() {
        out.push(Outcome::fail(
            "containers",
            S,
            "no nyams containers exist",
            "nyams start",
        ));
    }
    out
}
