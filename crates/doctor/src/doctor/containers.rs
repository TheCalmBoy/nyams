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

/// Every container name nyams can manage. Presence here does not mean
/// expected: [`expected_services`] filters by enabled + local mode, so
/// a disabled service's leftover container never FAILs and an enabled
/// qBittorrent/media/unpackerr/recyclarr/custom container is never
/// invisible (the old list omitted all of those).
pub const STACK: &[&str] = &[
    "jellyfin", "plex", "emby", "silo", "sonarr", "radarr", "lidarr",
    "prowlarr", "bazarr", "qbittorrent", "sabnzbd", "seerr",
    "flaresolverr", "unpackerr", "recyclarr", "watchtower", "gluetun",
];

fn local_enabled(ctx: &Ctx, enabled_env: &str, default: bool, mode_env: &str) -> bool {
    ctx.enabled(enabled_env, default)
        && matches!(
            ctx.get(mode_env).map(|m| m.trim().to_ascii_lowercase()).as_deref(),
            None | Some("" | "local")
        )
}

/// Services that should have a local container, from config + compose
/// (custom services). External/disabled services are excluded.
pub fn expected_services(ctx: &Ctx) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |name: &str| {
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    };
    if local_enabled(ctx, "MEDIA_SERVER_ENABLED", true, "MEDIA_SERVER_MODE") {
        let media = ctx.get("MEDIA_SERVICE").unwrap_or("jellyfin").trim().to_ascii_lowercase();
        push(match media.as_str() {
            "plex" => "plex",
            "emby" => "emby",
            "silo" => "silo",
            _ => "jellyfin",
        });
    }
    for (name, enabled_env, default, mode_env) in [
        ("sonarr", "SONARR_ENABLED", true, "SONARR_MODE"),
        ("radarr", "RADARR_ENABLED", true, "RADARR_MODE"),
        ("lidarr", "LIDARR_ENABLED", false, "LIDARR_MODE"),
        ("prowlarr", "PROWLARR_ENABLED", true, "PROWLARR_MODE"),
        ("bazarr", "BAZARR_ENABLED", false, "BAZARR_MODE"),
        ("qbittorrent", "QBITTORRENT_ENABLED", true, "QBITTORRENT_MODE"),
        ("sabnzbd", "SABNZBD_ENABLED", false, "SABNZBD_MODE"),
        ("flaresolverr", "FLARESOLVERR_ENABLED", false, "FLARESOLVERR_MODE"),
    ] {
        if local_enabled(ctx, enabled_env, default, mode_env) {
            push(name);
        }
    }
    for (name, enabled_env) in [
        ("seerr", "SEERR_ENABLED"),
        ("unpackerr", "UNPACKERR_ENABLED"),
        ("recyclarr", "RECYCLARR_ENABLED"),
        ("watchtower", "WATCHTOWER_ENABLED"),
    ] {
        if ctx.enabled(enabled_env, false) {
            push(name);
        }
    }
    if ctx.enabled("USE_VPN", false) || ctx.enabled("USE_PROWLARR_VPN", false) {
        push("gluetun");
    }
    // Custom services: compose services nyams does not know, minus the
    // explicitly disabled list.
    let disabled: Vec<&str> = ctx
        .get("CUSTOM_SERVICES_DISABLED")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();
    for name in compose_service_names(&ctx.compose_raw) {
        if !STACK.contains(&name.as_str()) && !disabled.contains(&name.as_str()) {
            push(&name);
        }
    }
    out
}

/// Service keys at two-space indent under top-level `services:`.
fn compose_service_names(yaml: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_services = false;
    for line in yaml.lines() {
        if line.starts_with(|ch: char| !ch.is_whitespace()) {
            in_services = line.trim_end() == "services:";
            continue;
        }
        if !in_services {
            continue;
        }
        let Some(rest) = line.strip_prefix("  ") else { continue };
        if rest.starts_with(' ') || rest.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = rest.split_once(':') {
            let name = name.trim().trim_matches(|ch| ch == '"' || ch == '\'');
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    names
}

pub fn states(ctx: &Ctx) -> Vec<Outcome> {
    if ctx.ps_snapshot.is_empty() {
        return vec![Outcome::skip("containers", S, "no podman snapshot captured")];
    }
    let rows = parse_ps(&ctx.ps_snapshot);
    let expected = expected_services(ctx);
    let mut out = Vec::new();
    for name in &expected {
        let id = format!("container.{name}");
        match rows.iter().find(|r| &r.name == name) {
            None => out.push(Outcome::fail(
                id,
                S,
                format!("{name} container does not exist (enabled, local)"),
                "nyams start",
            )),
            Some(row) if row.state.eq_ignore_ascii_case("running") => {
                if row.network == "host" {
                    out.push(Outcome::warn(
                        id,
                        S,
                        format!("{name} running but host-networked (legacy compose), ports LAN-exposed"),
                        "re-save setup in dashboard, then nyams restart",
                    ));
                } else if row.ports.contains("0.0.0.0:") {
                    out.push(Outcome::warn(
                        id,
                        S,
                        format!("{name} running, port bound 0.0.0.0 (LAN): {}", row.ports),
                        "bind 127.0.0.1 unless LAN access is deliberate",
                    ));
                } else {
                    out.push(Outcome::pass(id, S, format!("{name} running")));
                }
            }
            Some(row) => out.push(Outcome::fail(
                id,
                S,
                format!("{name} not running (state: {})", row.state),
                format!("nyams logs {name} ; then nyams start"),
            )),
        }
    }
    // Known-but-not-expected leftovers (disabled/external) are noted
    // as SKIP, never FAIL: they are not part of the desired stack.
    for row in &rows {
        if STACK.contains(&row.name.as_str()) && !expected.contains(&row.name) {
            out.push(Outcome::skip(
                format!("container.{}", row.name),
                S,
                format!("{} container exists but service is disabled/external; ignored", row.name),
            ));
        }
    }
    if out.is_empty() {
        out.push(Outcome::skip(
            "containers",
            S,
            "no enabled local services; no containers expected",
        ));
    }
    out
}
