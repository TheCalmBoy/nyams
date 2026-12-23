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

/// Service -> `container_name` from compose. Non-default installs
/// prefix container names (`<project>-<service>`); matching bare
/// service names against every container on the host FAILed those
/// installs as "does not exist" and PASSed a foreign/other-install
/// container literally named `sonarr` for this install. Compose is
/// the authority for what this install's containers are called.
pub fn compose_container_names(yaml: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut in_services = false;
    let mut current: Option<String> = None;
    for line in yaml.lines() {
        if line.starts_with(|ch: char| !ch.is_whitespace()) {
            in_services = line.trim_end() == "services:";
            current = None;
            continue;
        }
        if !in_services {
            continue;
        }
        if let Some(rest) = line.strip_prefix("  ") {
            if !rest.starts_with(' ') && !rest.starts_with('#') {
                if let Some((name, _)) = rest.split_once(':') {
                    let name = name.trim().trim_matches(|ch| ch == '"' || ch == '\'');
                    if !name.is_empty() {
                        current = Some(name.to_string());
                        out.push((name.to_string(), name.to_string()));
                        continue;
                    }
                }
            }
        }
        if let Some(service) = &current {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("container_name:") {
                let value = value
                    .trim()
                    .trim_matches(|ch| ch == '"' || ch == '\'')
                    .trim();
                if !value.is_empty() {
                    if let Some(entry) = out.iter_mut().find(|(s, _)| s == service) {
                        entry.1 = value.to_string();
                    }
                }
            }
        }
    }
    out
}

/// This install's container name for `service` (compose
/// `container_name`, bare service name when compose does not say).
pub fn container_name_for(ctx: &Ctx, service: &str) -> String {
    compose_container_names(&ctx.compose_raw)
        .into_iter()
        .find(|(s, _)| s == service).map_or_else(|| service.to_string(), |(_, container)| container)
}

/// The snapshot row for this install's `service` container, by
/// compose container_name — never a bare-name foreign container.
pub fn find_container<'a>(
    ctx: &Ctx,
    rows: &'a [ContainerRow],
    service: &str,
) -> Option<&'a ContainerRow> {
    let wanted = container_name_for(ctx, service);
    rows.iter().find(|r| r.name == wanted)
}

/// Known stack service a container name belongs to: exact bare
/// name, or `<prefix>-<service>` (prefixed project names).
fn service_of_container(name: &str) -> Option<&'static str> {
    STACK
        .iter()
        .copied()
        .filter(|svc| {
            name == *svc
                || name
                    .strip_suffix(svc)
                    .is_some_and(|prefix| prefix.ends_with('-'))
        })
        .max_by_key(|svc| svc.len())
}

/// Published ports bound beyond loopback: `0.0.0.0:`, `[::]:`, or a
/// specific LAN IP all expose the service (the old substring check
/// only saw `0.0.0.0:`). qBittorrent's peer port 6881 is LAN-facing
/// by design (incoming peers), so it is exempt for qbittorrent —
/// warning on it every run, with a fix that breaks peers, is a
/// permanent false WARN on a correct install.
fn ports_lan_exposed(service: &str, ports: &str) -> bool {
    ports.split(',').any(|entry| {
        let Some((bind, _)) = entry.trim().split_once("->") else {
            return false;
        };
        let Some((host, port)) = bind.rsplit_once(':') else {
            // Bare published port (`8989/tcp` shape has no bind
            // host in some podman versions): treat as exposed.
            return bind.contains('/');
        };
        if service == "qbittorrent" && port == "6881" {
            return false;
        }
        !matches!(
            host.trim(),
            "127.0.0.1" | "::1" | "[::1]" | "localhost"
        )
    })
}

#[allow(clippy::too_many_lines)]
pub fn states(ctx: &Ctx) -> Vec<Outcome> {
    if ctx.ps_snapshot.is_empty() {
        return vec![Outcome::skip("containers", S, "no podman snapshot captured")];
    }
    let rows = parse_ps(&ctx.ps_snapshot);
    let expected = expected_services(ctx);
    let mut out = Vec::new();
    let mut matched: Vec<String> = Vec::new();
    for name in &expected {
        let id = format!("container.{name}");
        let found = find_container(ctx, &rows, name);
        if let Some(row) = found {
            matched.push(row.name.clone());
        }
        match found {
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
                } else if ports_lan_exposed(name, &row.ports) {
                    out.push(Outcome::warn(
                        id,
                        S,
                        format!("{name} running, port bound beyond loopback (LAN): {}", row.ports),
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
    // Leftovers: a known-service container that is not this
    // install's matched container. A running leftover for a
    // disabled/external service is a finding (WARN; FAIL for
    // Watchtower, which holds the podman socket), not a hidden
    // SKIP — a disabled Watchtower still running with the socket
    // must not exit 0. A stopped leftover is SKIP. Another
    // install's container for an expected service is noted as
    // ignored, never matched or blamed.
    for row in &rows {
        if matched.contains(&row.name) {
            continue;
        }
        let Some(service) = service_of_container(&row.name) else {
            continue;
        };
        let id = format!("container.{}", row.name);
        if expected.iter().any(|name| name == service) {
            out.push(Outcome::skip(
                format!("container.foreign.{}", row.name),
                S,
                format!(
                    "another {service} container ({}) exists; it is not this \
                     install's (compose container_name {}), ignored",
                    row.name,
                    container_name_for(ctx, service)
                ),
            ));
        } else if row.state.eq_ignore_ascii_case("running") {
            let detail = format!(
                "{service} container ({}) is running but the service is \
                 disabled/external for this install",
                row.name
            );
            if service == "watchtower" {
                out.push(Outcome::fail(
                    id,
                    S,
                    format!("{detail}; Watchtower holds the podman socket"),
                    "nyams start (migrates Watchtower off), or stop/remove the container",
                ));
            } else {
                out.push(Outcome::warn(
                    id,
                    S,
                    detail,
                    "stop/remove the leftover container, or re-enable the service",
                ));
            }
        } else {
            out.push(Outcome::skip(
                id,
                S,
                format!(
                    "{service} container ({}) exists but service is disabled/external; ignored",
                    row.name
                ),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::Status;
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn ctx(compose: &str, ps: &str) -> Ctx {
        Ctx {
            install_dir: "/nonexistent-nyams-test".into(),
            env: BTreeMap::new(),
            env_raw: String::new(),
            compose_raw: compose.to_string(),
            ps_snapshot: ps.to_string(),
            podman_pause_error: String::new(),
            probe_timeout: Duration::from_secs(2),
        }
    }

    #[test]
    fn prefixed_container_names_match_compose_not_bare_foreign() {
        let compose = "services:\n  sonarr:\n    container_name: nyams-abc123-sonarr\n    image: x\n  radarr:\n    container_name: nyams-abc123-radarr\n    image: x\n";
        // Foreign bare sonarr (LAN-exposed) must not PASS for this
        // install; the prefixed containers are the real ones.
        let ps = "nyams-abc123-sonarr\trunning\tnyams\t127.0.0.1:8989->8989/tcp\n\
                  nyams-abc123-radarr\trunning\tnyams\t127.0.0.1:7878->7878/tcp\n\
                  sonarr\trunning\tbridge\t0.0.0.0:9999->8989/tcp\n";
        let out = states(&ctx(compose, ps));
        let sonarr = out.iter().find(|o| o.id == "container.sonarr").unwrap();
        assert_eq!(sonarr.status, Status::Pass, "{out:?}");
        let radarr = out.iter().find(|o| o.id == "container.radarr").unwrap();
        assert_eq!(radarr.status, Status::Pass, "{out:?}");
        // Foreign container noted as ignored, with its own id.
        assert!(
            out.iter().any(|o| o.id == "container.foreign.sonarr"
                && o.status == Status::Skip
                && o.detail.contains("not this install's")),
            "{out:?}"
        );
        // Prefixed missing + foreign present = FAIL, not foreign PASS.
        let ps = "sonarr\trunning\tbridge\t127.0.0.1:8989->8989/tcp\n";
        let out = states(&ctx(compose, ps));
        assert!(
            out.iter().any(|o| o.id == "container.sonarr" && o.status == Status::Fail),
            "{out:?}"
        );
    }

    #[test]
    fn running_disabled_leftover_warns_watchtower_fails() {
        // Lidarr disabled by default, Watchtower not expected.
        let ps = "lidarr\trunning\tnyams\t127.0.0.1:8686->8686/tcp\n\
                  watchtower\trunning\tnyams\t\n";
        let out = states(&ctx("", ps));
        assert!(
            out.iter().any(|o| o.id == "container.lidarr" && o.status == Status::Warn),
            "{out:?}"
        );
        assert!(
            out.iter()
                .any(|o| o.id == "container.watchtower" && o.status == Status::Fail),
            "{out:?}"
        );
        // Stopped leftover stays SKIP.
        let out = states(&ctx("", "lidarr\texited\tnyams\t\n"));
        assert!(
            out.iter().any(|o| o.id == "container.lidarr" && o.status == Status::Skip),
            "{out:?}"
        );
    }

    #[test]
    fn lan_exposure_covers_ipv6_and_lan_ip_exempts_qbit_peer_port() {
        assert!(ports_lan_exposed("sonarr", "[::]:8989->8989/tcp"));
        assert!(ports_lan_exposed("sonarr", "192.168.1.5:8989->8989/tcp"));
        assert!(ports_lan_exposed("sonarr", "0.0.0.0:8989->8989/tcp"));
        assert!(!ports_lan_exposed("sonarr", "127.0.0.1:8989->8989/tcp"));
        assert!(!ports_lan_exposed(
            "qbittorrent",
            "127.0.0.1:8081->8081/tcp, 0.0.0.0:6881->6881/tcp, [::]:6881->6881/udp"
        ));
        assert!(ports_lan_exposed(
            "qbittorrent",
            "0.0.0.0:8081->8081/tcp, 0.0.0.0:6881->6881/tcp"
        ));
    }
}
