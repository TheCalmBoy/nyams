use super::{Ctx, Outcome, Section};

const S: Section = Section::Containers;

#[derive(Debug, PartialEq)]
pub struct ContainerRow {
    pub name: String,
    pub state: String,
    pub network: String,
    pub ports: String,
}

/// Parse the once-captured `podman ps -a` snapshot:
/// `{{.Names}}\t{{.State}}\t{{.Networks}}\t{{.Ports}}` (Networks may be
/// empty for host-net in some podman versions).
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

/// Every container name nyams can manage. Presence != expected:
/// [`expected_services`] filters by enabled+local, so disabled
/// leftovers never FAIL and enabled services are never invisible.
pub const STACK: &[&str] = &[
    "jellyfin", "ferrofin", "plex", "emby", "silo", "sonarr", "radarr", "lidarr",
    "prowlarr", "bazarr", "qbittorrent", "sabnzbd", "seerr",
    "flaresolverr", "unpackerr", "recyclarr", "watchtower", "gluetun", "holyarrs", "unarr", "scryer",
];

fn local_enabled(ctx: &Ctx, enabled_env: &str, default: bool, mode_env: &str) -> bool {
    ctx.enabled(enabled_env, default)
        && matches!(
            ctx.get(mode_env).map(|m| m.trim().to_ascii_lowercase()).as_deref(),
            None | Some("" | "local")
        )
}

/// Services expected to have a local container (external/disabled excluded).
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
            "ferrofin" => "ferrofin",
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

/// Service -> compose `container_name`. Prefixed installs
/// (`<project>-<service>`) FAILed on bare-name matching, and a foreign
/// bare `sonarr` PASSed for this install; compose is the authority.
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

/// This install's container name for `service` (compose, else bare name).
pub fn container_name_for(ctx: &Ctx, service: &str) -> String {
    compose_container_names(&ctx.compose_raw)
        .into_iter()
        .find(|(s, _)| s == service).map_or_else(|| service.to_string(), |(_, container)| container)
}

/// Snapshot row for this install's `service` — never a foreign bare name.
pub fn find_container<'a>(
    ctx: &Ctx,
    rows: &'a [ContainerRow],
    service: &str,
) -> Option<&'a ContainerRow> {
    let wanted = container_name_for(ctx, service);
    rows.iter().find(|r| r.name == wanted)
}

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

/// Ports bound beyond loopback expose the service (`0.0.0.0:`,
/// `[::]:`, LAN IP). qBittorrent peer port 6881 is LAN-facing by
/// design and exempt — warning on it is a permanent false WARN.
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
                } else if ports_lan_exposed(name, &row.ports)
                    && !super::config::lan_services(ctx).contains(name.as_str())
                {
                    out.push(Outcome::warn(
                        id,
                        S,
                        format!("{name} running, port bound beyond loopback (LAN) but not in LAN_SERVICES: {}", row.ports),
                        "nyams start recreates it on the configured bind",
                    ));
                } else if !ports_lan_exposed(name, &row.ports)
                    && super::config::lan_services(ctx).contains(name.as_str())
                    && !row.ports.is_empty()
                {
                    out.push(Outcome::warn(
                        id,
                        S,
                        format!("{name} running loopback-only but LAN_SERVICES wants LAN: {}", row.ports),
                        "nyams start recreates it on 0.0.0.0 (LAN reachable)",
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
    // Leftovers: running disabled/external containers are findings
    // (WARN; FAIL for Watchtower, which holds the podman socket),
    // stopped ones SKIP, another install's is noted ignored.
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

/// Expected host port for the port-holder check. Alt-Arr stacks
/// resolve persisted-or-canonical exactly as compose generation
/// does (`HOLYARRS_PORT` / `SCRYER_PORT` in .env, else canonical
/// 6262 / 8181); a hardcoded copy here once named Scryer 8082,
/// a port nothing publishes. An unparseable persisted value falls
/// back to canonical — env lint reports the bad value itself.
fn expected_host_port(ctx: &Ctx, svc: &str) -> Option<u16> {
    let persisted = |key: &str| {
        ctx.get(key)
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|port| *port != 0)
    };
    match svc {
        "holyarrs" => nyams_config::resolved_host_port(svc, persisted("HOLYARRS_PORT")),
        "scryer" => nyams_config::resolved_host_port(svc, persisted("SCRYER_PORT")),
        _ => [
            ("jellyfin", 8096), ("ferrofin", 8096), ("emby", 8096), ("plex", 32400),
            ("silo", 8090), ("sonarr", 8989), ("radarr", 7878), ("lidarr", 8686),
            ("prowlarr", 9696), ("bazarr", 6767), ("seerr", 5055),
            ("qbittorrent", 8081), ("sabnzbd", 8080),
        ]
        .iter()
        .find(|(name, _)| *name == svc)
        .map(|(_, port)| *port),
    }
}

/// Name foreign holder of expected ports for not-running services.
pub fn port_holders(ctx: &Ctx) -> Vec<Outcome> {
    let rows = parse_ps(&ctx.ps_snapshot);
    let running: std::collections::BTreeSet<String> = rows.iter().filter(|r| r.state=="running").map(|r| r.name.clone()).collect();
    let mut out=Vec::new();
    for svc in expected_services(ctx) {
        if running.iter().any(|n| n==&svc || n.ends_with(&format!("-{svc}"))) { continue; }
        if let Some(port) = expected_host_port(ctx, &svc) {
            if let Some(holder)=holder_name(port) {
                out.push(Outcome::fail("ports.holder",S,format!("{svc} cannot start: host port {port} held by {holder} — not a nyams container"),"stop that process yourself or move the service port in Settings, then nyams start; nyams will not kill it"));
            }
        }
    }
    if out.is_empty(){out.push(Outcome::pass("ports.holder",S,"no foreign process holds expected service ports"));}
    out
}
fn holder_name(port:u16)->Option<String>{
    let mut inodes=std::collections::BTreeSet::new();
    for f in ["/proc/net/tcp","/proc/net/tcp6"]{
        if let Ok(text)=std::fs::read_to_string(f){
            for line in text.lines().skip(1){let v:Vec<&str>=line.split_whitespace().collect();if v.len()>=10 && v[3]=="0A" && v[1].rsplit(':').next().and_then(|p|u16::from_str_radix(p,16).ok())==Some(port){inodes.insert(v[9].to_string());}}
        }
    }
    if inodes.is_empty(){return None;}
    if let Ok(rd)=std::fs::read_dir("/proc"){
        for e in rd.flatten(){
            let name=e.file_name().to_string_lossy().to_string();
            if name.parse::<u32>().is_err(){continue;}
            if let Ok(fds)=std::fs::read_dir(e.path().join("fd")){
                for fd in fds.flatten(){
                    if let Ok(target)=std::fs::read_link(fd.path()){
                        let s=target.to_string_lossy();
                        if s.strip_prefix("socket:[").and_then(|x|x.strip_suffix(']')).is_some_and(|i|inodes.contains(i)){
                            let comm=std::fs::read_to_string(e.path().join("comm")).map_or_else(|_|"unknown".into(),|x|x.trim().to_string());
                            return Some(format!("{comm} (pid {name})"));
                        }
                    }
                }
            }
        }
    }
    Some("another process (owner not visible; sudo ss -tlnp to identify)".into())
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
        assert!(
            out.iter().any(|o| o.id == "container.foreign.sonarr"
                && o.status == Status::Skip
                && o.detail.contains("not this install's")),
            "{out:?}"
        );
        // Prefixed missing + foreign present = FAIL.
        let ps = "sonarr\trunning\tbridge\t127.0.0.1:8989->8989/tcp\n";
        let out = states(&ctx(compose, ps));
        assert!(
            out.iter().any(|o| o.id == "container.sonarr" && o.status == Status::Fail),
            "{out:?}"
        );
    }

    #[test]
    fn running_disabled_leftover_warns_watchtower_fails() {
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
        let out = states(&ctx("", "lidarr\texited\tnyams\t\n"));
        assert!(
            out.iter().any(|o| o.id == "container.lidarr" && o.status == Status::Skip),
            "{out:?}"
        );
    }

    #[test]
    fn alt_arr_expected_port_resolves_persisted_or_canonical() {
        // Regression: doctor named Scryer 8082 while compose
        // publishes canonical 8181 (or the persisted SCRYER_PORT).
        let mut c = ctx("", "");
        assert_eq!(expected_host_port(&c, "scryer"), Some(8181));
        assert_eq!(expected_host_port(&c, "holyarrs"), Some(6262));
        c.env.insert("SCRYER_PORT".into(), "9999".into());
        c.env.insert("HOLYARRS_PORT".into(), "7777".into());
        assert_eq!(expected_host_port(&c, "scryer"), Some(9999));
        assert_eq!(expected_host_port(&c, "holyarrs"), Some(7777));
        c.env.insert("SCRYER_PORT".into(), "bogus".into());
        assert_eq!(expected_host_port(&c, "scryer"), Some(8181));
        assert_eq!(expected_host_port(&c, "unpackerr"), None);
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

