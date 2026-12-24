use std::fs;
use std::time::{Duration, Instant};

use super::compose_config::{human_compose_output, LAN_DEFAULT_SERVICES};
use super::enabled::enabled_set;
use super::lifecycle::{append, refs};
use super::podman_err;
use super::primary::{effective_lan_services, media_host_port};
use crate::App;

/// Human status line first, then whatever filtered detail
/// podman-compose produced (warnings, real errors). The raw output
/// is mostly bare name/ID lines and the provider banner — see
/// `human_compose_output`.
pub(super) fn append_compose_result(out: &mut String, status: &str, output: &nyams_podman::Output) {
    append(out, status);
    append(out, &human_compose_output(&output.combined_trimmed()));
}

/// Published port expectation: bind IP, host/container port,
/// protocol all matter — port number alone passed LAN-exposed
/// admin UI, mapping to nothing, and udp-only qBit as recovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExpectedPort {
    pub(super) host_ip: String,
    pub(super) host: u16,
    pub(super) container: u16,
    pub(super) udp: bool,
}

impl ExpectedPort {
    fn describe(&self) -> String {
        format!(
            "{}:{}->{}/{}",
            self.host_ip,
            self.host,
            self.container,
            if self.udp { "udp" } else { "tcp" }
        )
    }
    /// Missing container-port/protocol is parser drift, not breakage;
    /// present-but-different mismatches. Host IP exception: missing/
    /// empty is wildcard in podman, never passes loopback expectation.
    fn matches(&self, p: &nyams_podman::PortMapping) -> bool {
        if p.host_port != Some(self.host) {
            return false;
        }
        if p.container_port.is_some_and(|c| c != self.container) {
            return false;
        }
        let want_proto = if self.udp { "udp" } else { "tcp" };
        if p.protocol
            .as_deref()
            .is_some_and(|proto| !proto.eq_ignore_ascii_case(want_proto))
        {
            return false;
        }
        match p.host_ip.as_deref().map(str::trim) {
            Some(ip) if ip == self.host_ip => true,
            // Wildcard spellings satisfy a wildcard expectation only.
            Some("" | "0.0.0.0" | "::" | "[::]") | None => self.host_ip == "0.0.0.0",
            // ::1 is loopback too (custom services may bind it).
            Some("::1" | "[::1]") => self.host_ip == "127.0.0.1",
            _ => false,
        }
    }
}

/// VPN netns tenants present in `desired`, from config flags: qBit
/// always rides gluetun under USE_VPN; prowlarr/sabnzbd only when
/// routed. Only local services land in `desired`, so external or
/// disabled tenants drop out here automatically.
pub(super) fn vpn_tenants(app: &App, desired: &[String]) -> Vec<String> {
    // Keyed on gluetun being in desired, not just USE_VPN: backup
    // acts on the compose file on disk, which may lag a config edit
    // in either direction.
    if !desired.iter().any(|d| d == "gluetun") {
        return Vec::new();
    }
    let mut tenants = vec!["qbittorrent"];
    if app.cfg.use_prowlarr_vpn {
        tenants.push("prowlarr");
    }
    if app.cfg.use_sabnzbd_vpn {
        tenants.push("sabnzbd");
    }
    tenants
        .into_iter()
        .filter(|t| desired.iter().any(|d| d == t))
        .map(str::to_string)
        .collect()
}

fn is_vpn_tenant(app: &App, service: &str, desired: &[String]) -> bool {
    desired.iter().any(|d| d == "gluetun")
        && (service == "qbittorrent"
            || (service == "prowlarr" && app.cfg.use_prowlarr_vpn)
            || (service == "sabnzbd" && app.cfg.use_sabnzbd_vpn))
}

/// Web-UI port spec for a built-in service, before LAN/VPN placement:
/// (host, container). `None` = publishes nothing (unpackerr,
/// recyclarr, gluetun itself, unknown/custom handled separately).
pub(super) fn builtin_web_port(service: &str) -> Option<(u16, u16)> {
    Some(match service {
        "sonarr" => (8989, 8989),
        "radarr" => (7878, 7878),
        "lidarr" => (8686, 8686),
        "prowlarr" => (9696, 9696),
        "bazarr" => (6767, 6767),
        "jellyfin" | "ferrofin" | "emby" => (8096, 8096),
        "plex" => (32400, 32400),
        "silo" => (8090, 8080),
        "flaresolverr" => (8191, 8191),
        "seerr" => (5055, 5055),
        "qbittorrent" => (8081, 8081),
        "sabnzbd" => (8080, 8080),
        // Canonical host ports; `expected_ports` overrides the host
        // side with the resolved persisted port for these two.
        "holyarrs" => (nyams_config::HOLYARRS_CANONICAL_HOST_PORT, 6262),
        "scryer" => (nyams_config::SCRYER_CANONICAL_HOST_PORT, 8080),
        _ => return None,
    })
}

/// Ports on service's own container. Gluetun carries tenants'
/// (web UIs loopback, qBit peer 0.0.0.0 tcp+udp); tenants publish
/// nothing — verified against gluetun. LAN opt-in flips bind IP,
/// mirroring compose. Custom: declared loopback ports.
pub(super) fn expected_ports(app: &App, service: &str, desired: &[String]) -> Vec<ExpectedPort> {
    let mut lan = enabled_set(&app.cfg)
        .and_then(|set| effective_lan_services(&app.cfg, &set))
        .unwrap_or_default();
    if app.cfg.lan_services.trim().is_empty() {
        // Default LAN policy (media + Seerr) applies to whatever
        // the rendered desired set actually contains: verification
        // checks the compose file that was rendered, which may lag
        // a config edit that disabled a service still in `desired`.
        for name in desired {
            if LAN_DEFAULT_SERVICES.contains(&name.as_str()) {
                lan.insert(name.clone());
            }
        }
    }
    let bind = |svc: &str| {
        if lan.contains(svc) {
            "0.0.0.0".to_string()
        } else {
            "127.0.0.1".to_string()
        }
    };
    if service == "gluetun" {
        let mut ports = Vec::new();
        for tenant in vpn_tenants(app, desired) {
            if let Some((host, container)) = builtin_web_port(&tenant) {
                ports.push(ExpectedPort {
                    host_ip: bind(&tenant),
                    host,
                    container,
                    udp: false,
                });
            }
            if tenant == "qbittorrent" {
                for udp in [false, true] {
                    ports.push(ExpectedPort {
                        host_ip: "0.0.0.0".into(),
                        host: 6881,
                        container: 6881,
                        udp,
                    });
                }
            }
        }
        return ports;
    }
    if is_vpn_tenant(app, service, desired) {
        return Vec::new();
    }
    if service == "unarr" {
        return [(18989,8989),(17878,7878),(19696,9696),(18686,8686)].into_iter().map(|(host,container)| ExpectedPort{host_ip:bind(service),host,container,udp:false}).collect();
    }
    if let Some((canonical_host, container)) = builtin_web_port(service) {
        // Concurrent media servers share container ports (8096
        // family): the host side follows the enabled-set assignment
        // (primary keeps the canonical port), never a fixed guess.
        // Alt-Arr host ports are persisted-or-canonical, exactly as
        // compose generation resolved them; verifying against the
        // canonical alone failed every start for a persisted port
        // (and Scryer's stale 8082 failed even the default).
        let host = match service {
            "holyarrs" => app.cfg.holyarrs_host_port(),
            "scryer" => app.cfg.scryer_host_port(),
            _ => enabled_set(&app.cfg)
                .ok()
                .and_then(|set| media_host_port(&app.cfg, &set, service))
                .unwrap_or(canonical_host),
        };
        let mut ports = vec![ExpectedPort {
            host_ip: bind(service),
            host,
            container,
            udp: false,
        }];
        if service == "qbittorrent" {
            for udp in [false, true] {
                ports.push(ExpectedPort {
                    host_ip: "0.0.0.0".into(),
                    host: 6881,
                    container: 6881,
                    udp,
                });
            }
        }
        return ports;
    }
    // Custom service: declared ports from custom-services.yml. A
    // load error here means compose regeneration already failed (or
    // will); verification degrades to running-only rather than
    // inventing ports.
    crate::custom_services::load_custom_services(&app.install_dir)
        .unwrap_or_default()
        .into_iter()
        .find(|c| c.name == service)
        .map(|c| {
            c.ports
                .into_iter()
                .map(|p| ExpectedPort {
                    host_ip: p.host_ip.unwrap_or_else(|| "127.0.0.1".into()),
                    host: p.host,
                    container: p.container,
                    udp: p.udp,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Expected services not verifiably up: missing/duplicated/not
/// running/without exact published ports (half-recreated state).
/// VPN tenants verify ports against gluetun, so a stranded tenant
/// is unhealthy even if its container claims to run.
fn unhealthy_services(
    app: &App,
    expected: &[String],
    desired: &[String],
) -> Result<Vec<(String, String)>, String> {
    let containers = app.podman.list_containers().map_err(podman_err)?;
    Ok(unhealthy_from_containers(app, expected, desired, &containers))
}

fn unhealthy_from_containers(
    app: &App,
    expected: &[String],
    desired: &[String],
    containers: &[nyams_podman::ContainerStatus],
) -> Vec<(String, String)> {
    let mut bad = Vec::new();
    for service in expected {
        let mine: Vec<&nyams_podman::ContainerStatus> = containers
            .iter()
            .filter(|c| c.service_or_name() == service.as_str())
            .collect();
        // Duplicates are exactly what a half-recreate leaves behind:
        // a healthy twin must never mask a broken one (or vice versa).
        if mine.len() > 1 {
            bad.push((
                service.clone(),
                format!(
                    "{} duplicate containers for this service ({})",
                    mine.len(),
                    mine.iter()
                        .map(|c| format!("{}:{}", c.name, c.state.as_str()))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
            continue;
        }
        let Some(c) = mine.first() else {
            bad.push((service.clone(), "container does not exist".to_string()));
            continue;
        };
        if !c.state.is_running() {
            bad.push((service.clone(), format!("container is {}", c.state.as_str())));
            continue;
        }
        let mut missing: Vec<String> = expected_ports(app, service, desired)
            .into_iter()
            .filter(|want| !c.ports.iter().any(|p| want.matches(p)))
            .map(|want| want.describe())
            .collect();
        // Tenant ports live on gluetun: verify there, and require
        // exactly one running gluetun carrying them.
        if is_vpn_tenant(app, service, desired) {
            if let Some((host, container)) = builtin_web_port(service) {
                let want = ExpectedPort {
                    host_ip: "127.0.0.1".into(),
                    host,
                    container,
                    udp: false,
                };
                let gluetuns: Vec<&nyams_podman::ContainerStatus> = containers
                    .iter()
                    .filter(|g| g.service_or_name() == "gluetun")
                    .collect();
                let carried = gluetuns.len() == 1
                    && gluetuns[0].state.is_running()
                    && gluetuns[0].ports.iter().any(|p| want.matches(p));
                if !carried {
                    missing.push(format!("{} (on gluetun)", want.describe()));
                }
            }
        }
        if !missing.is_empty() {
            bad.push((
                service.clone(),
                format!(
                    "running but expected port(s) not published as {}",
                    missing.join(", ")
                ),
            ));
        }
    }
    bad
}

/// Desired service names from the compose file on disk (update /
/// backup paths, which act on the file as rendered). Empty when the
/// file is missing/unreadable — callers then fall back to the
/// requested set and let compose itself report the real error.
pub(crate) fn desired_services_from_compose(app: &App) -> Vec<String> {
    fs::read_to_string(app.compose_path())
        .map(|yaml| nyams_cli::service_names_from_compose(&yaml))
        .unwrap_or_default()
}

/// Recovery ladder cap, checked between attempts. In-flight op can
/// overrun by podman timeout; cap prevents unbounded escalation
/// (hours) when every attempt hangs.
const RECOVERY_DEADLINE: Duration = Duration::from_secs(30 * 60);

/// `compose up` that never leaves a half-recreated stack.
/// podman-compose can die mid-recreate (exit 125) having deleted
/// containers and detached others from ports; reporting and
/// stopping turns a healthy stack into doctor FAILs.
///
/// Ladder, each step ps-verified: 1. primary up (named non-desired
/// service errors before any up; success + verify failure =
/// warning, no mutating recovery on a guess); 2. retry only
/// unhealthy (no --remove-orphans, healthy untouched); 3. per-
/// service `--force-recreate`; 4. remove label-verified container
/// then fresh up. Gluetun expands to netns tenants. Deadline-capped;
/// only verified all-up returns Ok.
pub(crate) fn compose_up_recovering(
    app: &App,
    services: &[String],
    desired: &[String],
    force_recreate: bool,
) -> Result<(nyams_podman::Output, Vec<String>), String> {
    // One compose-up/recovery ladder per project at a time, even when
    // independent service operations run in parallel.
    let _compose_guard = super::compose_mutation_guard();
    compose_up_recovering_with_deadline(app, services, desired, force_recreate, RECOVERY_DEADLINE)
}

fn compose_up_recovering_with_deadline(
    app: &App,
    services: &[String],
    desired: &[String],
    force_recreate: bool,
    deadline: Duration,
) -> Result<(nyams_podman::Output, Vec<String>), String> {
    let started = Instant::now();
    // Named-but-not-desired: refuse before touching podman. The
    // service was disabled/removed (or never existed); an orphan
    // container of that name still running is not success.
    let unknown: Vec<&String> = services
        .iter()
        .filter(|s| !desired.contains(s))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "service(s) {} are not in the desired compose configuration \
             (disabled, external, or unknown; desired: {}); nothing was started. \
             Enable the service first, or run `nyams start` for the whole stack",
            unknown
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            if desired.is_empty() {
                "<none>".to_string()
            } else {
                desired.join(", ")
            }
        ));
    }
    // Pause-process preflight: if ps fails that way, up + ladder are
    // doomed noise — bail once with guidance. Other ps failures do
    // not block start. Migrate/reboot never automatic.
    if let Err(e) = app.podman.list_containers() {
        if e.is_pause_process_failure() {
            return Err(format!(
                "Podman cannot start anything: {}\nNothing was started and automatic \
                 recovery was not attempted: nyams will not run `podman system migrate` \
                 without your explicit confirmation (dashboard: Repair Podman button; \
                 terminal: `podman system migrate`, then `nyams start`).",
                podman_err(e)
            ));
        }
    }
    let mut expected: Vec<String> = if services.is_empty() {
        desired.to_vec()
    } else {
        services.to_vec()
    };
    let expand = |list: &[String]| -> Vec<String> {
        let mut out = list.to_vec();
        if out.iter().any(|s| s == "gluetun") {
            for tenant in vpn_tenants(app, desired) {
                if !out.contains(&tenant) {
                    out.push(tenant);
                }
            }
        }
        out
    };
    let deadline_hit = |errors: &mut Vec<String>| -> bool {
        if started.elapsed() >= deadline {
            errors.push(format!(
                "recovery deadline ({}s) reached; not escalating further",
                deadline.as_secs()
            ));
            true
        } else {
            false
        }
    };

    // Port-holder preflight: foreign holder (e.g. socat forward on
    // 8096) blocks only its service; rest start + reconcile. Never kill.
    let mut blocked_notes: Vec<String> = Vec::new();
    let mut start_services: Vec<String> = services.to_vec();
    {
        let running: std::collections::BTreeSet<String> = app.podman.list_containers().map(|cs| cs.into_iter().filter(|c| c.state.as_str()=="running").map(|c| c.service_or_name().to_string()).collect()).unwrap_or_default();
        let mut blocked: Vec<String> = Vec::new();
        for svc in &expected {
            if running.contains(svc) { continue; }
            for port in expected_ports(app, svc, desired) {
                if let Some(holder) = super::port_holder::holder_for_port(port.host, port.udp) {
                    // Own rootlessport/pasta forwarder for a running
                    // container is exempt via running check above.
                    blocked.push(svc.clone());
                    blocked_notes.push(format!("error: {svc} cannot start: host port {}/{} ({}) is already held by {} — not a nyams container. nyams did not kill it. Stop that process yourself, move {svc} to another port in Settings, or disable it, then run `nyams start {svc}`.", port.host, if port.udp{"udp"}else{"tcp"}, port.host_ip, holder.describe()));
                    break;
                }
            }
        }
        if !blocked.is_empty() {
            if blocked.len() >= expected.len() {
                return Err(blocked_notes.join("\n"));
            }
            if start_services.is_empty() {
                start_services = expected.iter().filter(|s| !blocked.contains(s)).cloned().collect();
            } else {
                start_services.retain(|s| !blocked.contains(s));
                if start_services.is_empty() { return Err(blocked_notes.join("\n")); }
            }
            expected.retain(|s| !blocked.contains(s));
        }
    }
    let services: &[String] = &start_services;
    let primary = if force_recreate {
        app.podman.up_force_recreate(&refs(services))
    } else {
        app.podman.up(&refs(services))
    };
    let mut notes: Vec<String> = blocked_notes.clone();
    let mut errors: Vec<String> = Vec::new();
    let mut last_output: Option<nyams_podman::Output> = None;
    let bad_after_primary: Option<Vec<(String, String)>>;
    match primary {
        Ok(output) => {
            last_output = Some(output);
            match unhealthy_services(app, &expected, desired) {
                Ok(bad) if bad.is_empty() => {
                    return Ok((last_output.unwrap(), notes));
                }
                Ok(bad) => {
                    notes.push(format!(
                        "warning: compose up reported success but {} not verifiably up ({}); recovering",
                        bad.iter().map(|(s, _)| s.as_str()).collect::<Vec<_>>().join(", "),
                        bad.iter().map(|(s, r)| format!("{s}: {r}")).collect::<Vec<_>>().join("; ")
                    ));
                    bad_after_primary = Some(bad);
                }
                Err(e) => {
                    // Primary succeeded; a ps hiccup must not trigger
                    // mutating recovery against a possibly-healthy
                    // stack. Warn and stop.
                    notes.push(format!(
                        "warning: compose up succeeded but containers could not be \
                         verified ({e}); not mutating the stack on a guess — \
                         check `nyams status` / `nyams doctor`"
                    ));
                    return Ok((last_output.unwrap(), notes));
                }
            }
        }
        Err(e) => {
            // Pause-process state: ladder cannot fix a runtime that cannot
            // list containers; bail with guidance, migrate only on explicit
            // confirmation, never automatic.
            let pause = e.is_pause_process_failure();
            let err = podman_err(e);
            if pause {
                return Err(format!(
                    "compose up failed: {err}\nAutomatic recovery was not attempted: \
                     no retry can fix this, and nyams will not run \
                     `podman system migrate` without your explicit confirmation \
                     (dashboard: Repair Podman button; terminal: `podman system migrate`, \
                     then `nyams start`)."
                ));
            }
            if super::port_holder::is_bind_conflict(&err) {
                let mut msg = format!("compose up failed: {err}");
                for svc in &expected { for port in expected_ports(app, svc, desired) { if let Some(h)=super::port_holder::holder_for_port(port.host, port.udp) { msg += &format!("\nerror: {svc} cannot start: host port {} is already held by {} — not a nyams container. nyams did not kill it.", port.host, h.describe()); } } }
                return Err(msg);
            }
            if expected.is_empty() {
                return Err(format!("compose up failed: {err}"));
            }
            notes.push(format!(
                "warning: compose up failed ({err}); recovering the stack automatically"
            ));
            errors.push(err);
            match unhealthy_services(app, &expected, desired) {
                Ok(bad) if bad.is_empty() => {
                    notes.push(
                        "warning: compose up failed but every expected container is \
                         verifiably up; not retrying (an orphan may have survived — \
                         check `nyams status`)"
                            .to_string(),
                    );
                    return Ok((last_output.unwrap_or_default(), notes));
                }
                Ok(bad) => bad_after_primary = Some(bad),
                Err(e) => {
                    errors.push(format!("could not verify containers after compose up: {e}"));
                    bad_after_primary = None;
                }
            }
        }
    }

    // Step 2: only unhealthy services, never --remove-orphans.
    if !deadline_hit(&mut errors) {
        let retry_list: Vec<String> = match &bad_after_primary {
            Some(bad) => expand(&bad.iter().map(|(s, _)| s.clone()).collect::<Vec<_>>()),
            None => expected.clone(),
        };
        if !retry_list.is_empty() {
            let retry = if force_recreate {
                app.podman.up_force_recreate(&refs(&retry_list))
            } else {
                app.podman.up(&refs(&retry_list))
            };
            match retry {
                Ok(output) => last_output = Some(output),
                Err(e) => errors.push(format!(
                    "retry of unhealthy services without --remove-orphans: {}",
                    podman_err(e)
                )),
            }
        }
    }

    for round in 0..2 {
        let bad = match unhealthy_services(app, &expected, desired) {
            Ok(bad) if bad.is_empty() => {
                notes.push("info: stack recovered; all expected containers are up.".to_string());
                return Ok((last_output.unwrap_or_default(), notes));
            }
            Ok(bad) => bad,
            Err(e) => {
                errors.push(format!("could not verify containers during recovery: {e}"));
                break;
            }
        };
        // Gluetun among the bad expands the round to its tenants:
        // recreating gluetun alone strands them in the dead netns.
        let action: Vec<(String, String)> = expand(&bad.iter().map(|(s, _)| s.clone()).collect::<Vec<_>>())
            .into_iter()
            .map(|svc| {
                let reason = bad
                    .iter()
                    .find(|(s, _)| *s == svc)
                    .map(|(_, r)| r.clone())
                    .unwrap_or_else(|| "shares gluetun's network namespace".to_string());
                (svc, reason)
            })
            .collect();
        for (service, reason) in &action {
            if deadline_hit(&mut errors) {
                break;
            }
            if round == 1 {
                // Remove the half-recreated container(s) (label-
                // verified by rm_force; duplicates included) so a
                // fresh create cannot collide with stale state.
                if let Ok(containers) = app.podman.managed_containers(service) {
                    for c in &containers {
                        let target = if c.id.is_empty() { c.name.as_str() } else { c.id.as_str() };
                        if let Err(e) = app.podman.rm_force(target) {
                            errors.push(format!(
                                "removing half-recreated {service} container: {}",
                                podman_err(e)
                            ));
                        }
                    }
                }
                notes.push(format!("info: recreating {service} fresh ({reason})"));
                match app.podman.up(&[service.as_str()]) {
                    Ok(output) => last_output = Some(output),
                    Err(e) => errors.push(format!("fresh up {service}: {}", podman_err(e))),
                }
            } else {
                notes.push(format!("info: force-recreating {service} ({reason})"));
                match app.podman.up_force_recreate(&[service.as_str()]) {
                    Ok(output) => last_output = Some(output),
                    Err(e) => {
                        errors.push(format!("force-recreate {service}: {}", podman_err(e)))
                    }
                }
            }
        }
    }

    match unhealthy_services(app, &expected, desired) {
        Ok(bad) if bad.is_empty() && !expected.is_empty() => {
            notes.push("info: stack recovered; all expected containers are up.".to_string());
            Ok((last_output.unwrap_or_default(), notes))
        }
        Ok(bad) => Err(format!(
            "compose up failed and automatic recovery could not bring up: {}\n{}\n{}\n\
             run `nyams start` again; if it persists, `nyams doctor` names what is down",
            if bad.is_empty() {
                "<none verified>".to_string()
            } else {
                bad.iter()
                    .map(|(s, r)| format!("{s} ({r})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            notes.join("\n"),
            errors.join("\n")
        )),
        Err(e) => Err(format!(
            "compose up failed and recovery could not verify the stack: {e}\n{}\n{}",
            notes.join("\n"),
            errors.join("\n")
        )),
    }
}

#[cfg(test)]
mod tests;
