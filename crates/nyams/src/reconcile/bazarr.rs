use crate::App;
use crate::stack::{ConfigRestart, restart_running_service};
use nyams_arr::{ArrKind, Transport, is_this_machine};
use nyams_config::Mode;
use std::sync::Arc;
use std::time::Duration;
use super::{arr_specs, parse_url, service_enabled};

/// YAML single-quoted scalar (apostrophes doubled). Seed values
/// were unquoted, so an adopted key containing `:`/`#`/a leading
/// special character corrupted the seed; managed values are
/// always quoted now.
pub(super) fn yaml_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// One scalar from a flat YAML section, without a round-trip.
pub(super) fn yaml_section_value(yaml: &str, section: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    for line in yaml.lines() {
        if !line.starts_with(|ch: char| ch.is_whitespace()) && line.contains(':') {
            in_section = line.trim_end() == format!("{section}:");
            continue;
        }
        if in_section {
            if let Some((name, value)) = line.trim().split_once(':') {
                if name.trim() == key {
                    return Some(
                        value
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'')
                            .to_string(),
                    );
                }
            }
        }
    }
    None
}

/// Desired Bazarr config.yaml sections + primary-media note.
/// Reconciled every run (seed-once wiring went stale on key
/// rotation/mode switch): `general.use_*`, sonarr/radarr sections
/// from the shared endpoint derivation, and primary integration
/// (`use_plex`/`use_jellyfin` exactly the primary's + its section;
/// external primary = external URL). Existing keys/tokens/libraries
/// preserved; empty key, foreign OAuth Plex, unsupported primary
/// (emby/silo), missing external URL are named in the note.
#[allow(clippy::type_complexity)]
pub(super) fn bazarr_desired_sections(
    app: &App,
    bazarr_host_network: bool,
    existing_yaml: &str,
) -> Result<(Vec<(String, Vec<(String, String)>)>, Option<String>), String> {
    let mut general: Vec<(String, String)> = Vec::new();
    general.push(("minimum_score".into(),"90".into()));
    general.push(("use_embedded_subs".into(),"false".into()));
    // Languages profile seeded from SUBTITLE_LANGUAGES (codes).
    let langs:Vec<&str>=app.cfg.subtitle_languages.split(',').map(str::trim).filter(|s|!s.is_empty()).collect();
    if !langs.is_empty(){
        general.push(("subtitle_languages".into(),langs.join(",")));
    }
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
                    } else if app.cfg.primary_arr_stack=="unarr" {
                        "unarr".to_string()
                    } else {
                        service.to_string()
                    },
                    if bazarr_host_network && app.cfg.primary_arr_stack=="unarr" { kind.default_port()+10000 } else { kind.default_port() },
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
    // Primary endpoint error must not block Sonarr/Radarr wiring:
    // media flags left as-is, note carries the failure.
    let mut primary_note: Option<String> = None;
    match crate::stack::enabled_set(&app.cfg) {
        Ok(set) => match crate::stack::primary_media_endpoint(
            &app.cfg,
            &set,
            bazarr_host_network,
        ) {
            Ok(Some(ep)) if ep.service == "plex" => {
                general.push(("use_plex".into(), "true".into()));
                general.push(("use_jellyfin".into(), "false".into()));
                sections.push((
                    "plex".to_string(),
                    vec![
                        ("ip".into(), yaml_quote(&ep.host)),
                        ("port".into(), ep.port.to_string()),
                        ("ssl".into(), if ep.ssl { "true" } else { "false" }.into()),
                    ],
                ));
                let oauth = yaml_section_value(existing_yaml, "plex", "auth_method")
                    .is_some_and(|v| v == "oauth");
                let has_key = ["apikey", "token"].iter().any(|key| {
                    yaml_section_value(existing_yaml, "plex", key)
                        .is_some_and(|v| !v.is_empty())
                });
                if oauth
                    && yaml_section_value(existing_yaml, "plex", "ip")
                        .is_some_and(|ip| ip != ep.host)
                {
                    primary_note = Some(
                        "Bazarr Plex integration uses OAuth and pointed                          elsewhere; re-authenticate Plex in Bazarr settings                          if library refreshes fail"
                            .into(),
                    );
                } else if !has_key {
                    primary_note = Some(
                        "Bazarr is pointed at primary plex but has no Plex                          token yet; add it in Bazarr settings (Plex                          integration) to finish wiring"
                            .into(),
                    );
                }
            }
            Ok(Some(ep)) if matches!(ep.service.as_str(), "jellyfin" | "ferrofin") => {
                general.push(("use_plex".into(), "false".into()));
                general.push(("use_jellyfin".into(), "true".into()));
                sections.push((
                    "jellyfin".to_string(),
                    vec![("url".into(), yaml_quote(&ep.url()))],
                ));
                let has_key = yaml_section_value(existing_yaml, "jellyfin", "apikey")
                    .is_some_and(|v| !v.is_empty());
                if !has_key {
                    primary_note = Some(format!(
                        "Bazarr is pointed at primary {} ({}) but has no Jellyfin API key yet; add it in Bazarr settings (Jellyfin integration) to finish wiring",
                        ep.service,
                        ep.url()
                    ));
                }
            }
            Ok(Some(ep)) => {
                // emby/silo: no Bazarr integration exists. Both
                // flags off — never point Bazarr at a secondary.
                general.push(("use_plex".into(), "false".into()));
                general.push(("use_jellyfin".into(), "false".into()));
                primary_note = Some(format!(
                    "primary media server {} has no Bazarr integration;                      use_plex/use_jellyfin are off and secondary media                      servers are not substituted",
                    ep.service
                ));
            }
            Ok(None) => {
                general.push(("use_plex".into(), "false".into()));
                general.push(("use_jellyfin".into(), "false".into()));
                let was_on = ["use_plex", "use_jellyfin"].iter().any(|key| {
                    yaml_section_value(existing_yaml, "general", key)
                        .is_some_and(|v| v == "true")
                });
                if was_on {
                    primary_note = Some(
                        "no primary media server is enabled; Bazarr media                          integration turned off (its stored keys are kept)"
                            .into(),
                    );
                }
            }
            Err(e) => {
                primary_note = Some(format!(
                    "Bazarr primary-media wiring failed: {e}; media                      integration flags left as-is"
                ));
            }
        },
        Err(e) => {
            primary_note = Some(format!(
                "Bazarr primary-media wiring failed: {e}"
            ));
        }
    }
    let mut out = vec![("general".to_string(), general)];
    out.extend(sections);
    Ok((out, primary_note))
}

/// Apply managed sections preserving every other line. Line-based
/// on purpose: flat shape, and a YAML round-trip would reformat/
/// drop comments in a user-owned file.
pub(super) fn update_yaml_sections(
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

pub(super) const BAZARR_PORT: u16 = 6767;
/// Post-restart Bazarr API wait: slower (Python) than Servarr;
/// bounds a crash-looping container.
pub(super) const BAZARR_API_WAIT: Duration = Duration::from_secs(30);

pub(super) enum BazarrProbe {
    /// Bazarr is answering but rejected `BAZARR_API_KEY` (401/403):
    /// the restart worked, the key in `.env` does not match
    /// `auth.apikey` in config.yaml. Terminal — polling will not
    /// change it.
    AuthRejected(u16),
    NotReady(String),
}

/// Poll `/api/system/status` (key-authenticated) until 200 or
/// deadline; at least one attempt always.
pub(super) fn bazarr_api_ready(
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

/// Reconcile local Bazarr wiring in config.yaml; external Bazarr
/// is reported, not edited or claimed wired. Changed file: Bazarr
/// reads it only at startup, so restart running container and
/// verify API before claiming success. No change = no restart;
/// stopped/absent applies next start; paused reported. Failed
/// restart/verify is a `failed` line (exit 1) with the fix.
pub(super) fn reconcile_bazarr_with(
    app: &App,
    t: &Arc<dyn Transport>,
    api_deadline: Duration,
) -> Option<String> {
    let c = &app.cfg;
    if !service_enabled(app, "bazarr") {
        // Disabled: config.yaml and its wiring stay untouched
        // (disable keeps data); re-enabling reconciles again.
        return None;
    }
    if c.bazarr_mode == Mode::External {
        let primary = crate::stack::enabled_set(c)
            .ok()
            .and_then(|set| {
                crate::stack::primary_media_endpoint(c, &set, false)
                    .ok()
                    .flatten()
            })
            .map(|ep| format!(" and at primary {} ({})", ep.service, ep.url()))
            .unwrap_or_default();
        return Some(format!(
            "Bazarr: external; its wiring is not managed by nyams \
             (check Bazarr settings point at the configured              Sonarr/Radarr{primary})"
        ));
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
    let (sections, primary_note) =
        match bazarr_desired_sections(app, host_network, &existing) {
            Ok(v) => v,
            Err(reason) => return Some(format!("Bazarr: wiring failed: {reason}")),
        };
    let note = match primary_note {
        Some(primary) => format!("{note}; {primary}"),
        None => note,
    };
    let updated = update_yaml_sections(&existing, &sections);
    if updated == existing {
        return Some(format!(
            "Bazarr: wiring already correct{note}"
        ));
    }
    match nyams_config::atomic_write(&path, &updated) {
        // Unchanged on disk (raced with an identical write): the
        // running Bazarr already has this wiring; no restart.
        Ok(false) => Some(format!(
            "Bazarr: wiring already correct{note}"
        )),
        Err(e) => Some(format!(
            "Bazarr: wiring failed: cannot write {}: {e}",
            path.display()
        )),
        Ok(true) => Some(bazarr_apply_after_write(app, t, api_deadline, &note)),
    }
}

/// Restart running Bazarr after config write, verify API. Failures
/// carry `failed` so the command exits 1.
pub(super) fn bazarr_apply_after_write(
    app: &App,
    t: &Arc<dyn Transport>,
    api_deadline: Duration,
    note: &str,
) -> String {
    let updated = format!("Bazarr: wiring updated in config.yaml{note}");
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
