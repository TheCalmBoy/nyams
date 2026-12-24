use super::{Ctx, Outcome, Section};

const S: Section = Section::Config;

/// Every known `.env` key, from the config schema (single source)
/// plus its extra known keys. Never reintroduce a hand-copied list:
/// it went stale and flagged legitimate keys as typos.
pub fn known_keys() -> Vec<&'static str> {
    let mut keys = nyams_config::Config::KNOWN_KEYS.to_vec();
    keys.extend_from_slice(nyams_config::EXTRA_KNOWN_KEYS);
    keys
}

/// Parse .env with the config crate's parser — the exact grammar
/// config load uses. A local parser diverged on special-character
/// passwords, so doctor logged in differently from the stack. Never
/// reintroduce one. Malformed lines are reported by [`env_lint`].
pub fn parse_env(raw: &str) -> (std::collections::BTreeMap<String, String>, Vec<String>) {
    let outcome = nyams_config::parse_env(raw, ".env");
    let map = outcome
        .entries
        .into_iter()
        .map(|entry| (entry.key, entry.value))
        .collect();
    (map, outcome.duplicate_keys)
}

/// Location prefix of a parse error, message dropped: messages can
/// echo value text, and doctor output must never carry a secret.
fn parse_error_location(error: &str) -> String {
    let mut parts = error.splitn(4, ':');
    let source = parts.next().unwrap_or(".env");
    let Some(line) = parts.next() else {
        return source.to_string();
    };
    match parts.next() {
        // `source:line:KEY: message` — KEY is a valid env key.
        Some(key)
            if !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            format!("{source}:{line}:{key}")
        }
        _ => format!("{source}:{line}"),
    }
}

/// Effective LAN services: empty/unset = media+seerr default,
/// `none` = loopback-only, else explicit. Mirrors the stack parser.
pub fn lan_services(ctx: &Ctx) -> std::collections::BTreeSet<String> {
    let names: Vec<String> = ctx.get("LAN_SERVICES").unwrap_or("")
        .split(',').map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty()).collect();
    if names.is_empty() {
        return ["jellyfin","ferrofin","emby","plex","silo","seerr"].iter().map(|s| (*s).to_string()).collect();
    }
    if names == ["none"] { return std::collections::BTreeSet::default(); }
    names.into_iter().collect()
}

pub fn lan_bind(ctx: &Ctx) -> Vec<Outcome> {
    const KNOWN: &[&str] = &["jellyfin","ferrofin","emby","plex","silo","seerr","sonarr","radarr",
        "lidarr","bazarr","prowlarr","qbittorrent","sabnzbd","flaresolverr","none"];
    let raw: Vec<String> = ctx.get("LAN_SERVICES").unwrap_or("")
        .split(',').map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty()).collect();
    if raw.iter().any(|n| !KNOWN.contains(&n.as_str()))
        || (raw.len() > 1 && raw.iter().any(|n| n == "none")) {
        // Never echo the raw value (secret in wrong field).
        return vec![Outcome::fail("bind.lan", S,
            "LAN_SERVICES is invalid; stack start will fail".to_string(),
            "use comma-separated service names, or none for loopback-only")];
    }
    let lan = lan_services(ctx);
    let dash_host = ctx.get("NYAMS_DASHBOARD_HOST").unwrap_or("127.0.0.1");
    let dash_port = ctx.get("NYAMS_DASHBOARD_PORT").unwrap_or("8765");
    let dash = if matches!(dash_host, "127.0.0.1"|"::1"|"localhost") {
        format!("dashboard loopback {dash_host}:{dash_port}")
    } else {
        format!("dashboard LAN {dash_host}:{dash_port} (plaintext HTTP)")
    };
    if lan.is_empty() {
        return vec![Outcome::pass("bind.lan", S,
            format!("all services loopback-only (LAN_SERVICES=none); {dash}"))];
    }
    let list: Vec<&str> = lan.iter().map(String::as_str).collect();
    vec![Outcome::pass("bind.lan", S, format!(
        "LAN (0.0.0.0, plaintext HTTP): {}; loopback: admin UIs not listed; {dash}",
        list.join(", ")))]
}


/// Enabled media servers, mirroring config precedence on raw env:
/// `MEDIA_SERVERS_ENABLED`, else `ENABLED_SERVICES`, else legacy
/// `MEDIA_SERVICE` (default jellyfin).
fn enabled_media_servers(ctx: &Ctx) -> Vec<String> {
    const MEDIA: &[&str] = &["jellyfin", "ferrofin", "emby", "plex", "silo"];
    let parse_list = |raw: &str| -> Vec<String> {
        raw.split(',')
            .map(|n| n.trim().to_ascii_lowercase())
            .filter(|n| !n.is_empty() && n != "none")
            .collect()
    };
    if let Some(raw) = ctx.get("MEDIA_SERVERS_ENABLED") {
        return parse_list(raw)
            .into_iter()
            .filter(|n| MEDIA.contains(&n.as_str()))
            .collect();
    }
    if let Some(raw) = ctx.get("ENABLED_SERVICES") {
        return parse_list(raw)
            .into_iter()
            .filter(|n| MEDIA.contains(&n.as_str()))
            .collect();
    }
    vec![
        ctx.get("MEDIA_SERVICE")
            .unwrap_or("jellyfin")
            .trim()
            .to_ascii_lowercase(),
    ]
}

/// One service's compose block, or "" when absent. Per-service,
/// never global-contains: one media server's VAAPI wiring must not
/// mask another's missing wiring.
fn compose_service_block<'a>(yaml: &'a str, service: &str) -> &'a str {
    let header = format!("  {service}:\n");
    let Some(start) = yaml
        .find(&format!("\n{header}"))
        .map(|i| i + 1)
        .or_else(|| yaml.starts_with(&header).then_some(0))
    else {
        return "";
    };
    let rest = &yaml[start + header.len()..];
    let mut end = rest.len();
    let mut offset = 0;
    for line in rest.lines() {
        if !line.is_empty() && !line.starts_with("    ") {
            end = offset;
            break;
        }
        offset += line.len() + 1;
    }
    &rest[..end]
}

/// Ferrofin rows when enabled: password seeding (never passwordless),
/// plugin/unauth-stream notes, one-way migration, adoption state.
pub fn ferrofin(ctx: &Ctx) -> Vec<Outcome> {
    if !enabled_media_servers(ctx).iter().any(|m| m == "ferrofin") {
        return vec![Outcome::skip("media.ferrofin", S, "Ferrofin not selected")];
    }
    let mut out = Vec::new();
    match ctx.get("FERROFIN_ADMIN_PASSWORD").map(str::trim) {
        None | Some("") => out.push(Outcome::warn(
            "media.ferrofin", S,
            "FERROFIN_ADMIN_PASSWORD empty; nyams start generates and seeds it (fresh Ferrofin would otherwise start passwordless-admin)",
            "run nyams start",
        )),
        Some(_) => out.push(Outcome::pass(
            "media.ferrofin", S,
            "Ferrofin admin password seeded from FERROFIN_ADMIN_PASSWORD (fresh DB); adopted Jellyfin accounts keep their passwords",
        )),
    }
    out.push(Outcome::warn(
        "media.ferrofin", S,
        "Ferrofin does not run Jellyfin .NET plugins (AniDB/AniSearch/Trakt/Bookshelf/Moonbase unsupported); stream/subtitle URLs answer without auth on the LAN (tested v1.6.1) — never port-forward",
        "keep Ferrofin LAN-only; disable Ferrofin (or switch MEDIA_SERVICE back to jellyfin) to roll back (Jellyfin data untouched)",
    ));
    out.push(Outcome::warn(
        "media.ferrofin", S,
        "Ferrofin runs ghcr.io/mangoleaf/ferrofin:latest (floating, like Jellyfin) and its database migrations are one-way; nyams update backs up the config/ferrofin database subset to backups/ferrofin-pre-update-* before pulling/recreating it",
        "downgrading Ferrofin later requires restoring that pre-upgrade backup; do not just pin an older image against a migrated database",
    ));
    // Same downgrade hazard compose render warns about, for a saved .env.
    if let Some(overrides) = ctx.get("NYAMS_IMAGE_OVERRIDES") {
        for entry in overrides.split(',') {
            if let Some((service, image)) = entry.trim().split_once('=') {
                let (service, image) = (service.trim(), image.trim());
                if service == "ferrofin" && image != "ghcr.io/mangoleaf/ferrofin:latest" {
                    out.push(Outcome::warn(
                        "media.ferrofin", S,
                        format!(
                            "NYAMS_IMAGE_OVERRIDES pins ferrofin={image} instead of :latest; Ferrofin database migrations are one-way, so running an older Ferrofin against a migrated database can fail or corrupt it (downgrade)"
                        ),
                        "only downgrade with the backups/ferrofin-pre-update-* database backup restored, or remove the pin to float on :latest again",
                    ));
                }
            }
        }
    }
    let dst = ctx.install_dir.join("config").join("ferrofin");
    let adopted = dst.join("data").join("jellyfin.db").is_file();
    let fresh = dst.join("ferrofin.db").is_file();
    let jellyfin_db = ctx.install_dir.join("config").join("jellyfin").join("data").join("jellyfin.db").is_file();
    out.push(Outcome::pass(
        "media.ferrofin", S,
        if adopted {
            "Ferrofin data: adopted Jellyfin database copy in config/ferrofin (original preserved for rollback)".to_string()
        } else if fresh {
            "Ferrofin data: fresh database in config/ferrofin".to_string()
        } else if jellyfin_db {
            "Ferrofin data: Jellyfin database present, adoption copy happens on nyams start before first Ferrofin boot".to_string()
        } else {
            "Ferrofin data: fresh install on nyams start".to_string()
        },
    ));
    out
}

/// VAAPI passthrough for Jellyfin/Ferrofin: `MEDIA_VAAPI` vs compose
/// (`/dev/dri` + render/video `group_add`, per service block) and host
/// `/dev/dri`. Neither enabled = SKIP.
pub fn vaapi(ctx: &Ctx) -> Vec<Outcome> {
    let targets: Vec<String> = enabled_media_servers(ctx)
        .into_iter()
        .filter(|m| matches!(m.as_str(), "jellyfin" | "ferrofin"))
        .collect();
    if targets.is_empty() {
        return vec![Outcome::skip("media.vaapi", S, "VAAPI passthrough applies to Jellyfin/Ferrofin only")];
    }
    let mode = ctx.get("MEDIA_VAAPI").unwrap_or("auto").trim().to_ascii_lowercase();
    let mode = match mode.as_str() {
        "auto" => "auto",
        "on" | "true" | "yes" | "1" => "on",
        "off" | "false" | "no" | "0" => "off",
        other => {
            return vec![Outcome::fail(
                "media.vaapi", S,
                format!("MEDIA_VAAPI={other:?} is invalid; config load will reject it"),
                "set MEDIA_VAAPI to auto, on or off in .env",
            )];
        }
    };
    let dri_on_host = std::path::Path::new("/dev/dri").exists();
    targets
        .iter()
        .map(|media| {
            let block = compose_service_block(&ctx.compose_raw, media);
            let dri_in_compose = block.contains("/dev/dri:/dev/dri");
            let groups_in_compose = block.contains("group_add");
            match (mode, dri_in_compose) {
                ("off", false) => Outcome::pass(
                    "media.vaapi", S,
                    format!("VAAPI passthrough off (MEDIA_VAAPI=off); {media} transcodes on CPU"),
                ),
                ("off", true) => Outcome::warn(
                    "media.vaapi", S,
                    format!("MEDIA_VAAPI=off but the generated compose still passes /dev/dri through to {media} (stale compose file)"),
                    "run nyams start to regenerate the compose file",
                ),
                (_, true) if groups_in_compose => Outcome::pass(
                    "media.vaapi", S,
                    format!(
                        "VAAPI passthrough wired for {media}: /dev/dri device + render/video groups (MEDIA_VAAPI={mode}); enable VAAPI hardware acceleration in {media} settings to use it"
                    ),
                ),
                (_, true) => Outcome::warn(
                    "media.vaapi", S,
                    format!("/dev/dri is passed to {media} but render/video group_add is missing; the container user may not open the render node"),
                    "run nyams start to regenerate the compose file",
                ),
                ("on", false) => Outcome::warn(
                    "media.vaapi", S,
                    format!("MEDIA_VAAPI=on but the generated compose has no /dev/dri device for {media} (stale compose file)"),
                    "run nyams start to regenerate the compose file; if the host has no /dev/dri, container start will fail — use MEDIA_VAAPI=auto or off there",
                ),
                // auto+absent: correct without a render node, stale with one.
                (_, false) if dri_on_host => Outcome::warn(
                    "media.vaapi", S,
                    format!("host has /dev/dri and MEDIA_VAAPI=auto, but the generated compose does not pass it to {media} (stale compose file)"),
                    "run nyams start to regenerate the compose file",
                ),
                (_, false) => Outcome::pass(
                    "media.vaapi", S,
                    format!("VAAPI passthrough auto: no /dev/dri on this host, none passed to {media} (CPU transcode)"),
                ),
            }
        })
        .collect()
}

pub fn env_lint(ctx: &Ctx) -> Vec<Outcome> {
    let mut out = Vec::new();
    if ctx.env_raw.is_empty() {
        return vec![Outcome::fail(
            "env.file",
            S,
            ".env missing or empty",
            "run nyams install to create configuration",
        )];
    }
    // A line config load rejects is a FAIL with location, not silently
    // dropped (a dropped password reads as bogus auth failure).
    let parsed = nyams_config::parse_env(&ctx.env_raw, ".env");
    if !parsed.errors.is_empty() {
        let locations: Vec<String> = parsed
            .errors
            .iter()
            .take(5)
            .map(|e| parse_error_location(e))
            .collect();
        out.push(Outcome::fail(
            "env.parse",
            S,
            format!(
                ".env has {} parse error(s) config load would reject: {}",
                parsed.errors.len(),
                locations.join(", ")
            ),
            "fix those .env lines (quote special-character values; \
             single-quote a literal ${...}), then nyams start",
        ));
    }
    let (_, dups) = parse_env(&ctx.env_raw);
    for d in dups {
        out.push(Outcome::warn(
            "env.duplicate",
            S,
            format!("duplicate key {d} in .env (last wins)"),
            "remove the duplicate line from ~/.config/nyams/.env",
        ));
    }
    // Exact schema membership only: suffix heuristics masked real typos.
    let unknown: Vec<&str> = ctx
        .env
        .keys()
        .map(String::as_str)
        .filter(|k| !nyams_config::is_known_key(k))
        .collect();
    if !unknown.is_empty() {
        out.push(Outcome::warn(
            "env.unknown",
            S,
            format!("unknown keys (typos?): {}", unknown.join(", ")),
            "check spelling against dashboard Configuration fields",
        ));
    }
    match ctx.get("NYAMS_ADMIN_PASSWORD") {
        None | Some("") => out.push(Outcome::warn(
            "env.password",
            S,
            "no dashboard password set; one will be generated on start",
            "set NYAMS_ADMIN_PASSWORD in dashboard Configuration",
        )),
        Some(p) if p.eq_ignore_ascii_case("changeme") => out.push(Outcome::fail(
            "env.password",
            S,
            "dashboard password is the default 'changeme'",
            "set a real NYAMS_ADMIN_PASSWORD in dashboard Configuration",
        )),
        Some(p) if p.chars().count() < 12 => out.push(Outcome::warn(
            "env.password",
            S,
            "dashboard password shorter than 12 chars",
            "use a longer password, especially if dashboard is LAN-exposed",
        )),
        Some(_) => out.push(Outcome::pass("env.password", S, "dashboard password set")),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = ctx.install_dir.join(".env");
        if let Ok(md) = std::fs::metadata(&path) {
            // metadata follows symlinks: target mode checked too.
            if md.permissions().mode() & 0o077 != 0 {
                out.push(Outcome::warn(
                    "env.mode",
                    S,
                    ".env readable by group/other; it contains secrets",
                    "chmod 600 ~/.config/nyams/.env",
                ));
            }
        }
    }
    if out.iter().all(|o| o.status == super::Status::Pass) {
        out.push(Outcome::pass("env.file", S, ".env parses, keys known"));
    }
    out
}

/// Compose drift (malformed-YAML-tolerant scan): findings are
/// mismatches, never mere presence — no permanent WARNs.
pub fn compose_drift(ctx: &Ctx) -> Vec<Outcome> {
    let lan = lan_services(ctx);
    let mut out = Vec::new();
    let raw = &ctx.compose_raw;
    if raw.is_empty() {
        return vec![Outcome::fail(
            "compose.file",
            S,
            "compose file missing/empty",
            "re-save setup in dashboard to regenerate compose",
        )];
    }
    let mut current_service = String::new();
    let mut published: Vec<Published> = Vec::new();
    // Scan ports ONLY inside `ports:` — healthcheck `"5"` list items
    // elsewhere were reported as loopback bypasses on correct installs.
    let mut in_ports = false;
    let mut ports_indent = 0usize;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if line.starts_with("  ") && !line.starts_with("    ") && t.ends_with(':') {
            current_service = t.trim_end_matches(':').to_string();
            in_ports = false;
        }
        if t == "network_mode: host" || t == "network_mode: \"host\"" {
            out.push(Outcome::warn(
                "compose.hostnet",
                S,
                format!("{current_service} uses host networking; its ports are LAN-exposed"),
                "re-save setup in dashboard to regenerate bridge compose, then nyams restart",
            ));
        }
        if let Some(rest) = t.strip_prefix("ports:") {
            let rest = rest.trim();
            if rest.is_empty() || rest.starts_with('[') {
                in_ports = true;
                ports_indent = indent;
                if let Some(inner) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                    for item in inner.split(',') {
                        check_port_item(item.trim(), &current_service, &lan, &mut out, &mut published);
                    }
                    in_ports = false;
                }
                continue;
            }
        }
        if in_ports {
            let is_item = t == "-" || t.starts_with("- ");
            // Sibling/parent key ends the section; items may share its indent.
            if !is_item && indent <= ports_indent {
                in_ports = false;
            } else if is_item {
                check_port_item(
                    t.strip_prefix("- ").unwrap_or("").trim(),
                    &current_service,
                    &lan,
                    &mut out,
                    &mut published,
                );
            }
        }
    }
    // Collision = same port+protocol on overlapping IPs (6881 tcp+udp
    // is correct; wildcard overlaps every specific bind).
    for (i, a) in published.iter().enumerate() {
        for b in &published[i + 1..] {
            if a.port == b.port && a.proto == b.proto && ips_overlap(&a.host_ip, &b.host_ip) {
                out.push(Outcome::fail(
                    "compose.port_collision",
                    S,
                    format!(
                        "host port {}/{} published more than once ({} and {})",
                        a.port, a.proto, a.service, b.service
                    ),
                    "change one service's port in dashboard Configuration",
                ));
            }
        }
    }
    // Legacy Watchtower warns; deliberate opt-in does not.
    if ctx.enabled("WATCHTOWER_ENABLED", false) && !ctx.enabled("WATCHTOWER_OPT_IN", false) {
        out.push(Outcome::warn(
            "compose.watchtower",
            S,
            "Watchtower enabled without opt-in: holds podman socket, auto-updates labelled services",
            "it is migrated off on next nyams start/save; to keep it deliberately, \
             enable it in dashboard Configuration (sets WATCHTOWER_OPT_IN=true)",
        ));
    }
    if out.is_empty() {
        out.push(Outcome::pass("compose.drift", S, "bridge networking, port binds match LAN_SERVICES intent, no collisions"));
    }
    out
}

/// Published host port, collected for collision detection.
struct Published {
    host_ip: String, // "" = wildcard
    port: String,
    proto: String, // "tcp" unless /udp (or /sctp) suffix
    service: String,
}

fn ips_overlap(a: &str, b: &str) -> bool {
    let wild = |ip: &str| matches!(ip, "" | "0.0.0.0" | "::" | "[::]");
    wild(a) || wild(b) || a == b
}

fn check_port_item(
    item: &str,
    service: &str,
    lan: &std::collections::BTreeSet<String>,
    out: &mut Vec<Outcome>,
    published: &mut Vec<Published>,
) {
    let spec = item.trim().trim_matches('"').trim_matches('\'');
    if spec.is_empty() {
        return;
    }
    // VPN tenants publish via gluetun: judge by tenant owner
    // (LAN_SERVICES names the tenant, never gluetun).
    let host_port = spec.rsplit(':').nth(1).unwrap_or("");
    let owner = if service == "gluetun" {
        match host_port {
            "8081" | "6881" => "qbittorrent",
            "9696" => "prowlarr",
            "8080" => "sabnzbd",
            _ => service,
        }
    } else {
        service
    };
    let via = if owner == service { "" } else { " (via gluetun)" };
    if spec.contains("0.0.0.0:") && !lan.contains(owner)
        && !(owner == "qbittorrent" && spec.contains(":6881:"))
    {
        out.push(Outcome::warn(
            "compose.lanport",
            S,
            format!("{owner}{via} publishes on 0.0.0.0 (LAN) but is not in LAN_SERVICES: {spec}"),
            "nyams start regenerates compose from LAN_SERVICES intent",
        ));
    }
    if spec.starts_with("127.0.0.1:") && lan.contains(owner) {
        out.push(Outcome::warn(
            "compose.lanport",
            S,
            format!("{owner}{via} is LAN in LAN_SERVICES but compose binds loopback: {spec} (LAN devices cannot reach it)"),
            "nyams start regenerates compose and recreates the container on 0.0.0.0",
        ));
    }
    let (spec, proto) = match spec.rsplit_once('/') {
        Some((rest, p @ ("tcp" | "udp" | "sctp"))) => (rest, p),
        _ => (spec, "tcp"),
    };
    // Bare port = 0.0.0.0 loopback bypass.
    if !spec.is_empty() && spec.chars().all(|c| c.is_ascii_digit()) {
        out.push(Outcome::warn(
            "compose.loopback_bypass",
            S,
            format!("{service} bare port \"{spec}\" binds 0.0.0.0"),
            "use \"127.0.0.1:PORT:PORT\" in custom services",
        ));
        return; // random host port: nothing deterministic to collide
    }
    // [ip]:host:container | ip:host:container | host:container.
    // Ranges recorded as-is; partial overlaps not modelled.
    let (host_ip, host_port) = if let Some(rest) = spec.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((ip, tail)) => {
                let mut it = tail.split(':');
                (format!("[{ip}]"), it.next().unwrap_or(""))
            }
            None => return,
        }
    } else {
        let parts: Vec<&str> = spec.split(':').collect();
        match parts.len() {
            2 => (String::new(), parts[0]),
            3 => (parts[0].to_string(), parts[1]),
            _ => return,
        }
    };
    if !host_port.is_empty()
        && host_port.chars().all(|c| c.is_ascii_digit() || c == '-')
    {
        published.push(Published {
            host_ip,
            port: host_port.to_string(),
            proto: proto.to_string(),
            service: service.to_string(),
        });
    }
}

pub fn hardlink_paths(ctx: &Ctx) -> Vec<Outcome> {
    // Only a host-visible downloads path is comparable, never the remote path.
    let dl_owned = ctx.get("QBITTORRENT_EXTERNAL_REMOTE_PATH").map(str::to_string);
    let dl_ref = match ctx.get("QBITTORRENT_EXTERNAL_LOCAL_PATH") {
        Some(p) if !p.trim().is_empty() => Some(p),
        _ if ctx.get("QBITTORRENT_MODE").is_some_and(|m| m.trim().eq_ignore_ascii_case("external")) => None,
        _ => dl_owned.as_deref(),
    };
    let (Some(media), Some(dl)) = (ctx.get("MEDIA_DIRECTORY"), dl_ref) else {
        return vec![Outcome::skip("paths.hardlink", S, "media/downloads path not both configured")];
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let a = std::fs::metadata(media).map(|m| m.dev());
        let b = std::fs::metadata(dl).map(|m| m.dev());
        match (a, b) {
            (Ok(x), Ok(y)) if x == y => {
                let mut out = vec![Outcome::pass("paths.hardlink", S, "downloads+media same filesystem (hardlinks ok)")];
                out.push(hardlink_sample(media, dl));
                out
            }
            (Ok(_), Ok(_)) => vec![Outcome::warn(
                "paths.hardlink",
                S,
                "downloads and media on different filesystems: imports copy, double disk use",
                "put downloads inside the media tree (TRaSH /data layout)",
            )],
            _ => vec![Outcome::skip("paths.hardlink", S, "path missing, cannot compare filesystems")],
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (media, dl);
        vec![Outcome::skip("paths.hardlink", S, "unix only")]
    }
}

/// Per-service proxy: assignments resolve, each used proxy TCP-reachable
/// from host (original host, not container rewrite). Redacted only.
pub fn proxy(ctx: &Ctx) -> Vec<Outcome> {
    let raw_p = ctx.get("PROXIES").unwrap_or("");
    let raw_a = ctx.get("SERVICE_PROXIES").unwrap_or("");
    if raw_p.trim().is_empty() && raw_a.trim().is_empty() {
        return vec![Outcome::pass("proxy", S, "no per-service proxy assigned (direct)")];
    }
    let resolved = match nyams_config::resolve_service_proxies(raw_p, raw_a) {
        Ok(r) => r,
        Err(e) => return vec![Outcome::fail("proxy", S, format!("proxy config invalid: {e}"), "fix PROXIES/SERVICE_PROXIES in Settings")],
    };
    if resolved.is_empty() {
        return vec![Outcome::pass("proxy", S, "proxies defined, none assigned (direct)")];
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut parts = Vec::new();
    let mut failed = Vec::new();
    for (svc, proxy) in &resolved {
        parts.push(format!("{svc} via {} ({})", proxy.name, proxy.redacted()));
        if seen.insert(proxy.name.clone()) {
            let addr = format!("{}:{}", proxy.host, proxy.port);
            let ok = std::net::ToSocketAddrs::to_socket_addrs(&addr.as_str())
                .ok().and_then(|mut a| a.next())
                .is_some_and(|sa| std::net::TcpStream::connect_timeout(&sa, std::time::Duration::from_secs(2)).is_ok());
            if !ok { failed.push(format!("{} ({}) unreachable", proxy.name, proxy.redacted())); }
        }
    }
    if failed.is_empty() {
        vec![Outcome::pass("proxy", S, format!("{}; local/LAN bypass on", parts.join(", ")))]
    } else {
        vec![Outcome::fail("proxy", S, format!("{}; assigned: {}", failed.join(", "), parts.join(", ")), "start the proxy or fix PROXIES; assigned services cannot reach the internet until then")]
    }
}

/// Arr alternatives: primary valid, HolyArrs metadata, Scryer ack.
pub fn arr_alternatives(ctx: &Ctx) -> Vec<Outcome> {
    let primary = ctx.get("PRIMARY_ARR_STACK").unwrap_or("arr").trim().to_ascii_lowercase();
    let enabled = |k: &str| ctx.enabled(k, false);
    let mut out = Vec::new();
    // Original Arr switched off is a valid state only while an alt
    // stack is primary. Declared primary with Sonarr and Radarr
    // both disabled (hand-edited .env; the dashboard refuses to
    // switch the primary off) means nothing grabs — fail, don't
    // pass it as "primary Arr stack: arr". Defaults: both on.
    let original_arr_on =
        ctx.enabled("SONARR_ENABLED", true) || ctx.enabled("RADARR_ENABLED", true);
    let primary_ok = match primary.as_str() {
        "arr" => original_arr_on,
        "holyarrs" => enabled("HOLYARRS_ENABLED"),
        "unarr" => enabled("UNARR_ENABLED"),
        "scryer" => enabled("SCRYER_ENABLED"),
        _ => false,
    };
    out.push(if primary_ok {
        Outcome::pass("arr.primary", S, format!("primary Arr stack: {primary}"))
    } else if primary == "arr" {
        Outcome::fail("arr.primary", S,
            "PRIMARY_ARR_STACK=arr but Original Arr is switched off (Sonarr and Radarr disabled), so no Arr stack is grabbing".to_string(),
            "switch Original Arr on in the catalog, or make HolyArrs/Unarr/Scryer primary")
    } else {
        Outcome::fail("arr.primary", S, format!("PRIMARY_ARR_STACK={primary} but that stack is not enabled"),
            "enable it in Settings or set PRIMARY_ARR_STACK=arr")
    });
    if enabled("HOLYARRS_ENABLED") {
        let mode = ctx.get("HOLYARRS_METADATA_MODE").unwrap_or("own");
        let token = ctx.get("HOLYARRS_TMDB_TOKEN").unwrap_or("").trim();
        out.push(match (mode, token.is_empty()) {
            ("own", false) => Outcome::pass("holyarrs.metadata", S, "HolyArrs own-metadata with TMDB token"),
            ("own", true) => Outcome::fail("holyarrs.metadata", S, "HolyArrs own-metadata without TMDB token: adding titles will fail", "set HOLYARRS_TMDB_TOKEN in Settings"),
            ("full", _) => Outcome::warn("holyarrs.metadata", S, "HolyArrs hosted metadata: lookups go to author server", "own mode + TMDB token avoids hosted dependency"),
            _ => Outcome::fail("holyarrs.metadata", S, "HOLYARRS_METADATA_MODE invalid", "use own or full"),
        });
    }
    if enabled("SCRYER_ENABLED") && !ctx.enabled("SCRYER_SMG_ACK", false) {
        out.push(Outcome::warn("scryer.smg", S, "Scryer hosted metadata not acknowledged (no own-key mode)", "acknowledge in Settings"));
    }
    out
}

/// Sample: largest video in media vs same-size file in downloads.
/// Same inode = hardlinked; different inode / nlink 1 = copied.
#[cfg(unix)]
fn hardlink_sample(media: &str, dl: &str) -> Outcome {
    use std::os::unix::fs::MetadataExt;
    fn walk(root: &str, budget: &mut usize, out: &mut Vec<(u64, u64, u64, String)>) {
        if *budget == 0 { return; }
        let Ok(rd) = std::fs::read_dir(root) else { return };
        for e in rd.flatten() {
            if *budget == 0 { return; }
            *budget -= 1;
            let path = e.path();
            if path.is_dir() {
                walk(&path.to_string_lossy(), budget, out);
            } else if let Ok(m) = e.metadata() {
                let name = path.to_string_lossy().to_ascii_lowercase();
                if [".mkv", ".mp4", ".avi", ".m4v", ".mov", ".ts", ".webm"].iter().any(|x| name.ends_with(x)) {
                    out.push((m.len(), m.ino(), m.nlink(), path.to_string_lossy().into_owned()));
                }
            }
        }
    }
    let mut budget = 4000usize;
    let mut media_files = Vec::new();
    walk(media, &mut budget, &mut media_files);
    media_files.sort_by_key(|f| std::cmp::Reverse(f.0));
    let Some(sample) = media_files.first() else {
        return Outcome::skip("paths.hardlink.sample", S, "no video file in media to sample");
    };
    let mut budget = 4000usize;
    let mut dl_files = Vec::new();
    walk(dl, &mut budget, &mut dl_files);
    if let Some(match_) = dl_files.iter().find(|f| f.0 == sample.0) {
        if match_.1 == sample.1 {
            return Outcome::pass("paths.hardlink.sample", S,
                format!("sample import hardlinked (inode {}, nlink {})", sample.1, sample.2));
        }
        return Outcome::warn("paths.hardlink.sample", S,
            format!("sample import is a COPY: media inode {} nlink {} vs download inode {} (same size, different inode)", sample.1, sample.2, match_.1),
            "nyams start enables Use Hardlinks; existing copies stay copies until re-imported");
    }
    if sample.2 >= 2 {
        Outcome::pass("paths.hardlink.sample", S,
            format!("sample import nlink {} (hardlinked)", sample.2))
    } else {
        Outcome::warn("paths.hardlink.sample", S,
            "sample import nlink 1 and no same-size download found: likely copied, not hardlinked".to_string(),
            "nyams start enables Use Hardlinks; check downloads path is inside media filesystem")
    }
}
#[cfg(not(unix))]
fn hardlink_sample(_media: &str, _dl: &str) -> Outcome {
    Outcome::skip("paths.hardlink.sample", S, "unix only")
}

/// Backup coverage: every enabled catalog service config dir present
/// under install (backup is config-only: configs/DBs/secrets, no
/// metadata/images/trickplay/cache/logs), and a
/// backup archive exists. Secrets inside stay in archive (0600).
pub fn backup_coverage(ctx: &Ctx) -> Vec<Outcome> {
    const SERVICES: &[(&str, &str)] = &[
        ("jellyfin", "MEDIA_SERVERS_ENABLED"), ("ferrofin", "MEDIA_SERVERS_ENABLED"),
        ("emby", "MEDIA_SERVERS_ENABLED"), ("plex", "MEDIA_SERVERS_ENABLED"),
        ("silo", "MEDIA_SERVERS_ENABLED"),
        ("sonarr", ""), ("radarr", ""), ("lidarr", ""), ("prowlarr", ""),
        ("bazarr", ""), ("seerr", ""), ("qbittorrent", ""), ("sabnzbd", ""),
        ("flaresolverr", ""), ("holyarrs", "HOLYARRS_ENABLED"),
        ("unarr", "UNARR_ENABLED"), ("scryer", "SCRYER_ENABLED"),
        ("gluetun", ""), ("recyclarr", ""), ("unpackerr", ""),
    ];
    let media = ctx.get("MEDIA_SERVERS_ENABLED").unwrap_or("jellyfin");
    let mut present = Vec::new();
    let mut missing_enabled = Vec::new();
    for (svc, gate) in SERVICES {
        let dir = ctx.install_dir.join("config").join(svc);
        let enabled = match *gate {
            "MEDIA_SERVERS_ENABLED" => media.split(',').any(|s| s.trim() == *svc),
            "" => dir.exists(),
            key => ctx.enabled(key, false),
        };
        if dir.exists() { present.push(*svc); }
        else if enabled { missing_enabled.push(*svc); }
    }
    let mut out = Vec::new();
    if missing_enabled.is_empty() {
        out.push(Outcome::pass("backup.coverage", S,
            format!("backup covers config of: {}", present.join(", "))));
    } else {
        out.push(Outcome::warn("backup.coverage", S,
            format!("enabled services without config dir yet (nothing to back up): {}", missing_enabled.join(", ")),
            "start the stack once, then nyams backup"));
    }
    let backups = ctx.install_dir.join("backups");
    // Newest archive + its size, reported as-is: there is no backup
    // size guard, so size alone never warns (a genuinely huge
    // database is legitimate). Leak prevention is the config-only
    // exclusion policy enforced at backup time.
    let mut newest: Option<(std::time::SystemTime, u64, String)> = None;
    if let Ok(rd) = std::fs::read_dir(&backups) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".tar.gz") || name.contains("-full-") { continue; }
            if let Ok(md) = e.metadata() {
                let mtime = md.modified().unwrap_or(std::time::UNIX_EPOCH);
                if newest.as_ref().map_or(true, |(t, _, _)| mtime > *t) {
                    newest = Some((mtime, md.len(), name));
                }
            }
        }
    }
    let has_archive = newest.is_some();
    if let Some((_, size, name)) = &newest {
        out.push(Outcome::pass("backup.size", S,
            format!("newest backup {name} is {} MiB", size / (1024 * 1024))));
    }
    // Unreadable container-owned dirs will be skipped by backup.
    let mut unreadable=Vec::new();
    let mut stack=vec![ctx.install_dir.join("config")];
    let mut budget=4000usize;
    while let Some(dir)=stack.pop(){ if budget==0{break;} budget-=1; match std::fs::read_dir(&dir){Ok(rd)=>{for e in rd.flatten(){let path=e.path(); if path.is_dir() && !nyams_config::backup_excluded_config_path(&path.strip_prefix(&ctx.install_dir).unwrap_or(&path).to_string_lossy().replace('\\',"/"),true){stack.push(path);}}},Err(_)=>unreadable.push(dir.strip_prefix(&ctx.install_dir).unwrap_or(&dir).display().to_string())}}
    if !unreadable.is_empty(){out.push(Outcome::warn("backup.permission",S,format!("unreadable config dir(s) backup will skip: {}",unreadable.join(", ")),"fix ownership: podman unshare chown -R $(id -u):$(id -g) <path>"));}
    out.push(if has_archive {
        Outcome::pass("backup.exists", S, "backup archive present (contains secrets: keep private)")
    } else {
        Outcome::warn("backup.exists", S, "no nyams backup archive yet", "run nyams backup")
    });
    out
}
