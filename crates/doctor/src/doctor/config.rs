use super::{Ctx, Outcome, Section};

const S: Section = Section::Config;

/// Every known `.env` key, from the config crate's schema table (the
/// single source that also drives parse/render) plus its extra known
/// keys (`NYAMS_ADMIN_USERNAME`, `NYAMS_DASHBOARD_AUTOSTART`, and the
/// legacy derived `QBITTORRENT_LOCAL_ENABLED`). Doctor
/// used to keep a hand-copied list here; it went stale and flagged
/// legitimate legacy/external keys as typos. Never reintroduce a
/// local copy.
pub fn known_keys() -> Vec<&'static str> {
    let mut keys = nyams_config::Config::KNOWN_KEYS.to_vec();
    keys.extend_from_slice(nyams_config::EXTRA_KNOWN_KEYS);
    keys
}

/// Parse .env text -> (map, duplicate keys), using the config
/// crate's parser — the exact grammar config load uses. Doctor used
/// to keep its own trim-and-unquote parser here; it diverged on
/// special-character passwords (double-quoted `$$`/`\"`/`\\` escapes
/// were left in the value, single-quoted literals and inline
/// comments were mangled), so doctor logged in with a different
/// password than the stack and reported auth failure on a correct
/// setup. Never reintroduce a local parser: one grammar, one place.
/// Malformed lines are dropped from the map (as config load rejects
/// them) and reported by [`env_lint`] as `env.parse`.
pub fn parse_env(raw: &str) -> (std::collections::BTreeMap<String, String>, Vec<String>) {
    let outcome = nyams_config::parse_env(raw, ".env");
    let map = outcome
        .entries
        .into_iter()
        .map(|entry| (entry.key, entry.value))
        .collect();
    (map, outcome.duplicate_keys)
}

/// `.env:LINE` or `.env:LINE:KEY` prefix of a config parse error,
/// with the message dropped: parse messages can echo trailing value
/// text, and doctor output must never carry a secret fragment.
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
    // Same parser as config load: a line config load would reject
    // (unterminated quote, `${...}` interpolation, control chars)
    // is a doctor FAIL with its location, not silently dropped —
    // a dropped password line otherwise surfaces as a bogus
    // "credentials not configured / login failed" downstream.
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
    // Exact schema membership only: suffix heuristics (_ENABLED,
    // _API_KEY) masked real typos and are unnecessary now that the
    // list comes from the schema itself.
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
            // metadata follows symlinks: target mode checked too (audit #23).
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

/// Compose drift, text-scan tolerant of malformed YAML: every finding
/// is a mismatch, never mere presence (no permanent WARNs). Seerr gets
/// no host-net exemption.
pub fn compose_drift(ctx: &Ctx) -> Vec<Outcome> {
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
    // Port findings are scanned ONLY inside a `ports:` section. A bare
    // quoted digit anywhere else is not a port — every generated
    // healthcheck has `curl --max-time "5"` as a list item, which the
    // old whole-file scan reported as a loopback bypass on every
    // correct install.
    let mut in_ports = false;
    let mut ports_indent = 0usize;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        // Service headers: two-space indent "name:" under services:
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
                // Inline form: ports: ["8080", "127.0.0.1:9000:9000"]
                if let Some(inner) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                    for item in inner.split(',') {
                        check_port_item(item.trim(), &current_service, &mut out, &mut published);
                    }
                    in_ports = false;
                }
                continue;
            }
        }
        if in_ports {
            let is_item = t == "-" || t.starts_with("- ");
            // A sibling/parent key ends the section; list items may
            // sit at the same indent as the `ports:` key itself.
            if !is_item && indent <= ports_indent {
                in_ports = false;
            } else if is_item {
                check_port_item(
                    t.strip_prefix("- ").unwrap_or("").trim(),
                    &current_service,
                    &mut out,
                    &mut published,
                );
            }
        }
    }
    // Collision = same host port AND same protocol on overlapping
    // host IPs. qBittorrent 6881/tcp + 6881/udp is correct, not a
    // collision; 127.0.0.1:9000 + 192.168.1.5:9000 can coexist, but a
    // wildcard bind overlaps every specific bind of that port/proto.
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
    // Legacy Watchtower (enabled, no explicit opt-in marker) warns;
    // a deliberate opt-in does not — no permanent WARNs.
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
        out.push(Outcome::pass("compose.drift", S, "bridge networking, loopback ports, no collisions"));
    }
    out
}

/// One `ports:` list item: bare-port loopback bypass, 0.0.0.0 LAN
/// bind, and published-host-port collection for collision detection.
/// Only ever called for items inside a `ports:` section.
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
    out: &mut Vec<Outcome>,
    published: &mut Vec<Published>,
) {
    let spec = item.trim().trim_matches('"').trim_matches('\'');
    if spec.is_empty() {
        return;
    }
    if spec.contains("0.0.0.0:") {
        out.push(Outcome::warn(
            "compose.lanport",
            S,
            format!("{service} publishes on 0.0.0.0 (LAN): {spec}"),
            "bind 127.0.0.1 unless LAN access is deliberate",
        ));
    }
    // Protocol suffix: "127.0.0.1:6881:6881/udp" vs ".../tcp" differ.
    let (spec, proto) = match spec.rsplit_once('/') {
        Some((rest, p @ ("tcp" | "udp" | "sctp"))) => (rest, p),
        _ => (spec, "tcp"),
    };
    // Custom-service loopback bypass: bare "8080" (or 8080/tcp), no host_ip.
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
    // A host-port range (8000-8010) is recorded as-is: identical
    // ranges collide, partial overlaps are not modelled.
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

/// Downloads and media on same filesystem = hardlink imports work.
pub fn hardlink_paths(ctx: &Ctx) -> Vec<Outcome> {
    // Only a host-visible downloads path can be compared: the local
    // path for external qBit, never the remote machine's path.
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
                vec![Outcome::pass("paths.hardlink", S, "downloads+media same filesystem (hardlinks ok)")]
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
