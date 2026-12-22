use super::{Ctx, Outcome, Section};
use std::collections::BTreeSet;

const S: Section = Section::Config;

pub const KNOWN_KEYS: &[&str] = &[
    "MEDIA_DIRECTORY", "INSTALL_DIRECTORY", "PUID", "PGID", "TZ",
    "NYAMS_ADMIN_PASSWORD", "NYAMS_ADMIN_USERNAME", "NYAMS_DASHBOARD_PORT",
    "NYAMS_DASHBOARD_HOST", "MEDIA_SERVICE", "WATCHTOWER_ENABLED",
    "SEERR_ENABLED", "FLARESOLVERR_ENABLED", "UNPACKERR_ENABLED",
    "RECYCLARR_ENABLED", "PROWLARR_MODE", "PROWLARR_ENABLED",
    "SONARR_MODE", "RADARR_MODE", "LIDARR_MODE", "BAZARR_MODE",
    "QBITTORRENT_MODE", "QBITTORRENT_EXTERNAL_URL",
    "QBITTORRENT_EXTERNAL_USERNAME", "QBITTORRENT_EXTERNAL_PASSWORD",
    "QBITTORRENT_EXTERNAL_REMOTE_PATH", "QBITTORRENT_EXTERNAL_LOCAL_PATH",
    "USE_VPN", "USE_PROWLARR_VPN", "VPN_PROVIDER", "WIREGUARD_PRIVATE_KEY",
    "SONARR_API_KEY", "RADARR_API_KEY", "LIDARR_API_KEY",
    "PROWLARR_API_KEY", "BAZARR_API_KEY", "CUSTOM_SERVICES_DISABLED",
];

/// Parse .env text -> (map, duplicate keys). No interpolation, no
/// `$$` rewriting: the value written is the value used.
pub fn parse_env(raw: &str) -> (std::collections::BTreeMap<String, String>, Vec<String>) {
    let mut map = std::collections::BTreeMap::new();
    let mut dups = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim().to_string();
            let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
            if map.insert(k.clone(), v).is_some() {
                dups.push(k);
            }
        }
    }
    (map, dups)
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
    let (_, dups) = parse_env(&ctx.env_raw);
    for d in dups {
        out.push(Outcome::warn(
            "env.duplicate",
            S,
            format!("duplicate key {d} in .env (last wins)"),
            "remove the duplicate line from ~/.config/nyams/.env",
        ));
    }
    let unknown: Vec<&str> = ctx
        .env
        .keys()
        .map(String::as_str)
        .filter(|k| !KNOWN_KEYS.contains(k) && !k.ends_with("_ENABLED") && !k.ends_with("_API_KEY"))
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
    let mut published: Vec<(String, String)> = Vec::new(); // (host_port, service)
    for line in raw.lines() {
        let t = line.trim();
        // Service headers: two-space indent "name:" under services:
        if line.starts_with("  ") && !line.starts_with("    ") && t.ends_with(':') {
            current_service = t.trim_end_matches(':').to_string();
        }
        if t == "network_mode: host" || t == "network_mode: \"host\"" {
            out.push(Outcome::warn(
                "compose.hostnet",
                S,
                format!("{current_service} uses host networking; its ports are LAN-exposed"),
                "re-save setup in dashboard to regenerate bridge compose, then nyams restart",
            ));
        }
        if t.contains("0.0.0.0:") {
            out.push(Outcome::warn(
                "compose.lanport",
                S,
                format!("{current_service} publishes on 0.0.0.0 (LAN): {t}"),
                "bind 127.0.0.1 unless LAN access is deliberate",
            ));
        }
        // Custom-service loopback bypass: bare "8080" port, no host_ip.
        if t.starts_with("- \"") && t.ends_with('"') {
            let inner = &t[3..t.len() - 1];
            if inner.chars().all(|c| c.is_ascii_digit()) && !inner.is_empty() {
                out.push(Outcome::warn(
                    "compose.loopback_bypass",
                    S,
                    format!("{current_service} bare port \"{inner}\" binds 0.0.0.0"),
                    "use \"127.0.0.1:PORT:PORT\" in custom services",
                ));
            }
        }
        // Published host port collisions.
        if let Some(rest) = t.strip_prefix("- \"").or_else(|| t.strip_prefix("- ")) {
            let rest = rest.trim_end_matches('"');
            let parts: Vec<&str> = rest.split(':').collect();
            let host_port = match parts.len() {
                2 => Some(parts[0]),
                3 => Some(parts[1]),
                _ => None,
            };
            if let Some(p) = host_port {
                if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
                    published.push((p.to_string(), current_service.clone()));
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    for (port, svc) in &published {
        if !seen.insert(port.clone()) {
            out.push(Outcome::fail(
                "compose.port_collision",
                S,
                format!("host port {port} published more than once (incl. {svc})"),
                "change one service's port in dashboard Configuration",
            ));
        }
    }
    if ctx.enabled("WATCHTOWER_ENABLED", false) {
        out.push(Outcome::warn(
            "compose.watchtower",
            S,
            "Watchtower enabled: holds podman socket, auto-updates labelled services",
            "disable Watchtower in dashboard Configuration unless deliberate",
        ));
    }
    if out.is_empty() {
        out.push(Outcome::pass("compose.drift", S, "bridge networking, loopback ports, no collisions"));
    }
    out
}

/// Downloads and media on same filesystem = hardlink imports work.
pub fn hardlink_paths(ctx: &Ctx) -> Vec<Outcome> {
    let (Some(media), Some(dl)) = (
        ctx.get("MEDIA_DIRECTORY"),
        ctx.get("QBITTORRENT_EXTERNAL_REMOTE_PATH"),
    ) else {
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
