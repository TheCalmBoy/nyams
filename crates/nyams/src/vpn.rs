//! `nyams check-vpn`: is the Gluetun tunnel actually up? The probe
//! runs **inside gluetun's netns only** (`wget` against its control
//! server on `127.0.0.1:8000`). Nothing goes to third-party IP-echo
//! services and the host's public IP is never fetched — the old
//! Python check exfiltrated both IPs to echo services. The IP shown
//! is the tunnel egress IP as Gluetun reports it.
//!
//! Verdict is the first word of the returned string: `PASS` (running
//! with egress IP reported), `FAIL` (explicitly stopped/error),
//! `UNKNOWN` (cannot tell — never dressed up as PASS). `Err` only
//! when podman itself is unavailable.

use std::net::IpAddr;
use std::time::Duration;

use crate::App;

/// Gluetun control server: loopback in its netns, never host-published.
const STATUS_URL: &str = "http://127.0.0.1:8000/v1/vpn/status";
const PUBLIC_IP_URL: &str = "http://127.0.0.1:8000/v1/publicip/ip";
const EXEC_TIMEOUT: Duration = Duration::from_secs(15);

/// Exec fixed `wget` in gluetun; argv is hard-coded, never user input.
fn wget_in_gluetun(app: &App, container: &str, url: &str) -> Result<String, String> {
    let out = app
        .podman
        .exec(
            container,
            &["wget", "-qO-", "--timeout=5", url],
            EXEC_TIMEOUT,
        )
        .map_err(|e| {
            let detail = e.detail();
            if detail.is_empty() {
                e.to_string()
            } else {
                format!("{e}: {detail}")
            }
        })?;
    Ok(out.stdout.trim().to_owned())
}

/// Extract a JSON field, tolerating Gluetun field-name drift.
fn json_field(text: &str, keys: &[&str]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let obj = value.as_object()?;
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn parse_public_ip(text: &str) -> Option<IpAddr> {
    if let Some(ip) = json_field(text, &["public_ip", "ip", "address"]) {
        if let Ok(ip) = ip.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    text.trim().parse::<IpAddr>().ok()
}

/// Tunnel status, exact-match only: substring matching PASSed a
/// stopped tunnel ("not running" contains "running"). Unknown
/// vocabulary is `Unknown`, never proof the VPN is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunnelStatus {
    Up,
    Down,
    Unknown,
}

fn classify_tunnel_status(status: &str) -> TunnelStatus {
    match status.trim().to_ascii_lowercase().as_str() {
        "running" | "up" => TunnelStatus::Up,
        "stopped" | "stop" | "error" | "failed" | "failure" | "down" => TunnelStatus::Down,
        _ => TunnelStatus::Unknown,
    }
}

/// Only PASS exits 0 (help: "exit 0 only if masked").
pub fn verdict_ok(text: &str) -> bool {
    text.trim_start().starts_with("PASS")
}

/// Appended to every verdict: a qBittorrent PASS must never imply
/// SABnzbd/Usenet traffic is masked when it runs outside the tunnel.
fn sabnzbd_warning(app: &App) -> Option<String> {
    let cfg = &app.cfg;
    if cfg.use_sabnzbd_vpn && !cfg.use_vpn {
        return Some(
            "warning: USE_SABNZBD_VPN is on but USE_VPN is off; SABnzbd is NOT \
             routed through a tunnel (enable USE_VPN or turn USE_SABNZBD_VPN off)"
                .to_string(),
        );
    }
    if cfg.use_vpn
        && cfg.sabnzbd_enabled
        && cfg.sabnzbd_mode == nyams_config::Mode::Local
        && !cfg.use_sabnzbd_vpn
    {
        return Some(
            "warning: SABnzbd is local but NOT routed through the VPN \
             (USE_SABNZBD_VPN=false): Usenet traffic leaves on the host \
             connection even when this check PASSes. Set USE_SABNZBD_VPN=true \
             and run nyams restart to route it through gluetun."
                .to_string(),
        );
    }
    None
}

pub fn check_vpn(app: &App) -> Result<String, String> {
    let verdict = check_vpn_inner(app)?;
    Ok(match sabnzbd_warning(app) {
        Some(warning) => format!("{verdict}\n{warning}"),
        None => verdict,
    })
}

fn check_vpn_inner(app: &App) -> Result<String, String> {
    if !app.cfg.use_vpn && !app.cfg.use_prowlarr_vpn {
        return Ok(
            "UNKNOWN: VPN is off in config (USE_VPN=false) — nothing to check. \
             qBittorrent traffic is not routed through a tunnel."
                .into(),
        );
    }

    let containers = app.podman.list_containers().map_err(|e| {
        format!(
            "could not list containers to find gluetun: {}",
            if e.detail().is_empty() {
                e.to_string()
            } else {
                format!("{e}: {}", e.detail())
            }
        )
    })?;
    let Some(gluetun) = containers.iter().find(|c| c.service_or_name() == "gluetun") else {
        return Ok(
            "UNKNOWN: VPN is on in config but there is no gluetun container. \
             Regenerate the compose file / run `nyams start`; until then \
             nothing is routed through a tunnel."
                .into(),
        );
    };
    if !gluetun.state.is_running() {
        return Ok(format!(
            "UNKNOWN: gluetun container is {} ({}), so the tunnel cannot be \
             verified. Services sharing its network namespace should be \
             blocked by the killswitch rather than leaking, but check \
             `nyams logs gluetun`.",
            gluetun.state.as_str(),
            gluetun.status.trim()
        ));
    }

    let status_text = match wget_in_gluetun(app, &gluetun.name, STATUS_URL) {
        Ok(t) => t,
        Err(e) => {
            return Ok(format!(
                "UNKNOWN: gluetun is running but its control server did not \
                 answer inside the container ({e}). If you set a control-server \
                 API key, this check cannot authenticate; otherwise check \
                 `nyams logs gluetun`."
            ));
        }
    };
    let status = json_field(&status_text, &["status", "vpn_status", "state"])
        .unwrap_or_else(|| status_text.trim().to_ascii_lowercase());
    let tunnel = classify_tunnel_status(&status);

    if tunnel == TunnelStatus::Down {
        return Ok(format!(
            "FAIL: gluetun control server reports the tunnel is \"{status}\". \
             The VPN is not up; dependents in its network namespace should be \
             killswitched, not leaking. Check `nyams logs gluetun`."
        ));
    }
    if tunnel != TunnelStatus::Up {
        return Ok(format!(
            "UNKNOWN: gluetun control server reported an unrecognised tunnel \
             status \"{status}\" — not treating that as proof the VPN is up."
        ));
    }

    let ip_text = match wget_in_gluetun(app, &gluetun.name, PUBLIC_IP_URL) {
        Ok(t) => t,
        Err(e) => {
            return Ok(format!(
                "UNKNOWN: gluetun reports the tunnel running, but querying its \
                 public IP inside the container failed ({e}). Not calling \
                 that a pass."
            ));
        }
    };
    match parse_public_ip(&ip_text) {
        Some(ip) => {
            let country = json_field(&ip_text, &["country", "country_code"])
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            Ok(format!(
                "PASS: gluetun tunnel is running; egress IP reported inside \
                 the VPN network namespace is {ip}{country}. (Checked via \
                 Gluetun's control server in-container only — no host IP was \
                 fetched and nothing was sent to IP-echo services. DNS/IPv6 \
                 leak checks are not covered.)"
            ))
        }
        None => Ok(format!(
            "UNKNOWN: gluetun reports the tunnel running but returned no \
             usable public IP ({:?}). Not calling that a pass.",
            ip_text.chars().take(120).collect::<String>()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_parsing() {
        assert_eq!(
            parse_public_ip(r#"{"public_ip":"185.1.2.3","country":"NL"}"#)
                .unwrap()
                .to_string(),
            "185.1.2.3"
        );
        assert_eq!(
            parse_public_ip(r#"{"ip":"2001:db8::1"}"#).unwrap().to_string(),
            "2001:db8::1"
        );
        assert_eq!(parse_public_ip(" 185.1.2.3 \n").unwrap().to_string(), "185.1.2.3");
        assert_eq!(parse_public_ip(r#"{"public_ip":"999.1.1.1"}"#), None);
        assert_eq!(parse_public_ip("not an ip"), None);
        assert_eq!(parse_public_ip(""), None);
    }

    #[test]
    fn verdict_exit_semantics() {
        assert!(verdict_ok("PASS: tunnel up"));
        assert!(!verdict_ok("FAIL: tunnel stopped"));
        assert!(!verdict_ok("UNKNOWN: cannot tell"));
        assert!(!verdict_ok(""));
    }

    #[test]
    fn sabnzbd_leak_warning() {
        let dir = std::env::temp_dir().join(format!("nyams-vpn-test-{}", std::process::id()));
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "UTC".into(),
        };
        let mut cfg = nyams_config::Config::defaults(&ctx);
        cfg.use_vpn = true;
        cfg.sabnzbd_enabled = true;
        let app = App {
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::new(dir.clone()),
            cfg,
            install_dir: dir.clone(),
        };
        let warning = sabnzbd_warning(&app).expect("leak warning");
        assert!(warning.contains("NOT routed"), "{warning}");
        assert!(warning.contains("USE_SABNZBD_VPN=true"), "{warning}");
        let mut app2 = App {
            cfg: app.cfg.clone(),
            install_dir: dir.clone(),
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::new(dir.clone()),
        };
        app2.cfg.use_sabnzbd_vpn = true;
        assert!(sabnzbd_warning(&app2).is_none());
        app2.cfg.use_sabnzbd_vpn = false;
        app2.cfg.sabnzbd_enabled = false;
        assert!(sabnzbd_warning(&app2).is_none());
    }

    #[test]
    fn tunnel_status_exact_match_only() {
        for up in ["running", "up", " Running ", "UP"] {
            assert_eq!(classify_tunnel_status(up), TunnelStatus::Up, "{up:?}");
        }
        for down in ["stopped", "stop", "error", "failed", "down"] {
            assert_eq!(classify_tunnel_status(down), TunnelStatus::Down, "{down:?}");
        }
        // Substring traps: none of these may read as up (or down).
        for unknown in [
            "not running", "setup", "group", "startup", "running-ish",
            "stopping", "errored", "", "unknown", "{\"status\":\"running\"}",
        ] {
            assert_eq!(
                classify_tunnel_status(unknown),
                TunnelStatus::Unknown,
                "{unknown:?}"
            );
        }
    }

    #[test]
    fn status_field_parsing() {
        assert_eq!(
            json_field(r#"{"status":"running"}"#, &["status"]).as_deref(),
            Some("running")
        );
        assert_eq!(json_field("garbage", &["status"]), None);
    }
}
