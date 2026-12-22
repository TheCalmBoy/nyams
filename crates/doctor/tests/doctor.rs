use nyams_doctor::doctor::api::{arr_outcome, http_get, qbit_outcome, HttpResponse, ARR, QBIT_WEBUI_PORT};
use nyams_doctor::doctor::config::{compose_drift, env_lint, parse_env};
use nyams_doctor::doctor::containers::states;
use nyams_doctor::doctor::host::{disk_outcome, parse_df};
use nyams_doctor::doctor::render::{render_json, render_text};
use nyams_doctor::doctor::wiring::{expected_qbit_host, wiring_outcome};
use nyams_doctor::doctor::{exit_code, Ctx, Status};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn ctx(env: &str, compose: &str, ps: &str) -> Ctx {
    let (map, _) = parse_env(env);
    Ctx {
        install_dir: "/nonexistent-nyams-test".into(),
        env: map,
        env_raw: env.to_string(),
        compose_raw: compose.to_string(),
        ps_snapshot: ps.to_string(),
        probe_timeout: Duration::from_secs(2),
    }
}

fn has(out: &[nyams_doctor::doctor::Outcome], id: &str, st: Status) -> bool {
    out.iter().any(|o| o.id == id && o.status == st)
}

// Acceptance 1+9: legacy host-net incl. Seerr, no exemption.
#[test]
fn hostnet_seerr_warned() {
    let compose = "services:\n  seerr:\n    network_mode: host\n  sonarr:\n    network_mode: host\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert_eq!(out.iter().filter(|o| o.id == "compose.hostnet").count(), 2);
    assert!(out.iter().any(|o| o.detail.contains("seerr")));
}

// Acceptance 2: media disk 89% WARNs even though home is fine.
#[test]
fn media_disk_89_warns() {
    let (pct, free) = parse_df("Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/sda1 409600000 364544000 47185920 89% /mnt/disk1\n").unwrap();
    assert_eq!(pct, 89);
    assert_eq!(disk_outcome("disk.media", "/mnt/disk1", pct, free).status, Status::Warn);
    assert_eq!(disk_outcome("disk.media", "/x", 99, 1.0).status, Status::Fail);
    assert_eq!(disk_outcome("disk.media", "/x", 50, 100.0).status, Status::Pass);
}

// Acceptance 3: sonarr down = FAIL, exit 1.
#[test]
fn container_down_fails() {
    let out = states(&ctx("", "", "sonarr\texited\tnyams\t\njellyfin\trunning\tnyams\t127.0.0.1:8096->8096/tcp\n"));
    assert!(has(&out, "container.sonarr", Status::Fail));
    assert!(has(&out, "container.jellyfin", Status::Pass));
    assert_eq!(exit_code(&out), 1);
}

// Acceptance 4+401: identity mismatch and API-key mismatch fail fast.
#[test]
fn arr_identity_and_401() {
    let sonarr = &ARR[0];
    let wrong = arr_outcome(sonarr, Some(HttpResponse { status: 200, body: "{\"appName\":\"Radarr\"}".into() }));
    assert_eq!(wrong.status, Status::Fail);
    assert!(wrong.detail.contains("port 8989 is Radarr"));
    let unauth = arr_outcome(sonarr, Some(HttpResponse { status: 401, body: String::new() }));
    assert_eq!(unauth.status, Status::Fail);
    assert!(unauth.detail.contains("API key mismatch"));
    let ok = arr_outcome(sonarr, Some(HttpResponse { status: 200, body: "{\"appName\":\"Sonarr\"}".into() }));
    assert_eq!(ok.status, Status::Pass);
}

// Acceptance 5: qBit ban reported, fix = restart, no retry semantics.
#[test]
fn qbit_ban() {
    let out = qbit_outcome(Some(HttpResponse { status: 403, body: "banned".into() }));
    assert_eq!(out.status, Status::Fail);
    assert!(out.fix.unwrap().contains("restart qBittorrent"));
}

// H6: qBit WebUI is 8081 (8080 is SABnzbd) in probe + wiring, and a
// 200 from some other service is not a qBittorrent pass.
#[test]
fn qbit_port_8081_and_identity() {
    assert_eq!(QBIT_WEBUI_PORT, 8081);
    let down = qbit_outcome(None);
    assert!(down.detail.contains("127.0.0.1:8081"), "{}", down.detail);
    assert!(!down.detail.contains("8080"), "{}", down.detail);
    let ok = qbit_outcome(Some(HttpResponse { status: 200, body: "v5.0.0".into() }));
    assert_eq!(ok.status, Status::Pass);
    let squatter = qbit_outcome(Some(HttpResponse { status: 200, body: "<html>SABnzbd</html>".into() }));
    assert_eq!(squatter.status, Status::Fail);
    assert!(squatter.detail.contains("8081"), "{}", squatter.detail);
    let wiring = wiring_outcome("sonarr", "host.containers.internal", Some("200"));
    assert!(wiring.detail.contains(":8081"), "{}", wiring.detail);
    assert!(!wiring.detail.contains("8080"), "{}", wiring.detail);
    let wiring_down = wiring_outcome("sonarr", "127.0.0.1", None);
    assert!(wiring_down.detail.contains(":8081"), "{}", wiring_down.detail);
}

// Acceptance 7: correct bridge setup = PASS, zero WARN noise.
#[test]
fn correct_setup_no_warn_noise() {
    let compose = "services:\n  sonarr:\n    ports:\n      - \"127.0.0.1:8989:8989\"\n";
    let out = compose_drift(&ctx("WATCHTOWER_ENABLED=false\n", compose, ""));
    assert!(out.iter().all(|o| o.status == Status::Pass), "{out:?}");
}

// Loopback bypass + port collision + LAN bind.
#[test]
fn compose_bypasses() {
    let compose = "services:\n  custom:\n    ports:\n      - \"8080\"\n      - \"0.0.0.0:9000:9000\"\n  other:\n    ports:\n      - \"127.0.0.1:9000:9000\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(has(&out, "compose.loopback_bypass", Status::Warn));
    assert!(has(&out, "compose.lanport", Status::Warn));
    assert!(has(&out, "compose.port_collision", Status::Fail));
}

// Env lint: weak password (user's `pedi`), unknown key, duplicate.
#[test]
fn env_lint_catches_user_case() {
    let out = env_lint(&ctx("NYAMS_ADMIN_PASSWORD=pedi\nNYAMS_ADMIN_PASSWROD=x\nPUID=1000\nPUID=1000\n", "", ""));
    assert!(has(&out, "env.password", Status::Warn));
    assert!(has(&out, "env.unknown", Status::Warn));
    assert!(has(&out, "env.duplicate", Status::Warn));
    let out = env_lint(&ctx("NYAMS_ADMIN_PASSWORD=changeme\n", "", ""));
    assert!(has(&out, "env.password", Status::Fail));
}

// Wiring host derivation: one value per mode.
#[test]
fn wiring_host_by_mode() {
    assert_eq!(expected_qbit_host("host"), "127.0.0.1");
    assert_eq!(expected_qbit_host("nyams"), "host.containers.internal");
    assert_eq!(wiring_outcome("sonarr", "127.0.0.1", Some("200")).status, Status::Pass);
    assert_eq!(wiring_outcome("sonarr", "127.0.0.1", None).status, Status::Fail);
}

// Mock HTTP server: real probe path, identity, exactly one request.
#[test]
fn http_probe_against_mock() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"appName\":\"Sonarr\"}").unwrap();
        req
    });
    let resp = http_get("127.0.0.1", port, "/api/v3/system/status", &[("X-Api-Key", "k")], Duration::from_secs(2)).unwrap();
    assert_eq!(resp.status, 200);
    let req = server.join().unwrap();
    assert!(req.contains("X-Api-Key: k"));
    assert!(!req.contains("apikey="), "key must never be in URL");
}

// Renderers: fix on every FAIL/WARN, json stable ids, escaping.
#[test]
fn renderers() {
    let out = states(&ctx("", "", "sonarr\texited\tnyams\t\n"));
    let text = render_text(&out, false);
    assert!(text.contains("FAIL container.sonarr"));
    assert!(text.contains("fix:"));
    let json = render_json(&out);
    assert!(json.contains("\"id\":\"container.sonarr\""));
    assert!(json.contains("\"status\":\"FAIL\""));
}

// Malformed inputs never panic.
#[test]
fn hostile_inputs_no_panic() {
    let _ = compose_drift(&ctx("\u{0}==", "\u{1f600}:\n- \"999999999999999999999\"\n", ""));
    let _ = states(&ctx("", "", "\t\t\t\n\x00garbage"));
    let _ = env_lint(&ctx("=v\n===\nNYAMS_ADMIN_PASSWORD=\n", "", ""));
}
