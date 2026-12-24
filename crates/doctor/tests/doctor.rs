use nyams_doctor::doctor::api::{
    arr_outcome, http_get, http_probe, proxy_bypasses_host, proxy_env_set, qbit,
    qbit_credentials, qbit_diagnosis_outcome, qbit_diagnosis_outcome_with_login, qbit_outcome,
    qbit_outcome_for, qbit_outcome_with_login, qbit_target, qbit_target_with_probes, HttpProbe,
    HttpResponse, ARR, QBIT_WEBUI_PORT,
};
use nyams_doctor::doctor::config::{arr_alternatives, backup_coverage, compose_drift, env_lint, ferrofin, known_keys, lan_bind, lan_services, parse_env, vaapi};
use nyams_doctor::doctor::containers::states;
use nyams_doctor::doctor::host::{disk_outcome, parse_df, podman_pause};
use nyams_doctor::doctor::render::{render_json, render_text};
use nyams_doctor::doctor::wiring::{
    expected_qbit_host, qbit_host_for_arr, wiring_curl_args, wiring_outcome, wiring_outcome_for,
};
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
        podman_pause_error: String::new(),
        probe_timeout: Duration::from_secs(2),
    }
}

fn has(out: &[nyams_doctor::doctor::Outcome], id: &str, st: Status) -> bool {
    out.iter().any(|o| o.id == id && o.status == st)
}

#[test]
fn arr_primary_off_fails_but_off_as_fallback_passes() {
    // Original Arr switched off under an alt primary is valid.
    let out = arr_alternatives(&ctx(
        "PRIMARY_ARR_STACK=holyarrs\nHOLYARRS_ENABLED=true\n\
         SONARR_ENABLED=false\nRADARR_ENABLED=false\nLIDARR_ENABLED=false\n\
         PROWLARR_ENABLED=false\nBAZARR_ENABLED=false\nSEERR_ENABLED=false\n",
        "",
        "",
    ));
    assert!(has(&out, "arr.primary", Status::Pass), "{out:?}");
    // Declared primary but switched off (hand-edited .env): nothing
    // grabs, so doctor must fail it, not pass "primary: arr".
    let out = arr_alternatives(&ctx(
        "PRIMARY_ARR_STACK=arr\nSONARR_ENABLED=false\nRADARR_ENABLED=false\n",
        "",
        "",
    ));
    assert!(has(&out, "arr.primary", Status::Fail), "{out:?}");
    assert!(
        out.iter().any(|o| o.detail.contains("switched off")),
        "{out:?}"
    );
    // Sonarr-only Original Arr primary is still a grabbing stack.
    let out = arr_alternatives(&ctx(
        "PRIMARY_ARR_STACK=arr\nSONARR_ENABLED=true\nRADARR_ENABLED=false\n",
        "",
        "",
    ));
    assert!(has(&out, "arr.primary", Status::Pass), "{out:?}");
}

// Acceptance 1+9: legacy host-net incl. Seerr.
#[test]
fn hostnet_seerr_warned() {
    let compose = "services:\n  seerr:\n    network_mode: host\n  sonarr:\n    network_mode: host\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert_eq!(out.iter().filter(|o| o.id == "compose.hostnet").count(), 2);
    assert!(out.iter().any(|o| o.detail.contains("seerr")));
}

// Acceptance 2: media disk 89% (home fine).
#[test]
fn media_disk_89_warns() {
    let (pct, free) = parse_df("Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/sda1 409600000 364544000 47185920 89% /mnt/disk1\n").unwrap();
    assert_eq!(pct, 89);
    assert_eq!(disk_outcome("disk.media", "/mnt/disk1", pct, free).status, Status::Warn);
    assert_eq!(disk_outcome("disk.media", "/x", 99, 1.0).status, Status::Fail);
    assert_eq!(disk_outcome("disk.media", "/x", 50, 100.0).status, Status::Pass);
}

#[test]
fn container_down_fails() {
    let out = states(&ctx("", "", "sonarr\texited\tnyams\t\njellyfin\trunning\tnyams\t0.0.0.0:8096->8096/tcp\n"));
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
    assert!(wrong.detail.contains("127.0.0.1:8989 is Radarr"), "{}", wrong.detail);
    let unauth = arr_outcome(sonarr, Some(HttpResponse { status: 401, body: String::new() }));
    assert_eq!(unauth.status, Status::Fail);
    assert!(unauth.detail.contains("API key mismatch"));
    let ok = arr_outcome(sonarr, Some(HttpResponse { status: 200, body: "{\"appName\":\"Sonarr\"}".into() }));
    assert_eq!(ok.status, Status::Pass);
}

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

#[test]
fn correct_setup_no_warn_noise() {
    let compose = "services:\n  sonarr:\n    ports:\n      - \"127.0.0.1:8989:8989\"\n";
    let out = compose_drift(&ctx("WATCHTOWER_ENABLED=false\n", compose, ""));
    assert!(out.iter().all(|o| o.status == Status::Pass), "{out:?}");
}

#[test]
fn compose_bypasses() {
    let compose = "services:\n  custom:\n    ports:\n      - \"8080\"\n      - \"0.0.0.0:9000:9000\"\n  other:\n    ports:\n      - \"127.0.0.1:9000:9000\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(has(&out, "compose.loopback_bypass", Status::Warn));
    assert!(has(&out, "compose.lanport", Status::Warn));
    assert!(has(&out, "compose.port_collision", Status::Fail));
}

#[test]
fn env_lint_catches_user_case() {
    let out = env_lint(&ctx("NYAMS_ADMIN_PASSWORD=pedi\nNYAMS_ADMIN_PASSWROD=x\nPUID=1000\nPUID=1000\n", "", ""));
    assert!(has(&out, "env.password", Status::Warn));
    assert!(has(&out, "env.unknown", Status::Warn));
    assert!(has(&out, "env.duplicate", Status::Warn));
    let out = env_lint(&ctx("NYAMS_ADMIN_PASSWORD=changeme\n", "", ""));
    assert!(has(&out, "env.password", Status::Fail));
}

// Wiring host derivation: one value per mode. Local container qBit
// is service DNS from bridge (reconcile's wiring), loopback host-net.
#[test]
fn wiring_host_by_mode() {
    assert_eq!(expected_qbit_host("host"), "127.0.0.1");
    assert_eq!(expected_qbit_host("nyams"), "qbittorrent");
    assert_eq!(wiring_outcome("sonarr", "127.0.0.1", Some("200")).status, Status::Pass);
    assert_eq!(wiring_outcome("sonarr", "127.0.0.1", None).status, Status::Fail);
}

// Mock HTTP: real probe path, exactly one request.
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
    assert!(req.to_ascii_lowercase().contains("x-api-key: k"), "{req}");
    assert!(!req.contains("apikey="), "key must never be in URL");
}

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

#[test]
fn hostile_inputs_no_panic() {
    let _ = compose_drift(&ctx("\u{0}==", "\u{1f600}:\n- \"999999999999999999999\"\n", ""));
    let _ = states(&ctx("", "", "\t\t\t\n\x00garbage"));
    let _ = env_lint(&ctx("=v\n===\nNYAMS_ADMIN_PASSWORD=\n", "", ""));
}

// Healthcheck `curl --max-time "5"` is not a bare port: port findings
// are scanned only inside ports: sections. A real bare port still warns.
#[test]
fn healthcheck_bare_digit_no_warn_real_bare_port_warns() {
    let compose = "services:\n  sonarr:\n    ports:\n      - \"127.0.0.1:8989:8989\"\n    healthcheck:\n      test:\n        - \"CMD\"\n        - \"curl\"\n        - \"-fsS\"\n        - \"--max-time\"\n        - \"5\"\n        - \"http://127.0.0.1:8989/ping\"\n      interval: 30s\n";
    let out = compose_drift(&ctx("WATCHTOWER_ENABLED=false\n", compose, ""));
    assert!(out.iter().all(|o| o.status == Status::Pass), "{out:?}");
    assert!(!has(&out, "compose.loopback_bypass", Status::Warn));

    // Healthcheck before ports, and a bare port after it: still caught.
    let compose = "services:\n  custom:\n    healthcheck:\n      test:\n        - \"5\"\n    ports:\n      - \"8080\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    let bypass: Vec<_> = out.iter().filter(|o| o.id == "compose.loopback_bypass").collect();
    assert_eq!(bypass.len(), 1, "{out:?}");
    assert!(bypass[0].detail.contains("8080"), "{}", bypass[0].detail);

    let compose = "services:\n  custom:\n    ports: [\"9090\"]\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(has(&out, "compose.loopback_bypass", Status::Warn), "{out:?}");
}

// Legacy/external/autostart keys are known, not env.unknown.
#[test]
fn legacy_keys_not_unknown() {
    let env = "NYAMS_ADMIN_PASSWORD=long-enough-password\n\
        BAZARR_EXTERNAL_URL=http://127.0.0.1:6767\n\
        EXTERNAL_PROWLARR_URL=http://127.0.0.1:9696\n\
        FLARESOLVERR_EXTERNAL_URL=http://127.0.0.1:8191\n\
        FLARESOLVERR_MODE=external\n\
        LIDARR_EXTERNAL_URL=http://127.0.0.1:8686\n\
        LIDARR_PROWLARR_URL=http://127.0.0.1:8686\n\
        MEDIA_SERVER_EXTERNAL_URL=http://127.0.0.1:8096\n\
        MEDIA_SERVER_MODE=external\n\
        PODMAN_SOCK=/run/user/1000/podman/podman.sock\n\
        PORT_FORWARDING=true\n\
        RADARR_EXTERNAL_URL=http://127.0.0.1:7878\n\
        RADARR_PROWLARR_URL=http://127.0.0.1:7878\n\
        SABNZBD_EXTERNAL_URL=http://127.0.0.1:8080\n\
        SABNZBD_MODE=external\n\
        SILO_SECRET_KEY=x\n\
        SONARR_EXTERNAL_URL=http://127.0.0.1:8989\n\
        SONARR_PROWLARR_URL=http://127.0.0.1:8989\n\
        VPN_PASSWORD=x\nVPN_PORT_FORWARDING=true\n\
        VPN_PORT_FORWARDING_PROVIDER=airvpn\nVPN_SERVICE=airvpn\n\
        VPN_TYPE=wireguard\nVPN_USER=x\n\
        NYAMS_DASHBOARD_AUTOSTART=true\nNYAMS_ADMIN_USERNAME=admin\n\
        QBITTORRENT_LOCAL_ENABLED=false\n";
    let out = env_lint(&ctx(env, "", ""));
    assert!(!has(&out, "env.unknown", Status::Warn), "{out:?}");
    for key in [
        "NYAMS_DASHBOARD_AUTOSTART",
        "WATCHTOWER_OPT_IN",
        "SILO_SECRET_KEY",
        // Legacy derived key: known via config EXTRA_KNOWN_KEYS, so
        // doctor's list (schema + extra) carries it too.
        "QBITTORRENT_LOCAL_ENABLED",
    ] {
        assert!(known_keys().contains(&key), "{key} missing from known_keys");
    }
    let out = env_lint(&ctx("NYAMS_ADMIN_PASSWORD=long-enough-password\nSONAR_ENABLED=true\n", "", ""));
    assert!(has(&out, "env.unknown", Status::Warn), "{out:?}");
}

// qBit target derivation matches reconcile (external this-machine
// 8080, local 8081, other machine as entered, no guessing).
#[test]
fn qbit_target_external_local_and_other_machine() {
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n",
        "",
        "",
    );
    let target = qbit_target(&c).unwrap().expect("enabled");
    assert_eq!(target.port, 8080);
    assert_eq!(target.probe_authority(), "127.0.0.1:8080");
    assert!(target.this_machine && target.external && !target.use_ssl);
    assert_eq!(qbit_host_for_arr(&target, "nyams"), "host.containers.internal");
    assert_eq!(qbit_host_for_arr(&target, "host"), "127.0.0.1");
    let wiring = wiring_outcome_for("sonarr", &qbit_host_for_arr(&target, "nyams"), target.port, Some("200"));
    assert!(wiring.detail.contains("host.containers.internal:8080"), "{}", wiring.detail);
    assert!(!wiring.detail.contains("8081"), "{}", wiring.detail);
    let down = qbit_outcome_for(None, &target);
    assert!(down.detail.contains("127.0.0.1:8080"), "{}", down.detail);
    assert!(!down.detail.contains("8081"), "{}", down.detail);

    // Local container default: doctor probes from the host via
    // loopback, but an Arr on the bridge reaches it by service DNS
    // (exactly how reconcile wires the download client) — probing
    // host.containers.internal:8081 would FAIL a healthy stack
    // under rootless pasta. Host-net Arr: loopback.
    let target = qbit_target(&ctx("", "", "")).unwrap().expect("enabled");
    assert_eq!(target.port, QBIT_WEBUI_PORT);
    assert_eq!(target.probe_authority(), "127.0.0.1:8081");
    assert_eq!(qbit_host_for_arr(&target, "nyams"), "qbittorrent");
    assert_eq!(qbit_host_for_arr(&target, "host"), "127.0.0.1");

    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=https://nas.local/qbit\n",
        "",
        "",
    );
    let target = qbit_target(&c).unwrap().expect("enabled");
    assert_eq!(target.port, 443);
    assert!(target.use_ssl && !target.this_machine);
    assert_eq!(target.probe_authority(), "nas.local:443");
    assert_eq!(target.version_path(), "/qbit/api/v2/app/version");
    assert_eq!(qbit_host_for_arr(&target, "nyams"), "nas.local");
    assert_eq!(qbit_host_for_arr(&target, "host"), "nas.local");

    assert_eq!(
        qbit_target(&ctx("QBITTORRENT_ENABLED=false\n", "", "")).unwrap(),
        None
    );
    assert!(qbit_target(&ctx("QBITTORRENT_MODE=external\n", "", "")).is_err());
    assert!(qbit_target(&ctx("QBITTORRENT_MODE=banana\n", "", "")).is_err());
    assert!(qbit_target(&ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=ftp://x\n",
        "",
        ""
    ))
    .is_err());
}

// Watchtower legacy vs opt-in.
#[test]
fn watchtower_drift_opt_in() {
    let compose = "services:\n  sonarr:\n    ports:\n      - \"127.0.0.1:8989:8989\"\n";
    let out = compose_drift(&ctx("WATCHTOWER_ENABLED=true\n", compose, ""));
    assert!(has(&out, "compose.watchtower", Status::Warn), "{out:?}");
    let out = compose_drift(&ctx(
        "WATCHTOWER_ENABLED=true\nWATCHTOWER_OPT_IN=true\n",
        compose,
        "",
    ));
    assert!(!has(&out, "compose.watchtower", Status::Warn), "{out:?}");
    assert!(out.iter().all(|o| o.status == Status::Pass), "{out:?}");
}

// P0 #12: doctor must not FAIL a correct default install.

#[test]
fn lidarr_disabled_no_fail_and_external_probed_at_external_url() {
    use nyams_doctor::doctor::api::{arr_services, arr_target, ArrTarget};
    let out = arr_services(&ctx(
        "SONARR_ENABLED=false\nRADARR_ENABLED=false\nPROWLARR_ENABLED=false\n",
        "",
        "",
    ));
    assert!(has(&out, "api.lidarr", Status::Skip), "{out:?}");
    assert!(out.iter().all(|o| o.status != Status::Fail), "{out:?}");
    let c = ctx(
        "SONARR_MODE=external\nSONARR_EXTERNAL_URL=http://nas.local:18989/sonarr\n",
        "",
        "",
    );
    assert_eq!(
        arr_target(&c, &ARR[0]),
        ArrTarget::External {
            host: "nas.local".into(),
            port: 18989,
            use_ssl: false,
            url_base: "sonarr".into(),
        }
    );
    // External without URL: broken config FAILs, no guessed probe.
    let out = arr_services(&ctx(
        "SONARR_MODE=external\nRADARR_ENABLED=false\nPROWLARR_ENABLED=false\n",
        "",
        "",
    ));
    assert!(has(&out, "api.sonarr", Status::Fail), "{out:?}");
}

#[test]
fn port_collision_is_protocol_and_host_aware() {
    let compose = "services:\n  qbittorrent:\n    ports:\n      - \"127.0.0.1:6881:6881/tcp\"\n      - \"127.0.0.1:6881:6881/udp\"\n      - \"127.0.0.1:8081:8081\"\n";
    let out = compose_drift(&ctx("WATCHTOWER_ENABLED=false\n", compose, ""));
    assert!(!has(&out, "compose.port_collision", Status::Fail), "{out:?}");
    let compose = "services:\n  a:\n    ports:\n      - \"127.0.0.1:9000:9000\"\n  b:\n    ports:\n      - \"192.168.1.5:9000:9000\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(!has(&out, "compose.port_collision", Status::Fail), "{out:?}");
    let compose = "services:\n  a:\n    ports:\n      - \"9000:9000\"\n  b:\n    ports:\n      - \"127.0.0.1:9000:9000/tcp\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(has(&out, "compose.port_collision", Status::Fail), "{out:?}");
}

#[test]
fn containers_enabled_local_and_custom_only() {
    use nyams_doctor::doctor::containers::expected_services;
    let env = "MEDIA_SERVICE=plex\nSEERR_ENABLED=true\nUNPACKERR_ENABLED=true\n\
               RECYCLARR_ENABLED=true\nCUSTOM_SERVICES_DISABLED=disabled-custom\n";
    let compose = "services:\n  plex:\n    image: x\n  my-custom:\n    image: y\n  disabled-custom:\n    image: z\n";
    let expected = expected_services(&ctx(env, compose, ""));
    for name in ["plex", "qbittorrent", "seerr", "unpackerr", "recyclarr", "my-custom"] {
        assert!(expected.iter().any(|n| n == name), "{name} missing from {expected:?}");
    }
    for name in ["jellyfin", "lidarr", "disabled-custom"] {
        assert!(!expected.iter().any(|n| n == name), "{name} unexpected in {expected:?}");
    }
    // Disabled leftover container: SKIP, not FAIL. Enabled qBit down: FAIL.
    let ps = "lidarr\texited\tnyams\t\nqbittorrent\texited\tnyams\t\n";
    let out = states(&ctx("", "", ps));
    assert!(has(&out, "container.lidarr", Status::Skip), "{out:?}");
    assert!(has(&out, "container.qbittorrent", Status::Fail), "{out:?}");
    let out = states(&ctx("SONARR_MODE=external\n", "", "\n"));
    assert!(!has(&out, "container.sonarr", Status::Fail), "{out:?}");
}

#[test]
fn dashboard_identity_and_uid_gid_and_disk_external() {
    use nyams_doctor::doctor::api::dashboard_outcome;
    use nyams_doctor::doctor::host::{disks, uid_match_outcome};
    let squatter = dashboard_outcome(
        8765,
        Some(HttpResponse { status: 200, body: "<html>some other app</html>".into() }),
    );
    assert_eq!(squatter.status, Status::Fail);
    let real = dashboard_outcome(
        8765,
        Some(HttpResponse {
            status: 200,
            body: "<title>NYAMS</title><input type=password name=password>".into(),
        }),
    );
    assert_eq!(real.status, Status::Pass);

    let c = ctx("PUID=1001\nPGID=1000\n", "", "");
    assert_eq!(uid_match_outcome(&c, Some((1000, 1000)))[0].status, Status::Warn);
    assert_eq!(uid_match_outcome(&c, Some((1001, 1000)))[0].status, Status::Pass);
    let c = ctx("PUID=0\n", "", "");
    assert_eq!(uid_match_outcome(&c, Some((1000, 1000)))[0].status, Status::Fail);
    let c = ctx("PUID=abc\n", "", "");
    assert_eq!(uid_match_outcome(&c, Some((1000, 1000)))[0].status, Status::Fail);

    let c = ctx(
        "MEDIA_SERVER_MODE=external\nMEDIA_DIRECTORY=/nonexistent-media-xyz\n\
         QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_REMOTE_PATH=/remote/xyz\n",
        "",
        "",
    );
    let out = disks(&c);
    assert!(has(&out, "disk.media", Status::Skip), "{out:?}");
    assert!(has(&out, "disk.downloads", Status::Skip), "{out:?}");
    assert!(
        !out.iter().any(|o| o.id == "disk.media" && o.status == Status::Fail),
        "{out:?}"
    );
}

#[test]
fn fix_text_never_names_nonexistent_commands() {
    use nyams_doctor::doctor::wiring::wiring_outcome_body;
    let outcomes = vec![
        arr_outcome(&ARR[0], Some(HttpResponse { status: 401, body: String::new() })),
        wiring_outcome("sonarr", "127.0.0.1", None),
        wiring_outcome_body("sonarr", "127.0.0.1", 8081, Some(("403", ""))),
        wiring_outcome_body("sonarr", "127.0.0.1", 8081, Some(("200", "<html>nope</html>"))),
    ];
    for o in &outcomes {
        let fix = o.fix.clone().unwrap_or_default();
        assert!(!fix.contains("nyams reconcile"), "{fix}");
        assert!(!fix.contains("--verbose"), "{fix}");
    }
    // Unreachable-qBit fix is the automatic path only: `nyams start`
    // regenerates compose + auto-reconciles, so no manual re-save
    // setup / restart instructions.
    let wiring_down_fix = outcomes[1].fix.clone().unwrap_or_default();
    assert!(wiring_down_fix.contains("nyams start"), "{wiring_down_fix}");
    assert!(!wiring_down_fix.contains("re-save"), "{wiring_down_fix}");
    assert!(!wiring_down_fix.contains("nyams restart"), "{wiring_down_fix}");
    assert_eq!(outcomes[2].status, Status::Warn);
    assert_eq!(outcomes[3].status, Status::Fail);
    assert_eq!(
        wiring_outcome_body("sonarr", "127.0.0.1", 8081, Some(("200", "v5.0.0"))).status,
        Status::Pass
    );
}

// 0.2.2 fixture: stored qBit 192.168.100.46 stale (DHCP -> .50),
// qBit on loopback, proxy 127.0.0.1:7897/no_proxy localhost only.
// Gate: entered fails + loopback answers -> WARN stale-IP-healed,
// never timeout-FAIL; an answering entered address is verbatim.
#[test]
#[allow(clippy::too_many_lines)]
fn qbit_stale_lan_ip_healed_doctor_and_wiring() {
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://192.168.100.46:8080\n",
        "",
        "",
    );
    let target = qbit_target_with_probes(&c, &|host, port| {
        assert_eq!(port, 8080);
        host == "127.0.0.1"
    })
    .unwrap()
    .expect("enabled");
    assert_eq!(target.entered_host, "192.168.100.46");
    assert!(target.entered_private_ip && target.this_machine && target.external);
    assert_eq!(target.probe_authority(), "127.0.0.1:8080");
    assert_eq!(qbit_host_for_arr(&target, "nyams"), "host.containers.internal");
    assert_eq!(qbit_host_for_arr(&target, "host"), "127.0.0.1");
    // Entered answers (NAS qBit): other machine, verbatim wiring,
    // loopback never probed for the gate.
    let nas = qbit_target_with_probes(&c, &|host, _| {
        assert_eq!(host, "192.168.100.46", "entered answers: no loopback probe");
        true
    })
    .unwrap()
    .expect("enabled");
    assert!(nas.entered_private_ip && !nas.this_machine);
    assert_eq!(nas.probe_authority(), "192.168.100.46:8080");
    assert_eq!(qbit_host_for_arr(&nas, "nyams"), "192.168.100.46");
    assert_eq!(qbit_host_for_arr(&nas, "host"), "192.168.100.46");
    let dead = qbit_target_with_probes(&c, &|_, _| false).unwrap().expect("enabled");
    assert!(!dead.this_machine);
    assert_eq!(dead.probe_authority(), "192.168.100.46:8080");
    let https = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=https://192.168.100.46:8443\n",
        "",
        "",
    );
    let https_target =
        qbit_target_with_probes(&https, &|_, _| panic!("https must not be probed"))
            .unwrap()
            .expect("enabled");
    assert!(https_target.use_ssl && !https_target.this_machine);
    assert_eq!(https_target.probe_authority(), "192.168.100.46:8443");
    assert_eq!(qbit_host_for_arr(&https_target, "nyams"), "192.168.100.46");

    assert!(proxy_env_set([("http_proxy", "http://127.0.0.1:7897")]));
    assert!(!proxy_bypasses_host("localhost,127.0.0.1", "192.168.100.46"));
    assert!(proxy_bypasses_host("localhost,127.0.0.1", "127.0.0.1"));
    assert!(proxy_bypasses_host("192.168.*", "192.168.100.46"));
    assert!(proxy_bypasses_host("192.168.0.0/16", "192.168.100.46"));

    let up = HttpProbe::Response(HttpResponse { status: 200, body: "v5.0.0".into() });
    // Stale (not own any more) + loopback up + entered timeout +
    // proxy env not bypassing LAN: WARN healed, fix names loopback URL.
    let out = qbit_diagnosis_outcome(&target, &up, Some(&HttpProbe::Timeout), false, true, false);
    assert_eq!(out.status, Status::Warn, "{out:?}");
    assert!(out.detail.contains("stale LAN IP healed"), "{}", out.detail);
    assert!(out.detail.contains("127.0.0.1:8080"), "{}", out.detail);
    assert!(out.detail.contains("host.containers.internal:8080"), "{}", out.detail);
    let fix = out.fix.clone().unwrap();
    assert!(fix.contains("http://127.0.0.1:8080"), "{fix}");
    // Still-own LAN IP + same proxy fixture: proxy hijack named,
    // with the doctor probe itself bypassing the proxy.
    let out = qbit_diagnosis_outcome(&target, &up, Some(&HttpProbe::Timeout), true, true, false);
    assert_eq!(out.status, Status::Warn, "{out:?}");
    assert!(out.detail.contains("proxy"), "{}", out.detail);
    assert!(out.detail.contains("no_proxy"), "{}", out.detail);
    assert!(out.detail.contains("times out even bypassing the proxy"), "{}", out.detail);
    assert!(out.detail.contains("firewall/bind"), "{}", out.detail);
    assert!(out.detail.contains("may also hijack curl"), "{}", out.detail);
    let out = qbit_diagnosis_outcome(&target, &up, Some(&up), false, true, false);
    assert_eq!(out.status, Status::Pass, "{out:?}");
    assert!(out.detail.contains("fragile"), "{}", out.detail);
    assert!(!out.detail.contains("stale LAN IP healed"), "{}", out.detail);
    // PASS-on-broken: loopback up must not PASS an entered address
    // that answered banned/forbidden/squatter; each FAILs as itself.
    let resp = |status: u16, body: &str| {
        HttpProbe::Response(HttpResponse { status, body: body.to_string() })
    };
    let banned_body =
        "Your IP address has been banned after too many failed authentication attempts.";
    for entered_is_own in [true, false] {
        let out = qbit_diagnosis_outcome(
            &target, &up, Some(&resp(403, banned_body)), entered_is_own, false, true,
        );
        assert_eq!(out.status, Status::Fail, "banned own={entered_is_own}: {out:?}");
        assert!(out.detail.contains("192.168.100.46:8080"), "{}", out.detail);
        assert!(out.detail.contains("banned"), "{}", out.detail);
        assert!(!out.detail.contains("stale LAN IP healed"), "{}", out.detail);
        assert!(
            out.fix.unwrap().contains("restart qBittorrent to clear ban"),
            "ban fix"
        );
        for status in [401, 403] {
            let out = qbit_diagnosis_outcome(
                &target, &up, Some(&resp(status, "Forbidden")), entered_is_own, false, true,
            );
            assert_eq!(out.status, Status::Fail, "forbidden {status} own={entered_is_own}: {out:?}");
            assert!(out.detail.contains("192.168.100.46:8080"), "{}", out.detail);
            assert!(out.detail.contains("not a ban"), "{}", out.detail);
            assert!(out.detail.contains("is not unreachable"), "{}", out.detail);
            assert!(!out.detail.contains("stale LAN IP healed"), "{}", out.detail);
        }
        for (status, body) in [(500, "boom"), (200, "<html>not qbit</html>")] {
            let out = qbit_diagnosis_outcome(
                &target, &up, Some(&resp(status, body)), entered_is_own, false, true,
            );
            assert_eq!(out.status, Status::Fail, "squatter {status} own={entered_is_own}: {out:?}");
            assert!(out.detail.contains("is not qBittorrent"), "{}", out.detail);
            assert!(out.detail.contains("192.168.100.46:8080"), "{}", out.detail);
            assert!(!out.detail.contains("stale LAN IP healed"), "{}", out.detail);
        }
        let out = qbit_diagnosis_outcome(
            &target, &up, Some(&HttpProbe::Unparseable), entered_is_own, false, true,
        );
        assert_eq!(out.status, Status::Fail, "unparseable own={entered_is_own}: {out:?}");
        assert!(out.detail.contains("unparseable"), "{}", out.detail);
    }
    let out = qbit_diagnosis_outcome(
        &target, &HttpProbe::Refused, Some(&up), false, false, true,
    );
    assert_eq!(out.status, Status::Pass, "{out:?}");
    assert!(out.detail.contains("192.168.100.46:8080"), "{}", out.detail);
    let down = qbit_diagnosis_outcome(
        &target, &HttpProbe::Refused, Some(&HttpProbe::Timeout), false, true, false,
    );
    assert_eq!(down.status, Status::Fail);
    assert!(down.detail.contains("connection refused"), "{}", down.detail);
    let banned = qbit_diagnosis_outcome(
        &target,
        &HttpProbe::Response(HttpResponse { status: 403, body: "banned".into() }),
        None, false, false, true,
    );
    assert_eq!(banned.status, Status::Fail);
    assert!(banned.detail.contains("403"), "{}", banned.detail);
    let bind = qbit_diagnosis_outcome(&target, &HttpProbe::Refused, Some(&up), true, false, true);
    assert_eq!(bind.status, Status::Fail);
    assert!(bind.detail.contains("bound to the LAN interface"), "{}", bind.detail);

    let args = wiring_curl_args("sonarr", "http://host.containers.internal:8080/api/v2/app/version");
    let joined = args.join(" ");
    assert!(joined.contains("--noproxy *"), "{joined}");
    assert!(joined.contains("host.containers.internal:8080"), "{joined}");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    assert!(matches!(
        http_probe("127.0.0.1", port, "/api/v2/app/version", &[], Duration::from_secs(2)),
        HttpProbe::Refused
    ));
}

// 0.2.3: api.qbit said "not reachable" when qBit WAS reachable
// (login failed/banned). Ban/auth-failed/auth-ok/down/timeout/
// squatter are distinct; a response is never "not reachable";
// exactly one login, only when auth proven + creds configured.
#[test]
#[allow(clippy::too_many_lines)]
fn qbit_ban_vs_auth_failed_vs_down_one_login_max() {
    use std::cell::Cell;
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_EXTERNAL_PASSWORD=secret-pw\n",
        "",
        "",
    );
    let target = qbit_target(&c).unwrap().expect("enabled");
    let creds = qbit_credentials(&c, &target).expect("complete creds");
    let creds_ref = Some((creds.0.as_str(), creds.1.as_str()));
    let resp = |status: u16, body: &str| {
        HttpProbe::Response(HttpResponse { status, body: body.to_string() })
    };
    let banned_body = "Your IP address has been banned after too many failed authentication attempts.";

    let calls = Cell::new(0);
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(403, banned_body), creds_ref, true,
        &|_, _| { calls.set(calls.get() + 1); resp(200, "Ok.") },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(calls.get(), 0, "ban: login must not be retried");
    assert!(out.detail.contains("reachable at 127.0.0.1:8080"), "{}", out.detail);
    assert!(out.detail.contains("banned"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);
    let fix = out.fix.clone().unwrap();
    assert!(fix.contains("restart qBittorrent to clear ban, then nyams start"), "{fix}");

    // Auth required (403, no ban notice) + login Fails.: FAIL auth,
    // exactly one attempt, fix = credentials in dashboard/.env.
    let calls = Cell::new(0);
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(403, "Forbidden"), creds_ref, true,
        &|user, pass| {
            calls.set(calls.get() + 1);
            assert_eq!((user, pass), ("pedi", "secret-pw"));
            resp(200, "Fails.")
        },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(calls.get(), 1, "exactly one login attempt");
    assert!(out.detail.contains("reachable at 127.0.0.1:8080"), "{}", out.detail);
    assert!(out.detail.contains("login failed (Fails.)"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);
    assert!(!out.detail.contains("secret-pw"), "password leaked: {}", out.detail);
    let fix = out.fix.clone().unwrap();
    assert!(fix.contains("fix the qBittorrent credentials in dashboard/.env"), "{fix}");
    assert!(fix.contains("QBITTORRENT_EXTERNAL_USERNAME"), "{fix}");
    assert!(!fix.contains("secret-pw"), "password leaked: {fix}");

    let calls = Cell::new(0);
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(401, "Unauthorized"), creds_ref, true,
        &|_, _| { calls.set(calls.get() + 1); resp(401, "Unauthorized") },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(calls.get(), 1);
    assert!(out.detail.contains("login failed (HTTP 401)"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);

    let calls = Cell::new(0);
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(403, "Forbidden"), creds_ref, true,
        &|_, _| { calls.set(calls.get() + 1); resp(403, banned_body) },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(calls.get(), 1);
    assert!(out.detail.contains("banned"), "{}", out.detail);
    assert!(out.fix.unwrap().contains("restart qBittorrent to clear ban, then nyams start"));

    // Auth required + Ok.: PASS login verified (previously a false
    // "403 ban or auth" FAIL when bypass-auth was simply off).
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(403, "Forbidden"), creds_ref, true,
        &|_, _| resp(200, "Ok."),
    );
    assert_eq!(out.status, Status::Pass, "{out:?}");
    assert!(out.detail.contains("login verified"), "{}", out.detail);

    // No complete credentials: WARN reachable+auth-required, the
    // empty login is never tried.
    let calls = Cell::new(0);
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(403, "Forbidden"), None, true,
        &|_, _| { calls.set(calls.get() + 1); resp(200, "Ok.") },
    );
    assert_eq!(out.status, Status::Warn, "{out:?}");
    assert_eq!(calls.get(), 0);
    assert!(out.detail.contains("reachable"), "{}", out.detail);
    assert!(out.detail.contains("login not attempted"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);

    // Version answer and squatter: no login (credentials are never
    // sent to an unproven service).
    for (probe, status) in [(resp(200, "v5.0.0"), Status::Pass), (resp(200, "<html>hi</html>"), Status::Fail)] {
        let calls = Cell::new(0);
        let out = qbit_outcome_with_login(
            &target, "127.0.0.1:8080", &probe, creds_ref, true,
            &|_, _| { calls.set(calls.get() + 1); resp(200, "Ok.") },
        );
        assert_eq!(out.status, status, "{out:?}");
        assert_eq!(calls.get(), 0);
    }

    // Down is the only "not reachable"; timeout/unparseable/other
    // HTTP answers say what actually happened.
    let down = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &HttpProbe::Refused, creds_ref, true, &|_, _| resp(200, "Ok."),
    );
    assert_eq!(down.status, Status::Fail);
    assert!(down.detail.contains("not reachable on 127.0.0.1:8080"), "{}", down.detail);
    assert!(down.detail.contains("connection refused"), "{}", down.detail);
    let timeout = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &HttpProbe::Timeout, creds_ref, true, &|_, _| resp(200, "Ok."),
    );
    assert_eq!(timeout.status, Status::Fail);
    assert!(timeout.detail.contains("times out"), "{}", timeout.detail);
    assert!(!timeout.detail.contains("not reachable"), "{}", timeout.detail);
    let unparseable = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &HttpProbe::Unparseable, creds_ref, true, &|_, _| resp(200, "Ok."),
    );
    assert_eq!(unparseable.status, Status::Fail);
    assert!(unparseable.detail.contains("answered"), "{}", unparseable.detail);
    assert!(!unparseable.detail.contains("not reachable"), "{}", unparseable.detail);
    let other = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(500, "boom"), creds_ref, true, &|_, _| resp(200, "Ok."),
    );
    assert_eq!(other.status, Status::Warn, "{other:?}");
    assert!(other.detail.contains("reachable"), "{}", other.detail);
    assert!(!other.detail.contains("not reachable"), "{}", other.detail);

    // Login transport failure after an answered version probe:
    // WARN reachable-but-unverified, never "not reachable".
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(403, "Forbidden"), creds_ref, true,
        &|_, _| HttpProbe::Timeout,
    );
    assert_eq!(out.status, Status::Warn, "{out:?}");
    assert!(out.detail.contains("reachable"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);

    let local = qbit_target(&ctx("QBITTORRENT_PASSWORD=pw\n", "", "")).unwrap().unwrap();
    assert_eq!(
        qbit_credentials(&ctx("QBITTORRENT_PASSWORD=pw\n", "", ""), &local),
        Some(("admin".to_string(), "pw".to_string()))
    );
    assert_eq!(qbit_credentials(&ctx("", "", ""), &local), None);
    let incomplete = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\n",
        "",
        "",
    );
    let incomplete_target = qbit_target(&incomplete).unwrap().unwrap();
    assert_eq!(qbit_credentials(&incomplete, &incomplete_target), None);

    // One canonical password; legacy alias fallback only when empty.
    let ext = |env: &str| {
        let c = ctx(
            &format!(
                "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
                 QBITTORRENT_EXTERNAL_USERNAME=pedi\n{env}"
            ),
            "",
            "",
        );
        let t = qbit_target(&c).unwrap().unwrap();
        qbit_credentials(&c, &t)
    };
    assert_eq!(
        ext("QBITTORRENT_PASSWORD=canonical-secret\n"),
        Some(("pedi".to_string(), "canonical-secret".to_string()))
    );
    assert_eq!(
        ext("QBITTORRENT_EXTERNAL_PASSWORD=legacy-secret\n"),
        Some(("pedi".to_string(), "legacy-secret".to_string()))
    );
    assert_eq!(
        ext("QBITTORRENT_EXTERNAL_PASSWORD=same-secret\nQBITTORRENT_PASSWORD=same-secret\n"),
        Some(("pedi".to_string(), "same-secret".to_string()))
    );
    assert_eq!(
        ext("QBITTORRENT_EXTERNAL_PASSWORD=legacy-secret\nQBITTORRENT_PASSWORD=canonical-secret\n"),
        Some(("pedi".to_string(), "canonical-secret".to_string())),
        "canonical wins when both differ"
    );
    assert_eq!(
        ext("QBITTORRENT_PASSWORD=\nQBITTORRENT_EXTERNAL_PASSWORD=legacy-secret\n"),
        Some(("pedi".to_string(), "legacy-secret".to_string())),
        "empty canonical adopts the legacy alias"
    );
}

// Private-IP diagnosis: NAS / own-LAN bind / credential guard.
#[test]
fn qbit_diagnosis_ban_auth_bind_with_login() {
    use nyams_doctor::doctor::wiring::wiring_outcome_body;
    use std::cell::Cell;
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://192.168.100.46:8080\n",
        "",
        "",
    );
    let nas = qbit_target_with_probes(&c, &|_, _| true).unwrap().unwrap();
    let own = qbit_target_with_probes(&c, &|host, _| host == "127.0.0.1").unwrap().unwrap();
    let resp = |status: u16, body: &str| {
        HttpProbe::Response(HttpResponse { status, body: body.to_string() })
    };
    let banned_body = "Your IP address has been banned after too many failed authentication attempts.";
    let creds = Some(("pedi", "secret-pw"));

    // NAS auth-required + login Ok.: PASS at the entered host, the
    // one login went to the entered host, fragile-LAN note kept.
    let hosts = std::cell::RefCell::new(Vec::new());
    let out = qbit_diagnosis_outcome_with_login(
        &nas, &HttpProbe::Refused, Some(&resp(403, "Forbidden")), false, false, true, creds, &|_| true,
        &|host, _, _| { hosts.borrow_mut().push(host.to_string()); resp(200, "Ok.") },
    );
    assert_eq!(out.status, Status::Pass, "{out:?}");
    assert_eq!(*hosts.borrow(), vec!["192.168.100.46".to_string()]);
    assert!(out.detail.contains("192.168.100.46:8080"), "{}", out.detail);
    assert!(out.detail.contains("fragile"), "{}", out.detail);

    let calls = Cell::new(0);
    let out = qbit_diagnosis_outcome_with_login(
        &nas, &HttpProbe::Refused, Some(&resp(403, banned_body)), false, false, true, creds, &|_| true,
        &|_, _, _| { calls.set(calls.get() + 1); resp(200, "Ok.") },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(calls.get(), 0);
    assert!(out.detail.contains("reachable at 192.168.100.46:8080"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);
    assert!(out.fix.unwrap().contains("restart qBittorrent to clear ban, then nyams start"));

    // Proven this-machine, loopback auth + Fails.: FAIL auth, the
    // one login went to loopback.
    let hosts = std::cell::RefCell::new(Vec::new());
    let out = qbit_diagnosis_outcome_with_login(
        &own, &resp(403, "Forbidden"), Some(&HttpProbe::Timeout), false, false, true, creds, &|_| true,
        &|host, _, _| { hosts.borrow_mut().push(host.to_string()); resp(200, "Fails.") },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(*hosts.borrow(), vec!["127.0.0.1".to_string()]);
    assert!(out.detail.contains("login failed (Fails.)"), "{}", out.detail);
    assert!(out.fix.unwrap().contains("dashboard/.env"));

    // Own LAN spelling answers auth, loopback refused: bind FAIL,
    // login not burned.
    let calls = Cell::new(0);
    let out = qbit_diagnosis_outcome_with_login(
        &nas, &HttpProbe::Refused, Some(&resp(403, "Forbidden")), true, false, true, creds, &|_| true,
        &|_, _, _| { calls.set(calls.get() + 1); resp(200, "Ok.") },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(calls.get(), 0);
    assert!(out.detail.contains("bound to the LAN interface"), "{}", out.detail);
    assert!(out.detail.contains("reachable at 192.168.100.46:8080"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);

    // Unproven loopback (entered timed out at HTTP level but the
    // gate did not prove this-machine): credentials are NOT sent
    // to whatever answered on loopback.
    let calls = Cell::new(0);
    let out = qbit_diagnosis_outcome_with_login(
        &nas, &resp(403, "Forbidden"), Some(&HttpProbe::Timeout), false, false, true, creds, &|_| true,
        &|_, _, _| { calls.set(calls.get() + 1); resp(200, "Ok.") },
    );
    assert_eq!(out.status, Status::Warn, "{out:?}");
    assert_eq!(calls.get(), 0);
    assert!(out.detail.contains("login not attempted"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);

    // Wiring: banned body FAILs with the ban fix; plain 403/401
    // WARN reachable+auth-required (never unreachable, never ban).
    let banned = wiring_outcome_body("sonarr", "host.containers.internal", 8080, Some(("403", banned_body)));
    assert_eq!(banned.status, Status::Fail, "{banned:?}");
    assert!(banned.detail.contains("banned"), "{}", banned.detail);
    assert!(!banned.detail.contains("cannot reach"), "{}", banned.detail);
    assert!(banned.fix.unwrap().contains("restart qBittorrent to clear ban, then nyams start"));
    for code in ["403", "401"] {
        let out = wiring_outcome_body("sonarr", "host.containers.internal", 8080, Some((code, "Forbidden")));
        assert_eq!(out.status, Status::Warn, "{out:?}");
        assert!(out.detail.contains("auth required"), "{}", out.detail);
        assert!(!out.detail.contains("cannot reach"), "{}", out.detail);
        assert!(out.fix.unwrap().contains("dashboard/.env"));
    }
}

// Mock qBit end-to-end: identity from WebUI root, one login POST;
// password in POST body only, never the outcome.
#[test]
fn qbit_doctor_one_login_against_mock() {
    fn mock_qbit(login_status: u16, login_body: &'static str) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                loop {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 { break; }
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let want: usize = head.lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok()))
                            .unwrap_or(0);
                        if body.len() >= want { break; }
                    }
                }
                let req = String::from_utf8_lossy(&raw).to_string();
                let is_login = req.starts_with("POST /api/v2/auth/login");
                let is_root = req.starts_with("GET / HTTP/");
                requests.push(req);
                let (status, body) = if is_login {
                    (login_status, login_body)
                } else if is_root {
                    (200, "<title>qBittorrent Web UI</title><form id=\"loginform\">")
                } else {
                    (403, "Forbidden")
                };
                s.write_all(format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ).as_bytes()).unwrap();
            }
            requests
        });
        (port, server)
    }

    let (port, server) = mock_qbit(200, "Fails.");
    let env = format!(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:{port}\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_EXTERNAL_PASSWORD=p@ss word\n"
    );
    let out = qbit(&ctx(&env, "", ""));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].status, Status::Fail, "{out:?}");
    assert!(out[0].detail.contains("login failed (Fails.)"), "{}", out[0].detail);
    assert!(!out[0].detail.contains("not reachable"), "{}", out[0].detail);
    assert!(!out[0].detail.contains("p@ss"), "password leaked: {}", out[0].detail);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3, "version + identity root + exactly one login: {requests:?}");
    assert!(requests[0].starts_with("GET /api/v2/app/version"), "{}", requests[0]);
    assert!(requests[1].starts_with("GET / HTTP/"), "{}", requests[1]);
    assert!(requests[2].starts_with("POST /api/v2/auth/login"), "{}", requests[2]);
    assert!(requests[2].contains("username=pedi&password=p%40ss%20word"), "{}", requests[2]);
    let login_req = requests[2].to_ascii_lowercase();
    assert!(login_req.contains(&format!("referer: http://127.0.0.1:{port}/")), "{}", requests[2]);
    assert!(login_req.contains(&format!("origin: http://127.0.0.1:{port}")), "{}", requests[2]);

}

// 0.2.4 regressions.

fn mock_http<F>(count: usize, responder: F) -> (u16, std::thread::JoinHandle<Vec<String>>)
where
    F: Fn(&str) -> (u16, String) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..count {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let want: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    if body.len() >= want {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw).to_string();
            let (status, body) = responder(&req);
            requests.push(req);
            s.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .unwrap();
        }
        requests
    });
    (port, server)
}

const QBIT_LOGIN_PAGE: &str =
    "<html><head><title>qBittorrent Web UI</title></head><body><form id=\"loginform\"></form></body></html>";

// qBit 5.2+ login success is bare 204 (was misclassified
// unverified/timeout on healthy *:8080); verdict lets wiring PASS.
#[test]
fn qbit_login_204_pass_and_wiring_pass_when_verified() {
    use nyams_doctor::doctor::api::{
        qbit_login_verdict, qbit_with_local_config, reset_qbit_login_verdict,
    };
    use nyams_doctor::doctor::wiring::wiring_outcome_body_verified;
    use std::cell::Cell;
    reset_qbit_login_verdict();
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_PASSWORD=secret-pw\n",
        "",
        "",
    );
    let target = qbit_target(&c).unwrap().expect("enabled");
    let resp = |status: u16, body: &str| {
        HttpProbe::Response(HttpResponse { status, body: body.to_string() })
    };
    let calls = Cell::new(0);
    let out = qbit_outcome_with_login(
        &target,
        "127.0.0.1:8080",
        &resp(403, "Forbidden"),
        Some(("pedi", "secret-pw")),
        true,
        &|_, _| {
            calls.set(calls.get() + 1);
            resp(204, "")
        },
    );
    assert_eq!(out.status, Status::Pass, "{out:?}");
    assert_eq!(calls.get(), 1, "exactly one login attempt");
    assert!(out.detail.contains("login verified"), "{}", out.detail);
    assert!(out.detail.contains("HTTP 204"), "{}", out.detail);
    assert!(!out.detail.contains("secret-pw"), "password leaked: {}", out.detail);
    let verdict = qbit_login_verdict().expect("verdict recorded");
    assert!(verdict.covers(&target));

    // Wiring: 401/403 + verified login = PASS; without the
    // verdict it stays WARN; ban and unreachable still FAIL even
    // with a verified host login.
    for code in ["403", "401"] {
        let out = wiring_outcome_body_verified(
            "sonarr", "host.containers.internal", 8080, Some((code, "Forbidden")), true,
        );
        assert_eq!(out.status, Status::Pass, "{out:?}");
        assert!(out.detail.contains("verified by api.qbit login"), "{}", out.detail);
        let out = wiring_outcome_body_verified(
            "sonarr", "host.containers.internal", 8080, Some((code, "Forbidden")), false,
        );
        assert_eq!(out.status, Status::Warn, "{out:?}");
    }
    let banned = "Your IP address has been banned after too many failed authentication attempts.";
    assert_eq!(
        wiring_outcome_body_verified(
            "sonarr", "host.containers.internal", 8080, Some(("403", banned)), true,
        )
        .status,
        Status::Fail
    );
    assert_eq!(
        wiring_outcome_body_verified("sonarr", "host.containers.internal", 8080, None, true)
            .status,
        Status::Fail
    );

    let (port, server) = mock_http(3, |req| {
        if req.starts_with("POST /api/v2/auth/login") {
            (204, String::new())
        } else if req.starts_with("GET / HTTP/") {
            (200, QBIT_LOGIN_PAGE.to_string())
        } else {
            (403, "Forbidden".to_string())
        }
    });
    let env = format!(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:{port}\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_PASSWORD=secret-pw\n"
    );
    let out = qbit_with_local_config(&ctx(&env, "", ""), None);
    assert_eq!(out[0].status, Status::Pass, "{out:?}");
    assert!(out[0].detail.contains("login verified"), "{}", out[0].detail);
    assert!(out[0].detail.contains("HTTP 204"), "{}", out[0].detail);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert!(requests[2].starts_with("POST /api/v2/auth/login"), "{}", requests[2]);
    reset_qbit_login_verdict();
}

// run_all: api.qbit before wiring, verdict handed over/reset.
#[test]
fn run_all_hands_login_verdict_to_wiring() {
    use nyams_doctor::doctor::api::reset_qbit_login_verdict;
    use nyams_doctor::doctor::wiring::wiring_outcome_body_verified;
    use nyams_doctor::doctor::{run_all, Check, Outcome, Section};
    fn fake_qbit(ctx: &Ctx) -> Vec<Outcome> {
        let target = qbit_target(ctx).unwrap().expect("enabled");
        vec![qbit_outcome_with_login(
            &target,
            "127.0.0.1:8080",
            &HttpProbe::Response(HttpResponse { status: 403, body: "Forbidden".into() }),
            Some(("pedi", "secret-pw")),
            true,
            &|_, _| HttpProbe::Response(HttpResponse { status: 204, body: String::new() }),
        )]
    }
    fn fake_wiring(ctx: &Ctx) -> Vec<Outcome> {
        let target = qbit_target(ctx).unwrap().expect("enabled");
        let verified = nyams_doctor::doctor::api::qbit_login_verdict()
            .is_some_and(|v| v.covers(&target));
        vec![wiring_outcome_body_verified(
            "sonarr",
            "host.containers.internal",
            target.port,
            Some(("403", "Forbidden")),
            verified,
        )]
    }
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n",
        "",
        "",
    );
    let checks = vec![
        Check { id: "wiring.arr_qbit", section: Section::Wiring, run: fake_wiring },
        Check { id: "api.qbit", section: Section::Api, run: fake_qbit },
    ];
    let out = run_all(&c, &checks);
    assert!(has(&out, "api.qbit", Status::Pass), "{out:?}");
    assert!(has(&out, "wiring.sonarr_qbit", Status::Pass), "{out:?}");
    let checks = vec![Check {
        id: "wiring.arr_qbit",
        section: Section::Wiring,
        run: fake_wiring,
    }];
    let out = run_all(&c, &checks);
    assert!(has(&out, "wiring.sonarr_qbit", Status::Warn), "{out:?}");
    reset_qbit_login_verdict();
}

// A bare 401/403 is not identity: credentials are never sent to
// an unproven service (squatter on the qBit port).
#[test]
fn qbit_unproven_403_service_never_gets_credentials() {
    use nyams_doctor::doctor::api::{is_qbit_login_page, qbit_with_local_config};
    use std::cell::Cell;
    assert!(is_qbit_login_page(QBIT_LOGIN_PAGE));
    assert!(!is_qbit_login_page("<title>Other</title><form id=\"loginform\">"));
    assert!(!is_qbit_login_page("<p>qBittorrent is great</p>"));
    assert!(!is_qbit_login_page("<form id=\"loginform\">username password</form>"));

    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_PASSWORD=secret-pw\n",
        "",
        "",
    );
    let target = qbit_target(&c).unwrap().expect("enabled");
    for status in [401, 403] {
        let calls = Cell::new(0);
        let out = qbit_outcome_with_login(
            &target,
            "127.0.0.1:8080",
            &HttpProbe::Response(HttpResponse { status, body: "Forbidden".into() }),
            Some(("pedi", "secret-pw")),
            false,
            &|_, _| {
                calls.set(calls.get() + 1);
                HttpProbe::Response(HttpResponse { status: 204, body: String::new() })
            },
        );
        assert_eq!(out.status, Status::Warn, "{out:?}");
        assert_eq!(calls.get(), 0, "credentials sent to unproven service");
        assert!(out.detail.contains("identity is unproven"), "{}", out.detail);
        assert!(out.detail.contains("credentials were not sent"), "{}", out.detail);
        assert!(!out.detail.contains("secret-pw"), "password leaked: {}", out.detail);
    }

    let (port, server) = mock_http(2, |req| {
        if req.starts_with("GET / HTTP/") {
            (200, "<title>Other App</title><form id=\"loginform\">".to_string())
        } else {
            (403, "Forbidden".to_string())
        }
    });
    let env = format!(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:{port}\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_PASSWORD=secret-pw\n"
    );
    let out = qbit_with_local_config(&ctx(&env, "", ""), None);
    assert_eq!(out[0].status, Status::Warn, "{out:?}");
    assert!(out[0].detail.contains("identity is unproven"), "{}", out[0].detail);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        !requests.iter().any(|r| r.starts_with("POST")),
        "credentials POSTed to squatter: {requests:?}"
    );
}

// Framed responses complete without EOF (healthy-qBit false-
// timeout bug): keep-alive 204/Content-Length/chunked.
#[test]
fn http_probe_framed_response_no_eof_wait() {
    fn keepalive(response: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            s.write_all(response).unwrap();
            // Hold the connection open well past the assertion
            // window: only framing can complete the probe.
            std::thread::sleep(Duration::from_secs(3));
        });
        port
    }
    for (response, status, body) in [
        (
            &b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nContent-Type: text/plain\r\n\r\n"[..],
            204,
            "",
        ),
        (
            &b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden"[..],
            403,
            "Forbidden",
        ),
        (
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nFails.\r\n0\r\n\r\n"[..],
            200,
            "Fails.",
        ),
    ] {
        let port = keepalive(response);
        let start = std::time::Instant::now();
        let probe = http_probe(
            "127.0.0.1",
            port,
            "/api/v2/auth/login",
            &[],
            Duration::from_secs(5),
        );
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "probe waited for EOF/timeout: {:?}",
            start.elapsed()
        );
        match probe {
            HttpProbe::Response(r) => {
                assert_eq!(r.status, status);
                assert_eq!(r.body, body);
            }
            _ => panic!("expected Response({status}), got transport failure"),
        }
    }
}

// Doctor env parser = config parser: special-char passwords
// decode identically.
#[test]
fn doctor_env_parser_matches_config_parser() {
    let env = "export QBITTORRENT_MODE=external\n\
        QBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080 # comment\n\
        QBITTORRENT_EXTERNAL_USERNAME = pedi\n\
        QBITTORRENT_PASSWORD=\"pa$$ \\\"q\\\" \\\\ \\$end\"\n\
        SINGLE='literal ${not-interpolation} $$ # not comment'\n\
        UNQUOTED=plain value # trailing comment\n\
        QBITTORRENT_PASSWORD=\"second$$wins\"\n";
    let (doctor_map, dups) = parse_env(env);
    let config = nyams_config::parse_env(env, ".env");
    assert!(config.errors.is_empty(), "{:?}", config.errors);
    let config_map: std::collections::BTreeMap<String, String> = config
        .entries
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect();
    assert_eq!(doctor_map, config_map);
    assert_eq!(dups, vec!["QBITTORRENT_PASSWORD".to_string()]);
    assert_eq!(doctor_map["SINGLE"], "literal ${not-interpolation} $$ # not comment");
    assert_eq!(doctor_map["UNQUOTED"], "plain value");
    // The exact password doctor would log in with (last wins,
    // escapes decoded — the old parser left $$ and \" in place).
    let c = ctx(env, "", "");
    let target = qbit_target(&c).unwrap().expect("enabled");
    assert_eq!(
        qbit_credentials(&c, &target),
        Some(("pedi".to_string(), "second$wins".to_string()))
    );
    let env = "QBITTORRENT_MODE=external\n\
        QBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
        QBITTORRENT_EXTERNAL_USERNAME=pedi\n\
        QBITTORRENT_PASSWORD=\"pa$$ \\\"q\\\" \\\\ end\"\n";
    let c = ctx(env, "", "");
    let target = qbit_target(&c).unwrap().expect("enabled");
    assert_eq!(
        qbit_credentials(&c, &target),
        Some(("pedi".to_string(), "pa$ \"q\" \\ end".to_string()))
    );

    // A line config load would reject is an env.parse FAIL with
    // location only — never the secret text.
    let out = env_lint(&ctx(
        "NYAMS_ADMIN_PASSWORD=\"unterminated-secret-value\n",
        "",
        "",
    ));
    assert!(has(&out, "env.parse", Status::Fail), "{out:?}");
    let detail = &out.iter().find(|o| o.id == "env.parse").unwrap().detail;
    assert!(detail.contains(".env:1:NYAMS_ADMIN_PASSWORD"), "{detail}");
    assert!(!detail.contains("unterminated-secret"), "secret leaked: {detail}");
    let out = env_lint(&ctx(
        "NYAMS_ADMIN_PASSWORD='long ${literal} password'\n",
        "",
        "",
    ));
    assert!(!has(&out, "env.parse", Status::Fail), "{out:?}");
}

// qBittorrent.conf hints in doctor: mismatch only, never the hash,
// only external this-machine.
#[test]
fn qbit_conf_mismatch_hints_in_doctor_messages() {
    use nyams_doctor::doctor::api::{qbit_conf_hints, qbit_with_local_config};
    let hash_sentinel = "HASH-SENTINEL-DO-NOT-PRINT";
    let conf_text = format!(
        "[Preferences]\n\
         WebUI\\Username=alice\n\
         WebUI\\Port=9090\n\
         WebUI\\Address=127.0.0.1\n\
         WebUI\\LocalHostAuth=false\n\
         WebUI\\Password_PBKDF2=\"@ByteArray({hash_sentinel})\"\n"
    );
    let conf = nyams_config::parse_qbittorrent_conf(
        &conf_text,
        std::path::Path::new("/home/tester/.config/qBittorrent/qBittorrent.conf"),
    );
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_PASSWORD=secret-pw\n",
        "",
        "",
    );
    let target = qbit_target(&c).unwrap().expect("enabled");
    let hints = qbit_conf_hints(&conf, &target, Some("pedi"), true);
    let joined = hints.join("; ");
    assert!(joined.contains("expects WebUI username \"alice\""), "{joined}");
    assert!(joined.contains("configured with \"pedi\""), "{joined}");
    assert!(joined.contains("WebUI port 9090"), "{joined}");
    assert!(joined.contains("binds the WebUI to loopback only"), "{joined}");
    assert!(joined.contains("localhost auth bypass ON"), "{joined}");
    assert!(!joined.contains(hash_sentinel), "hash leaked: {joined}");
    assert!(!joined.contains("secret-pw"), "password leaked: {joined}");

    // Matching conf: no mismatch hints (bypass-off note only
    // when auth was actually required).
    let conf_ok = nyams_config::parse_qbittorrent_conf(
        "[Preferences]\nWebUI\\Username=pedi\nWebUI\\Port=8080\n\
         WebUI\\Address=*\nWebUI\\LocalHostAuth=true\n",
        std::path::Path::new("/home/tester/.config/qBittorrent/qBittorrent.conf"),
    );
    assert_eq!(qbit_conf_hints(&conf_ok, &target, Some("pedi"), false), Vec::<String>::new());
    let hints = qbit_conf_hints(&conf_ok, &target, Some("pedi"), true);
    assert_eq!(hints.len(), 1, "{hints:?}");
    assert!(hints[0].contains("requires auth even from localhost"), "{hints:?}");

    // Another machine's qBittorrent: this host's conf is not
    // evidence, no hints. Malformed conf port: no guessed hint.
    let nas_ctx = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://192.168.100.46:8080\n",
        "",
        "",
    );
    let nas = qbit_target_with_probes(&nas_ctx, &|_, _| true).unwrap().unwrap();
    assert_eq!(qbit_conf_hints(&conf, &nas, Some("pedi"), true), Vec::<String>::new());
    let conf_bad_port = nyams_config::parse_qbittorrent_conf(
        "[Preferences]\nWebUI\\Username=pedi\nWebUI\\Port=banana\nWebUI\\Address=*\n",
        std::path::Path::new("/home/tester/.config/qBittorrent/qBittorrent.conf"),
    );
    let hints = qbit_conf_hints(&conf_bad_port, &target, Some("pedi"), false);
    assert!(!hints.iter().any(|h| h.contains("WebUI port")), "{hints:?}");

    let (port, server) = mock_http(3, |req| {
        if req.starts_with("POST /api/v2/auth/login") {
            (401, "Unauthorized".to_string())
        } else if req.starts_with("GET / HTTP/") {
            (200, QBIT_LOGIN_PAGE.to_string())
        } else {
            (403, "Forbidden".to_string())
        }
    });
    let env = format!(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:{port}\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_PASSWORD=secret-pw\n"
    );
    // Conf port 9090 vs mock port also mismatches; username and
    // bind hints are the assertions that matter here.
    let out = qbit_with_local_config(&ctx(&env, "", ""), Some(&conf));
    assert_eq!(out[0].status, Status::Fail, "{out:?}");
    assert!(out[0].detail.contains("login failed (HTTP 401)"), "{}", out[0].detail);
    assert!(out[0].detail.contains("expects WebUI username \"alice\""), "{}", out[0].detail);
    assert!(out[0].detail.contains("binds the WebUI to loopback only"), "{}", out[0].detail);
    assert!(!out[0].detail.contains(hash_sentinel), "hash leaked: {}", out[0].detail);
    assert_eq!(server.join().unwrap().len(), 3);
}


// Pause/corrupt-state (user fixture 2026-12-23, exit 125):
// podman.pause is the FAIL that names it.
#[test]
fn podman_pause_process_fails_with_migrate_guidance() {
    let mut c = ctx("", "", "");
    c.podman_pause_error = "fatal error; invalid internal status, unable to create a new pause process: open /run/user/1000/containers/overlay-containers/<id>/userdata/conmon.pid: no such file".to_string();
    let out = podman_pause(&c);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(has(&out, "podman.pause", Status::Fail));
    assert!(out[0].detail.contains("conmon.pid"), "{}", out[0].detail);
    let fix = out[0].fix.as_deref().unwrap();
    for needle in [
        "podman system migrate",
        "ALL your rootless containers",
        "restarts none",
        "nyams start",
        "reboot yourself",
    ] {
        assert!(fix.contains(needle), "{needle}: {fix}");
    }
    assert_eq!(exit_code(&out), 1);
    assert!(podman_pause(&ctx("", "", "")).is_empty());
    let mut c = ctx("", "", "");
    c.podman_pause_error = "   ".to_string();
    assert!(podman_pause(&c).is_empty());
}

#[test]
fn lan_bind_intent_matrix() {
    let c = ctx("", "", "");
    let lan = lan_services(&c);
    assert!(lan.contains("jellyfin") && lan.contains("ferrofin") && lan.contains("seerr") && !lan.contains("sonarr"));
    assert!(lan_bind(&c)[0].detail.contains("plaintext HTTP"));
    assert!(lan_services(&ctx("LAN_SERVICES=none\n", "", "")).is_empty());
    assert!(lan_services(&ctx("LAN_SERVICES=sonarr\n", "", "")).contains("sonarr"));
    // Compose loopback jellyfin vs LAN intent warns (user bug).
    let compose = "services:\n  jellyfin:\n    ports:\n      - \"127.0.0.1:8096:8096\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(out.iter().any(|o| o.id=="compose.lanport" && o.detail.contains("LAN devices cannot reach")), "{out:?}");
    let compose = "services:\n  jellyfin:\n    ports:\n      - \"0.0.0.0:8096:8096\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(!out.iter().any(|o| o.id=="compose.lanport"), "{out:?}");
}

#[test]
fn ferrofin_doctor_rows() {
    use nyams_doctor::doctor::containers::expected_services;
    let out = ferrofin(&ctx("", "", ""));
    assert!(out.iter().all(|o| o.status == Status::Skip), "{out:?}");
    let out = ferrofin(&ctx("MEDIA_SERVICE=ferrofin\nFERROFIN_ADMIN_PASSWORD=x\n", "", ""));
    assert!(out.iter().any(|o| o.status == Status::Pass && o.detail.contains("seeded")), "{out:?}");
    assert!(out.iter().any(|o| o.status == Status::Warn && o.detail.contains("AniDB")), "{out:?}");
    let out = ferrofin(&ctx("MEDIA_SERVICE=ferrofin\n", "", ""));
    assert!(out.iter().any(|o| o.status == Status::Warn && o.detail.contains("FERROFIN_ADMIN_PASSWORD empty")), "{out:?}");
    let expected = expected_services(&ctx("MEDIA_SERVICE=ferrofin\n", "", ""));
    assert!(expected.iter().any(|n| n == "ferrofin"), "{expected:?}");
    assert!(!expected.iter().any(|n| n == "jellyfin"), "{expected:?}");
    // Floating :latest + one-way migrations + pre-upgrade backup row.
    let out = ferrofin(&ctx("MEDIA_SERVICE=ferrofin\nFERROFIN_ADMIN_PASSWORD=<redacted>\n", "", ""));
    assert!(
        out.iter().any(|o| o.status == Status::Warn
            && o.detail.contains("ferrofin:latest")
            && o.detail.contains("one-way")
            && o.detail.contains("ferrofin-pre-update")),
        "{out:?}"
    );
    assert!(!out.iter().any(|o| o.detail.contains("downgrade")), "{out:?}");
    let out = ferrofin(&ctx(
        "MEDIA_SERVICE=ferrofin\nNYAMS_IMAGE_OVERRIDES=ferrofin=ghcr.io/mangoleaf/ferrofin:v1.6.0\n",
        "",
        "",
    ));
    assert!(
        out.iter().any(|o| o.status == Status::Warn && o.detail.contains("downgrade")),
        "{out:?}"
    );
    let out = ferrofin(&ctx(
        "MEDIA_SERVICE=ferrofin\nNYAMS_IMAGE_OVERRIDES=ferrofin=ghcr.io/mangoleaf/ferrofin:latest\n",
        "",
        "",
    ));
    assert!(!out.iter().any(|o| o.detail.contains("pins ferrofin")), "{out:?}");
    // Catalog: Ferrofin enabled alongside Jellyfin (not primary)
    // still gets its rows, via either enabled-set spelling.
    for env in [
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=jellyfin\n",
        "ENABLED_SERVICES=jellyfin,ferrofin,sonarr\nMEDIA_SERVICE=jellyfin\n",
    ] {
        let out = ferrofin(&ctx(env, "", ""));
        assert!(
            out.iter().any(|o| o.detail.contains("ferrofin:latest")),
            "{env}: {out:?}"
        );
    }
    // Enabled set without Ferrofin: skip even if legacy mirror says it.
    let out = ferrofin(&ctx(
        "MEDIA_SERVERS_ENABLED=jellyfin\nMEDIA_SERVICE=ferrofin\n",
        "",
        "",
    ));
    assert!(out.iter().all(|o| o.status == Status::Skip), "{out:?}");
}

#[test]
fn vaapi_doctor_rows() {
    // Wired + auto/on: pass for both media servers (parity), each
    // checked against its own compose block.
    for media in ["jellyfin", "ferrofin"] {
        let wired = format!(
            "services:\n  {media}:\n    devices:\n      - /dev/dri:/dev/dri\n    group_add:\n      - render\n      - video\n"
        );
        let out = vaapi(&ctx(&format!("MEDIA_SERVICE={media}\n"), &wired, ""));
        assert!(out.iter().any(|o| o.status == Status::Pass && o.detail.contains("/dev/dri")), "{media}: {out:?}");
        let wired_gids = format!(
            "services:\n  {media}:\n    devices:\n      - /dev/dri:/dev/dri\n    group_add:\n      - \"109\"\n      - \"44\"\n"
        );
        let out = vaapi(&ctx(&format!("MEDIA_SERVICE={media}\nMEDIA_VAAPI=on\n"), &wired_gids, ""));
        assert!(out.iter().any(|o| o.status == Status::Pass), "{media} gids: {out:?}");
    }
    let wired = "services:\n  jellyfin:\n    devices:\n      - /dev/dri:/dev/dri\n    group_add:\n      - render\n      - video\n";
    // Off + not wired: pass (CPU transcode). Off + wired: stale warn.
    let out = vaapi(&ctx("MEDIA_VAAPI=off\n", "services:\n  jellyfin:\n", ""));
    assert!(out.iter().any(|o| o.status == Status::Pass && o.detail.contains("off")), "{out:?}");
    let out = vaapi(&ctx("MEDIA_VAAPI=off\n", wired, ""));
    assert!(out.iter().any(|o| o.status == Status::Warn && o.detail.contains("stale")), "{out:?}");
    // On + not wired: warn. Invalid mode: fail. Other media: skip.
    let out = vaapi(&ctx("MEDIA_VAAPI=on\n", "services:\n  jellyfin:\n", ""));
    assert!(out.iter().any(|o| o.status == Status::Warn), "{out:?}");
    let out = vaapi(&ctx("MEDIA_VAAPI=banana\n", "", ""));
    assert!(out.iter().any(|o| o.status == Status::Fail), "{out:?}");
    let out = vaapi(&ctx("MEDIA_SERVICE=plex\n", wired, ""));
    assert!(out.iter().all(|o| o.status == Status::Skip), "{out:?}");
    // Device without groups: warn (render node may not open).
    let no_groups = "services:\n  ferrofin:\n    devices:\n      - /dev/dri:/dev/dri\n";
    let out = vaapi(&ctx("MEDIA_SERVICE=ferrofin\nMEDIA_VAAPI=on\n", no_groups, ""));
    assert!(out.iter().any(|o| o.status == Status::Warn && o.detail.contains("group_add")), "{out:?}");
    // Catalog: Jellyfin wired but Ferrofin not — per-service rows,
    // Jellyfin's wiring must not mask Ferrofin's missing device.
    let out = vaapi(&ctx(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nMEDIA_VAAPI=on\n",
        "services:\n  ferrofin:\n    image: ghcr.io/mangoleaf/ferrofin:latest\n  jellyfin:\n    devices:\n      - /dev/dri:/dev/dri\n    group_add:\n      - \"109\"\n",
        "",
    ));
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        out.iter().any(|o| o.status == Status::Pass && o.detail.contains("jellyfin")),
        "{out:?}"
    );
    assert!(
        out.iter().any(|o| o.status == Status::Warn && o.detail.contains("ferrofin")),
        "{out:?}"
    );
    assert!(
        nyams_doctor::doctor::registry().iter().any(|c| c.id == "media.vaapi"),
        "media.vaapi missing from doctor registry"
    );
}

// Doctor dedup: shared nyams-arr HTTP/JSON/classify drives the
// (unchanged) doctor outcomes/wording.

#[test]
fn shared_arr_classification_drives_doctor_outcomes() {
    use nyams_doctor::doctor::api::{
        authority, is_private_or_local_ip, is_qbit_this_machine_candidate, is_qbit_version,
        is_this_machine,
    };
    use nyams_doctor::doctor::wiring::wiring_outcome_body as wiring_body;
    for svc in ARR {
        assert!(svc.kind.name().eq_ignore_ascii_case(svc.name), "{}", svc.name);
        assert_eq!(svc.kind.default_port(), svc.port, "{}", svc.name);
        assert_eq!(svc.kind.api_version(), svc.api, "{}", svc.name);
    }
    // Host classification is arr's, including loopback spellings
    // beyond 127.0.0.1 and bracketed IPv6.
    for host in [
        "127.0.0.1", "127.0.0.2", "localhost", "::1", "[::1]", "0.0.0.0",
        "host.containers.internal", "192.168.100.46", "nas.local", "8.8.8.8",
    ] {
        assert_eq!(is_this_machine(host), nyams_arr::is_this_machine_alias(host), "{host}");
        assert_eq!(is_private_or_local_ip(host), nyams_arr::is_private_or_local_ip(host), "{host}");
        assert_eq!(
            is_qbit_this_machine_candidate(host),
            nyams_arr::is_qbit_this_machine_candidate(host),
            "{host}"
        );
    }
    assert_eq!(authority("::1", 8080), "[::1]:8080");
    assert_eq!(authority("[::1]", 8080), "[::1]:8080");
    assert_eq!(authority("nas.local", 8080), "nas.local:8080");
    assert!(is_qbit_version("v5.0.0"));
    assert!(is_qbit_version(" 5.0 "));
    assert!(!is_qbit_version("<html>login</html>"));
    assert_eq!(wiring_body("sonarr", "127.0.0.1", 8081, Some(("200", "v5.0.0"))).status, Status::Pass);
    assert_eq!(wiring_body("sonarr", "127.0.0.1", 8081, Some(("200", "<html>hi</html>"))).status, Status::Fail);

    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\nQBITTORRENT_PASSWORD=x\n",
        "",
        "",
    );
    let target = qbit_target(&c).unwrap().expect("enabled");
    let banned = "Your IP address has been banned after too many failed authentication attempts.";
    let version = HttpProbe::Response(HttpResponse { status: 403, body: "Forbidden".into() });
    for (status, body, want, needle) in [
        (204, "", Status::Pass, "login verified"),
        (200, "Ok.", Status::Pass, "login verified"),
        (200, "Fails.", Status::Fail, "login failed (Fails.)"),
        (401, "", Status::Fail, "login failed (HTTP 401)"),
        (401, banned, Status::Fail, "login failed (HTTP 401)"),
        (403, banned, Status::Fail, "this IP is banned"),
        (403, "Forbidden", Status::Fail, "403 without a ban"),
        (200, "hello", Status::Fail, "neither Ok. nor Fails."),
        (500, "boom", Status::Warn, "answered HTTP 500"),
        (302, "", Status::Warn, "answered HTTP 302"),
    ] {
        let out = qbit_outcome_with_login(
            &target,
            "127.0.0.1:8080",
            &version,
            Some(("pedi", "x")),
            true,
            &|_, _| HttpProbe::Response(HttpResponse { status, body: body.to_string() }),
        );
        assert_eq!(out.status, want, "{status} {body:?}: {out:?}");
        assert!(out.detail.contains(needle), "{status} {body:?}: {}", out.detail);
        assert!(!out.detail.contains("not reachable"), "{status}: {}", out.detail);
    }
}

#[test]
fn http_probe_diagnosed_via_shared_transport() {
    fn serve_once(response: &'static [u8], hold: Duration) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                if !response.is_empty() {
                    let _ = s.write_all(response);
                }
                std::thread::sleep(hold);
            }
        });
        port
    }
    let probe = |port: u16, timeout: Duration| {
        http_probe("127.0.0.1", port, "/api/v2/app/version", &[], timeout)
    };
    let port = serve_once(b"garbage not http\r\n\r\nhello", Duration::ZERO);
    assert!(matches!(probe(port, Duration::from_secs(2)), HttpProbe::Unparseable));
    let port = serve_once(b"HTTP/1.1 403 Forbidden\n\nForbidden", Duration::ZERO);
    match probe(port, Duration::from_secs(2)) {
        HttpProbe::Response(r) => assert_eq!((r.status, r.body.as_str()), (403, "Forbidden")),
        _ => panic!("LF response not parsed"),
    }
    // Redirect is returned, never followed (API-key leak prevention).
    let port = serve_once(
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/\r\nContent-Length: 0\r\n\r\n",
        Duration::ZERO,
    );
    match probe(port, Duration::from_secs(2)) {
        HttpProbe::Response(r) => assert_eq!(r.status, 302),
        _ => panic!("redirect not returned as response"),
    }
    let port = serve_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabcdef",
        Duration::ZERO,
    );
    match probe(port, Duration::from_secs(2)) {
        HttpProbe::Response(r) => assert_eq!(r.body, "abc"),
        _ => panic!("content-length response not parsed"),
    }
    let port = serve_once(
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\nleftover",
        Duration::ZERO,
    );
    match probe(port, Duration::from_secs(2)) {
        HttpProbe::Response(r) => assert_eq!((r.status, r.body.as_str()), (204, "")),
        _ => panic!("204 not parsed"),
    }
    let port = serve_once(b"", Duration::ZERO);
    match probe(port, Duration::from_secs(2)) {
        HttpProbe::Other(detail) => {
            assert!(detail.contains("closed without a response"), "{detail}");
        }
        _ => panic!("close-empty not Other"),
    }
    let port = serve_once(b"", Duration::from_secs(2));
    let start = std::time::Instant::now();
    assert!(matches!(probe(port, Duration::from_millis(300)), HttpProbe::Timeout));
    assert!(start.elapsed() < Duration::from_millis(1500), "{:?}", start.elapsed());
}

#[test]
fn json_via_shared_serde() {
    use nyams_doctor::doctor::api::{
        qbit_cooldown_in_state, qbit_state_with_doctor_record, QbitCooldownKind,
    };
    let sonarr = &ARR[0];
    let outcome = |body: &str| {
        arr_outcome(sonarr, Some(HttpResponse { status: 200, body: body.to_string() }))
    };
    assert_eq!(outcome(r#"{"appName":"Sonarr"}"#).status, Status::Pass);
    assert_eq!(outcome(r#"{"appName":"Son\u0061rr"}"#).status, Status::Pass);
    assert_eq!(outcome(r#"{"x":{"appName":"Sonarr"}}"#).status, Status::Warn);
    assert_eq!(outcome(r#"{"appName":42}"#).status, Status::Warn);
    assert_eq!(outcome(r#"not json "appName":"Sonarr""#).status, Status::Warn);

    let out = vec![nyams_doctor::doctor::Outcome::fail(
        "api.qbit",
        nyams_doctor::doctor::Section::Api,
        "quote \" newline \n control \u{1}",
        "fix \\ path",
    )];
    let parsed: nyams_arr::serde_json::Value =
        nyams_arr::serde_json::from_str(&render_json(&out)).unwrap();
    assert_eq!(parsed[0]["id"], "api.qbit");
    assert_eq!(parsed[0]["status"], "FAIL");
    assert_eq!(parsed[0]["detail"], "quote \" newline \n control \u{1}");
    assert_eq!(parsed[0]["fix"], "fix \\ path");

    // qbit-state.json: unknown keys/applied clients preserved as
    // values, corrupt/unexpected shapes never written.
    let now = 1_700_000_000;
    let existing = r#"{"version":1,"loginFailures":[],"appliedClients":{"download-client:Sonarr":"fp-keep"},"future":{"nested":[1,2]}}"#;
    let updated = qbit_state_with_doctor_record(
        Some(existing),
        "http://127.0.0.1:8081",
        QbitCooldownKind::Rejected,
        now,
    )
    .unwrap();
    let value: nyams_arr::serde_json::Value =
        nyams_arr::serde_json::from_str(&updated).unwrap();
    assert_eq!(value["appliedClients"]["download-client:Sonarr"], "fp-keep");
    assert_eq!(value["future"]["nested"][1], 2);
    assert!(qbit_cooldown_in_state(&updated, &["http://127.0.0.1:8081".to_string()], now).is_some());
    assert!(qbit_state_with_doctor_record(Some("garbage}"), "http://127.0.0.1:8081", QbitCooldownKind::Rejected, now).is_none());
    assert!(qbit_state_with_doctor_record(Some(r#"{"loginFailures":"x"}"#), "http://127.0.0.1:8081", QbitCooldownKind::Rejected, now).is_none());
    assert!(qbit_state_with_doctor_record(Some("[]"), "http://127.0.0.1:8081", QbitCooldownKind::Rejected, now).is_none());
    let updated = qbit_state_with_doctor_record(
        Some(r#"{"version":1,"appliedClients":{}}"#),
        "http://127.0.0.1:8081",
        QbitCooldownKind::Banned,
        now,
    )
    .unwrap();
    assert!(qbit_cooldown_in_state(&updated, &["http://127.0.0.1:8081".to_string()], now).is_some());
}

// Audit P1: secret leaks via Ctx Debug / URL+mode+LAN echo.
#[test]
fn ctx_debug_redacts_env_secrets() {
    let c = ctx(
        "SONARR_API_KEY=sekrit-api-key\nNYAMS_ADMIN_PASSWORD=sekrit-password\nTZ=UTC\n",
        "environment:\n  CUSTOM: sekrit-compose-value\n",
        "sonarr\trunning\tnyams\tsekrit-ps-value\n",
    );
    let dbg = format!("{c:?}");
    for secret in ["sekrit-api-key", "sekrit-password", "sekrit-compose-value", "sekrit-ps-value"] {
        assert!(!dbg.contains(secret), "Ctx Debug leaked {secret}: {dbg}");
    }
    assert!(dbg.contains("SONARR_API_KEY"), "{dbg}");
    assert!(dbg.contains("env_raw_len"), "{dbg}");
}

#[test]
fn url_mode_and_lan_errors_never_echo_raw_values() {
    use nyams_doctor::doctor::api::{arr_target, ArrTarget};
    // Userinfo password + bad port, token query, malformed host:
    // every parse error path must stay secret-free while naming
    // the .env key to fix.
    for url in [
        "http://user:sekrit-pass@nas.local:badport",
        "http://user:sekrit-pass@nas.local:99999/?apikey=sekrit-token",
        "ftp://user:sekrit-pass@nas.local",
        "http://user:sekrit-pass@[::1",
        "http://user:sekrit-pass@::1:8080",
        "http://:sekrit-pass@:8080",
        "sekrit-pass",
    ] {
        let env = format!("QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL={url}\n");
        let err = qbit_target(&ctx(&env, "", "")).unwrap_err();
        assert!(!err.contains("sekrit"), "url {url} leaked: {err}");
        assert!(err.contains("QBITTORRENT_EXTERNAL_URL"), "{err}");
        let env = format!("SONARR_MODE=external\nSONARR_EXTERNAL_URL={url}\n");
        match arr_target(&ctx(&env, "", ""), &ARR[0]) {
            ArrTarget::Broken(msg) => {
                assert!(!msg.contains("sekrit"), "arr url {url} leaked: {msg}");
                assert!(msg.contains("SONARR_EXTERNAL_URL"), "{msg}");
            }
            other => panic!("expected Broken for {url}, got {other:?}"),
        }
    }
    let err = qbit_target(&ctx("QBITTORRENT_MODE=sekrit-mode\n", "", "")).unwrap_err();
    assert!(!err.contains("sekrit"), "{err}");
    match arr_target(&ctx("SONARR_MODE=sekrit-mode\n", "", ""), &ARR[0]) {
        ArrTarget::Broken(msg) => assert!(!msg.contains("sekrit"), "{msg}"),
        other => panic!("expected Broken, got {other:?}"),
    }
    let out = lan_bind(&ctx("LAN_SERVICES=sekrit-service\n", "", ""));
    assert_eq!(out[0].status, Status::Fail);
    assert!(!out[0].detail.contains("sekrit"), "{}", out[0].detail);
}

#[test]
fn gluetun_tenant_ports_judged_by_tenant_lan_intent() {
    let compose = "services:\n  gluetun:\n    ports:\n      - \"0.0.0.0:8081:8081\"\n      - \"0.0.0.0:6881:6881\"\n      - \"0.0.0.0:6881:6881/udp\"\n  qbittorrent:\n    network_mode: service:gluetun\n";
    let out = compose_drift(&ctx("LAN_SERVICES=qbittorrent\n", compose, ""));
    assert!(!out.iter().any(|o| o.id == "compose.lanport"), "{out:?}");
    // Same compose without the opt-in: web UI warns, peer port exempt.
    let out = compose_drift(&ctx("LAN_SERVICES=none\n", compose, ""));
    let warns: Vec<_> = out.iter().filter(|o| o.id == "compose.lanport").collect();
    assert_eq!(warns.len(), 1, "{out:?}");
    assert!(warns[0].detail.contains("qbittorrent (via gluetun)"), "{}", warns[0].detail);
    // LAN-opted tenant still loopback via gluetun: the old silent
    // no-op must warn instead of reading as fine.
    let compose = "services:\n  gluetun:\n    ports:\n      - \"127.0.0.1:8081:8081\"\n      - \"127.0.0.1:9696:9696\"\n";
    let out = compose_drift(&ctx("LAN_SERVICES=qbittorrent,prowlarr\n", compose, ""));
    let warns: Vec<_> = out.iter().filter(|o| o.id == "compose.lanport").collect();
    assert_eq!(warns.len(), 2, "{out:?}");
    assert!(warns.iter().any(|o| o.detail.contains("qbittorrent (via gluetun)")), "{out:?}");
    assert!(warns.iter().any(|o| o.detail.contains("prowlarr (via gluetun)")), "{out:?}");
}

#[test]
fn backup_size_reported_never_warns_on_oversized_archive() {
    let root = std::env::temp_dir().join(format!("nyams-doctor-bksize-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("backups")).unwrap();
    std::fs::create_dir_all(root.join("config/jellyfin")).unwrap();
    // Sparse 600 MiB archive: past the old 512 MiB warn threshold.
    // No size guard: reported, never warned about.
    let f = std::fs::File::create(root.join("backups/nyams-backup-1.tar.gz")).unwrap();
    f.set_len(600 * 1024 * 1024).unwrap();
    drop(f);
    let mut c = ctx("", "", "");
    c.install_dir = root.clone();
    let out = backup_coverage(&c);
    assert!(has(&out, "backup.size", Status::Pass), "{out:?}");
    assert!(!has(&out, "backup.size", Status::Warn), "{out:?}");
    let size = out.iter().find(|o| o.id == "backup.size").unwrap();
    assert!(size.detail.contains("600 MiB"), "{}", size.detail);
    assert!(has(&out, "backup.exists", Status::Pass), "{out:?}");
    // Small archive passes.
    let f = std::fs::File::create(root.join("backups/nyams-backup-2.tar.gz")).unwrap();
    f.set_len(1024).unwrap();
    drop(f);
    // Make the small one unambiguously newest.
    std::thread::sleep(Duration::from_millis(20));
    let f = std::fs::OpenOptions::new().write(true)
        .open(root.join("backups/nyams-backup-2.tar.gz")).unwrap();
    f.set_len(2048).unwrap();
    drop(f);
    let out = backup_coverage(&c);
    assert!(has(&out, "backup.size", Status::Pass), "{out:?}");
    let _ = std::fs::remove_dir_all(&root);
}
