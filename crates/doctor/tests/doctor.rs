use nyams_doctor::doctor::api::{
    arr_outcome, http_get, http_probe, parse_response, proxy_bypasses_host, proxy_env_set, qbit,
    qbit_credentials, qbit_diagnosis_outcome, qbit_diagnosis_outcome_with_login, qbit_outcome,
    qbit_outcome_for, qbit_outcome_with_login, qbit_target, qbit_target_with_probes, HttpProbe,
    HttpResponse, ARR, QBIT_WEBUI_PORT,
};
use nyams_doctor::doctor::config::{compose_drift, env_lint, known_keys, parse_env};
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
    assert!(wrong.detail.contains("127.0.0.1:8989 is Radarr"), "{}", wrong.detail);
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

// Wiring host derivation: one value per mode. Local container qBit
// is service DNS from bridge (reconcile's wiring), loopback host-net.
#[test]
fn wiring_host_by_mode() {
    assert_eq!(expected_qbit_host("host"), "127.0.0.1");
    assert_eq!(expected_qbit_host("nyams"), "qbittorrent");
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

    // Inline ports form is scanned too.
    let compose = "services:\n  custom:\n    ports: [\"9090\"]\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(has(&out, "compose.loopback_bypass", Status::Warn), "{out:?}");
}

// Legacy/external keys + autostart are known (schema single source),
// not env.unknown typos.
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
    // A real typo still warns, suffix heuristics gone.
    let out = env_lint(&ctx("NYAMS_ADMIN_PASSWORD=long-enough-password\nSONAR_ENABLED=true\n", "", ""));
    assert!(has(&out, "env.unknown", Status::Warn), "{out:?}");
}

// qBit target derivation matches reconcile: external this-machine is
// 8080 (not local-container 8081), local is 8081, other machine as
// entered, disabled/missing-URL handled without guessing.
#[test]
fn qbit_target_external_local_and_other_machine() {
    // External this-machine (the user's shape).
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

    // External other machine, https + urlBase: as entered either way.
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

    // Disabled and broken config never fall back to probing 8081.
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

// Watchtower: legacy enabled warns, deliberate opt-in does not.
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

// --- P0 #12: doctor must not FAIL a correct default install ---

#[test]
fn lidarr_disabled_no_fail_and_external_probed_at_external_url() {
    use nyams_doctor::doctor::api::{arr_services, arr_target, ArrTarget};
    // Default env: Lidarr disabled -> SKIP, never FAIL.
    let out = arr_services(&ctx(
        "SONARR_ENABLED=false\nRADARR_ENABLED=false\nPROWLARR_ENABLED=false\n",
        "",
        "",
    ));
    assert!(has(&out, "api.lidarr", Status::Skip), "{out:?}");
    assert!(out.iter().all(|o| o.status != Status::Fail), "{out:?}");
    // External Sonarr: target is the external URL, not local 8989.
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
    // qBit 6881 tcp+udp on loopback: correct, no collision.
    let compose = "services:\n  qbittorrent:\n    ports:\n      - \"127.0.0.1:6881:6881/tcp\"\n      - \"127.0.0.1:6881:6881/udp\"\n      - \"127.0.0.1:8081:8081\"\n";
    let out = compose_drift(&ctx("WATCHTOWER_ENABLED=false\n", compose, ""));
    assert!(!has(&out, "compose.port_collision", Status::Fail), "{out:?}");
    // Same port+proto on two specific IPs: can coexist.
    let compose = "services:\n  a:\n    ports:\n      - \"127.0.0.1:9000:9000\"\n  b:\n    ports:\n      - \"192.168.1.5:9000:9000\"\n";
    let out = compose_drift(&ctx("", compose, ""));
    assert!(!has(&out, "compose.port_collision", Status::Fail), "{out:?}");
    // Wildcard overlaps loopback, same proto: collision.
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
    // External service needs no container.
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

    // External media + remote qBit path: skipped, never statted.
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
    // Wiring identity: 403 warns, foreign 200 fails, version passes.
    assert_eq!(outcomes[2].status, Status::Warn);
    assert_eq!(outcomes[3].status, Status::Fail);
    assert_eq!(
        wiring_outcome_body("sonarr", "127.0.0.1", 8081, Some(("200", "v5.0.0"))).status,
        Status::Pass
    );
}

// 0.2.2 exact fixture: stored external qBit http://192.168.100.46:8080
// is stale (host renumbered to .50 by DHCP), qBit up on loopback,
// proxy env 127.0.0.1:7897 with no_proxy covering localhost only.
// Evidence gate: entered probe fails + loopback answers -> probe
// loopback, wire Arr to host.containers.internal, WARN
// stale-IP-healed — never timeout-FAIL on the stored LAN IP. An
// entered address that answers is another machine, verbatim.
#[test]
fn qbit_stale_lan_ip_healed_doctor_and_wiring() {
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://192.168.100.46:8080\n",
        "",
        "",
    );
    // User case via injected probes: .46 fails, loopback 8080 up.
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
    // Neither answers: no evidence, not this machine.
    let dead = qbit_target_with_probes(&c, &|_, _| false).unwrap().expect("enabled");
    assert!(!dead.this_machine);
    assert_eq!(dead.probe_authority(), "192.168.100.46:8080");
    // https private IP: never rewritten, never probed.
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

    // Proxy fixture classification.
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
    // Entered also answers: PASS healthy, LAN IP fragile note,
    // not a stale-healed WARN.
    let out = qbit_diagnosis_outcome(&target, &up, Some(&up), false, true, false);
    assert_eq!(out.status, Status::Pass, "{out:?}");
    assert!(out.detail.contains("fragile"), "{}", out.detail);
    assert!(!out.detail.contains("stale LAN IP healed"), "{}", out.detail);
    // Only entered answers and it is not ours (NAS): PASS as entered.
    let out = qbit_diagnosis_outcome(
        &target, &HttpProbe::Refused, Some(&up), false, false, true,
    );
    assert_eq!(out.status, Status::Pass, "{out:?}");
    assert!(out.detail.contains("192.168.100.46:8080"), "{}", out.detail);
    // Down vs ban vs bind are distinct FAILs.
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

    // Wiring probe bypasses any proxy, always.
    let args = wiring_curl_args("sonarr", "http://host.containers.internal:8080/api/v2/app/version");
    let joined = args.join(" ");
    assert!(joined.contains("--noproxy *"), "{joined}");
    assert!(joined.contains("host.containers.internal:8080"), "{joined}");
    // Refused is classified, not collapsed to a generic timeout.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    assert!(matches!(
        http_probe("127.0.0.1", port, "/api/v2/app/version", &[], Duration::from_secs(2)),
        HttpProbe::Refused
    ));
}

// 0.2.3: api.qbit said "not reachable on 127.0.0.1:8080" when
// qBittorrent WAS reachable but the login failed / the IP was
// banned, and wiring WARNed a generic 403. Ban (403 banned body),
// auth-failed (login Fails./401), auth-ok (Ok.), down, timeout and
// squatter are distinct; a received response is never "not
// reachable"; exactly one login attempt, only when auth is proven
// required and credentials are configured.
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

    // Ban proven by the version probe: FAIL ban, zero logins spent.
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

    // 401 version probe + 401 login: same auth-failed FAIL.
    let calls = Cell::new(0);
    let out = qbit_outcome_with_login(
        &target, "127.0.0.1:8080", &resp(401, "Unauthorized"), creds_ref, true,
        &|_, _| { calls.set(calls.get() + 1); resp(401, "Unauthorized") },
    );
    assert_eq!(out.status, Status::Fail, "{out:?}");
    assert_eq!(calls.get(), 1);
    assert!(out.detail.contains("login failed (HTTP 401)"), "{}", out.detail);
    assert!(!out.detail.contains("not reachable"), "{}", out.detail);

    // Ban only revealed by the login answer: FAIL ban, one attempt.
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

    // Credential derivation mirrors reconcile.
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

    // ONE canonical password, both modes: external login reads
    // QBITTORRENT_PASSWORD; the legacy alias is fallback only when
    // canonical is empty (pre-migration .env), canonical wins when
    // both are set and differ.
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

// Private-IP diagnosis with login: NAS auth, own-LAN bind, and the
// unproven-loopback credential guard.
#[test]
fn qbit_diagnosis_ban_auth_bind_with_login() {
    use nyams_doctor::doctor::wiring::wiring_outcome_body;
    use std::cell::Cell;
    let c = ctx(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://192.168.100.46:8080\n",
        "",
        "",
    );
    // Entered answers at TCP level: other machine (NAS), verbatim.
    let nas = qbit_target_with_probes(&c, &|_, _| true).unwrap().unwrap();
    // Entered dead, loopback up: proven this-machine.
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

    // NAS banned: FAIL ban at entered, zero logins.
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

// End to end over a mock qBittorrent: version 403 (auth required),
// identity proven from the WebUI root login page, then exactly one
// form login POST; Fails. is an auth FAIL, and the password
// appears in the POST body only, never the outcome.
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
    assert!(requests[2].contains(&format!("Referer: http://127.0.0.1:{port}/")), "{}", requests[2]);
    assert!(requests[2].contains(&format!("Origin: http://127.0.0.1:{port}")), "{}", requests[2]);

    // Chunked / LF-only login bodies still classify as themselves.
    let chunked = parse_response(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nFails.\r\n0\r\n\r\n",
    ).unwrap();
    assert_eq!(chunked.body, "Fails.");
    let lf = parse_response("HTTP/1.1 403 Forbidden\n\nForbidden").unwrap();
    assert_eq!((lf.status, lf.body.as_str()), (403, "Forbidden"));
}

// --- 0.2.4 regressions ---

// Mock HTTP server serving `count` requests; responder maps the
// request text to (status, body). Returns (port, requests handle).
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

// qBittorrent 5.2+ login success is a bare 204 (was: misclassified
// unverified/timeout against a healthy qBit on *:8080). Doctor
// PASSes, records the verdict, and wiring's container-side 403
// then PASSes instead of WARNing identity-unproven.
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

    // End to end: version 403, root login page, login 204 -> PASS.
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

// run_all sequences api.qbit before wiring and hands the verdict
// to the wiring thread; a run without api.qbit resets it.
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
    // Wiring listed first: run_all still runs api.qbit first.
    let checks = vec![
        Check { id: "wiring.arr_qbit", section: Section::Wiring, run: fake_wiring },
        Check { id: "api.qbit", section: Section::Api, run: fake_qbit },
    ];
    let out = run_all(&c, &checks);
    assert!(has(&out, "api.qbit", Status::Pass), "{out:?}");
    assert!(has(&out, "wiring.sonarr_qbit", Status::Pass), "{out:?}");
    // No api.qbit in the run: stale verdict must not PASS wiring.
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

    // End to end against a squatter: version 403, root is some
    // other login page -> version + root probes only, no POST.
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

// Framed responses complete without EOF: a keep-alive 204 /
// Content-Length / chunked answer must not block until the probe
// timeout and then report a false timeout (the healthy-qBit bug).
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
    // parse_response honours framing too.
    let r = parse_response("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\nleftover").unwrap();
    assert_eq!((r.status, r.body.as_str()), (204, ""));
    let r = parse_response("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef").unwrap();
    assert_eq!(r.body, "abc");
}

// Doctor's env parser is the config parser: special-character
// passwords decode identically (double-quoted escapes, $$,
// single-quoted literals, inline comments, export).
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
    // Single-quoted literal ${...} is valid, no parse FAIL.
    let out = env_lint(&ctx(
        "NYAMS_ADMIN_PASSWORD='long ${literal} password'\n",
        "",
        "",
    ));
    assert!(!has(&out, "env.parse", Status::Fail), "{out:?}");
}

// qBittorrent.conf detection wired into doctor messages:
// username/port/bind/bypass mismatch hints, never the hash, and
// only for external this-machine qBittorrent.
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

    // End to end: auth failure detail carries the conf hints.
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


// Pause-process/corrupt-state: podman --version passes and the ps
// snapshot is empty, so podman.pause is the FAIL that names it.
// Exact user fixture (2026-12-23, exit 125).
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
    // No pause error captured = no row (healthy or other failure).
    assert!(podman_pause(&ctx("", "", "")).is_empty());
    let mut c = ctx("", "", "");
    c.podman_pause_error = "   ".to_string();
    assert!(podman_pause(&c).is_empty());
}
