use super::super::test_support::*;
use super::*;
use std::fs;

#[test]
fn compose_up_recovers_user_025_half_recreated_stack() {
    let (app, dir) = fake_recovery_app("recover-retry", "retry-works");
    let (output, notes) =
        compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
    assert!(output.success());
    assert!(notes.iter().any(|n| n.contains("recovering")), "{notes:?}");
    assert!(notes.iter().any(|n| n.contains("stack recovered")), "{notes:?}");
    assert!(unhealthy_services(&app, &recovery_desired(), &recovery_desired()).unwrap().is_empty());
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    // --remove-orphans exactly once (primary); retry is explicit.
    assert_eq!(calls.matches("--remove-orphans").count(), 1, "{calls}");
    assert!(calls.contains("up -d sonarr radarr"), "{calls}");
    // Step 2 retries only the unhealthy services: bazarr was
    // verifiably up and must not be re-touched.
    let retry_line = calls
        .lines()
        .find(|l| l.contains("up -d sonarr"))
        .unwrap_or("");
    assert!(!retry_line.contains("bazarr"), "{calls}");
}

#[test]
fn compose_up_recovers_silent_half_state_per_service() {
    // Primary exits 0 but jellyfin/seerr/flaresolverr missing and
    // Arr portless; multi retry fails; per-service recreate fixes.
    let (app, dir) = fake_recovery_app("recover-per-service", "per-service");
    // Flip scenario after primary so silent-half path is exercised.
    fs::write(dir.join("scenario"), "silent-half").unwrap();
    // silent-half: explicit multi up succeeds in fake, so recovery
    // still must detect + fix; assert end state + narration.
    let (_output, notes) =
        compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
    assert!(notes.iter().any(|n| n.contains("not verifiably up")), "{notes:?}");
    assert!(unhealthy_services(&app, &recovery_desired(), &recovery_desired()).unwrap().is_empty());
}

#[test]
fn compose_up_per_service_force_recreate_when_retry_fails() {
    let (app, dir) = fake_recovery_app("recover-force", "per-service");
    let (_output, notes) =
        compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
    assert!(notes.iter().any(|n| n.contains("force-recreating jellyfin")), "{notes:?}");
    assert!(notes.iter().any(|n| n.contains("force-recreating sonarr")), "{notes:?}");
    assert!(unhealthy_services(&app, &recovery_desired(), &recovery_desired()).unwrap().is_empty());
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    assert!(calls.contains("--force-recreate jellyfin"), "{calls}");
}

#[test]
fn compose_up_unrecoverable_names_every_down_service() {
    let (app, _dir) = fake_recovery_app("recover-fail", "unrecoverable");
    let err = compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap_err();
    for svc in ["jellyfin", "flaresolverr", "seerr", "sonarr"] {
        assert!(err.contains(svc), "{err}");
    }
    assert!(err.contains("nyams start"), "{err}");
    assert!(!err.contains("successfully"), "{err}");
}

#[test]
fn verifier_checks_bind_ip_container_port_and_protocol() {
    let (app, _dir) = tmp_app("verify-ports", false);
    let desired = names(&["sonarr", "silo", "qbittorrent", "jellyfin"]);
    let peer = vec![pm("0.0.0.0", 6881, 6881, "tcp"), pm("0.0.0.0", 6881, 6881, "udp")];
    // Wrong bind IP (LAN-exposed admin UI), wrong container port,
    // udp-only web UI: all unhealthy despite host port matching.
    let mut qbit_ports = vec![pm("127.0.0.1", 8081, 8081, "udp")];
    qbit_ports.extend(peer.clone());
    let containers = vec![
        running("sonarr", vec![pm("0.0.0.0", 8989, 8989, "tcp")]),
        running("silo", vec![pm("127.0.0.1", 8090, 9999, "tcp")]),
        running("qbittorrent", qbit_ports),
        running("jellyfin", vec![pm("127.0.0.1", 8096, 8096, "tcp")]),
    ];
    let bad = unhealthy_from_containers(&app, &desired, &desired, &containers);
    let bad_names: Vec<&str> = bad.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(bad_names, vec!["sonarr", "silo", "qbittorrent", "jellyfin"], "{bad:?}"); // jellyfin loopback = LAN-default mismatch
    assert!(bad[0].1.contains("127.0.0.1:8989->8989/tcp"), "{bad:?}");
    let mut qbit_ports = vec![pm("127.0.0.1", 8081, 8081, "tcp")];
    qbit_ports.extend(peer);
    let containers = vec![
        running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
        running("silo", vec![pm("0.0.0.0", 8090, 8080, "tcp")]),
        running("qbittorrent", qbit_ports),
        running("jellyfin", vec![pm("0.0.0.0", 8096, 8096, "tcp")]),
    ];
    assert!(unhealthy_from_containers(&app, &desired, &desired, &containers).is_empty());
    // LAN opt-in flips the expected bind IP for that service only.
    let (mut app, _dir) = tmp_app("verify-lan", false);
    app.cfg.lan_services = "jellyfin".into();
    let containers = vec![running("jellyfin", vec![pm("0.0.0.0", 8096, 8096, "tcp")])];
    assert!(
        unhealthy_from_containers(&app, &names(&["jellyfin"]), &desired, &containers)
            .is_empty()
    );
    let containers = vec![running("jellyfin", vec![pm("127.0.0.1", 8096, 8096, "tcp")])];
    assert_eq!(
        unhealthy_from_containers(&app, &names(&["jellyfin"]), &desired, &containers).len(),
        1,
        "LAN-opted jellyfin on loopback is not the rendered state"
    );
}

#[test]
fn verifier_duplicate_containers_are_unhealthy() {
    let (app, _dir) = tmp_app("verify-dup", false);
    let desired = names(&["sonarr"]);
    // Healthy twin first: must not mask the portless duplicate.
    let containers = vec![
        running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
        running("sonarr", vec![]),
    ];
    let bad = unhealthy_from_containers(&app, &desired, &desired, &containers);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(bad[0].1.contains("duplicate"), "{bad:?}");
}

#[test]
fn verifier_gluetun_carries_tenant_ports() {
    let (mut app, _dir) = tmp_app("verify-vpn", false);
    app.cfg.use_vpn = true;
    let desired = names(&["gluetun", "qbittorrent", "sonarr"]);
    let gluetun_ports = vec![
        pm("127.0.0.1", 8081, 8081, "tcp"),
        pm("0.0.0.0", 6881, 6881, "tcp"),
        pm("0.0.0.0", 6881, 6881, "udp"),
    ];
    let containers = vec![
        running("gluetun", gluetun_ports),
        running("qbittorrent", vec![]),
        running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
    ];
    assert!(unhealthy_from_containers(&app, &desired, &desired, &containers).is_empty());
    // Gluetun recreated portless, tenant stranded: both unhealthy,
    // including when only the tenant was named.
    let containers = vec![
        running("gluetun", vec![]),
        running("qbittorrent", vec![]),
        running("sonarr", vec![pm("127.0.0.1", 8989, 8989, "tcp")]),
    ];
    let bad = unhealthy_from_containers(&app, &desired, &desired, &containers);
    let bad_names: Vec<&str> = bad.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(bad_names, vec!["gluetun", "qbittorrent"], "{bad:?}");
    let bad =
        unhealthy_from_containers(&app, &names(&["qbittorrent"]), &desired, &containers);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(bad[0].1.contains("on gluetun"), "{bad:?}");
}

#[test]
fn verifier_custom_service_ports() {
    let (app, dir) = tmp_app("verify-custom", false);
    fs::write(
        dir.join("custom-services.yml"),
        "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
         ports:\n      - \"127.0.0.1:18080:80\"\n",
    )
    .unwrap();
    let desired = names(&["mine"]);
    let containers = vec![running("mine", vec![])];
    assert_eq!(
        unhealthy_from_containers(&app, &desired, &desired, &containers).len(),
        1,
        "portless custom service is unhealthy"
    );
    let containers = vec![running("mine", vec![pm("0.0.0.0", 18080, 80, "tcp")])];
    assert_eq!(
        unhealthy_from_containers(&app, &desired, &desired, &containers).len(),
        1,
        "LAN-exposed custom service is unhealthy"
    );
    let containers = vec![running("mine", vec![pm("127.0.0.1", 18080, 80, "tcp")])];
    assert!(unhealthy_from_containers(&app, &desired, &desired, &containers).is_empty());
}

#[test]
fn named_service_not_in_desired_is_clear_error_no_ups() {
    let (app, dir) = fake_recovery_app("not-desired", "retry-works");
    let err = compose_up_recovering(
        &app,
        &names(&["sonarr"]),
        &names(&["radarr", "jellyfin"]),
        false,
    )
    .unwrap_err();
    assert!(err.contains("sonarr"), "{err}");
    assert!(err.contains("not in the desired"), "{err}");
    assert!(err.contains("nothing was started"), "{err}");
    assert!(!dir.join("calls.log").exists());
}

#[test]
fn ps_failure_after_primary_success_warns_without_mutating() {
    let (app, dir) = fake_recovery_app("ps-fail", "ps-fail");
    let (_output, notes) =
        compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap();
    assert!(
        notes.iter().any(|n| n.contains("could not be verified")),
        "{notes:?}"
    );
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    assert_eq!(calls.matches(" up -d").count(), 1, "exactly one up: {calls}");
    assert!(!calls.contains("--force-recreate"), "{calls}");
}

#[test]
fn recovery_deadline_caps_escalation() {
    let (app, dir) = fake_recovery_app("deadline", "retry-works");
    let err = compose_up_recovering_with_deadline(
        &app,
        &[],
        &recovery_desired(),
        false,
        Duration::ZERO,
    )
    .unwrap_err();
    assert!(err.contains("deadline"), "{err}");
    assert!(err.contains("jellyfin"), "{err}");
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    // Primary only: no retry, no force-recreate, no rm round.
    assert_eq!(calls.matches(" up -d").count(), 1, "{calls}");
    assert!(!calls.contains("rm --force"), "{calls}");
}
