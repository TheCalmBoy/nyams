use super::super::test_support::*;
use super::*;
use std::fs;

#[test]
fn named_ops_expand_gluetun_tenants() {
    let desired: Vec<String> = ["gluetun", "qbittorrent", "prowlarr", "sonarr"]
        .iter().map(|s| s.to_string()).collect();
    let tenants: Vec<String> =
        ["qbittorrent", "prowlarr"].iter().map(|s| s.to_string()).collect();
    let out = expand_gluetun_tenants(&["gluetun".to_string()], &desired, &tenants);
    assert_eq!(out, vec!["gluetun", "qbittorrent", "prowlarr"]);
    assert_eq!(
        expand_gluetun_tenants(&["sonarr".into()], &desired, &tenants),
        vec!["sonarr"]
    );
    assert!(expand_gluetun_tenants(&[], &desired, &tenants).is_empty());
}

#[test]
fn start_bails_on_pause_process_without_up_or_auto_migrate() {
    let (app, dir) = fake_pause_app("pause-bail", false);
    let err = compose_up_recovering(&app, &[], &recovery_desired(), false).unwrap_err();
    assert!(err.contains("conmon.pid"), "{err}");
    assert!(err.contains("podman system migrate"), "{err}");
    assert!(err.contains("ALL of your rootless containers"), "{err}");
    assert!(err.contains("explicit confirmation"), "{err}");
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    // Preflight ps only: no up/ladder/automatic migrate. Exact argv:
    // ps filter carries `io.podman.compose.project`, so substring
    // `compose` false-positives; real compose logs `compose --project-name`.
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        vec![format!(
            "ps -a --filter label=io.podman.compose.project={} --format json",
            app.podman.project_name()
        )
        .as_str()],
        "{calls}"
    );
}

#[test]
fn restart_running_service_only_restarts_a_running_container() {
    // Running: plain compose restart of just that service (no
    // force-recreate, no whole-stack restart/reconcile).
    let (app, dir) = fake_restart_app("cfg-restart-running", Some("running"));
    assert_eq!(
        restart_running_service(&app, "bazarr").unwrap(),
        ConfigRestart::Restarted
    );
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    assert_eq!(calls.matches("restart bazarr").count(), 1, "{calls}");
    assert!(!calls.contains("--force-recreate"), "{calls}");
    assert!(!calls.contains(" up "), "{calls}");
    let _ = fs::remove_dir_all(&dir);

    // Exited / paused / absent: no restart issued at all — a
    // stopped service stays stopped.
    for (tag, state, want) in [
        ("cfg-restart-exited", Some("exited"), Some(ContainerState::Exited)),
        ("cfg-restart-paused", Some("paused"), Some(ContainerState::Paused)),
        ("cfg-restart-absent", None, None),
    ] {
        let (app, dir) = fake_restart_app(tag, state);
        assert_eq!(
            restart_running_service(&app, "bazarr").unwrap(),
            ConfigRestart::NotRunning(want)
        );
        let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(!calls.contains("restart"), "{calls}");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn whole_stack_expansion_excludes_fallback_named_passes_through() {
    let (mut app, dir) = fake_restart_app("whole-fallback", Some("running"));
    app.cfg.primary_arr_stack = "holyarrs".into();
    app.cfg.holyarrs_enabled = true;
    app.cfg.sonarr_enabled = true;
    app.cfg.radarr_enabled = true;
    app.cfg.lidarr_enabled = true;
    let desired: Vec<String> = ["ferrofin", "holyarrs", "sonarr", "radarr", "lidarr", "seerr"]
        .iter().map(|s| s.to_string()).collect();
    let (services, note) = expand_whole_stack(&app, &[], &desired);
    assert_eq!(services, vec!["ferrofin", "holyarrs", "seerr"]);
    assert!(note.unwrap().contains("sonarr, radarr, lidarr"));
    // Explicitly named fallback (trial/browse) is untouched.
    let (services, note) = expand_whole_stack(&app, &["sonarr".into()], &desired);
    assert_eq!(services, vec!["sonarr"]);
    assert!(note.is_none());
    // Symmetric: original primary excludes alt stacks whole-stack.
    app.cfg.primary_arr_stack = "arr".into();
    app.cfg.unarr_enabled = true;
    let desired: Vec<String> = ["sonarr", "holyarrs", "unarr"]
        .iter().map(|s| s.to_string()).collect();
    let (services, _) = expand_whole_stack(&app, &[], &desired);
    assert_eq!(services, vec!["sonarr"]);
    let _ = fs::remove_dir_all(&dir);
}
