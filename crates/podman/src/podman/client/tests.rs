use std::path::Path;
use std::time::{Duration, Instant};

use super::super::test_support::client;
use super::super::*;

#[test]
fn service_name_validation() {
    for ok in ["jellyfin", "my-svc_1.2", "a"] {
        assert!(valid_service_name(ok), "{ok}");
    }
    for bad in ["--all", "-d", "", "a b", "a;b", "../etc", "a/b"] {
        assert!(!valid_service_name(bad), "{bad}");
    }
    assert!(validate_service_names(&["ok", "--all"]).is_err());
}

#[test]
fn subprocess_compose_env_cwd_and_argv() {
    let (pm, dir, log) = client("compose");
    let out = pm.up(&[]).unwrap();
    assert!(out.stdout.contains("compose ok"));
    pm.up(&["jellyfin"]).unwrap();
    pm.up_force_recreate(&[]).unwrap();
    pm.up_force_recreate(&["sonarr"]).unwrap();
    pm.stop(&["sonarr"]).unwrap();
    assert!(pm.containers_exist().unwrap());
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains("compose --project-name nyams --file podman-compose.yml up -d --remove-orphans"), "{log}");
    assert!(log.contains("up -d jellyfin"), "{log}"); // no --remove-orphans for partial
    assert!(log.contains("up -d --force-recreate --remove-orphans"), "{log}");
    assert!(log.contains("up -d --force-recreate sonarr"), "{log}");
    assert!(!log.contains("compose --project-name nyams --file podman-compose.yml restart"), "{log}");
    assert!(log.contains("provider=podman-compose"), "{log}");
    assert!(log.contains(&format!("cwd={}", dir.display())), "{log}");
}

#[test]
fn subprocess_errors() {
    let (pm, dir, _log) = client("errors");
    let err = pm.up(&["failme"]).unwrap_err();
    assert!(matches!(err, Error::Exit { code: Some(3), .. }), "{err:?}");
    assert_eq!(err.detail(), "boom on stderr");
    assert!(matches!(pm.up(&["--all"]).unwrap_err(), Error::InvalidNames(_)));
    assert!(matches!(pm.pause("--all").unwrap_err(), Error::InvalidNames(_)));
    let missing = Podman::new(&dir).with_binary("/nonexistent/podman-xyz");
    assert!(missing.version().unwrap_err().is_not_found());
    let bare = std::env::temp_dir().join(format!("nyams-podman-bare-{}", std::process::id()));
    std::fs::create_dir_all(&bare).unwrap();
    let pm2 = Podman::new(&bare).with_binary(dir.join("podman"));
    assert!(matches!(pm2.up(&[]).unwrap_err(), Error::ComposeMissing { .. }));
}

#[test]
fn subprocess_timeout_kills_and_streaming() {
    let (pm, _dir, _log) = client("timeout");
    let argv = pm.compose_command(&["up", "sleepme"]);
    let start = Instant::now();
    let err = pm.run(&argv, Some(pm.install_dir()), Duration::from_millis(300)).unwrap_err();
    assert!(matches!(err, Error::Timeout { .. }), "{err:?}");
    assert!(start.elapsed() < Duration::from_secs(5), "child not killed promptly");
    if let Error::Timeout { stdout, .. } = &err {
        assert!(stdout.contains("started"), "partial output kept: {stdout}");
    }
    let mut lines = String::new();
    let out = pm.run_streaming(&pm.compose_command(&["pull", "jellyfin"]),
        Some(pm.install_dir()), Some(Duration::from_secs(10)),
        |l| lines.push_str(l)).unwrap();
    assert!(lines.contains("compose ok"));
    assert_eq!(out.stdout, lines);
    let err = pm.run_streaming(&pm.compose_command(&["up", "sleepme"]),
        Some(pm.install_dir()), Some(Duration::from_millis(300)), |_| {}).unwrap_err();
    assert!(matches!(err, Error::Timeout { .. }));
}

// Timeout must kill the whole tree: grandchild writes a marker 1s later
// (after the 300ms timeout); killing only the child would orphan it.
#[cfg(unix)]
#[test]
fn subprocess_timeout_kills_grandchildren_not_just_child() {
    let (pm, dir, _log) = client("orphan");
    let err = pm
        .run(
            &pm.compose_command(&["up", "orphanrun"]),
            Some(pm.install_dir()),
            Duration::from_millis(300),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Timeout { .. }), "{err:?}");
    let err = pm
        .run_streaming(
            &pm.compose_command(&["up", "orphanstream"]),
            Some(pm.install_dir()),
            Some(Duration::from_millis(300)),
            |_| {},
        )
        .unwrap_err();
    assert!(matches!(err, Error::Timeout { .. }), "{err:?}");
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        !dir.join("orphan-run.txt").exists(),
        "captured-run grandchild survived the timeout kill"
    );
    assert!(
        !dir.join("orphan-stream.txt").exists(),
        "streaming-run grandchild survived the timeout kill"
    );
}

#[test]
fn project_name_default_keeps_nyams_other_installs_suffixed() {
    let home = Path::new("/home/tester");
    assert_eq!(
        project_name_for(Path::new("/home/tester/.config/nyams"), Some(home)),
        "nyams",
        "default install must not migrate"
    );
    let a = project_name_for(Path::new("/srv/nyams-a"), Some(home));
    let b = project_name_for(Path::new("/srv/nyams-b"), Some(home));
    assert!(a.starts_with("nyams-") && a.len() == 14, "{a}");
    assert_ne!(a, b, "two installs must not share a project");
    assert_eq!(a, project_name_for(Path::new("/srv/nyams-a"), Some(home)), "stable");
    // No HOME: a .config/nyams path is not provably the default install.
    assert_ne!(
        project_name_for(Path::new("/home/tester/.config/nyams"), None),
        "nyams"
    );
    assert_eq!(
        install_id_for(Path::new("/srv/nyams-a")),
        install_id_for(Path::new("/srv/nyams-a"))
    );
}

#[test]
fn subprocess_flood_capture_is_tail_capped() {
    let (pm, _dir, _log) = client("flood");
    // 3 MB line: capture keeps the 1 MiB tail, not all of it queued.
    let out = pm
        .run(
            &pm.compose_command(&["up", "floodme"]),
            Some(pm.install_dir()),
            Duration::from_secs(30),
        )
        .unwrap();
    assert!(out.truncated);
    assert_eq!(out.stdout.len(), MAX_CAPTURE_BYTES);
    assert!(out.stdout.ends_with('\n'));
    assert!(out.stdout[..out.stdout.len() - 1].bytes().all(|b| b == b'x'));
    assert_eq!(out.stderr, "flood-done\n");

    // Over-long line arrives as bounded fragments; every byte delivered,
    // returned output still tail-capped.
    let mut total = 0usize;
    let mut max_piece = 0usize;
    let out = pm
        .run_streaming(
            &pm.compose_command(&["up", "floodme"]),
            Some(pm.install_dir()),
            Some(Duration::from_secs(30)),
            |piece| {
                total += piece.len();
                max_piece = max_piece.max(piece.len());
            },
        )
        .unwrap();
    assert_eq!(total, 3_000_001 + "flood-done\n".len());
    assert!(max_piece <= MAX_STREAM_CHUNK_BYTES + 1, "piece {max_piece}");
    assert!(out.truncated);
    assert_eq!(out.stdout.len(), MAX_CAPTURE_BYTES);
}
