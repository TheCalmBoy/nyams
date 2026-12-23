use super::super::test_support::*;
use super::super::*;
use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn watchtower_migration_persists_false_and_renders_without_it() {
    let (app, dir) = tmp_app("migrate", true);
    // Even before migration, the stack render never re-adds it.
    let rendered = nyams_compose::render(&compose_config(&app).unwrap()).unwrap();
    assert!(!rendered.compose_yaml.contains("watchtower"), "{}", rendered.compose_yaml);
    assert!(!rendered.desired.services.contains(&"watchtower".to_string()));

    let (migrated, notes) = migrated_app(&app);
    assert!(!migrated.cfg.watchtower_enabled);
    assert!(notes.iter().any(|n| n.contains("WATCHTOWER_ENABLED=false")), "{notes:?}");
    assert!(
        notes.iter().any(|n| n.starts_with("info: Watchtower was enabled")),
        "{notes:?}"
    );
    assert!(!notes.iter().any(|n| n.starts_with("error:")), "{notes:?}");
    let env = fs::read_to_string(dir.join(".env")).unwrap();
    assert!(env.contains("WATCHTOWER_ENABLED=\"false\""), "{env}");
    let rendered = nyams_compose::render(&compose_config(&migrated).unwrap()).unwrap();
    assert!(!rendered.compose_yaml.contains("watchtower"));
    assert!(!rendered.compose_yaml.contains("docker.sock"));
    let (_, notes) = migrated_app(&migrated);
    assert!(notes.is_empty(), "{notes:?}");

    // Load-migrated in memory but .env still says true: start
    // persists the migration to disk anyway.
    let (app, dir) = tmp_app("disk-true", false);
    fs::write(dir.join(".env"), "WATCHTOWER_ENABLED=true\n").unwrap();
    let (migrated, notes) = migrated_app(&app);
    assert!(!migrated.cfg.watchtower_enabled);
    assert!(!notes.is_empty(), "disk migration must be noted");
    let env = fs::read_to_string(dir.join(".env")).unwrap();
    assert!(env.contains("WATCHTOWER_ENABLED=\"false\""), "{env}");
}

#[test]
fn orphan_removal_no_podman_is_silent() {
    let (app, _dir) = tmp_app("no-podman", false);
    assert!(remove_orphan_watchtower(&app).is_empty());
}

#[test]
fn orphan_removal_only_managed_watchtower() {
    let managed = r#"[{"Id":"wt123","Names":["/watchtower"],"State":"running",
            "Status":"Up","Labels":{"io.podman.compose.project":"nyams",
            "io.podman.compose.service":"watchtower"}}]"#;
    let (app, dir) = fake_podman_app("managed-wt", managed);
    let notes = remove_orphan_watchtower(&app);
    assert!(notes.iter().any(|n| n.starts_with("info: Removed the legacy Watchtower")), "{notes:?}");
    let log = fs::read_to_string(dir.join("rm.log")).unwrap();
    assert!(log.contains("rm --force -- wt123"), "{log}");

    // Foreign project label + unlabelled namesake: never touched.
    let foreign = r#"[
            {"Id":"f1","Names":["/watchtower"],"State":"running","Status":"Up",
             "Labels":{"io.podman.compose.project":"otherstack",
                       "io.podman.compose.service":"watchtower"}},
            {"Id":"f2","Names":["/watchtower2"],"State":"running","Status":"Up",
             "Labels":null}]"#;
    let (app, dir) = fake_podman_app("foreign-wt", foreign);
    assert!(remove_orphan_watchtower(&app).is_empty());
    assert!(!dir.join("rm.log").exists(), "foreign watchtower must not be removed");
}

#[test]
fn split_watchtower_request() {
    let (rest, requested) =
        split_watchtower(&["sonarr".into(), "watchtower".into()]);
    assert_eq!(rest, vec!["sonarr".to_string()]);
    assert!(requested);
    let (rest, requested) = split_watchtower(&[]);
    assert!(rest.is_empty() && !requested);
}

#[test]
fn migrate_recovery_refuses_when_podman_healthy_or_other_failure() {
    // Healthy podman: migrate would stop everything for nothing.
    let (app, dir) = fake_recovery_app("migrate-healthy", "retry-works");
    let err = podman_migrate_recovery(&app).unwrap_err();
    assert!(err.contains("NOT run"), "{err}");
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    assert!(!calls.contains("system migrate"), "{calls}");

    let (mut app, dir) = tmp_app("migrate-other", false);
    let script = dir.join("podman");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\necho \"$@\" >> \"{}/calls.log\"\necho 'Error: permission denied' >&2; exit 1\n",
            dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
    let err = podman_migrate_recovery(&app).unwrap_err();
    assert!(err.contains("NOT run"), "{err}");
    assert!(err.contains("permission denied"), "{err}");
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    assert!(!calls.contains("system migrate"), "{calls}");
}

#[test]
fn migrate_recovery_failure_names_manual_reboot_never_auto() {
    let (app, dir) = fake_pause_app("pause-migrate-fails", true);
    let err = podman_migrate_recovery(&app).unwrap_err();
    assert!(err.contains("`podman system migrate` failed"), "{err}");
    assert!(err.contains("reboot the machine yourself"), "{err}");
    let calls = fs::read_to_string(dir.join("calls.log")).unwrap();
    // Preflight ps + one migrate only: no reboot/compose (ps label
    // `io.podman.compose.project` is not a compose invocation).
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        vec![
            format!(
                "ps -a --filter label=io.podman.compose.project={} --format json",
                app.podman.project_name()
            )
            .as_str(),
            "system migrate",
        ],
        "{calls}"
    );
}
