use super::super::*;

#[test]
fn pause_process_failure_classification_exact_fixture_and_variants() {
    // Exact 2026-12-23 dashboard error (exit 125).
    assert!(is_pause_process_failure(PAUSE_PROCESS_FIXTURE));
    assert!(is_pause_process_failure(&format!("Error: {PAUSE_PROCESS_FIXTURE}")));
    for variant in [
        "Error: fatal error, invalid internal status, unable to create a new pause process: cannot re-exec process to join the existing user namespace. Try running \"podman system migrate\" and if that doesn't work reboot to recover",
        "ERRO[0000] invalid internal status, try resetting the pause process with \"podman system migrate\"",
        "unable to create a new pause process: open /run/user/1000/libpod/tmp/pause.pid: no such file or directory",
    ] {
        assert!(is_pause_process_failure(variant), "{variant}");
    }
    // NOT this class: never offer migrate for these.
    for other in [
        "Error: no container with name or ID \"sonarr\" found: no such container",
        "Error: container is paused",
        "Error: pause process is running", // no corrupt-state marker
        "permission denied",
        "Error: short-name \"jellyfin\" did not resolve to an alias",
        "",
    ] {
        assert!(!is_pause_process_failure(other), "{other}");
    }
    for needle in [
        "podman system migrate",
        "ALL of your rootless containers",
        "does not restart them",
        "does not delete",
        "nyams start",
        "never runs migrate or reboots on its own",
    ] {
        assert!(PAUSE_PROCESS_RECOVERY.contains(needle), "{needle}");
    }
    let err = Error::Exit {
        argv: vec!["podman".into(), "ps".into()],
        code: Some(125),
        stdout: String::new(),
        stderr: PAUSE_PROCESS_FIXTURE.to_string(),
    };
    assert!(err.is_pause_process_failure());
}
