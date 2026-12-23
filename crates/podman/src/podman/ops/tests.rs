use std::time::Duration;

use super::super::test_support::client;
use super::super::*;

#[test]
fn subprocess_status_stats_and_managed_filter() {
    let (pm, _dir, _log) = client("status");
    assert_eq!(pm.version().unwrap(), "5.3.1");
    let cs = pm.list_containers().unwrap();
    assert_eq!(cs.len(), 2);
    // Fake returns all for any filter; label check must narrow it.
    let managed = pm.managed_containers("jellyfin").unwrap();
    assert_eq!(managed.len(), 1);
    assert_eq!(managed[0].name, "nyams-jellyfin");
    let st = pm.stats().unwrap();
    assert_eq!(st[0].mem_used_bytes, Some(10 * 1024 * 1024));
}

#[test]
fn subprocess_info_inspect_state_exec() {
    let (pm, _dir, log) = client("info");
    assert_eq!(pm.info_version().unwrap(), "5.3.1");
    assert!(pm.is_rootless().unwrap());
    assert!(pm.compose_version().unwrap().contains("1.5.0"));
    // Service label resolves to the managed container; inspect acts on ID.
    assert_eq!(pm.network_mode("sonarr").unwrap().as_deref(), Some("host"));
    assert!(pm.is_host_network("sonarr").unwrap());
    assert_eq!(pm.network_mode("ghost").unwrap(), None);
    assert_eq!(pm.network_mode("orphan").unwrap(), None);
    assert_eq!(pm.container_state("sonarr").unwrap(), Some(ContainerState::Exited));
    assert_eq!(pm.container_state("jellyfin").unwrap(), Some(ContainerState::Running));
    assert_eq!(pm.container_state("orphan").unwrap(), None);
    assert_eq!(pm.container_state("ghost").unwrap(), None);
    let out = pm.exec("sonarr", &["curl", "-s", "https://example.invalid"], Duration::from_secs(7)).unwrap();
    assert!(out.stdout.contains("exec def456 curl"), "{}", out.stdout);
    assert!(matches!(pm.exec("--all", &["id"], Duration::from_secs(1)).unwrap_err(), Error::InvalidNames(_)));
    assert!(matches!(pm.exec("sonarr", &[], Duration::from_secs(1)).unwrap_err(), Error::InvalidNames(_)));
    // Absent/foreign refused, never exec'd into.
    assert!(matches!(pm.exec("qbittorrent", &["id"], Duration::from_secs(1)).unwrap_err(), Error::Unmanaged { .. }));
    assert!(matches!(pm.exec("orphan", &["id"], Duration::from_secs(1)).unwrap_err(), Error::Unmanaged { .. }));
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains("inspect --format {{.HostConfig.NetworkMode}} -- def456"), "{log}");
    assert!(!log.contains("-- ghost"), "foreign/absent must not be inspected: {log}");
    assert!(!log.contains("name=^"), "regex name filter must be gone: {log}");
}

#[test]
fn direct_ops_refuse_foreign_containers() {
    let (pm, dir, log) = client("foreign");
    // Foreign stack squats on name+service "sonarr", unlabelled "lidarr"
    // exists, real managed is nyams-radarr. Fake returns all for any filter,
    // so only the client-side label check tells them apart.
    std::fs::write(
        dir.join("ps.json"),
        r#"[
              {"Id":"foreign1","Names":["/sonarr"],"State":"running","Status":"Up",
               "Labels":{"io.podman.compose.project":"otherstack","io.podman.compose.service":"sonarr"}},
              {"Id":"nolabel1","Names":["/lidarr"],"State":"running","Status":"Up","Labels":null},
              {"Id":"managed1","Names":["/nyams-radarr"],"State":"running","Status":"Up",
               "Labels":{"io.podman.compose.project":"nyams","io.podman.compose.service":"radarr"}}
            ]"#,
    )
    .unwrap();
    for err in [
        pm.pause("sonarr").unwrap_err(),
        pm.unpause("sonarr").unwrap_err(),
        pm.rm_force("sonarr").unwrap_err(),
        pm.pause("lidarr").unwrap_err(),
        pm.rm_force("ghost").unwrap_err(),
    ] {
        assert!(matches!(err, Error::Unmanaged { .. }), "{err:?}");
    }
    assert!(matches!(
        pm.exec("sonarr", &["id"], Duration::from_secs(1)).unwrap_err(),
        Error::Unmanaged { .. }
    ));
    assert_eq!(pm.network_mode("sonarr").unwrap(), None);
    assert_eq!(pm.container_state("sonarr").unwrap(), None);
    // By service and container name, both on the verified ID.
    assert!(pm.pause("radarr").unwrap().stdout.contains("pause -- managed1"));
    assert!(pm.unpause("nyams-radarr").unwrap().stdout.contains("unpause -- managed1"));
    assert!(pm.rm_force("radarr").unwrap().stdout.contains("rm --force -- managed1"));
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(!log.contains("foreign1"), "foreign container was acted on: {log}");
    assert!(!log.contains("nolabel1"), "unlabelled container was acted on: {log}");
    assert!(!log.contains("-- sonarr"), "foreign name was acted on: {log}");
}

#[test]
fn direct_ops_refuse_wrong_install_id() {
    let (pm, dir, log) = client("installid");
    // Same labels, another install's id: the second-install collision.
    let expected = install_id_for(&dir);
    std::fs::write(
        dir.join("ps.json"),
        format!(
            r#"[
                  {{"Id":"other1","Names":["/sonarr"],"State":"running","Status":"Up",
                   "Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"sonarr","nyams.install-id":"nyams-0000000000000000"}}}},
                  {{"Id":"ours1","Names":["/nyams-radarr"],"State":"running","Status":"Up",
                   "Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"radarr","nyams.install-id":"{expected}"}}}}
                ]"#
        ),
    )
    .unwrap();
    let pm = pm.with_install_id(expected);
    assert!(matches!(pm.pause("sonarr").unwrap_err(), Error::Unmanaged { .. }));
    assert!(matches!(pm.rm_force("sonarr").unwrap_err(), Error::Unmanaged { .. }));
    assert_eq!(pm.container_state("sonarr").unwrap(), None);
    assert_eq!(pm.list_containers().unwrap().len(), 1, "foreign install not listed");
    assert!(pm.pause("radarr").unwrap().stdout.contains("pause -- ours1"));
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(!log.contains("other1"), "other install acted on: {log}");
}

#[test]
fn system_migrate_argv_is_exactly_podman_system_migrate() {
    let (pm, _dir, log) = client("migrate");
    pm.system_migrate().unwrap();
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains("system migrate"), "{log}");
    assert!(!log.contains("--new-runtime"), "{log}");
    assert!(!log.contains("reboot"), "{log}");
}
