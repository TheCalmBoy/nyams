use super::super::json::Json;
use super::super::test_support::PS_JSON;
use super::super::*;
use super::parse_percent_value;

#[test]
fn parses_ps_array() {
    let cs = parse_ps_json(PS_JSON).unwrap();
    assert_eq!(cs.len(), 3);
    assert_eq!(cs[0].name, "nyams-jellyfin");
    assert_eq!(cs[0].service.as_deref(), Some("jellyfin"));
    assert_eq!(cs[0].state, ContainerState::Running);
    assert_eq!(cs[0].port_displays(), vec!["8096->8096/tcp"]); // host_port 0 skipped
    assert_eq!(cs[1].service.as_deref(), Some("sonarr"));
    assert_eq!(cs[1].state, ContainerState::Exited);
    assert_eq!(cs[2].name, "orphan");
    assert_eq!(cs[2].service, None);
    assert_eq!(cs[2].state, ContainerState::Created); // derived from Status
    assert_eq!(cs[2].service_or_name(), "orphan");
}

#[test]
fn parses_ndjson_and_empty_and_garbage() {
    let nd = "{\"Names\":[\"a\"],\"State\":\"running\",\"Status\":\"Up\"}\nnot json\n{\"Names\":[\"b\"],\"State\":\"paused\",\"Status\":\"Up (Paused)\"}\n";
    let cs = parse_ps_json(nd).unwrap();
    assert_eq!(cs.len(), 2);
    assert_eq!(cs[1].state, ContainerState::Paused);
    assert!(parse_ps_json("").unwrap().is_empty());
    assert!(parse_ps_json("[]").unwrap().is_empty());
    assert!(parse_ps_json("Error: something broke").is_err());
    let one = parse_ps_json(r#"{"Names":["x"],"Labels":{"com.docker.compose.service":"aé\ud83d\ude00"}}"#).unwrap();
    assert_eq!(one[0].service.as_deref(), Some("aé😀"));
}

#[test]
fn parses_stats_variants() {
    let raw = r#"[{"Id":"abc","Name":"nyams-jellyfin","CPUPerc":"12.50%","MemUsage":"512MiB / 2GiB","MemPerc":"25.00%","NetIO":"1kB / 2kB","BlockIO":"0B / 0B","PIDs":42},
                      {"name":"/nyams-sonarr","cpu_percent":3.25,"mem_usage":"1.5GB / 4GB"}]"#;
    let st = parse_stats_json(raw).unwrap();
    assert_eq!(st[0].cpu_percent, Some(12.5));
    assert_eq!(st[0].mem_used_bytes, Some(512 * 1024 * 1024));
    assert_eq!(st[0].mem_limit_bytes, Some(2 * 1024 * 1024 * 1024));
    assert_eq!(st[0].pids, Some(42));
    assert_eq!(st[1].name, "nyams-sonarr");
    assert_eq!(st[1].cpu_percent, Some(3.25));
    assert_eq!(st[1].mem_used_bytes, Some(1_500_000_000));
}

#[test]
fn scalar_parsers() {
    assert_eq!(parse_percent(" 0.00% "), Some(0.0));
    assert_eq!(parse_percent("--"), None);
    assert_eq!(parse_percent("12"), None); // strict: needs %
    assert_eq!(parse_bytes("512B"), Some(512));
    assert_eq!(parse_bytes("10KiB"), Some(10240));
    assert_eq!(parse_bytes("10kB"), Some(10000));
    assert_eq!(parse_bytes("garbage"), None);
    assert_eq!(parse_used_bytes("3MiB / 1GiB"), Some(3 * 1024 * 1024));
    assert_eq!(parse_version("podman version 5.3.1\n"), Some("5.3.1".into()));
}

#[test]
fn empty_argv_and_nonfinite_and_scalar_json_rejected() {
    let pm = Podman::new("/nonexistent");
    assert!(pm.run(&[], None, TIMEOUT_PS).is_err());
    assert!(pm.run_unchecked(&[], None, TIMEOUT_PS).is_err());
    assert!(pm.run_inherit(&[], None).is_err());
    assert!(pm.run_streaming(&[], None, None, |_| {}).is_err());
    assert_eq!(parse_bytes("infGB"), None);
    assert_eq!(parse_bytes("1e999GB"), None);
    assert_eq!(parse_percent_value(Some(&Json::Num(f64::INFINITY))), None);
    assert_eq!(parse_percent_value(Some(&Json::Str("NaN".into()))), None);
    assert!(parse_ps_json("123").is_err());
    assert!(parse_ps_json("[1,2]").is_err());
    assert!(parse_ps_json("[]").unwrap().is_empty());
    assert!(!valid_service_name(&"a".repeat(256)));
    let pm2 = PortMapping { host_ip: None, host_port: Some(8096),
        container_port: None, protocol: None };
    assert_eq!(pm2.display(), None);
    let pm3 = PortMapping { host_ip: None, host_port: Some(8096),
        container_port: Some(8096), protocol: None };
    assert_eq!(pm3.display().as_deref(), Some("8096->8096"));
}

#[test]
fn merge_expected_with_reality() {
    let cs = parse_ps_json(PS_JSON).unwrap();
    let merged = merge_service_status(&["sonarr", "jellyfin", "radarr", "jellyfin"], &cs);
    assert_eq!(merged.len(), 3);
    assert_eq!(merged[0].service, "jellyfin");
    assert_eq!(merged[0].state, ContainerState::Running);
    assert_eq!(merged[1].state, ContainerState::NotCreated); // radarr
    assert_eq!(merged[2].state, ContainerState::Exited); // sonarr
}
