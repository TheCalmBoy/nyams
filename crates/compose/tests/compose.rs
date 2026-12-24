use nyams_compose::*;

fn minimal() -> Config {
    Config::default()
}

#[test]
fn minimal_invariants() {
    let r = render(&minimal()).unwrap();
    let y = &r.compose_yaml;
    assert!(y.contains("networks:"));
    assert!(y.contains("name: nyams"));
    assert!(!y.contains("network_mode: host"), "no host-net anywhere");
    assert!(!y.contains("/external-downloads"));
    assert!(!y.contains("/mnt/media"));
    assert!(y.contains("\"127.0.0.1:8096:8096\""));
    assert!(y.contains("\"127.0.0.1:8989:8989\""));
    // qBit peer port tcp+udp (Python missing)
    assert!(y.contains("6881:6881"));
    assert!(y.contains("6881:6881/udp"));
    assert!(y.matches("${MEDIA_DIRECTORY}:/data").count() >= 5);
    assert!(y.ends_with('\n') && !y.contains('\t'));
    assert_eq!(r.desired.tv_root, "/data/media/tv");
    assert_eq!(r.desired.categories["tv"], "/data/torrents/tv");
    // No API key is injected into any container's environment —
    // provisioning seeds config files, reconcile wires over the API.
    assert!(!y.contains("API_KEY"), "API key env leaked into compose:\n{y}");
}

#[test]
fn determinism_byte_identical() {
    let a = render(&minimal()).unwrap().compose_yaml;
    let b = render(&minimal()).unwrap().compose_yaml;
    assert_eq!(a, b);
    let mk = |name: &str, port: u16| CustomService {
        name: name.into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![PortSpec {
            host_ip: Some("127.0.0.1".into()),
            host: port,
            container: 80,
            udp: false,
        }],
        ..Default::default()
    };
    let mut c1 = minimal();
    c1.custom_services = vec![mk("aaa", 18001), mk("bbb", 18002)];
    let mut c2 = minimal();
    c2.custom_services = vec![mk("bbb", 18002), mk("aaa", 18001)];
    assert_eq!(
        render(&c1).unwrap().compose_yaml,
        render(&c2).unwrap().compose_yaml
    );
}

#[test]
fn seerr_bridge_loopback_not_host() {
    let mut c = minimal();
    c.seerr = true;
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("\"127.0.0.1:5055:5055\""));
    assert!(!y.contains("network_mode"));
}

#[test]
fn lan_optin_only_named_service() {
    let mut c = minimal();
    c.seerr = true;
    c.lan_services.insert("jellyfin".into());
    let r = render(&c).unwrap();
    assert!(r.compose_yaml.contains("\"0.0.0.0:8096:8096\""));
    assert!(r.compose_yaml.contains("\"127.0.0.1:5055:5055\""));
    assert_eq!(r.desired.lan_exposed, vec!["jellyfin"]);
    c.lan_services.insert("nope".into());
    assert!(render(&c).unwrap_err().0.contains("nope"));
}

#[test]
fn custom_service_loopback_bypass_rejected() {
    for host_ip in [None, Some("0.0.0.0".to_string())] {
        let mut c = minimal();
        c.custom_services = vec![CustomService {
            name: "mine".into(),
            image: "docker.io/library/nginx:latest".into(),
            ports: vec![PortSpec {
                host_ip,
                host: 18080,
                container: 80,
                udp: false,
            }],
            ..Default::default()
        }];
        let e = render(&c).unwrap_err();
        assert!(e.0.contains("mine") && e.0.contains("18080"), "{e}");
    }
}

#[test]
fn port_collisions_named() {
    let mut c = minimal();
    c.custom_services = vec![CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![PortSpec {
            host_ip: Some("127.0.0.1".into()),
            host: 8989, // sonarr
            container: 80,
            udp: false,
        }],
        ..Default::default()
    }];
    assert!(render(&c).unwrap_err().0.contains("8989"));
    c.custom_services[0].ports[0].host = 8765; // dashboard
    let e = render(&c).unwrap_err();
    assert!(e.0.contains("8765") && e.0.contains("dashboard"), "{e}");
}

#[test]
fn container_name_injection_rejected() {
    let mut c = minimal();
    c.custom_services = vec![CustomService {
        name: "--all".into(),
        image: "docker.io/library/nginx:latest".into(),
        ..Default::default()
    }];
    assert!(render(&c).is_err());
}

#[test]
fn vpn_moves_ports_to_gluetun_health_gated() {
    let mut c = minimal();
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    c.use_prowlarr_vpn = true;
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("network_mode: service:gluetun"));
    assert!(y.contains("condition: service_healthy"));
    assert!(y.contains("NET_ADMIN"));
    assert!(!y.contains("pasta"), "no pasta hack");
    assert!(!y.contains("169.254.1.2"), "no stale extra_hosts");
    c.vpn_has_credentials = false;
    assert!(render(&c).unwrap_err().0.contains("USE_VPN"));
}

#[test]
fn external_modes_prune_and_warn() {
    let mut c = minimal();
    c.qbittorrent = Mode::External;
    c.prowlarr = Mode::External;
    c.external_qbit_save_path = Some("/elsewhere/downloads".into());
    let r = render(&c).unwrap();
    assert!(!r.desired.services.contains(&"qbittorrent".to_string()));
    assert!(!r.desired.services.contains(&"prowlarr".to_string()));
    // flaresolverr NOT silently deleted (Python bug)
    assert!(r.desired.services.contains(&"flaresolverr".to_string()));
    assert!(r.warnings.iter().any(|w| w.contains("hardlink")));
    assert!(!r.compose_yaml.contains("/external-downloads"));
    c.external_qbit_save_path = Some("/srv/media/downloads/torrents".into());
    assert!(render(&c).unwrap().warnings.is_empty());
}

#[test]
fn custom_layout_paths_derived() {
    let mut c = minimal();
    c.layout = Layout::Custom {
        tv: "Series".into(),
        movies: "Movies".into(),
        music: "Music".into(),
        downloads: "downloads/torrents".into(),
    };
    let r = render(&c).unwrap();
    assert_eq!(r.desired.tv_root, "/data/Series");
    assert_eq!(r.desired.categories["movies"], "/data/downloads/torrents/movies");
    c.layout = Layout::Custom {
        tv: "../escape".into(),
        movies: "Movies".into(),
        music: "Music".into(),
        downloads: "dl".into(),
    };
    assert!(render(&c).unwrap_err().0.contains("layout.tv"));
}

#[test]
fn image_overrides() {
    let mut c = minimal();
    c.image_overrides =
        "sonarr=lscr.io/linuxserver/sonarr@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .into();
    assert!(render(&c).unwrap().compose_yaml.contains("@sha256:aaaa"));
    c.image_overrides = "typo=lscr.io/linuxserver/sonarr:latest".into();
    assert!(render(&c).unwrap_err().0.contains("typo"));
    c.image_overrides = "sabnzbd=lscr.io/linuxserver/sabnzbd:latest".into(); // known, disabled
    let r = render(&c).unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("sabnzbd")));
    c.image_overrides = "sonarr=Bad Image".into();
    assert!(render(&c).is_err());
}

#[test]
fn silo_data_mount_and_media_xor() {
    let mut c = minimal();
    c.media_service = MediaService::Silo;
    let r = render(&c).unwrap();
    assert!(r.desired.services.contains(&"silo".to_string()));
    assert!(!r.desired.services.contains(&"jellyfin".to_string()));
    assert!(!r.compose_yaml.contains("/mnt/media"));
}

#[test]
fn rootless_ids_all_or_none() {
    let y = render(&minimal()).unwrap().compose_yaml;
    assert!(y.contains("PUID: \"0\"") || y.contains("PUID: 0") || y.contains("PUID: \"0\""));
    assert!(!y.contains("PUID: \"1000\""));
    let mut c = minimal();
    c.rootless = false;
    assert!(render(&c).unwrap().compose_yaml.contains("1000"));
    c.puid = 0;
    assert!(render(&c).unwrap_err().0.contains("PUID"));
}

#[test]
fn watchtower_labels_scoped() {
    let mut c = minimal();
    c.watchtower = true;
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("com.centurylinklabs.watchtower.enable"));
    assert!(y.contains("nyams.install-id"));
    // Gluetun must not carry the watchtower label.
    let gluetun = y.split("gluetun:").nth(1).unwrap();
    let gluetun_block = gluetun.split("\n  jellyfin:").next().unwrap();
    assert!(!gluetun_block.contains("watchtower.enable"), "{gluetun_block}");
}

#[test]
fn recyclarr_unpackerr_no_dead_ports() {
    let mut c = minimal();
    c.recyclarr = true;
    c.unpackerr = true;
    let y = render(&c).unwrap().compose_yaml;
    assert!(!y.contains("7982"));
    assert!(!y.contains("5656:5656"));
}

#[test]
fn dashboard_admin_password_never_in_container_env() {
    // H2: no service may receive NYAMS_ADMIN_PASSWORD in compose env
    // (several used to carry it).
    let mut c = minimal();
    c.sabnzbd = Mode::Local;
    c.seerr = true;
    c.unpackerr = true;
    c.recyclarr = true;
    c.watchtower = true;
    let y = render(&c).unwrap().compose_yaml;
    assert!(!y.contains("NYAMS_ADMIN_PASSWORD"), "{y}");
    // qBit WebUI stays on 8081 (8080 is SABnzbd).
    assert!(y.contains("WEBUI_PORT: \"8081\""), "{y}");
    assert!(y.contains("\"127.0.0.1:8081:8081\""), "{y}");
    for (key, value) in [
        ("NYAMS_ADMIN_PASSWORD", "literal"),
        ("LEAK", "${NYAMS_ADMIN_PASSWORD:-}"),
        ("LEAK", "$NYAMS_ADMIN_PASSWORD"),
    ] {
        let mut c = minimal();
        let mut svc = CustomService {
            name: "mine".into(),
            image: "docker.io/library/nginx:latest".into(),
            ..Default::default()
        };
        svc.environment.insert(key.into(), value.into());
        c.custom_services = vec![svc];
        let e = render(&c).unwrap_err();
        assert!(e.0.contains("NYAMS_ADMIN_PASSWORD"), "{e}");
    }
}

// Golden checks: parse YAML by service block, pin invariants the
// live install broke (LAN binds, host-net Seerr, VPN tenants
// publishing directly, divergent /data, SIGKILLed databases).

fn service_block<'a>(yaml: &'a str, name: &str) -> &'a str {
    let header = format!("\n  {name}:\n");
    let start = yaml
        .find(&header)
        .unwrap_or_else(|| panic!("service {name} missing from compose:\n{yaml}"))
        + header.len();
    let rest = &yaml[start..];
    let mut end = rest.len();
    let mut offset = 0;
    for line in rest.lines() {
        if !line.is_empty() && !line.starts_with("    ") && !line.starts_with("      ") {
            end = offset;
            break;
        }
        offset += line.len() + 1;
    }
    &rest[..end]
}

fn all_on() -> Config {
    let mut c = minimal();
    c.lidarr = Mode::Local;
    c.bazarr = Mode::Local;
    c.sabnzbd = Mode::Local;
    c.seerr = true;
    c.unpackerr = true;
    c.recyclarr = true;
    c
}

#[test]
fn stop_grace_period_30s_every_service() {
    let mut c = all_on();
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    c.custom_services = vec![CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![PortSpec {
            host_ip: Some("127.0.0.1".into()),
            host: 18080,
            container: 80,
            udp: false,
        }],
        ..Default::default()
    }];
    let r = render(&c).unwrap();
    assert_eq!(
        r.compose_yaml.matches("stop_grace_period: 30s").count(),
        r.desired.services.len(),
        "every service gets the grace period:\n{}",
        r.compose_yaml
    );
    // The ones that flush databases on SIGTERM, named explicitly.
    for svc in ["jellyfin", "sonarr", "radarr", "lidarr", "prowlarr"] {
        assert!(
            service_block(&r.compose_yaml, svc).contains("stop_grace_period: 30s"),
            "{svc} block:\n{}",
            service_block(&r.compose_yaml, svc)
        );
    }
}

#[test]
fn all_published_ports_loopback_except_qbit_peer_port() {
    let mut c = all_on();
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    c.use_prowlarr_vpn = true;
    let y = render(&c).unwrap().compose_yaml;
    let mut published = 0;
    for line in y.lines() {
        let line = line.trim();
        if let Some(spec) = line.strip_prefix("- \"").and_then(|s| s.strip_suffix('"')) {
            if spec.contains(':') && spec.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                published += 1;
                assert!(
                    spec.starts_with("127.0.0.1:")
                        || spec == "0.0.0.0:6881:6881"
                        || spec == "0.0.0.0:6881:6881/udp",
                    "non-loopback publish {spec:?} in:\n{y}"
                );
            }
        }
    }
    assert!(published >= 10, "expected the full port set, got {published}:\n{y}");
    assert!(!y.contains("network_mode: host"), "no host-net anywhere:\n{y}");
}

#[test]
fn seerr_block_bridge_loopback_no_data_mount() {
    let y = render(&all_on()).unwrap().compose_yaml;
    let seerr = service_block(&y, "seerr");
    assert!(seerr.contains("\"127.0.0.1:5055:5055\""), "{seerr}");
    assert!(seerr.contains("- nyams"), "bridge network:\n{seerr}");
    assert!(!seerr.contains("network_mode"), "{seerr}");
    assert!(!seerr.contains("/data"), "Seerr gets no media mount:\n{seerr}");
}

#[test]
fn vpn_tenants_health_gated_ports_on_gluetun() {
    let mut c = all_on();
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    c.use_prowlarr_vpn = true;
    let y = render(&c).unwrap().compose_yaml;
    for tenant in ["qbittorrent", "prowlarr"] {
        let block = service_block(&y, tenant);
        assert!(block.contains("network_mode: service:gluetun"), "{tenant}:\n{block}");
        assert!(block.contains("depends_on:"), "{tenant}:\n{block}");
        assert!(block.contains("gluetun:"), "{tenant}:\n{block}");
        assert!(
            block.contains("condition: service_healthy"),
            "{tenant} must wait for gluetun health:\n{block}"
        );
        assert!(
            !block.contains("\n    ports:"),
            "{tenant} publishes nothing itself; gluetun does:\n{block}"
        );
    }
    let gluetun = service_block(&y, "gluetun");
    assert!(gluetun.contains("healthcheck:"), "{gluetun}");
    assert!(gluetun.contains("NET_ADMIN"), "{gluetun}");
    for spec in [
        "\"127.0.0.1:8081:8081\"",
        "\"127.0.0.1:9696:9696\"",
        "\"0.0.0.0:6881:6881\"",
        "\"0.0.0.0:6881:6881/udp\"",
    ] {
        assert!(gluetun.contains(spec), "gluetun missing {spec}:\n{gluetun}");
    }
    assert!(service_block(&y, "sonarr").contains("- nyams"));
}

#[test]
fn identical_data_mount_media_services_only() {
    let y = render(&all_on()).unwrap().compose_yaml;
    // Layout invariant: MEDIA_DIRECTORY:/data, identical everywhere it
    // appears (hardlinks/imports depend on the same path in every
    // container), exactly once per media service.
    let media = [
        "jellyfin", "sonarr", "radarr", "lidarr", "bazarr", "qbittorrent", "sabnzbd",
        "unpackerr",
    ];
    for svc in media {
        assert_eq!(
            service_block(&y, svc).matches("${MEDIA_DIRECTORY}:/data").count(),
            1,
            "{svc} must mount MEDIA_DIRECTORY:/data exactly once:\n{}",
            service_block(&y, svc)
        );
    }
    for svc in ["prowlarr", "seerr", "flaresolverr", "recyclarr"] {
        assert!(
            !service_block(&y, svc).contains("/data"),
            "{svc} gets no media mount:\n{}",
            service_block(&y, svc)
        );
    }
    assert_eq!(y.matches("${MEDIA_DIRECTORY}:/data").count(), media.len());
    assert!(!y.contains("/mnt/media") && !y.contains("/external-downloads"));
    for (service, name) in [
        (MediaService::Silo, "silo"),
        (MediaService::Plex, "plex"),
        (MediaService::Emby, "emby"),
        (MediaService::Ferrofin, "ferrofin"),
    ] {
        let mut c = minimal();
        c.media_service = service;
        let y = render(&c).unwrap().compose_yaml;
        assert_eq!(
            service_block(&y, name).matches("${MEDIA_DIRECTORY}:/data").count(),
            1,
            "{name}:\n{}",
            service_block(&y, name)
        );
    }
}

#[test]
fn custom_service_ipv6_loopback_bracketed() {
    let mut c = minimal();
    c.custom_services = vec![CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![PortSpec {
            host_ip: Some("::1".into()),
            host: 18080,
            container: 80,
            udp: false,
        }],
        ..Default::default()
    }];
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("\"[::1]:18080:80\""), "{y}");
}

#[test]
fn watchtower_absent_after_migration_render() {
    // Migration renders with watchtower=false (stack/save force it):
    // no service, no label, no socket mount anywhere in the file.
    let mut c = all_on();
    c.watchtower = false;
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    let r = render(&c).unwrap();
    assert!(!r.compose_yaml.contains("watchtower"), "{}", r.compose_yaml);
    assert!(!r.compose_yaml.contains("docker.sock"), "{}", r.compose_yaml);
    assert!(!r.desired.services.contains(&"watchtower".to_string()));
}

#[test]
fn vpn_gluetun_carries_tenant_dns_aliases() {
    let mut c = minimal();
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    c.use_prowlarr_vpn = true;
    c.sabnzbd = Mode::Local;
    c.use_sabnzbd_vpn = true;
    let y = render(&c).unwrap().compose_yaml;
    // Tenants share gluetun's netns; gluetun registers their names as
    // bridge aliases so sonarr -> qbittorrent:8081 / prowlarr:9696
    // and Arr -> sabnzbd:8080 keep resolving under VPN.
    let gluetun = service_block(&y, "gluetun");
    assert!(gluetun.contains("aliases:"), "{gluetun}");
    for alias in ["qbittorrent", "prowlarr", "sabnzbd"] {
        assert!(gluetun.contains(&format!("- {alias}")), "{alias} alias:\n{gluetun}");
    }
    for tenant in ["qbittorrent", "prowlarr", "sabnzbd"] {
        assert!(
            service_block(&y, tenant).contains("network_mode: service:gluetun"),
            "{tenant} must be a gluetun tenant:\n{y}"
        );
    }
    assert!(gluetun.contains("\"127.0.0.1:8080:8080\""), "{gluetun}");
    // USE_SABNZBD_VPN without USE_VPN is an error, like prowlarr's.
    c.use_vpn = false;
    c.use_prowlarr_vpn = false;
    assert!(render(&c).unwrap_err().0.contains("USE_SABNZBD_VPN"));
}

#[test]
fn custom_service_dangerous_volumes_and_secret_env_rejected() {
    let base = |volumes: Vec<&str>, env: Vec<(&str, &str)>| {
        let mut c = minimal();
        let mut svc = CustomService {
            name: "mine".into(),
            image: "docker.io/library/nginx:latest".into(),
            volumes: volumes.iter().map(|v| v.to_string()).collect(),
            ..Default::default()
        };
        for (k, v) in env {
            svc.environment.insert(k.into(), v.into());
        }
        c.custom_services = vec![svc];
        c
    };
    for volume in [
        "/:/host",
        "/etc:/host-etc",
        "/run/user/1000/podman/podman.sock:/run/podman.sock",
        "${INSTALL_DIRECTORY}/.env:/config/.env",
        "${INSTALL_DIRECTORY}:/install",
        "/home/test/.config/nyams/.env:/config/.env",
        "/home/test:/home",
        "${MEDIA_DIRECTORY}/../escape:/config",
        "${NYAMS_ADMIN_PASSWORD}:/config",
        "relative/path:/config",
        // S1-6: install-tree secret areas, every spelling.
        "${INSTALL_DIRECTORY}/config:/loot:ro",
        "${INSTALL_DIRECTORY}/config/sonarr:/loot:ro",
        "${INSTALL_DIRECTORY}/data:/loot:ro",
        "${INSTALL_DIRECTORY}/data/sonarr:/loot:ro",
        "${INSTALL_DIRECTORY}/backups:/loot:ro",
        "${INSTALL_DIRECTORY}/backups/nyams-backup.tar.gz:/loot:ro",
        "${INSTALL_DIRECTORY}/tmp_backup:/loot:ro",
        "${INSTALL_DIRECTORY}/.env.pre-rust:/loot:ro",
        "${INSTALL_DIRECTORY}/.env.bak:/loot:ro",
        "${INSTALL_DIRECTORY}/jobs.json:/loot:ro",
        "${INSTALL_DIRECTORY}/qbit-state.json:/loot:ro",
        "${INSTALL_DIRECTORY}/dashboard.log.1:/loot:ro",
        "${INSTALL_DIRECTORY}/podman-compose.yml:/loot:ro",
        "${INSTALL_DIRECTORY}/custom-services.yml:/loot:ro",
        "${INSTALL_DIRECTORY}/./config:/loot:ro",
        "${INSTALL_DIRECTORY}//config/sonarr:/loot:ro",
        "${INSTALL_DIRECTORY}/config/./sonarr:/loot:ro",
        "$INSTALL_DIRECTORY/config:/loot:ro",
        "/home/test/.config/nyams/config:/loot:ro",
        "/home/test/.config/nyams/config/sonarr:/loot:ro",
        "/home/test/.config/nyams/backups:/loot:ro",
        "/home/test/.config/nyams/.env.pre-rust:/loot:ro",
        "/home/test/.config/nyams/./config:/loot:ro",
        "/home/test/.config/nyams:/loot:ro",
        // Secret interpolation outside the source root (compose
        // interpolates the whole string, target included).
        "${MEDIA_DIRECTORY}/mine:/${SONARR_API_KEY}",
        "${MEDIA_DIRECTORY}/${SONARR_API_KEY}:/loot",
        "mine-data:/${SONARR_API_KEY}",
    ] {
        let e = render(&base(vec![volume], vec![])).unwrap_err();
        assert!(e.0.contains("mine"), "{volume}: {e}");
    }
    // Secret interpolation in environment, any nyams key.
    for (key, value) in [
        ("LEAK", "${SONARR_API_KEY}"),
        ("LEAK", "$QBITTORRENT_PASSWORD"),
        ("LEAK", "${VPN_PASSWORD:-}"),
        ("SONARR_API_KEY", "literal"),
    ] {
        let e = render(&base(vec![], vec![(key, value)])).unwrap_err();
        assert!(e.0.contains("mine"), "{key}={value}: {e}");
    }
    // Allowed: own config/<name>/data/<name> + non-secret subdirs;
    // denylist is others' config/data, backups, .env*, state files.
    let ok = base(
        vec![
            "mine-data:/data",
            "${MEDIA_DIRECTORY}:/media:ro",
            "${MEDIA_DIRECTORY}/mine:/media",
            "${INSTALL_DIRECTORY}/config/mine:/config",
            "${INSTALL_DIRECTORY}/config/mine/sub:/config-sub",
            "${INSTALL_DIRECTORY}/data/mine:/data-mine",
            "${INSTALL_DIRECTORY}/mine:/install-mine",
            "/srv/media/mine:/media-literal",
            "/home/test/.config/nyams/config/mine:/config-literal",
        ],
        vec![("TZ", "${TZ}"), ("PUID", "${PUID}")],
    );
    assert!(render(&ok).is_ok(), "{:?}", render(&ok).err());
    // Impersonation: custom service named like a disabled built-in
    // must not claim that built-in's config as its own.
    let mut c = minimal();
    c.sonarr = Mode::Disabled;
    c.custom_services = vec![CustomService {
        name: "sonarr".into(),
        image: "docker.io/library/nginx:latest".into(),
        volumes: vec!["${INSTALL_DIRECTORY}/config/sonarr:/config".into()],
        ..Default::default()
    }];
    assert!(render(&c).is_err(), "builtin config impersonation must reject");
}

#[test]
fn custom_service_volume_symlink_escapes_rejected() {
    // S1-6 on-disk: symlinked subdirs can escape the lexical
    // allowlist; render canonicalizes existing sources (incl.
    // dangling targets / not-yet-created tails).
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!(
        "nyams-compose-vol-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let install = root.join("nyams");
    let media = root.join("media");
    let outside = root.join("outside");
    for d in [
        install.join("config/sonarr"),
        install.join("data/mine"),
        install.join("backups"),
        media.join("mine"),
        media.join("other"),
        outside.clone(),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    // Escapes: install subdir -> outside, media subdir -> outside,
    // own config -> backups (relative), media subdir -> other
    // service's config, own-name -> install root itself, dangling
    // link -> outside tail that does not exist yet.
    symlink(&outside, install.join("mine")).unwrap();
    symlink(&outside, media.join("link")).unwrap();
    symlink("../backups", install.join("config/mine")).unwrap();
    symlink(install.join("config/sonarr"), media.join("secret")).unwrap();
    symlink(".", install.join("self")).unwrap();
    symlink(outside.join("not-created"), install.join("dangle")).unwrap();
    // Legit in-tree links: media/mine-alias -> media/other,
    // install/data-alias -> data/mine (own data via another name).
    symlink(media.join("other"), media.join("mine-alias")).unwrap();
    symlink("data/mine", install.join("data-alias")).unwrap();

    let cfg_with = |volume: String| {
        let mut c = minimal();
        c.install_directory = install.to_string_lossy().into_owned();
        c.media_directory = media.to_string_lossy().into_owned();
        c.custom_services = vec![CustomService {
            name: "mine".into(),
            image: "docker.io/library/nginx:latest".into(),
            volumes: vec![volume],
            ..Default::default()
        }];
        c
    };
    for volume in [
        "${INSTALL_DIRECTORY}/mine:/config".to_string(),
        "${INSTALL_DIRECTORY}/mine/sub:/config".to_string(),
        "${MEDIA_DIRECTORY}/link:/media".to_string(),
        "${INSTALL_DIRECTORY}/config/mine:/config".to_string(),
        "${MEDIA_DIRECTORY}/secret:/media".to_string(),
        "${INSTALL_DIRECTORY}/self:/config".to_string(),
        "${INSTALL_DIRECTORY}/dangle:/config".to_string(),
        "${INSTALL_DIRECTORY}/dangle/sub:/config".to_string(),
        format!("{}/link:/media", media.display()),
        format!("{}/config/mine:/config", install.display()),
    ] {
        let e = render(&cfg_with(volume.clone())).unwrap_err();
        assert!(e.0.contains("mine"), "{volume}: {e}");
    }
    for volume in [
        "${MEDIA_DIRECTORY}/mine:/media:ro".to_string(),
        "${MEDIA_DIRECTORY}/mine-alias:/media:ro".to_string(),
        "${MEDIA_DIRECTORY}/not-created-yet:/media".to_string(),
        "${INSTALL_DIRECTORY}/data/mine:/data".to_string(),
        "${INSTALL_DIRECTORY}/data/mine/sub:/data".to_string(),
        "${INSTALL_DIRECTORY}/data-alias:/data".to_string(),
        "${INSTALL_DIRECTORY}/brand-new:/config".to_string(),
    ] {
        assert!(
            render(&cfg_with(volume.clone())).is_ok(),
            "must allow {volume}: {:?}",
            render(&cfg_with(volume.clone())).err()
        );
    }
    // Media root above the install: mounting it (or the install's
    // parent through it) exposes the whole install tree.
    let mut c = cfg_with("${MEDIA_DIRECTORY}:/loot:ro".to_string());
    c.media_directory = root.to_string_lossy().into_owned();
    assert!(render(&c).is_err(), "media ancestor of install must reject");
    // Media above install exposes install/.env via built-ins' /data
    // mount; validate_config rejects the overlap.
    let mut c = cfg_with("${MEDIA_DIRECTORY}/media/mine:/media:ro".to_string());
    c.media_directory = root.to_string_lossy().into_owned();
    let e = render(&c).unwrap_err();
    assert!(e.0.contains(".env"), "media ancestor of install must reject: {e}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn suffixed_project_prefixes_containers_and_network() {
    // Default project: bare container names, network `nyams`
    // (existing installs see no change).
    let y = render(&minimal()).unwrap().compose_yaml;
    assert!(y.contains("container_name: sonarr"), "{y}");
    assert!(y.contains("name: nyams\n"), "{y}");
    // Non-default install: prefixed containers + renamed network so
    // two installs cannot collide.
    let mut c = minimal();
    c.project_name = "nyams-deadbeef".into();
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("container_name: nyams-deadbeef-sonarr"), "{y}");
    assert!(y.contains("name: nyams-deadbeef"), "{y}");
    assert!(!y.contains("container_name: sonarr\n"), "{y}");
    c.project_name = "Nyams Bad".into();
    assert!(render(&c).is_err());
}

#[test]
fn ferrofin_latest_image_config_state_lan_and_bash_healthcheck() {
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    c.lan_services.insert("ferrofin".into());
    let y = render(&c).unwrap().compose_yaml;
    let block = service_block(&y, "ferrofin");
    // Floating :latest like Jellyfin (pin rejected by the user);
    // one-way migrations are handled by `nyams update` backing up
    // the DB subset first, not by pinning here.
    assert_eq!(FERROFIN_IMAGE, "ghcr.io/mangoleaf/ferrofin:latest");
    assert!(block.contains("ghcr.io/mangoleaf/ferrofin:latest"), "{block}");
    assert!(!block.contains("ferrofin:v1.6.1"), "{block}");
    assert!(block.contains("${INSTALL_DIRECTORY}/config/ferrofin:/config"), "{block}");
    assert!(block.contains("${MEDIA_DIRECTORY}:/data"), "{block}");
    assert!(block.contains("\"0.0.0.0:8096:8096\""), "{block}");
    assert!(block.contains("FERROFIN_DATA_DIR"), "{block}");
    assert!(block.contains("${FERROFIN_ADMIN_PASSWORD}"), "{block}");
    // No curl in image: bash /dev/tcp probe, not curl.
    assert!(block.contains("/dev/tcp/127.0.0.1/8096"), "{block}");
    assert!(block.contains("bash"), "healthcheck must invoke bash explicitly (sh may be dash): {block}");
    assert!(!block.contains("CMD-SHELL"), "CMD-SHELL would run dash, which has no /dev/tcp: {block}");
    assert!(block.contains("/health/ready"), "{block}");
    assert!(!block.contains("curl"), "{block}");
    for other in ["jellyfin", "emby", "plex", "silo"] {
        assert!(!y.contains(&format!("\n  {other}:\n")), "XOR violated: {other}\n{y}");
    }
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    let y = render(&c).unwrap().compose_yaml;
    assert!(service_block(&y, "ferrofin").contains("\"127.0.0.1:8096:8096\""));
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    c.image_overrides = "ferrofin=ghcr.io/mangoleaf/ferrofin:v1.6.0".into();
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("ferrofin:v1.6.0"), "{y}");
}

#[test]
fn vaapi_passthrough_jellyfin_ferrofin_parity_gated() {
    // Default (caller resolved MEDIA_VAAPI auto/off, or /dev/dri
    // absent): no device, no groups — compose stays startable on a
    // host without an iGPU render node.
    for media in [MediaService::Jellyfin, MediaService::Ferrofin] {
        let mut c = minimal();
        c.media_service = media;
        assert!(!c.vaapi_passthrough);
        let y = render(&c).unwrap().compose_yaml;
        assert!(!y.contains("/dev/dri"), "VAAPI off must not emit /dev/dri:\n{y}");
        assert!(!y.contains("group_add"), "VAAPI off must not emit group_add:\n{y}");
    }
    // On: identical wiring for both media servers (parity), and
    // only the media server gets the GPU — Arr etc. never do.
    for (media, name) in [
        (MediaService::Jellyfin, "jellyfin"),
        (MediaService::Ferrofin, "ferrofin"),
    ] {
        let mut c = minimal();
        c.media_service = media;
        c.vaapi_passthrough = true;
        let y = render(&c).unwrap().compose_yaml;
        let block = service_block(&y, name);
        assert!(block.contains("devices:"), "{name} VAAPI devices: {block}");
        assert!(block.contains("- /dev/dri:/dev/dri"), "{name} VAAPI device: {block}");
        assert!(block.contains("group_add:"), "{name} VAAPI group_add: {block}");
        assert!(block.contains("- render"), "{name} VAAPI render group: {block}");
        assert!(block.contains("- video"), "{name} VAAPI video group: {block}");
        let sonarr = service_block(&y, "sonarr");
        assert!(!sonarr.contains("/dev/dri"), "sonarr must not get the GPU: {sonarr}");
        assert_eq!(y.matches("/dev/dri:/dev/dri").count(), 1, "exactly one GPU consumer:\n{y}");
    }
    // Caller-resolved numeric host GIDs are emitted verbatim (a
    // group name missing from a slim image would fail creation).
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    c.vaapi_passthrough = true;
    c.vaapi_group_add = vec!["109".into(), "44".into()];
    let y = render(&c).unwrap().compose_yaml;
    let block = service_block(&y, "ferrofin");
    assert!(block.contains("- \"109\""), "numeric render gid: {block}");
    assert!(block.contains("- \"44\""), "numeric video gid: {block}");
    // Concurrent Jellyfin+Ferrofin (catalog): BOTH get the GPU with
    // the same GIDs; Emby/Plex/Silo alongside them do not.
    let mut c = minimal();
    c.media_services = Some(vec![
        MediaService::Jellyfin,
        MediaService::Ferrofin,
        MediaService::Emby,
        MediaService::Plex,
        MediaService::Silo,
    ]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.vaapi_passthrough = true;
    c.vaapi_group_add = vec!["109".into(), "44".into()];
    let y = render(&c).unwrap().compose_yaml;
    for name in ["jellyfin", "ferrofin"] {
        let block = service_block(&y, name);
        assert!(block.contains("- /dev/dri:/dev/dri"), "{name} concurrent VAAPI: {block}");
        assert!(block.contains("- \"109\"") && block.contains("- \"44\""), "{name} concurrent GIDs: {block}");
    }
    for name in ["emby", "plex", "silo", "sonarr"] {
        let block = service_block(&y, name);
        assert!(!block.contains("/dev/dri"), "{name} must not get VAAPI: {block}");
        assert!(!block.contains("group_add"), "{name} must not get group_add: {block}");
    }
    assert_eq!(y.matches("/dev/dri:/dev/dri").count(), 2, "jellyfin+ferrofin only:\n{y}");
}

#[test]
fn ferrofin_image_override_pin_warns_downgrade_one_way() {
    // Pinning/downgrading Ferrofin via override: loud one-way
    // migration warning (render warnings reach start/update output).
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    c.image_overrides = "ferrofin=ghcr.io/mangoleaf/ferrofin:v1.6.0".into();
    let r = render(&c).unwrap();
    assert!(
        r.warnings.iter().any(|w| w.contains("ferrofin")
            && w.contains("downgrade")
            && w.contains("one-way")),
        "pin must warn downgrade/one-way: {:?}",
        r.warnings
    );
    // Digest pin warns too (cannot be ordered against :latest).
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    c.image_overrides = format!(
        "ferrofin=ghcr.io/mangoleaf/ferrofin@sha256:{}",
        "a".repeat(64)
    );
    let r = render(&c).unwrap();
    assert!(
        r.warnings.iter().any(|w| w.contains("downgrade")),
        "digest pin must warn: {:?}",
        r.warnings
    );
    // Explicit :latest override = the shipped image: no warning.
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    c.image_overrides = "ferrofin=ghcr.io/mangoleaf/ferrofin:latest".into();
    let r = render(&c).unwrap();
    assert!(
        !r.warnings.iter().any(|w| w.contains("downgrade")),
        ":latest override must not warn: {:?}",
        r.warnings
    );
    // No override at all: no warning. Pinning Jellyfin: no
    // Ferrofin warning (its migrations are not this hazard).
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    assert!(!render(&c).unwrap().warnings.iter().any(|w| w.contains("downgrade")));
    let mut c = minimal();
    c.image_overrides = "jellyfin=lscr.io/linuxserver/jellyfin:10.10.7".into();
    assert!(!render(&c).unwrap().warnings.iter().any(|w| w.contains("downgrade")));
    // Concurrent set: the pin warning still fires when Ferrofin is
    // enabled alongside Jellyfin (not only as the lone server).
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.image_overrides = "ferrofin=ghcr.io/mangoleaf/ferrofin:v1.6.0".into();
    let r = render(&c).unwrap();
    assert!(
        r.warnings.iter().any(|w| w.contains("downgrade") && w.contains("one-way")),
        "concurrent pin must warn: {:?}",
        r.warnings
    );
}

/// Ferrofin healthcheck executed for real against a local responder
/// (string-contains wouldn't catch a broken printf/grep pipeline).
#[test]
fn ferrofin_bash_healthcheck_probe_executes() {
    use std::io::{Read, Write};
    let mut c = minimal();
    c.media_service = MediaService::Ferrofin;
    let y = render(&c).unwrap().compose_yaml;
    let block = service_block(&y, "ferrofin");
    let hc = block
        .split("healthcheck:")
        .nth(1)
        .expect("ferrofin healthcheck present");
    let argv: Vec<&str> = hc
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("- "))
        .map(|l| l.trim_start_matches("- ").trim_matches('"'))
        .collect();
    assert_eq!(&argv[..3], &["CMD", "bash", "-c"], "healthcheck argv: {argv:?}\n{block}");
    let script = argv[3].replace("\\r\\n", "\r\n");
    assert!(script.contains("exec 3<>/dev/tcp/127.0.0.1/8096"), "{script}");
    assert!(script.contains("GET /health/ready"), "{script}");

    let serve = |status_line: &'static str| -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    format!("{status_line}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                );
            }
        });
        port
    };
    let run_probe = |port: u16| -> bool {
        let retargeted = script.replace("127.0.0.1/8096", &format!("127.0.0.1/{port}"));
        std::process::Command::new("bash")
            .args(["-c", &retargeted])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("bash available for healthcheck probe test")
            .success()
    };
    assert!(run_probe(serve("HTTP/1.1 200 OK")), "200 must be healthy");
    assert!(!run_probe(serve("HTTP/1.1 503 Service Unavailable")), "503 must be unhealthy");
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    assert!(!run_probe(dead), "refused connection must be unhealthy");
}

// Service registry + XOR lift; literals pinned in config tests.

fn fnv1a(s: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[test]
fn media_registry_table_pinned() {
    let table: Vec<(&str, &str, u16, u16, &str, bool)> = MEDIA_SERVER_REGISTRY
        .iter()
        .map(|s| {
            (
                s.name,
                s.label,
                s.canonical_host_port,
                s.container_port,
                s.port_key,
                s.lan_by_default,
            )
        })
        .collect();
    assert_eq!(
        table,
        vec![
            ("jellyfin", "Jellyfin", 8096, 8096, "JELLYFIN_PORT", true),
            ("ferrofin", "Ferrofin", 8096, 8096, "FERROFIN_PORT", true),
            ("emby", "Emby", 8096, 8096, "EMBY_PORT", true),
            ("plex", "Plex", 32400, 32400, "PLEX_PORT", true),
            ("silo", "Silo", 8090, 8080, "SILO_PORT", true),
        ]
    );
    assert_eq!(MEDIA_PORT_CLUSTER_BASE, 8096);
    assert_eq!(
        LAN_OPT_IN_SERVICES,
        [
            "jellyfin", "ferrofin", "emby", "plex", "silo", "seerr", "sonarr", "radarr",
            "lidarr", "bazarr", "prowlarr", "qbittorrent", "sabnzbd", "flaresolverr", "holyarrs", "unarr", "scryer",
        ]
        .as_slice()
    );
    for server in MediaService::ALL {
        assert_eq!(MediaService::from_name(server.name().unwrap()), Some(server));
    }
    assert_eq!(MediaService::from_name("Jellyfin"), Some(MediaService::Jellyfin));
    assert_eq!(MediaService::from_name("banana"), None);
}

#[test]
fn single_media_server_compose_byte_identical_to_legacy() {
    // Golden hashes of pre-XOR-lift output: migration must not
    // change a byte (Ferrofin updated for deliberate :latest +
    // bash-healthcheck change only).
    for (name, server, loopback_hash, lan_hash) in [
        ("jellyfin", MediaService::Jellyfin, 0xcaf00c3c8fa46c86, 0x7c2568aa4301bb57),
        ("ferrofin", MediaService::Ferrofin, 0xa3ea7dd2cf689992, 0x9d973dbf4e1038d1),
        ("emby", MediaService::Emby, 0x3e5c7cc15995fb06, 0xeefe9563e9b1b1d9),
        ("plex", MediaService::Plex, 0x2cc008b8a6998b1e, 0x928cf7eeceb1ab19),
        ("silo", MediaService::Silo, 0x5a5d256fe8c64350, 0xea4a16ab93ca2b5f),
        ("none", MediaService::None, 0x9eb21d18fed7284f, 0x9eb21d18fed7284f),
    ] {
        for (lan, want) in [(false, loopback_hash), (true, lan_hash)] {
            let mut legacy = minimal();
            legacy.media_service = server;
            if lan && server != MediaService::None {
                legacy.lan_services.insert(name.into());
            }
            let y = render(&legacy).unwrap().compose_yaml;
            assert_eq!(fnv1a(&y), want, "legacy {name} lan={lan}:\n{y}");
            if server != MediaService::None {
                for persisted in [false, true] {
                    let mut c = minimal();
                    c.media_services = Some(vec![server]);
                    c.primary_media_service = Some(server);
                    if persisted {
                        c.media_server_ports
                            .insert(server, server.canonical_host_port().unwrap());
                    }
                    if lan {
                        c.lan_services.insert(name.into());
                    }
                    let y2 = render(&c).unwrap().compose_yaml;
                    assert_eq!(y2, y, "set {name} lan={lan} persisted={persisted}");
                }
            }
        }
    }
    let mut c = minimal();
    c.media_services = Some(vec![]);
    let r = render(&c).unwrap();
    assert!(r.desired.media_servers.is_empty());
    assert_eq!(r.desired.primary_media_server, None);
    assert!(!r.compose_yaml.contains("\n  jellyfin:\n"));
}

#[test]
fn jellyfin_ferrofin_silo_concurrent_cluster_ports() {
    let mut c = minimal();
    c.media_services = Some(vec![
        MediaService::Jellyfin,
        MediaService::Ferrofin,
        MediaService::Silo,
    ]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    let r = render(&c).unwrap();
    let y = &r.compose_yaml;
    // All three run at once, host ports clustered, container
    // ports unmoved.
    for (name, spec) in [
        ("jellyfin", "\"127.0.0.1:8096:8096\""),
        ("ferrofin", "\"127.0.0.1:8097:8096\""),
        ("silo", "\"127.0.0.1:8098:8080\""),
    ] {
        let block = service_block(y, name);
        assert!(block.contains(spec), "{name}:\n{block}");
        assert_eq!(
            block.matches("${MEDIA_DIRECTORY}:/data").count(),
            1,
            "{name} /data identity:\n{block}"
        );
        assert!(
            block.contains(&format!("${{INSTALL_DIRECTORY}}/config/{name}:/config")),
            "{name} own config dir:\n{block}"
        );
        assert!(block.contains("stop_grace_period: 30s"), "{name}:\n{block}");
    }
    // Ferrofin container port/env/healthcheck stay 8096; the host
    // port is not interpolated into the container.
    let ferrofin = service_block(y, "ferrofin");
    assert!(ferrofin.contains("FERROFIN_PORT: \"8096\""), "{ferrofin}");
    assert!(ferrofin.contains("/dev/tcp/127.0.0.1/8096"), "{ferrofin}");
    assert!(!ferrofin.contains("${FERROFIN_PORT}"), "{ferrofin}");
    let silo = service_block(y, "silo");
    assert!(silo.contains("PORT: \"8080\""), "{silo}");
    assert!(silo.contains("JF_PORT: \"8096\""), "{silo}");
    assert_eq!(r.desired.media_servers, vec!["jellyfin", "ferrofin", "silo"]);
    assert_eq!(r.desired.primary_media_server.as_deref(), Some("jellyfin"));
    assert_eq!(r.desired.media_server_ports["jellyfin"], 8096);
    assert_eq!(r.desired.media_server_ports["ferrofin"], 8097);
    assert_eq!(r.desired.media_server_ports["silo"], 8098);
    let mut shuffled = minimal();
    shuffled.media_services = Some(vec![
        MediaService::Silo,
        MediaService::Jellyfin,
        MediaService::Ferrofin,
    ]);
    shuffled.primary_media_service = Some(MediaService::Jellyfin);
    assert_eq!(render(&shuffled).unwrap().compose_yaml, *y);
}

#[test]
fn all_five_media_servers_concurrent_primary_and_plex_rules() {
    let mut c = minimal();
    c.media_services = Some(MediaService::ALL.to_vec());
    c.primary_media_service = Some(MediaService::Jellyfin);
    let r = render(&c).unwrap();
    assert_eq!(r.desired.media_server_ports["jellyfin"], 8096);
    assert_eq!(r.desired.media_server_ports["ferrofin"], 8097);
    assert_eq!(r.desired.media_server_ports["emby"], 8098);
    assert_eq!(r.desired.media_server_ports["plex"], 32400, "plex never clusters");
    assert_eq!(r.desired.media_server_ports["silo"], 8099);
    for name in ["jellyfin", "ferrofin", "emby", "plex", "silo"] {
        assert!(r.desired.services.contains(&name.to_string()), "{name} missing");
    }
    assert!(service_block(&r.compose_yaml, "plex").contains("\"127.0.0.1:32400:32400\""));
    assert!(service_block(&r.compose_yaml, "emby").contains("\"127.0.0.1:8098:8096\""));
    let mut c = minimal();
    c.media_services = Some(vec![
        MediaService::Jellyfin,
        MediaService::Ferrofin,
        MediaService::Silo,
    ]);
    c.primary_media_service = Some(MediaService::Ferrofin);
    let r = render(&c).unwrap();
    assert_eq!(r.desired.media_server_ports["ferrofin"], 8096);
    assert_eq!(r.desired.media_server_ports["jellyfin"], 8097);
    assert_eq!(r.desired.media_server_ports["silo"], 8098);
    assert!(service_block(&r.compose_yaml, "jellyfin").contains("\"127.0.0.1:8097:8096\""));
    assert!(service_block(&r.compose_yaml, "jellyfin").contains("http://127.0.0.1:8096/health"));
    let mut c = minimal();
    c.media_services = Some(vec![
        MediaService::Silo,
        MediaService::Jellyfin,
        MediaService::Ferrofin,
    ]);
    c.primary_media_service = Some(MediaService::Silo);
    let r = render(&c).unwrap();
    assert_eq!(r.desired.media_server_ports["silo"], 8090);
    assert_eq!(r.desired.media_server_ports["jellyfin"], 8096);
    assert_eq!(r.desired.media_server_ports["ferrofin"], 8097);
}

#[test]
fn persisted_media_ports_honored_reserved_and_validated() {
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.media_server_ports.insert(MediaService::Ferrofin, 19097);
    let r = render(&c).unwrap();
    assert!(service_block(&r.compose_yaml, "ferrofin").contains("\"127.0.0.1:19097:8096\""));
    assert_eq!(r.desired.media_server_ports["ferrofin"], 19097);
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Silo]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.media_server_ports.insert(MediaService::Ferrofin, 8097);
    let r = render(&c).unwrap();
    assert_eq!(r.desired.media_server_ports["silo"], 8098);
    // Duplicate persisted ports, port 0, primary outside set,
    // duplicate/None in set: all render errors before any byte.
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.media_server_ports.insert(MediaService::Jellyfin, 8096);
    c.media_server_ports.insert(MediaService::Ferrofin, 8096);
    let e = render(&c).unwrap_err();
    assert!(e.0.contains("JELLYFIN_PORT") && e.0.contains("FERROFIN_PORT"), "{e}");
    let mut c = minimal();
    c.media_server_ports.insert(MediaService::Silo, 0);
    assert!(render(&c).unwrap_err().0.contains("SILO_PORT"));
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin]);
    c.primary_media_service = Some(MediaService::Silo);
    assert!(render(&c).unwrap_err().0.contains("silo"));
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Jellyfin]);
    assert!(render(&c).unwrap_err().0.contains("more than once"));
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::None]);
    assert!(render(&c).is_err());
    // Persisted port colliding with dashboard / another service
    // is a named collision, never silently moved.
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.media_server_ports.insert(MediaService::Ferrofin, 8765);
    let e = render(&c).unwrap_err();
    assert!(e.0.contains("8765") && e.0.contains("dashboard"), "{e}");
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.media_server_ports.insert(MediaService::Ferrofin, 8989);
    assert!(render(&c).unwrap_err().0.contains("8989"));
}

#[test]
fn allocator_skips_dashboard_custom_and_local_service_ports() {
    let mut c = minimal();
    c.dashboard_port = 8096;
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    let r = render(&c).unwrap();
    assert_eq!(r.desired.media_server_ports["jellyfin"], 8097);
    assert_eq!(r.desired.media_server_ports["ferrofin"], 8098);
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.custom_services = vec![CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![PortSpec {
            host_ip: Some("127.0.0.1".into()),
            host: 8097,
            container: 80,
            udp: false,
        }],
        ..Default::default()
    }];
    let r = render(&c).unwrap();
    assert_eq!(r.desired.media_server_ports["ferrofin"], 8098);
    let mut c = minimal();
    c.dashboard_port = 8090;
    c.media_service = MediaService::Silo;
    let r = render(&c).unwrap();
    assert_eq!(r.desired.media_server_ports["silo"], 8091);
}

#[test]
fn lan_defaults_cover_every_enabled_media_server() {
    let enabled = vec![
        MediaService::Jellyfin,
        MediaService::Ferrofin,
        MediaService::Silo,
    ];
    assert_eq!(
        default_lan_services(&enabled, false),
        ["ferrofin", "jellyfin", "silo"]
            .iter()
            .map(|s| s.to_string())
            .collect::<std::collections::BTreeSet<_>>()
    );
    assert!(default_lan_services(&enabled, true).contains("seerr"));
    assert!(default_lan_services(&[], false).is_empty());
    // Rendering with the default LAN set publishes all three on
    // the LAN at their allocated ports; admin UIs stay loopback.
    let mut c = minimal();
    c.media_services = Some(enabled.clone());
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.lan_services = default_lan_services(&enabled, false);
    let r = render(&c).unwrap();
    for spec in ["\"0.0.0.0:8096:8096\"", "\"0.0.0.0:8097:8096\"", "\"0.0.0.0:8098:8080\""] {
        assert!(r.compose_yaml.contains(spec), "{spec} in:\n{}", r.compose_yaml);
    }
    assert!(r.compose_yaml.contains("\"127.0.0.1:8989:8989\""), "sonarr loopback");
    assert_eq!(r.desired.lan_exposed, vec!["ferrofin", "jellyfin", "silo"]);
    let mut c = minimal();
    c.media_services = Some(enabled);
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.lan_services.insert("ferrofin".into());
    let r = render(&c).unwrap();
    assert!(service_block(&r.compose_yaml, "ferrofin").contains("\"0.0.0.0:8097:8096\""));
    assert!(service_block(&r.compose_yaml, "jellyfin").contains("\"127.0.0.1:8096:8096\""));
    assert_eq!(r.desired.lan_exposed, vec!["ferrofin"]);
    // LAN naming a disabled media server is known-but-absent, not
    // an error (applies on re-enable); unknown names still error.
    let mut c = minimal();
    c.lan_services.insert("silo".into());
    assert!(render(&c).is_ok());
    c.lan_services.insert("nope".into());
    assert!(render(&c).is_err());
}

#[test]
fn multi_media_image_overrides_and_custom_collision() {
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.primary_media_service = Some(MediaService::Jellyfin);
    c.image_overrides = "ferrofin=ghcr.io/mangoleaf/ferrofin:v1.6.0,jellyfin=lscr.io/linuxserver/jellyfin:10.11".into();
    let y = render(&c).unwrap().compose_yaml;
    assert!(service_block(&y, "ferrofin").contains("ferrofin:v1.6.0"));
    assert!(service_block(&y, "jellyfin").contains("jellyfin:10.11"));
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Ferrofin]);
    c.custom_services = vec![CustomService {
        name: "ferrofin".into(),
        image: "docker.io/library/nginx:latest".into(),
        ..Default::default()
    }];
    assert!(render(&c).unwrap_err().0.contains("ferrofin"));
    // Watchtower label scopes to every media server, never itself.
    let mut c = minimal();
    c.media_services = Some(vec![MediaService::Jellyfin, MediaService::Silo]);
    c.watchtower = true;
    let y = render(&c).unwrap().compose_yaml;
    for name in ["jellyfin", "silo"] {
        assert!(
            service_block(&y, name).contains("com.centurylinklabs.watchtower.enable"),
            "{name}:\n{}",
            service_block(&y, name)
        );
    }
}

// Audit P1s: custom-env YAML injection, LAN lies, media overlap.
#[test]
fn custom_environment_key_yaml_injection_rejected() {
    for key in [
        "X: y\n    privileged: true\n    #",
        "X: y",
        "X Y",
        "9X",
        "-X",
        "X-Y",
        "X.Y",
        "",
        "X\nnetwork_mode: host",
    ] {
        let mut c = minimal();
        let mut svc = CustomService {
            name: "mine".into(),
            image: "docker.io/library/nginx:latest".into(),
            ..Default::default()
        };
        svc.environment.insert(key.into(), "v".into());
        c.custom_services = vec![svc];
        let e = render(&c).unwrap_err();
        assert!(e.0.contains("environment key"), "key {key:?}: {e}");
    }
    let mut c = minimal();
    let mut svc = CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ..Default::default()
    };
    svc.environment.insert("_private1".into(), "v".into());
    svc.environment.insert("lower_case2".into(), "v".into());
    c.custom_services = vec![svc];
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("_private1:"), "{y}");
    assert!(y.contains("lower_case2:"), "{y}");
}

#[test]
fn lan_optin_never_flips_custom_gluetun_or_watchtower() {
    let mut c = minimal();
    c.watchtower = true;
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    c.custom_services = vec![CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![PortSpec {
            host_ip: Some("127.0.0.1".into()),
            host: 18080,
            container: 80,
            udp: false,
        }],
        ..Default::default()
    }];
    for name in ["mine", "gluetun", "watchtower"] {
        c.lan_services.insert(name.into());
    }
    let r = render(&c).unwrap();
    // Custom stays loopback; tenant web UI stays loopback (gluetun
    // opt-in exposes nothing); lan_exposed claims none of them.
    assert!(r.compose_yaml.contains("\"127.0.0.1:18080:80\""), "{}", r.compose_yaml);
    assert!(r.compose_yaml.contains("\"127.0.0.1:8081:8081\""), "{}", r.compose_yaml);
    assert!(!r.compose_yaml.contains("0.0.0.0:18080"), "{}", r.compose_yaml);
    assert!(r.desired.lan_exposed.is_empty(), "{:?}", r.desired.lan_exposed);
    for name in ["mine", "gluetun", "watchtower"] {
        assert!(
            r.warnings.iter().any(|w| w.contains(&format!("LAN opt-in for {name} ignored"))),
            "no ignored-warning for {name}: {:?}",
            r.warnings
        );
    }
    c.disabled_custom_services.insert("mine".into());
    assert!(render(&c).is_ok());
}

#[test]
fn lan_optin_vpn_tenant_applies_on_gluetun() {
    let mut c = all_on();
    c.use_vpn = true;
    c.vpn_has_credentials = true;
    c.use_prowlarr_vpn = true;
    c.use_sabnzbd_vpn = true;
    c.lan_services.insert("qbittorrent".into());
    c.lan_services.insert("sabnzbd".into());
    let r = render(&c).unwrap();
    let gluetun = service_block(&r.compose_yaml, "gluetun");
    // LAN tenants publish LAN from gluetun; non-LAN prowlarr tenant
    // stays loopback on the same gluetun service.
    for spec in ["\"0.0.0.0:8081:8081\"", "\"0.0.0.0:8080:8080\"", "\"127.0.0.1:9696:9696\""] {
        assert!(gluetun.contains(spec), "gluetun missing {spec}:\n{gluetun}");
    }
    assert_eq!(r.desired.lan_exposed, vec!["qbittorrent", "sabnzbd"]);
    assert!(
        !r.warnings.iter().any(|w| w.contains("LAN opt-in")),
        "applied opt-ins must not warn: {:?}",
        r.warnings
    );
}

#[test]
fn media_install_overlap_rejected() {
    for (media, install) in [
        ("/home/u/.config/nyams", "/home/u/.config/nyams"),      // equal
        ("/home/u", "/home/u/.config/nyams"),                    // media ancestor
        ("/", "/home/u/.config/nyams"),                          // root media
        ("/home/u/../u", "/home/u/.config/nyams"),               // .. spelling
        ("//home//u//", "/home/u/.config/nyams/"),               // slashes
        ("/home/u/./.config", "/home/u/.config/nyams"),          // . spelling
    ] {
        let mut c = minimal();
        c.media_directory = media.into();
        c.install_directory = install.into();
        let e = render(&c).unwrap_err();
        assert!(e.0.contains(".env"), "media {media} install {install}: {e}");
    }
    // Symlinked media ancestor of the install is caught too.
    let root = std::env::temp_dir().join(format!("nyams-overlap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("real/install")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    let mut c = minimal();
    c.media_directory = root.join("link").to_string_lossy().into_owned();
    c.install_directory = root.join("real/install").to_string_lossy().into_owned();
    assert!(render(&c).is_err(), "symlink overlap must reject");
    let _ = std::fs::remove_dir_all(&root);
    // Non-overlaps stay allowed: sibling prefix, media inside
    // install (does not mount .env), ordinary disjoint trees.
    for (media, install) in [
        ("/srv/media", "/srv/media2/nyams"),
        ("/home/u/.config/nyams/media", "/home/u/.config/nyams"),
        ("/srv/media", "/home/u/.config/nyams"),
    ] {
        let mut c = minimal();
        c.media_directory = media.into();
        c.install_directory = install.into();
        assert!(render(&c).is_ok(), "media {media} install {install} must render");
    }
}

#[test]
fn per_service_proxy_env_and_no_proxy() {
    let mut c = minimal();
    c.service_proxies.insert("sonarr".into(), "http://host.containers.internal:7897".into());
    let y = render(&c).unwrap().compose_yaml;
    assert!(y.contains("HTTP_PROXY: http://host.containers.internal:7897"), "{y}");
    assert!(y.contains("NO_PROXY:"), "{y}");
    assert!(y.contains("192.168.0.0/16"), "{y}");
    // Unassigned services stay direct: exactly one HTTP_PROXY block.
    assert_eq!(y.matches("HTTP_PROXY:").count(), 1, "{y}");
    let mut bad = minimal();
    bad.service_proxies.insert("nope".into(), "http://h:1".into());
    assert!(render(&bad).is_err());
}

#[test]
fn arr_alternatives_catalog_render() {
    let mut c = minimal();
    c.holyarrs = true; c.unarr = true; c.scryer = true;
    let y = render(&c).unwrap().compose_yaml;
    for needle in ["holyarrs/holyarrs:latest","unarr-hq/unarr:latest","scryer-media/scryer:latest",
        "127.0.0.1:6262:6262","127.0.0.1:18989:8989","127.0.0.1:8181:8080",
        "HOLYARRS_METADATA_MODE: own","SCRYER_MCP_ENABLED"] {
        assert!(y.contains(needle), "missing {needle}\n{y}");
    }
    assert!(!y.contains("HOLYARRS_TMDB_TOKEN:"), "secret in env\n{y}");
}

#[test]
fn seerr_scryer_healthchecks_use_in_image_wget_not_curl() {
    // Both images lack curl: a curl healthcheck marked them
    // unhealthy while their APIs answered 200.
    let mut c = minimal();
    c.seerr = true;
    c.scryer = true;
    let y = render(&c).unwrap().compose_yaml;
    let seerr = service_block(&y, "seerr");
    assert!(seerr.contains("wget"), "{seerr}");
    assert!(seerr.contains("/api/v1/settings/public"), "{seerr}");
    assert!(!seerr.contains("curl"), "{seerr}");
    let scryer = service_block(&y, "scryer");
    assert!(scryer.contains("wget"), "{scryer}");
    assert!(scryer.contains("127.0.0.1:8080/health"), "{scryer}");
    assert!(!scryer.contains("\"curl\""), "{scryer}");
}

#[test]
fn holyarrs_fakeip_and_tmdb_secret_file_env_are_conditional() {
    let mut c = minimal();
    c.holyarrs = true;
    let y = render(&c).unwrap().compose_yaml;
    let block = service_block(&y, "holyarrs");
    // No TMDB token configured: no dangling secret-file reference.
    assert!(!block.contains("FILE__HOLYARRS_TMDB_KEY"), "{block}");
    assert!(!block.contains("HOLYARRS_ALLOW_FAKEIP"), "{block}");
    c.holyarrs_tmdb_token_set = true;
    c.holyarrs_allow_fakeip = true;
    let y = render(&c).unwrap().compose_yaml;
    let block = service_block(&y, "holyarrs");
    assert!(block.contains("FILE__HOLYARRS_TMDB_KEY: /config/secrets/tmdb-token"), "{block}");
    assert!(block.contains("HOLYARRS_ALLOW_FAKEIP: \"1\"") || block.contains("HOLYARRS_ALLOW_FAKEIP: 1"), "{block}");
}
