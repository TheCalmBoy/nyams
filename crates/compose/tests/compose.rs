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
    // identical /data mount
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
    // shuffled custom-service order -> identical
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
    // missing credentials = error naming the field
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
    // inside media tree: no warning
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
    // gluetun section must not carry watchtower label: check by splitting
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
    // H2: NYAMS_ADMIN_PASSWORD is the dashboard credential; no service
    // (incl. jellyfin/qbittorrent/sonarr/radarr/lidarr/prowlarr, which
    // used to carry it) may receive it in compose environment.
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
    // Custom services cannot smuggle it in via compose interpolation.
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

// ------------------------------------------------------------ golden checks
// Stronger than `contains`: parse the rendered YAML by service block
// and pin the invariants the live install broke (LAN binds, host-net
// Seerr, VPN tenants publishing directly, divergent /data mounts,
// SIGKILLed databases).

/// One service's block (keys at 4-space indent) from rendered YAML.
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
        // Next service (2-space indent) or next top-level key ends it.
        if !line.is_empty() && !line.starts_with("    ") && !line.starts_with("      ") {
            end = offset;
            break;
        }
        offset += line.len() + 1;
    }
    &rest[..end]
}

/// Everything on: the widest compose the generator can emit.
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
        // Published ports render as `- "ip:host:container[/udp]"`.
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
    // Moved tenant ports, still loopback; peer port tcp+udp.
    for spec in [
        "\"127.0.0.1:8081:8081\"",
        "\"127.0.0.1:9696:9696\"",
        "\"0.0.0.0:6881:6881\"",
        "\"0.0.0.0:6881:6881/udp\"",
    ] {
        assert!(gluetun.contains(spec), "gluetun missing {spec}:\n{gluetun}");
    }
    // Non-tenants stay on the bridge.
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
    // Every media-server choice mounts it identically too.
    for (service, name) in [
        (MediaService::Silo, "silo"),
        (MediaService::Plex, "plex"),
        (MediaService::Emby, "emby"),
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
    // SABnzbd tenant ports move to gluetun.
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
    // Host takeover / secret exfiltration volumes.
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
        // Literal spellings of the same secret areas.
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
    // Allowed: named volume, media/install subdirs, TZ/PUID/PGID.
    // A custom service may mount its OWN config/<name> / data/<name>
    // and arbitrary non-secret install/media subdirs (S1-6 denylist
    // is other services' config/data, backups, .env*, state files).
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
    // S1-6 on-disk half: lexical allowlist is not enough when a
    // subdir of the install/media tree is a symlink out of the tree
    // or back into a secret area. Render canonicalizes existing
    // sources (nearest existing ancestor for not-yet-created tails,
    // dangling symlink targets included).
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
        // Literal path through the same symlinks.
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
    let mut c = cfg_with("${MEDIA_DIRECTORY}/media/mine:/media:ro".to_string());
    c.media_directory = root.to_string_lossy().into_owned();
    assert!(
        render(&c).is_ok(),
        "media subdir not containing install must allow: {:?}",
        render(&c).err()
    );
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
    // Invalid project names are refused at render.
    c.project_name = "Nyams Bad".into();
    assert!(render(&c).is_err());
}
