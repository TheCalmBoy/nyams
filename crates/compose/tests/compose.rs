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
