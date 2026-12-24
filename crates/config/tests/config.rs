use std::path::PathBuf;

use nyams_config::{Config, DefaultsCtx, Mode};

fn ctx() -> DefaultsCtx {
    DefaultsCtx {
        home: PathBuf::from("/home/tester"),
        uid: 1000,
        gid: 1000,
        tz: "Asia/Tehran".into(),
    }
}

fn parse(text: &str) -> Config {
    Config::from_str(text, ".env", &ctx()).expect("should parse")
}

fn parse_err(text: &str) -> String {
    Config::from_str(text, ".env", &ctx())
        .expect_err("should fail")
        .to_string()
}

#[test]
fn defaults_match_python() {
    let cfg = Config::defaults(&ctx());
    assert_eq!(cfg.dashboard_port, 8765);
    assert_eq!(cfg.dashboard_host, "127.0.0.1");
    assert_eq!(cfg.media_service, "jellyfin");
    assert!(cfg.sonarr_enabled && cfg.radarr_enabled && cfg.prowlarr_enabled);
    assert!(!cfg.lidarr_enabled && !cfg.bazarr_enabled);
    assert!(!cfg.watchtower_enabled, "watchtower is opt-in");
    assert_eq!(cfg.session_ttl_hours(), 24);
    assert_eq!(
        cfg.install_directory,
        PathBuf::from("/home/tester/.config/nyams")
    );
}

#[test]
fn legacy_user_shape_loads() {
    // User's live-install shape: host-net era, external qBit,
    // watchtower on, short password, legacy username.
    let cfg = parse(
        "PUID=1000\n\
         MEDIA_DIRECTORY=\"/mnt/disk1/pedram/Entertainment\"\n\
         QBITTORRENT_MODE=external\n\
         QBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\n\
         WATCHTOWER_ENABLED=true\n\
         NYAMS_ADMIN_USERNAME=admin\n\
         NYAMS_ADMIN_PASSWORD=pedi\n",
    );
    assert_eq!(cfg.qbittorrent_mode, Mode::External);
    assert!(
        !cfg.watchtower_enabled,
        "legacy WATCHTOWER_ENABLED=true without opt-in migrates off"
    );
    assert!(
        cfg.warnings.iter().any(|w| w.contains("migrated to false")),
        "migration is noted: {:?}",
        cfg.warnings
    );
    assert_eq!(cfg.admin_password, "pedi", "weak password must not lock out");
    assert!(
        cfg.warnings.iter().any(|w| w.contains("password-only")),
        "username ignored with note: {:?}",
        cfg.warnings
    );
    assert!(cfg.warnings.iter().any(|w| w.contains("shorter than 12")));
    assert_eq!(
        cfg.warnings.iter().filter(|w| w.contains("shorter than 12")).count(),
        1,
        "duplicate warnings: {:?}",
        cfg.warnings
    );
    let mut deduped = cfg.warnings.clone();
    deduped.sort();
    deduped.dedup();
    assert_eq!(deduped.len(), cfg.warnings.len(), "no duplicate warnings at all");
}

#[test]
fn url_userinfo_rejected_without_echoing_secret() {
    // Every cast_url field: userinfo is rejected at load, and the
    // error never echoes the credential it rejected.
    for key in [
        "QBITTORRENT_EXTERNAL_URL",
        "SONARR_EXTERNAL_URL",
        "EXTERNAL_PROWLARR_URL",
        "MEDIA_SERVER_EXTERNAL_URL",
    ] {
        let err = parse_err(&format!(
            "{key}=http://admin:canary-userinfo-pass@127.0.0.1:8080/qbit\n"
        ));
        assert!(err.contains("userinfo"), "{key}: {err}");
        assert!(
            !err.contains("canary-userinfo-pass"),
            "{key} error echoed the secret: {err}"
        );
    }
    assert!(parse_err("SONARR_EXTERNAL_URL=http://admin@127.0.0.1:8989\n").contains("userinfo"));
    // `@` in the path is not userinfo; plain URLs still load.
    let cfg = parse("SONARR_EXTERNAL_URL=http://127.0.0.1:8989/@sonarr\n");
    assert_eq!(cfg.sonarr_external_url, "http://127.0.0.1:8989/@sonarr");
}

#[test]
fn bool_matrix() {
    for (raw, want) in [
        ("true", true), ("TRUE", true), ("on", true), ("yes", true), ("1", true),
        ("false", false), ("off", false), ("no", false), ("0", false),
    ] {
        let cfg = parse(&format!("SEERR_ENABLED={raw}\n"));
        assert_eq!(cfg.seerr_enabled, want, "{raw}");
    }
    let err = parse_err("SEERR_ENABLED=ture\n");
    assert!(err.contains(".env:1:SEERR_ENABLED"), "{err}");
}

#[test]
fn all_errors_collected_at_once() {
    let err = parse_err(
        "NYAMS_DASHBOARD_PORT=0\nSONARR_MODE=externl\nMEDIA_SERVICE=banana\n",
    );
    assert!(err.contains("random port"), "{err}");
    assert!(err.contains("externl"), "{err}");
    assert!(err.contains("banana"), "{err}");
    assert_eq!(err.lines().count(), 3, "{err}");
}

#[test]
fn port_range() {
    assert_eq!(parse("NYAMS_DASHBOARD_PORT=9000\n").dashboard_port, 9000);
    assert!(parse_err("NYAMS_DASHBOARD_PORT=99999\n").contains("out of range"));
    assert!(parse_err("NYAMS_DASHBOARD_PORT=abc\n").contains("integer"));
}

#[test]
fn quoting_rules() {
    let cfg = parse("NYAMS_ADMIN_PASSWORD=\"pa$$word\"\n");
    assert_eq!(cfg.admin_password, "pa$word");
    let cfg = parse("NYAMS_ADMIN_PASSWORD='pa$$word'\n");
    assert_eq!(cfg.admin_password, "pa$$word");
    assert!(parse_err("NYAMS_ADMIN_PASSWORD=\"a${HOME}b\"\n").contains("interpolation"));
    let cfg = parse("TZ=Asia/Tehran # home\nVPN_USER=\"a#b\"\n");
    assert_eq!(cfg.tz, "Asia/Tehran");
    assert_eq!(cfg.vpn_user, "a#b");
    let cfg = parse("export CUSTOM_SERVICES_DISABLED = a=b,c\n");
    assert_eq!(cfg.custom_services_disabled, "a=b,c");
}

#[test]
fn malformed_and_duplicate_lines_error_with_numbers() {
    assert!(parse_err("PUID 1000\n").contains(".env:1"));
    assert!(parse_err("TZ=\"unterminated\n").contains("unterminated"));
    // Duplicate keys: last wins (Python semantics) with a warning,
    // never a bricked load.
    let cfg = parse("PUID=1000\nPUID=1001\nMY_CUSTOM=a\nMY_CUSTOM=b\n");
    assert_eq!(cfg.puid, 1001);
    assert_eq!(cfg.unknown.len(), 1);
    assert_eq!(cfg.unknown[0].1, "b");
    assert!(
        cfg.warnings.iter().any(|w| w.contains("duplicate key PUID") && w.contains("last value wins")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn unknown_keys_preserved_with_typo_hint() {
    let cfg = parse("SONAR_ENABLED=true\nMY_CUSTOM=keepme\n");
    assert_eq!(cfg.unknown.len(), 2);
    assert!(
        cfg.warnings.iter().any(|w| w.contains("did you mean SONARR_ENABLED")),
        "{:?}",
        cfg.warnings
    );
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("MY_CUSTOM=\"keepme\""), "{rendered}");
}

#[test]
fn render_round_trips() {
    let cfg = parse(
        "# my stack\n\
         MEDIA_DIRECTORY=\"/mnt/disk1/Entertainment\"\n\
         NYAMS_ADMIN_PASSWORD=\"p@$$ w\\\"ord\\\\\"\n\
         SONARR_API_KEY=abc123\n\
         NYAMS_DASHBOARD_SESSION_TTL_HOURS=48\n\
         UNKNOWN_THING=zzz\n",
    );
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("# my stack"), "comments preserved");
    let again = parse(&rendered);
    assert_eq!(cfg.admin_password, again.admin_password);
    assert_eq!(cfg.media_directory, again.media_directory);
    assert_eq!(cfg.session_ttl_hours(), 48);
    assert_eq!(again.unknown.len(), 1);
    assert_eq!(rendered, again.render().unwrap());
}

#[test]
fn ttl_legacy_fallback() {
    let cfg = parse("NYAMS_DASHBOARD_TOKEN_TTL_HOURS=72\n");
    assert_eq!(cfg.session_ttl_hours(), 72);
    let cfg = parse(
        "NYAMS_DASHBOARD_TOKEN_TTL_HOURS=72\nNYAMS_DASHBOARD_SESSION_TTL_HOURS=12\n",
    );
    assert_eq!(cfg.session_ttl_hours(), 12);
    assert!(parse_err("NYAMS_DASHBOARD_SESSION_TTL_HOURS=721\n").contains("1-720"));
}

#[test]
fn debug_redacts_secrets() {
    let cfg = parse("SONARR_API_KEY=supersecret\nNYAMS_ADMIN_PASSWORD=hunter2hunter2\n");
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("supersecret"), "{dbg}");
    assert!(!dbg.contains("hunter2"), "{dbg}");
    assert!(dbg.contains("***"));
}

#[test]
fn ensure_admin_password_generates_once() {
    let mut cfg = Config::defaults(&ctx());
    assert!(cfg.ensure_admin_password().unwrap());
    assert_eq!(cfg.admin_password.len(), 32);
    let first = cfg.admin_password.clone();
    assert!(!cfg.ensure_admin_password().unwrap());
    assert_eq!(cfg.admin_password, first);
    let mut cfg = parse("NYAMS_ADMIN_PASSWORD=changeme\n");
    assert!(cfg.ensure_admin_password().unwrap());
    assert_ne!(cfg.admin_password, "changeme");
}

#[test]
fn save_atomic_0600_and_noop_when_unchanged() {
    let dir = std::env::temp_dir().join(format!("nyams-cfg-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(".env");
    let cfg = parse("SEERR_ENABLED=true\n");
    assert!(cfg.save(&path).unwrap());
    assert!(!cfg.save(&path).unwrap(), "unchanged save is a no-op");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let loaded = Config::load(&path).unwrap();
    assert!(loaded.seerr_enabled);
    #[cfg(unix)]
    {
        let link = dir.join("link.env");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let changed = parse("SEERR_ENABLED=false\n");
        assert!(changed.save(&link).is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_file_is_defaults_corrupt_file_is_error() {
    let dir = std::env::temp_dir().join(format!("nyams-cfg-test2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(".env");
    assert_eq!(Config::load(&path).unwrap().dashboard_port, 8765);
    std::fs::write(&path, "NYAMS_DASHBOARD_PORT=banana\n").unwrap();
    assert!(Config::load(&path).is_err(), "corrupt .env must not silently default");
    let _ = std::fs::remove_dir_all(&dir);
}

// Legacy/external keys doctor used to flag unknown: parse + known.
#[test]
fn legacy_23_keys_parse_and_map() {
    let cfg = parse(
        "BAZARR_EXTERNAL_URL=http://127.0.0.1:6767\n\
         EXTERNAL_PROWLARR_URL=http://127.0.0.1:9696\n\
         FLARESOLVERR_EXTERNAL_URL=http://127.0.0.1:8191\n\
         FLARESOLVERR_MODE=external\n\
         LIDARR_EXTERNAL_URL=http://127.0.0.1:8686\n\
         LIDARR_PROWLARR_URL=http://127.0.0.1:8686\n\
         MEDIA_SERVER_EXTERNAL_URL=http://127.0.0.1:8096\n\
         MEDIA_SERVER_MODE=external\n\
         PODMAN_SOCK=/run/user/1000/podman/podman.sock\n\
         PORT_FORWARDING=true\n\
         RADARR_EXTERNAL_URL=http://127.0.0.1:7878\n\
         RADARR_PROWLARR_URL=http://127.0.0.1:7878\n\
         SABNZBD_EXTERNAL_URL=http://127.0.0.1:8080\n\
         SABNZBD_MODE=external\n\
         SILO_SECRET_KEY=silo-secret\n\
         SONARR_EXTERNAL_URL=http://127.0.0.1:8989\n\
         SONARR_PROWLARR_URL=http://127.0.0.1:8989\n\
         VPN_PASSWORD=vpn-pass\n\
         VPN_PORT_FORWARDING=true\n\
         VPN_PORT_FORWARDING_PROVIDER=airvpn\n\
         VPN_SERVICE=airvpn\n\
         VPN_TYPE=wireguard\n\
         VPN_USER=vpn-user\n",
    );
    assert!(cfg.unknown.is_empty(), "unknown: {:?}", cfg.unknown);
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("unknown key")),
        "{:?}",
        cfg.warnings
    );
    for key in [
        "BAZARR_EXTERNAL_URL", "EXTERNAL_PROWLARR_URL", "FLARESOLVERR_EXTERNAL_URL",
        "FLARESOLVERR_MODE", "LIDARR_EXTERNAL_URL", "LIDARR_PROWLARR_URL",
        "MEDIA_SERVER_EXTERNAL_URL", "MEDIA_SERVER_MODE", "PODMAN_SOCK",
        "PORT_FORWARDING", "RADARR_EXTERNAL_URL", "RADARR_PROWLARR_URL",
        "SABNZBD_EXTERNAL_URL", "SABNZBD_MODE", "SILO_SECRET_KEY",
        "SONARR_EXTERNAL_URL", "SONARR_PROWLARR_URL", "VPN_PASSWORD",
        "VPN_PORT_FORWARDING", "VPN_PORT_FORWARDING_PROVIDER", "VPN_SERVICE",
        "VPN_TYPE", "VPN_USER",
    ] {
        assert!(Config::KNOWN_KEYS.contains(&key), "{key} not in schema");
        assert!(nyams_config::is_known_key(key), "{key} not known");
    }
    assert_eq!(cfg.bazarr_external_url, "http://127.0.0.1:6767");
    assert_eq!(cfg.external_prowlarr_url, "http://127.0.0.1:9696");
    assert_eq!(cfg.flaresolverr_mode, Mode::External);
    assert_eq!(cfg.lidarr_prowlarr_url, "http://127.0.0.1:8686");
    assert_eq!(cfg.media_server_mode, Mode::External);
    assert_eq!(cfg.media_server_external_url, "http://127.0.0.1:8096");
    assert_eq!(cfg.podman_sock, "/run/user/1000/podman/podman.sock");
    assert!(cfg.port_forwarding && cfg.vpn_port_forwarding);
    assert_eq!(cfg.radarr_external_url, "http://127.0.0.1:7878");
    assert_eq!(cfg.sabnzbd_mode, Mode::External);
    assert_eq!(cfg.silo_secret_key, "silo-secret");
    assert_eq!(cfg.sonarr_prowlarr_url, "http://127.0.0.1:8989");
    assert_eq!(cfg.vpn_service, "airvpn");
    assert_eq!(cfg.vpn_type, "wireguard");
    assert_eq!(cfg.vpn_user, "vpn-user");
    assert_eq!(cfg.vpn_port_forwarding_provider, "airvpn");
    let again = parse(&cfg.render().unwrap());
    assert!(again.unknown.is_empty(), "{:?}", again.unknown);
}

#[test]
fn all_external_modes_parse() {
    let cfg = parse(
        "SONARR_MODE=external\nRADARR_MODE=external\nLIDARR_MODE=external\n\
         BAZARR_MODE=external\nPROWLARR_MODE=external\nQBITTORRENT_MODE=external\n\
         SABNZBD_MODE=external\nFLARESOLVERR_MODE=external\nMEDIA_SERVER_MODE=external\n",
    );
    assert_eq!(cfg.sonarr_mode, Mode::External);
    assert_eq!(cfg.radarr_mode, Mode::External);
    assert_eq!(cfg.lidarr_mode, Mode::External);
    assert_eq!(cfg.bazarr_mode, Mode::External);
    assert_eq!(cfg.prowlarr_mode, Mode::External);
    assert_eq!(cfg.qbittorrent_mode, Mode::External);
    assert_eq!(cfg.sabnzbd_mode, Mode::External);
    assert_eq!(cfg.flaresolverr_mode, Mode::External);
    assert_eq!(cfg.media_server_mode, Mode::External);
    assert!(cfg.unknown.is_empty());
}

// NYAMS_DASHBOARD_AUTOSTART: preserved, never "unknown key".
#[test]
fn dashboard_autostart_is_known_not_unknown() {
    assert!(nyams_config::is_known_key("NYAMS_DASHBOARD_AUTOSTART"));
    assert!(nyams_config::is_known_key("NYAMS_ADMIN_USERNAME"));
    let cfg = parse("NYAMS_DASHBOARD_AUTOSTART=true\n");
    assert_eq!(cfg.unknown.len(), 1, "rides along for autostart module");
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("unknown key")),
        "{:?}",
        cfg.warnings
    );
    assert!(cfg.render().unwrap().contains("NYAMS_DASHBOARD_AUTOSTART"));
}

#[test]
fn watchtower_legacy_migrates_off_opt_in_stays() {
    let cfg = parse("WATCHTOWER_ENABLED=true\n");
    assert!(!cfg.watchtower_enabled);
    assert!(cfg.warnings.iter().any(|w| w.contains("migrated to false")));
    assert!(cfg.render().unwrap().contains("WATCHTOWER_ENABLED=\"false\""));
    let cfg = parse("WATCHTOWER_ENABLED=true\nWATCHTOWER_OPT_IN=true\n");
    assert!(cfg.watchtower_enabled && cfg.watchtower_opt_in);
    assert!(!cfg.warnings.iter().any(|w| w.contains("migrated")));
    let cfg = parse("WATCHTOWER_OPT_IN=true\n");
    assert!(!cfg.watchtower_enabled && cfg.watchtower_opt_in);
    // Enabling in memory after load (dashboard toggle) stamps the
    // marker on save/render, so the next load keeps it enabled.
    let mut cfg = parse("WATCHTOWER_ENABLED=true\n");
    assert!(!cfg.watchtower_enabled, "migrated off first");
    cfg.watchtower_enabled = true;
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("WATCHTOWER_OPT_IN=\"true\""), "{rendered}");
    assert!(parse(&rendered).watchtower_enabled);
    let mut cfg = Config::defaults(&ctx());
    cfg.watchtower_enabled = true;
    assert!(cfg.migrate_legacy_watchtower());
    assert!(!cfg.watchtower_enabled);
    assert!(!cfg.migrate_legacy_watchtower(), "second call is a no-op");
}

#[test]
fn detect_custom_layout_series_movies_downloads() {
    let dir = std::env::temp_dir().join(format!("nyams-layout-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["Series", "Movies", "Music", "downloads"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let layout = nyams_config::detect_layout(&dir).expect("custom layout detected");
    assert_eq!(layout.tv, "Series");
    assert_eq!(layout.movies, "Movies");
    assert_eq!(layout.music, "Music");
    assert_eq!(layout.downloads, "downloads");
    assert_eq!(
        layout.container_roots(),
        (
            "/data/Series".to_string(),
            "/data/Movies".to_string(),
            "/data/Music".to_string(),
            "/data/downloads".to_string()
        )
    );
    let cfg = parse(&format!("MEDIA_DIRECTORY={}\n", dir.display()));
    assert_eq!(cfg.detected_layout(), Some(layout));
    let _ = std::fs::remove_dir_all(&dir);

    // Case-insensitive, on-disk names preserved; music/downloads
    // default when absent.
    let dir = std::env::temp_dir().join(format!("nyams-layout-test2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["series", "MOVIES"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("downloads"), "a file, not a dir").unwrap();
    let layout = nyams_config::detect_layout(&dir).expect("detected");
    assert_eq!(layout.tv, "series");
    assert_eq!(layout.movies, "MOVIES");
    assert_eq!(layout.downloads, "downloads");
    assert_eq!(layout.music, "music");
    let _ = std::fs::remove_dir_all(&dir);

    let dir = std::env::temp_dir().join(format!("nyams-layout-test3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Series")).unwrap();
    std::fs::create_dir_all(dir.join("media/tv")).unwrap();
    std::fs::create_dir_all(dir.join("media/movies")).unwrap();
    std::fs::create_dir_all(dir.join("torrents")).unwrap();
    assert_eq!(nyams_config::detect_layout(&dir), None);
    assert_eq!(nyams_config::detect_layout(&dir.join("nope")), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dollar_brace_and_dollar_dollar_round_trip() {
    // Passwords containing ${ and $$ are representable and survive
    // render -> parse unchanged, with or without a single quote.
    for pw in ["pa${HOME}word", "pa$$word", "a${b}'c$$d", "$${x}"] {
        let mut cfg = Config::defaults(&ctx());
        cfg.admin_password = pw.to_string();
        let rendered = cfg.render().unwrap();
        let again = parse(&rendered);
        assert_eq!(again.admin_password, pw, "rendered: {rendered}");
    }
}

#[test]
fn case_insensitive_enums_and_emby() {
    let cfg = parse("SONARR_MODE=Local\nRADARR_MODE=EXTERNAL\nMEDIA_SERVICE=Emby\nVPN_TYPE=WireGuard\n");
    assert_eq!(cfg.sonarr_mode, Mode::Local);
    assert_eq!(cfg.radarr_mode, Mode::External);
    assert_eq!(cfg.media_service, "emby");
    assert_eq!(cfg.vpn_type, "wireguard");
    let cfg = parse("MEDIA_SERVICE=Jellyfin\n");
    assert_eq!(cfg.media_service, "jellyfin");
    let cfg = parse("MEDIA_SERVICE=Ferrofin\n");
    assert_eq!(cfg.media_service, "ferrofin");
    assert!(cfg.warnings.iter().any(|w| w.contains("AniDB")), "{:?}", cfg.warnings);
    assert!(cfg.warnings.iter().any(|w| w.contains("without authentication")), "{:?}", cfg.warnings);
}

#[test]
fn export_tab_and_escaped_dollar() {
    let cfg = parse("export\tPUID=1005\nNYAMS_ADMIN_PASSWORD=\"pa\\$word\"\n");
    assert_eq!(cfg.puid, 1005);
    assert_eq!(cfg.admin_password, "pa$word");
}

#[test]
fn env_override_not_persisted_on_save() {
    // apply_env record: render writes file value back, not runtime;
    // explicit post-load change persists.
    let mut cfg = parse("NYAMS_DASHBOARD_HOST=\"127.0.0.1\"\n");
    cfg.dashboard_host = "0.0.0.0".to_string();
    cfg.env_overrides.push((
        "NYAMS_DASHBOARD_HOST".to_string(),
        Some("0.0.0.0".to_string()),
        Some("127.0.0.1".to_string()),
    ));
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("NYAMS_DASHBOARD_HOST=\"127.0.0.1\""), "{rendered}");
    cfg.dashboard_host = "192.168.1.5".to_string();
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("NYAMS_DASHBOARD_HOST=\"192.168.1.5\""), "{rendered}");
}

#[test]
fn load_refuses_fifo_oversized_and_dangling_symlink() {
    let dir = std::env::temp_dir().join(format!("nyams-config-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let fifo = dir.join("fifo.env");
    let ok = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success();
    assert!(ok);
    let err = Config::load(&fifo).unwrap_err().to_string();
    assert!(err.contains("not a regular file"), "{err}");

    let big = dir.join("big.env");
    std::fs::write(&big, "PUID=1000\n".repeat(200_000)).unwrap();
    let err = Config::load(&big).unwrap_err().to_string();
    assert!(err.contains("exceeds"), "{err}");

    let dangling = dir.join("dangling.env");
    std::os::unix::fs::symlink(dir.join("absent-target"), &dangling).unwrap();
    assert!(Config::load(&dangling).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

// Legacy derived QBITTORRENT_LOCAL_ENABLED: known, and must not
// clobber MODE/ENABLED (`false` usually means external, not disabled).
#[test]
fn legacy_qbittorrent_local_enabled_not_unknown() {
    assert!(nyams_config::is_known_key("QBITTORRENT_LOCAL_ENABLED"));
    assert!(nyams_config::EXTRA_KNOWN_KEYS.contains(&"QBITTORRENT_LOCAL_ENABLED"));

    let cfg = parse(
        "QBITTORRENT_MODE=external\nQBITTORRENT_ENABLED=true\n\
         QBITTORRENT_LOCAL_ENABLED=false\n",
    );
    assert_eq!(cfg.qbittorrent_mode, Mode::External);
    assert!(cfg.qbittorrent_enabled, "derived false != disabled");
    assert!(cfg.unknown.is_empty(), "unknown: {:?}", cfg.unknown);
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("unknown key")),
        "{:?}",
        cfg.warnings
    );
    assert!(
        cfg.warnings.iter().any(|w| w.contains("legacy derived")),
        "migration noted: {:?}",
        cfg.warnings
    );
    // Dropped on render; re-parse keeps mode/enabled intact.
    let rendered = cfg.render().unwrap();
    assert!(!rendered.contains("QBITTORRENT_LOCAL_ENABLED"), "{rendered}");
    let again = parse(&rendered);
    assert_eq!(again.qbittorrent_mode, Mode::External);
    assert!(again.qbittorrent_enabled && again.unknown.is_empty());

    let cfg = parse("QBITTORRENT_LOCAL_ENABLED=true\nQBITTORRENT_MODE=external\n");
    assert_eq!(cfg.qbittorrent_mode, Mode::External);
    assert!(cfg.unknown.is_empty());

    // Any value is ignored, junk and empty included: derived data
    // is never an error and never touches mode/enabled.
    for value in ["banana", "", "  ", "yes", "0"] {
        let cfg = parse(&format!(
            "QBITTORRENT_MODE=external\nQBITTORRENT_LOCAL_ENABLED={value}\n"
        ));
        assert_eq!(cfg.qbittorrent_mode, Mode::External, "value {value:?}");
        assert!(cfg.unknown.is_empty(), "value {value:?}: {:?}", cfg.unknown);
    }
}

// One canonical QBITTORRENT_PASSWORD; EXTERNAL_PASSWORD is a legacy
// alias adopted only when canonical is empty, dropped on render,
// canonical wins when both differ. Real installs carry both.
#[test]
fn qbittorrent_password_canonical_unifies_legacy_alias() {
    assert!(nyams_config::is_known_key("QBITTORRENT_EXTERNAL_PASSWORD"));
    assert!(!Config::known_keys().contains(&"QBITTORRENT_EXTERNAL_PASSWORD"));
    assert!(Config::known_keys().contains(&"QBITTORRENT_PASSWORD"));

    // Duplicate identical (user's .env): alias dropped, migration
    // flagged so start/save persists the dedupe.
    let cfg = parse(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_USERNAME=pedi\n\
         QBITTORRENT_EXTERNAL_PASSWORD=same-secret-1\n\
         QBITTORRENT_PASSWORD=same-secret-1\n",
    );
    assert_eq!(cfg.qbittorrent_password, "same-secret-1");
    assert!(cfg.legacy_qbittorrent_password_present);
    assert!(cfg.unknown.is_empty(), "unknown: {:?}", cfg.unknown);
    let rendered = cfg.render().unwrap();
    assert!(!rendered.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{rendered}");
    assert_eq!(rendered.matches("QBITTORRENT_PASSWORD=").count(), 1, "{rendered}");
    let again = parse(&rendered);
    assert_eq!(again.qbittorrent_password, "same-secret-1");
    assert!(!again.legacy_qbittorrent_password_present);
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("same-secret-1")),
        "warnings must never carry the value: {:?}",
        cfg.warnings
    );

    // Both set, differing: canonical wins in external mode too, in
    // either line order, and the warning says so without values.
    for text in [
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_PASSWORD=legacy-secret\nQBITTORRENT_PASSWORD=canonical-secret\n",
        "QBITTORRENT_MODE=external\nQBITTORRENT_PASSWORD=canonical-secret\nQBITTORRENT_EXTERNAL_PASSWORD=legacy-secret\n",
        "QBITTORRENT_MODE=local\nQBITTORRENT_EXTERNAL_PASSWORD=legacy-secret\nQBITTORRENT_PASSWORD=canonical-secret\n",
    ] {
        let cfg = parse(text);
        assert_eq!(cfg.qbittorrent_password, "canonical-secret", "{text}");
        assert!(cfg.legacy_qbittorrent_password_present);
        assert!(
            cfg.warnings
                .iter()
                .any(|w| w.contains("differs") && w.contains("QBITTORRENT_PASSWORD wins")),
            "warnings: {:?}",
            cfg.warnings
        );
        assert!(
            !cfg.warnings
                .iter()
                .any(|w| w.contains("legacy-secret") || w.contains("canonical-secret")),
            "warnings must never carry values: {:?}",
            cfg.warnings
        );
        let rendered = cfg.render().unwrap();
        assert!(!rendered.contains("legacy-secret"), "alias value dropped");
        assert!(!rendered.contains("QBITTORRENT_EXTERNAL_PASSWORD"));
    }

    // Only the legacy alias: adopted as canonical (external installs
    // from the Python era), then rendered under the canonical key.
    let cfg = parse(
        "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_USERNAME=pedi\n\
         QBITTORRENT_EXTERNAL_PASSWORD=legacy-only-secret\n",
    );
    assert_eq!(cfg.qbittorrent_password, "legacy-only-secret");
    assert!(cfg.legacy_qbittorrent_password_present);
    assert!(
        cfg.warnings.iter().any(|w| w.contains("adopted as QBITTORRENT_PASSWORD")),
        "warnings: {:?}",
        cfg.warnings
    );
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("QBITTORRENT_PASSWORD=\"legacy-only-secret\""));
    assert!(!rendered.contains("QBITTORRENT_EXTERNAL_PASSWORD"));

    // Canonical present but empty + legacy set: empty is not a
    // password, so the alias is still adopted.
    let cfg = parse("QBITTORRENT_PASSWORD=\nQBITTORRENT_EXTERNAL_PASSWORD=legacy-only-secret\n");
    assert_eq!(cfg.qbittorrent_password, "legacy-only-secret");

    let cfg = parse("QBITTORRENT_EXTERNAL_PASSWORD=\nQBITTORRENT_PASSWORD=canonical-secret\n");
    assert_eq!(cfg.qbittorrent_password, "canonical-secret");
    assert!(cfg.legacy_qbittorrent_password_present);
    assert!(!cfg.render().unwrap().contains("QBITTORRENT_EXTERNAL_PASSWORD"));

    let cfg = parse("QBITTORRENT_PASSWORD=canonical-secret\n");
    assert!(!cfg.legacy_qbittorrent_password_present);
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("QBITTORRENT_EXTERNAL_PASSWORD")),
        "warnings: {:?}",
        cfg.warnings
    );
}

// Doctor reuses this parser (duplicates read structurally).
#[test]
fn parse_env_duplicate_keys_structured() {
    let outcome = nyams_config::parse_env("A=1\nB=2\nA=3\nA=4\n", ".env");
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    assert_eq!(outcome.duplicate_keys, vec!["A".to_string(), "A".to_string()]);
    let a = outcome.entries.iter().find(|e| e.key == "A").unwrap();
    assert_eq!(a.value, "4");
}

// Service registry + XOR lift. Registry literals pinned identically
// in crates/compose/tests/compose.rs so copies cannot drift.

use nyams_config::MediaServer;

#[test]
fn media_registry_table_pinned() {
    let table: Vec<(&str, &str, u16, u16, &str, bool)> = nyams_config::MEDIA_SERVER_REGISTRY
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
    assert_eq!(nyams_config::MEDIA_PORT_CLUSTER_BASE, 8096);
    for key in [
        "MEDIA_SERVERS_ENABLED",
        "PRIMARY_MEDIA_SERVER",
        "JELLYFIN_PORT",
        "FERROFIN_PORT",
        "EMBY_PORT",
        "PLEX_PORT",
        "SILO_PORT",
    ] {
        assert!(Config::KNOWN_KEYS.contains(&key), "{key} not in schema");
        assert!(nyams_config::is_known_key(key), "{key} not known");
    }
    assert_eq!(
        nyams_config::lan_opt_in_services(),
        vec![
            "jellyfin", "ferrofin", "emby", "plex", "silo", "seerr", "sonarr", "radarr",
            "lidarr", "bazarr", "prowlarr", "qbittorrent", "sabnzbd", "flaresolverr", "holyarrs", "unarr", "scryer",
        ]
    );
}

#[test]
fn legacy_media_service_migrates_to_single_set_canonical_port() {
    // Every legacy single selection: one-element set, itself
    // primary, seeded with its canonical port (silo 8090, plex
    // 32400 — not the 8096 cluster), MEDIA_SERVICE mirrors primary.
    for (name, server, port) in [
        ("jellyfin", MediaServer::Jellyfin, 8096),
        ("ferrofin", MediaServer::Ferrofin, 8096),
        ("emby", MediaServer::Emby, 8096),
        ("plex", MediaServer::Plex, 32400),
        ("silo", MediaServer::Silo, 8090),
    ] {
        let cfg = parse(&format!("MEDIA_SERVICE={name}\n"));
        assert_eq!(cfg.effective_enabled_media_servers(), vec![server], "{name}");
        assert_eq!(cfg.local_media_servers(), vec![server], "{name}");
        assert_eq!(cfg.effective_primary_media_server(), Some(server), "{name}");
        assert_eq!(cfg.media_server_port(server), Some(port), "{name}");
        assert_eq!(cfg.media_service, name, "{name}");
        assert!(cfg.unknown.is_empty(), "{name}: {:?}", cfg.unknown);
        let rendered = cfg.render().unwrap();
        assert!(
            rendered.contains(&format!("MEDIA_SERVERS_ENABLED=\"{name}\"")),
            "{name}: {rendered}"
        );
        assert!(
            rendered.contains(&format!("PRIMARY_MEDIA_SERVER=\"{name}\"")),
            "{name}: {rendered}"
        );
        assert!(
            rendered.contains(&format!("{}=\"{port}\"", server.spec().port_key)),
            "{name}: {rendered}"
        );
        let again = parse(&rendered);
        assert_eq!(again.effective_enabled_media_servers(), vec![server]);
        assert_eq!(again.media_server_port(server), Some(port));
        assert_eq!(rendered, again.render().unwrap(), "{name} render stable");
    }
    let cfg = parse("");
    assert_eq!(cfg.effective_enabled_media_servers(), vec![MediaServer::Jellyfin]);
    assert_eq!(cfg.jellyfin_port, Some(8096));
    let cfg = Config::defaults(&ctx());
    assert_eq!(cfg.media_servers_enabled, Some(vec![MediaServer::Jellyfin]));
    assert_eq!(cfg.primary_media_server, Some(MediaServer::Jellyfin));
    assert_eq!(cfg.jellyfin_port, Some(8096));
}

#[test]
fn multiple_media_servers_concurrent_cluster_ports() {
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin,silo\nPRIMARY_MEDIA_SERVER=jellyfin\n",
    );
    assert_eq!(
        cfg.effective_enabled_media_servers(),
        vec![MediaServer::Jellyfin, MediaServer::Ferrofin, MediaServer::Silo]
    );
    assert_eq!(cfg.effective_primary_media_server(), Some(MediaServer::Jellyfin));
    assert_eq!(cfg.media_service, "jellyfin", "legacy mirror = primary");
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8096));
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8097));
    assert_eq!(cfg.media_server_port(MediaServer::Silo), Some(8098));
    let rendered = cfg.render().unwrap();
    for key in ["JELLYFIN_PORT=\"8096\"", "FERROFIN_PORT=\"8097\"", "SILO_PORT=\"8098\""] {
        assert!(rendered.contains(key), "{key} in {rendered}");
    }
    let again = parse(&rendered);
    assert_eq!(again.effective_media_server_ports().unwrap(), cfg.effective_media_server_ports().unwrap());
    // List order does not change allocation (primary first, then
    // registry order).
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=silo,ferrofin,jellyfin\nPRIMARY_MEDIA_SERVER=jellyfin\n",
    );
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8096));
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8097));
    assert_eq!(cfg.media_server_port(MediaServer::Silo), Some(8098));
    let cfg = parse("MEDIA_SERVERS_ENABLED=Jellyfin, Ferrofin\n");
    assert_eq!(cfg.effective_primary_media_server(), Some(MediaServer::Jellyfin));
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8097));
}

#[test]
fn primary_keeps_canonical_plex_keeps_32400() {
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin,silo\nPRIMARY_MEDIA_SERVER=ferrofin\n",
    );
    assert_eq!(cfg.media_service, "ferrofin");
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8096));
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8097));
    assert_eq!(cfg.media_server_port(MediaServer::Silo), Some(8098));
    // Primary Silo keeps its legacy 8090 bookmark; the 8096-family
    // clusters from 8096.
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=silo,jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=silo\n",
    );
    assert_eq!(cfg.media_server_port(MediaServer::Silo), Some(8090));
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8096));
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8097));
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin,emby,plex,silo\nPRIMARY_MEDIA_SERVER=jellyfin\n",
    );
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8096));
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8097));
    assert_eq!(cfg.media_server_port(MediaServer::Emby), Some(8098));
    assert_eq!(cfg.media_server_port(MediaServer::Plex), Some(32400));
    assert_eq!(cfg.media_server_port(MediaServer::Silo), Some(8099));
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=plex,jellyfin\nPRIMARY_MEDIA_SERVER=plex\n",
    );
    assert_eq!(cfg.media_server_port(MediaServer::Plex), Some(32400));
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8096));
}

#[test]
fn persisted_ports_never_move_and_reserve_while_disabled() {
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=jellyfin\nFERROFIN_PORT=19097\n",
    );
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(19097));
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8096));
    // Disabled server keeps its reservation: rendered, not handed
    // to a newly enabled server, restored on re-enable.
    let cfg = parse("MEDIA_SERVERS_ENABLED=jellyfin\nFERROFIN_PORT=8097\n");
    assert_eq!(cfg.ferrofin_port, Some(8097));
    assert!(cfg.render().unwrap().contains("FERROFIN_PORT=\"8097\""));
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,silo\nPRIMARY_MEDIA_SERVER=jellyfin\nFERROFIN_PORT=8097\n",
    );
    assert_eq!(
        cfg.media_server_port(MediaServer::Silo),
        Some(8098),
        "8097 is ferrofin's reservation even while disabled"
    );
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8097));
    // Duplicate persisted ports are an error naming both keys,
    // even when one server is disabled.
    let err = parse_err(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nJELLYFIN_PORT=8096\nFERROFIN_PORT=8096\n",
    );
    assert!(err.contains("JELLYFIN_PORT") && err.contains("FERROFIN_PORT"), "{err}");
    let err = parse_err(
        "MEDIA_SERVERS_ENABLED=jellyfin\nJELLYFIN_PORT=8096\nSILO_PORT=8096\n",
    );
    assert!(err.contains("SILO_PORT"), "{err}");
    // A disabled server's reservation can push a not-yet-allocated
    // primary off its canonical port rather than stealing it.
    let cfg = parse("MEDIA_SERVERS_ENABLED=jellyfin\nSILO_PORT=8096\n");
    assert_eq!(cfg.jellyfin_port, Some(8097));
    assert_eq!(cfg.silo_port, Some(8096));
    assert!(parse_err("FERROFIN_PORT=0\n").contains("random port"));
    assert!(parse_err("SILO_PORT=banana\n").contains("integer"));
    let cfg = parse("MEDIA_SERVICE=silo\nSILO_PORT=\n");
    assert_eq!(cfg.silo_port, Some(8090));
}

#[test]
fn allocator_skips_reserved_dashboard_and_local_services() {
    let cfg = parse(
        "NYAMS_DASHBOARD_PORT=8096\nMEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=jellyfin\n",
    );
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8097));
    assert_eq!(cfg.media_server_port(MediaServer::Ferrofin), Some(8098));
    let cfg = parse("NYAMS_DASHBOARD_PORT=8090\nMEDIA_SERVICE=silo\n");
    assert_eq!(cfg.media_server_port(MediaServer::Silo), Some(8091));
    // Explicit persisted port colliding with the dashboard is kept
    // (never silently moved) but warned about.
    let cfg = parse(
        "NYAMS_DASHBOARD_PORT=8096\nMEDIA_SERVERS_ENABLED=jellyfin\nJELLYFIN_PORT=8096\n",
    );
    assert_eq!(cfg.jellyfin_port, Some(8096));
    assert!(
        cfg.warnings.iter().any(|w| w.contains("collides with NYAMS_DASHBOARD_PORT")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn enabled_set_and_primary_validation() {
    let err = parse_err("MEDIA_SERVERS_ENABLED=jellyfin\nPRIMARY_MEDIA_SERVER=silo\n");
    assert!(err.contains(".env:2:PRIMARY_MEDIA_SERVER"), "{err}");
    assert!(err.contains("not in MEDIA_SERVERS_ENABLED"), "{err}");
    assert!(parse_err("MEDIA_SERVERS_ENABLED=jellyfin,jellyfin\n").contains("more than once"));
    assert!(parse_err("MEDIA_SERVERS_ENABLED=jellyfin,,silo\n").contains("empty entry"));
    assert!(parse_err("MEDIA_SERVERS_ENABLED=none,jellyfin\n").contains("cannot be combined"));
    assert!(parse_err("MEDIA_SERVERS_ENABLED=banana\n").contains("unknown media server"));
    assert!(parse_err("PRIMARY_MEDIA_SERVER=banana\n").contains("banana"));
    // Enabled set only: first listed is primary, unless an explicit
    // legacy MEDIA_SERVICE in the set says otherwise.
    let cfg = parse("MEDIA_SERVERS_ENABLED=ferrofin,jellyfin\n");
    assert_eq!(cfg.effective_primary_media_server(), Some(MediaServer::Ferrofin));
    assert_eq!(cfg.media_service, "ferrofin");
    let cfg = parse("MEDIA_SERVICE=silo\nMEDIA_SERVERS_ENABLED=jellyfin,silo\n");
    assert_eq!(cfg.effective_primary_media_server(), Some(MediaServer::Silo));
    assert_eq!(cfg.media_server_port(MediaServer::Silo), Some(8090));
    assert_eq!(cfg.media_server_port(MediaServer::Jellyfin), Some(8096));
    let cfg = parse("MEDIA_SERVICE=jellyfin\nPRIMARY_MEDIA_SERVER=ferrofin\n");
    assert_eq!(cfg.effective_enabled_media_servers(), vec![MediaServer::Ferrofin]);
    assert_eq!(cfg.media_service, "ferrofin");
    assert!(
        cfg.warnings.iter().any(|w| w.contains("supersedes MEDIA_SERVICE")),
        "{:?}",
        cfg.warnings
    );
    let cfg = parse(
        "MEDIA_SERVICE=jellyfin\nMEDIA_SERVERS_ENABLED=jellyfin,silo\nPRIMARY_MEDIA_SERVER=silo\n",
    );
    assert_eq!(cfg.effective_primary_media_server(), Some(MediaServer::Silo));
    assert_eq!(cfg.media_service, "silo");
    assert!(
        cfg.warnings.iter().any(|w| w.contains("superseded by PRIMARY_MEDIA_SERVER")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn empty_enabled_set_is_no_media_server() {
    for raw in ["MEDIA_SERVERS_ENABLED=\n", "MEDIA_SERVERS_ENABLED=none\n"] {
        let cfg = parse(raw);
        assert!(cfg.effective_enabled_media_servers().is_empty(), "{raw}");
        assert!(cfg.local_media_servers().is_empty(), "{raw}");
        assert_eq!(cfg.effective_primary_media_server(), None, "{raw}");
        assert!(!cfg.media_server_enabled, "rollback-safe: {raw}");
        let again = parse(&cfg.render().unwrap());
        assert!(again.effective_enabled_media_servers().is_empty(), "{raw}");
        assert!(!again.media_server_enabled, "{raw}");
    }
    assert!(parse_err("MEDIA_SERVERS_ENABLED=none\nPRIMARY_MEDIA_SERVER=jellyfin\n")
        .contains("not in MEDIA_SERVERS_ENABLED"));
    let cfg = parse("MEDIA_SERVER_ENABLED=true\nMEDIA_SERVERS_ENABLED=none\n");
    assert!(!cfg.media_server_enabled);
    assert!(
        cfg.warnings.iter().any(|w| w.contains("forced off")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn global_toggle_and_external_mode_gate_local_set() {
    // Dormant (global toggle off): set is remembered, nothing
    // media runs locally.
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=jellyfin\nMEDIA_SERVER_ENABLED=false\n",
    );
    assert_eq!(cfg.effective_enabled_media_servers().len(), 2);
    assert!(cfg.local_media_servers().is_empty());
    // External mode is primary-only: secondary still runs locally.
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=jellyfin\nMEDIA_SERVER_MODE=external\nMEDIA_SERVER_EXTERNAL_URL=http://127.0.0.1:8096\n",
    );
    assert_eq!(cfg.effective_enabled_media_servers().len(), 2);
    assert_eq!(cfg.local_media_servers(), vec![MediaServer::Ferrofin]);
    assert!(
        cfg.warnings.iter().any(|w| w.contains("MEDIA_SERVER_MODE=external")
            && w.contains("primary media server only")
            && w.contains("still run locally")),
        "{:?}",
        cfg.warnings
    );
    // External primary is whichever server is primary, not the
    // first enabled: ferrofin primary => jellyfin runs locally.
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=ferrofin\nMEDIA_SERVER_MODE=external\nMEDIA_SERVER_EXTERNAL_URL=http://127.0.0.1:8096\n",
    );
    assert_eq!(cfg.local_media_servers(), vec![MediaServer::Jellyfin]);
    // A lone external primary runs nothing locally (legacy
    // MEDIA_SERVICE spelling included), and dormant beats
    // external: still nothing local, set remembered.
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin\nMEDIA_SERVER_MODE=external\nMEDIA_SERVER_EXTERNAL_URL=http://127.0.0.1:8096\n",
    );
    assert!(cfg.local_media_servers().is_empty());
    let cfg = parse(
        "MEDIA_SERVICE=plex\nMEDIA_SERVER_MODE=external\nMEDIA_SERVER_EXTERNAL_URL=http://127.0.0.1:32400\n",
    );
    assert!(cfg.local_media_servers().is_empty());
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=jellyfin\nMEDIA_SERVER_ENABLED=false\nMEDIA_SERVER_MODE=external\nMEDIA_SERVER_EXTERNAL_URL=http://127.0.0.1:8096\n",
    );
    assert_eq!(cfg.effective_enabled_media_servers().len(), 2);
    assert!(cfg.local_media_servers().is_empty());
    // Ferrofin warnings fire when it is enabled at all, not only
    // as primary/legacy selection.
    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nPRIMARY_MEDIA_SERVER=jellyfin\n",
    );
    assert!(cfg.warnings.iter().any(|w| w.contains("AniDB")), "{:?}", cfg.warnings);
    assert!(
        cfg.warnings.iter().any(|w| w.contains("without authentication")),
        "{:?}",
        cfg.warnings
    );
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("ferrofin:latest") && w.contains("one-way")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn lan_defaults_follow_enabled_set() {
    // Unset LAN_SERVICES: every enabled media server, plus Seerr
    // only when enabled. Admin UIs never default to LAN.
    let cfg = parse("MEDIA_SERVERS_ENABLED=jellyfin,ferrofin,silo\n");
    let lan = cfg.effective_lan_services().unwrap();
    assert_eq!(
        lan,
        ["ferrofin", "jellyfin", "silo"].iter().map(|s| s.to_string()).collect()
    );
    let cfg = parse("MEDIA_SERVERS_ENABLED=jellyfin,ferrofin,silo\nSEERR_ENABLED=true\n");
    assert!(cfg.effective_lan_services().unwrap().contains("seerr"));
    let cfg = parse("MEDIA_SERVICE=silo\n");
    assert_eq!(
        cfg.effective_lan_services().unwrap(),
        ["silo"].iter().map(|s| s.to_string()).collect()
    );
    // Explicit none = loopback-only; explicit list verbatim,
    // including a disabled media server (applies on re-enable).
    let cfg = parse("MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nLAN_SERVICES=none\n");
    assert!(cfg.effective_lan_services().unwrap().is_empty());
    let cfg = parse("MEDIA_SERVERS_ENABLED=jellyfin\nLAN_SERVICES=ferrofin,sonarr\n");
    assert_eq!(
        cfg.effective_lan_services().unwrap(),
        ["ferrofin", "sonarr"].iter().map(|s| s.to_string()).collect()
    );
    assert!(
        cfg.warnings.iter().any(|w| w.contains("admin UI")),
        "sonarr LAN warning: {:?}",
        cfg.warnings
    );
    let err = parse_err("LAN_SERVICES=jellyfin,nope\n");
    assert!(err.contains(".env:1:LAN_SERVICES") && err.contains("nope"), "{err}");
    assert!(parse_err("LAN_SERVICES=none,jellyfin\n").contains("cannot be combined"));
}

#[test]
fn set_media_servers_atomic_toggle_path() {
    let mut cfg = parse("MEDIA_SERVICE=jellyfin\n");
    // Enable Ferrofin+Silo alongside: cluster ports allocated and
    // persisted, primary and legacy mirror unchanged.
    cfg.set_media_servers(
        vec![MediaServer::Jellyfin, MediaServer::Ferrofin, MediaServer::Silo],
        Some(MediaServer::Jellyfin),
    )
    .unwrap();
    assert_eq!(cfg.ferrofin_port, Some(8097));
    assert_eq!(cfg.silo_port, Some(8098));
    assert_eq!(cfg.media_service, "jellyfin");
    cfg.set_media_servers(
        vec![MediaServer::Jellyfin, MediaServer::Ferrofin, MediaServer::Silo],
        Some(MediaServer::Silo),
    )
    .unwrap();
    assert_eq!(cfg.media_service, "silo");
    assert_eq!(cfg.jellyfin_port, Some(8096));
    assert_eq!(cfg.silo_port, Some(8098), "persisted port survives primary switch");
    cfg.set_media_servers(vec![MediaServer::Silo], None).unwrap();
    assert_eq!(cfg.effective_primary_media_server(), Some(MediaServer::Silo));
    assert_eq!(cfg.ferrofin_port, Some(8097));
    assert_eq!(cfg.jellyfin_port, Some(8096));
    assert!(cfg
        .set_media_servers(vec![MediaServer::Jellyfin], Some(MediaServer::Silo))
        .is_err());
    assert!(cfg
        .set_media_servers(vec![MediaServer::Jellyfin, MediaServer::Jellyfin], None)
        .is_err());
    cfg.set_media_servers(vec![], None).unwrap();
    assert!(!cfg.media_server_enabled);
    assert!(cfg.effective_enabled_media_servers().is_empty());
    let mut cfg = parse("MEDIA_SERVICE=plex\n");
    assert!(!cfg.migrate_media_servers().unwrap(), "already migrated at parse");
}

#[test]
fn media_vaapi_auto_on_off() {
    // Default auto: /dev/dri passthrough only when the host has one
    // (resolved by the caller, never in pure compose render).
    let cfg = parse("");
    assert_eq!(cfg.media_vaapi, "auto");
    assert!(Config::KNOWN_KEYS.contains(&"MEDIA_VAAPI"));
    for (raw, want) in [
        ("MEDIA_VAAPI=auto\n", "auto"),
        ("MEDIA_VAAPI=ON\n", "on"),
        ("MEDIA_VAAPI=true\n", "on"),
        ("MEDIA_VAAPI=yes\n", "on"),
        ("MEDIA_VAAPI=1\n", "on"),
        ("MEDIA_VAAPI=Off\n", "off"),
        ("MEDIA_VAAPI=false\n", "off"),
        ("MEDIA_VAAPI=0\n", "off"),
    ] {
        assert_eq!(parse(raw).media_vaapi, want, "{raw}");
    }
    let cfg = parse("MEDIA_VAAPI=on\n");
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("MEDIA_VAAPI=\"on\""), "{rendered}");
    assert_eq!(parse(&rendered).media_vaapi, "on");
    let err = parse_err("MEDIA_VAAPI=banana\n");
    assert!(err.contains("MEDIA_VAAPI"), "{err}");
    // Forced on with neither Jellyfin nor Ferrofin enabled warns
    // (it would silently do nothing); with one enabled it does not.
    let cfg = parse("MEDIA_SERVERS_ENABLED=plex\nMEDIA_VAAPI=on\n");
    assert!(
        cfg.warnings.iter().any(|w| w.contains("MEDIA_VAAPI=on")),
        "{:?}",
        cfg.warnings
    );
    let cfg = parse("MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\nMEDIA_VAAPI=on\n");
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("MEDIA_VAAPI=on but")),
        "{:?}",
        cfg.warnings
    );
    let cfg = parse("MEDIA_SERVICE=ferrofin\nMEDIA_VAAPI=on\n");
    assert_eq!(cfg.media_vaapi, "on");
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("ferrofin:latest") && w.contains("one-way")),
        "{:?}",
        cfg.warnings
    );
}

// ------------------------------------------------ Connections + manifest

use nyams_config::{
    parse_connections, providers_for, render_connections, resolve_connections, service_manifest,
    service_roles, ConnectionSource, FormFieldType, Role, CATALOG_SERVICES, MEDIA_SERVER_REGISTRY,
    ROLE_PROVIDERS, SERVICE_MANIFESTS, SERVICE_REGISTRY,
};
use std::collections::BTreeSet;

fn choice<'a>(
    choices: &'a [nyams_config::ConnectionChoice],
    dependent: &str,
    role: Role,
) -> &'a nyams_config::ConnectionChoice {
    choices
        .iter()
        .find(|c| c.dependent == dependent && c.role == role)
        .unwrap_or_else(|| panic!("no choice for {dependent}.{}", role.as_str()))
}

#[test]
fn catalog_is_media_plus_service_registry_minus_non_catalog() {
    let mut expected: BTreeSet<&str> = MEDIA_SERVER_REGISTRY.iter().map(|s| s.name).collect();
    expected.extend(
        SERVICE_REGISTRY
            .iter()
            .map(|s| s.name)
            .filter(|n| !matches!(*n, "watchtower" | "gluetun")),
    );
    assert_eq!(CATALOG_SERVICES.iter().copied().collect::<BTreeSet<_>>(), expected);
    assert_eq!(CATALOG_SERVICES.len(), expected.len(), "no duplicates");
    for service in CATALOG_SERVICES {
        assert!(service_roles(service).is_some(), "{service} has roles");
    }
    assert!(service_roles("watchtower").is_some(), "registry row exists");
    assert!(service_manifest("watchtower").is_none(), "but no catalog manifest");
    assert!(service_manifest("gluetun").is_none());
}

#[test]
fn role_model_every_provider_implements_and_every_dependency_resolvable() {
    // Every provider's backing services exist and declare the role
    // (the `arr` group members each declare arr-stack).
    for provider in ROLE_PROVIDERS {
        assert!(!provider.services.is_empty(), "{}", provider.provider);
        for service in provider.services {
            let (implements, _) = service_roles(service)
                .unwrap_or_else(|| panic!("provider service {service} unknown"));
            assert!(
                implements.contains(&provider.role),
                "{service} must declare implements {}",
                provider.role.as_str()
            );
            assert!(CATALOG_SERVICES.contains(service), "{service} in catalog");
        }
    }
    // Every role has at least one provider; every dependency's
    // supported list names real providers of that role; no service
    // depends on a role it implements (self-wiring is not a choice).
    for role in Role::ALL {
        assert!(!providers_for(role).is_empty(), "{}", role.as_str());
        assert_eq!(Role::from_name(role.as_str()), Some(role));
    }
    for service in CATALOG_SERVICES {
        let (implements, dependencies) = service_roles(service).unwrap();
        let mut seen = BTreeSet::new();
        for dependency in dependencies {
            assert!(seen.insert(dependency.role), "{service} duplicate dependency");
            assert!(
                !implements.contains(&dependency.role),
                "{service} depends on a role it implements"
            );
            for supported in dependency.supported {
                assert!(
                    providers_for(dependency.role)
                        .iter()
                        .any(|p| p.provider == *supported),
                    "{service} supported {supported} is not a {} provider",
                    dependency.role.as_str()
                );
            }
        }
    }
    // The six roles are all actually used on both sides.
    for role in Role::ALL {
        assert!(
            CATALOG_SERVICES.iter().any(|s| service_roles(s).unwrap().0.contains(&role)),
            "nobody implements {}",
            role.as_str()
        );
        assert!(
            CATALOG_SERVICES
                .iter()
                .any(|s| service_roles(s).unwrap().1.iter().any(|d| d.role == role))
                || role == Role::Requests
                || role == Role::Subtitles,
            "nobody depends on {}",
            role.as_str()
        );
    }
}

#[test]
fn connections_parse_validate_and_render_canonical() {
    let pins = parse_connections(" bazarr.arr-stack = arr , SEERR.Media-Server=Ferrofin ").unwrap();
    assert_eq!(pins.len(), 2);
    assert_eq!(
        render_connections(&pins),
        "bazarr.arr-stack=arr,seerr.media-server=ferrofin",
        "catalog order regardless of entry order"
    );
    assert_eq!(parse_connections("").unwrap(), vec![]);
    assert_eq!(parse_connections("  ").unwrap(), vec![]);
    for (raw, needle) in [
        ("seerr.media-server", "not <dependent>.<role>=<provider>"),
        ("nope.media-server=jellyfin", "not a known service"),
        ("watchtower.media-server=jellyfin", "not a catalog service"),
        ("seerr.bogus=jellyfin", "role \"bogus\" is unknown"),
        ("jellyfin.media-server=plex", "does not depend on media-server"),
        ("seerr.media-server=sonarr", "does not implement media-server"),
        ("seerr.media-server=silo", "cannot wire seerr to media-server provider \"silo\""),
        ("seerr.arr-stack=scryer", "cannot wire seerr to arr-stack provider \"scryer\""),
        ("recyclarr.arr-stack=holyarrs", "supported: arr"),
        (
            "seerr.media-server=jellyfin,seerr.media-server=plex",
            "pins seerr.media-server more than once",
        ),
        ("seerr.media-server=jellyfin,", "empty entry"),
    ] {
        let err = parse_connections(raw).expect_err(raw);
        assert!(err.contains(needle), "{raw}: {err}");
    }
}

#[test]
fn connections_config_key_compat_and_round_trip() {
    // Absent key: omitted on render (existing .env byte-identical),
    // every dependent follows defaults.
    let cfg = parse("SEERR_ENABLED=true\n");
    assert_eq!(cfg.connections, "");
    assert!(!cfg.render().unwrap().contains("CONNECTIONS"));
    assert!(nyams_config::is_known_key("CONNECTIONS"));

    let cfg = parse(
        "MEDIA_SERVERS_ENABLED=jellyfin,ferrofin\n\
         PRIMARY_MEDIA_SERVER=jellyfin\n\
         SEERR_ENABLED=true\n\
         CONNECTIONS=seerr.media-server=ferrofin\n",
    );
    assert_eq!(cfg.connections, "seerr.media-server=ferrofin");
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("CONNECTIONS=\"seerr.media-server=ferrofin\""), "{rendered}");
    assert_eq!(parse(&rendered).connections, cfg.connections);

    let err = parse_err("CONNECTIONS=seerr.media-server=silo\n");
    assert!(err.contains(".env:1:CONNECTIONS"), "{err}");
    assert!(err.contains("cannot wire seerr"), "{err}");
}

#[test]
fn resolver_defaults_follow_primary_and_first_enabled() {
    let enabled: BTreeSet<&str> = [
        "jellyfin", "ferrofin", "sonarr", "radarr", "prowlarr", "qbittorrent", "sabnzbd",
        "bazarr", "seerr",
    ]
    .into_iter()
    .collect();
    let choices = resolve_connections(&enabled, Some("ferrofin"), "arr", &[]);
    let seerr_media = choice(&choices, "seerr", Role::MediaServer);
    assert_eq!(seerr_media.provider, Some("ferrofin"));
    assert_eq!(seerr_media.source, ConnectionSource::Primary);
    assert_eq!(seerr_media.warning, None);
    assert_eq!(choice(&choices, "seerr", Role::ArrStack).provider, Some("arr"));
    assert_eq!(choice(&choices, "bazarr", Role::MediaServer).provider, Some("ferrofin"));
    // No primary key for download/indexer: first enabled in table order.
    let sonarr_dl = choice(&choices, "sonarr", Role::DownloadClient);
    assert_eq!(sonarr_dl.provider, Some("qbittorrent"));
    assert_eq!(sonarr_dl.source, ConnectionSource::FirstEnabled);
    assert_eq!(choice(&choices, "sonarr", Role::Indexer).provider, Some("prowlarr"));
    assert_eq!(choice(&choices, "prowlarr", Role::ArrStack).provider, Some("arr"));
    // Disabled dependents produce no choices.
    assert!(choices.iter().all(|c| c.dependent != "holyarrs"));
    assert!(choices.iter().all(|c| c.dependent != "jellyfin"), "no dependencies");
}

#[test]
fn resolver_pin_wins_and_disabled_pin_falls_back_with_warning() {
    let enabled: BTreeSet<&str> = ["jellyfin", "ferrofin", "sonarr", "seerr", "sabnzbd"]
        .into_iter()
        .collect();
    let pins = parse_connections("seerr.media-server=jellyfin,sonarr.download-client=qbittorrent")
        .unwrap();
    let choices = resolve_connections(&enabled, Some("ferrofin"), "arr", &pins);
    let seerr_media = choice(&choices, "seerr", Role::MediaServer);
    assert_eq!(seerr_media.provider, Some("jellyfin"), "pin beats primary");
    assert_eq!(seerr_media.source, ConnectionSource::Override);
    // qBittorrent pinned but disabled: kept, warned, SABnzbd used.
    let sonarr_dl = choice(&choices, "sonarr", Role::DownloadClient);
    assert_eq!(sonarr_dl.provider, Some("sabnzbd"));
    assert_eq!(sonarr_dl.source, ConnectionSource::FirstEnabled);
    let warning = sonarr_dl.warning.as_deref().unwrap();
    assert!(warning.contains("qbittorrent is not enabled"), "{warning}");
    assert!(warning.contains("kept for re-enable"), "{warning}");
}

#[test]
fn resolver_unsupported_primary_never_silently_substitutes_for_seerr() {
    // Silo primary + Jellyfin secondary + Seerr: reconcile refuses;
    // resolver must say no provider, not quietly pick Jellyfin.
    let enabled: BTreeSet<&str> = ["silo", "jellyfin", "sonarr", "seerr", "bazarr"]
        .into_iter()
        .collect();
    let choices = resolve_connections(&enabled, Some("silo"), "arr", &[]);
    let seerr_media = choice(&choices, "seerr", Role::MediaServer);
    assert_eq!(seerr_media.provider, None);
    assert_eq!(seerr_media.source, ConnectionSource::None);
    let warning = seerr_media.warning.as_deref().unwrap();
    assert!(warning.contains("silo cannot be wired into seerr"), "{warning}");
    assert!(warning.contains("CONNECTIONS=seerr.media-server="), "{warning}");
    assert!(warning.contains("no secondary is substituted"), "{warning}");
    // Bazarr media integration: same refusal.
    assert_eq!(choice(&choices, "bazarr", Role::MediaServer).provider, None);
    // ...but an explicit pin fixes Seerr without changing primary.
    let pins = parse_connections("seerr.media-server=jellyfin").unwrap();
    let choices = resolve_connections(&enabled, Some("silo"), "arr", &pins);
    assert_eq!(choice(&choices, "seerr", Role::MediaServer).provider, Some("jellyfin"));
}

#[test]
fn resolver_arr_primary_states() {
    // HolyArrs primary: Seerr follows it; Bazarr/Recyclarr cannot,
    // and fall back to the original Arr with a warning (what
    // reconcile already does), never silently.
    let enabled: BTreeSet<&str> =
        ["jellyfin", "sonarr", "radarr", "holyarrs", "seerr", "bazarr", "recyclarr"]
            .into_iter()
            .collect();
    let choices = resolve_connections(&enabled, Some("jellyfin"), "holyarrs", &[]);
    assert_eq!(choice(&choices, "seerr", Role::ArrStack).provider, Some("holyarrs"));
    assert_eq!(choice(&choices, "seerr", Role::ArrStack).source, ConnectionSource::Primary);
    let bazarr_arr = choice(&choices, "bazarr", Role::ArrStack);
    assert_eq!(bazarr_arr.provider, Some("arr"));
    assert!(bazarr_arr.warning.as_deref().unwrap().contains("holyarrs cannot be wired into bazarr"));
    assert_eq!(choice(&choices, "recyclarr", Role::ArrStack).provider, Some("arr"));

    // Scryer primary: Seerr has no Scryer integration at all.
    let enabled: BTreeSet<&str> = ["jellyfin", "sonarr", "scryer", "seerr"].into_iter().collect();
    let choices = resolve_connections(&enabled, Some("jellyfin"), "scryer", &[]);
    let seerr_arr = choice(&choices, "seerr", Role::ArrStack);
    assert_eq!(seerr_arr.provider, None);
    assert!(seerr_arr.warning.as_deref().unwrap().contains("scryer cannot be wired into seerr"));

    // Primary Arr declared but disabled: warn + first enabled,
    // matching primary-Arr reconcile ("original Arr keeps running").
    let enabled: BTreeSet<&str> = ["jellyfin", "sonarr", "seerr"].into_iter().collect();
    let choices = resolve_connections(&enabled, Some("jellyfin"), "holyarrs", &[]);
    let seerr_arr = choice(&choices, "seerr", Role::ArrStack);
    assert_eq!(seerr_arr.provider, Some("arr"));
    assert_eq!(seerr_arr.source, ConnectionSource::FirstEnabled);
    assert!(seerr_arr.warning.as_deref().unwrap().contains("holyarrs is not enabled"));
}

#[test]
fn resolver_required_missing_warns_optional_missing_is_quiet() {
    let enabled: BTreeSet<&str> = ["seerr", "sonarr"].into_iter().collect();
    let choices = resolve_connections(&enabled, None, "arr", &[]);
    let seerr_media = choice(&choices, "seerr", Role::MediaServer);
    assert_eq!(seerr_media.provider, None);
    assert!(seerr_media.required);
    assert!(
        seerr_media.warning.as_deref().unwrap().contains("needs a media-server provider"),
        "{:?}",
        seerr_media.warning
    );
    // Sonarr without downloader/indexer still monitors: quiet None.
    let sonarr_dl = choice(&choices, "sonarr", Role::DownloadClient);
    assert_eq!(sonarr_dl.provider, None);
    assert!(!sonarr_dl.required);
    assert_eq!(sonarr_dl.warning, None);
    // `arr` provider counts enabled via Sonarr alone.
    assert_eq!(choice(&choices, "seerr", Role::ArrStack).provider, Some("arr"));
}

#[test]
fn config_resolve_connections_membership_and_warnings() {
    // Dormant media provides nothing; Seerr warning surfaces in
    // config warnings (Settings), load does not fail.
    let cfg = parse("MEDIA_SERVER_ENABLED=false\nSEERR_ENABLED=true\n");
    let choices = cfg.resolve_connections().unwrap();
    assert_eq!(choice(&choices, "seerr", Role::MediaServer).provider, None);
    assert!(
        cfg.warnings.iter().any(|w| w.contains("needs a media-server provider")),
        "{:?}",
        cfg.warnings
    );
    // Default stack: no connection warnings at all.
    let cfg = parse("");
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("CONNECTIONS") || w.contains("provider")),
        "{:?}",
        cfg.warnings
    );
    let choices = cfg.resolve_connections().unwrap();
    assert_eq!(choice(&choices, "sonarr", Role::DownloadClient).provider, Some("qbittorrent"));
    // External-mode service still provides (reconcile wires it).
    let cfg = parse("QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n");
    let choices = cfg.resolve_connections().unwrap();
    assert_eq!(choice(&choices, "sonarr", Role::DownloadClient).provider, Some("qbittorrent"));
}

#[test]
fn manifest_completeness_every_catalog_service() {
    assert_eq!(SERVICE_MANIFESTS.len(), CATALOG_SERVICES.len());
    for service in CATALOG_SERVICES {
        let manifest = service_manifest(service)
            .unwrap_or_else(|| panic!("{service} has no manifest"));
        assert_eq!(manifest.service, *service);
        assert!(!manifest.label.is_empty(), "{service} label");
        assert!(!manifest.summary.is_empty(), "{service} summary");
        assert!(!manifest.form_fields.is_empty(), "{service} form fields");
        assert!(manifest.resources.ram_mib_typical > 0, "{service} ram");
        assert!(
            manifest.resources.ram_mib_peak >= manifest.resources.ram_mib_typical,
            "{service} peak >= typical"
        );
        assert!(manifest.resources.disk_mib_typical > 0, "{service} disk");
        assert!(!manifest.resources.note.is_empty(), "{service} resources note");
        assert!(!manifest.migration.note.is_empty(), "{service} migration note");
        assert!(manifest.grade.level <= 8, "{service} grade in 0..=8");
        if manifest.grade.level < 8 {
            assert!(
                !manifest.grade.untested.is_empty(),
                "{service} below grade 8 must name what is untested"
            );
        }
        let badge = manifest.grade.badge();
        assert!(badge.starts_with(&format!("Grade {}", manifest.grade.level)), "{badge}");
        if let Some(date) = manifest.grade.checked_on {
            assert!(manifest.grade.checked());
            assert!(badge.contains(&format!("checked {date}")), "{badge}");
            // ISO date shape, not a vague claim.
            assert_eq!(date.len(), 10, "{service} checked_on {date}");
            assert_eq!(&date[4..5], "-");
            assert_eq!(&date[7..8], "-");
        }
        if !manifest.grade.untested.is_empty() {
            assert!(badge.contains("untested:"), "{badge}");
        }
    }
    // No manifest for non-catalog names, case-insensitive lookup.
    assert!(service_manifest("nope").is_none());
    assert_eq!(service_manifest(" Jellyfin ").unwrap().service, "jellyfin");
}

#[test]
fn manifest_form_fields_are_real_keys_with_honest_secret_and_default() {
    let defaults = Config::defaults(&ctx());
    let rendered = defaults.render().unwrap();
    for manifest in SERVICE_MANIFESTS {
        let mut seen = BTreeSet::new();
        for f in manifest.form_fields {
            assert!(seen.insert(f.key), "{} duplicate field {}", manifest.service, f.key);
            assert!(
                Config::KNOWN_KEYS.contains(&f.key),
                "{}.{} is not a schema key",
                manifest.service,
                f.key
            );
            assert_eq!(
                f.secret,
                Config::is_secret_key(f.key),
                "{}.{} secret flag must match schema redaction",
                manifest.service,
                f.key
            );
            assert!(!f.label.is_empty() && !f.hint.is_empty(), "{}.{}", manifest.service, f.key);
            match f.field_type {
                FormFieldType::Options => {
                    assert!(f.options.len() >= 2, "{}.{} options", manifest.service, f.key);
                    let default = f.default.expect("options field has a default");
                    assert!(f.options.contains(&default), "{}.{} default in options", manifest.service, f.key);
                }
                FormFieldType::Random => {
                    assert!(f.secret, "{}.{} random is secret", manifest.service, f.key);
                    assert_eq!(f.default, None, "{}.{} random has no static default", manifest.service, f.key);
                    assert!(!f.required, "{}.{} random is generated, not required", manifest.service, f.key);
                }
                FormFieldType::Password => {
                    assert!(f.secret, "{}.{} password is secret", manifest.service, f.key);
                }
                _ => assert!(f.options.is_empty(), "{}.{} options only on options fields", manifest.service, f.key),
            }
            if f.required {
                assert!(f.default.is_some(), "{}.{} required implies default", manifest.service, f.key);
            }
            // Static defaults match the real config default render.
            if let Some(default) = f.default {
                let line = format!("{}=\"{}\"", f.key, default);
                assert!(
                    rendered.contains(&line),
                    "{}.{} manifest default {default:?} != config default; render lacks {line}",
                    manifest.service,
                    f.key
                );
            }
        }
    }
}

#[test]
fn manifest_migration_and_grade_honesty_spot_checks() {
    use nyams_config::MigrationKind;
    // Alt Arr stacks: no import exists, and the manifest says so.
    for service in ["holyarrs", "unarr", "scryer"] {
        let m = service_manifest(service).unwrap();
        assert_eq!(m.migration.kind, MigrationKind::None, "{service}");
        assert!(m.migration.note.contains("No library"), "{service}: {}", m.migration.note);
        assert!(!m.migration.checked, "{service} migration untested");
        assert!(m.grade.level <= 2, "{service} grade stays low until switch verified");
        assert!(!m.grade.checked(), "{service} not checked on a real stack yet");
    }
    // Silo/Scryer dependents gap is on the card, not discovered later.
    assert!(service_manifest("silo").unwrap().summary.contains("no Seerr"));
    assert!(service_manifest("scryer").unwrap().migration.note.contains("Seerr"));
    // Ferrofin copy is one-way and untested as a switch.
    let ferrofin = service_manifest("ferrofin").unwrap();
    assert_eq!(ferrofin.migration.kind, MigrationKind::Copy);
    assert!(ferrofin.migration.note.contains("one-way"));
    assert!(!ferrofin.migration.checked);
}

#[test]
fn alt_arr_host_port_resolves_persisted_or_canonical() {
    // Regression: compose/dashboard published Scryer on canonical
    // 8181 while verifier/doctor/wiring hardcoded 8082, so every
    // start exited 1 with all containers up. One resolution now:
    // persisted SCRYER_PORT/HOLYARRS_PORT wins, else canonical.
    let cfg = Config::defaults(&ctx());
    assert_eq!(cfg.scryer_port, None);
    assert_eq!(cfg.scryer_host_port(), 8181);
    assert_eq!(cfg.holyarrs_host_port(), 6262);
    assert_eq!(
        nyams_config::service_spec("scryer").unwrap().canonical_host_port,
        Some(nyams_config::SCRYER_CANONICAL_HOST_PORT)
    );
    let cfg = parse("SCRYER_PORT=9999\nHOLYARRS_PORT=7777\n");
    assert_eq!(cfg.scryer_host_port(), 9999, "persisted allocation respected");
    assert_eq!(cfg.holyarrs_host_port(), 7777);
    assert_eq!(nyams_config::resolved_host_port("scryer", None), Some(8181));
    assert_eq!(nyams_config::resolved_host_port("scryer", Some(9999)), Some(9999));
    assert_eq!(nyams_config::resolved_host_port("unpackerr", None), None);
}

#[test]
fn holyarrs_api_key_format_and_fakeip_flag_roundtrip() {
    let key = nyams_config::generate_holyarrs_api_key().unwrap();
    assert!(key.starts_with("hak_"), "{key}");
    assert_eq!(key.len(), 4 + 43, "{key}");
    assert!(
        key[4..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "{key}"
    );
    let cfg = parse("HOLYARRS_ALLOW_FAKEIP=true\n");
    assert!(cfg.holyarrs_allow_fakeip);
    let rendered = cfg.render().unwrap();
    assert!(rendered.contains("HOLYARRS_ALLOW_FAKEIP"), "{rendered}");
    assert!(parse(&rendered).holyarrs_allow_fakeip);
}
