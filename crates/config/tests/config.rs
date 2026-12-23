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
    // Shape of the user's live install: host-net era, external qBit,
    // watchtower on, short password, legacy username present.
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
    // validate() runs twice on load path: warning exactly once.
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
    // User-only userinfo is still userinfo.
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
    // Double-quoted $$ unescapes (compose compat); single-quoted is literal.
    let cfg = parse("NYAMS_ADMIN_PASSWORD=\"pa$$word\"\n");
    assert_eq!(cfg.admin_password, "pa$word");
    let cfg = parse("NYAMS_ADMIN_PASSWORD='pa$$word'\n");
    assert_eq!(cfg.admin_password, "pa$$word");
    // ${} rejected everywhere, no interpolation.
    assert!(parse_err("NYAMS_ADMIN_PASSWORD=\"a${HOME}b\"\n").contains("interpolation"));
    // Inline comment only after whitespace; # inside quotes kept.
    let cfg = parse("TZ=Asia/Tehran # home\nVPN_USER=\"a#b\"\n");
    assert_eq!(cfg.tz, "Asia/Tehran");
    assert_eq!(cfg.vpn_user, "a#b");
    // export prefix, spaces around =, value containing =.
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
    // Deterministic: rendering twice is byte-identical.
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
    // Symlinked target refused.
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

// All 23 legacy/external keys doctor used to flag as unknown: they
// parse, map to fields, and are known — no unknown-key noise.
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
    // Round-trip keeps them all known.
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

// NYAMS_DASHBOARD_AUTOSTART is known (autostart module owns it via
// unknown) — preserved, but never an "unknown key" warning.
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
    // Legacy true, no marker: off + note.
    let cfg = parse("WATCHTOWER_ENABLED=true\n");
    assert!(!cfg.watchtower_enabled);
    assert!(cfg.warnings.iter().any(|w| w.contains("migrated to false")));
    assert!(cfg.render().unwrap().contains("WATCHTOWER_ENABLED=\"false\""));
    // Deliberate opt-in: stays on, no migration note.
    let cfg = parse("WATCHTOWER_ENABLED=true\nWATCHTOWER_OPT_IN=true\n");
    assert!(cfg.watchtower_enabled && cfg.watchtower_opt_in);
    assert!(!cfg.warnings.iter().any(|w| w.contains("migrated")));
    // Marker alone does not enable.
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
    // Helper is idempotent for stack code calling it on start.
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
    // Config method uses MEDIA_DIRECTORY.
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

    // One half alone, TRaSH tree, and missing dir are not custom.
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
}

#[test]
fn export_tab_and_escaped_dollar() {
    let cfg = parse("export\tPUID=1005\nNYAMS_ADMIN_PASSWORD=\"pa\\$word\"\n");
    assert_eq!(cfg.puid, 1005);
    assert_eq!(cfg.admin_password, "pa$word");
}

#[test]
fn env_override_not_persisted_on_save() {
    // Simulate apply_env's record: runtime value is the env value,
    // render must write the file value back; an explicit change
    // after load does persist.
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

    // FIFO: must refuse immediately, never block on read.
    let fifo = dir.join("fifo.env");
    let ok = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success();
    assert!(ok);
    let err = Config::load(&fifo).unwrap_err().to_string();
    assert!(err.contains("not a regular file"), "{err}");

    // Oversized: cap enforced before reading/parsing.
    let big = dir.join("big.env");
    std::fs::write(&big, "PUID=1000\n".repeat(200_000)).unwrap();
    let err = Config::load(&big).unwrap_err().to_string();
    assert!(err.contains("exceeds"), "{err}");

    // Dangling symlink: broken install, not silent defaults.
    let dangling = dir.join("dangling.env");
    std::os::unix::fs::symlink(dir.join("absent-target"), &dangling).unwrap();
    assert!(Config::load(&dangling).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

// Legacy derived QBITTORRENT_LOCAL_ENABLED (Python wrote it into .env
// for compose interpolation): known, never an "unknown key", and it
// must not clobber the authoritative MODE/ENABLED — `false` in a
// legacy .env usually means external qBittorrent, not disabled.
#[test]
fn legacy_qbittorrent_local_enabled_not_unknown() {
    assert!(nyams_config::is_known_key("QBITTORRENT_LOCAL_ENABLED"));
    assert!(nyams_config::EXTRA_KNOWN_KEYS.contains(&"QBITTORRENT_LOCAL_ENABLED"));

    // External qBit shape: derived false must not disable it.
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
    // Dropped on render: next save migrates it out of .env, and the
    // rendered file re-parses clean with mode/enabled intact.
    let rendered = cfg.render().unwrap();
    assert!(!rendered.contains("QBITTORRENT_LOCAL_ENABLED"), "{rendered}");
    let again = parse(&rendered);
    assert_eq!(again.qbittorrent_mode, Mode::External);
    assert!(again.qbittorrent_enabled && again.unknown.is_empty());

    // Stale true must not override an external mode either, in any
    // line order.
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

// ONE canonical qBittorrent password: QBITTORRENT_PASSWORD in both
// modes. QBITTORRENT_EXTERNAL_PASSWORD is a legacy alias — adopted
// only when the canonical field is empty/absent, dropped on render
// either way, canonical wins when both are set and differ. Real
// installs carry both keys with the identical value.
#[test]
fn qbittorrent_password_canonical_unifies_legacy_alias() {
    assert!(nyams_config::is_known_key("QBITTORRENT_EXTERNAL_PASSWORD"));
    assert!(!Config::known_keys().contains(&"QBITTORRENT_EXTERNAL_PASSWORD"));
    assert!(Config::known_keys().contains(&"QBITTORRENT_PASSWORD"));

    // Duplicate, identical (the user's .env shape, external mode):
    // canonical kept, alias dropped on render, migration flagged so
    // start/save persists the dedupe.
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

    // Legacy empty, canonical set: canonical untouched, alias dropped.
    let cfg = parse("QBITTORRENT_EXTERNAL_PASSWORD=\nQBITTORRENT_PASSWORD=canonical-secret\n");
    assert_eq!(cfg.qbittorrent_password, "canonical-secret");
    assert!(cfg.legacy_qbittorrent_password_present);
    assert!(!cfg.render().unwrap().contains("QBITTORRENT_EXTERNAL_PASSWORD"));

    // No legacy key: no flag, no migration warning.
    let cfg = parse("QBITTORRENT_PASSWORD=canonical-secret\n");
    assert!(!cfg.legacy_qbittorrent_password_present);
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("QBITTORRENT_EXTERNAL_PASSWORD")),
        "warnings: {:?}",
        cfg.warnings
    );
}

// Doctor reuses this parser and reads duplicates structurally
// instead of re-parsing warning text or keeping its own grammar.
#[test]
fn parse_env_duplicate_keys_structured() {
    let outcome = nyams_config::parse_env("A=1\nB=2\nA=3\nA=4\n", ".env");
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    assert_eq!(outcome.duplicate_keys, vec!["A".to_string(), "A".to_string()]);
    // Last wins in the entries, as before.
    let a = outcome.entries.iter().find(|e| e.key == "A").unwrap();
    assert_eq!(a.value, "4");
}
