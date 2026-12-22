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
    assert!(cfg.watchtower_enabled);
    assert_eq!(cfg.admin_password, "pedi", "weak password must not lock out");
    assert!(
        cfg.warnings.iter().any(|w| w.contains("password-only")),
        "username ignored with note: {:?}",
        cfg.warnings
    );
    assert!(cfg.warnings.iter().any(|w| w.contains("shorter than 12")));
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
    let err = parse_err("PUID=1000\nPUID=1001\n");
    assert!(err.contains("duplicate") && err.contains("line 1"), "{err}");
    assert!(parse_err("TZ=\"unterminated\n").contains("unterminated"));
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
