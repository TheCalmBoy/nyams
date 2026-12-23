use std::fs;
use std::path::{Path, PathBuf};

use nyams_config::{
    detect_qbittorrent_local_config_in, load_qbittorrent_local_config,
    parse_qbittorrent_conf, qbittorrent_conf_candidates,
};

// Sentinels standing in for real hash material: they must never surface
// in the struct, its Debug output, or warnings.
const HASH_SENTINEL: &str = "SENTINEL-PBKDF2-HASH-DO-NOT-LEAK";
const HA1_SENTINEL: &str = "SENTINEL-HA1-HASH-DO-NOT-LEAK";

// Shape of a real host qBittorrent.conf (Qt INI): [Preferences] WebUI
// keys among unrelated ones, decoy same-ish keys in other sections.
fn fixture() -> String {
    format!(
        "[BitTorrent]\n\
         Session\\Port=6881\n\
         Session\\DefaultSavePath=/home/tester/Downloads\n\
         WebUI\\Port=9999\n\
         \n\
         [Preferences]\n\
         Connection\\PortRangeMin=6881\n\
         Downloads\\SavePath=/home/tester/Downloads\n\
         WebUI\\Address=127.0.0.1\n\
         WebUI\\AuthSubnetWhitelist=@Invalid()\n\
         WebUI\\Enabled=true\n\
         WebUI\\LocalHostAuth=false\n\
         WebUI\\Password_PBKDF2=\"@ByteArray({HASH_SENTINEL})\"\n\
         WebUI\\Password_ha1={HA1_SENTINEL}\n\
         WebUI\\Port=18080\n\
         WebUI\\Username=alice\n\
         \n\
         [Network]\n\
         Cookies=@Invalid()\n"
    )
}

fn parse(text: &str) -> nyams_config::QbittorrentLocalConfig {
    parse_qbittorrent_conf(text, Path::new("/home/tester/.config/qBittorrent/qBittorrent.conf"))
}

#[test]
fn fixture_conf_extracts_webui_facts() {
    let cfg = parse(&fixture());
    assert_eq!(cfg.username.as_deref(), Some("alice"));
    assert_eq!(cfg.localhost_auth, Some(false));
    // LocalHostAuth=false is the inverted storage of "bypass
    // authentication for clients on localhost": bypass is ON.
    assert!(cfg.bypass_localhost_auth());
    assert_eq!(cfg.port, Some(18080), "[BitTorrent] decoy must not win");
    assert_eq!(cfg.address.as_deref(), Some("127.0.0.1"));
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
    assert_eq!(cfg.effective_username(), "alice");
    assert_eq!(cfg.effective_port(), 18080);
    assert_eq!(cfg.effective_address(), "127.0.0.1");
    assert!(cfg.username_matches("alice"));
    assert!(!cfg.username_matches("admin"));
    assert!(!cfg.username_matches("Alice"), "login check is case-sensitive");
    assert!(cfg.port_matches(18080));
    assert!(!cfg.port_matches(8080));
}

#[test]
fn password_hashes_never_surface() {
    let cfg = parse(&fixture());
    let debug = format!("{cfg:?}");
    assert!(!debug.contains(HASH_SENTINEL), "{debug}");
    assert!(!debug.contains(HA1_SENTINEL), "{debug}");
    assert!(
        cfg.warnings
            .iter()
            .all(|w| !w.contains(HASH_SENTINEL) && !w.contains(HA1_SENTINEL)),
        "{:?}",
        cfg.warnings
    );
    // Case-variant password keys are skipped too.
    let cfg = parse(&format!(
        "[Preferences]\nwebui\\password_pbkdf2={HASH_SENTINEL}\nWebUI\\Username=bob\n"
    ));
    assert_eq!(cfg.username.as_deref(), Some("bob"));
    assert!(!format!("{cfg:?}").contains(HASH_SENTINEL));
}

#[test]
fn localhost_auth_true_and_absent_mean_no_bypass() {
    let cfg = parse("[Preferences]\nWebUI\\LocalHostAuth=true\n");
    assert_eq!(cfg.localhost_auth, Some(true));
    assert!(!cfg.bypass_localhost_auth());

    // Absent key = qBittorrent default: auth required from localhost,
    // username admin, port 8080, address *.
    let cfg = parse("[Preferences]\nWebUI\\Enabled=true\n");
    assert_eq!(cfg.localhost_auth, None);
    assert!(!cfg.bypass_localhost_auth());
    assert_eq!(cfg.username, None);
    assert_eq!(cfg.port, None);
    assert_eq!(cfg.address, None);
    assert_eq!(cfg.effective_username(), "admin");
    assert_eq!(cfg.effective_port(), 8080);
    assert_eq!(cfg.effective_address(), "*");
    assert!(cfg.username_matches("admin"));
    assert!(cfg.port_matches(8080));
}

#[test]
fn malformed_values_warn_and_fall_back_to_none() {
    let cfg = parse(
        "[Preferences]\n\
         WebUI\\LocalHostAuth=maybe\n\
         WebUI\\Port=99999\n\
         WebUI\\Username=\n\
         WebUI\\Address=\n",
    );
    assert_eq!(cfg.localhost_auth, None);
    assert!(!cfg.bypass_localhost_auth(), "malformed must not claim bypass");
    assert_eq!(cfg.port, None);
    assert_eq!(cfg.effective_port(), 8080);
    assert_eq!(cfg.username, None, "empty username = unset");
    assert_eq!(cfg.address, None, "empty address = unset");
    assert_eq!(cfg.warnings.len(), 2, "{:?}", cfg.warnings);
    assert!(cfg.warnings[0].contains("WebUI\\LocalHostAuth"), "{:?}", cfg.warnings);
    assert!(cfg.warnings[1].contains("WebUI\\Port"), "{:?}", cfg.warnings);

    for bad in ["0", "-1", "http", "80.80"] {
        let cfg = parse(&format!("[Preferences]\nWebUI\\Port={bad}\n"));
        assert_eq!(cfg.port, None, "port {bad:?}");
        assert_eq!(cfg.warnings.len(), 1, "port {bad:?}: {:?}", cfg.warnings);
    }
    // Bool spellings Qt/hand edits produce.
    for (raw, want) in [("false", false), ("False", false), ("0", false),
                        ("true", true), ("TRUE", true), ("1", true)] {
        let cfg = parse(&format!("[Preferences]\nWebUI\\LocalHostAuth={raw}\n"));
        assert_eq!(cfg.localhost_auth, Some(want), "bool {raw:?}");
    }
}

#[test]
fn quoted_crlf_duplicate_and_sectionless_keys() {
    // Hand-seeded file with no section header, CRLF, quoted values,
    // a duplicate (last wins + warning), comments, and a username
    // containing '=' and a backslash.
    let cfg = parse(
        "; seeded by hand\r\n\
         WebUI\\Username=\"alice=admin\"\r\n\
         WebUI\\Username=DOMAIN\\alice\r\n\
         WebUI\\Address=\"*\"\r\n\
         WebUI\\Port=8081\r\n\
         # trailing comment\r\n",
    );
    assert_eq!(cfg.username.as_deref(), Some("DOMAIN\\alice"));
    assert_eq!(cfg.address.as_deref(), Some("*"));
    assert_eq!(cfg.port, Some(8081));
    assert_eq!(cfg.warnings.len(), 1, "{:?}", cfg.warnings);
    assert!(cfg.warnings[0].contains("duplicate"), "{:?}", cfg.warnings);

    // Keys under a non-Preferences section are ignored entirely.
    let cfg = parse("[BitTorrent]\nWebUI\\Username=mallory\nWebUI\\Port=1\n");
    assert_eq!(cfg.username, None);
    assert_eq!(cfg.port, None);
}

#[test]
fn candidates_cover_xdg_home_and_flatpak_in_order() {
    let home = Path::new("/home/tester");
    let xdg = Path::new("/home/tester/xdg-config");
    assert_eq!(
        qbittorrent_conf_candidates(Some(home), Some(xdg)),
        vec![
            PathBuf::from("/home/tester/xdg-config/qBittorrent/qBittorrent.conf"),
            PathBuf::from("/home/tester/.config/qBittorrent/qBittorrent.conf"),
            PathBuf::from(
                "/home/tester/.var/app/org.qbittorrent.qBittorrent/config/qBittorrent/qBittorrent.conf"
            ),
        ]
    );
    // XDG == ~/.config deduplicates; relative XDG is ignored (XDG spec).
    assert_eq!(
        qbittorrent_conf_candidates(Some(home), Some(Path::new("/home/tester/.config"))).len(),
        2
    );
    assert_eq!(
        qbittorrent_conf_candidates(Some(home), Some(Path::new("relative/config"))).len(),
        2
    );
    // XDG alone (no HOME) still yields its candidate; neither = none.
    assert_eq!(qbittorrent_conf_candidates(None, Some(xdg)).len(), 1);
    assert!(qbittorrent_conf_candidates(None, None).is_empty());
    // Relative/empty HOME yields no cwd-relative candidates.
    assert!(qbittorrent_conf_candidates(Some(Path::new("")), None).is_empty());
    assert!(qbittorrent_conf_candidates(Some(Path::new("home/tester")), None).is_empty());
}

fn temp_home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nyams-qbit-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_conf(dir: &Path, text: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("qBittorrent.conf"), text).unwrap();
}

#[test]
fn detect_reads_home_config_and_xdg_wins() {
    let home = temp_home("detect");
    write_conf(
        &home.join(".config/qBittorrent"),
        "[Preferences]\nWebUI\\Username=home-user\nWebUI\\Port=8080\n",
    );
    let cfg = detect_qbittorrent_local_config_in(Some(&home), None).expect("home conf found");
    assert_eq!(cfg.username.as_deref(), Some("home-user"));
    assert_eq!(
        cfg.path,
        home.join(".config/qBittorrent/qBittorrent.conf")
    );

    // A readable XDG conf takes precedence over ~/.config.
    let xdg = home.join("xdg");
    write_conf(
        &xdg.join("qBittorrent"),
        "[Preferences]\nWebUI\\Username=xdg-user\nWebUI\\LocalHostAuth=false\n",
    );
    let cfg = detect_qbittorrent_local_config_in(Some(&home), Some(&xdg)).expect("xdg conf found");
    assert_eq!(cfg.username.as_deref(), Some("xdg-user"));
    assert!(cfg.bypass_localhost_auth());
    assert_eq!(cfg.path, xdg.join("qBittorrent/qBittorrent.conf"));

    // Flatpak location is found when it is the only one present.
    let flat_home = temp_home("flatpak");
    write_conf(
        &flat_home.join(".var/app/org.qbittorrent.qBittorrent/config/qBittorrent"),
        "[Preferences]\nWebUI\\Username=flatpak-user\n",
    );
    let cfg =
        detect_qbittorrent_local_config_in(Some(&flat_home), None).expect("flatpak conf found");
    assert_eq!(cfg.username.as_deref(), Some("flatpak-user"));

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&flat_home);
}

#[test]
fn detect_missing_non_regular_and_oversized_are_none() {
    let home = temp_home("missing");
    assert!(detect_qbittorrent_local_config_in(Some(&home), None).is_none());
    assert!(load_qbittorrent_local_config(&home.join("nope.conf")).is_none());

    // A directory where the conf should be: not a regular file, and
    // detection moves on instead of erroring or blocking.
    fs::create_dir_all(home.join(".config/qBittorrent/qBittorrent.conf")).unwrap();
    assert!(detect_qbittorrent_local_config_in(Some(&home), None).is_none());

    // Oversized file (> 1 MiB cap) is refused, not parsed.
    let big = home.join("big.conf");
    fs::write(&big, vec![b'x'; (1 << 20) + 1]).unwrap();
    assert!(load_qbittorrent_local_config(&big).is_none());

    let _ = fs::remove_dir_all(&home);
}
