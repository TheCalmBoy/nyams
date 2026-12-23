#![allow(clippy::field_reassign_with_default, clippy::type_complexity)]
//! Cumulative cross-crate regression suite (squad 13/18).
//!
//! Great-or-shit: every invariant the Python era broke on the user's real
//! install is pinned here at the public-API boundary of the subcrates
//! (config / compose / cli / dashboard / backup / doctor / arr), because
//! the `nyams` crate modules (state/configure/reconcile/...) were still
//! placeholders when this was written. Where the integrator hook is the
//! boundary (`state_json`, `api_handler`), the shape is pinned through a
//! real dashboard server with a fixture built from real config+compose
//! output; swap the fixture builder for `state.rs` when it lands, keep
//! the assertions.
//!
//! Rules: fake data only, loopback only, no podman, no process-env
//! dependence (from_str over load, injected DefaultsCtx), secrets are
//! canaries that must appear NOWHERE except the rendered .env itself.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

// Secret canaries: distinctive, grep-able, never real.
const ADMIN_SECRET: &str = "canary-admin-secret-7f3a";
const SONARR_SECRET: &str = "canary-sonarr-key-91bc";
const PROWLARR_SECRET: &str = "canary-prowlarr-key-44de";
const QBIT_SECRET: &str = "canary-qbit-password-08aa";
const ALL_SECRETS: [&str; 4] = [ADMIN_SECRET, SONARR_SECRET, PROWLARR_SECRET, QBIT_SECRET];

fn assert_no_secrets(haystack: &str, what: &str) {
    for s in ALL_SECRETS {
        assert!(!haystack.contains(s), "{what} leaked secret {s}:\n{haystack}");
    }
}

// ---------------------------------------------------------------- helpers

fn ctx() -> nyams_config::DefaultsCtx {
    nyams_config::DefaultsCtx {
        home: PathBuf::from("/home/tester"),
        uid: 1000,
        gid: 1000,
        tz: "Asia/Tehran".into(),
    }
}

fn parse_cfg(text: &str) -> nyams_config::Config {
    nyams_config::Config::from_str(text, ".env", &ctx()).expect("config should parse")
}

fn parse_cfg_err(text: &str) -> String {
    nyams_config::Config::from_str(text, ".env", &ctx())
        .expect_err("config should fail")
        .to_string()
}

/// The user's live-install shape (host-net era): Jellyfin + Arr + Seerr,
/// external Prowlarr, external qBittorrent, Watchtower on, legacy
/// username key, comments and an unknown key riding along.
fn legacy_env() -> String {
    format!(
        "# my stack, do not lose this comment\n\
         PUID=1000\n\
         PGID=1000\n\
         TZ=Asia/Tehran\n\
         MEDIA_DIRECTORY=\"/mnt/disk1/pedram/Entertainment\"\n\
         INSTALL_DIRECTORY=/home/tester/.config/nyams\n\
         MEDIA_SERVICE=jellyfin\n\
         MEDIA_SERVER_ENABLED=true\n\
         PROWLARR_MODE=external\n\
         PROWLARR_ENABLED=true\n\
         EXTERNAL_PROWLARR_URL=http://127.0.0.1:9696\n\
         EXTERNAL_PROWLARR_API_KEY={PROWLARR_SECRET}\n\
         SONARR_MODE=local\n\
         SONARR_ENABLED=true\n\
         SONARR_API_KEY={SONARR_SECRET}\n\
         RADARR_MODE=local\n\
         RADARR_ENABLED=true\n\
         LIDARR_ENABLED=false\n\
         BAZARR_ENABLED=false\n\
         QBITTORRENT_MODE=external\n\
         QBITTORRENT_ENABLED=true\n\
         QBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
         QBITTORRENT_EXTERNAL_USERNAME=pedi\n\
         QBITTORRENT_EXTERNAL_PASSWORD={QBIT_SECRET}\n\
         QBITTORRENT_EXTERNAL_REMOTE_PATH=/mnt/disk1/downloads\n\
         SEERR_ENABLED=true\n\
         FLARESOLVERR_ENABLED=true\n\
         WATCHTOWER_ENABLED=true\n\
         NYAMS_ADMIN_USERNAME=admin\n\
         NYAMS_ADMIN_PASSWORD={ADMIN_SECRET}\n\
         NYAMS_DASHBOARD_TOKEN_TTL_HOURS=72\n\
         MY_CUSTOM_THING=keepme\n"
    )
}

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn tmp(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nyams-it-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Extract one service's block from generated compose YAML.
fn service_block<'a>(yaml: &'a str, name: &str) -> &'a str {
    let header = format!("  {name}:\n");
    let start = yaml
        .find(&header)
        .unwrap_or_else(|| panic!("service {name} missing from compose:\n{yaml}"));
    let rest = &yaml[start + header.len()..];
    let mut end = rest.len();
    let mut offset = 0;
    for line in rest.lines() {
        let is_sibling = (line.starts_with("  ") && !line.starts_with("    ") && line.ends_with(':'))
            || (!line.starts_with(' ') && !line.is_empty());
        if is_sibling {
            end = offset;
            break;
        }
        offset += line.len() + 1;
    }
    &rest[..end]
}

fn has_service(yaml: &str, name: &str) -> bool {
    yaml.contains(&format!("\n  {name}:\n")) || yaml.starts_with(&format!("  {name}:\n"))
}

/// (service, host_ip, host_port, container_port, udp) for every published port.
fn published_ports(yaml: &str) -> Vec<(String, String, u16, u16, bool)> {
    let mut out = Vec::new();
    let mut service = String::new();
    for line in yaml.lines() {
        if line.starts_with("  ") && !line.starts_with("    ") && line.ends_with(':') {
            service = line.trim().trim_end_matches(':').to_string();
            continue;
        }
        let t = line.trim();
        let Some(inner) = t.strip_prefix("- \"").and_then(|s| s.strip_suffix('"')) else {
            continue;
        };
        let (spec, udp) = match inner.strip_suffix("/udp") {
            Some(s) => (s, true),
            None => (inner, false),
        };
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() == 3 {
            if let (Ok(host), Ok(cont)) = (parts[1].parse(), parts[2].parse()) {
                out.push((service.clone(), parts[0].to_string(), host, cont, udp));
            }
        }
    }
    out
}

fn full_compose() -> nyams_compose::Config {
    let mut c = nyams_compose::Config::default();
    c.sabnzbd = nyams_compose::Mode::Local;
    c.seerr = true;
    c.unpackerr = true;
    c.recyclarr = true;
    c.watchtower = true;
    c
}

// ---------------------------------------------------------------- config

#[test]
fn config_legacy_user_shape_loads_unchanged() {
    use nyams_config::Mode;
    let cfg = parse_cfg(&legacy_env());
    assert_eq!(cfg.media_directory, PathBuf::from("/mnt/disk1/pedram/Entertainment"));
    assert_eq!(cfg.install_directory, PathBuf::from("/home/tester/.config/nyams"));
    assert_eq!(cfg.media_service, "jellyfin");
    assert_eq!(cfg.prowlarr_mode, Mode::External);
    assert_eq!(cfg.external_prowlarr_url, "http://127.0.0.1:9696");
    assert_eq!(cfg.qbittorrent_mode, Mode::External);
    assert_eq!(cfg.qbittorrent_external_username, "pedi");
    assert!(cfg.seerr_enabled && cfg.flaresolverr_enabled);
    assert!(!cfg.watchtower_enabled, "legacy watchtower migrates off without opt-in");
    assert!(!cfg.lidarr_enabled && !cfg.bazarr_enabled);
    // Fixed dashboard port, loopback, never random/hash.
    assert_eq!(cfg.dashboard_port, 8765);
    assert_eq!(cfg.dashboard_host, "127.0.0.1");
    // Legacy TTL key is the fallback; username ignored, noted, not fatal.
    assert_eq!(cfg.session_ttl_hours(), 72);
    assert!(
        cfg.warnings.iter().any(|w| w.contains("NYAMS_ADMIN_USERNAME") && w.contains("password-only")),
        "warnings: {:?}", cfg.warnings
    );
    // Unknown keys + comments preserved for rewrite, warned about.
    assert_eq!(cfg.unknown.len(), 1);
    assert_eq!(cfg.unknown[0].0, "MY_CUSTOM_THING");
    assert!(cfg.comments.iter().any(|c| c.contains("do not lose this comment")));
    assert_no_secrets(&cfg.warnings.join("\n"), "config warnings");
    assert_no_secrets(&format!("{cfg:?}"), "config Debug");
}

#[test]
fn config_legacy_render_roundtrip_is_byte_stable() {
    let cfg = parse_cfg(&legacy_env());
    let rendered = cfg.render().unwrap();
    // The rendered .env is the ONE place secrets belong.
    for s in ALL_SECRETS {
        assert!(rendered.contains(s), "render dropped {s}");
    }
    assert!(rendered.contains("# my stack, do not lose this comment"));
    assert!(rendered.contains("MY_CUSTOM_THING=\"keepme\""));
    assert!(!rendered.contains("NYAMS_ADMIN_USERNAME"), "legacy username must not be re-emitted");
    let again = parse_cfg(&rendered);
    assert_eq!(again.admin_password, cfg.admin_password);
    assert_eq!(again.external_prowlarr_api_key, cfg.external_prowlarr_api_key);
    // Legacy-only QBITTORRENT_EXTERNAL_PASSWORD adopted into the one
    // canonical QBITTORRENT_PASSWORD; alias never re-emitted.
    assert_eq!(again.qbittorrent_password, cfg.qbittorrent_password);
    assert_eq!(cfg.qbittorrent_password, QBIT_SECRET);
    assert!(cfg.legacy_qbittorrent_password_present);
    assert!(!again.legacy_qbittorrent_password_present);
    assert!(!rendered.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{rendered}");
    assert_eq!(rendered.matches("QBITTORRENT_PASSWORD=").count(), 1, "{rendered}");
    assert_eq!(again.prowlarr_mode, cfg.prowlarr_mode);
    assert_eq!(again.media_directory, cfg.media_directory);
    assert_eq!(again.session_ttl_hours(), 72);
    assert_eq!(again.unknown.len(), 1);
    assert_eq!(rendered, again.render().unwrap(), "render must be deterministic");
}

#[test]
fn config_short_password_loads_and_is_never_silently_rotated() {
    // The user's real case: a short password must warn, not lock out,
    // and ensure_admin_password must not replace a user-set password.
    let mut cfg = parse_cfg("NYAMS_ADMIN_PASSWORD=pedi\n");
    assert_eq!(cfg.admin_password, "pedi");
    assert!(cfg.warnings.iter().any(|w| w.contains("shorter than 12")), "{:?}", cfg.warnings);
    assert!(!cfg.ensure_admin_password().unwrap());
    assert_eq!(cfg.admin_password, "pedi");
    // Empty and the shipped default DO get generated, exactly once.
    for text in ["", "NYAMS_ADMIN_PASSWORD=changeme\n"] {
        let mut cfg = parse_cfg(text);
        assert!(cfg.ensure_admin_password().unwrap(), "{text:?}");
        assert!(cfg.admin_password.len() >= 24 && cfg.admin_password != "changeme");
        let first = cfg.admin_password.clone();
        assert!(!cfg.ensure_admin_password().unwrap());
        assert_eq!(cfg.admin_password, first);
    }
}

#[test]
fn config_corrupt_env_fails_loudly_all_errors_at_once() {
    // Port 0 (random-port bug), mode typo, bool typo, bad media service:
    // every error reported with source:line:key, no silent defaults.
    let err = parse_cfg_err(
        "NYAMS_DASHBOARD_PORT=0\nSONARR_MODE=externl\nSEERR_ENABLED=ture\nMEDIA_SERVICE=banana\n",
    );
    for needle in ["random port", "externl", "ture", "banana", ".env:1:NYAMS_DASHBOARD_PORT", ".env:2:SONARR_MODE"] {
        assert!(err.contains(needle), "missing {needle} in:\n{err}");
    }
    assert_eq!(err.lines().count(), 4, "{err}");
    // Duplicate keys are last-wins with a warning (Python semantics),
    // interpolation/unterminated/missing '=' are errors.
    let dup = parse_cfg("PUID=1000\nPUID=1001\n");
    assert_eq!(dup.puid, 1001);
    assert!(dup.warnings.iter().any(|w| w.contains("duplicate")), "{:?}", dup.warnings);
    assert!(parse_cfg_err("TZ=${HOME}\n").contains("interpolation"));
    assert!(parse_cfg_err("TZ=\"unterminated\n").contains("unterminated"));
    assert!(parse_cfg_err("PUID 1000\n").contains(".env:1"));
    assert!(parse_cfg_err("NYAMS_DASHBOARD_PORT=65536\n").contains("out of range"));
    assert!(parse_cfg_err("NYAMS_DASHBOARD_SESSION_TTL_HOURS=0\n").contains("1-720"));
    assert!(parse_cfg_err("SONARR_EXTERNAL_URL=ftp://x\n").contains("http"));
    // Errors must not echo secret values back.
    let err = parse_cfg_err(&format!("NYAMS_ADMIN_PASSWORD={ADMIN_SECRET}\nNYAMS_DASHBOARD_PORT=0\n"));
    assert_no_secrets(&err, "config error");
}

#[test]
fn config_save_is_atomic_0600_with_pre_rust_backup() {
    let dir = tmp("cfg-save");
    let path = dir.join(".env");
    std::fs::write(&path, "LEGACY=1\n").unwrap();
    let cfg = parse_cfg(&legacy_env());
    assert!(cfg.save(&path).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // One-time backup of the Python-era file, untouched on later saves.
    let backup = std::fs::read_dir(&dir).unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.file_name().unwrap().to_string_lossy().contains("pre-rust"))
        .expect("pre-rust backup of legacy .env");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), "LEGACY=1\n");
    assert!(!cfg.save(&path).unwrap(), "unchanged save is a no-op");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), "LEGACY=1\n");
    // Symlinked .env refused, never written through.
    #[cfg(unix)]
    {
        let link = dir.join("link.env");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let changed = parse_cfg("SEERR_ENABLED=false\n");
        assert!(changed.save(&link).is_err());
    }
    // Missing file = defaults; corrupt file = error, never silent reset.
    assert!(nyams_config::Config::load(&dir.join("absent.env")).is_ok());
    std::fs::write(dir.join("bad.env"), "NYAMS_DASHBOARD_PORT=banana\n").unwrap();
    assert!(nyams_config::Config::load(&dir.join("bad.env")).is_err());
}

#[test]
fn config_defaults_are_the_fixed_port_loopback_shape() {
    let cfg = nyams_config::Config::defaults(&ctx());
    assert_eq!(cfg.dashboard_port, nyams_cli::DEFAULT_DASHBOARD_PORT);
    assert_eq!(cfg.dashboard_port, nyams_dashboard::DEFAULT_PORT);
    assert_eq!(cfg.dashboard_port, 8765);
    assert_eq!(cfg.dashboard_host, "127.0.0.1");
    assert_eq!(cfg.media_service, "jellyfin");
    assert!(cfg.sonarr_enabled && cfg.radarr_enabled && cfg.prowlarr_enabled && cfg.qbittorrent_enabled);
    assert!(!cfg.watchtower_enabled, "watchtower holds the podman socket: opt-in only");
    assert_eq!(cfg.session_ttl_hours(), 24);
    assert_eq!(cfg.install_directory, PathBuf::from("/home/tester/.config/nyams"));
    // Every legacy key the Python version wrote is still known.
    for key in [
        "PUID", "MEDIA_DIRECTORY", "INSTALL_DIRECTORY", "PROWLARR_MODE",
        "EXTERNAL_PROWLARR_URL", "QBITTORRENT_EXTERNAL_REMOTE_PATH",
        "WATCHTOWER_ENABLED", "SEERR_ENABLED", "NYAMS_ADMIN_PASSWORD",
        "NYAMS_DASHBOARD_PORT", "CUSTOM_SERVICES_DISABLED", "NYAMS_IMAGE_OVERRIDES",
    ] {
        assert!(nyams_config::Config::known_keys().contains(&key), "unknown legacy key {key}");
    }
}

// ---------------------------------------------------------------- cli

fn p(args: &[&str]) -> Result<nyams_cli::Command, nyams_cli::UsageError> {
    nyams_cli::parse(args.iter().copied())
}

#[test]
fn cli_all_commands_parse_to_exact_variants() {
    use nyams_cli::{AutostartAction, Command, Shell};
    let cases: Vec<(Vec<&str>, Command)> = vec![
        (vec![], Command::Bare),
        (vec!["install"], Command::Install),
        (vec!["dashboard"], Command::Dashboard { port: None, open_browser: true }),
        (vec!["dashboard", "--port", "8765", "--no-browser"],
         Command::Dashboard { port: Some(8765), open_browser: false }),
        (vec!["dashboard", "--port=9000", "--open-browser"],
         Command::Dashboard { port: Some(9000), open_browser: true }),
        (vec!["sync-prowlarr"], Command::SyncProwlarr),
        (vec!["start"], Command::Start { services: vec![] }),
        (vec!["start", "sonarr", "radarr"],
         Command::Start { services: vec!["sonarr".into(), "radarr".into()] }),
        (vec!["stop", "seerr"], Command::Stop { services: vec!["seerr".into()] }),
        (vec!["restart", "sonarr"], Command::Restart { services: vec!["sonarr".into()] }),
        (vec!["remove"], Command::Remove { yes: false }),
        (vec!["remove", "--yes"], Command::Remove { yes: true }),
        (vec!["remove", "-y"], Command::Remove { yes: true }),
        (vec!["destroy"], Command::Destroy { yes: false, media: false }),
        (vec!["destroy", "--yes", "--media"], Command::Destroy { yes: true, media: true }),
        (vec!["status"], Command::Status { services: vec![] }),
        (vec!["status", "jellyfin"], Command::Status { services: vec!["jellyfin".into()] }),
        (vec!["recycle", "sonarr"], Command::Recycle { services: vec!["sonarr".into()] }),
        (vec!["check-vpn"], Command::CheckVpn),
        (vec!["backup"], Command::Backup { destination: None, media: false, list: false, verify: None }),
        (vec!["backup", "/mnt/backups", "--media"],
         Command::Backup { destination: Some("/mnt/backups".into()), media: true, list: false, verify: None }),
        (vec!["backup", "--list"],
         Command::Backup { destination: None, media: false, list: true, verify: None }),
        (vec!["backup", "--verify", "x.tar.gz"],
         Command::Backup { destination: None, media: false, list: false, verify: Some("x.tar.gz".into()) }),
        (vec!["restore", "x.tar.gz"], Command::Restore { file: "x.tar.gz".into(), yes: false }),
        (vec!["restore", "--yes", "x.tar.gz"], Command::Restore { file: "x.tar.gz".into(), yes: true }),
        (vec!["update"], Command::Update { services: vec![] }),
        (vec!["update", "sonarr"], Command::Update { services: vec!["sonarr".into()] }),
        (vec!["logs", "sonarr"], Command::Logs { service: "sonarr".into(), follow: true, tail: None }),
        (vec!["logs", "sonarr", "--no-follow", "--tail", "100"],
         Command::Logs { service: "sonarr".into(), follow: false, tail: Some(100) }),
        (vec!["logs", "--tail=1", "-f", "sonarr"],
         Command::Logs { service: "sonarr".into(), follow: true, tail: Some(1) }),
        (vec!["doctor"], Command::Doctor { json: false, fix: false }),
        (vec!["doctor", "--json", "--fix"], Command::Doctor { json: true, fix: true }),
        (vec!["autostart"], Command::Autostart { action: AutostartAction::Status }),
        (vec!["autostart", "enable"], Command::Autostart { action: AutostartAction::Enable }),
        (vec!["autostart", "disable"], Command::Autostart { action: AutostartAction::Disable }),
        (vec!["autostart", "status"], Command::Autostart { action: AutostartAction::Status }),
        (vec!["completions", "fish"], Command::Completions { shell: Shell::Fish }),
        (vec!["completions", "bash"], Command::Completions { shell: Shell::Bash }),
        (vec!["completions", "zsh"], Command::Completions { shell: Shell::Zsh }),
        (vec!["__complete-services"], Command::CompleteServices),
        (vec!["--version"], Command::Version),
        (vec!["-v"], Command::Version),
        (vec!["--help"], Command::Help { topic: None }),
        (vec!["-h"], Command::Help { topic: None }),
        (vec!["help"], Command::Help { topic: None }),
        (vec!["help", "doctor"], Command::Help { topic: Some("doctor".into()) }),
        (vec!["doctor", "--help"], Command::Help { topic: Some("doctor".into()) }),
    ];
    for (args, want) in cases {
        assert_eq!(p(&args).unwrap(), want, "args {args:?}");
    }
    // Every advertised command name parses bare or with its required arg.
    assert_eq!(nyams_cli::COMMAND_NAMES.len(), 18);
}

#[test]
fn cli_exit_traps_every_junk_input_is_usage_error() {
    let traps: Vec<Vec<&str>> = vec![
        vec!["--bogus"], vec!["-x"], vec!["instal"], vec!["version"],
        vec!["install", "extra"], vec!["install", "--yes"],
        vec!["dashboard", "--port"], vec!["dashboard", "--port", "0"],
        vec!["dashboard", "--port=0"], vec!["dashboard", "--port", "65536"],
        vec!["dashboard", "--port", "abc"], vec!["dashboard", "--bogus"],
        vec!["dashboard", "8765"],
        vec!["sync-prowlarr", "x"], vec!["check-vpn", "x"],
        vec!["start", "--all"], vec!["stop", "-y"], vec!["restart", "--yes"],
        vec!["status", "--json"], vec!["update", "--force"], vec!["recycle", "--all"],
        vec!["remove", "--media"], vec!["remove", "sonarr"], vec!["destroy", "--bogus"],
        vec!["backup", "a", "b"], vec!["backup", "--verify"], vec!["backup", "--bogus"],
        vec!["restore"], vec!["restore", "a", "b"], vec!["restore", "--bogus"],
        vec!["logs"], vec!["logs", "a", "b"], vec!["logs", "sonarr", "--tail"],
        vec!["logs", "sonarr", "--tail", "-1"], vec!["logs", "sonarr", "--tail=x"],
        vec!["logs", "sonarr", "--bogus"],
        vec!["doctor", "--bogus"], vec!["doctor", "extra"],
        vec!["autostart", "bogus"], vec!["autostart", "enable", "extra"],
        vec!["completions"], vec!["completions", "powershell"],
        vec!["completions", "fish", "extra"],
        vec!["help", "bogus"], vec!["--version", "start"], vec!["-v", "start"],
    ];
    for args in traps {
        let e = p(&args).expect_err(&format!("{args:?} must be a usage error"));
        let shown = e.to_string();
        assert!(shown.starts_with("error: "), "{args:?}: {shown}");
        assert!(shown.contains("Try 'nyams --help'"), "{args:?}: {shown}");
    }
    // Did-you-mean on near misses, silence on far ones.
    assert!(p(&["instal"]).unwrap_err().0.contains("did you mean 'install'"));
    assert!(p(&["docter"]).unwrap_err().0.contains("did you mean 'doctor'"));
    assert!(!p(&["zzzzzz"]).unwrap_err().0.contains("did you mean"));
    // Exit codes: distinct, documented values.
    assert_eq!(nyams_cli::exit::OK, 0);
    assert_eq!(nyams_cli::exit::FAILURE, 1);
    assert_eq!(nyams_cli::exit::USAGE, 2);
}

#[test]
fn cli_backup_precedence_and_confirm_semantics() {
    use nyams_cli::{confirm_answer, typed_confirm, BackupMode, Confirm};
    // verify > list > create, documented, no silent combination.
    let both = p(&["backup", "--list", "--verify", "x.tar.gz"]).unwrap();
    assert_eq!(both.backup_mode(), Some(BackupMode::Verify));
    assert_eq!(p(&["backup", "--list"]).unwrap().backup_mode(), Some(BackupMode::List));
    assert_eq!(p(&["backup", "--media"]).unwrap().backup_mode(), Some(BackupMode::Create));
    assert_eq!(p(&["doctor"]).unwrap().backup_mode(), None);
    // Cancel is uniformly exit-0 territory: EOF/empty/anything-but-yes cancels.
    assert_eq!(confirm_answer(None, false), Confirm::Cancelled);
    assert_eq!(confirm_answer(Some(""), false), Confirm::Cancelled);
    assert_eq!(confirm_answer(Some("n"), false), Confirm::Cancelled);
    assert_eq!(confirm_answer(Some("yes"), false), Confirm::Proceed);
    assert_eq!(confirm_answer(Some(" Y "), false), Confirm::Proceed);
    assert_eq!(confirm_answer(None, true), Confirm::Proceed);
    // Typed confirm (destroy --media) is exact.
    assert_eq!(typed_confirm(Some("destroy"), "destroy"), Confirm::Proceed);
    assert_eq!(typed_confirm(Some("Destroy"), "destroy"), Confirm::Cancelled);
    assert_eq!(typed_confirm(None, "destroy"), Confirm::Cancelled);
}

#[test]
fn cli_help_completions_and_service_validation_match_compose() {
    // Help for every command exists and names the fixed dashboard port.
    let main = nyams_cli::help_text(None);
    for name in nyams_cli::COMMAND_NAMES {
        assert!(main.contains(name), "main help missing {name}");
        let topic = nyams_cli::help_text(Some(name));
        assert!(topic.contains("Usage: nyams"), "help {name}: {topic}");
    }
    assert!(main.contains("127.0.0.1:8765"));
    assert!(nyams_cli::version_line().starts_with("NYAMS version: "));
    // Completions for all shells list all commands, fish is dynamic.
    for shell in [nyams_cli::Shell::Fish, nyams_cli::Shell::Bash, nyams_cli::Shell::Zsh] {
        let script = nyams_cli::completion_script(shell);
        for name in nyams_cli::COMMAND_NAMES {
            assert!(script.contains(name), "{shell:?} completions missing {name}");
        }
        assert_no_secrets(&script, "completion script");
    }
    assert!(nyams_cli::completion_script(nyams_cli::Shell::Fish).contains("__complete-services"));
    // Cross-crate: service names extracted from generated compose are
    // exactly the desired services, and validation uses them.
    let rendered = nyams_compose::render(&full_compose()).unwrap();
    let names = nyams_cli::service_names_from_compose(&rendered.compose_yaml);
    let mut desired = rendered.desired.services.clone();
    desired.sort();
    assert_eq!(names, desired);
    assert!(nyams_cli::validate_services(&p(&["restart", "sonarr"]).unwrap(), &names).is_ok());
    assert!(nyams_cli::validate_services(&p(&["logs", "seerr"]).unwrap(), &names).is_ok());
    let e = nyams_cli::validate_services(&p(&["restart", "sonar"]).unwrap(), &names).unwrap_err();
    assert!(e.0.contains("did you mean 'sonarr'"), "{}", e.0);
    // No compose yet: pass-through, never a false rejection.
    assert!(nyams_cli::validate_services(&p(&["restart", "anything"]).unwrap(), &[]).is_ok());
    assert!(nyams_cli::service_names_from_compose("garbage\n").is_empty());
}

// ---------------------------------------------------------------- compose

#[test]
fn compose_golden_invariants_loopback_only_no_host_net() {
    let r = nyams_compose::render(&full_compose()).unwrap();
    let y = &r.compose_yaml;
    // Deterministic, clean bytes.
    assert_eq!(*y, nyams_compose::render(&full_compose()).unwrap().compose_yaml);
    assert!(y.ends_with('\n') && !y.contains('\t') && !y.contains('\r'));
    // Bridge network, service DNS. No host-net, no pasta, no extra_hosts.
    assert!(y.contains("networks:") && y.contains("name: nyams"));
    assert!(!y.contains("network_mode"), "no network_mode at all without VPN:\n{y}");
    assert!(!y.contains("extra_hosts") && !y.contains("pasta"));
    assert!(!y.contains("/mnt/media") && !y.contains("/external-downloads"));
    // Every published port: loopback, except qBit peer 6881 tcp+udp.
    let ports = published_ports(y);
    assert!(!ports.is_empty());
    let mut seen: BTreeSet<(u16, bool)> = BTreeSet::new();
    for (svc, ip, host, _cont, udp) in &ports {
        assert!(seen.insert((*host, *udp)), "duplicate published {host} udp={udp}");
        if *host == 6881 {
            assert_eq!(svc, "qbittorrent");
            assert_eq!(ip, "0.0.0.0", "6881 is the one deliberate LAN port");
        } else {
            assert_eq!(ip, "127.0.0.1", "{svc} port {host} must be loopback-only");
        }
        assert_ne!(*host, 8765, "dashboard port must never be published by a service");
    }
    // 6881 exactly twice: tcp + udp (Python published neither: no peers).
    let peer: Vec<_> = ports.iter().filter(|p| p.2 == 6881).collect();
    assert_eq!(peer.len(), 2);
    assert!(peer.iter().any(|p| !p.4) && peer.iter().any(|p| p.4));
    assert!(y.contains("\"0.0.0.0:6881:6881\"") && y.contains("\"0.0.0.0:6881:6881/udp\""));
    // Known loopback ports.
    for spec in [
        "127.0.0.1:8096:8096", "127.0.0.1:8989:8989", "127.0.0.1:7878:7878",
        "127.0.0.1:8686:8686", "127.0.0.1:9696:9696", "127.0.0.1:6767:6767",
        "127.0.0.1:8081:8081", "127.0.0.1:8080:8080", "127.0.0.1:8191:8191",
        "127.0.0.1:5055:5055",
    ] {
        assert!(y.contains(&format!("\"{spec}\"")), "missing {spec}:\n{y}");
    }
    // Dead/unpublished ports stay unpublished.
    assert!(!y.contains("7982"), "recyclarr dead port");
    assert!(!y.contains("5656:5656"), "unpackerr metrics must stay inside");
    // Every service: install-id label, bridge network, restart policy;
    // every ported service: a healthcheck.
    for svc in &r.desired.services {
        let block = service_block(y, svc);
        assert!(block.contains("nyams.install-id"), "{svc} missing install-id label");
        assert!(block.contains("- nyams"), "{svc} not on nyams network:\n{block}");
        assert!(block.contains("restart: unless-stopped"), "{svc} restart policy");
        if ports.iter().any(|p| &p.0 == svc) {
            assert!(block.contains("healthcheck:"), "{svc} publishes a port but has no healthcheck");
        }
    }
    assert!(r.desired.lan_exposed.is_empty());
    assert_no_secrets(y, "compose yaml");
    // API keys are never injected into a container environment
    // (own or another service's): provisioning seeds each service's
    // config file and reconcile wires over the API instead.
    assert!(!y.contains("API_KEY"), "API key env in compose:\n{y}");
}

#[test]
fn compose_identical_data_mount_everywhere() {
    let r = nyams_compose::render(&full_compose()).unwrap();
    let y = &r.compose_yaml;
    // jellyfin, qbittorrent, sabnzbd, sonarr, radarr, lidarr, bazarr, unpackerr.
    assert_eq!(y.matches("${MEDIA_DIRECTORY}:/data").count(), 8, "{y}");
    // No other spelling of a /data mount may exist (hardlink identity).
    for line in y.lines() {
        if line.contains(":/data") {
            assert!(
                line.contains("${MEDIA_DIRECTORY}:/data"),
                "non-identical /data mount: {line}"
            );
            assert!(!line.contains(":/data:"), "read-only /data breaks imports: {line}");
        }
    }
    for svc in ["jellyfin", "sonarr", "radarr", "lidarr", "bazarr", "qbittorrent", "sabnzbd", "unpackerr"] {
        assert!(
            service_block(y, svc).contains("${MEDIA_DIRECTORY}:/data"),
            "{svc} missing identical /data mount"
        );
    }
    // Prowlarr/Seerr/Recyclarr/Watchtower/FlareSolverr get NO media mount.
    for svc in ["prowlarr", "seerr", "recyclarr", "watchtower", "flaresolverr"] {
        assert!(!service_block(y, svc).contains(":/data"), "{svc} must not mount media");
    }
    // Desired state derives from the same layout: one derivation only.
    assert_eq!(r.desired.tv_root, "/data/media/tv");
    assert_eq!(r.desired.movies_root, "/data/media/movies");
    assert_eq!(r.desired.music_root, "/data/media/music");
    assert_eq!(r.desired.torrent_save_root, "/data/torrents");
    for cat in ["tv", "movies", "music", "books"] {
        assert_eq!(r.desired.categories[cat], format!("/data/torrents/{cat}"));
    }
}

#[test]
fn compose_seerr_is_bridge_loopback_never_host_net() {
    // The old exemption: Seerr host-networked, LAN-exposed. Dead.
    let mut c = full_compose();
    let r = nyams_compose::render(&c).unwrap();
    let seerr = service_block(&r.compose_yaml, "seerr");
    assert!(seerr.contains("\"127.0.0.1:5055:5055\""), "{seerr}");
    assert!(seerr.contains("- nyams"), "{seerr}");
    assert!(!seerr.contains("network_mode"), "{seerr}");
    // LAN is explicit opt-in, scoped to the named service only.
    c.lan_services.insert("jellyfin".into());
    let r = nyams_compose::render(&c).unwrap();
    assert!(r.compose_yaml.contains("\"0.0.0.0:8096:8096\""));
    assert!(service_block(&r.compose_yaml, "seerr").contains("\"127.0.0.1:5055:5055\""));
    assert_eq!(r.desired.lan_exposed, vec!["jellyfin".to_string()]);
    // LAN opt-in for an absent service is an error, not a silent no-op.
    c.lan_services.insert("nope".into());
    assert!(nyams_compose::render(&c).unwrap_err().0.contains("nope"));
}

#[test]
fn compose_legacy_external_shape_and_flaresolverr_kept() {
    // User's shape mapped to compose config: external Prowlarr + qBit.
    let mut c = nyams_compose::Config::default();
    c.media_directory = "/mnt/disk1/pedram/Entertainment".into();
    c.prowlarr = nyams_compose::Mode::External;
    c.qbittorrent = nyams_compose::Mode::External;
    c.lidarr = nyams_compose::Mode::Disabled;
    c.bazarr = nyams_compose::Mode::Disabled;
    c.seerr = true;
    c.watchtower = true;
    c.external_qbit_save_path = Some("/mnt/disk1/downloads".into());
    let r = nyams_compose::render(&c).unwrap();
    let y = &r.compose_yaml;
    for absent in ["prowlarr", "qbittorrent", "lidarr", "bazarr"] {
        assert!(!has_service(y, absent), "{absent} must not be generated:\n{y}");
    }
    assert!(!y.contains("6881"), "external qBit: no peer port to publish");
    // Python silently deleted FlareSolverr when Prowlarr was external.
    assert!(has_service(y, "flaresolverr"), "enabled means enabled:\n{y}");
    assert!(has_service(y, "jellyfin") && has_service(y, "sonarr") && has_service(y, "seerr"));
    // Save path outside the media tree warns (copy imports), inside doesn't.
    assert!(
        r.warnings.iter().any(|w| w.contains("outside MEDIA_DIRECTORY")),
        "warnings: {:?}", r.warnings
    );
    c.external_qbit_save_path = Some("/mnt/disk1/pedram/Entertainment/torrents".into());
    let r = nyams_compose::render(&c).unwrap();
    assert!(!r.warnings.iter().any(|w| w.contains("outside MEDIA_DIRECTORY")), "{:?}", r.warnings);
}

#[test]
fn compose_media_server_is_exactly_one_and_silo_data_identical() {
    for (svc, name, port_spec) in [
        (nyams_compose::MediaService::Jellyfin, "jellyfin", "127.0.0.1:8096:8096"),
        (nyams_compose::MediaService::Emby, "emby", "127.0.0.1:8096:8096"),
        (nyams_compose::MediaService::Plex, "plex", "127.0.0.1:32400:32400"),
        // Silo was /mnt/media:ro in Python; now identical /data, loopback.
        (nyams_compose::MediaService::Silo, "silo", "127.0.0.1:8090:8080"),
    ] {
        let mut c = nyams_compose::Config::default();
        c.media_service = svc;
        let r = nyams_compose::render(&c).unwrap();
        assert!(has_service(&r.compose_yaml, name), "{name} missing");
        for other in ["jellyfin", "emby", "plex", "silo"] {
            if other != name {
                assert!(!has_service(&r.compose_yaml, other), "XOR violated: {other} beside {name}");
            }
        }
        let block = service_block(&r.compose_yaml, name);
        assert!(block.contains(&format!("\"{port_spec}\"")), "{name}: {block}");
        assert!(block.contains("${MEDIA_DIRECTORY}:/data"), "{name} /data identity: {block}");
    }
    let mut c = nyams_compose::Config::default();
    c.media_service = nyams_compose::MediaService::None;
    let r = nyams_compose::render(&c).unwrap();
    for name in ["jellyfin", "emby", "plex", "silo"] {
        assert!(!has_service(&r.compose_yaml, name));
    }
}

#[test]
fn compose_vpn_moves_ports_to_gluetun_health_gated() {
    let mut c = full_compose();
    c.use_vpn = true;
    c.use_prowlarr_vpn = true;
    c.vpn_has_credentials = true;
    let r = nyams_compose::render(&c).unwrap();
    let y = &r.compose_yaml;
    assert!(!y.contains("network_mode: host"), "{y}");
    for tenant in ["qbittorrent", "prowlarr"] {
        let block = service_block(y, tenant);
        assert!(block.contains("network_mode: service:gluetun"), "{tenant}: {block}");
        assert!(block.contains("condition: service_healthy"), "{tenant} not health-gated: {block}");
        // Published ports move to gluetun: the tenant must have no `ports:`
        // key and no parsed published-port spec. (A bare "127.0.0.1:"
        // substring check is wrong here — it also matches the tenant's
        // healthcheck URL, which correctly stays on loopback inside the
        // shared gluetun netns.)
        assert!(
            !block.lines().any(|l| l.trim() == "ports:"),
            "{tenant} ports must move to gluetun: {block}"
        );
        assert!(
            published_ports(y).iter().all(|p| p.0 != tenant),
            "{tenant} still publishes a port: {:?}",
            published_ports(y)
        );
        assert!(
            block.contains("http://127.0.0.1:"),
            "{tenant} healthcheck must stay on netns loopback: {block}"
        );
    }
    let gluetun = service_block(y, "gluetun");
    for spec in ["127.0.0.1:8081:8081", "127.0.0.1:9696:9696", "0.0.0.0:6881:6881", "0.0.0.0:6881:6881/udp"] {
        assert!(gluetun.contains(&format!("\"{spec}\"")), "gluetun missing {spec}:\n{gluetun}");
    }
    // Watchtower label never on gluetun/watchtower itself.
    assert!(!gluetun.contains("watchtower.enable"));
    assert!(!service_block(y, "watchtower").contains("watchtower.enable"));
    assert!(service_block(y, "sonarr").contains("watchtower.enable"));
    // VPN without credentials, or prowlarr-vpn without vpn: hard errors.
    let mut bad = full_compose();
    bad.use_vpn = true;
    assert!(nyams_compose::render(&bad).unwrap_err().0.contains("credentials"));
    let mut bad = full_compose();
    bad.use_prowlarr_vpn = true;
    bad.vpn_has_credentials = true;
    assert!(nyams_compose::render(&bad).unwrap_err().0.contains("USE_VPN"));
}

#[test]
fn compose_validation_traps() {
    // Custom services: loopback host_ip required in every form.
    for host_ip in [None, Some("0.0.0.0".to_string()), Some("192.168.1.5".to_string())] {
        let mut c = full_compose();
        c.custom_services = vec![nyams_compose::CustomService {
            name: "mine".into(),
            image: "docker.io/library/nginx:latest".into(),
            ports: vec![nyams_compose::PortSpec { host_ip, host: 18080, container: 80, udp: false }],
            ..Default::default()
        }];
        let e = nyams_compose::render(&c).unwrap_err();
        assert!(e.0.contains("mine") && e.0.contains("18080"), "{e}");
    }
    // Loopback custom service renders; disabled custom service vanishes.
    let mut c = full_compose();
    c.custom_services = vec![nyams_compose::CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![nyams_compose::PortSpec {
            host_ip: Some("127.0.0.1".into()), host: 18080, container: 80, udp: false,
        }],
        ..Default::default()
    }];
    let r = nyams_compose::render(&c).unwrap();
    assert!(service_block(&r.compose_yaml, "mine").contains("\"127.0.0.1:18080:80\""));
    assert!(!service_block(&r.compose_yaml, "mine").contains("watchtower.enable"));
    c.disabled_custom_services.insert("mine".into());
    assert!(!has_service(&nyams_compose::render(&c).unwrap().compose_yaml, "mine"));
    // Port collisions: with a service, and with the dashboard itself.
    let mut c = full_compose();
    c.custom_services = vec![nyams_compose::CustomService {
        name: "mine".into(),
        image: "docker.io/library/nginx:latest".into(),
        ports: vec![nyams_compose::PortSpec {
            host_ip: Some("127.0.0.1".into()), host: 8989, container: 80, udp: false,
        }],
        ..Default::default()
    }];
    assert!(nyams_compose::render(&c).unwrap_err().0.contains("8989"));
    c.custom_services[0].ports[0].host = 8765;
    let e = nyams_compose::render(&c).unwrap_err();
    assert!(e.0.contains("8765") && e.0.contains("dashboard"), "{e}");
    // Root ids, relative paths, dashboard port 0, flag-injection names.
    let mut c = full_compose();
    c.puid = 0;
    assert!(nyams_compose::render(&c).is_err());
    let mut c = full_compose();
    c.media_directory = "relative/media".into();
    assert!(nyams_compose::render(&c).unwrap_err().0.contains("absolute"));
    let mut c = full_compose();
    c.dashboard_port = 0;
    assert!(nyams_compose::render(&c).unwrap_err().0.contains("random port"));
    let mut c = full_compose();
    c.custom_services = vec![nyams_compose::CustomService {
        name: "--all".into(),
        image: "docker.io/library/nginx:latest".into(),
        ..Default::default()
    }];
    assert!(nyams_compose::render(&c).is_err());
    // Image overrides: unknown service errors, known-but-absent warns.
    let mut c = full_compose();
    c.image_overrides = "sonar=docker.io/library/nginx:latest".into();
    assert!(nyams_compose::render(&c).unwrap_err().0.contains("sonar"));
    let mut c = full_compose();
    c.sabnzbd = nyams_compose::Mode::Disabled;
    c.image_overrides = "sabnzbd=docker.io/library/nginx:latest".into();
    let r = nyams_compose::render(&c).unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("sabnzbd")), "{:?}", r.warnings);
    // Custom layout derives roots under /data; escapes rejected.
    let mut c = full_compose();
    c.layout = nyams_compose::Layout::Custom {
        tv: "shows".into(), movies: "films".into(), music: "tunes".into(), downloads: "dl".into(),
    };
    let r = nyams_compose::render(&c).unwrap();
    assert_eq!(r.desired.tv_root, "/data/shows");
    assert_eq!(r.desired.categories["movies"], "/data/dl/movies");
    let mut c = full_compose();
    c.layout = nyams_compose::Layout::Custom {
        tv: "../etc".into(), movies: "films".into(), music: "tunes".into(), downloads: "dl".into(),
    };
    assert!(nyams_compose::render(&c).is_err());
}

// ---------------------------------------------------------------- dashboard

fn start_dashboard(cfg: nyams_dashboard::Config) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let dash = nyams_dashboard::Dashboard::new(cfg);
    std::thread::spawn(move || {
        let _ = dash.serve_listener(listener);
    });
    port
}

fn raw(port: u16, req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn body_of(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")
}

fn login_csrf(port: u16, host: &str) -> String {
    let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert_eq!(status(&r), 200, "login page via {host}: {r:.200}");
    let marker = "name=\"csrf\" value=\"";
    let i = r.find(marker).expect("csrf field") + marker.len();
    r[i..].split('"').next().unwrap().to_string()
}

/// POST /login with extra raw headers (Origin / Sec-Fetch-Site / ...).
fn do_login(port: u16, host: &str, extra_headers: &str, password: &str) -> String {
    let body = format!("csrf={}&password={password}", login_csrf(port, host));
    raw(port, &format!(
        "POST /login HTTP/1.1\r\nHost: {host}\r\n{extra_headers}\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    ))
}

fn session_cookie(resp: &str) -> String {
    resp.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: nyams_session="))
        .and_then(|l| l.split('=').nth(1))
        .map(|v| v.split(';').next().unwrap().to_string())
        .expect("session cookie")
}

fn get_with_cookie(port: u16, path: &str, sid: &str) -> String {
    raw(port, &format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"
    ))
}

#[test]
fn dashboard_host_matrix_loopback_spellings_only() {
    let port = start_dashboard(nyams_dashboard::Config::new(ADMIN_SECRET));
    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("LOCALHOST:{port}"),
        format!("[::1]:{port}"),
        format!("127.0.0.2:{port}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
    ] {
        let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(status(&r), 200, "host {host} should be allowed");
        // Password-only: no username field, no secret, CSP present.
        assert!(r.contains("name=\"password\""), "{host}");
        assert!(!r.contains("name=\"username\""), "{host}: username field is dead weight");
        assert!(r.contains("Content-Security-Policy:"), "{host}");
        assert_no_secrets(&r, "login page");
    }
    for host in [
        "evil.example".to_string(),
        format!("127.0.0.1.evil.example:{port}"),
        format!("localhost.evil.example:{port}"),
        format!("192.168.1.5:{port}"),
        format!("10.0.0.5:{port}"),
        format!("evil@127.0.0.1:{port}"),
    ] {
        let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(status(&r), 403, "host {host} must be rejected: {r:.160}");
        assert!(r.contains("text/html"), "browser route errors are HTML, never raw JSON");
        // Same rejection under /api/ is JSON.
        let r = raw(port, &format!("GET /api/state HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(status(&r), 403, "api host {host}");
        assert!(r.contains("application/json"), "{r:.200}");
    }
    // Health endpoint is the one unauthenticated 200.
    let r = raw(port, &format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    assert_eq!(status(&r), 200);
    assert_eq!(body_of(&r), "ok\n");
}

#[test]
fn dashboard_origin_matrix_canonicalizes_loopback() {
    let port = start_dashboard(nyams_dashboard::Config::new(ADMIN_SECRET));
    let host = format!("127.0.0.1:{port}");
    // Allowed: absent (non-browser), every loopback spelling at the
    // same port, https loopback. This is the Python "sign-in request was
    // rejected" dead-end, pinned dead.
    for origin in [
        None,
        Some(format!("http://127.0.0.1:{port}")),
        Some(format!("http://localhost:{port}")),
        Some(format!("http://[::1]:{port}")),
        Some(format!("https://localhost:{port}")),
    ] {
        let extra = origin.as_ref().map(|o| format!("Origin: {o}\r\n")).unwrap_or_default();
        // Browse via localhost, Origin says 127.0.0.1 (and vice versa below).
        let r = do_login(port, &format!("localhost:{port}"), &extra, ADMIN_SECRET);
        assert_eq!(status(&r), 303, "origin {origin:?} must be allowed: {r:.200}");
    }
    // Denied: cross-site in every costume.
    for origin in [
        "http://evil.example".to_string(),
        format!("http://127.0.0.1.evil.example:{port}"),
        format!("http://localhost.evil.example:{port}"),
        "null".to_string(),
        "file://".to_string(),
        "//evil.example".to_string(),
        format!("http://evil@127.0.0.1:{port}"),
        format!("http://192.168.1.5:{port}"),
        "http://localhost:9999".to_string(),
    ] {
        let r = do_login(port, &host, &format!("Origin: {origin}\r\n"), ADMIN_SECRET);
        assert_eq!(status(&r), 403, "origin {origin} must be rejected: {r:.200}");
        assert!(!r.to_ascii_lowercase().contains("set-cookie: nyams_session="), "{origin}");
    }
    // Sec-Fetch-Site must not veto a valid Origin (browsers compute
    // it from the literal spelling: localhost vs 127.0.0.1 is
    // same-site, not same-origin). Valid Origin is decisive.
    for (site, want) in [("cross-site", 303), ("same-site", 303), ("same-origin", 303), ("none", 303)] {
        let extra = format!("Origin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: {site}\r\n");
        let r = do_login(port, &host, &extra, ADMIN_SECRET);
        assert_eq!(status(&r), want, "Sec-Fetch-Site {site}");
    }
}

#[test]
fn dashboard_extra_hosts_are_exact_opt_in() {
    let mut cfg = nyams_dashboard::Config::new(ADMIN_SECRET);
    cfg.extra_hosts = vec!["nas.local:8765".into()];
    let port = start_dashboard(cfg);
    let r = raw(port, "GET /login HTTP/1.1\r\nHost: nas.local:8765\r\n\r\n");
    assert_eq!(status(&r), 200, "{r:.160}");
    let r = do_login(port, "nas.local:8765", "Origin: http://nas.local:8765\r\n", ADMIN_SECRET);
    assert_eq!(status(&r), 303, "{r:.160}");
    for host in ["other.local:8765", "nas.local:9999", "nas.local.evil:8765"] {
        let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!(status(&r), 403, "host {host} is not the opt-in");
    }
}

#[test]
fn dashboard_auth_session_csrf_logout_lifecycle() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut cfg = nyams_dashboard::Config::new(ADMIN_SECRET);
    let counter = Arc::clone(&calls);
    cfg.api_handler = Arc::new(move |method, path, _body| {
        counter.fetch_add(1, Ordering::SeqCst);
        if method == "GET" && path == "/configure" {
            (200, "text/html; charset=utf-8", "<html>configure</html>".to_string())
        } else {
            (200, "application/json", "{\"ok\":true}".to_string())
        }
    });
    let port = start_dashboard(cfg);
    let host = format!("127.0.0.1:{port}");
    // Unauthenticated: / and /configure redirect, /api/* is 401 JSON.
    let r = raw(port, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert_eq!(status(&r), 303);
    assert!(r.contains("Location: /login"), "{r:.200}");
    let r = raw(port, &format!("GET /configure HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert!(r.contains("Location: /login?next=/configure"), "{r:.200}");
    let r = raw(port, &format!("GET /api/state HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert_eq!(status(&r), 401);
    assert!(body_of(&r).contains("\"error\""));
    // Login without CSRF: 403 HTML. Wrong password: 401 HTML, no cookie.
    let body = format!("password={ADMIN_SECRET}");
    let r = raw(port, &format!(
        "POST /login HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}", body.len()
    ));
    assert_eq!(status(&r), 403);
    assert!(r.contains("<html"), "never raw JSON on browser routes: {r:.200}");
    let r = do_login(port, &host, "", "wrong-password");
    assert_eq!(status(&r), 401);
    assert!(r.contains("Wrong password"));
    assert!(!r.to_ascii_lowercase().contains("set-cookie: nyams_session="));
    // Correct login: cookie hardening, long opaque sid.
    let r = do_login(port, &host, "", ADMIN_SECRET);
    assert_eq!(status(&r), 303, "{r:.200}");
    for attr in ["HttpOnly", "SameSite=Strict", "Path=/", "Max-Age="] {
        assert!(r.contains(attr), "cookie missing {attr}: {r:.300}");
    }
    assert_no_secrets(&r, "login response");
    let sid = session_cookie(&r);
    assert!(sid.len() >= 40, "sid too short: {}", sid.len());
    // Session works; forged and tampered sids do not.
    assert_eq!(status(&get_with_cookie(port, "/api/state", &sid)), 200);
    assert_eq!(status(&get_with_cookie(port, "/", &sid)), 200);
    assert_eq!(status(&get_with_cookie(port, "/api/state", &"f".repeat(48))), 401);
    let mut tampered = sid.clone();
    tampered.replace_range(0..1, if sid.starts_with('A') { "B" } else { "A" });
    assert_eq!(status(&get_with_cookie(port, "/api/state", &tampered)), 401);
    // API POST: CSRF required, handler not reached without it, reached with it.
    let dash = get_with_cookie(port, "/", &sid);
    let marker = "const CSRF = '";
    let i = dash.find(marker).expect("dashboard CSRF") + marker.len();
    let token = dash[i..].split('\'').next().unwrap().to_string();
    assert_eq!(token.len(), 64);
    assert_no_secrets(&dash, "dashboard page");
    let post = |extra: &str, body: &str| raw(port, &format!(
        "POST /api/services/sonarr/restart HTTP/1.1\r\nHost: {host}\r\n\
         Cookie: nyams_session={sid}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    let before = calls.load(Ordering::SeqCst);
    assert_eq!(status(&post("", "{}")), 403);
    assert_eq!(status(&post("Origin: http://evil.example\r\n", &format!("{{\"csrf\":\"{token}\"}}"))), 403);
    assert_eq!(calls.load(Ordering::SeqCst), before, "handler reached without auth/CSRF/origin");
    assert_eq!(status(&post("", &format!("{{\"csrf\":\"{token}\"}}"))), 200);
    assert_eq!(calls.load(Ordering::SeqCst), before + 1);
    // Configure page reachable only authed.
    assert_eq!(status(&get_with_cookie(port, "/configure", &sid)), 200);
    // Logout without CSRF: refused, session still valid. With CSRF: revoked.
    let r = raw(port, &format!(
        "POST /logout HTTP/1.1\r\nHost: {host}\r\nCookie: nyams_session={sid}\r\nContent-Length: 0\r\n\r\n"
    ));
    assert_eq!(status(&r), 403, "{r:.200}");
    assert_eq!(status(&get_with_cookie(port, "/api/state", &sid)), 200);
    let body = format!("{{\"csrf\":\"{token}\"}}");
    let r = raw(port, &format!(
        "POST /logout HTTP/1.1\r\nHost: {host}\r\nCookie: nyams_session={sid}\r\n\
         Content-Length: {}\r\n\r\n{body}", body.len()
    ));
    assert_eq!(status(&r), 303);
    assert_eq!(status(&get_with_cookie(port, "/api/state", &sid)), 401);
}

#[test]
fn dashboard_rate_limit_and_session_ttl_and_busy_port() {
    let port = start_dashboard(nyams_dashboard::Config::new(ADMIN_SECRET));
    let host = format!("127.0.0.1:{port}");
    for i in 0..5 {
        assert_eq!(status(&do_login(port, &host, "", "wrong")), 401, "attempt {i}");
    }
    // Sixth attempt: even the correct password is refused, with Retry-After.
    let r = do_login(port, &host, "", ADMIN_SECRET);
    assert_eq!(status(&r), 429, "{r:.200}");
    assert!(r.contains("Retry-After:"), "{r:.200}");
    // Session TTL is absolute.
    let mut cfg = nyams_dashboard::Config::new(ADMIN_SECRET);
    cfg.session_ttl = Duration::from_millis(400);
    let port = start_dashboard(cfg);
    let host = format!("127.0.0.1:{port}");
    let sid = session_cookie(&do_login(port, &host, "", ADMIN_SECRET));
    assert_eq!(status(&get_with_cookie(port, "/api/state", &sid)), 200);
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(status(&get_with_cookie(port, "/api/state", &sid)), 401);
    // Busy port: clear error, never a silently randomized port.
    let blocker = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = blocker.local_addr().unwrap().port();
    let dash = nyams_dashboard::Dashboard::new(nyams_dashboard::Config::new(ADMIN_SECRET));
    let err = dash.serve(&format!("127.0.0.1:{busy}")).unwrap_err();
    assert!(err.to_string().contains("cannot bind"), "{err}");
    assert!(err.to_string().contains(&busy.to_string()), "{err}");
}

#[test]
fn dashboard_parser_rejects_smuggling_shapes() {
    let port = start_dashboard(nyams_dashboard::Config::new(ADMIN_SECRET));
    let host = format!("127.0.0.1:{port}");
    let cases: Vec<(String, u16)> = vec![
        (format!("POST /login HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n"), 400),
        (format!("POST /login HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nabcd"), 400),
        (format!("POST /login HTTP/1.1\r\nHost: {host}\r\n\r\n"), 411),
        (format!("POST /login HTTP/1.1\r\nHost: {host}\r\nContent-Length: 99999\r\n\r\n"), 413),
        (format!("POST /login HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4x\r\n\r\nabcd"), 400),
        (format!("GET / HTTP/9.9\r\nHost: {host}\r\n\r\n"), 505),
        (format!("DELETE / HTTP/1.1\r\nHost: {host}\r\n\r\n"), 405),
        (format!("GET http://evil.example/ HTTP/1.1\r\nHost: {host}\r\n\r\n"), 400),
        (format!("POST /login HTTP/1.1\r\nHost: {host}\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nabcd"), 417),
        (format!("GET /login HTTP/1.1\r\nHost: {host}\r\nX-Pad: {}\r\n\r\n", "a".repeat(20_000)), 431),
    ];
    for (req, want) in cases {
        let r = raw(port, &req);
        assert_eq!(status(&r), want, "req {:.60} -> {r:.120}", req);
    }
    // Still alive and correct after all of that.
    assert_eq!(status(&raw(port, &format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\n\r\n"))), 200);
    // open-redirect via next: external targets collapse to /.
    let csrf = login_csrf(port, &host);
    let body = format!("csrf={csrf}&next=https%3A%2F%2Fevil.example&password={ADMIN_SECRET}");
    let r = raw(port, &format!(
        "POST /login HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}", body.len()
    ));
    assert!(r.contains("Location: /\r\n"), "{r:.200}");
}

// ------------------------------------------------- state_json / configure

/// Fixture builder mirroring the Python `_snapshot()` shape the dashboard
/// template consumes, derived from real config + compose desired state.
/// When `state.rs` lands, replace this builder, keep the assertions.
fn state_json_fixture(cfg: &nyams_config::Config, rendered: &nyams_compose::Rendered) -> String {
    let mut services: Vec<Value> = rendered
        .desired
        .services
        .iter()
        .map(|name| json!({
            "name": name, "title": name, "description": "service",
            "enabled": true, "mode": "local", "externalUrl": "",
            "configured": true, "state": "stopped", "containerName": name,
            "url": "", "port": null, "cpuPercent": null, "memoryBytes": null,
            "network": "—", "image": ""
        }))
        .collect();
    // External services are configured + enabled but never health-checked.
    if cfg.prowlarr_mode == nyams_config::Mode::External {
        services.push(json!({
            "name": "prowlarr", "title": "Prowlarr", "description": "indexers",
            "enabled": true, "mode": "external",
            "externalUrl": cfg.external_prowlarr_url,
            "configured": true, "state": "not created", "containerName": "prowlarr",
            "url": cfg.external_prowlarr_url, "port": null,
            "cpuPercent": null, "memoryBytes": null, "network": "—", "image": ""
        }));
    }
    if cfg.qbittorrent_mode == nyams_config::Mode::External {
        services.push(json!({
            "name": "qbittorrent", "title": "qBittorrent", "description": "torrents",
            "enabled": true, "mode": "external",
            "externalUrl": cfg.qbittorrent_external_url,
            "configured": true, "state": "not created", "containerName": "qbittorrent",
            "url": cfg.qbittorrent_external_url, "port": null,
            "cpuPercent": null, "memoryBytes": null, "network": "—", "image": ""
        }));
    }
    let enabled = services.iter().filter(|s| s["enabled"] == json!(true)).count();
    let external = services.iter().filter(|s| s["mode"] == json!("external")).count();
    let local = enabled - external;
    json!({
        "configured": true,
        "services": services,
        "summary": {
            "total": enabled, "running": 0, "stopped": local,
            "needsAttention": local, "local": local, "external": external,
            "healthy": false
        },
        "jobs": [],
        "resources": {
            "available": false, "runningContainers": 0, "cpuPercent": null,
            "hostCpuCount": null, "cpuCores": null, "memoryBytes": null,
            "hostMemoryBytes": null
        },
        "engine": "Podman",
        "engineError": "",
        "mediaDirectory": cfg.media_directory.to_string_lossy()
    })
    .to_string()
}

fn key_set(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

fn keys(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn state_json_shape_keys_types_and_summary_arithmetic() {
    let cfg = parse_cfg(&legacy_env());
    let mut cc = nyams_compose::Config::default();
    cc.prowlarr = nyams_compose::Mode::External;
    cc.qbittorrent = nyams_compose::Mode::External;
    cc.lidarr = nyams_compose::Mode::Disabled;
    cc.bazarr = nyams_compose::Mode::Disabled;
    cc.seerr = true;
    cc.watchtower = true;
    let rendered = nyams_compose::render(&cc).unwrap();
    let fixture = state_json_fixture(&cfg, &rendered);

    let mut dash_cfg = nyams_dashboard::Config::new(ADMIN_SECRET);
    dash_cfg.state_json = Arc::new(move |_fresh| fixture.clone());
    let port = start_dashboard(dash_cfg);
    let host = format!("127.0.0.1:{port}");
    let sid = session_cookie(&do_login(port, &host, "", ADMIN_SECRET));
    let r = get_with_cookie(port, "/api/state", &sid);
    assert_eq!(status(&r), 200);
    assert!(r.contains("application/json"));
    assert_no_secrets(body_of(&r), "state_json");
    let state: Value = serde_json::from_str(body_of(&r)).expect("state is JSON");

    // Exact top-level shape the template consumes. No more, no less.
    assert_eq!(key_set(&state), keys(&[
        "configured", "services", "summary", "jobs", "resources",
        "engine", "engineError", "mediaDirectory",
    ]));
    assert_eq!(state["configured"], json!(true));
    assert_eq!(state["engine"], json!("Podman"));
    assert!(state["engineError"].is_string());
    assert_eq!(state["mediaDirectory"], json!("/mnt/disk1/pedram/Entertainment"));
    assert!(state["jobs"].is_array());
    assert_eq!(key_set(&state["summary"]), keys(&[
        "total", "running", "stopped", "needsAttention", "local", "external", "healthy",
    ]));
    assert_eq!(key_set(&state["resources"]), keys(&[
        "available", "runningContainers", "cpuPercent", "hostCpuCount",
        "cpuCores", "memoryBytes", "hostMemoryBytes",
    ]));
    let services = state["services"].as_array().unwrap();
    assert!(!services.is_empty());
    for svc in services {
        assert_eq!(key_set(svc), keys(&[
            "name", "title", "description", "enabled", "mode", "externalUrl",
            "configured", "state", "containerName", "url", "port",
            "cpuPercent", "memoryBytes", "network", "image",
        ]), "service shape: {svc}");
        assert!(svc["enabled"].is_boolean() && svc["configured"].is_boolean());
        assert!(matches!(svc["mode"].as_str(), Some("local") | Some("external")));
    }
    // Summary arithmetic must agree with the services array, and external
    // services count as external — never running, never stopped.
    let summary = &state["summary"];
    let enabled = services.iter().filter(|s| s["enabled"] == json!(true)).count() as u64;
    let external = services.iter()
        .filter(|s| s["enabled"] == json!(true) && s["mode"] == json!("external")).count() as u64;
    assert_eq!(summary["total"].as_u64().unwrap(), enabled);
    assert_eq!(summary["external"].as_u64().unwrap(), external);
    assert_eq!(external, 2, "prowlarr + qbittorrent are external in the legacy shape");
    assert_eq!(summary["local"].as_u64().unwrap(), enabled - external);
    assert_eq!(
        summary["running"].as_u64().unwrap() + summary["stopped"].as_u64().unwrap(),
        summary["local"].as_u64().unwrap()
    );
    // Every compose service appears; external ones appear exactly once.
    let names: Vec<&str> = services.iter().map(|s| s["name"].as_str().unwrap()).collect();
    for svc in &rendered.desired.services {
        assert_eq!(names.iter().filter(|n| *n == svc).count(), 1, "{svc} in state");
    }
    assert_eq!(names.iter().filter(|n| **n == "prowlarr").count(), 1);
    assert_eq!(names.iter().filter(|n| **n == "qbittorrent").count(), 1);
    assert!(names.contains(&"seerr") && names.contains(&"jellyfin"));
}

#[test]
fn configure_boundary_never_leaks_or_echoes_secrets() {
    // The configure contract: saved secrets are reported as booleans only,
    // submitted secret values are never echoed back, and the server
    // enforces auth+CSRF+origin before the handler ever runs.
    let calls = Arc::new(AtomicUsize::new(0));
    let mut dash_cfg = nyams_dashboard::Config::new(ADMIN_SECRET);
    let counter = Arc::clone(&calls);
    dash_cfg.api_handler = Arc::new(move |method, path, _body| {
        counter.fetch_add(1, Ordering::SeqCst);
        if method == "GET" && path == "/configure" {
            (200, "text/html; charset=utf-8",
             "<html>NYAMS_ADMIN_PASSWORD saved: yes</html>".to_string())
        } else {
            (200, "application/json",
             "{\"ok\":true,\"savedSecrets\":{\"NYAMS_ADMIN_PASSWORD\":true,\"SONARR_API_KEY\":true}}"
                 .to_string())
        }
    });
    let port = start_dashboard(dash_cfg);
    let host = format!("127.0.0.1:{port}");
    // Unauthenticated configure: handler untouched.
    let r = raw(port, &format!("GET /configure HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert_eq!(status(&r), 303);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let sid = session_cookie(&do_login(port, &host, "", ADMIN_SECRET));
    let dash = get_with_cookie(port, "/", &sid);
    let marker = "const CSRF = '";
    let i = dash.find(marker).unwrap() + marker.len();
    let token = dash[i..].split('\'').next().unwrap().to_string();
    // GET /configure authed: booleans only, no secret values.
    let r = get_with_cookie(port, "/configure", &sid);
    assert_eq!(status(&r), 200);
    assert_no_secrets(&r, "configure page");
    // POST a configure payload containing secrets: response must not echo.
    let body = format!(
        "{{\"csrf\":\"{token}\",\"NYAMS_ADMIN_PASSWORD\":\"{ADMIN_SECRET}\",\"SONARR_API_KEY\":\"{SONARR_SECRET}\"}}"
    );
    let r = raw(port, &format!(
        "POST /api/services/sonarr/configure HTTP/1.1\r\nHost: {host}\r\n\
         Cookie: nyams_session={sid}\r\nContent-Length: {}\r\n\r\n{body}", body.len()
    ));
    assert_eq!(status(&r), 200, "{r:.200}");
    assert_no_secrets(&r, "configure response");
    assert!(body_of(&r).contains("\"savedSecrets\""));
    // Cross-origin configure POST: rejected before handler.
    let before = calls.load(Ordering::SeqCst);
    let r = raw(port, &format!(
        "POST /api/services/sonarr/configure HTTP/1.1\r\nHost: {host}\r\n\
         Origin: http://evil.example\r\nCookie: nyams_session={sid}\r\n\
         Content-Length: {}\r\n\r\n{body}", body.len()
    ));
    assert_eq!(status(&r), 403);
    assert_eq!(calls.load(Ordering::SeqCst), before);
}

// ---------------------------------------------------------------- backup

fn seed_install(root: &Path) -> (PathBuf, PathBuf) {
    let install = root.join("install");
    let dest = root.join("backups");
    std::fs::create_dir_all(install.join("config/sonarr")).unwrap();
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(install.join(".env"), legacy_env()).unwrap();
    std::fs::write(
        install.join("podman-compose.yml"),
        nyams_compose::render(&full_compose()).unwrap().compose_yaml,
    ).unwrap();
    std::fs::write(install.join("config/sonarr/config.xml"), "<Config/>".repeat(500)).unwrap();
    std::fs::write(install.join("custom-services.yml"), "services: {}\n").unwrap();
    (install, dest)
}

fn backup_opts(install: &Path, dest: &Path) -> nyams_backup::BackupOptions {
    nyams_backup::BackupOptions {
        install_dir: install.to_path_buf(),
        dest_dir: dest.to_path_buf(),
        media_dir: "/mnt/disk1/pedram/Entertainment".into(),
        includes_media: false,
        running_services: vec!["jellyfin".into(), "sonarr".into(), "seerr".into()],
        nyams_version: "0.2.0".into(),
        epoch: 1_700_000_000,
        exclude: vec!["backups".into()],
        media_root: None,
    }
}

#[test]
fn backup_roundtrip_verify_extract_byte_identical() {
    let root = tmp("backup-rt");
    let (install, dest) = seed_install(&root);
    let created = nyams_backup::create_backup(&backup_opts(&install, &dest)).unwrap();
    assert!(created.archive.file_name().unwrap().to_string_lossy().contains("1700000000"));
    assert!(created.skipped_symlinks.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&created.archive).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&created.sidecar).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(nyams_backup::sidecar_status(&created.archive).unwrap(), Some(true));
    let manifest = nyams_backup::verify_backup(&created.archive).unwrap();
    assert_eq!(manifest.format, 2);
    assert_eq!(manifest.nyams_version, "0.2.0");
    assert_eq!(manifest.created_epoch, 1_700_000_000);
    assert!(!manifest.includes_media);
    assert_eq!(manifest.running_services, vec!["jellyfin", "sonarr", "seerr"]);
    let paths: BTreeSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, [".env", "config/sonarr/config.xml", "custom-services.yml", "podman-compose.yml"]
        .into_iter().collect::<BTreeSet<_>>());
    for f in &manifest.files {
        assert_eq!(f.sha256.len(), 64);
        assert_eq!(f.size, std::fs::metadata(install.join(&f.path)).unwrap().len());
    }
    assert_no_secrets(&format!("{manifest:?}"), "backup manifest");
    // Extract: byte-identical tree, .env forced 0600.
    let staging = root.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    nyams_backup::verify_or_extract(&created.archive, Some(&staging)).unwrap();
    for rel in [".env", "podman-compose.yml", "config/sonarr/config.xml", "custom-services.yml"] {
        assert_eq!(
            std::fs::read(staging.join(rel)).unwrap(),
            std::fs::read(install.join(rel)).unwrap(),
            "{rel} roundtrip"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(staging.join(".env")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Extracted .env still loads as the legacy config (restore path).
    let restored = parse_cfg(&std::fs::read_to_string(staging.join(".env")).unwrap());
    assert_eq!(restored.admin_password, ADMIN_SECRET);
    assert_eq!(restored.prowlarr_mode, nyams_config::Mode::External);
    // Listing sees it, sidecar verified.
    let listed = nyams_backup::list_backups(&dest, true).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].sidecar, Some(true));
    assert!(listed[0].size > 0);
    assert!(nyams_backup::list_backups(&root.join("absent"), true).unwrap().is_empty());
}

#[test]
fn backup_is_deterministic_and_excludes_itself() {
    let root = tmp("backup-det");
    let (install, dest) = seed_install(&root);
    // A backups dir inside the install tree must not recurse into itself.
    std::fs::create_dir_all(install.join("backups")).unwrap();
    std::fs::write(install.join("backups/old.tar.gz"), "old").unwrap();
    let a = nyams_backup::create_backup(&backup_opts(&install, &dest)).unwrap();
    assert!(!a.manifest.files.iter().any(|f| f.path.starts_with("backups/")));
    let dest2 = root.join("backups2");
    std::fs::create_dir_all(&dest2).unwrap();
    let b = nyams_backup::create_backup(&backup_opts(&install, &dest2)).unwrap();
    assert_eq!(
        std::fs::read(&a.archive).unwrap(),
        std::fs::read(&b.archive).unwrap(),
        "same tree + same epoch = same bytes"
    );
    // Full backup naming is distinct.
    let mut opts = backup_opts(&install, &dest2);
    opts.includes_media = true;
    opts.epoch = 1_700_000_001;
    let full = nyams_backup::create_backup(&opts).unwrap();
    assert!(full.archive.file_name().unwrap().to_string_lossy().contains("full-"));
    assert!(full.manifest.includes_media);
}

#[test]
fn backup_tamper_every_form_rejected() {
    let root = tmp("backup-tamper");
    let (install, dest) = seed_install(&root);
    let created = nyams_backup::create_backup(&backup_opts(&install, &dest)).unwrap();
    let bytes = std::fs::read(&created.archive).unwrap();
    // Flipped byte anywhere.
    for at in [0, bytes.len() / 3, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[at] ^= 0xff;
        let path = root.join(format!("bad-{at}.tar.gz"));
        std::fs::write(&path, &bad).unwrap();
        assert!(nyams_backup::verify_backup(&path).is_err(), "flip at {at} must fail");
    }
    // Truncated, trailing garbage, empty, not gzip at all.
    let trunc = root.join("trunc.tar.gz");
    std::fs::write(&trunc, &bytes[..bytes.len() - 20]).unwrap();
    assert!(nyams_backup::verify_backup(&trunc).is_err());
    let mut trail = bytes.clone();
    trail.extend_from_slice(b"garbage");
    let trail_path = root.join("trail.tar.gz");
    std::fs::write(&trail_path, &trail).unwrap();
    assert!(nyams_backup::verify_backup(&trail_path).is_err());
    let empty = root.join("empty.tar.gz");
    std::fs::write(&empty, b"").unwrap();
    assert!(nyams_backup::verify_backup(&empty).is_err());
    let text = root.join("text.tar.gz");
    std::fs::write(&text, b"not a backup").unwrap();
    assert!(nyams_backup::verify_backup(&text).is_err());
    // Sidecar: tampered archive mismatches, missing sidecar is None.
    let copy = root.join("copy.tar.gz");
    let mut tampered = bytes.clone();
    tampered[100] ^= 0x01;
    std::fs::write(&copy, &tampered).unwrap();
    std::fs::copy(&created.sidecar, root.join("copy.tar.gz.sha256")).unwrap();
    assert_eq!(nyams_backup::sidecar_status(&copy).unwrap(), Some(false));
    let lone = root.join("lone.tar.gz");
    std::fs::write(&lone, &bytes).unwrap();
    assert_eq!(nyams_backup::sidecar_status(&lone).unwrap(), None);
    // The untouched original still verifies (tamper tests touched copies).
    assert!(nyams_backup::verify_backup(&created.archive).is_ok());
}

#[test]
fn backup_symlink_policy_escaping_skipped_inside_stored() {
    let root = tmp("backup-links");
    let (install, dest) = seed_install(&root);
    std::fs::write(root.join("outside.txt"), "outside").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("outside.txt"), install.join("escape.txt")).unwrap();
        std::os::unix::fs::symlink(install.join(".env"), install.join("env-link")).unwrap();
        std::os::unix::fs::symlink(install.join("nope"), install.join("dangling")).unwrap();
    }
    let created = nyams_backup::create_backup(&backup_opts(&install, &dest)).unwrap();
    assert!(created.skipped_symlinks.contains(&"escape.txt".to_string()), "{:?}", created.skipped_symlinks);
    assert!(created.skipped_symlinks.contains(&"dangling".to_string()), "{:?}", created.skipped_symlinks);
    let manifest = nyams_backup::verify_backup(&created.archive).unwrap();
    assert!(manifest.files.iter().any(|f| f.path == "env-link"));
    assert!(!manifest.files.iter().any(|f| f.path == "escape.txt"));
}

// ---------------------------------------------------------------- doctor

fn doctor_ctx(env_raw: &str, compose_raw: &str, ps: &str) -> nyams_doctor::doctor::Ctx {
    let (env, _) = nyams_doctor::doctor::config::parse_env(env_raw);
    nyams_doctor::doctor::Ctx {
        install_dir: PathBuf::from("/nonexistent-nyams-it"),
        env,
        env_raw: env_raw.to_string(),
        compose_raw: compose_raw.to_string(),
        ps_snapshot: ps.to_string(),
        podman_pause_error: String::new(),
        probe_timeout: Duration::from_millis(100),
    }
}

fn has(out: &[nyams_doctor::doctor::Outcome], id: &str, st: nyams_doctor::doctor::Status) -> bool {
    out.iter().any(|o| o.id == id && o.status == st)
}

#[test]
fn doctor_legacy_host_net_stack_warns_per_service_incl_seerr() {
    use nyams_doctor::doctor::{config, containers, Status};
    // The user's diag: old host-net compose still live, everything
    // LAN-exposed, Watchtower on, Seerr host-net with no exemption.
    let ps = "jellyfin\trunning\thost\t0.0.0.0:8096->8096/tcp\n\
              sonarr\trunning\thost\t0.0.0.0:8989->8989/tcp\n\
              radarr\trunning\thost\t0.0.0.0:7878->7878/tcp\n\
              seerr\trunning\thost\t0.0.0.0:5055->5055/tcp\n\
              watchtower\trunning\tnyams\t\n\
              lidarr\texited\tnyams\t\n";
    let ctx = doctor_ctx(&legacy_env(), "", ps);
    let out = containers::states(&ctx);
    for svc in ["jellyfin", "sonarr", "radarr", "seerr"] {
        assert!(has(&out, &format!("container.{svc}"), Status::Warn), "{svc}: {out:?}");
        let row = out.iter().find(|o| o.id == format!("container.{svc}")).unwrap();
        assert!(row.detail.contains("host-networked"), "{}", row.detail);
        assert!(row.fix.as_deref().unwrap_or("").contains("restart"), "{row:?}");
    }
    assert!(!has(&out, "container.lidarr", Status::Fail), "disabled lidarr must not FAIL: {out:?}");
    assert!(has(&out, "container.watchtower", Status::Pass));
    // Legacy compose text: hostnet + LAN ports + watchtower all flagged.
    let legacy_compose = "services:\n  sonarr:\n    network_mode: host\n    ports:\n      - \"0.0.0.0:8989:8989\"\n  seerr:\n    network_mode: host\n";
    let ctx = doctor_ctx(&legacy_env(), legacy_compose, "");
    let out = config::compose_drift(&ctx);
    assert!(out.iter().filter(|o| o.id == "compose.hostnet").count() >= 2, "{out:?}");
    assert!(out.iter().any(|o| o.id == "compose.hostnet" && o.detail.contains("seerr")), "{out:?}");
    assert!(has(&out, "compose.lanport", Status::Warn));
    assert!(has(&out, "compose.watchtower", Status::Warn));
    // Freshly generated compose: no host-net finding, ever.
    let rendered = nyams_compose::render(&full_compose()).unwrap();
    let ctx = doctor_ctx("WATCHTOWER_ENABLED=false\n", &rendered.compose_yaml, "");
    let out = config::compose_drift(&ctx);
    assert!(!out.iter().any(|o| o.id == "compose.hostnet"), "{out:?}");
    // Missing compose / missing snapshot are loud, not silent passes.
    let out = config::compose_drift(&doctor_ctx("", "", ""));
    assert!(has(&out, "compose.file", Status::Fail));
    let out = containers::states(&doctor_ctx("", "", ""));
    assert!(has(&out, "containers", Status::Skip));
    let out = containers::states(&doctor_ctx(&legacy_env(), "", "unrelated\trunning\tnyams\t\n"));
    assert!(has(&out, "container.sonarr", Status::Fail), "enabled local missing container FAILs: {out:?}");
}

#[test]
fn doctor_disk_89_percent_warns_and_low_free_fails() {
    use nyams_doctor::doctor::{host, Status};
    // The user's media disk: 89% used, 45GB free. WARN, not invisible.
    let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
              /dev/sda1 419430400 373293056 47185920 89% /mnt/disk1\n";
    let (pct, free) = host::parse_df(df).unwrap();
    assert_eq!(pct, 89);
    assert!((free - 45.0).abs() < 0.1, "{free}");
    let o = host::disk_outcome("disk.media", "/mnt/disk1", pct, free);
    assert_eq!(o.status, Status::Warn);
    assert!(o.detail.contains("89%"), "{}", o.detail);
    assert!(o.fix.is_some());
    // Boundaries: nearly-full free space fails even at lower percent;
    // healthy disk passes; garbage df parses to None.
    assert_eq!(host::disk_outcome("d", "/x", 89, 1.5).status, Status::Fail);
    assert_eq!(host::disk_outcome("d", "/x", 50, 1.0).status, Status::Fail);
    assert_eq!(host::disk_outcome("d", "/x", 84, 50.0).status, Status::Pass);
    assert_eq!(host::disk_outcome("d", "/x", 85, 50.0).status, Status::Warn);
    assert!(host::parse_df("garbage").is_none());
    assert!(host::parse_df("").is_none());
    // WARN exits 0, FAIL exits 1: doctor exit-code contract.
    let warn = vec![host::disk_outcome("d", "/x", 89, 45.0)];
    assert_eq!(nyams_doctor::doctor::exit_code(&warn), 0);
    let fail = vec![host::disk_outcome("d", "/x", 99, 0.5)];
    assert_eq!(nyams_doctor::doctor::exit_code(&fail), 1);
    assert_eq!(nyams_doctor::doctor::exit_code(&[]), 0);
}

#[test]
fn doctor_env_lint_catches_user_case_without_leaking_secrets() {
    use nyams_doctor::doctor::{config, render, Status};
    // changeme fails, short warns, duplicate warns, typo warns.
    let out = config::env_lint(&doctor_ctx("NYAMS_ADMIN_PASSWORD=changeme\n", "", ""));
    assert!(has(&out, "env.password", Status::Fail));
    let out = config::env_lint(&doctor_ctx("NYAMS_ADMIN_PASSWORD=pedi\n", "", ""));
    assert!(has(&out, "env.password", Status::Warn));
    let out = config::env_lint(&doctor_ctx(
        &format!("NYAMS_ADMIN_PASSWORD={ADMIN_SECRET}\nNYAMS_ADMIN_PASSWORD={ADMIN_SECRET}\n"),
        "", "",
    ));
    assert!(has(&out, "env.duplicate", Status::Warn));
    assert_no_secrets(&render::render_text(&out, true), "doctor text");
    assert_no_secrets(&render::render_json(&out), "doctor json");
    let out = config::env_lint(&doctor_ctx("", "", ""));
    assert!(has(&out, "env.file", Status::Fail));
    // Renderers: JSON shape is [{id,status,detail,fix}], text shows fixes.
    let outcomes = vec![
        nyams_doctor::doctor::Outcome::pass("a.ok", nyams_doctor::doctor::Section::Host, "fine"),
        nyams_doctor::doctor::Outcome::warn(
            "b.warn", nyams_doctor::doctor::Section::Config, "meh \"quoted\"", "do the thing",
        ),
    ];
    let parsed: Value = serde_json::from_str(&render::render_json(&outcomes)).unwrap();
    let rows = parsed.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(key_set(&rows[0]), keys(&["id", "status", "detail", "fix"]));
    assert_eq!(rows[0]["status"], json!("PASS"));
    assert_eq!(rows[0]["fix"], Value::Null);
    assert_eq!(rows[1]["detail"], json!("meh \"quoted\""));
    assert_eq!(rows[1]["fix"], json!("do the thing"));
    let text = render::render_text(&outcomes, false);
    assert!(text.contains("WARN") && text.contains("fix: do the thing"), "{text}");
    assert!(text.contains("0 FAIL, 1 WARN, 1 PASS"), "{text}");
}

#[test]
fn doctor_wiring_and_api_identity_outcomes() {
    use nyams_doctor::doctor::{api, wiring, Status};
    // One host value per network mode, derived every run, no flip-flop.
    // Local container qBit: service DNS from bridge, loopback host-net.
    assert_eq!(wiring::expected_qbit_host("host"), "127.0.0.1");
    assert_eq!(wiring::expected_qbit_host("nyams"), "qbittorrent");
    assert_eq!(wiring::expected_qbit_host(""), "qbittorrent");
    assert_eq!(wiring::wiring_outcome("sonarr", "127.0.0.1", Some("200")).status, Status::Pass);
    assert_eq!(wiring::wiring_outcome("sonarr", "127.0.0.1", Some("403")).status, Status::Warn, "403 proves reachability, not qBit identity");
    assert_eq!(wiring::wiring_outcome("sonarr", "127.0.0.1", Some("500")).status, Status::Fail);
    let o = wiring::wiring_outcome("sonarr", "host.containers.internal", None);
    assert_eq!(o.status, Status::Fail);
    assert!(o.fix.is_some());
    // Arr identity: right app passes, wrong app / 401 / down fail fast.
    let sonarr = &api::ARR[0];
    assert_eq!(sonarr.name, "sonarr");
    let resp = |status: u16, body: &str| Some(api::HttpResponse { status, body: body.to_string() });
    assert_eq!(api::arr_outcome(sonarr, resp(200, "{\"appName\":\"Sonarr\"}")).status, Status::Pass);
    assert_eq!(api::arr_outcome(sonarr, resp(200, "{\"appName\":\"Radarr\"}")).status, Status::Fail);
    assert_eq!(api::arr_outcome(sonarr, resp(401, "{}")).status, Status::Fail);
    assert_eq!(api::arr_outcome(sonarr, resp(200, "{}")).status, Status::Warn);
    assert_eq!(api::arr_outcome(sonarr, None).status, Status::Fail);
    // qBit ban is a FAIL with the fix, never a retry loop.
    assert_eq!(api::qbit_outcome(resp(403, "banned")).status, Status::Fail);
    assert_eq!(api::qbit_outcome(resp(200, "v5.0.0")).status, Status::Pass);
    assert_eq!(api::qbit_outcome(None).status, Status::Fail);
}

#[test]
fn doctor_registry_unique_and_panicking_check_becomes_fail_row() {
    use nyams_doctor::doctor::{self, Status};
    let registry = doctor::registry();
    let ids: BTreeSet<&str> = registry.iter().map(|c| c.id).collect();
    assert_eq!(ids.len(), registry.len(), "duplicate check ids");
    for id in [
        "podman.present", "disk", "env.file", "compose.drift", "containers",
        "api.arr", "api.qbit", "api.dashboard", "wiring.arr_qbit",
    ] {
        assert!(ids.contains(id), "registry missing {id}");
    }
    fn boom(_: &doctor::Ctx) -> Vec<doctor::Outcome> {
        panic!("boom");
    }
    let checks = vec![doctor::Check { id: "boom", section: doctor::Section::Host, run: boom }];
    let out = doctor::run_all(&doctor_ctx("", "", ""), &checks);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].status, Status::Fail);
    assert_eq!(doctor::exit_code(&out), 1);
    // Compose drift traps: bare port bypass + published-port collision.
    let bypass = "services:\n  mine:\n    ports:\n      - \"18080\"\n";
    let out = doctor::config::compose_drift(&doctor_ctx("", bypass, ""));
    assert!(has(&out, "compose.loopback_bypass", Status::Warn), "{out:?}");
    let collide = "services:\n  a:\n    ports:\n      - \"127.0.0.1:8989:8989\"\n  b:\n    ports:\n      - \"127.0.0.1:8989:8989\"\n";
    let out = doctor::config::compose_drift(&doctor_ctx("", collide, ""));
    assert!(has(&out, "compose.port_collision", Status::Fail), "{out:?}");
}

// --------------------------------------------------------------- reconcile

fn desired_client(this_machine: bool) -> nyams_arr::DesiredClient {
    nyams_arr::DesiredClient {
        host: "host.containers.internal".into(),
        port: 8081,
        use_ssl: false,
        url_base: String::new(),
        username: "pedi".into(),
        password: nyams_arr::Secret::new(QBIT_SECRET),
        category: "tv".into(),
        this_machine,
    }
}

fn qbit_client_obj(id: i64, name: &str, host: &str, port: u16, category: &str) -> Map<String, Value> {
    json!({
        "id": id, "name": name, "implementation": "QBittorrent",
        "enable": true, "priority": 7,
        "fields": [
            {"name": "host", "value": host},
            {"name": "port", "value": port},
            {"name": "useSsl", "value": false},
            {"name": "urlBase", "value": ""},
            {"name": "tvCategory", "value": category},
            {"name": "username", "value": "olduser"},
            {"name": "password", "value": "oldpass"},
            {"name": "ratioLimit", "value": 2}
        ]
    })
    .as_object()
    .unwrap()
    .clone()
}

fn payload_field(payload: &Value, name: &str) -> Value {
    nyams_arr::field_value(payload.as_object().unwrap(), name)
        .cloned()
        .unwrap_or(Value::Null)
}

#[test]
fn reconcile_managed_client_full_correction_and_idempotent() {
    use nyams_arr::{plan_download_client, Action, ArrKind};
    let desired = desired_client(true);
    // Drifted managed client: wrong host/port/category/credentials, disabled.
    let mut drifted = qbit_client_obj(3, nyams_arr::MANAGED_CLIENT_NAME, "127.0.0.1", 8080, "wrong");
    drifted.insert("enable".into(), json!(false));
    let action = plan_download_client(ArrKind::Sonarr, &desired, &[drifted]);
    let Action::UpdateClient { id, payload, adopted } = action else {
        panic!("expected UpdateClient");
    };
    assert_eq!(id, 3);
    assert!(!adopted);
    assert_eq!(payload["enable"], json!(true));
    assert_eq!(payload["priority"], json!(7), "unknown top-level fields survive");
    assert_eq!(payload_field(&payload, "host"), json!("host.containers.internal"));
    assert_eq!(payload_field(&payload, "port"), json!(8081));
    assert_eq!(payload_field(&payload, "tvCategory"), json!("tv"));
    assert_eq!(payload_field(&payload, "username"), json!("pedi"));
    assert_eq!(payload_field(&payload, "password"), json!(QBIT_SECRET));
    assert_eq!(payload_field(&payload, "ratioLimit"), json!(2), "unknown fields survive");
    // Idempotent: applying the plan then re-planning is a Noop.
    let applied = payload.as_object().unwrap().clone();
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired, &[applied]),
        Action::Noop { .. }
    ));
    // Category field is per-kind.
    let radarr = plan_download_client(ArrKind::Radarr, &desired, &[]);
    let Action::CreateClient { fields } = radarr else { panic!("{radarr:?}") };
    assert!(fields.iter().any(|(n, v)| n == "movieCategory" && v == &json!("tv")));
    // Managed client without a valid id: Skip, never guess.
    let mut no_id = qbit_client_obj(0, nyams_arr::MANAGED_CLIENT_NAME, "127.0.0.1", 8080, "tv");
    no_id.remove("id");
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired, &[no_id]),
        Action::Skip { .. }
    ));
    // Non-qBit clients are invisible to the planner.
    let other = json!({"id": 9, "name": "SAB", "implementation": "Sabnzbd", "fields": []})
        .as_object().unwrap().clone();
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired, &[other]),
        Action::CreateClient { .. }
    ));
}

#[test]
fn reconcile_adoption_only_this_machine_keeps_user_fields() {
    use nyams_arr::{plan_download_client, Action, ArrKind};
    // The user's broken setup: hand-made client pointing at a stale alias.
    let mut existing = qbit_client_obj(5, "My qBit", "127.0.0.1", 8080, "mytv");
    existing.insert("enable".into(), json!(false));
    // This machine: adopt, correct routing only. Name/enable/category/
    // credentials are the user's and stay exactly as they are — this is
    // the fix for "why do I have to edit Sonarr manually now".
    let action = plan_download_client(ArrKind::Sonarr, &desired_client(true), &[existing.clone()]);
    let Action::UpdateClient { id, payload, adopted } = action else {
        panic!("expected adoption");
    };
    assert_eq!(id, 5);
    assert!(adopted);
    assert_eq!(payload["name"], json!("My qBit"));
    assert_eq!(payload["enable"], json!(true), "adopted disabled client is repaired to enabled (audit S2-9)");
    assert_eq!(payload_field(&payload, "tvCategory"), json!("mytv"));
    assert_eq!(payload_field(&payload, "username"), json!("olduser"));
    assert_eq!(payload_field(&payload, "password"), json!("oldpass"));
    assert_eq!(payload_field(&payload, "host"), json!("host.containers.internal"));
    assert_eq!(payload_field(&payload, "port"), json!(8081));
    // Re-planning the adopted object is a Noop.
    let applied = payload.as_object().unwrap().clone();
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired_client(true), &[applied]),
        Action::Noop { .. }
    ));
    // Not this machine: foreign client is never touched; create managed.
    let action = plan_download_client(ArrKind::Sonarr, &desired_client(false), &[existing]);
    assert!(matches!(action, Action::CreateClient { .. }), "{action:?}");
    // Every this-machine alias is adoptable; a LAN host is not.
    for alias in ["localhost", "::1", "host.docker.internal", "host.containers.internal"] {
        let obj = qbit_client_obj(5, "Mine", alias, 9999, "tv");
        let action = plan_download_client(ArrKind::Sonarr, &desired_client(true), &[obj]);
        assert!(
            matches!(action, Action::UpdateClient { adopted: true, .. }),
            "alias {alias}: {action:?}"
        );
    }
    // Private-IP host adopted only with corroborating evidence:
    // same port as desired (8081) = stale own-LAN-IP spelling;
    // a different port is a foreign NAS client, never hijacked.
    let lan = qbit_client_obj(5, "Stale LAN qBit", "192.168.1.50", 8081, "tv");
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired_client(true), &[lan]),
        Action::UpdateClient { adopted: true, .. }
    ));
    let foreign_lan = qbit_client_obj(5, "NAS qBit", "192.168.1.99", 8080, "tv");
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired_client(true), &[foreign_lan]),
        Action::CreateClient { .. }
    ));
    let nas = qbit_client_obj(5, "NAS qBit", "nas.local", 8080, "tv");
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired_client(true), &[nas]),
        Action::CreateClient { .. }
    ));
    // Create payload built from schema: managed name, enabled, no id.
    let schema = vec![qbit_client_obj(42, "template", "x", 1, "tv")];
    let Action::CreateClient { fields } =
        plan_download_client(ArrKind::Sonarr, &desired_client(true), &[])
    else { panic!("create expected") };
    let payload = nyams_arr::build_create_client(&schema, &fields).unwrap();
    assert_eq!(payload["name"], json!(nyams_arr::MANAGED_CLIENT_NAME));
    assert_eq!(payload["enable"], json!(true));
    assert!(payload.get("id").is_none());
    assert_eq!(payload_field(&payload, "host"), json!("host.containers.internal"));
    assert!(nyams_arr::build_create_client(&[], &fields).is_none());
}

#[test]
fn reconcile_stale_mapping_corrected_not_piled_up() {
    use nyams_arr::{plan_remote_path_mapping, Action, DesiredMapping};
    let desired = DesiredMapping {
        host: "host.containers.internal".into(),
        remote_path: "/data/torrents".into(),
        local_path: "/data/torrents".into(),
        this_machine: true,
    };
    let obj = |v: Value| v.as_object().unwrap().clone();
    // Exact host+remote, drifted localPath (Python preserved it forever).
    let actual = vec![obj(json!({
        "id": 2, "host": "host.containers.internal",
        "remotePath": "/data/torrents/", "localPath": "/external-downloads"
    }))];
    let Action::UpdateMapping { id, payload } = plan_remote_path_mapping(&desired, &actual)
    else { panic!("expected UpdateMapping") };
    assert_eq!(id, 2);
    assert_eq!(payload["localPath"], json!("/data/torrents"));
    assert!(!payload.to_string().contains("/external-downloads"));
    // Stale this-machine mapping (old alias, old drive): adopt + correct
    // the same row instead of piling up a second mapping.
    let actual = vec![obj(json!({
        "id": 3, "host": "127.0.0.1",
        "remotePath": "/old/downloads", "localPath": "/external-downloads"
    }))];
    let Action::UpdateMapping { id, payload } = plan_remote_path_mapping(&desired, &actual)
    else { panic!("expected stale-mapping adoption") };
    assert_eq!(id, 3);
    assert_eq!(payload["host"], json!("host.containers.internal"));
    assert_eq!(payload["remotePath"], json!("/data/torrents"));
    assert_eq!(payload["localPath"], json!("/data/torrents"));
    // Idempotent re-plan.
    let applied = vec![payload.as_object().unwrap().clone()];
    assert!(matches!(plan_remote_path_mapping(&desired, &applied), Action::Noop { .. }));
    // Trailing-slash-only difference is already correct.
    let actual = vec![obj(json!({
        "id": 4, "host": "host.containers.internal",
        "remotePath": "/data/torrents/", "localPath": "/data/torrents/"
    }))];
    assert!(matches!(plan_remote_path_mapping(&desired, &actual), Action::Noop { .. }));
    // Foreign mapping + not this machine: create, never touch theirs.
    let foreign = DesiredMapping { this_machine: false, ..desired.clone() };
    let actual = vec![obj(json!({
        "id": 6, "host": "nas.local", "remotePath": "/dl", "localPath": "/dl"
    }))];
    let Action::CreateMapping { payload } = plan_remote_path_mapping(&foreign, &actual)
    else { panic!("expected CreateMapping") };
    assert_eq!(payload["host"], json!("host.containers.internal"));
    assert_eq!(payload["localPath"], json!("/data/torrents"));
    // Stale mapping without id: Skip.
    let actual = vec![obj(json!({"host": "localhost", "remotePath": "/x", "localPath": "/y"}))];
    assert!(matches!(plan_remote_path_mapping(&desired, &actual), Action::Skip { .. }));
}

#[test]
fn reconcile_prowlarr_application_fullsync_never_addonly() {
    use nyams_arr::{plan_application, Action, ArrKind, DesiredApplication, Secret};
    let desired = DesiredApplication {
        kind: ArrKind::Sonarr,
        app_url: "http://sonarr:8989".into(),
        prowlarr_url: "http://prowlarr:9696".into(),
        api_key: Secret::new(SONARR_SECRET),
    };
    // Existing managed app stuck on addOnly with partial categories:
    // the empty-indexer bug. Must become fullSync + full category set.
    let existing = json!({
        "id": 7, "name": "Sonarr (NYAMS)", "implementation": "Sonarr",
        "syncLevel": "addOnly",
        "fields": [
            {"name": "prowlarrUrl", "value": "http://127.0.0.1:9696"},
            {"name": "baseUrl", "value": "http://127.0.0.1:8989"},
            {"name": "apiKey", "value": "stale"},
            {"name": "syncCategories", "value": [5000]},
            {"name": "customField", "value": "keep"}
        ]
    }).as_object().unwrap().clone();
    let Action::UpdateApplication { id, payload } = plan_application(&desired, &[existing])
    else { panic!("expected UpdateApplication") };
    assert_eq!(id, 7);
    assert_eq!(payload["syncLevel"], json!("fullSync"));
    assert_eq!(payload_field(&payload, "prowlarrUrl"), json!("http://prowlarr:9696"));
    assert_eq!(payload_field(&payload, "baseUrl"), json!("http://sonarr:8989"));
    assert_eq!(payload_field(&payload, "apiKey"), json!(SONARR_SECRET));
    assert_eq!(
        payload_field(&payload, "syncCategories"),
        json!([5000, 5010, 5020, 5030, 5040, 5045, 5050, 5060, 5070, 5080])
    );
    assert_eq!(payload_field(&payload, "customField"), json!("keep"));
    // Idempotent.
    let applied = payload.as_object().unwrap().clone();
    assert!(matches!(plan_application(&desired, &[applied]), Action::Noop { .. }));
    // Foreign app (not NYAMS-managed) is never adopted or overwritten.
    let foreign = json!({
        "id": 8, "name": "Sonarr", "implementation": "Sonarr", "syncLevel": "addOnly",
        "fields": []
    }).as_object().unwrap().clone();
    let Action::CreateApplication { fields } = plan_application(&desired, &[foreign])
    else { panic!("expected CreateApplication") };
    assert!(fields.iter().any(|(n, v)| n == "syncCategories" && v.as_array().unwrap().len() == 10));
    // Create payload from schema carries fullSync from birth.
    let schema = vec![json!({
        "id": 1, "name": "template", "implementation": "Sonarr",
        "syncLevel": "addOnly", "fields": []
    }).as_object().unwrap().clone()];
    let payload = nyams_arr::build_create_application(&schema, &desired, &fields).unwrap();
    assert_eq!(payload["name"], json!("Sonarr (NYAMS)"));
    assert_eq!(payload["syncLevel"], json!("fullSync"));
    assert!(payload.get("id").is_none());
    // Category sets per kind; Prowlarr itself syncs nothing.
    assert_eq!(ArrKind::Radarr.sync_categories()[0], 2000);
    assert_eq!(ArrKind::Lidarr.sync_categories(), &[3000, 3010, 3020, 3030, 3040]);
    assert!(ArrKind::Prowlarr.sync_categories().is_empty());
    assert_eq!(ArrKind::Sonarr.api_version(), "v3");
    assert_eq!(ArrKind::Prowlarr.api_version(), "v1");
    // Host resolution is mode-aware and stable.
    assert_eq!(nyams_arr::resolve_qbit_host("127.0.0.1", true), "127.0.0.1");
    assert_eq!(nyams_arr::resolve_qbit_host("127.0.0.1", false), "host.containers.internal");
    assert_eq!(nyams_arr::resolve_qbit_host("localhost", false), "host.containers.internal");
    assert_eq!(nyams_arr::resolve_qbit_host("nas.local", false), "nas.local");
    assert!(nyams_arr::is_this_machine("host.docker.internal"));
    assert!(!nyams_arr::is_this_machine("nas.local"));
}

// Fake transport: scripted replies, records every request.
struct FakeTransport {
    replies: Mutex<VecDeque<(u16, Vec<(String, String)>, Vec<u8>)>>,
    seen: Mutex<Vec<(String, String, Vec<(String, String)>)>>,
}

impl FakeTransport {
    fn new(replies: Vec<(u16, &str)>) -> Arc<Self> {
        Arc::new(FakeTransport {
            replies: Mutex::new(replies.into_iter().map(|(s, b)| (s, vec![], b.as_bytes().to_vec())).collect()),
            seen: Mutex::new(Vec::new()),
        })
    }
    fn with_headers(status: u16, headers: Vec<(String, String)>, body: &str) -> Arc<Self> {
        Arc::new(FakeTransport {
            replies: Mutex::new(vec![(status, headers, body.as_bytes().to_vec())].into()),
            seen: Mutex::new(Vec::new()),
        })
    }
    fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl nyams_arr::Transport for FakeTransport {
    fn request(
        &self,
        _service: &'static str,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        _body: Option<&[u8]>,
        _timeout: Duration,
    ) -> nyams_arr::ApiResult<nyams_arr::Response> {
        self.seen.lock().unwrap().push((
            method.to_string(),
            url.to_string(),
            headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        ));
        let (status, headers, body) = self.replies.lock().unwrap().pop_front().unwrap();
        Ok(nyams_arr::Response { status, headers, body })
    }
}

#[test]
fn reconcile_clients_typed_errors_no_retry_no_key_leak() {
    use nyams_arr::{ApiError, ArrClient, ArrKind, QbitClient, Secret};
    // 401: typed Auth, exactly one request (no 15x2s readiness loop),
    // API key sent as header but never in the error text.
    let fake = FakeTransport::new(vec![(401, "{}")]);
    let client = ArrClient::new(fake.clone(), "http://127.0.0.1:8989", Secret::new(SONARR_SECRET), ArrKind::Sonarr);
    let err = client.system_status().unwrap_err();
    assert!(matches!(err, ApiError::Auth { status: 401, .. }), "{err}");
    assert_eq!(fake.calls(), 1);
    assert_no_secrets(&err.to_string(), "arr auth error");
    let seen = fake.seen.lock().unwrap();
    assert!(seen[0].1.contains("/api/v3/system/status"), "{}", seen[0].1);
    assert!(seen[0].2.iter().any(|(k, v)| k == "X-Api-Key" && v == SONARR_SECRET));
    drop(seen);
    // Redirect refused: key is never forwarded to a redirect target.
    let fake = FakeTransport::new(vec![(302, "")]);
    let client = ArrClient::new(fake, "http://127.0.0.1:8989", Secret::new(SONARR_SECRET), ArrKind::Sonarr);
    assert!(matches!(client.system_status().unwrap_err(), ApiError::Redirect { status: 302, .. }));
    // Error bodies are sanitized before display.
    let fake = FakeTransport::new(vec![(500, "{\"apiKey\":\"canary-sonarr-key-91bc\",\"password\":\"canary-qbit-password-08aa\"}")]);
    let client = ArrClient::new(fake, "http://127.0.0.1:8989", Secret::new(SONARR_SECRET), ArrKind::Sonarr);
    let err = client.system_status().unwrap_err().to_string();
    assert_no_secrets(&err, "arr http error");
    assert!(err.contains("<redacted>"), "{err}");
    // Malformed JSON is typed, not a panic.
    let fake = FakeTransport::new(vec![(200, "not json")]);
    let client = ArrClient::new(fake, "http://127.0.0.1:8989", Secret::new(SONARR_SECRET), ArrKind::Sonarr);
    assert!(matches!(client.system_status().unwrap_err(), ApiError::Malformed { .. }));
    // qBittorrent: body-checked login, one attempt, ban is typed.
    let fake = FakeTransport::new(vec![(200, "Fails.")]);
    let qbit = QbitClient::new(fake.clone(), "http://127.0.0.1:8080");
    assert!(matches!(
        qbit.verify_login("pedi", &Secret::new(QBIT_SECRET)).unwrap_err(),
        ApiError::LoginFailed
    ));
    assert_eq!(fake.calls(), 1, "credential-stomp retry loop is the ban bug");
    let fake = FakeTransport::new(vec![(403, "banned")]);
    let qbit = QbitClient::new(fake, "http://127.0.0.1:8080");
    assert!(matches!(
        qbit.verify_login("pedi", &Secret::new(QBIT_SECRET)).unwrap_err(),
        ApiError::Banned
    ));
    let fake = FakeTransport::with_headers(
        200,
        vec![("Set-Cookie".into(), "SID=abc123; path=/".into())],
        "Ok.",
    );
    let qbit = QbitClient::new(fake, "http://127.0.0.1:8080");
    assert_eq!(qbit.verify_login("pedi", &Secret::new(QBIT_SECRET)).unwrap(), "SID=abc123");
    // Secret Debug is always redacted, including inside DesiredClient.
    assert_no_secrets(&format!("{:?}", Secret::new(SONARR_SECRET)), "Secret Debug");
    assert_no_secrets(&format!("{:?}", desired_client(true)), "DesiredClient Debug");
    let sanitized = nyams_arr::sanitize_body(
        format!("apiKey={SONARR_SECRET} password={QBIT_SECRET}").as_bytes(),
    );
    assert_no_secrets(&sanitized, "sanitize_body");
}

// ------------------------------------------------------------ secret sweep

#[test]
fn secret_canaries_appear_only_in_rendered_env() {
    // One sweep over every artifact the stack produces from the legacy
    // config: compose, doctor, CLI text, dashboard pages, state,
    // configure, backup manifest, Debug output. Only .env may hold them.
    let cfg = parse_cfg(&legacy_env());
    let rendered_compose = nyams_compose::render(&full_compose()).unwrap();
    let doctor_ctx = doctor_ctx(&legacy_env(), &rendered_compose.compose_yaml, "");
    let doctor_out = nyams_doctor::doctor::config::env_lint(&doctor_ctx);
    let mut artifacts: BTreeMap<&str, String> = BTreeMap::new();
    artifacts.insert("config Debug", format!("{cfg:?}"));
    artifacts.insert("config warnings", cfg.warnings.join("\n"));
    artifacts.insert("compose yaml", rendered_compose.compose_yaml.clone());
    artifacts.insert("compose warnings", rendered_compose.warnings.join("\n"));
    artifacts.insert("doctor text", nyams_doctor::doctor::render::render_text(&doctor_out, true));
    artifacts.insert("doctor json", nyams_doctor::doctor::render::render_json(&doctor_out));
    artifacts.insert("cli help", nyams_cli::help_text(None));
    artifacts.insert("cli fish completions", nyams_cli::completion_script(nyams_cli::Shell::Fish));
    artifacts.insert("state_json", state_json_fixture(&cfg, &rendered_compose));
    for (what, text) in &artifacts {
        assert_no_secrets(text, what);
    }
    // And the rendered .env really does carry them (roundtrip contract).
    let env = cfg.render().unwrap();
    for s in ALL_SECRETS {
        assert!(env.contains(s), ".env render lost {s}");
    }
}
