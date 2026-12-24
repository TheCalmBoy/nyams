use nyams_arr::{
    ApiError, ArrClient, ArrKind, DesiredApplication, DesiredClient, MANAGED_CLIENT_NAME, Secret,
    Transport,
};
use nyams_compose::DesiredState;
use nyams_config::Mode;
use crate::qbit_state::now_unix;
use std::time::Duration;
use std::sync::Arc;
use super::{
    AdoptCandidate, CLIENT_WRITE_RETRY_DEADLINE, Endpoint, EnvLogin, LOCAL_QBIT_PORT,
    LOCAL_QBIT_USER, QbitGate, QbitTarget, adopt_stored_credentials, applied_client_key,
    apply_download_client_inner, arr_specs, bazarr_desired_sections,
    desired_application_fingerprint, desired_client_fingerprint, doctor_ban_remaining_in_state,
    ensure_qbit_categories, external_qbit_this_machine, heal_env_allowed, login_fingerprint,
    managed_application_masked_noop, managed_client_masked_noop, parse_url, path_for_endpoint,
    primary_media_line, prowlarr_endpoint, prowlarr_report, prowlarr_should_trigger_sync,
    qbit_conf_hints, qbit_target, reconcile_bazarr_with, reconcile_seerr_with,
    report_has_core_failure, rewrite_url_host, secret_field_masked, service_enabled,
    shared_qbit_state, stored_qbit_candidate, update_yaml_sections, verify_base_for,
    verify_qbit_with_adoption, yaml_quote,
};
use super::*;
use nyams_compose::Layout;

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn core_failure_classifier() {
    assert!(!report_has_core_failure(
        "qBittorrent: login verified at http://127.0.0.1:8081 (one attempt)\n\
         Sonarr: download client already correct; root folder already present (/data/Series)\n\
         Lidarr: disabled, skipped\n\
         Prowlarr/Sonarr: application already correct (fullSync, categories 5000)\n\
         Prowlarr: indexer sync triggered"
    ));
    assert!(!report_has_core_failure(
        "qBittorrent: login not verified (external username/password not both set)"
    ));
    assert!(!report_has_core_failure(
        "qBittorrent: skipped (qBittorrent is disabled in config)\n\
         Sonarr: download client skipped: qBittorrent is disabled; root folder already present (/data/Series)\n\
         Prowlarr: skipped (Prowlarr is disabled in config)"
    ));
    // Trial/proxy warnings never fail Apply while primary runs.
    assert!(!report_has_core_failure(
        "warning: trial — Scryer: not ready/login failed (HTTP 502); wiring skipped\n\
         warning: proxy fix skipped: host proxy unreachable\n\
         Sonarr: download client already correct"
    ));
    assert!(report_has_core_failure("Sonarr: not ready, skipped: connection refused"));
    assert!(report_has_core_failure("Prowlarr: skipped (PROWLARR_API_KEY is not set)"));
    assert!(report_has_core_failure("Prowlarr/Radarr: skipped (RADARR_API_KEY is not set)"));
    assert!(report_has_core_failure("Radarr: download client failed: HTTP 401"));
    assert!(report_has_core_failure(
        "qBittorrent: login not verified (QBITTORRENT_PASSWORD is not set)"
    ));
    // Healed adoption succeeds; ban/rejected/nothing-to-adopt fail.
    assert!(!report_has_core_failure(
        "qBittorrent: .env credentials rejected; adopted the credentials stored in Sonarr (one login attempt, verified at http://127.0.0.1:8080); updated QBITTORRENT_EXTERNAL_USERNAME / QBITTORRENT_PASSWORD in .env"
    ));
    assert!(report_has_core_failure(
        "qBittorrent: IP banned after failed logins (HTTP 403) at http://127.0.0.1:8080; no credential adoption attempted; restart qBittorrent on the machine it runs on to clear the ban, then run `nyams start` again"
    ));
    assert!(report_has_core_failure(
        "qBittorrent: .env credentials rejected and the credentials stored in Sonarr were also rejected (one adoption attempt; no further logins attempted, to avoid an IP ban)"
    ));
    assert!(report_has_core_failure(
        "qBittorrent: .env credentials rejected (Fails.); no stored credentials to adopt (Sonarr: no qBittorrent download client stored)"
    ));
}

#[test]
fn root_layout_detection_series_movies_tree() {
    let layout = detect_layout_from_names(&names(&["Series", "Movies", "downloads"]), &[]);
    assert_eq!(
        layout.paths(),
        (
            "/data/Series".to_string(),
            "/data/Movies".to_string(),
            "/data/Music".to_string(),
            "/data/downloads".to_string()
        )
    );
    // Partial tree (only SERIES, only Music): TRaSH, never flip
    // roots onto invented siblings (upgrade audit S1-3).
    let layout = detect_layout_from_names(&names(&["SERIES"]), &[]);
    assert_eq!(layout, Layout::Trash);
    let layout = detect_layout_from_names(&names(&["Music", "torrents"]), &[]);
    assert_eq!(layout, Layout::Trash);
    let layout = detect_layout_from_names(&names(&["tv", "movies"]), &[]);
    assert_eq!(layout.paths().0, "/data/tv");
    assert_eq!(layout.paths().1, "/data/movies");
    assert_eq!(layout.paths().2, "/data/music");
}

#[test]
fn root_layout_detection_trash_and_fresh() {
    let layout =
        detect_layout_from_names(&names(&["media", "torrents"]), &names(&["tv", "movies"]));
    assert_eq!(layout, Layout::Trash);
    assert_eq!(layout.paths().0, "/data/media/tv");
    let layout = detect_layout_from_names(&[], &[]);
    assert_eq!(layout, Layout::Trash);
    let layout = detect_layout_from_names(&names(&["downloads"]), &[]);
    assert_eq!(layout, Layout::Trash);
}

#[test]
fn root_layout_detection_from_disk() {
    let base = std::env::temp_dir().join(format!(
        "nyams-layout-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(base.join("Series")).unwrap();
    std::fs::create_dir_all(base.join("Movies")).unwrap();
    // A file named Music is not a directory and must not count.
    std::fs::write(base.join("Music"), b"not a dir").unwrap();
    let layout = detect_layout(&base);
    assert_eq!(layout.paths().0, "/data/Series");
    assert_eq!(layout.paths().1, "/data/Movies");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn external_qbit_this_machine_evidence_gate() {
    use std::cell::Cell;
    // User case: stored .46 stale (entered probe fails), own
    // host now .50, qBit loopback 8080 up -> this machine.
    assert!(external_qbit_this_machine(
        "http", "192.168.100.46", 8080, false,
        |h, p| { assert_eq!((h, p), ("192.168.100.46", 8080)); false },
        |h, p| { assert_eq!((h, p), ("127.0.0.1", 8080)); true },
    ));
    // Entered answers (NAS qBit): other machine, verbatim;
    // loopback is not even probed, credentials stay entered.
    let loopback_probed = Cell::new(false);
    assert!(!external_qbit_this_machine(
        "http", "192.168.100.99", 8080, false,
        |_, _| true,
        |_, _| { loopback_probed.set(true); true },
    ));
    assert!(!loopback_probed.get());
    // Entered fails and loopback fails: no evidence, no heal.
    assert!(!external_qbit_this_machine(
        "http", "192.168.100.46", 8080, false, |_, _| false, |_, _| false,
    ));
    // Proven own address over http: this machine, no probes.
    assert!(external_qbit_this_machine(
        "http", "192.168.100.50", 8080, true,
        |_, _| panic!("proven host must not be probed"),
        |_, _| panic!("proven host must not be probed"),
    ));
    // HTTPS never rewritten, proven or candidate.
    for proven in [true, false] {
        assert!(!external_qbit_this_machine(
            "https", "192.168.100.46", 8443, proven,
            |_, _| panic!("https must not be probed"),
            |_, _| panic!("https must not be probed"),
        ));
    }
    // Hostname / public IP: other machine, no probes.
    for host in ["nas.local", "203.0.113.9"] {
        assert!(!external_qbit_this_machine(
            "http", host, 8080, false,
            |_, _| panic!("non-candidate must not be probed"),
            |_, _| panic!("non-candidate must not be probed"),
        ));
    }
}

#[test]
fn heal_env_only_external_this_machine() {
    assert!(heal_env_allowed(Mode::External, true, false));
    // Dormant external URL in local mode: never healed.
    assert!(!heal_env_allowed(Mode::Local, true, false));
    assert!(!heal_env_allowed(Mode::Local, true, true));
    // Answered entered address (other machine): never healed.
    assert!(!heal_env_allowed(Mode::External, false, false));
    assert!(!heal_env_allowed(Mode::External, true, true));
}

#[test]
fn verify_base_this_machine_lan_ip_uses_loopback() {
    let parsed = parse_url("http://192.168.100.46:8080").unwrap();
    assert_eq!(
        verify_base_for(&parsed, "http://192.168.100.46:8080", true),
        "http://127.0.0.1:8080"
    );
    let parsed = parse_url("http://192.168.100.46:8080/qbit").unwrap();
    assert_eq!(
        verify_base_for(&parsed, "http://192.168.100.46:8080/qbit", true),
        "http://127.0.0.1:8080/qbit"
    );
    let parsed = parse_url("http://192.168.100.47:8080").unwrap();
    assert_eq!(
        verify_base_for(&parsed, "http://192.168.100.47:8080/", false),
        "http://192.168.100.47:8080"
    );
    let parsed = parse_url("https://192.168.100.46:8443").unwrap();
    assert_eq!(
        verify_base_for(&parsed, "https://192.168.100.46:8443", true),
        "https://192.168.100.46:8443"
    );
}

fn endpoint(local: bool, base: &str) -> Endpoint {
    Endpoint {
        kind: ArrKind::Sonarr,
        service: "sonarr",
        local,
        base: base.to_string(),
        api_key: "k".to_string(),
    }
}

#[test]
fn mapping_local_path_translated_per_endpoint() {
    let media = "/mnt/disk1/pedram/Entertainment";
    let host_path = "/mnt/disk1/pedram/Entertainment/downloads";
    let ep = endpoint(true, "http://127.0.0.1:8989");
    assert_eq!(path_for_endpoint(&ep, media, host_path), "/data/downloads");
    assert_eq!(path_for_endpoint(&ep, media, "/data/downloads"), "/data/downloads");
    assert_eq!(path_for_endpoint(&ep, media, "/data/Series"), "/data/Series");
    let ep = endpoint(false, "http://127.0.0.1:8989");
    assert_eq!(path_for_endpoint(&ep, media, "/data/Series"), format!("{media}/Series"));
    assert_eq!(path_for_endpoint(&ep, media, host_path), host_path);
    // Other-machine Arr: entered path is that machine's, untouched.
    let ep = endpoint(false, "http://192.0.2.10:8989");
    assert_eq!(path_for_endpoint(&ep, media, host_path), host_path);
    assert_eq!(path_for_endpoint(&ep, media, "/data/Series"), "/data/Series");
}
#[test]
fn rewrite_url_host_preserves_port_and_base() {
    let parsed = parse_url("http://192.168.100.46:8989/sonarr").unwrap();
    assert_eq!(
        rewrite_url_host(&parsed, "host.containers.internal"),
        "http://host.containers.internal:8989/sonarr"
    );
    let parsed = parse_url("http://192.168.100.46:9696").unwrap();
    assert_eq!(rewrite_url_host(&parsed, "127.0.0.1"), "http://127.0.0.1:9696");
}


use std::path::PathBuf;

/// Scripted transport: qBit accepts one pair (else `Fails.`/403),
/// Arr answers per port substring. Requests recorded to count
/// login attempts — the ban-avoidance contract.
struct MockTransport {
    requests: Mutex<Vec<(String, String, String)>>,
    accept: (String, String),
    ban_from_attempt: Option<usize>,
    qbit_unreachable: bool,
    /// (URL substring, downloadclient JSON body)
    clients: Vec<(&'static str, String)>,
    /// URL substrings whose Arr answers 401 (bad API key).
    auth_down: Vec<&'static str>,
    /// Remaining download-client writes that fail validation
    /// with Servarr's "Unable to connect to qBittorrent".
    client_write_failures: Mutex<usize>,
    /// qBittorrent categories JSON body.
    categories_json: String,
    /// Prowlarr applications JSON body.
    applications_json: String,
    /// Application writes answer 400 validation failure.
    application_write_fails: bool,
}

impl MockTransport {
    fn new(accept_user: &str, accept_pass: &str) -> Self {
        MockTransport {
            requests: Mutex::new(Vec::new()),
            accept: (accept_user.to_string(), accept_pass.to_string()),
            ban_from_attempt: None,
            qbit_unreachable: false,
            clients: Vec::new(),
            auth_down: Vec::new(),
            client_write_failures: Mutex::new(0),
            categories_json: "{}".to_string(),
            applications_json: "[]".to_string(),
            application_write_fails: false,
        }
    }
    fn with_clients(mut self, clients: Vec<(&'static str, String)>) -> Self {
        self.clients = clients;
        self
    }
    fn with_categories(mut self, json: &str) -> Self {
        self.categories_json = json.to_string();
        self
    }
    fn with_applications(mut self, json: String) -> Self {
        self.applications_json = json;
        self
    }
    fn login_attempts(&self) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, url, _)| url.contains("/api/v2/auth/login"))
            .count()
    }
    fn requested(&self, needle: &str) -> bool {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .any(|(_, url, _)| url.contains(needle))
    }
    fn write_bodies(&self, needle: &str) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, url, _)| method.as_str() != "GET" && url.contains(needle))
            .map(|(_, _, body)| body.clone())
            .collect()
    }
    fn client_writes(&self) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, url, _)| {
                method.as_str() != "GET" && url.contains("/downloadclient")
            })
            .count()
    }
}

impl Transport for MockTransport {
    fn request(
        &self,
        service: &'static str,
        method: &str,
        url: &str,
        _headers: &[(&str, &str)],
        body: Option<&[u8]>,
        _timeout: Duration,
    ) -> Result<nyams_arr::Response, ApiError> {
        let body = String::from_utf8_lossy(body.unwrap_or(&[])).to_string();
        let attempt = {
            let mut requests = self.requests.lock().unwrap();
            requests.push((method.to_string(), url.to_string(), body.clone()));
            requests
                .iter()
                .filter(|(_, u, _)| u.contains("/api/v2/auth/login"))
                .count()
        };
        let resp = |status: u16, text: &str| nyams_arr::Response {
            status,
            headers: vec![("Set-Cookie".to_string(), "SID=abc; HttpOnly".to_string())],
            body: text.as_bytes().to_vec(),
        };
        if url.contains("/api/v2/auth/login") {
            if self.qbit_unreachable {
                return Err(ApiError::Unreachable {
                    service: "qBittorrent",
                    url: url.to_string(),
                    source: "connection refused".to_string(),
                });
            }
            if self.ban_from_attempt.is_some_and(|from| attempt >= from) {
                return Ok(resp(403, "Your IP address has been banned"));
            }
            // Test credentials are form-encode-safe by construction.
            let want = format!("username={}&password={}", self.accept.0, self.accept.1);
            return Ok(if body == want {
                resp(200, "Ok.")
            } else {
                resp(200, "Fails.")
            });
        }
        if self.auth_down.iter().any(|needle| url.contains(needle)) {
            return Ok(resp(401, "{}"));
        }
        if url.contains("/api/v2/torrents/categories") {
            return Ok(resp(200, &self.categories_json.clone()));
        }
        if url.contains("/api/v2/torrents/createCategory")
            || url.contains("/api/v2/torrents/editCategory")
        {
            return Ok(resp(200, ""));
        }
        if url.contains("/system/status") {
            return Ok(resp(200, "{}"));
        }
        if url.contains("/config/host") {
            return Ok(resp(200, r#"{"id":1,"proxyEnabled":false}"#));
        }
        if url.contains("/applications") {
            if method != "GET" {
                return Ok(if self.application_write_fails {
                    resp(400, r#"[{"propertyName":"ApiKey","errorMessage":"Unable to connect to Sonarr","severity":"error"}]"#)
                } else {
                    resp(200, "{}")
                });
            }
            return Ok(resp(200, &self.applications_json.clone()));
        }
        if url.contains("/command") {
            return Ok(resp(200, "{}"));
        }
        if url.contains("/downloadclient") {
            if method != "GET" {
                let mut failures = self.client_write_failures.lock().unwrap();
                if *failures > 0 {
                    *failures -= 1;
                    return Ok(resp(
                        400,
                        r#"[{"propertyName":"Host","errorMessage":"Unable to connect to qBittorrent, Connection refused (host.containers.internal:8080)","attemptedValue":"host.containers.internal","severity":"error","errorCode":""}]"#,
                    ));
                }
                return Ok(resp(200, "{}"));
            }
            for (needle, json) in &self.clients {
                if url.contains(needle) {
                    return Ok(resp(200, json));
                }
            }
            return Ok(resp(200, "[]"));
        }
        let _ = service;
        Ok(resp(404, "{}"))
    }
}

fn client_json(name: &str, host: &str, port: u16, user: &str, pass: &str) -> String {
    serde_json::json!({
        "id": 7, "name": name, "enable": true, "implementation": "QBittorrent",
        "fields": [
            {"name": "host", "value": host},
            {"name": "port", "value": port},
            {"name": "useSsl", "value": false},
            {"name": "urlBase", "value": ""},
            {"name": "username", "value": user},
            {"name": "password", "value": pass},
            {"name": "tvCategory", "value": "tv"},
            {"name": "movieCategory", "value": "movies"},
            {"name": "musicCategory", "value": "music"},
        ]
    })
    .to_string()
}

fn clients_json(clients: &[String]) -> String {
    format!("[{}]", clients.join(","))
}

/// App in the user's shape: external qBittorrent, duplicate
/// identical passwords in both fields, all three Arr apps on.
fn adopt_app(tag: &str) -> (App, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "nyams-adopt-test-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ctx = nyams_config::DefaultsCtx {
        home: dir.clone(),
        uid: 1000,
        gid: 1000,
        tz: "UTC".into(),
    };
    let mut cfg = nyams_config::Config::defaults(&ctx);
    cfg.media_directory = dir.join("media");
    cfg.install_directory = dir.clone();
    cfg.sonarr_enabled = true;
    cfg.radarr_enabled = true;
    cfg.lidarr_enabled = true;
    cfg.sonarr_api_key = "sonarr-key".into();
    cfg.radarr_api_key = "radarr-key".into();
    cfg.lidarr_api_key = "lidarr-key".into();
    cfg.qbittorrent_mode = Mode::External;
    cfg.qbittorrent_external_url = "http://192.168.100.46:8080".into();
    cfg.qbittorrent_external_username = "wrong-user".into();
    cfg.qbittorrent_password = "wrong-pass".into();
    let app = App {
        env_path: dir.join(".env"),
        podman: nyams_podman::Podman::new(dir.clone())
            .with_binary("/nonexistent/podman-nyams-test"),
        cfg,
        install_dir: dir.clone(),
    };
    (app, dir)
}

/// External this-machine target matching `adopt_app` (stale LAN
/// IP entered, verification via loopback).
fn external_target() -> QbitTarget {
    QbitTarget {
        entered_host: "192.168.100.46".into(),
        port: 8080,
        use_ssl: false,
        url_base: String::new(),
        username: "wrong-user".into(),
        password: "wrong-pass".into(),
        this_machine: true,
        verify_base: "http://127.0.0.1:8080".into(),
        mapping: Err("no mapping in test".into()),
        local: false,
        session_cookie: None,
    }
}

fn local_target() -> QbitTarget {
    QbitTarget {
        entered_host: "127.0.0.1".into(),
        port: LOCAL_QBIT_PORT,
        use_ssl: false,
        url_base: String::new(),
        username: LOCAL_QBIT_USER.into(),
        password: "wrong-pass".into(),
        this_machine: true,
        verify_base: format!("http://127.0.0.1:{LOCAL_QBIT_PORT}"),
        mapping: Ok(("/data/downloads".into(), "/data/downloads".into())),
        local: true,
        session_cookie: None,
    }
}

#[test]
fn user_scenario_adopts_sonarr_stored_credentials() {
    // `.env` rejected; Sonarr managed client holds same wrong pair,
    // legacy client the working pair. Radarr must not even be read:
    // one candidate, one adoption attempt.
    let (mut app, dir) = adopt_app("user");
    let mock = Arc::new(
        MockTransport::new("stored-user", "stored-pass-xyz").with_clients(vec![
            (
                "127.0.0.1:8989",
                clients_json(&[
                    client_json(
                        MANAGED_CLIENT_NAME,
                        "host.containers.internal",
                        8080,
                        "wrong-user",
                        "wrong-pass",
                    ),
                    client_json(
                        "My qBit",
                        "192.168.100.46",
                        8080,
                        "stored-user",
                        "stored-pass-xyz",
                    ),
                ]),
            ),
            (
                "127.0.0.1:7878",
                clients_json(&[client_json(
                    "Radarr qBit",
                    "192.168.100.46",
                    8080,
                    "radarr-user",
                    "radarr-pass",
                )]),
            ),
        ]),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);

    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("adopted the credentials stored in Sonarr"), "{line}");
    assert!(!line.contains("stored-pass-xyz"), "password in report: {line}");
    assert!(!report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 2, "one .env attempt + one adoption");
    assert!(!mock.requested("127.0.0.1:7878"), "Radarr read after Sonarr hit");
    let target = target.unwrap();
    assert_eq!(target.username, "stored-user");
    assert_eq!(target.password, "stored-pass-xyz");
    // Canonical password + username updated; no legacy duplicate.
    assert_eq!(app.cfg.qbittorrent_external_username, "stored-user");
    assert_eq!(app.cfg.qbittorrent_password, "stored-pass-xyz");
    let env = std::fs::read_to_string(dir.join(".env")).unwrap();
    assert!(env.contains("QBITTORRENT_EXTERNAL_USERNAME=\"stored-user\""), "{env}");
    assert!(!env.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{env}");
    assert!(env.contains("QBITTORRENT_PASSWORD=\"stored-pass-xyz\""), "{env}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join(".env"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, ".env mode {mode:o}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sonarr_absent_falls_to_radarr_then_lidarr() {
    let (mut app, dir) = adopt_app("radarr");
    app.cfg.sonarr_enabled = false;
    let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
        vec![(
            "127.0.0.1:7878",
            clients_json(&[client_json(
                "qBit",
                "host.containers.internal",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("stored in Radarr"), "{line}");
    assert_eq!(mock.login_attempts(), 2);
    let _ = std::fs::remove_dir_all(&dir);

    // Sonarr empty, Radarr key rejected: Lidarr is source. Extra
    // reads are free; login attempt is still exactly one.
    let (mut app, dir) = adopt_app("lidarr");
    let mut mock = MockTransport::new("stored-user", "stored-pass").with_clients(vec![
        ("127.0.0.1:8989", "[]".to_string()),
        (
            "127.0.0.1:8686",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        ),
    ]);
    mock.auth_down = vec!["127.0.0.1:7878"];
    let mock = Arc::new(mock);
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("stored in Lidarr"), "{line}");
    assert_eq!(mock.login_attempts(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn adoption_login_goes_to_strongest_candidate_across_apps() {
    // Sonarr: stale-IP candidate (tier 2, wrong). Radarr: exact-host
    // foreign enabled (tier 0, working). Single login must go to
    // Radarr, not burn on first-but-weaker Sonarr.
    let (mut app, dir) = adopt_app("ranking");
    let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
        vec![
            (
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.99",
                    8080,
                    "stale-user",
                    "stale-pass",
                )]),
            ),
            (
                "127.0.0.1:7878",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            ),
        ],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("stored in Radarr"), "{line}");
    assert_eq!(mock.login_attempts(), 2, "one .env attempt + one adoption");
    assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_qbit_categories_created_edited_and_custom_kept() {
    // Missing category created, pathless edited, user's explicit
    // path kept. No login spent: proven cookie reused.
    let (app, dir) = adopt_app("categories");
    let mock = Arc::new(
        MockTransport::new("admin", "stored-pass").with_categories(
            r#"{"movies":{"name":"movies","savePath":""},"music":{"name":"music","savePath":"/custom/music"}}"#,
        ),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = local_target();
    target.session_cookie = Some("SID=abc".to_string());
    let mut categories = std::collections::BTreeMap::new();
    for cat in ["tv", "movies", "music"] {
        categories.insert(cat.to_string(), format!("/data/torrents/{cat}"));
    }
    let desired = DesiredState {
        tv_root: "/data/media/tv".into(),
        movies_root: "/data/media/movies".into(),
        music_root: "/data/media/music".into(),
        torrent_save_root: "/data/torrents".into(),
        categories,
        services: Vec::new(),
        lan_exposed: Vec::new(),
        media_servers: Vec::new(),
        primary_media_server: None,
        media_server_ports: std::collections::BTreeMap::new(),
    };
    let line = ensure_qbit_categories(&app, &target, &desired, &t)
        .expect("category line");
    assert!(line.contains("created tv -> /data/torrents/tv"), "{line}");
    assert!(line.contains("set movies save path"), "{line}");
    assert!(line.contains("kept existing save path for music (/custom/music)"), "{line}");
    assert_eq!(mock.login_attempts(), 0, "cookie reused, no second login");
    assert!(mock.requested("/api/v2/torrents/createCategory"));
    assert!(mock.requested("/api/v2/torrents/editCategory"));
    // External qBit / unproven login: categories untouched.
    let mut external = external_target();
    external.session_cookie = Some("SID=abc".to_string());
    assert!(ensure_qbit_categories(&app, &external, &desired, &t).is_none());
    target.session_cookie = None;
    assert!(ensure_qbit_categories(&app, &target, &desired, &t).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn external_arr_credentials_are_never_read_or_adopted() {
    // All Arr external, each storing an acceptable candidate. None
    // may even be read: foreign credentials never sent/adopted.
    let (mut app, dir) = adopt_app("external-arr");
    app.cfg.sonarr_mode = Mode::External;
    app.cfg.sonarr_external_url = "http://nas.local:8989".into();
    app.cfg.sonarr_external_api_key = "nas-sonarr-key".into();
    app.cfg.radarr_mode = Mode::External;
    app.cfg.radarr_external_url = "http://nas.local:7878".into();
    app.cfg.radarr_external_api_key = "nas-radarr-key".into();
    app.cfg.lidarr_mode = Mode::External;
    app.cfg.lidarr_external_url = "http://nas.local:8686".into();
    app.cfg.lidarr_external_api_key = "nas-lidarr-key".into();
    let candidate = clients_json(&[client_json(
        "qBit",
        "192.168.100.46",
        8080,
        "stored-user",
        "stored-pass-xyz",
    )]);
    let mock = Arc::new(
        MockTransport::new("stored-user", "stored-pass-xyz").with_clients(vec![
            ("nas.local:8989", candidate.clone()),
            ("nas.local:7878", candidate.clone()),
            ("nas.local:8686", candidate),
        ]),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(
        line.contains("Sonarr external, not read for credential adoption"),
        "{line}"
    );
    assert!(!line.contains("stored-pass-xyz"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 1, "only the .env attempt");
    assert!(!mock.requested("nas.local"), "external Arr was read");
    assert!(!mock.requested("/downloadclient"), "external Arr was read");
    assert_eq!(app.cfg.qbittorrent_password, "wrong-pass");
    assert!(!dir.join(".env").exists(), "foreign credentials saved");
    let _ = std::fs::remove_dir_all(&dir);

    // The gate is the mode, not the URL: an external-mode Arr
    // entered by a loopback address is still not proven to run
    // on this machine and is not read either.
    let (mut app, dir) = adopt_app("external-loopback-arr");
    app.cfg.sonarr_mode = Mode::External;
    app.cfg.sonarr_external_url = "http://127.0.0.1:8989".into();
    app.cfg.sonarr_external_api_key = "sonarr-key".into();
    app.cfg.radarr_enabled = false;
    app.cfg.lidarr_enabled = false;
    let mock = Arc::new(
        MockTransport::new("stored-user", "stored-pass").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        )]),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert_eq!(mock.login_attempts(), 1, "only the .env attempt");
    assert!(
        !mock.requested("127.0.0.1:8989"),
        "external-mode Arr read despite loopback URL"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn external_sonarr_skipped_local_radarr_still_adopts() {
    // Mixed stack: Sonarr external with a candidate that would
    // be accepted, Radarr local with the real one. Sonarr is
    // not read; adoption falls through to the local app.
    let (mut app, dir) = adopt_app("external-mixed");
    app.cfg.sonarr_mode = Mode::External;
    app.cfg.sonarr_external_url = "http://nas.local:8989".into();
    app.cfg.sonarr_external_api_key = "nas-sonarr-key".into();
    let mock = Arc::new(
        MockTransport::new("stored-user", "stored-pass").with_clients(vec![
            (
                "nas.local:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            ),
            (
                "127.0.0.1:7878",
                clients_json(&[client_json(
                    "qBit",
                    "host.containers.internal",
                    8080,
                    "stored-user",
                    "stored-pass",
                )]),
            ),
        ]),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("adopted the credentials stored in Radarr"), "{line}");
    assert_eq!(mock.login_attempts(), 2, "one .env attempt + one adoption");
    assert!(!mock.requested("nas.local"), "external Sonarr was read");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stored_candidate_requires_same_port_ssl_and_url_base() {
    // Same host, but a different scheme, a different
    // reverse-proxy path, or no port at all: a different
    // qBittorrent instance, whose credentials must not be
    // tried against this one.
    let variant = |port: Option<u16>, use_ssl: bool, url_base: &str| {
        let clients: Vec<serde_json::Map<String, serde_json::Value>> =
            serde_json::from_value(serde_json::json!([{
                "id": 7, "name": "qBit", "enable": true,
                "implementation": "QBittorrent",
                "fields": [
                    {"name": "host", "value": "192.168.100.46"},
                    {"name": "port", "value": port},
                    {"name": "useSsl", "value": use_ssl},
                    {"name": "urlBase", "value": url_base},
                    {"name": "username", "value": "stored-user"},
                    {"name": "password", "value": "stored-pass"},
                ]
            }]))
            .unwrap();
        stored_qbit_candidate(ArrKind::Sonarr, &clients, &external_target(), &[])
    };
    for (port, use_ssl, url_base) in [
        (Some(8080), true, ""),
        (Some(8080), false, "/other-qbit"),
        (None, false, ""),
    ] {
        let err = variant(port, use_ssl, url_base).unwrap_err();
        assert!(
            err.contains("points at this qBittorrent"),
            "port={port:?} useSsl={use_ssl} urlBase={url_base:?}: {err}"
        );
    }
    // Control: identical identity (a lone "/" base is no base)
    // is still adoptable.
    assert!(variant(Some(8080), false, "/").is_ok());
}

#[test]
fn adopted_credentials_rejected_stops_no_second_candidate() {
    let (mut app, dir) = adopt_app("rejected");
    let mock = Arc::new(
        MockTransport::new("nobody", "no-pass").with_clients(vec![
            (
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "stored-user",
                    "stored-pass-xyz",
                )]),
            ),
            (
                "127.0.0.1:7878",
                clients_json(&[client_json(
                    "qBit",
                    "192.168.100.46",
                    8080,
                    "radarr-user",
                    "radarr-pass",
                )]),
            ),
        ]),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("were also rejected"), "{line}");
    assert!(line.contains("no further logins attempted"), "{line}");
    assert!(!line.contains("stored-pass-xyz"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 2, "no brute force across apps");
    assert!(!mock.requested("127.0.0.1:7878"));
    assert_eq!(app.cfg.qbittorrent_password, "wrong-pass");
    assert!(!dir.join(".env").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn adopted_attempt_banned_stops_with_exact_restart() {
    let (mut app, dir) = adopt_app("adopt-ban");
    let mut mock = MockTransport::new("stored-user", "stored-pass").with_clients(vec![(
        "127.0.0.1:8989",
        clients_json(&[client_json(
            "qBit",
            "192.168.100.46",
            8080,
            "stored-user",
            "stored-pass",
        )]),
    )]);
    mock.ban_from_attempt = Some(2);
    let mock = Arc::new(mock);
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("IP ban"), "{line}");
    assert!(
        line.contains("restart qBittorrent on the machine it runs on"),
        "{line}"
    );
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn initial_ban_never_attempts_adoption() {
    // External: exact restart instruction for its machine, and
    // the Arr apps are not even read for credentials.
    let (mut app, dir) = adopt_app("ban");
    let mut mock = MockTransport::new("stored-user", "stored-pass").with_clients(vec![(
        "127.0.0.1:8989",
        clients_json(&[client_json(
            "qBit",
            "192.168.100.46",
            8080,
            "stored-user",
            "stored-pass",
        )]),
    )]);
    mock.ban_from_attempt = Some(1);
    let mock = Arc::new(mock);
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("no credential adoption attempted"), "{line}");
    assert!(
        line.contains("restart qBittorrent on the machine it runs on"),
        "{line}"
    );
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 1);
    assert!(!mock.requested("/downloadclient"), "Arr read despite ban");
    let _ = std::fs::remove_dir_all(&dir);

    let (mut app, dir) = adopt_app("ban-local");
    app.cfg.qbittorrent_mode = Mode::Local;
    let mut mock = MockTransport::new("admin", "stored-pass");
    mock.ban_from_attempt = Some(1);
    let mock = Arc::new(mock);
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(local_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("run `nyams restart qbittorrent`"), "{line}");
    assert_eq!(mock.login_attempts(), 1);
    assert!(!mock.requested("/downloadclient"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn initial_unreachable_never_attempts_adoption() {
    let (mut app, dir) = adopt_app("unreachable");
    let mut mock = MockTransport::new("stored-user", "stored-pass");
    mock.qbit_unreachable = true;
    let mock = Arc::new(mock);
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    // Unreachable proves nothing: unproven credentials never written,
    // no adoption, no cooldown (next start retries login).
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("credentials unproven"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 1);
    assert!(!mock.requested("/downloadclient"));
    let (line2, gate2) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate2, QbitGate::BlockClientWrites(_)), "{line2}");
    assert_eq!(mock.login_attempts(), 2, "unreachable is not cooled down");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn identical_or_foreign_stored_credentials_are_not_tried() {
    // Stored pair identical to .env: retrying it only counts
    // towards a ban.
    let (mut app, dir) = adopt_app("identical");
    let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "wrong-user",
                "wrong-pass",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("identical to .env"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 1);
    let _ = std::fs::remove_dir_all(&dir);

    // A client for a different qBittorrent (other host, or the
    // entered host on another port) never donates credentials.
    let (mut app, dir) = adopt_app("foreign");
    let mut target = external_target();
    target.entered_host = "nas.local".into();
    target.this_machine = false;
    target.verify_base = "http://nas.local:8080".into();
    let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[
                client_json("NAS qBit", "192.168.1.99", 8080, "stored-user", "stored-pass"),
                client_json("Other port", "nas.local", 9999, "stored-user", "stored-pass"),
            ]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(target);
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert_eq!(mock.login_attempts(), 1);
    let _ = std::fs::remove_dir_all(&dir);

    // Masked/empty stored passwords are not credentials.
    let clients: Vec<serde_json::Map<String, serde_json::Value>> =
        serde_json::from_str(&clients_json(&[client_json(
            "qBit",
            "192.168.100.46",
            8080,
            "stored-user",
            "********",
        )]))
        .unwrap();
    let err = stored_qbit_candidate(
        ArrKind::Sonarr,
        &clients,
        &external_target(),
        &[],
    )
    .unwrap_err();
    assert!(err.contains("empty or masked"), "{err}");
}

#[test]
fn empty_env_credentials_adopt_with_the_single_attempt() {
    let (mut app, dir) = adopt_app("empty-env");
    app.cfg.qbittorrent_external_username = String::new();
    app.cfg.qbittorrent_password = String::new();
    let mut target = external_target();
    target.username = String::new();
    target.password = String::new();
    let mock = Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(target);
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert_eq!(mock.login_attempts(), 1, "adoption is the only attempt");
    assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
    let _ = std::fs::remove_dir_all(&dir);

    // No candidate + empty pair: zero logins; unset credentials block
    // writes rather than guessing auth is bypassed.
    let (mut app, dir) = adopt_app("empty-none");
    let mut target = external_target();
    target.username = String::new();
    target.password = String::new();
    let mock = Arc::new(MockTransport::new("stored-user", "stored-pass"));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(target);
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(
        line.contains("login not verified (external username/password not both set)"),
        "{line}"
    );
    assert!(!report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_adoption_updates_canonical_password_only() {
    let (mut app, dir) = adopt_app("local");
    app.cfg.qbittorrent_mode = Mode::Local;
    app.cfg.qbittorrent_password = "wrong-pass".into();
    let mock = Arc::new(MockTransport::new("admin", "stored-pass").with_clients(vec![(
        "127.0.0.1:8989",
        clients_json(&[client_json(
            "qBit",
            "qbittorrent",
            LOCAL_QBIT_PORT,
            "admin",
            "stored-pass",
        )]),
    )]));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(local_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("updated QBITTORRENT_PASSWORD in .env"), "{line}");
    assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
    assert_eq!(mock.login_attempts(), 2);
    let _ = std::fs::remove_dir_all(&dir);

    // Non-admin WebUI user: adopted for this run, password
    // saved, and the report says why it will re-adopt.
    let (mut app, dir) = adopt_app("local-user");
    app.cfg.qbittorrent_mode = Mode::Local;
    let mock = Arc::new(MockTransport::new("pedi", "stored-pass").with_clients(vec![(
        "127.0.0.1:8989",
        clients_json(&[client_json(
            "qBit",
            "127.0.0.1",
            LOCAL_QBIT_PORT,
            "pedi",
            "stored-pass",
        )]),
    )]));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(local_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("adopted username is not `admin`"), "{line}");
    assert_eq!(target.unwrap().username, "pedi");
    assert_eq!(app.cfg.qbittorrent_password, "stored-pass");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn adoption_save_failure_proceeds_with_proven_credentials() {
    let (mut app, dir) = adopt_app("save-fail");
    app.env_path = dir.clone(); // a directory: save must fail
    let mock = Arc::new(
        MockTransport::new("stored-user", "stored-pass-xyz").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass-xyz",
            )]),
        )]),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert!(line.contains("in .env failed"), "{line}");
    assert!(!line.contains("stored-pass-xyz"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(target.unwrap().password, "stored-pass-xyz");
    assert_eq!(app.cfg.qbittorrent_password, "stored-pass-xyz");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_password_fields_unify_to_canonical() {
    // Legacy alias resolved at config load only: canonical wins when
    // both differ, alias adopted only when canonical empty; target
    // reads canonical alone.
    let (mut app, dir) = adopt_app("precedence");
    let ctx = nyams_config::DefaultsCtx {
        home: dir.clone(),
        uid: 1000,
        gid: 1000,
        tz: "UTC".into(),
    };
    let desired = DesiredState {
        tv_root: "/data/Series".into(),
        movies_root: "/data/Movies".into(),
        music_root: "/data/Music".into(),
        torrent_save_root: "/data/downloads".into(),
        categories: std::collections::BTreeMap::new(),
        services: Vec::new(),
        lan_exposed: Vec::new(),
        media_servers: Vec::new(),
        primary_media_server: None,
        media_server_ports: std::collections::BTreeMap::new(),
    };
    for (env, want) in [
        (
            "QBITTORRENT_EXTERNAL_PASSWORD=same-pass\nQBITTORRENT_PASSWORD=same-pass\n",
            "same-pass",
        ),
        (
            "QBITTORRENT_EXTERNAL_PASSWORD=external-pass\nQBITTORRENT_PASSWORD=canonical-pass\n",
            "canonical-pass",
        ),
        ("QBITTORRENT_EXTERNAL_PASSWORD=external-pass\n", "external-pass"),
        ("QBITTORRENT_PASSWORD=canonical-pass\n", "canonical-pass"),
    ] {
        let text = format!(
            "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
             QBITTORRENT_EXTERNAL_USERNAME=pedi\n{env}"
        );
        app.cfg = nyams_config::Config::from_str(&text, ".env", &ctx).unwrap();
        let target = qbit_target(&app, &desired).unwrap();
        assert_eq!(target.password, want, "{env}");
        assert_eq!(target.username, "pedi");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn adoption_debug_output_redacts_passwords() {
    let target = external_target();
    let debug = format!("{target:?}");
    assert!(!debug.contains("wrong-pass"), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
    let candidate = AdoptCandidate {
        source: ArrKind::Sonarr,
        rank: (0, 0, 0),
        username: "stored-user".into(),
        password: Secret::new("stored-pass-xyz"),
    };
    let debug = format!("{candidate:?}");
    assert!(!debug.contains("stored-pass-xyz"), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
}

#[test]
fn repeated_starts_do_not_relogin_or_reban() {
    // Start 1: both pairs rejected. Start 2 unchanged: zero logins
    // (cooldown covers both). Fixing `.env` retries and clears.
    let (mut app, dir) = adopt_app("cooldown");
    let mock = Arc::new(MockTransport::new("real-user", "real-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert_eq!(mock.login_attempts(), 2, "env + one adoption attempt");
    assert!(
        crate::qbit_state::state_path(&dir).exists(),
        "failure state persisted"
    );

    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("login cooldown"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(mock.login_attempts(), 2, "cooldown must not re-login");

    // Config change: corrected .env pair logs in at once,
    // succeeds, and clears the records for this qBittorrent.
    let mut fixed = external_target();
    fixed.username = "real-user".into();
    fixed.password = "real-pass".into();
    let mut target = Ok(fixed);
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert_eq!(gate, QbitGate::Proceed, "{line}");
    assert_eq!(mock.login_attempts(), 3);
    let state = QbitState::load(&dir);
    let fp = login_fingerprint("http://127.0.0.1:8080", "wrong-user", "wrong-pass");
    assert!(state.cooldown_remaining(&fp, now_unix()).is_none());
    let _ = std::fs::remove_dir_all(&dir);

    // Ban: second start does not even read Arr clients, let
    // alone log in; the line names the escape hatch.
    let (mut app, dir) = adopt_app("cooldown-ban");
    let mut mock = MockTransport::new("stored-user", "stored-pass");
    mock.ban_from_attempt = Some(1);
    let mock = Arc::new(mock);
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, _) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(line.contains("IP banned"), "{line}");
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("ban cooldown"), "{line}");
    assert!(line.contains("qbit-state.json"), "{line}");
    assert_eq!(mock.login_attempts(), 1, "banned pair never retried");
    let _ = std::fs::remove_dir_all(&dir);
}

fn desired_client(kind: ArrKind) -> DesiredClient {
    DesiredClient {
        host: "host.containers.internal".into(),
        port: 8080,
        use_ssl: false,
        url_base: String::new(),
        username: "pedi".into(),
        password: Secret::new("proven-pass"),
        category: kind.category_field().1.to_string(),
        this_machine: true,
    }
}

#[test]
fn masked_managed_client_skips_put_every_start() {
    // Masked GET, no fingerprint: first apply PUTs once, then records
    // (recording on sight poisons rotation); second start zero writes;
    // desired change forces PUT again.
    let (app, dir) = adopt_app("masked-noop");
    let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                MANAGED_CLIENT_NAME,
                "host.containers.internal",
                8080,
                "pedi",
                "********",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let client = ArrClient::new(
        t,
        "http://127.0.0.1:8989",
        Secret::new("sonarr-key"),
        ArrKind::Sonarr,
    );
    let state = shared_qbit_state(&app);
    let desired = desired_client(ArrKind::Sonarr);
    let line = apply_download_client_inner(
        &client,
        ArrKind::Sonarr,
        &desired,
        &QbitGate::Proceed,
        &state,
        Duration::ZERO,
        |_| {},
    );
    assert!(line.contains("updated"), "{line}");
    assert_eq!(mock.client_writes(), 1, "first-sight masked client gets one repairing PUT");
    let bodies = mock.write_bodies("/downloadclient");
    assert!(bodies[0].contains("proven-pass"), "PUT carries proven password: {}", bodies[0]);
    assert!(!bodies[0].contains("********"), "PUT must not echo the mask: {}", bodies[0]);
    assert_eq!(
        state.lock().unwrap().applied_fingerprint(&applied_client_key(ArrKind::Sonarr)),
        Some(desired_client_fingerprint(ArrKind::Sonarr, &desired).as_str()),
        "fingerprint recorded after the successful PUT"
    );

    let line = apply_download_client_inner(
        &client,
        ArrKind::Sonarr,
        &desired,
        &QbitGate::Proceed,
        &state,
        Duration::ZERO,
        |_| {},
    );
    assert!(line.contains("already correct"), "{line}");
    assert_eq!(mock.client_writes(), 1, "no PUT on later starts");

    let mut rotated = desired_client(ArrKind::Sonarr);
    rotated.password = Secret::new("rotated-pass");
    let line = apply_download_client_inner(
        &client,
        ArrKind::Sonarr,
        &rotated,
        &QbitGate::Proceed,
        &state,
        Duration::ZERO,
        |_| {},
    );
    assert!(line.contains("updated"), "{line}");
    assert_eq!(mock.client_writes(), 2, "rotation forces one more PUT");
    assert!(
        mock.write_bodies("/downloadclient")[1].contains("rotated-pass"),
        "rotation PUT carries the new password"
    );

    // Readable-but-different stored password (Lidarr shape)
    // is never masked-no-opped, fingerprint or not.
    let actual: Vec<serde_json::Map<String, serde_json::Value>> =
        serde_json::from_str(&clients_json(&[client_json(
            MANAGED_CLIENT_NAME,
            "host.containers.internal",
            8080,
            "pedi",
            "someone-elses-pass",
        )]))
        .unwrap();
    assert!(!managed_client_masked_noop(
        ArrKind::Sonarr,
        &desired,
        &actual
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blocked_gate_never_writes_unproven_credentials() {
    // Drifted managed client + blocked gate: no PUT, skip line
    // carries the reason. Already-correct client + blocked
    // gate: reported correct, still no write.
    let (app, dir) = adopt_app("blocked-gate");
    let gate = QbitGate::BlockClientWrites("unproven in test".to_string());
    let state = shared_qbit_state(&app);
    let desired = desired_client(ArrKind::Sonarr);

    let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                MANAGED_CLIENT_NAME,
                "192.168.100.46",
                8080,
                "pedi",
                "********",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let client = ArrClient::new(
        t,
        "http://127.0.0.1:8989",
        Secret::new("sonarr-key"),
        ArrKind::Sonarr,
    );
    let line = apply_download_client_inner(
        &client,
        ArrKind::Sonarr,
        &desired,
        &gate,
        &state,
        Duration::ZERO,
        |_| {},
    );
    assert!(line.contains("skipped: unproven in test"), "{line}");
    assert_eq!(mock.client_writes(), 0, "unproven creds never written");

    let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                MANAGED_CLIENT_NAME,
                "host.containers.internal",
                8080,
                "pedi",
                "proven-pass",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let client = ArrClient::new(
        t,
        "http://127.0.0.1:8989",
        Secret::new("sonarr-key"),
        ArrKind::Sonarr,
    );
    let line = apply_download_client_inner(
        &client,
        ArrKind::Sonarr,
        &desired,
        &gate,
        &state,
        Duration::ZERO,
        |_| {},
    );
    assert!(line.contains("already correct"), "{line}");
    assert_eq!(mock.client_writes(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn masked_client_blocked_or_adopted_never_records_fingerprint() {
    // Blocked gate + masked managed client, first sight: no
    // write, no fingerprint, not "already correct" (the stored
    // secret is unverifiable). A later proven start repairs.
    let (app, dir) = adopt_app("masked-blocked");
    let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                MANAGED_CLIENT_NAME,
                "host.containers.internal",
                8080,
                "pedi",
                "********",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let client = ArrClient::new(t, "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    let state = shared_qbit_state(&app);
    let desired = desired_client(ArrKind::Sonarr);
    let gate = QbitGate::BlockClientWrites("unproven in test".to_string());
    let line = apply_download_client_inner(
        &client, ArrKind::Sonarr, &desired, &gate, &state, Duration::ZERO, |_| {},
    );
    assert!(line.contains("skipped: unproven in test"), "{line}");
    assert_eq!(mock.client_writes(), 0);
    assert_eq!(
        state.lock().unwrap().applied_fingerprint(&applied_client_key(ArrKind::Sonarr)),
        None,
        "blocked masked sighting must not record a fingerprint"
    );
    let line = apply_download_client_inner(
        &client, ArrKind::Sonarr, &desired, &QbitGate::Proceed, &state,
        Duration::ZERO, |_| {},
    );
    assert!(line.contains("updated"), "{line}");
    assert_eq!(mock.client_writes(), 1, "proven start still repairs");
    let _ = std::fs::remove_dir_all(&dir);

    // Adopted foreign client (routing already correct, its
    // credentials deliberately kept): already correct, but no
    // fingerprint — no managed client was ever written, so a
    // later masked managed client must still get its PUT.
    let (app, dir) = adopt_app("masked-adopted");
    let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "My qBit",
                "host.containers.internal",
                8080,
                "someone-else",
                "their-pass",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let client = ArrClient::new(t, "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    let state = shared_qbit_state(&app);
    let line = apply_download_client_inner(
        &client, ArrKind::Sonarr, &desired, &QbitGate::Proceed, &state,
        Duration::ZERO, |_| {},
    );
    assert!(line.contains("already correct"), "{line}");
    assert_eq!(mock.client_writes(), 0);
    assert_eq!(
        state.lock().unwrap().applied_fingerprint(&applied_client_key(ArrKind::Sonarr)),
        None,
        "adopted foreign client must not record a fingerprint"
    );
    let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
        vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                MANAGED_CLIENT_NAME,
                "host.containers.internal",
                8080,
                "pedi",
                "********",
            )]),
        )],
    ));
    let t: Arc<dyn Transport> = mock.clone();
    let client = ArrClient::new(t, "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    let line = apply_download_client_inner(
        &client, ArrKind::Sonarr, &desired, &QbitGate::Proceed, &state,
        Duration::ZERO, |_| {},
    );
    assert!(line.contains("updated"), "{line}");
    assert_eq!(mock.client_writes(), 1, "masked managed client still repaired");
    let _ = std::fs::remove_dir_all(&dir);

    // Readable managed secret already equal (Lidarr shape):
    // proven correct, fingerprint recorded with zero writes
    // under Proceed; under a blocked gate nothing is recorded.
    for (tag, gate, recorded) in [
        ("readable-proceed", QbitGate::Proceed, true),
        (
            "readable-blocked",
            QbitGate::BlockClientWrites("unproven in test".to_string()),
            false,
        ),
    ] {
        let (app, dir) = adopt_app(tag);
        let mock = Arc::new(MockTransport::new("pedi", "proven-pass").with_clients(
            vec![(
                "127.0.0.1:8989",
                clients_json(&[client_json(
                    MANAGED_CLIENT_NAME,
                    "host.containers.internal",
                    8080,
                    "pedi",
                    "proven-pass",
                )]),
            )],
        ));
        let t: Arc<dyn Transport> = mock.clone();
        let client =
            ArrClient::new(t, "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
        let state = shared_qbit_state(&app);
        let line = apply_download_client_inner(
            &client, ArrKind::Sonarr, &desired, &gate, &state, Duration::ZERO, |_| {},
        );
        assert!(line.contains("already correct"), "{tag}: {line}");
        assert_eq!(mock.client_writes(), 0, "{tag}");
        assert_eq!(
            state
                .lock()
                .unwrap()
                .applied_fingerprint(&applied_client_key(ArrKind::Sonarr))
                .is_some(),
            recorded,
            "{tag}: fingerprint recording"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn doctor_ban_beats_rejected_cooldown_and_blocks_adoption() {
    // Rejected record + doctor IP ban, same verifyBase: next start
    // spends ZERO logins, adoption included.
    let write_state = |dir: &PathBuf, with_rejected: bool| {
        let mut records = vec![serde_json::json!({
            "fingerprint": "doctor:http://127.0.0.1:8080",
            "verifyBase": "http://127.0.0.1:8080",
            "kind": "banned",
            "atUnix": now_unix(),
        })];
        if with_rejected {
            records.push(serde_json::json!({
                "fingerprint": login_fingerprint(
                    "http://127.0.0.1:8080", "wrong-user", "wrong-pass",
                ),
                "verifyBase": "http://127.0.0.1:8080",
                "kind": "rejected",
                "atUnix": now_unix(),
            }));
        }
        std::fs::write(
            dir.join("qbit-state.json"),
            serde_json::json!({ "loginFailures": records }).to_string(),
        )
        .unwrap();
    };
    let stored_mock = || {
        Arc::new(MockTransport::new("stored-user", "stored-pass").with_clients(vec![(
            "127.0.0.1:8989",
            clients_json(&[client_json(
                "My qBit",
                "192.168.100.46",
                8080,
                "stored-user",
                "stored-pass",
            )]),
        )]))
    };

    let (mut app, dir) = adopt_app("doctor-ban-rejected");
    write_state(&dir, true);
    let mock = stored_mock();
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = Ok(external_target());
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("IP banned"), "{line}");
    assert!(line.contains("recorded by doctor"), "{line}");
    assert_eq!(mock.login_attempts(), 0, "no login inside a doctor-recorded ban");
    let _ = std::fs::remove_dir_all(&dir);

    // Empty .env credentials + doctor ban: adoption blocked too.
    let (mut app, dir) = adopt_app("doctor-ban-empty");
    write_state(&dir, false);
    let mock = stored_mock();
    let t: Arc<dyn Transport> = mock.clone();
    let mut empty = external_target();
    empty.username = String::new();
    empty.password = String::new();
    let mut target = Ok(empty);
    let (line, gate) = verify_qbit_with_adoption(&mut app, &mut target, &t);
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert_eq!(mock.login_attempts(), 0, "{line}");
    let _ = std::fs::remove_dir_all(&dir);

    // Defence in depth: adoption itself refuses inside a ban,
    // whatever path reached it.
    let (mut app, dir) = adopt_app("doctor-ban-adopt");
    write_state(&dir, true);
    let mock = stored_mock();
    let t: Arc<dyn Transport> = mock.clone();
    let mut target = external_target();
    let mut state = QbitState::load(&dir);
    let (line, gate) = adopt_stored_credentials(
        &mut app,
        &mut target,
        &t,
        EnvLogin::RejectedCooldown { remaining_secs: 600 },
        &mut state,
    );
    assert!(matches!(gate, QbitGate::BlockClientWrites(_)), "{line}");
    assert!(line.contains("no adoption login attempted"), "{line}");
    assert_eq!(mock.login_attempts(), 0, "{line}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn masked_prowlarr_application_first_sight_puts_then_records() {
    // Masked API key, no fingerprint: first PUTs + records, next
    // no-ops, rotation PUTs, failed PUT records nothing.
    let applications = serde_json::json!([{
        "id": 3,
        "name": ArrKind::Sonarr.managed_app_name(),
        "syncLevel": "fullSync",
        "fields": [
            {"name": "prowlarrUrl", "value": "http://prowlarr:9696"},
            {"name": "baseUrl", "value": "http://sonarr:8989"},
            {"name": "apiKey", "value": "********"},
            {"name": "syncCategories", "value": ArrKind::Sonarr.sync_categories()},
        ]
    }])
    .to_string();
    let prowlarr_app = |tag: &str| {
        let (mut app, dir) = adopt_app(tag);
        app.cfg.sonarr_enabled = true;
        app.cfg.radarr_enabled = false;
        app.cfg.lidarr_enabled = false;
        app.cfg.prowlarr_enabled = true;
        app.cfg.prowlarr_api_key = "prowlarr-key".to_string();
        (app, dir)
    };

    let (mut app, dir) = prowlarr_app("prowlarr-masked");
    let sonarr_key = app.cfg.sonarr_api_key.clone();
    let mock = Arc::new(
        MockTransport::new("pedi", "proven-pass").with_applications(applications.clone()),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let state = shared_qbit_state(&app);
    let report = prowlarr_report(&app, &t, &state);
    let lines = report.lines.join("\n");
    assert!(lines.contains("application updated"), "{lines}");
    assert!(!report.any_error, "{lines}");
    let bodies = mock.write_bodies("/applications");
    assert_eq!(bodies.len(), 1, "one repairing PUT: {lines}");
    assert!(bodies[0].contains(&sonarr_key), "PUT carries desired key");
    assert!(!bodies[0].contains("********"), "PUT must not echo the mask");
    let desired = DesiredApplication {
        kind: ArrKind::Sonarr,
        app_url: "http://sonarr:8989".into(),
        prowlarr_url: "http://prowlarr:9696".into(),
        api_key: Secret::new(sonarr_key.clone()),
    };
    assert_eq!(
        state.lock().unwrap().applied_fingerprint("prowlarr-app:Sonarr"),
        Some(desired_application_fingerprint(&desired).as_str()),
        "fingerprint recorded after the successful PUT"
    );
    assert!(lines.contains("indexer sync triggered"), "{lines}");

    let report = prowlarr_report(&app, &t, &state);
    let lines = report.lines.join("\n");
    assert!(lines.contains("application already correct"), "{lines}");
    assert_eq!(mock.write_bodies("/applications").len(), 1, "no PUT on later starts");
    assert!(lines.contains("indexer sync not triggered"), "{lines}");

    app.cfg.sonarr_api_key = "rotated-sonarr-key".to_string();
    let report = prowlarr_report(&app, &t, &state);
    let lines = report.lines.join("\n");
    assert!(lines.contains("application updated"), "{lines}");
    let bodies = mock.write_bodies("/applications");
    assert_eq!(bodies.len(), 2, "rotation forces one more PUT");
    assert!(bodies[1].contains("rotated-sonarr-key"), "rotation PUT carries new key");
    let _ = std::fs::remove_dir_all(&dir);

    // Failed repairing PUT: error reported, nothing recorded,
    // next report retries instead of masked-noop-skipping.
    let (app, dir) = prowlarr_app("prowlarr-masked-fail");
    let mut failing = MockTransport::new("pedi", "proven-pass")
        .with_applications(applications.clone());
    failing.application_write_fails = true;
    let mock = Arc::new(failing);
    let t: Arc<dyn Transport> = mock.clone();
    let state = shared_qbit_state(&app);
    let report = prowlarr_report(&app, &t, &state);
    let lines = report.lines.join("\n");
    assert!(report.any_error, "{lines}");
    assert!(lines.contains("application failed"), "{lines}");
    assert_eq!(
        state.lock().unwrap().applied_fingerprint("prowlarr-app:Sonarr"),
        None,
        "failed PUT must not record a fingerprint"
    );
    let mock = Arc::new(
        MockTransport::new("pedi", "proven-pass").with_applications(applications),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let report = prowlarr_report(&app, &t, &state);
    let lines = report.lines.join("\n");
    assert!(lines.contains("application updated"), "{lines}");
    assert_eq!(mock.write_bodies("/applications").len(), 1, "retry PUTs");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn client_write_retries_unable_to_connect_then_succeeds() {
    // Proxy correction / DNS lag: first validation PUT fails
    // "Unable to connect", the retry lands. No real sleeping.
    let (app, dir) = adopt_app("client-retry");
    let mock = MockTransport::new("pedi", "proven-pass").with_clients(vec![(
        "127.0.0.1:8989",
        clients_json(&[client_json(
            MANAGED_CLIENT_NAME,
            "192.168.100.46",
            8080,
            "pedi",
            "********",
        )]),
    )]);
    *mock.client_write_failures.lock().unwrap() = 1;
    let mock = Arc::new(mock);
    let t: Arc<dyn Transport> = mock.clone();
    let client = ArrClient::new(
        t,
        "http://127.0.0.1:8989",
        Secret::new("sonarr-key"),
        ArrKind::Sonarr,
    );
    let state = shared_qbit_state(&app);
    let line = apply_download_client_inner(
        &client,
        ArrKind::Sonarr,
        &desired_client(ArrKind::Sonarr),
        &QbitGate::Proceed,
        &state,
        CLIENT_WRITE_RETRY_DEADLINE,
        |_| {},
    );
    assert!(line.contains("updated"), "{line}");
    assert!(line.contains("after 2 attempts"), "{line}");
    assert_eq!(mock.client_writes(), 2, "failed attempt plus retry");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn qbit_conf_hints_surface_login_breakers() {
    let healthy = "[Preferences]\nWebUI\\Username=admin\n            WebUI\\Password_PBKDF2=\"@ByteArray(c2FsdA==:aGFzaA==)\"\n            WebUI\\Port=8081\nWebUI\\HostHeaderValidation=false\n";
    assert!(qbit_conf_hints(healthy, 8081).is_empty());

    let broken = "[Preferences]\nWebUI\\Username=pedi\n            WebUI\\Port=9999\nWebUI\\HostHeaderValidation=true\n            WebUI\\AuthSubnetWhitelistEnabled=true\n";
    let hints = qbit_conf_hints(broken, 8081).join("; ");
    assert!(hints.contains("Password_PBKDF2"), "{hints}");
    assert!(hints.contains("Username is"), "{hints}");
    assert!(hints.contains("Port is 9999"), "{hints}");
    assert!(hints.contains("HostHeaderValidation"), "{hints}");
    assert!(hints.contains("AuthSubnetWhitelist"), "{hints}");
    assert!(!hints.contains("aGFzaA"), "hash never shown: {hints}");
}

#[test]
fn masked_prowlarr_application_is_noop_candidate() {
    let desired = DesiredApplication {
        kind: ArrKind::Sonarr,
        app_url: "http://sonarr:8989".into(),
        prowlarr_url: "http://prowlarr:9696".into(),
        api_key: Secret::new("sonarr-key"),
    };
    let actual: Vec<serde_json::Map<String, serde_json::Value>> =
        serde_json::from_value(serde_json::json!([{
            "id": 3,
            "name": "Sonarr (NYAMS)",
            "syncLevel": "fullSync",
            "fields": [
                {"name": "prowlarrUrl", "value": "http://prowlarr:9696"},
                {"name": "baseUrl", "value": "http://sonarr:8989"},
                {"name": "apiKey", "value": "********"},
                {"name": "syncCategories", "value": [5070, 5000, 5010, 5020, 5030, 5040, 5045, 5050, 5060, 5080]},
            ]
        }]))
        .unwrap();
    assert!(managed_application_masked_noop(&desired, &actual));
    // A readable different key, or drifted URL, is not a no-op.
    let mut drifted = desired_application_fingerprint(&desired);
    drifted.push('x');
    assert_ne!(drifted, desired_application_fingerprint(&desired));
}

#[test]
fn empty_secret_is_not_masked() {
    let value = |s: &str| serde_json::Value::String(s.to_string());
    assert!(secret_field_masked(Some(&value("********"))));
    // Cleared/short/absent secrets are verifiably wrong, not
    // masked: they must force the repairing PUT.
    assert!(!secret_field_masked(Some(&value(""))));
    assert!(!secret_field_masked(Some(&value("*"))));
    assert!(!secret_field_masked(Some(&value("***"))));
    assert!(!secret_field_masked(Some(&value("hunter2"))));
    assert!(!secret_field_masked(None));
}

#[test]
fn doctor_recorded_ban_cooldown_is_honoured() {
    let now = 1_700_000_000;
    let bases = vec!["http://127.0.0.1:8081".to_string()];
    let banned = r#"{"loginFailures":[{"fingerprint":"doctor:http://127.0.0.1:8081","verifyBase":"http://127.0.0.1:8081","kind":"banned","atUnix":1699999940}]}"#;
    assert_eq!(
        doctor_ban_remaining_in_state(banned, &bases, now),
        Some(60 * 60 - 60)
    );
    // Doctor rejected records are doctor's cooldown only;
    // reconcile's fingerprint gate handles starts.
    let rejected = banned.replace("banned", "rejected");
    assert_eq!(doctor_ban_remaining_in_state(&rejected, &bases, now), None);
    assert_eq!(
        doctor_ban_remaining_in_state(banned, &bases, now + 60 * 60),
        None
    );
    assert_eq!(
        doctor_ban_remaining_in_state(
            banned,
            &["http://nas.local:8080".to_string()],
            now
        ),
        None
    );
    assert_eq!(doctor_ban_remaining_in_state("garbage", &bases, now), None);
}

#[test]
fn prowlarr_indexer_sync_only_when_changed() {
    assert!(prowlarr_should_trigger_sync(1, 1));
    assert!(prowlarr_should_trigger_sync(3, 1));
    // All already correct: no sync side effect on a no-op run.
    assert!(!prowlarr_should_trigger_sync(3, 0));
    assert!(!prowlarr_should_trigger_sync(0, 0));
}

#[test]
fn bazarr_yaml_sections_heal_rotation_and_preserve_rest() {
    // Seed-once shape with a rotated-away Sonarr key, wrong
    // use flags, and user-owned sections that must survive.
    let yaml = "auth:\n  apikey: bazarr-key\n  type: null\ngeneral:\n  use_sonarr: true\n  use_radarr: true\n  theme: dark\nsonarr:\n  ip: sonarr\n  port: 8989\n  apikey: old-rotated-key\n  base_url: ''\n  ssl: false\nradarr:\n  ip: radarr\n  port: 7878\n  apikey: radarr-key\n  base_url: ''\n  ssl: false\nsubtitles:\n  language: en\n";
    let sections = vec![
        (
            "general".to_string(),
            vec![
                ("use_sonarr".to_string(), "true".to_string()),
                ("use_radarr".to_string(), "false".to_string()),
            ],
        ),
        (
            "sonarr".to_string(),
            vec![
                ("ip".to_string(), yaml_quote("nas.local")),
                ("port".to_string(), "8990".to_string()),
                ("apikey".to_string(), yaml_quote("new:key#1")),
                ("base_url".to_string(), yaml_quote("/sonarr")),
                ("ssl".to_string(), "true".to_string()),
            ],
        ),
    ];
    let updated = update_yaml_sections(yaml, &sections);
    assert!(updated.contains("apikey: 'new:key#1'"), "{updated}");
    assert!(!updated.contains("old-rotated-key"), "{updated}");
    assert!(updated.contains("use_radarr: false"), "{updated}");
    assert!(updated.contains("theme: dark"), "{updated}");
    assert!(updated.contains("language: en"), "{updated}");
    assert!(updated.contains("apikey: bazarr-key"), "{updated}");
    assert_eq!(update_yaml_sections(&updated, &sections), updated);
    let sparse = "general:\n  use_sonarr: false\n";
    let updated = update_yaml_sections(sparse, &sections);
    assert!(updated.contains("use_sonarr: true"), "{updated}");
    assert!(updated.contains("sonarr:\n  ip: 'nas.local'"), "{updated}");
    assert_eq!(update_yaml_sections(&updated, &sections), updated);
}

#[test]
fn bazarr_desired_sections_external_and_disabled() {
    let (mut app, dir) = adopt_app("bazarr-desired");
    app.cfg.sonarr_mode = Mode::External;
    app.cfg.sonarr_external_url = "https://nas.local:8990/sonarr".into();
    app.cfg.sonarr_external_api_key = "ext-sonarr-key".into();
    app.cfg.radarr_enabled = false;
    let (sections, note) = bazarr_desired_sections(&app, false, "").unwrap();
    let general = &sections[0].1;
    assert!(general.contains(&("use_sonarr".into(), "true".into())));
    assert!(general.contains(&("use_radarr".into(), "false".into())));
    // External Sonarr verbatim, disabled Radarr unmanaged; primary
    // jellyfin wired, use_plex off, empty-key note.
    assert!(general.contains(&("use_jellyfin".into(), "true".into())));
    assert!(general.contains(&("use_plex".into(), "false".into())));
    assert!(note.unwrap().contains("no Jellyfin API key yet"));
    assert_eq!(sections.len(), 3, "{sections:?}");
    assert_eq!(sections[2].0, "jellyfin");
    assert!(sections[2]
        .1
        .contains(&("url".into(), "'http://jellyfin:8096'".into())));
    let sonarr = &sections[1].1;
    assert!(sonarr.contains(&("ip".into(), "'nas.local'".into())));
    assert!(sonarr.contains(&("port".into(), "8990".into())));
    assert!(sonarr.contains(&("apikey".into(), "'ext-sonarr-key'".into())));
    assert!(sonarr.contains(&("base_url".into(), "'/sonarr'".into())));
    assert!(sonarr.contains(&("ssl".into(), "true".into())));
    let _ = std::fs::remove_dir_all(&dir);
}


/// Scripted Bazarr API: `Some(status)` answers it, `None` is
/// unreachable. Records (url, headers) per probe.
struct BazarrTransport {
    status: Option<u16>,
    seen: Mutex<Vec<(String, String)>>,
}

impl BazarrTransport {
    fn new(status: Option<u16>) -> Arc<Self> {
        Arc::new(BazarrTransport {
            status,
            seen: Mutex::new(Vec::new()),
        })
    }
    fn probes(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl Transport for BazarrTransport {
    fn request(
        &self,
        _service: &'static str,
        _method: &str,
        url: &str,
        headers: &[(&str, &str)],
        _body: Option<&[u8]>,
        _timeout: Duration,
    ) -> Result<nyams_arr::Response, ApiError> {
        self.seen.lock().unwrap().push((
            url.to_string(),
            headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join(", "),
        ));
        match self.status {
            Some(status) => Ok(nyams_arr::Response {
                status,
                headers: Vec::new(),
                // Seerr semantic readiness requires its public-
                // settings shape; other probes accept {}.
                body: if url.contains("/api/v1/settings/public") {
                    br#"{"initialized":true}"#.to_vec()
                } else {
                    b"{}".to_vec()
                },
            }),
            None => Err(ApiError::Unreachable {
                service: "Bazarr",
                url: url.to_string(),
                source: "connection refused".to_string(),
            }),
        }
    }
}

fn bazarr_ps_json(state: &str) -> String {
    format!(
        r#"[{{"Id":"bz1","Names":["/bazarr"],"State":"{state}","Status":"x","Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"bazarr"}}}}]"#
    )
}

/// Local Bazarr, stale wiring, fake podman logging argv; marker
/// files steer restart failure / post-restart ps.
fn bazarr_app(tag: &str, state: Option<&str>) -> (App, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let (mut app, dir) = adopt_app(tag);
    app.cfg.bazarr_enabled = true;
    app.cfg.bazarr_mode = Mode::Local;
    app.cfg.bazarr_api_key = "bazarr-key".into();
    let config_dir = dir.join("config/bazarr/config");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.yaml"),
        "auth:\n  apikey: bazarr-key\ngeneral:\n  use_sonarr: false\n  \
         use_radarr: false\nsonarr:\n  ip: sonarr\n  port: 8989\n  \
         apikey: old-sonarr-key\n  base_url: ''\n  ssl: false\nradarr:\n  \
         ip: radarr\n  port: 7878\n  apikey: old-radarr-key\n  \
         base_url: ''\n  ssl: false\n",
    )
    .unwrap();
    std::fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
    std::fs::write(
        dir.join("ps.json"),
        state.map(bazarr_ps_json).unwrap_or_else(|| "[]".to_string()),
    )
    .unwrap();
    let script = dir.join("podman");
    let body = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{log}\"\n\
         case \"$1\" in\n\
         \x20 ps) cat \"{ps}\";;\n\
         \x20 inspect) echo bridge;;\n\
         \x20 compose)\n\
         \x20   if [ -f \"{dir}/restart-fails\" ]; then\n\
         \x20     echo 'Error: restart boom' >&2; exit 1\n\
         \x20   fi\n\
         \x20   if [ -f \"{dir}/ps-after.json\" ]; then\n\
         \x20     cp \"{dir}/ps-after.json\" \"{ps}\"\n\
         \x20   fi;;\n\
         esac\n",
        log = dir.join("podman.log").display(),
        ps = dir.join("ps.json").display(),
        dir = dir.display(),
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
    (app, dir)
}

fn bazarr_restarts(dir: &std::path::Path) -> usize {
    std::fs::read_to_string(dir.join("podman.log"))
        .unwrap_or_default()
        .matches("restart bazarr")
        .count()
}

#[test]
fn bazarr_changed_running_restarts_and_verifies_api() {
    let (app, dir) = bazarr_app("bazarr-restart-ok", Some("running"));
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("wiring updated in config.yaml"), "{line}");
    assert!(line.contains("restarted Bazarr to apply"), "{line}");
    assert!(line.contains("API is answering on 127.0.0.1:6767"), "{line}");
    // Never the old hand-it-back-to-the-user instruction.
    assert!(!line.contains("restart Bazarr to apply:"), "{line}");
    assert!(!report_has_core_failure(&line), "{line}");
    assert_eq!(bazarr_restarts(&dir), 1);
    // API verified at the real endpoint with the Bazarr key.
    let seen = api.seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, "http://127.0.0.1:6767/api/system/status");
    assert!(seen[0].1.contains("X-API-KEY: bazarr-key"), "{seen:?}");
    drop(seen);
    let yaml =
        std::fs::read_to_string(dir.join("config/bazarr/config/config.yaml")).unwrap();
    assert!(yaml.contains("sonarr-key"), "{yaml}");
    assert!(!yaml.contains("old-sonarr-key"), "{yaml}");
    assert!(yaml.contains("use_jellyfin: true"), "{yaml}");
    assert!(yaml.contains("use_plex: false"), "{yaml}");
    assert!(yaml.contains("url: 'http://jellyfin:8096'"), "{yaml}");

    // Unchanged on the next run: already correct, NO restart,
    // no API probe.
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("already correct"), "{line}");
    assert_eq!(bazarr_restarts(&dir), 1, "unchanged must not restart");
    assert_eq!(api.probes(), 1, "unchanged must not probe");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bazarr_changed_not_running_never_restarts() {
    let (app, dir) = bazarr_app("bazarr-exited", Some("exited"));
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("wiring updated"), "{line}");
    assert!(line.contains("exited (not running)"), "{line}");
    assert!(line.contains("applies when it next starts"), "{line}");
    assert!(!report_has_core_failure(&line), "{line}");
    assert_eq!(bazarr_restarts(&dir), 0);
    assert_eq!(api.probes(), 0);
    let _ = std::fs::remove_dir_all(&dir);

    let (app, dir) = bazarr_app("bazarr-absent", None);
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("not created"), "{line}");
    assert!(line.contains("applies when it next starts"), "{line}");
    assert_eq!(bazarr_restarts(&dir), 0);
    let _ = std::fs::remove_dir_all(&dir);

    // Paused: only a running container is auto-restarted; the
    // paused process still holds the old wiring, so say so.
    let (app, dir) = bazarr_app("bazarr-paused", Some("paused"));
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("paused"), "{line}");
    assert!(line.contains("nyams restart bazarr"), "{line}");
    assert_eq!(bazarr_restarts(&dir), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bazarr_restart_and_api_failures_are_honest_core_failures() {
    let (app, dir) = bazarr_app("bazarr-restart-fails", Some("running"));
    std::fs::write(dir.join("restart-fails"), "").unwrap();
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("wiring updated"), "{line}");
    assert!(line.contains("auto-restart failed"), "{line}");
    assert!(line.contains("restart boom"), "{line}");
    assert!(line.contains("fix: run `nyams restart bazarr`"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(api.probes(), 0, "no API probe when restart failed");
    let _ = std::fs::remove_dir_all(&dir);

    // Restart issued but the container is exited afterwards:
    // state verification catches it before any API claim.
    let (app, dir) = bazarr_app("bazarr-exits-after", Some("running"));
    std::fs::write(dir.join("ps-after.json"), bazarr_ps_json("exited")).unwrap();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("auto-restart failed"), "{line}");
    assert!(line.contains("exited after restart"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(api.probes(), 0);
    let _ = std::fs::remove_dir_all(&dir);

    let (app, dir) = bazarr_app("bazarr-api-down", Some("running"));
    let api = BazarrTransport::new(None);
    let t: Arc<dyn Transport> = api.clone();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("restarted Bazarr to apply"), "{line}");
    assert!(line.contains("API verification failed"), "{line}");
    assert!(line.contains("connection refused"), "{line}");
    assert!(line.contains("nyams logs bazarr"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(bazarr_restarts(&dir), 1);
    let _ = std::fs::remove_dir_all(&dir);

    // API answering but rejecting the key: terminal, one probe,
    // exact fix; not claimed as verified.
    let (app, dir) = bazarr_app("bazarr-api-401", Some("running"));
    let api = BazarrTransport::new(Some(401));
    let t: Arc<dyn Transport> = api.clone();
    let line = reconcile_bazarr_with(&app, &t, Duration::from_secs(30)).unwrap();
    assert!(line.contains("API verification failed: HTTP 401"), "{line}");
    assert!(line.contains("BAZARR_API_KEY"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(api.probes(), 1, "auth rejection must not poll");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bazarr_disabled_or_external_never_restarts() {
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    let (mut app, dir) = bazarr_app("bazarr-disabled", Some("running"));
    app.cfg.bazarr_enabled = false;
    assert_eq!(reconcile_bazarr_with(&app, &t, Duration::ZERO), None);
    assert_eq!(bazarr_restarts(&dir), 0);
    let _ = std::fs::remove_dir_all(&dir);

    let (mut app, dir) = bazarr_app("bazarr-external", Some("running"));
    app.cfg.bazarr_mode = Mode::External;
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("external"), "{line}");
    assert_eq!(bazarr_restarts(&dir), 0);
    assert_eq!(api.probes(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

fn set_unknown(cfg: &mut nyams_config::Config, key: &str, value: &str) {
    cfg.unknown.retain(|(k, _, _)| k != key);
    cfg.unknown.push((key.to_string(), value.to_string(), 0));
}

fn legacy_only(cfg: &mut nyams_config::Config) {
    cfg.media_servers_enabled = None;
    cfg.primary_media_server = None;
}

#[test]
fn primary_media_line_bazarr_only_summary() {
    // Bazarr on, Seerr off, several media servers: primary
    // named, secondaries explicitly not wired into Bazarr.
    let (mut app, dir) = adopt_app("primary-multi");
    legacy_only(&mut app.cfg);
    set_unknown(
        &mut app.cfg,
        "ENABLED_SERVICES",
        "jellyfin,plex,bazarr,sonarr",
    );
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "plex");
    let line = primary_media_line(&app).unwrap();
    assert!(line.contains("primary media server is plex"), "{line}");
    assert!(line.contains("jellyfin"), "{line}");
    assert!(line.contains("not wired"), "{line}");
    assert!(!report_has_core_failure(&line), "{line}");
    let _ = std::fs::remove_dir_all(&dir);

    let (mut app, dir) = adopt_app("primary-none-bazarr");
    legacy_only(&mut app.cfg);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "bazarr,sonarr,radarr");
    assert_eq!(primary_media_line(&app), None);
    let _ = std::fs::remove_dir_all(&dir);

    // Seerr on: its own wiring line covers it, no summary.
    // Neither Seerr nor Bazarr: no line even with several.
    let (mut app, dir) = adopt_app("primary-lone");
    legacy_only(&mut app.cfg);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "jellyfin,plex,seerr,bazarr");
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "plex");
    assert_eq!(primary_media_line(&app), None);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "jellyfin,plex,sonarr");
    assert_eq!(primary_media_line(&app), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fake podman + Seerr settings fixture. `settings` None =
/// no settings.json (unconfigured).
fn seerr_app(
    tag: &str,
    state: Option<&str>,
    settings: Option<&str>,
) -> (App, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let (mut app, dir) = adopt_app(tag);
    app.cfg.seerr_enabled = true;
    if let Some(settings) = settings {
        let config_dir = dir.join("config/seerr");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join("settings.json"), settings).unwrap();
    }
    std::fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
    let ps = state
        .map(|state| {
            format!(
                r#"[{{"Id":"se1","Names":["/seerr"],"State":"{state}","Status":"x","Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"seerr"}}}}]"#
            )
        })
        .unwrap_or_else(|| "[]".to_string());
    std::fs::write(dir.join("ps.json"), ps).unwrap();
    let script = dir.join("podman");
    let body = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{log}\"\n\
         case \"$1\" in\n\
         \x20 ps) cat \"{ps}\";;\n\
         \x20 inspect) echo bridge;;\n\
         \x20 compose) ;;\n\
         esac\n",
        log = dir.join("podman.log").display(),
        ps = dir.join("ps.json").display(),
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
    (app, dir)
}

fn seerr_restarts(dir: &std::path::Path) -> usize {
    std::fs::read_to_string(dir.join("podman.log"))
        .unwrap_or_default()
        .matches("restart seerr")
        .count()
}

#[test]
fn seerr_repoints_to_primary_and_restarts_with_mock_api() {
    // Configured for Jellyfin (secondary), primary is Plex:
    // type/host/port repoint, apiKey preserved, libraries of
    // the new type cleared, running container restarted and
    // its API verified through the mock transport.
    let settings = r#"{
      "main": {"mediaServerType": 2, "apiKey": "seerr-key"},
      "jellyfin": {"name": "Jellyfin", "ip": "jellyfin", "port": 8096,
                   "useSsl": false, "urlBase": "", "libraries": [{"id": "1"}]},
      "plex": {"name": "", "ip": "192.168.1.50", "port": 32400,
               "useSsl": false, "libraries": [{"id": "old"}]}
    }"#;
    let (mut app, dir) = seerr_app("seerr-primary", Some("running"), Some(settings));
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Plex,
            ],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    let line = reconcile_seerr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("repointed to primary plex"), "{line}");
    assert!(line.contains("http://plex:32400"), "{line}");
    assert!(line.contains("libraries were cleared"), "{line}");
    assert!(line.contains("restarted Seerr to apply"), "{line}");
    assert!(line.contains("API is answering on 127.0.0.1:5055"), "{line}");
    assert!(!report_has_core_failure(&line), "{line}");
    assert_eq!(seerr_restarts(&dir), 1);
    let seen = api.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "http://127.0.0.1:5055/api/v1/settings/public");
    drop(seen);
    let saved: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("config/seerr/settings.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved["main"]["mediaServerType"], serde_json::json!(1));
    assert_eq!(saved["main"]["apiKey"], serde_json::json!("seerr-key"));
    assert_eq!(saved["plex"]["ip"], serde_json::json!("plex"));
    assert_eq!(saved["plex"]["port"], serde_json::json!(32400));
    assert_eq!(saved["plex"]["libraries"], serde_json::json!([]));
    assert_eq!(saved["jellyfin"]["ip"], serde_json::json!("jellyfin"));

    let line = reconcile_seerr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("already points at primary plex"), "{line}");
    assert_eq!(seerr_restarts(&dir), 1);
    assert_eq!(api.probes(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn seerr_external_primary_and_unconfigured_and_no_primary() {
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    // External primary: Seerr points at the external URL
    // (this-machine http via the bridge gateway), secondary
    // jellyfin is not substituted.
    let settings = r#"{"main": {"mediaServerType": 2},
      "jellyfin": {"name": "Jellyfin", "ip": "jellyfin", "port": 8096,
                   "useSsl": false, "urlBase": "", "libraries": []}}"#;
    let (mut app, dir) =
        seerr_app("seerr-external", Some("exited"), Some(settings));
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Emby,
            ],
            Some(nyams_config::MediaServer::Emby),
        )
        .unwrap();
    app.cfg.media_server_mode = Mode::External;
    app.cfg.media_server_external_url = "http://127.0.0.1:8097/emby".into();
    let line = reconcile_seerr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("repointed to primary emby"), "{line}");
    assert!(line.contains("host.containers.internal:8097/emby"), "{line}");
    assert!(line.contains("not wired into Seerr"), "{line}");
    assert_eq!(seerr_restarts(&dir), 0, "exited container not restarted");
    let saved: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("config/seerr/settings.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved["main"]["mediaServerType"], serde_json::json!(3));
    assert_eq!(saved["jellyfin"]["ip"], serde_json::json!("host.containers.internal"));
    assert_eq!(saved["jellyfin"]["port"], serde_json::json!(8097));
    assert_eq!(saved["jellyfin"]["urlBase"], serde_json::json!("/emby"));
    let _ = std::fs::remove_dir_all(&dir);

    // Unconfigured: nothing fabricated, sign-in address named,
    // not a core failure.
    let (mut app, dir) = seerr_app("seerr-fresh", None, None);
    app.cfg
        .set_media_servers(
            vec![nyams_config::MediaServer::Jellyfin],
            Some(nyams_config::MediaServer::Jellyfin),
        )
        .unwrap();
    let line = reconcile_seerr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("not configured yet"), "{line}");
    assert!(line.contains("http://jellyfin:8096"), "{line}");
    assert!(!report_has_core_failure(&line), "{line}");
    assert!(!dir.join("config/seerr/settings.json").exists());
    let _ = std::fs::remove_dir_all(&dir);

    let (mut app, dir) = seerr_app("seerr-none", None, None);
    app.cfg
        .set_media_servers(vec![], None)
        .unwrap();
    let line = reconcile_seerr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("no media server is enabled"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    let _ = std::fs::remove_dir_all(&dir);

    // Silo primary: named unsupported, never rewired to a
    // secondary jellyfin.
    let (mut app, dir) = seerr_app("seerr-silo", None, Some(settings));
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Silo,
            ],
            Some(nyams_config::MediaServer::Silo),
        )
        .unwrap();
    let line = reconcile_seerr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("silo has no Seerr integration"), "{line}");
    assert!(report_has_core_failure(&line), "{line}");
    assert_eq!(
        std::fs::read_to_string(dir.join("config/seerr/settings.json")).unwrap(),
        settings,
        "settings untouched"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let (mut app, dir) = seerr_app("seerr-off", None, Some(settings));
    app.cfg.seerr_enabled = false;
    assert_eq!(reconcile_seerr_with(&app, &t, Duration::ZERO), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bazarr_primary_sections_follow_primary_only() {
    // Plex primary + jellyfin secondary: use_plex on,
    // use_jellyfin off, plex section at the primary endpoint,
    // existing token preserved.
    let (mut app, dir) = bazarr_app("bazarr-primary-plex", Some("exited"));
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Plex,
            ],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    let yaml_path = dir.join("config/bazarr/config/config.yaml");
    let mut yaml = std::fs::read_to_string(&yaml_path).unwrap();
    yaml.push_str(
        "plex:\n  ip: 192.168.1.50\n  port: 32400\n  ssl: false\n  apikey: plex-token\njellyfin:\n  url: http://jellyfin:8096\n  apikey: jf-key\n",
    );
    std::fs::write(&yaml_path, &yaml).unwrap();
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(!report_has_core_failure(&line), "{line}");
    let yaml = std::fs::read_to_string(&yaml_path).unwrap();
    assert!(yaml.contains("use_plex: true"), "{yaml}");
    assert!(yaml.contains("use_jellyfin: false"), "{yaml}");
    assert!(yaml.contains("ip: 'plex'"), "{yaml}");
    assert!(yaml.contains("apikey: plex-token"), "{yaml}");
    assert!(yaml.contains("apikey: jf-key"), "{yaml}");
    let _ = std::fs::remove_dir_all(&dir);

    // External jellyfin primary: jellyfin.url is the external
    // URL (gateway-translated), use_plex off.
    let (mut app, dir) = bazarr_app("bazarr-primary-ext", Some("exited"));
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Plex,
            ],
            Some(nyams_config::MediaServer::Jellyfin),
        )
        .unwrap();
    app.cfg.media_server_mode = Mode::External;
    app.cfg.media_server_external_url = "http://127.0.0.1:8096".into();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("no Jellyfin API key yet"), "{line}");
    let yaml =
        std::fs::read_to_string(dir.join("config/bazarr/config/config.yaml")).unwrap();
    assert!(yaml.contains("use_jellyfin: true"), "{yaml}");
    assert!(yaml.contains("use_plex: false"), "{yaml}");
    assert!(
        yaml.contains("url: 'http://host.containers.internal:8096'"),
        "{yaml}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Emby primary: both integrations off, named, secondary
    // jellyfin not substituted.
    let (mut app, dir) = bazarr_app("bazarr-primary-emby", Some("exited"));
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Emby,
            ],
            Some(nyams_config::MediaServer::Emby),
        )
        .unwrap();
    let line = reconcile_bazarr_with(&app, &t, Duration::ZERO).unwrap();
    assert!(line.contains("emby has no Bazarr integration"), "{line}");
    assert!(!report_has_core_failure(&line), "{line}");
    let yaml =
        std::fs::read_to_string(dir.join("config/bazarr/config/config.yaml")).unwrap();
    assert!(yaml.contains("use_plex: false"), "{yaml}");
    assert!(yaml.contains("use_jellyfin: false"), "{yaml}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn arr_specs_and_gates_read_enabled_set_not_booleans() {
    let (mut app, dir) = adopt_app("set-gates");
    legacy_only(&mut app.cfg);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "radarr,qbittorrent");
    let specs = arr_specs(&app);
    let enabled: Vec<(&str, bool)> =
        specs.iter().map(|s| (s.1, s.2)).collect();
    assert_eq!(
        enabled,
        vec![("sonarr", false), ("radarr", true), ("lidarr", false)]
    );
    assert!(service_enabled(&app, "qbittorrent"));
    assert!(!service_enabled(&app, "prowlarr"));
    assert!(prowlarr_endpoint(&app).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bazarr_disabled_by_set_keeps_config_untouched() {
    let (mut app, dir) = bazarr_app("bazarr-set-disabled", Some("running"));
    // Legacy BAZARR_ENABLED=true, but the legacy set drops
    // bazarr: reconcile must not touch config.yaml or restart
    // it (disable keeps data; re-enable reconciles again).
    legacy_only(&mut app.cfg);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "sonarr,radarr");
    let before =
        std::fs::read_to_string(dir.join("config/bazarr/config/config.yaml"))
            .unwrap();
    let api = BazarrTransport::new(Some(200));
    let t: Arc<dyn Transport> = api.clone();
    assert_eq!(reconcile_bazarr_with(&app, &t, Duration::ZERO), None);
    assert_eq!(
        std::fs::read_to_string(dir.join("config/bazarr/config/config.yaml"))
            .unwrap(),
        before
    );
    assert_eq!(bazarr_restarts(&dir), 0);
    assert_eq!(api.probes(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scryer_wiring_uses_resolved_host_port() {
    // Regression: wiring posted GraphQL to 127.0.0.1:8082 while
    // compose publishes canonical 8181 (or persisted SCRYER_PORT).
    for persisted in [None, Some(9999)] {
        let (mut app, _dir) = adopt_app("scryer-port");
        app.cfg.primary_arr_stack = "scryer".into();
        app.cfg.scryer_enabled = true;
        app.cfg.scryer_port = persisted;
        app.cfg.scryer_admin_password = "admin-pass".into();
        app.cfg.scryer_api_key = String::new();
        let desired = DesiredState {
            tv_root: "/data/Series".into(),
            movies_root: "/data/Movies".into(),
            music_root: "/data/Music".into(),
            torrent_save_root: "/data/downloads".into(),
            categories: Default::default(),
            services: vec!["scryer".into()],
            lan_exposed: Vec::new(),
            media_servers: Vec::new(),
            primary_media_server: None,
            media_server_ports: Default::default(),
        };
        let mock = Arc::new(MockTransport::new("admin", "admin-pass"));
        let t: Arc<dyn Transport> = mock.clone();
        let _ = super::primary_arr::reconcile_primary_arr(&app, &desired, &t);
        let want = format!("http://127.0.0.1:{}/graphql", persisted.unwrap_or(8181));
        assert!(mock.requested(&want), "persisted={persisted:?} want {want}");
        assert!(!mock.requested("127.0.0.1:8082"), "stale 8082 must never be wired");
    }
}

#[test]
fn fallback_download_clients_are_disabled_not_left_grabbing() {
    // HolyArrs primary, original Sonarr running with an enabled
    // qBit client: reconcile must PUT enable=false (forceSave),
    // not merely skip wiring and leave it grabbing.
    let (mut app, dir) = adopt_app("fallback-disable");
    app.cfg.primary_arr_stack = "holyarrs".into();
    app.cfg.holyarrs_enabled = true;
    let clients = clients_json(&[client_json(
        "qBittorrent (NYAMS)",
        "host.containers.internal",
        8080,
        "pedi",
        "pw",
    )]);
    let mock = Arc::new(
        MockTransport::new("pedi", "pw")
            .with_clients(vec![("127.0.0.1:8989", clients)]),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let ep = Endpoint {
        kind: ArrKind::Sonarr,
        service: "sonarr",
        local: true,
        base: "http://127.0.0.1:8989".into(),
        api_key: "sonarr-key".into(),
    };
    let line = disable_fallback_download_clients(&app, &ep, &t, "holyarrs");
    assert!(line.contains("disabled download client"), "{line}");
    assert!(!report_has_core_failure(&line), "{line}");
    let bodies = mock.write_bodies("/downloadclient/");
    assert_eq!(bodies.len(), 1, "{bodies:?}");
    assert!(bodies[0].contains(r#""enable":false"#), "{}", bodies[0]);
    assert!(
        mock.requested("forceSave=true"),
        "disable must not connection-test the client it switches off"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn seerr_dedupes_to_holyarrs_and_proxy_bypasses_local() {
    // Real-stack shape: duplicate LAN-IP + container-name entries,
    // both default, no HolyArrs entry. Result: one entry per kind
    // at holyarrs:6262/sonarr|radarr with the old-app keys.
    let (mut app, dir) = adopt_app("seerr-dedupe");
    app.cfg.primary_arr_stack = "holyarrs".into();
    app.cfg.holyarrs_enabled = true;
    app.cfg.holyarrs_oldapp_sonarr_key = "sonarr-oldapp-key".into();
    app.cfg.holyarrs_oldapp_radarr_key = "radarr-oldapp-key".into();
    app.cfg.proxies = "main=http://127.0.0.1:7897".into();
    app.cfg.service_proxies = "seerr=main".into();
    let existing = serde_json::json!({
        "main": {"mediaServerType": 2},
        "jellyfin": {"ip": "ferrofin", "port": 8096},
        "sonarr": [
            {"id": 0, "name": "Sonarr", "hostname": "192.168.100.50", "port": 8989, "isDefault": true, "is4k": false},
            {"id": 1, "name": "Sonarr2", "hostname": "sonarr", "port": 8989, "isDefault": true, "is4k": false}
        ],
        "radarr": [
            {"id": 0, "name": "Radarr", "hostname": "192.168.100.50", "port": 7878, "isDefault": true, "is4k": false},
            {"id": 1, "name": "Radarr2", "hostname": "radarr", "port": 7878, "isDefault": true, "is4k": false}
        ]
    })
    .to_string();
    let updated = super::seerr::seerr_inject_arr(&app, &existing, false)
        .unwrap()
        .expect("duplicates must be rewritten");
    let root: serde_json::Value = serde_json::from_str(&updated).unwrap();
    for (kind, key) in [("sonarr", "sonarr-oldapp-key"), ("radarr", "radarr-oldapp-key")] {
        let list = root[kind].as_array().unwrap();
        assert_eq!(list.len(), 1, "{kind} deduped: {list:?}");
        assert_eq!(list[0]["hostname"], "holyarrs");
        assert_eq!(list[0]["port"], 6262);
        assert_eq!(list[0]["baseUrl"], format!("/{kind}"));
        assert_eq!(list[0]["apiKey"], key);
        assert_eq!(list[0]["isDefault"], true);
    }
    // Idempotent: second pass is a no-op.
    assert_eq!(
        super::seerr::seerr_inject_arr(&app, &updated, false).unwrap(),
        None
    );
    // Proxy: Clash on host loopback renders as the container
    // gateway, with holyarrs/ferrofin bypassed.
    let proxied = super::seerr::seerr_inject_proxy(&app, &updated)
        .unwrap()
        .expect("proxy must be written");
    let root: serde_json::Value = serde_json::from_str(&proxied).unwrap();
    let proxy = &root["main"]["proxy"];
    assert_eq!(proxy["enabled"], true);
    assert_eq!(proxy["hostname"], "host.containers.internal");
    assert_eq!(proxy["port"], 7897);
    let bypass = proxy["bypassFilter"].as_str().unwrap();
    assert!(bypass.contains("holyarrs"), "{bypass}");
    assert!(bypass.contains("ferrofin"), "{bypass}");
    assert_eq!(proxy["bypassLocalAddresses"], true);
    assert_eq!(
        super::seerr::seerr_inject_proxy(&app, &proxied).unwrap(),
        None
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prowlarr_sync_to_fallback_is_disabled() {
    let (mut app, dir) = adopt_app("prowlarr-fallback");
    app.cfg.primary_arr_stack = "holyarrs".into();
    app.cfg.holyarrs_enabled = true;
    app.cfg.prowlarr_enabled = true;
    app.cfg.prowlarr_api_key = "prowlarr-key".into();
    let applications = serde_json::json!([{
        "id": 3,
        "name": ArrKind::Sonarr.managed_app_name(),
        "syncLevel": "fullSync",
        "fields": []
    }])
    .to_string();
    let mock = Arc::new(
        MockTransport::new("pedi", "pw").with_applications(applications),
    );
    let t: Arc<dyn Transport> = mock.clone();
    let state = shared_qbit_state(&app);
    let report = prowlarr_report(&app, &t, &state);
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.contains("fallback application sync disabled")),
        "{:?}",
        report.lines
    );
    let bodies = mock.write_bodies("/applications/");
    assert!(
        bodies.iter().any(|b| b.contains(r#""syncLevel":"disabled""#)),
        "{bodies:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
