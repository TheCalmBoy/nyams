use nyams_arr::*;
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---- scripted fake transport (planner/client logic, no sockets) ----

struct Fake {
    replies: Mutex<VecDeque<(u16, Vec<u8>)>>,
    seen: Mutex<Vec<(String, String)>>,
}
impl Fake {
    fn new(replies: Vec<(u16, &str)>) -> Arc<Self> {
        Arc::new(Fake {
            replies: Mutex::new(
                replies.into_iter().map(|(s, b)| (s, b.as_bytes().to_vec())).collect(),
            ),
            seen: Mutex::new(Vec::new()),
        })
    }
}
impl Transport for Fake {
    fn request(
        &self,
        _service: &'static str,
        method: &str,
        url: &str,
        _headers: &[(&str, &str)],
        _body: Option<&[u8]>,
        _timeout: Duration,
    ) -> ApiResult<Response> {
        self.seen.lock().unwrap().push((method.into(), url.into()));
        let (status, body) = self.replies.lock().unwrap().pop_front().unwrap();
        Ok(Response { status, headers: vec![], body })
    }
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn desired(this_machine: bool) -> DesiredClient {
    DesiredClient {
        host: "127.0.0.1".into(),
        port: 8080,
        use_ssl: false,
        url_base: String::new(),
        username: "pedi".into(),
        password: Secret::new("hunter2#&\""),
        category: "tv".into(),
        this_machine,
    }
}

#[test]
fn auth_error_is_typed_and_fast() {
    let fake = Fake::new(vec![(401, "{}")]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    let err = c.wait_ready(Duration::from_secs(60)).unwrap_err();
    assert!(matches!(err, ApiError::Auth { status: 401, .. }), "{err}");
    assert_eq!(fake.seen.lock().unwrap().len(), 1, "401 must not retry-loop");
}

#[test]
fn redirect_refused_and_body_sanitized() {
    let fake = Fake::new(vec![(302, "")]);
    let c = ArrClient::new(fake, "http://x:8989", Secret::new("k"), ArrKind::Sonarr);
    assert!(matches!(c.system_status().unwrap_err(), ApiError::Redirect { .. }));

    let fake = Fake::new(vec![(400, r#"{"apiKey":"supersecret","error":"bad"}"#)]);
    let c = ArrClient::new(fake, "http://x:8989", Secret::new("k"), ArrKind::Radarr);
    let msg = c.download_clients().unwrap_err().to_string();
    assert!(msg.contains("400") && !msg.contains("supersecret"), "{msg}");
}

#[test]
fn malformed_json_typed() {
    let fake = Fake::new(vec![(200, "not json")]);
    let c = ArrClient::new(fake, "http://x:8989", Secret::new("k"), ArrKind::Lidarr);
    assert!(matches!(c.download_clients().unwrap_err(), ApiError::Malformed { .. }));
}

#[test]
fn planner_create_when_empty() {
    match plan_download_client(ArrKind::Sonarr, &desired(true), &[]) {
        Action::CreateClient { fields } => {
            assert!(fields.iter().any(|(n, v)| n == "tvCategory" && v == "tv"));
            assert!(fields.iter().any(|(n, _)| n == "password"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn planner_managed_noop_and_update_preserves_unknown_fields() {
    let managed = obj(json!({
        "id": 3, "name": "qBittorrent (NYAMS)", "enable": true,
        "implementation": "QBittorrent", "unknownFutureField": {"x": 1},
        "fields": [
            {"name": "host", "value": "host.containers.internal"},
            {"name": "port", "value": 8080},
            {"name": "useSsl", "value": false},
            {"name": "urlBase", "value": ""},
            {"name": "tvCategory", "value": "tv"},
            {"name": "username", "value": "pedi"},
            {"name": "password", "value": "hunter2#&\""},
            {"name": "initialState", "value": 0}
        ]
    }));
    // host drifted (bridge value while now host-net): update, keep unknown.
    match plan_download_client(ArrKind::Sonarr, &desired(true), std::slice::from_ref(&managed)) {
        Action::UpdateClient { id, payload, adopted } => {
            assert_eq!(id, 3);
            assert!(!adopted);
            assert_eq!(payload["unknownFutureField"], json!({"x": 1}));
            let m = payload.as_object().unwrap();
            assert_eq!(field_value(m, "host").unwrap(), "127.0.0.1");
            assert_eq!(field_value(m, "initialState").unwrap(), 0);
        }
        other => panic!("{other:?}"),
    }
    // After applying, re-plan is Noop (idempotent).
    let mut fixed = managed;
    if let Action::UpdateClient { payload, .. } =
        plan_download_client(ArrKind::Sonarr, &desired(true), &[fixed.clone()])
    {
        fixed = payload.as_object().unwrap().clone();
    }
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired(true), &[fixed]),
        Action::Noop { .. }
    ));
}

#[test]
fn planner_adoption_only_this_machine_keeps_credentials() {
    let foreign = obj(json!({
        "id": 7, "name": "My qBit", "enable": true, "implementation": "QBittorrent",
        "fields": [
            {"name": "host", "value": "host.containers.internal"},
            {"name": "port", "value": 8080},
            {"name": "useSsl", "value": false},
            {"name": "urlBase", "value": ""},
            {"name": "tvCategory", "value": "my-tv"},
            {"name": "username", "value": "mine"},
            {"name": "password", "value": "mine-pass"}
        ]
    }));
    // This machine: adopt, routing corrected, creds/category kept.
    match plan_download_client(ArrKind::Sonarr, &desired(true), std::slice::from_ref(&foreign)) {
        Action::UpdateClient { payload, adopted, .. } => {
            assert!(adopted);
            let m = payload.as_object().unwrap();
            assert_eq!(field_value(m, "host").unwrap(), "127.0.0.1");
            assert_eq!(field_value(m, "username").unwrap(), "mine");
            assert_eq!(field_value(m, "password").unwrap(), "mine-pass");
            assert_eq!(field_value(m, "tvCategory").unwrap(), "my-tv");
            assert_eq!(m["name"], "My qBit");
        }
        other => panic!("{other:?}"),
    }
    // Other machine: never adopt; create managed instead.
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &desired(false), &[foreign]),
        Action::CreateClient { .. }
    ));
}

#[test]
fn planner_mapping_fixes_local_path_and_stale_host() {
    let d = DesiredMapping {
        host: "127.0.0.1".into(),
        remote_path: "/mnt/disk1/pedram/Entertainment/downloads/torrents/".into(),
        local_path: "/data/downloads/torrents".into(),
        this_machine: true,
    };
    let stale = obj(json!({
        "id": 1, "host": "host.containers.internal",
        "remotePath": "/run/media/pedi/OLD/pedram/", "localPath": "/external-downloads"
    }));
    match plan_remote_path_mapping(&d, &[stale]) {
        Action::UpdateMapping { payload, .. } => {
            assert_eq!(payload["host"], "127.0.0.1");
            assert_eq!(payload["localPath"], "/data/downloads/torrents");
        }
        other => panic!("{other:?}"),
    }
    let exact = obj(json!({
        "id": 1, "host": "127.0.0.1",
        "remotePath": "/mnt/disk1/pedram/Entertainment/downloads/torrents",
        "localPath": "/data/downloads/torrents"
    }));
    assert!(matches!(plan_remote_path_mapping(&d, &[exact]), Action::Noop { .. }));
}

#[test]
fn planner_application_fullsync() {
    let d = DesiredApplication {
        kind: ArrKind::Sonarr,
        app_url: "http://sonarr:8989".into(),
        prowlarr_url: "http://prowlarr:9696".into(),
        api_key: Secret::new("k"),
    };
    let add_only = obj(json!({
        "id": 2, "name": "Sonarr (NYAMS)", "implementation": "Sonarr",
        "syncLevel": "addOnly", "fields": []
    }));
    match plan_application(&d, &[add_only]) {
        Action::UpdateApplication { payload, .. } => {
            assert_eq!(payload["syncLevel"], "fullSync");
            let m = payload.as_object().unwrap();
            assert!(field_value(m, "syncCategories").unwrap().as_array().unwrap().len() > 5);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn qbit_login_body_checked_and_ban_typed() {
    // Fails. with 200 = failure, exactly one attempt.
    struct QFake(u16, &'static str);
    impl Transport for QFake {
        fn request(&self, _: &'static str, _: &str, _: &str, _: &[(&str, &str)],
                   _: Option<&[u8]>, _: Duration) -> ApiResult<Response> {
            Ok(Response {
                status: self.0,
                headers: vec![("Set-Cookie".into(), "SID=abc; path=/".into())],
                body: self.1.as_bytes().to_vec(),
            })
        }
    }
    let ok = QbitClient::new(Arc::new(QFake(200, "Ok.")), "http://127.0.0.1:8080");
    assert_eq!(ok.verify_login("pedi", &Secret::new("x")).unwrap(), "SID=abc");
    let bad = QbitClient::new(Arc::new(QFake(200, "Fails.")), "http://127.0.0.1:8080");
    assert!(matches!(bad.verify_login("pedi", &Secret::new("x")).unwrap_err(), ApiError::LoginFailed));
    let banned = QbitClient::new(Arc::new(QFake(403, "Your IP address has been banned")), "http://127.0.0.1:8080");
    assert!(matches!(banned.verify_login("pedi", &Secret::new("x")).unwrap_err(), ApiError::Banned));
}

#[test]
fn resolve_host_mode_aware() {
    assert_eq!(resolve_qbit_host("host.containers.internal", true), "127.0.0.1");
    assert_eq!(resolve_qbit_host("127.0.0.1", false), "host.containers.internal");
    assert_eq!(resolve_qbit_host("192.168.1.50", true), "192.168.1.50");
    assert!(is_this_machine("localhost") && !is_this_machine("192.168.1.50"));
}

#[test]
fn secret_debug_redacted() {
    assert_eq!(format!("{:?}", Secret::new("hunter2")), "Secret(<redacted>)");
}

#[test]
fn action_debug_redacts_secrets_everywhere() {
    // Every shape a secret takes inside an Action: create fields,
    // Arr {"name","value"} field objects in an update payload,
    // direct/nested payload keys, Prowlarr apiKey fields.
    let actions = [
        Action::CreateClient {
            fields: vec![
                ("host".into(), json!("127.0.0.1")),
                ("password".into(), json!("qbit-pass-xyz")),
            ],
        },
        Action::UpdateClient {
            id: 3,
            adopted: false,
            payload: json!({
                "name": "qBittorrent (NYAMS)",
                "apiKey": "top-level-key-xyz",
                "fields": [
                    {"name": "host", "value": "127.0.0.1"},
                    {"name": "password", "value": "qbit-pass-xyz"},
                    {"name": "nested", "value": {"refreshToken": "tok-xyz"}}
                ]
            }),
        },
        Action::CreateApplication {
            fields: vec![
                ("baseUrl".into(), json!("http://sonarr:8989")),
                ("apiKey".into(), json!("prowlarr-key-xyz")),
            ],
        },
        Action::UpdateApplication {
            id: 2,
            payload: json!({"fields": [{"name": "apiKey", "value": "prowlarr-key-xyz"}]}),
        },
    ];
    for action in &actions {
        for dump in [format!("{action:?}"), format!("{action:#?}")] {
            for secret in ["qbit-pass-xyz", "top-level-key-xyz", "tok-xyz", "prowlarr-key-xyz"] {
                assert!(!dump.contains(secret), "secret leaked in {dump}");
            }
            assert!(dump.contains("<redacted>"), "no redaction marker in {dump}");
        }
    }
    // Non-secret context survives, so dry-run dumps stay useful.
    let dump = format!("{:?}", actions[1]);
    assert!(dump.contains("127.0.0.1") && dump.contains("qBittorrent (NYAMS)"), "{dump}");
    // Planner-built actions (the real leak path) are covered too.
    let mut d = desired(true);
    d.password = Secret::new("planner-pass-xyz");
    let create = plan_download_client(ArrKind::Sonarr, &d, &[]);
    assert!(!format!("{create:?}").contains("planner-pass-xyz"), "{create:?}");
}

// ---- real socket mock: ureq transport end-to-end ----

#[cfg(feature = "http")]
#[test]
fn ureq_against_mock_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let mut s = stream.unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            seen2.lock().unwrap().push(req.clone());
            let body = if req.contains("/system/status") {
                r#"{"version":"4.0.0","appName":"Sonarr"}"#
            } else {
                "[]"
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        }
    });
    let client = ArrClient::new(
        Arc::new(UreqTransport::new()),
        &format!("http://{addr}"),
        Secret::new("test-key"),
        ArrKind::Sonarr,
    );
    let status = client.system_status().unwrap();
    assert_eq!(status["version"], "4.0.0");
    assert!(client.download_clients().unwrap().is_empty());
    let reqs = seen.lock().unwrap();
    assert!(reqs[0].contains("GET /api/v3/system/status"), "{}", reqs[0]);
    assert!(reqs[0].to_ascii_lowercase().contains("x-api-key: test-key"), "{}", reqs[0]);
    assert!(!reqs[0].contains("apikey="), "key must never be in query: {}", reqs[0]);
}

// ---- 0.2.1 reconcile fixes: proxy / own-IP / mapping / retry / errors ----

#[test]
fn own_lan_ip_counts_as_this_machine() {
    let own: Vec<std::net::IpAddr> = vec!["192.168.100.46".parse().unwrap()];
    assert!(is_this_machine_with_own_ips("192.168.100.46", &own));
    // A different RFC1918 address is another machine, not adopted.
    assert!(!is_this_machine_with_own_ips("192.168.100.47", &own));
    assert!(!is_this_machine_with_own_ips("10.0.0.5", &own));
    assert!(is_this_machine_with_own_ips("127.0.0.2", &[]));
    // External qBit on own LAN IP: bridge Arr gets the gateway name,
    // host-net Arr gets loopback, other machine stays as entered.
    assert_eq!(
        resolve_qbit_host_with_own_ips("192.168.100.46", false, &own),
        "host.containers.internal"
    );
    assert_eq!(
        resolve_qbit_host_with_own_ips("192.168.100.46", true, &own),
        "127.0.0.1"
    );
    assert_eq!(
        resolve_qbit_host_with_own_ips("192.168.100.47", false, &own),
        "192.168.100.47"
    );
}

#[test]
fn adoption_recognizes_own_lan_ip_client_and_mapping() {
    let own_hosts = vec!["192.168.100.46".to_string()];
    let mut d = desired(true);
    d.host = "host.containers.internal".into();
    let existing = obj(json!({
        "id": 9, "name": "My qBit", "enable": true, "implementation": "QBittorrent",
        "fields": [
            {"name": "host", "value": "192.168.100.46"},
            {"name": "port", "value": 8080},
            {"name": "useSsl", "value": false},
            {"name": "urlBase", "value": ""},
            {"name": "tvCategory", "value": "my-tv"},
            {"name": "username", "value": "mine"},
            {"name": "password", "value": "mine-pass"}
        ]
    }));
    match plan_download_client_with_hosts(
        ArrKind::Sonarr,
        &d,
        std::slice::from_ref(&existing),
        &own_hosts,
    ) {
        Action::UpdateClient { payload, adopted, .. } => {
            assert!(adopted);
            let m = payload.as_object().unwrap();
            assert_eq!(field_value(m, "host").unwrap(), "host.containers.internal");
            assert_eq!(field_value(m, "password").unwrap(), "mine-pass");
        }
        other => panic!("{other:?}"),
    }
    // Without own-IP knowledge the same client is foreign: create.
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &d, &[existing]),
        Action::CreateClient { .. }
    ));

    let mapping = DesiredMapping {
        host: "host.containers.internal".into(),
        remote_path: "/mnt/disk1/Entertainment/downloads".into(),
        local_path: "/data/downloads".into(),
        this_machine: true,
    };
    let stale = obj(json!({
        "id": 4, "host": "192.168.100.46",
        "remotePath": "/old/path", "localPath": "/mnt/disk1/Entertainment/downloads"
    }));
    match plan_remote_path_mapping_with_hosts(&mapping, &[stale], &own_hosts) {
        Action::UpdateMapping { payload, .. } => {
            assert_eq!(payload["host"], "host.containers.internal");
            assert_eq!(payload["localPath"], "/data/downloads");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn host_proxy_loopback_rewritten_for_bridge_preserving_user_proxy() {
    let actual = obj(json!({
        "id": 1, "bindAddress": "*", "port": 8989, "apiKey": "keep-me",
        "proxyEnabled": true, "proxyType": "socks5",
        "proxyHostname": "127.0.0.1", "proxyPort": 7897,
        "proxyUsername": "u", "proxyPassword": "proxy-pass-xyz",
        "proxyBypassFilter": "example.com",
        "proxyBypassLocalAddresses": false,
        "unknownFutureField": {"x": 1}
    }));
    match plan_host_proxy_fix(&actual, false) {
        HostProxyPlan::Update { payload, description } => {
            assert_eq!(payload["proxyHostname"], "host.containers.internal");
            assert_eq!(payload["proxyBypassLocalAddresses"], true);
            assert_eq!(payload["proxyPort"], 7897);
            assert_eq!(payload["proxyType"], "socks5");
            assert_eq!(payload["proxyUsername"], "u");
            assert_eq!(payload["proxyPassword"], "proxy-pass-xyz");
            assert_eq!(payload["proxyBypassFilter"], "example.com");
            assert_eq!(payload["unknownFutureField"], json!({"x": 1}));
            assert!(description.contains("127.0.0.1 -> host.containers.internal"), "{description}");
            assert!(!description.contains("proxy-pass-xyz"), "{description}");
        }
        other => panic!("{other:?}"),
    }
    // Debug of the plan must not leak the proxy password.
    let plan = plan_host_proxy_fix(&actual, false);
    assert!(!format!("{plan:?}").contains("proxy-pass-xyz"), "{plan:?}");

    // Host-net: loopback proxy is reachable as-is; only bypass flips.
    match plan_host_proxy_fix(&actual, true) {
        HostProxyPlan::Update { payload, .. } => {
            assert_eq!(payload["proxyHostname"], "127.0.0.1");
            assert_eq!(payload["proxyBypassLocalAddresses"], true);
        }
        other => panic!("{other:?}"),
    }
    // Host-net with the bridge name persisted: normalize to loopback.
    let mut bridge_name = actual.clone();
    bridge_name.insert("proxyHostname".into(), json!("host.containers.internal"));
    bridge_name.insert("proxyBypassLocalAddresses".into(), json!(true));
    match plan_host_proxy_fix(&bridge_name, true) {
        HostProxyPlan::Update { payload, .. } => {
            assert_eq!(payload["proxyHostname"], "127.0.0.1");
        }
        other => panic!("{other:?}"),
    }
    // Already correct on bridge: noop (idempotent).
    assert!(matches!(
        plan_host_proxy_fix(&bridge_name, false),
        HostProxyPlan::Noop { .. }
    ));
}

#[test]
fn host_proxy_non_loopback_preserved_and_disabled_untouched() {
    // User's real external proxy: host/port untouched, bypass added.
    let actual = obj(json!({
        "id": 1, "proxyEnabled": true, "proxyType": "http",
        "proxyHostname": "proxy.example.com", "proxyPort": 3128,
        "proxyBypassLocalAddresses": false
    }));
    match plan_host_proxy_fix(&actual, false) {
        HostProxyPlan::Update { payload, .. } => {
            assert_eq!(payload["proxyHostname"], "proxy.example.com");
            assert_eq!(payload["proxyPort"], 3128);
            assert_eq!(payload["proxyBypassLocalAddresses"], true);
        }
        other => panic!("{other:?}"),
    }
    let mut correct = actual.clone();
    correct.insert("proxyBypassLocalAddresses".into(), json!(true));
    assert!(matches!(
        plan_host_proxy_fix(&correct, false),
        HostProxyPlan::Noop { .. }
    ));
    // Disabled proxy is never enabled or rewritten, loopback or not.
    let disabled = obj(json!({
        "id": 1, "proxyEnabled": false,
        "proxyHostname": "127.0.0.1", "proxyPort": 7897,
        "proxyBypassLocalAddresses": false
    }));
    assert!(matches!(
        plan_host_proxy_fix(&disabled, false),
        HostProxyPlan::Noop { .. }
    ));
    // Enabled but unrecognizable shape: skip, touch nothing.
    let weird = obj(json!({"id": 1, "proxyEnabled": true, "proxyPort": 7897}));
    assert!(matches!(
        plan_host_proxy_fix(&weird, false),
        HostProxyPlan::Skip { .. }
    ));
}

#[test]
fn mapping_local_path_translated_between_host_and_container() {
    let media = "/mnt/disk1/pedram/Entertainment";
    assert_eq!(
        translate_host_path_to_container(
            "/mnt/disk1/pedram/Entertainment/downloads/torrents/",
            media
        )
        .as_deref(),
        Some("/data/downloads/torrents")
    );
    assert_eq!(
        translate_host_path_to_container(media, media).as_deref(),
        Some("/data")
    );
    // Boundary: a sibling tree sharing the prefix is not under media.
    assert_eq!(
        translate_host_path_to_container("/mnt/disk1/pedram/Entertainment2/x", media),
        None
    );
    assert_eq!(translate_host_path_to_container("/data/downloads", media), None);
    assert_eq!(
        translate_host_path_to_container("/mnt/disk1/pedram/Entertainment/../secret", media),
        None
    );
    assert_eq!(
        translate_container_path_to_host("/data/Series", media).as_deref(),
        Some("/mnt/disk1/pedram/Entertainment/Series")
    );
    assert_eq!(
        translate_container_path_to_host("/data", media).as_deref(),
        Some(media)
    );
    assert_eq!(translate_container_path_to_host("/database/x", media), None);
}

#[test]
fn error_summary_extracts_error_message_not_raw_json() {
    // Servarr validation list shape.
    let body = br#"[{"propertyName":"Host","errorMessage":"Unable to connect to qBittorrent, Connection refused (127.0.0.1:8080)","attemptedValue":"127.0.0.1","severity":"error","errorCode":""}]"#;
    let summary = summarize_error_body(body);
    assert!(summary.contains("Host: Unable to connect"), "{summary}");
    assert!(summary.contains("Connection refused"), "{summary}");
    assert!(!summary.contains("attemptedValue") && !summary.contains('{'), "{summary}");

    // Message wrapper + nested validation.
    let body = br#"{"message":"Validation failed","errors":[{"errorMessage":"Path does not exist"}]}"#;
    let summary = summarize_error_body(body);
    assert!(summary.contains("Validation failed"), "{summary}");
    assert!(summary.contains("Path does not exist"), "{summary}");

    // ASP.NET model-state shape.
    let summary = summarize_error_body(br#"{"Path":["'Path' must not be empty."]}"#);
    assert_eq!(summary, "Path: 'Path' must not be empty.");

    // Secrets never survive, even inside an errorMessage.
    let body = br#"[{"errorMessage":"bad apiKey=supersecret value"}]"#;
    let summary = summarize_error_body(body);
    assert!(!summary.contains("supersecret"), "{summary}");

    // Unrecognized JSON: shape only, no dump. Non-JSON: redacted excerpt.
    let summary = summarize_error_body(br#"{"weird":123,"nested":{"a":1}}"#);
    assert!(summary.contains("keys: nested, weird"), "{summary}");
    assert_eq!(summarize_error_body(b""), "(no response body)");
    assert_eq!(summarize_error_body(b"plain failure"), "plain failure");
}

#[test]
fn prowlarr_retry_connection_refused_with_fake_clock() {
    // Fails twice with a Servarr validation connection-refused, then
    // succeeds: backoff 1s, 2s on the fake clock.
    let mut attempts = 0;
    let mut sleeps: Vec<Duration> = Vec::new();
    let result = retry_connection_refused(
        Duration::from_secs(60),
        |d| sleeps.push(d),
        || {
            attempts += 1;
            if attempts < 3 {
                Err(ApiError::Http {
                    service: "Prowlarr",
                    status: 400,
                    body: "BaseUrl: Unable to connect to Sonarr, Connection refused".into(),
                })
            } else {
                Ok("created")
            }
        },
    );
    assert_eq!(result.unwrap(), "created");
    assert_eq!(attempts, 3);
    assert_eq!(sleeps, vec![Duration::from_secs(1), Duration::from_secs(2)]);

    // Non-transient errors are not retried.
    let mut attempts = 0;
    let result: ApiResult<()> = retry_connection_refused(
        Duration::from_secs(60),
        |_| panic!("must not sleep"),
        || {
            attempts += 1;
            Err(ApiError::Http {
                service: "Prowlarr",
                status: 400,
                body: "ApiKey: Invalid API key".into(),
            })
        },
    );
    assert!(result.is_err());
    assert_eq!(attempts, 1);

    // Persistent refusal: total sleep bounded by the 60s deadline,
    // backoff capped, last error returned.
    let mut attempts = 0;
    let mut slept = Duration::ZERO;
    let result: ApiResult<()> = retry_connection_refused(
        Duration::from_secs(60),
        |d| slept += d,
        || {
            attempts += 1;
            Err(ApiError::Unreachable {
                service: "Prowlarr",
                url: "http://127.0.0.1:9696".into(),
                source: "Connection refused (os error 111)".into(),
            })
        },
    );
    assert!(matches!(result, Err(ApiError::Unreachable { .. })));
    assert_eq!(slept, Duration::from_secs(60));
    assert!(attempts > 3 && attempts < 20, "attempts={attempts}");
    assert_eq!(connection_refused_backoff(0), Duration::from_secs(1));
    assert_eq!(connection_refused_backoff(10), Duration::from_secs(30));
}

#[cfg(feature = "http")]
#[test]
fn proxy_env_ignored_for_service_calls() {
    // A dead proxy in the environment must not affect service calls:
    // UreqTransport builds its agent with .proxy(None).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Some(Ok(mut s)) = listener.incoming().next() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = r#"{"version":"4.0.0"}"#;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        }
    });
    let vars = ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
    let saved: Vec<(&str, Option<String>)> =
        vars.iter().map(|v| (*v, std::env::var(v).ok())).collect();
    for var in vars {
        std::env::set_var(var, "http://127.0.0.1:9");
    }
    let client = ArrClient::new(
        Arc::new(UreqTransport::new()),
        &format!("http://{addr}"),
        Secret::new("test-key"),
        ArrKind::Sonarr,
    );
    let result = client.system_status();
    for (var, value) in saved {
        match value {
            Some(v) => std::env::set_var(var, v),
            None => std::env::remove_var(var),
        }
    }
    assert_eq!(result.unwrap()["version"], "4.0.0");
}
