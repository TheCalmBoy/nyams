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
