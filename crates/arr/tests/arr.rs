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
    bodies: Mutex<Vec<Option<Vec<u8>>>>,
}
impl Fake {
    fn new(replies: Vec<(u16, &str)>) -> Arc<Self> {
        Arc::new(Fake {
            replies: Mutex::new(
                replies.into_iter().map(|(s, b)| (s, b.as_bytes().to_vec())).collect(),
            ),
            seen: Mutex::new(Vec::new()),
            bodies: Mutex::new(Vec::new()),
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
        body: Option<&[u8]>,
        _timeout: Duration,
    ) -> ApiResult<Response> {
        self.seen.lock().unwrap().push((method.into(), url.into()));
        self.bodies.lock().unwrap().push(body.map(|b| b.to_vec()));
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
    // 403 without the ban body is NOT a ban (auth required / Host
    // header): reachable, credentials unproven.
    let forbidden = QbitClient::new(Arc::new(QFake(403, "Forbidden")), "http://127.0.0.1:8080");
    assert!(matches!(
        forbidden.verify_login("pedi", &Secret::new("x")).unwrap_err(),
        ApiError::QbitForbidden { .. }
    ));
}

// ---- 0.2.3: qBit login classification (user: reachable at
// host.containers.internal:8080, login failed, wiring 403 reported
// as ban/auth, doctor said not reachable) ----

/// Counting transport: proves exactly one login attempt per case.
struct CountingQbit {
    reply: Result<(u16, String), ()>,
    calls: Mutex<usize>,
}
impl CountingQbit {
    fn http(status: u16, body: &str) -> Arc<Self> {
        Arc::new(CountingQbit {
            reply: Ok((status, body.to_string())),
            calls: Mutex::new(0),
        })
    }
    fn unreachable() -> Arc<Self> {
        Arc::new(CountingQbit { reply: Err(()), calls: Mutex::new(0) })
    }
}
impl Transport for CountingQbit {
    fn request(&self, _: &'static str, _: &str, url: &str, _: &[(&str, &str)],
               _: Option<&[u8]>, _: Duration) -> ApiResult<Response> {
        *self.calls.lock().unwrap() += 1;
        match &self.reply {
            Ok((status, body)) => Ok(Response {
                status: *status,
                headers: vec![("Set-Cookie".into(), "SID=abc; path=/".into())],
                body: body.as_bytes().to_vec(),
            }),
            Err(()) => Err(ApiError::Unreachable {
                service: "qBittorrent",
                url: url.to_string(),
                source: "Connection refused (os error 111)".into(),
            }),
        }
    }
}

#[test]
fn qbit_login_classification_distinguishes_all_cases() {
    // Regression fixture strings: the user's qBit answers at
    // host.containers.internal:8080; login failed there while
    // doctor misleadingly reported it not reachable.
    const BASE: &str = "http://host.containers.internal:8080";
    const CANARY: &str = "canary-qbit-password-08aa";
    let attempt = |fake: Arc<CountingQbit>| {
        let client = QbitClient::new(fake.clone(), BASE);
        let result = client.verify_login("pedi", &Secret::new(CANARY));
        assert_eq!(*fake.calls.lock().unwrap(), 1, "exactly one login attempt");
        result
    };

    // 200 Ok. = success.
    assert_eq!(attempt(CountingQbit::http(200, "Ok.")).unwrap(), "SID=abc");

    // 200 Fails. = wrong credentials, explicitly NOT a ban and NOT
    // unreachable; fix is the credentials.
    let err = attempt(CountingQbit::http(200, "Fails.")).unwrap_err();
    assert!(matches!(err, ApiError::LoginFailed), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("reachable") && msg.contains("Fails."), "{msg}");
    assert!(msg.contains("not an IP ban") && msg.contains("not unreachable"), "{msg}");
    assert!(msg.contains("username/password"), "{msg}");
    assert!(!msg.contains("restart qBittorrent"), "{msg}");

    // 403 + ban body = ban; fix is restart qBittorrent, don't retry.
    let err = attempt(CountingQbit::http(
        403,
        "Your IP address has been banned after too many failed \
         authentication attempts.",
    ))
    .unwrap_err();
    assert!(matches!(err, ApiError::Banned), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("banned this IP"), "{msg}");
    assert!(msg.contains("restart qBittorrent"), "{msg}");
    assert!(msg.contains("do not retry"), "{msg}");
    assert!(!msg.contains("not reachable"), "{msg}");

    // 403 other (auth required) = reachable, not a ban, credentials
    // unproven; message names the base so "not reachable" is dead.
    let err = attempt(CountingQbit::http(403, "Forbidden")).unwrap_err();
    assert!(matches!(err, ApiError::QbitForbidden { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("reachable at http://host.containers.internal:8080"), "{msg}");
    assert!(msg.contains("not a ban") && msg.contains("not unreachable"), "{msg}");
    assert!(msg.contains("authentication is required"), "{msg}");
    assert!(msg.contains("host.containers.internal"), "{msg}");

    // 403 Host-header rejection gets the server-domains fix.
    let err = attempt(CountingQbit::http(
        403,
        "Invalid Host header, access denied",
    ))
    .unwrap_err();
    assert!(matches!(err, ApiError::QbitForbidden { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("Host header was rejected"), "{msg}");
    assert!(msg.contains("server domains"), "{msg}");

    // No response at all = the only unreachable case.
    let err = attempt(CountingQbit::unreachable()).unwrap_err();
    assert!(matches!(err, ApiError::Unreachable { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("unreachable at http://host.containers.internal:8080"), "{msg}");
    assert!(!msg.contains("banned") && !msg.contains("Fails."), "{msg}");

    // Unexpected 200 body (proxy/login page) is not wrong-creds.
    let err = attempt(CountingQbit::http(200, "<html>login</html>")).unwrap_err();
    assert!(matches!(err, ApiError::Malformed { .. }), "{err:?}");

    // Pure classifier agrees, incl. whitespace-tolerant bodies.
    assert_eq!(classify_qbit_login_response(200, b"Ok.\n"), QbitLoginOutcome::Ok);
    assert_eq!(
        classify_qbit_login_response(200, b"Fails."),
        QbitLoginOutcome::WrongCredentials
    );
    assert_eq!(
        classify_qbit_login_response(403, b"Your IP address has been banned"),
        QbitLoginOutcome::Banned
    );
    assert_eq!(
        classify_qbit_login_response(403, b"Forbidden"),
        QbitLoginOutcome::Forbidden
    );
    // 5.2+: 401 at login = wrong credentials (was 200 Fails.).
    assert_eq!(
        classify_qbit_login_response(401, b"Unauthorized"),
        QbitLoginOutcome::WrongCredentials
    );
    // 5.2+: 204 empty body = success (was 200 Ok.).
    assert_eq!(classify_qbit_login_response(204, b""), QbitLoginOutcome::Ok);
    assert_eq!(
        classify_qbit_login_response(500, b"boom"),
        QbitLoginOutcome::Unexpected { status: 500 }
    );
    assert!(qbit_body_is_ban(b"Your IP address has been banned"));
    assert!(!qbit_body_is_ban(b"Forbidden"));
}

#[test]
fn qbit_login_errors_never_leak_password() {
    const CANARY: &str = "canary-qbit-password-08aa";
    // Even a body echoing the password back (bare or labelled) is
    // scrubbed from Display and Debug.
    for (status, body) in [
        (403, format!("Forbidden: {CANARY}")),
        (403, format!("password={CANARY}")),
        (200, format!("<html>{CANARY}</html>")),
        (500, format!("error {CANARY}")),
    ] {
        let fake = CountingQbit::http(status, &body);
        let client = QbitClient::new(fake.clone(), "http://host.containers.internal:8080");
        let err = client.verify_login("pedi", &Secret::new(CANARY)).unwrap_err();
        assert_eq!(*fake.calls.lock().unwrap(), 1);
        assert!(!err.to_string().contains(CANARY), "{err}");
        assert!(!format!("{err:?}").contains(CANARY), "{err:?}");
    }
    // version() splits 403 the same way.
    let banned = QbitClient::new(
        CountingQbit::http(403, "Your IP address has been banned"),
        "http://host.containers.internal:8080",
    );
    assert!(matches!(banned.version("SID=abc").unwrap_err(), ApiError::Banned));
    let forbidden = QbitClient::new(
        CountingQbit::http(403, "Forbidden"),
        "http://host.containers.internal:8080",
    );
    let err = forbidden.version("SID=abc").unwrap_err();
    assert!(matches!(err, ApiError::QbitForbidden { .. }), "{err:?}");
    assert!(err.to_string().contains("reachable"), "{err}");
}

#[test]
fn qbit_probe_from_http_splits_ban_from_forbidden() {
    assert_eq!(qbit_probe_from_http(200, b"v5.0.3"), QbitProbe::Qbit("v5.0.3".into()));
    assert_eq!(
        qbit_probe_from_http(403, b"Your IP address has been banned after too many failed authentication attempts."),
        QbitProbe::Banned
    );
    assert_eq!(qbit_probe_from_http(403, b"Forbidden"), QbitProbe::Forbidden);
    assert_eq!(qbit_probe_from_http(401, b"Unauthorized"), QbitProbe::Forbidden);
    assert!(matches!(qbit_probe_from_http(200, b"<html>login</html>"), QbitProbe::Other(_)));
    assert!(matches!(qbit_probe_from_http(500, b"boom"), QbitProbe::Other(_)));
}

#[test]
fn resolve_host_mode_aware() {
    assert_eq!(resolve_qbit_host("host.containers.internal", true), "127.0.0.1");
    assert_eq!(resolve_qbit_host("127.0.0.1", false), "host.containers.internal");
    // Private IP is only a candidate, not proof (fresh-eyes P1: it
    // may be a NAS): verbatim here; the evidence-gated caller that
    // proved the stale-LAN-IP case passes gateway/loopback itself.
    assert_eq!(resolve_qbit_host("192.168.1.50", true), "192.168.1.50");
    assert_eq!(resolve_qbit_host("192.168.1.50", false), "192.168.1.50");
    // Proven-only check for other services is unchanged, and a
    // hostname / public IP qBit is another machine, as entered.
    assert!(is_this_machine("localhost") && !is_this_machine("192.168.1.50"));
    assert!(is_qbit_this_machine_candidate("192.168.1.50"));
    assert_eq!(resolve_qbit_host("nas.local", false), "nas.local");
    assert_eq!(resolve_qbit_host("203.0.113.9", false), "203.0.113.9");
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
    // A different private address is a candidate only (stale DHCP
    // address or another machine): verbatim without probe evidence.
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
    // Even without own-IP knowledge the private-IP client is
    // adopted when its port matches the desired qBit port (8080):
    // corroborating evidence, not the address alone.
    match plan_download_client(ArrKind::Sonarr, &d, &[existing]) {
        Action::UpdateClient { payload, adopted, .. } => {
            assert!(adopted);
            let m = payload.as_object().unwrap();
            assert_eq!(field_value(m, "host").unwrap(), "host.containers.internal");
        }
        other => panic!("{other:?}"),
    }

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
            // User filter term preserved, local bypass merged in.
            let filter = payload["proxyBypassFilter"].as_str().unwrap();
            assert!(filter.contains("example.com"), "{filter}");
            for needle in ["host", "containers", "192", "168", "localhost", "127"] {
                assert!(filter.contains(needle), "{filter} missing {needle}");
            }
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
    // Bridge name + bypass on, but filter does not cover local
    // hosts yet: one update merges it, then re-planning is noop.
    let healed = match plan_host_proxy_fix(&bridge_name, false) {
        HostProxyPlan::Update { payload, .. } => payload.as_object().unwrap().clone(),
        other => panic!("{other:?}"),
    };
    assert!(matches!(
        plan_host_proxy_fix(&healed, false),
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
    // Bypass bool on but no bypass filter covering local hosts:
    // still one healing update, then noop (idempotent).
    match plan_host_proxy_fix(&correct, false) {
        HostProxyPlan::Update { payload, .. } => {
            correct = payload.as_object().unwrap().clone();
            assert_eq!(correct["proxyHostname"], "proxy.example.com");
        }
        other => panic!("{other:?}"),
    }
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
    // Exact user fixture: proxy on 127.0.0.1:7897, no_proxy covers
    // localhost/127.0.0.1 but NOT the LAN range — the combination
    // that hijacked LAN-IP requests in proxy-respecting clients.
    assert!(!proxy_bypasses_host("localhost,127.0.0.1", "192.168.100.46"));
    assert!(proxy_bypasses_host("localhost,127.0.0.1", "127.0.0.1"));
    assert!(proxy_bypasses_host("192.168.*", "192.168.100.46"));
    assert!(proxy_bypasses_host("192.168.0.0/16", "192.168.100.46"));
    let vars = [
        "http_proxy", "https_proxy", "all_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "no_proxy", "NO_PROXY",
    ];
    let saved: Vec<(&str, Option<String>)> =
        vars.iter().map(|v| (*v, std::env::var(v).ok())).collect();
    for var in vars {
        if var.eq_ignore_ascii_case("no_proxy") {
            std::env::set_var(var, "localhost,127.0.0.1");
        } else {
            std::env::set_var(var, "http://127.0.0.1:7897");
        }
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

// ---- Lidarr root folder: Name + default profile ids are required ----

#[test]
fn lidarr_root_folder_payload_builder() {
    // Name from basename (trailing slash tolerated), first valid id of
    // each profile kind wins (id 0 / missing id skipped).
    let payload = lidarr_root_folder_payload(
        "/data/Music/",
        &[obj(json!({"id": 0, "name": "Broken"})), obj(json!({"id": 2, "name": "Standard"}))],
        &[obj(json!({"name": "NoId"})), obj(json!({"id": 3, "name": "Any"}))],
        &[],
    )
    .unwrap();
    assert_eq!(
        payload,
        json!({
            "name": "Music",
            "path": "/data/Music/",
            "defaultMetadataProfileId": 2,
            "defaultQualityProfileId": 3,
            "defaultTags": [],
        })
    );
    // No profile of a kind: typed error naming the fix, no guessed id.
    let err = lidarr_root_folder_payload("/data/music", &[], &[obj(json!({"id": 1}))], &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("no metadata profile"), "{err}");
    let err = lidarr_root_folder_payload("/data/music", &[obj(json!({"id": 1}))], &[], &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("no quality profile"), "{err}");
    // Name collision with an existing root (different path): -2,
    // then -3, case-insensitively.
    let meta = [obj(json!({"id": 2}))];
    let qual = [obj(json!({"id": 3}))];
    let payload = lidarr_root_folder_payload(
        "/data/Music", &meta, &qual, &["Music".to_string()],
    ).unwrap();
    assert_eq!(payload["name"], "Music-2");
    let payload = lidarr_root_folder_payload(
        "/data/Music", &meta, &qual,
        &["music".to_string(), "Music-2".to_string()],
    ).unwrap();
    assert_eq!(payload["name"], "Music-3");
}

#[test]
fn lidarr_create_root_folder_fetches_profiles_then_posts() {
    let fake = Fake::new(vec![
        (200, "[]"), // GET rootfolder: none yet
        (200, r#"[{"id":2,"name":"Standard"}]"#), // GET metadataprofile
        (200, r#"[{"id":3,"name":"Any"}]"#), // GET qualityprofile
        (201, "{}"), // POST rootfolder
    ]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8686", Secret::new("k"), ArrKind::Lidarr);
    c.create_root_folder("/data/Music").unwrap();
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            ("GET".into(), "http://127.0.0.1:8686/api/v1/rootfolder".into()),
            ("GET".into(), "http://127.0.0.1:8686/api/v1/metadataprofile".into()),
            ("GET".into(), "http://127.0.0.1:8686/api/v1/qualityprofile".into()),
            ("POST".into(), "http://127.0.0.1:8686/api/v1/rootfolder".into()),
        ]
    );
    let bodies = fake.bodies.lock().unwrap().clone();
    let posted: Value = serde_json::from_slice(bodies[3].as_deref().unwrap()).unwrap();
    assert_eq!(posted["name"], "Music");
    assert_eq!(posted["path"], "/data/Music");
    assert_eq!(posted["defaultMetadataProfileId"], 2);
    assert_eq!(posted["defaultQualityProfileId"], 3);
}

#[test]
fn lidarr_create_root_folder_idempotent_if_exists() {
    // Existing root (trailing-slash variant): success, no profile
    // fetch, no POST.
    let fake = Fake::new(vec![(200, r#"[{"id":1,"name":"music","path":"/data/music/"}]"#)]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8686", Secret::new("k"), ArrKind::Lidarr);
    c.create_root_folder("/data/music").unwrap();
    assert_eq!(fake.seen.lock().unwrap().len(), 1);
}

#[test]
fn lidarr_create_root_folder_no_profiles_no_post() {
    let fake = Fake::new(vec![
        (200, "[]"),
        (200, "[]"), // no metadata profiles
        (200, r#"[{"id":1,"name":"Any"}]"#),
    ]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8686", Secret::new("k"), ArrKind::Lidarr);
    let err = c.create_root_folder("/data/music").unwrap_err().to_string();
    assert!(err.contains("no metadata profile"), "{err}");
    assert!(
        fake.seen.lock().unwrap().iter().all(|(m, _)| m == "GET"),
        "must not POST an invalid payload"
    );
}

#[test]
fn sonarr_radarr_root_folder_payload_unchanged() {
    for (kind, port) in [(ArrKind::Sonarr, 8989), (ArrKind::Radarr, 7878)] {
        let fake = Fake::new(vec![(201, "{}")]);
        let c = ArrClient::new(
            fake.clone(),
            &format!("http://127.0.0.1:{port}"),
            Secret::new("k"),
            kind,
        );
        c.create_root_folder("/data/Series").unwrap();
        let seen = fake.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "{kind:?}: bare POST only, no profile fetch");
        assert_eq!(seen[0].0, "POST");
        let bodies = fake.bodies.lock().unwrap().clone();
        let posted: Value = serde_json::from_slice(bodies[0].as_deref().unwrap()).unwrap();
        assert_eq!(posted, json!({"path": "/data/Series"}), "{kind:?}");
    }
}

// ---- 0.2.2: stale LAN IP (DHCP renumber) + proxy hijack healing ----

#[test]
fn stale_lan_ip_qbit_healed_to_loopback_and_bridge() {
    // Exact fixture: stored http://192.168.100.46:8080, host now
    // 192.168.100.50, qBit up on loopback (ss *:8080, 127 = 200,
    // stored LAN address times out).
    let own: Vec<std::net::IpAddr> = vec!["192.168.100.50".parse().unwrap()];
    assert!(!is_this_machine_with_own_ips("192.168.100.46", &own));
    assert!(is_qbit_this_machine_candidate_with_own_ips("192.168.100.46", &own));
    // Pure helpers do NOT decide this case (fresh-eyes P1): a
    // private IP alone is verbatim, so another machine's
    // credentials can never be redirected to loopback. Reconcile's
    // evidence gate (entered probe fails + loopback answers, see
    // reconcile tests) is what earns gateway/loopback treatment
    // for this fixture.
    assert_eq!(
        resolve_qbit_host_with_own_ips("192.168.100.46", false, &own),
        "192.168.100.46"
    );
    assert_eq!(resolve_qbit_host("192.168.100.46", true), "192.168.100.46");
    assert_eq!(
        qbit_verify_base("192.168.100.46", 8080, false, ""),
        "http://192.168.100.46:8080"
    );
    assert_eq!(heal_qbit_base("http://192.168.100.46:8080"), "http://192.168.100.46:8080");
    assert_eq!(heal_qbit_base("http://192.168.100.46:8080/qbit"), "http://192.168.100.46:8080/qbit");
    // Proven alias still normalizes to loopback.
    assert_eq!(heal_qbit_base("http://localhost:8080"), "http://127.0.0.1:8080");
    assert_eq!(qbit_verify_base("localhost", 8080, false, ""), "http://127.0.0.1:8080");
    assert_eq!(
        healed_external_qbit_url("http://192.168.100.46:8080", true).as_deref(),
        Some("http://127.0.0.1:8080")
    );
    // No loopback proof -> no config rewrite; already-loopback and
    // hostname/https URLs are never rewritten.
    assert_eq!(healed_external_qbit_url("http://192.168.100.46:8080", false), None);
    assert_eq!(healed_external_qbit_url("http://127.0.0.1:8080", true), None);
    assert_eq!(healed_external_qbit_url("https://192.168.100.46:8443", true), None);
    assert_eq!(heal_qbit_base("https://192.168.100.46:8443"), "https://192.168.100.46:8443");
    assert_eq!(heal_qbit_base("http://nas.local:8080"), "http://nas.local:8080");

    // QbitClient uses the base verbatim (caller decided from
    // evidence): a private-IP base is never silently redirected
    // to loopback with another machine's credentials.
    struct Recording(Mutex<Vec<String>>);
    impl Transport for Recording {
        fn request(&self, _: &'static str, _: &str, url: &str, _: &[(&str, &str)],
                   _: Option<&[u8]>, _: Duration) -> ApiResult<Response> {
            self.0.lock().unwrap().push(url.to_string());
            Ok(Response {
                status: 200,
                headers: vec![("Set-Cookie".into(), "SID=abc; path=/".into())],
                body: b"Ok.".to_vec(),
            })
        }
    }
    let fake = Arc::new(Recording(Mutex::new(Vec::new())));
    let client = QbitClient::new(fake.clone(), "http://192.168.100.46:8080");
    assert_eq!(client.base(), "http://192.168.100.46:8080");
    assert_eq!(client.verify_login("pedi", &Secret::new("x")).unwrap(), "SID=abc");
    assert_eq!(
        fake.0.lock().unwrap().as_slice(),
        ["http://192.168.100.46:8080/api/v2/auth/login"]
    );
}

#[test]
fn qbit_diagnosis_distinguishes_stale_proxy_down_ban_bind() {
    let own_now: Vec<std::net::IpAddr> = vec!["192.168.100.50".parse().unwrap()];
    let up = QbitProbe::Qbit("v5.0.0".into());
    // Stale .46 (not ours any more), loopback up, entered timeout,
    // proxy env set + no_proxy not covering LAN: stale-healed wins
    // (the address itself is wrong, proxy or not).
    let d = diagnose_qbit(
        "192.168.100.46", 8080, &own_now, &up,
        Some(&QbitProbe::Timeout), true, false,
    );
    assert!(matches!(d, QbitDiagnosis::StaleLanIpHealed { .. }), "{d:?}");
    assert!(d.message().contains("192.168.100.46:8080"), "{}", d.message());
    assert!(d.message().contains("http://127.0.0.1:8080"), "{}", d.message());
    // Still-ours LAN IP timing out under the same proxy env:
    // proxy hijack, named as such.
    let d = diagnose_qbit(
        "192.168.100.50", 8080, &own_now, &up,
        Some(&QbitProbe::Timeout), true, false,
    );
    assert!(matches!(d, QbitDiagnosis::ProxyHijack { .. }), "{d:?}");
    assert!(d.message().contains("no_proxy"), "{}", d.message());
    assert!(d.message().contains("even bypassing"), "{}", d.message());
    assert!(d.message().contains("may also hijack curl"), "{}", d.message());
    // Entered also answers: healthy, not stale-healed.
    let d = diagnose_qbit(
        "192.168.100.46", 8080, &own_now, &up,
        Some(&up), true, false,
    );
    assert!(matches!(d, QbitDiagnosis::Healthy { .. }), "{d:?}");
    // Down: loopback refused. Ban: 403. Bind: entered answers,
    // loopback refused. Healthy: loopback entered host.
    let d = diagnose_qbit(
        "192.168.100.46", 8080, &own_now, &QbitProbe::Refused,
        Some(&QbitProbe::Timeout), true, false,
    );
    assert!(matches!(d, QbitDiagnosis::Down { port: 8080 }), "{d:?}");
    assert!(d.message().contains("connection refused"), "{}", d.message());
    // 403 split by body: ban body = Banned (restart, don't retry),
    // other 403 = Forbidden (reachable, auth/Host header) — never
    // merged, never "not reachable".
    let d = diagnose_qbit("127.0.0.1", 8080, &own_now, &QbitProbe::Banned, None, false, true);
    assert!(matches!(d, QbitDiagnosis::Banned), "{d:?}");
    assert!(d.message().contains("restart qBittorrent"), "{}", d.message());
    assert!(d.message().contains("do not retry"), "{}", d.message());
    let d = diagnose_qbit("127.0.0.1", 8080, &own_now, &QbitProbe::Forbidden, None, false, true);
    assert!(matches!(d, QbitDiagnosis::Forbidden { .. }), "{d:?}");
    assert!(d.message().contains("reachable at 127.0.0.1:8080"), "{}", d.message());
    assert!(d.message().contains("not a ban"), "{}", d.message());
    assert!(!d.message().contains("not reachable on"), "{}", d.message());
    // Loopback refused but entered answers 403: reachable there.
    let d = diagnose_qbit(
        "192.168.100.50", 8080, &own_now, &QbitProbe::Refused,
        Some(&QbitProbe::Forbidden), false, true,
    );
    assert!(matches!(d, QbitDiagnosis::Forbidden { .. }), "{d:?}");
    assert!(d.message().contains("192.168.100.50:8080"), "{}", d.message());
    let d = diagnose_qbit(
        "192.168.100.50", 8080, &own_now, &QbitProbe::Refused,
        Some(&up), false, true,
    );
    assert!(matches!(d, QbitDiagnosis::BindOrFirewall { .. }), "{d:?}");
    assert!(d.message().contains("bound"), "{}", d.message());
    assert!(matches!(
        diagnose_qbit("127.0.0.1", 8080, &own_now, &up, None, false, true),
        QbitDiagnosis::Healthy { .. }
    ));
}

#[test]
fn host_proxy_private_ip_preserved_and_bypass_list_merged() {
    // Fresh-eyes P2: a private-IP proxy host may be a deliberate
    // LAN proxy on another machine — preserved verbatim (only
    // loopback aliases heal to the gateway). Bypass merge stays.
    let actual = obj(json!({
        "id": 1, "proxyEnabled": true, "proxyType": "http",
        "proxyHostname": "192.168.100.46", "proxyPort": 7897,
        "proxyUsername": "u", "proxyPassword": "proxy-pass-xyz",
        "proxyBypassLocalAddresses": false,
        "proxyIgnoredAddresses": "example.com"
    }));
    match plan_host_proxy_fix(&actual, false) {
        HostProxyPlan::Update { payload, description } => {
            assert_eq!(payload["proxyHostname"], "192.168.100.46");
            assert_eq!(payload["proxyPort"], 7897);
            assert_eq!(payload["proxyBypassLocalAddresses"], true);
            let filter = payload["proxyBypassFilter"].as_str().unwrap();
            assert!(filter.contains("containers"), "{filter}");
            let ignored = payload["proxyIgnoredAddresses"].as_str().unwrap();
            for host in PROXY_BYPASS_HOSTS {
                assert!(ignored.contains(host), "{ignored} missing {host}");
            }
            assert!(ignored.contains("example.com"), "{ignored}");
            assert!(!description.contains("192.168.100.46 ->"), "{description}");
            assert!(!description.contains("proxy-pass-xyz"), "{description}");
            // Idempotent: healed config re-plans to noop.
            let healed = payload.as_object().unwrap().clone();
            assert!(matches!(
                plan_host_proxy_fix(&healed, false),
                HostProxyPlan::Noop { .. }
            ));
        }
        other => panic!("{other:?}"),
    }
    // Host-net: private-IP proxy host likewise preserved.
    match plan_host_proxy_fix(&actual, true) {
        HostProxyPlan::Update { payload, .. } => {
            assert_eq!(payload["proxyHostname"], "192.168.100.46");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn adoption_private_ip_needs_port_or_remote_path_evidence() {
    let mut d = desired(true);
    d.host = "host.containers.internal".into();
    let client = |host: &str, port: u64| obj(json!({
        "id": 7, "name": "Foreign qBit", "enable": true,
        "implementation": "QBittorrent",
        "fields": [
            {"name": "host", "value": host},
            {"name": "port", "value": port},
            {"name": "useSsl", "value": false},
            {"name": "urlBase", "value": ""},
            {"name": "tvCategory", "value": "tv"}
        ]
    }));
    // Foreign NAS qBittorrent, different port: never hijacked.
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &d, &[client("192.168.1.99", 9999)]),
        Action::CreateClient { .. }
    ));
    // Same port: stale-LAN-IP spelling, adopted.
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &d, &[client("192.168.1.99", 8080)]),
        Action::UpdateClient { adopted: true, .. }
    ));
    // Mapping: private host + different remotePath = foreign, create.
    let mapping = DesiredMapping {
        host: "host.containers.internal".into(),
        remote_path: "/data/downloads".into(),
        local_path: "/data/downloads".into(),
        this_machine: true,
    };
    let foreign = obj(json!({
        "id": 8, "host": "192.168.1.99",
        "remotePath": "/nas/downloads", "localPath": "/nas/downloads"
    }));
    assert!(matches!(
        plan_remote_path_mapping(&mapping, &[foreign]),
        Action::CreateMapping { .. }
    ));
    // Same remotePath: adopted and host corrected.
    let stale = obj(json!({
        "id": 8, "host": "192.168.1.99",
        "remotePath": "/data/downloads/", "localPath": "/old"
    }));
    match plan_remote_path_mapping(&mapping, &[stale]) {
        Action::UpdateMapping { payload, .. } => {
            assert_eq!(payload["host"], "host.containers.internal");
            assert_eq!(payload["localPath"], "/data/downloads");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn proxy_bypass_filter_is_comma_wildcard_list_and_heals_old_regex() {
    // Servarr's proxyBypassFilter is "Ignored Addresses": a
    // comma-separated wildcard list, NOT a regex. The old anchored
    // regex matched no host in Servarr, so Sonarr/Radarr (persisted
    // proxy) sent their save-time qBittorrent test through the
    // proxy and failed "Unable to connect", while Lidarr (no
    // proxy) updated host.containers.internal:8080 fine.
    assert!(!PROXY_BYPASS_FILTER.contains('\\'), "{PROXY_BYPASS_FILTER}");
    assert!(!PROXY_BYPASS_FILTER.contains('^'), "{PROXY_BYPASS_FILTER}");
    let entries: Vec<&str> = PROXY_BYPASS_FILTER.split(',').collect();
    for needle in [
        "host.containers.internal", "host.docker.internal", "192.168.*",
        "10.*", "localhost", "127.0.0.1", "::1", "sonarr", "radarr",
        "lidarr", "prowlarr", "qbittorrent", "bazarr", "jellyfin",
        "seerr", "flaresolverr",
    ] {
        assert!(entries.contains(&needle), "missing entry {needle}");
    }

    // Exact user fixture shape: Sonarr/Radarr proxy already
    // "corrected" by an earlier nyams (gateway host, bypass-local
    // on, old regex in proxyBypassFilter). That must NOT plan to
    // noop — it heals to the wildcard list, preserving the proxy
    // host/port/credentials, then re-plans to noop.
    const OLD_REGEX: &str = r"^(host\.containers\.internal|192\.168\..*|10\..*|172\.(1[6-9]|2[0-9]|3[01])\..*|localhost|127\.0\.0\.1|::1|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\..*|sonarr|radarr|lidarr|prowlarr|qbittorrent|bazarr|jellyfin|seerr|flaresolverr)$";
    for shape in [
        OLD_REGEX.to_string(),
        format!("(example.com)|({OLD_REGEX})"),
        format!("({OLD_REGEX})"),
    ] {
        let actual = obj(json!({
            "id": 1, "proxyEnabled": true, "proxyType": "http",
            "proxyHostname": "host.containers.internal", "proxyPort": 7897,
            "proxyUsername": "u", "proxyPassword": "proxy-pass-xyz",
            "proxyBypassLocalAddresses": true,
            "proxyBypassFilter": shape
        }));
        match plan_host_proxy_fix(&actual, false) {
            HostProxyPlan::Update { payload, description } => {
                assert_eq!(payload["proxyHostname"], "host.containers.internal");
                assert_eq!(payload["proxyPort"], 7897);
                assert_eq!(payload["proxyPassword"], "proxy-pass-xyz");
                let filter = payload["proxyBypassFilter"].as_str().unwrap();
                assert!(!filter.contains('\\') && !filter.contains('^'), "{filter}");
                let got: Vec<&str> = filter.split(',').collect();
                for needle in [
                    "host.containers.internal", "192.168.*", "10.*",
                    "172.16.*", "172.31.*", "100.64.*", "100.127.*",
                    "localhost", "127.0.0.1", "::1", "sonarr", "qbittorrent",
                ] {
                    assert!(got.contains(&needle), "{filter} missing {needle}");
                }
                // Ranges are enumerated, not over-broad wildcards
                // that would bypass public 172.32+/100.128+ hosts.
                assert!(!got.contains(&"172.*") && !got.contains(&"172.32.*"), "{filter}");
                assert!(!got.contains(&"100.*") && !got.contains(&"100.128.*"), "{filter}");
                assert!(description.contains("regex"), "{description}");
                assert!(!description.contains("proxy-pass-xyz"), "{description}");
                let healed = payload.as_object().unwrap().clone();
                assert!(
                    matches!(plan_host_proxy_fix(&healed, false), HostProxyPlan::Noop { .. }),
                    "healed config must re-plan to noop"
                );
            }
            other => panic!("old regex must heal, got {other:?}"),
        }
    }
    // User terms merged with the old regex survive the heal.
    let merged_old = obj(json!({
        "id": 1, "proxyEnabled": true, "proxyType": "http",
        "proxyHostname": "host.containers.internal", "proxyPort": 7897,
        "proxyBypassLocalAddresses": true,
        "proxyBypassFilter": format!("(example.com,*.local)|({OLD_REGEX})")
    }));
    match plan_host_proxy_fix(&merged_old, false) {
        HostProxyPlan::Update { payload, .. } => {
            let filter = payload["proxyBypassFilter"].as_str().unwrap();
            let got: Vec<&str> = filter.split(',').collect();
            assert!(got.contains(&"example.com"), "{filter}");
            assert!(got.contains(&"*.local"), "{filter}");
            assert!(got.contains(&"host.containers.internal"), "{filter}");
        }
        other => panic!("{other:?}"),
    }

    // A loose substring list does NOT count as covering: planning
    // merges the required entries in, preserving user entries.
    let loose = obj(json!({
        "id": 1, "proxyEnabled": true, "proxyType": "http",
        "proxyHostname": "proxy.example.com", "proxyPort": 3128,
        "proxyBypassLocalAddresses": true,
        "proxyBypassFilter": "notlocalhost.evil,192.168.evil,host.containers.internal.evil"
    }));
    match plan_host_proxy_fix(&loose, false) {
        HostProxyPlan::Update { payload, .. } => {
            let filter = payload["proxyBypassFilter"].as_str().unwrap();
            let got: Vec<&str> = filter.split(',').collect();
            assert!(got.contains(&"host.containers.internal"), "{filter}");
            assert!(got.contains(&"notlocalhost.evil"), "user entries kept: {filter}");
            let healed = payload.as_object().unwrap().clone();
            assert!(matches!(plan_host_proxy_fix(&healed, false), HostProxyPlan::Noop { .. }));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn lidarr_root_name_collision_via_create() {
    // Existing root "Music" at another path: POST name is Music-2.
    let fake = Fake::new(vec![
        (200, r#"[{"id":1,"name":"Music","path":"/data/old-music"}]"#),
        (200, r#"[{"id":2,"name":"Standard"}]"#),
        (200, r#"[{"id":3,"name":"Any"}]"#),
        (201, "{}"),
    ]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8686", Secret::new("k"), ArrKind::Lidarr);
    c.create_root_folder("/data/Music").unwrap();
    let bodies = fake.bodies.lock().unwrap().clone();
    let posted: Value = serde_json::from_slice(bodies[3].as_deref().unwrap()).unwrap();
    assert_eq!(posted["name"], "Music-2");
    assert_eq!(posted["path"], "/data/Music");
}

// ---- 0.2.4: qBittorrent 5.2+ login, masked/no-op PUT, redaction ----

#[test]
fn qbit_login_204_empty_body_is_success_fixture() {
    // Exact new-qBittorrent fixture: POST /api/v2/auth/login ->
    // 204 No Content, empty body, QBT_SID_<port> cookie. The old
    // code called this malformed ("expected Ok./Fails.").
    struct NewQbit {
        status: u16,
        body: &'static str,
        cookies: Vec<String>,
        calls: Mutex<usize>,
    }
    impl Transport for NewQbit {
        fn request(&self, _: &'static str, _: &str, _: &str, _: &[(&str, &str)],
                   _: Option<&[u8]>, _: Duration) -> ApiResult<Response> {
            *self.calls.lock().unwrap() += 1;
            Ok(Response {
                status: self.status,
                headers: self
                    .cookies
                    .iter()
                    .map(|c| ("Set-Cookie".to_string(), c.clone()))
                    .collect(),
                body: self.body.as_bytes().to_vec(),
            })
        }
    }
    let attempt = |status: u16, body: &'static str, cookies: Vec<String>| {
        let fake = Arc::new(NewQbit { status, body, cookies, calls: Mutex::new(0) });
        let client = QbitClient::new(fake.clone(), "http://127.0.0.1:8080");
        let result = client.verify_login("pedi", &Secret::new("canary-pass-204"));
        assert_eq!(*fake.calls.lock().unwrap(), 1, "exactly one login attempt");
        result
    };

    // 204 + QBT_SID_8080: success, session pair replayed verbatim.
    assert_eq!(
        attempt(204, "", vec!["QBT_SID_8080=abc123; HttpOnly; path=/".into()]).unwrap(),
        "QBT_SID_8080=abc123"
    );
    // 204 + no cookie (auth bypass / whitelisted subnet): still a
    // proven login, empty pair — not malformed.
    assert_eq!(attempt(204, "", vec![]).unwrap(), "");
    // Session cookie preferred over a decoy cookie riding along.
    assert_eq!(
        attempt(204, "", vec![
            "other=decoy; path=/".into(),
            "QBT_SID_8080=real; HttpOnly".into(),
        ])
        .unwrap(),
        "QBT_SID_8080=real"
    );
    // Legacy contract still works both ways.
    assert_eq!(
        attempt(200, "Ok.", vec!["SID=legacy; path=/".into()]).unwrap(),
        "SID=legacy"
    );
    let err = attempt(200, "Fails.", vec![]).unwrap_err();
    assert!(matches!(err, ApiError::LoginFailed), "{err:?}");
    // New contract wrong credentials: 401, same typed error, and
    // the message names both contracts without leaking the password.
    let err = attempt(401, "Unauthorized", vec![]).unwrap_err();
    assert!(matches!(err, ApiError::LoginFailed), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("401") && msg.contains("Fails."), "{msg}");
    assert!(msg.contains("not an IP ban") && msg.contains("not unreachable"), "{msg}");
    assert!(!msg.contains("canary-pass-204"), "{msg}");
    // 403 ban body vs 403 other stay split on the new contract too.
    let err = attempt(
        403,
        "Your IP address has been banned after too many failed authentication attempts.",
        vec![],
    )
    .unwrap_err();
    assert!(matches!(err, ApiError::Banned), "{err:?}");
    let err = attempt(403, "Forbidden", vec![]).unwrap_err();
    assert!(matches!(err, ApiError::QbitForbidden { .. }), "{err:?}");
    // Classifier table, cumulative.
    assert_eq!(classify_qbit_login_response(204, b""), QbitLoginOutcome::Ok);
    assert_eq!(classify_qbit_login_response(200, b"Ok."), QbitLoginOutcome::Ok);
    assert_eq!(
        classify_qbit_login_response(200, b"Fails."),
        QbitLoginOutcome::WrongCredentials
    );
    assert_eq!(
        classify_qbit_login_response(401, b""),
        QbitLoginOutcome::WrongCredentials
    );
    assert_eq!(
        classify_qbit_login_response(403, b"Your IP address has been banned"),
        QbitLoginOutcome::Banned
    );
    assert_eq!(
        classify_qbit_login_response(403, b"Forbidden"),
        QbitLoginOutcome::Forbidden
    );
}

#[test]
fn qbit_verify_gate_only_proven_may_put_credentials() {
    // Generic verify errors must not write unproven credentials
    // to Arr (the 204-malformed path did exactly that).
    assert_eq!(qbit_verify_gate(&Ok("SID=x".to_string())), QbitVerifyGate::Proven);
    assert_eq!(qbit_verify_gate(&Ok(String::new())), QbitVerifyGate::Proven);
    assert_eq!(
        qbit_verify_gate(&Err(ApiError::LoginFailed)),
        QbitVerifyGate::Rejected
    );
    assert_eq!(qbit_verify_gate(&Err(ApiError::Banned)), QbitVerifyGate::Banned);
    for err in [
        ApiError::Unreachable {
            service: "qBittorrent",
            url: "http://127.0.0.1:8080".into(),
            source: "Connection refused".into(),
        },
        ApiError::QbitForbidden {
            url: "http://127.0.0.1:8080".into(),
            status: 403,
            body: "Forbidden".into(),
        },
        ApiError::Malformed {
            service: "qBittorrent",
            what: "login",
            detail: "unexpected body".into(),
        },
        ApiError::Http { service: "qBittorrent", status: 500, body: "boom".into() },
        ApiError::Redirect { service: "qBittorrent", status: 302 },
    ] {
        assert_eq!(qbit_verify_gate(&Err(err)), QbitVerifyGate::Unproven);
    }
}

#[test]
fn planner_masked_managed_password_is_noop_not_put_every_start() {
    // Servarr GET masks the stored password as ********. Literal
    // comparison "drifted" every start -> PUT every start ->
    // Servarr save-time test every start. Masked + everything
    // else correct (incl. representation variants) is a noop for
    // Sonarr, Radarr, and Lidarr alike.
    for (kind, cat_field, category) in [
        (ArrKind::Sonarr, "tvCategory", "tv"),
        (ArrKind::Radarr, "movieCategory", "movies"),
        (ArrKind::Lidarr, "musicCategory", "music"),
    ] {
        let mut d = desired(true);
        d.host = "host.containers.internal".into();
        d.category = category.into();
        let managed = obj(json!({
            "id": 3, "name": "qBittorrent (NYAMS)", "enable": true,
            "implementation": "QBittorrent",
            "fields": [
                {"name": "host", "value": "HOST.CONTAINERS.INTERNAL"},
                {"name": "port", "value": "8080"},
                {"name": "useSsl", "value": "false"},
                {"name": "urlBase", "value": "/"},
                {"name": cat_field, "value": category},
                {"name": "username", "value": "pedi"},
                {"name": "password", "value": "********"}
            ]
        }));
        assert!(
            matches!(
                plan_download_client(kind, &d, std::slice::from_ref(&managed)),
                Action::Noop { .. }
            ),
            "{kind:?}: masked managed client must noop"
        );
        // Real drift still updates, and the payload carries the
        // real desired password (never the mask).
        let mut drifted = managed.clone();
        drifted["fields"][0]["value"] = json!("192.168.100.46");
        match plan_download_client(kind, &d, &[drifted]) {
            Action::UpdateClient { payload, adopted, .. } => {
                assert!(!adopted);
                let m = payload.as_object().unwrap();
                assert_eq!(field_value(m, "host").unwrap(), "host.containers.internal");
                assert_eq!(field_value(m, "password").unwrap(), "hunter2#&\"");
            }
            other => panic!("{kind:?}: {other:?}"),
        }
        // Username drift is not hidden by the masked password.
        let mut user_drift = managed;
        user_drift["fields"][5]["value"] = json!("someone-else");
        assert!(matches!(
            plan_download_client(kind, &d, &[user_drift]),
            Action::UpdateClient { .. }
        ));
    }
    assert!(is_masked_secret("********"));
    assert!(!is_masked_secret("hunter2"));
    assert!(!is_masked_secret("**"));
    // Prowlarr application with masked apiKey likewise noops.
    let app = DesiredApplication {
        kind: ArrKind::Sonarr,
        app_url: "http://sonarr:8989".into(),
        prowlarr_url: "http://prowlarr:9696/".into(),
        api_key: Secret::new("real-key"),
    };
    let existing = obj(json!({
        "id": 2, "name": "Sonarr (NYAMS)", "implementation": "Sonarr",
        "syncLevel": "fullSync",
        "fields": [
            {"name": "prowlarrUrl", "value": "http://prowlarr:9696"},
            {"name": "baseUrl", "value": "http://sonarr:8989"},
            {"name": "apiKey", "value": "********"},
            {"name": "syncCategories", "value": ArrKind::Sonarr.sync_categories()}
        ]
    }));
    assert!(matches!(plan_application(&app, &[existing]), Action::Noop { .. }));
}

#[test]
fn planner_normalizes_host_urlbase_and_empty_category() {
    // Desired host in URL spelling / urlBase without slash / empty
    // category: the Servarr fields are bare host, /qbit, and the
    // kind default category, for every kind.
    for (kind, cat_field, category) in [
        (ArrKind::Sonarr, "tvCategory", "tv"),
        (ArrKind::Radarr, "movieCategory", "movies"),
        (ArrKind::Lidarr, "musicCategory", "music"),
    ] {
        let mut d = desired(true);
        d.host = "http://host.containers.internal:8080/".into();
        d.url_base = "qbit/".into();
        d.category = String::new();
        match plan_download_client(kind, &d, &[]) {
            Action::CreateClient { fields } => {
                let get = |n: &str| {
                    fields.iter().find(|(name, _)| name == n).map(|(_, v)| v.clone())
                };
                assert_eq!(get("host"), Some(json!("host.containers.internal")), "{kind:?}");
                assert_eq!(get("port"), Some(json!(8080)), "{kind:?}");
                assert_eq!(get("urlBase"), Some(json!("/qbit")), "{kind:?}");
                assert_eq!(get(cat_field), Some(json!(category)), "{kind:?}");
                assert_eq!(get("useSsl"), Some(json!(false)), "{kind:?}");
            }
            other => panic!("{kind:?}: {other:?}"),
        }
    }
    assert_eq!(normalize_qbit_host_field("host.containers.internal:8080"), "host.containers.internal");
    assert_eq!(normalize_qbit_host_field("https://user:pass@nas.local:8443/qbit"), "nas.local");
    assert_eq!(normalize_qbit_host_field("[::1]:8080"), "::1");
    assert_eq!(normalize_qbit_host_field("::1"), "::1");
    assert_eq!(normalize_qbit_host_field("127.0.0.1"), "127.0.0.1");
}

#[test]
fn errors_redact_url_userinfo_and_labelled_secrets() {
    const CANARY: &str = "canary-userinfo-pass-7f3";
    // Unreachable with a userinfo base + transport echo: Display
    // and Debug both scrubbed.
    let err = ApiError::Unreachable {
        service: "Sonarr",
        url: format!("https://pedi:{CANARY}@sonarr.example.com:8989"),
        source: format!("error sending request for url (https://pedi:{CANARY}@sonarr.example.com/)"),
    };
    for dump in [err.to_string(), format!("{err:?}")] {
        assert!(!dump.contains(CANARY), "{dump}");
        assert!(dump.contains("<redacted>@sonarr.example.com"), "{dump}");
    }
    // QbitForbidden likewise.
    let err = ApiError::QbitForbidden {
        url: format!("http://admin:{CANARY}@127.0.0.1:8080"),
        status: 403,
        body: format!("Forbidden for http://admin:{CANARY}@127.0.0.1:8080/"),
    };
    for dump in [err.to_string(), format!("{err:?}")] {
        assert!(!dump.contains(CANARY), "{dump}");
    }
    assert_eq!(
        redact_url_userinfo("http://host.containers.internal:8080/api"),
        "http://host.containers.internal:8080/api"
    );
    // Servarr errorMessage echoing a userinfo URL / bearer token /
    // quoted password with spaces: summarized without secrets.
    let body = format!(
        r#"[{{"propertyName":"Host","errorMessage":"Unable to connect to http://admin:{CANARY}@host.containers.internal:8080"}}]"#
    );
    let summary = summarize_error_body(body.as_bytes());
    assert!(summary.contains("Unable to connect"), "{summary}");
    assert!(!summary.contains(CANARY), "{summary}");
    let summary = summarize_error_body(
        format!(r#"{{"message":"Authorization: Bearer {CANARY}"}}"#).as_bytes(),
    );
    assert!(!summary.contains(CANARY), "{summary}");
    let summary = summarize_error_body(
        br#"{"message":"bad \"password\": \"correct horse battery\" end"}"#,
    );
    assert!(!summary.contains("correct horse"), "{summary}");
    let summary = summarize_error_body(
        format!("login failed SID={CANARY}; path=/").as_bytes(),
    );
    assert!(!summary.contains(CANARY), "{summary}");
    // Innocent prose is not mangled.
    assert_eq!(
        summarize_error_body(b"tokenCount considered fine"),
        "tokenCount considered fine"
    );
}

#[test]
fn download_client_test_and_force_save_endpoints() {
    // Servarr test-before-save is explicit, and forceSave is a
    // separate opt-in path (caller gates on proven login).
    let fake = Fake::new(vec![(200, "{}"), (200, "{}"), (201, r#"{"id":9}"#)]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    let payload = json!({"name": "qBittorrent (NYAMS)", "fields": []});
    c.test_download_client(&payload).unwrap();
    c.update_download_client_force_save(3, &payload).unwrap();
    let created = c.create_download_client_force_save(&payload).unwrap();
    assert_eq!(created["id"], 9);
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            ("POST".into(), "http://127.0.0.1:8989/api/v3/downloadclient/test".into()),
            ("PUT".into(), "http://127.0.0.1:8989/api/v3/downloadclient/3?forceSave=true".into()),
            ("POST".into(), "http://127.0.0.1:8989/api/v3/downloadclient?forceSave=true".into()),
        ]
    );
}

#[test]
fn wait_ready_retries_transient_5xx_but_not_4xx() {
    // Just-started Servarr/proxy answering 503/502 while booting:
    // readiness polls through it instead of skipping the app.
    let fake = Fake::new(vec![(503, "{}"), (502, "{}"), (200, r#"{"appName":"Sonarr"}"#)]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    let status = c.wait_ready(Duration::from_secs(10)).unwrap();
    assert_eq!(status["appName"], "Sonarr");
    assert_eq!(fake.seen.lock().unwrap().len(), 3);
    // A non-transient 4xx fails fast, exactly one request.
    let fake = Fake::new(vec![(400, "{}")]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    assert!(c.wait_ready(Duration::from_secs(10)).is_err());
    assert_eq!(fake.seen.lock().unwrap().len(), 1, "400 must not retry-loop");
    // Transient past the deadline: gives up with the 503, bounded.
    let fake = Fake::new(vec![(503, "{}"), (503, "{}"), (503, "{}")]);
    let c = ArrClient::new(fake.clone(), "http://127.0.0.1:8989", Secret::new("k"), ArrKind::Sonarr);
    let err = c.wait_ready(Duration::from_millis(10)).unwrap_err();
    assert!(matches!(err, ApiError::Http { status: 503, .. }), "{err}");
    assert!(fake.seen.lock().unwrap().len() <= 2);
}

#[test]
fn planner_adoption_ranking_and_ambiguity_guard() {
    let client = |id: u64, host: &str, port: u64, enable: bool| {
        obj(json!({
            "id": id, "name": format!("qBit {id}"), "enable": enable,
            "implementation": "QBittorrent",
            "fields": [
                {"name": "host", "value": host},
                {"name": "port", "value": port},
                {"name": "useSsl", "value": false},
                {"name": "urlBase", "value": ""},
                {"name": "tvCategory", "value": "tv"},
                {"name": "username", "value": "mine"},
                {"name": "password", "value": "mine-pass"}
            ]
        }))
    };
    let d = desired(true); // 127.0.0.1:8080
    // A wrong-port second instance listed FIRST must not be
    // hijacked ahead of the exact-match client listed second.
    match plan_download_client(
        ArrKind::Sonarr,
        &d,
        &[client(1, "127.0.0.1", 9999, true), client(2, "localhost", 8080, true)],
    ) {
        Action::UpdateClient { id, adopted, .. } => {
            assert_eq!(id, 2);
            assert!(adopted);
        }
        other => panic!("{other:?}"),
    }
    // Several clients, none an exact identity match: leave them
    // all alone and create the managed client.
    assert!(matches!(
        plan_download_client(
            ArrKind::Sonarr,
            &d,
            &[client(1, "127.0.0.1", 9999, true), client(2, "nas.local", 8080, true)],
        ),
        Action::CreateClient { .. }
    ));
    // The only client with a stale port is still adopted (legacy
    // correction), and an enabled exact match beats a disabled one.
    assert!(matches!(
        plan_download_client(ArrKind::Sonarr, &d, &[client(1, "127.0.0.1", 9999, true)]),
        Action::UpdateClient { id: 1, adopted: true, .. }
    ));
    match plan_download_client(
        ArrKind::Sonarr,
        &d,
        &[client(1, "127.0.0.1", 8080, false), client(2, "localhost", 8080, true)],
    ) {
        Action::UpdateClient { id, .. } => assert_eq!(id, 2),
        other => panic!("{other:?}"),
    }

    // Mappings: path evidence ranks, neither-path is guarded.
    let mapping = DesiredMapping {
        host: "host.containers.internal".into(),
        remote_path: "/data/torrents".into(),
        local_path: "/data/torrents".into(),
        this_machine: true,
    };
    let map = |id: u64, host: &str, remote: &str, local: &str| {
        obj(json!({"id": id, "host": host, "remotePath": remote, "localPath": local}))
    };
    // Neither-path mapping listed first, remote-match second (via
    // the qbittorrent service-DNS host passed as a this-machine
    // host): the remote-match wins.
    match plan_remote_path_mapping_with_hosts(
        &mapping,
        &[
            map(1, "127.0.0.1", "/other/downloads", "/other"),
            map(2, "qbittorrent", "/data/torrents", "/old"),
        ],
        &["qbittorrent".to_string()],
    ) {
        Action::UpdateMapping { id, payload } => {
            assert_eq!(id, 2);
            assert_eq!(payload["localPath"], "/data/torrents");
        }
        other => panic!("{other:?}"),
    }
    // Several mappings, none matching either path: create, never
    // hijack another client's mapping.
    assert!(matches!(
        plan_remote_path_mapping(
            &mapping,
            &[
                map(1, "127.0.0.1", "/other/downloads", "/other"),
                map(2, "nas.local", "/nas/downloads", "/nas"),
            ],
        ),
        Action::CreateMapping { .. }
    ));
    // The only mapping, stale host+paths: still adopted/corrected.
    assert!(matches!(
        plan_remote_path_mapping(
            &mapping,
            &[map(1, "127.0.0.1", "/old/downloads", "/external-downloads")],
        ),
        Action::UpdateMapping { id: 1, .. }
    ));
}

#[test]
fn qbit_categories_client_uses_session_cookie() {
    let fake = Fake::new(vec![
        (200, r#"{"tv":{"name":"tv","savePath":"/data/torrents/tv"},"movies":{"name":"movies","savePath":""}}"#),
        (200, ""),
        (200, ""),
    ]);
    let q = QbitClient::new(fake.clone(), "http://127.0.0.1:8081");
    let cats = q.categories("SID=abc").unwrap();
    assert_eq!(cats["tv"], "/data/torrents/tv");
    assert_eq!(cats["movies"], "");
    q.create_category("SID=abc", "music", "/data/torrents/music").unwrap();
    q.edit_category("SID=abc", "movies", "/data/torrents/movies").unwrap();
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            ("GET".into(), "http://127.0.0.1:8081/api/v2/torrents/categories".into()),
            ("POST".into(), "http://127.0.0.1:8081/api/v2/torrents/createCategory".into()),
            ("POST".into(), "http://127.0.0.1:8081/api/v2/torrents/editCategory".into()),
        ]
    );
    let bodies = fake.bodies.lock().unwrap().clone();
    assert_eq!(
        String::from_utf8_lossy(bodies[1].as_deref().unwrap()),
        "category=music&savePath=%2Fdata%2Ftorrents%2Fmusic"
    );
    // 403 without a ban body is QbitForbidden, never a login retry.
    let fake = Fake::new(vec![(403, "Forbidden")]);
    let q = QbitClient::new(fake, "http://127.0.0.1:8081");
    assert!(matches!(
        q.categories("SID=stale").unwrap_err(),
        ApiError::QbitForbidden { status: 403, .. }
    ));
}
