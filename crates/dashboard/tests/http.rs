use nyams_dashboard::sha256::sha256;
use nyams_dashboard::{Config, Dashboard};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn start(password: &str, max_conns: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cfg = Config::new(password);
    cfg.max_conns = max_conns;
    let dash = Dashboard::new(cfg);
    std::thread::spawn(move || { let _ = dash.serve_listener(listener); });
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

fn csrf_from(resp: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let i = resp.find(marker).expect("csrf field") + marker.len();
    resp[i..].split('"').next().unwrap().to_string()
}
fn login_csrf(port: u16) -> String {
    let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    csrf_from(&r)
}
fn login(port: u16, password: &str, extra_headers: &str) -> String {
    let body = format!("csrf={}&pass{}={}", login_csrf(port), "word", password);
    raw(port, &format!(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra_headers}\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\r\n{body}", body.len()))
}

fn login_with(port: u16, host: &str, extra_headers: &str) -> String {
    let body = format!("csrf={}&password=hunter2", login_csrf(port));
    raw(port, &format!(
        "POST /login HTTP/1.1\r\nHost: {host}\r\n{extra_headers}\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\r\n{body}", body.len()))
}

fn session_cookie(resp: &str) -> String {
    resp.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: nyams_session="))
        .and_then(|l| l.split('=').nth(1))
        .map(|v| v.split(';').next().unwrap().to_string())
        .expect("session cookie")
}

#[test]
fn login_session_logout_flow() {
    let port = start("hunter2", 32);
    let r = raw(port, &format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"));
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
    let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"));
    assert!(r.contains("name=\"password\"") && !r.contains("name=\"username\""), "{r}");
    assert!(r.contains("Content-Security-Policy:"));
    let r = login(port, "wrong", "");
    assert!(r.starts_with("HTTP/1.1 401") && r.contains("Wrong password"), "{r}");
    // Right password via localhost Origin while Host is 127.0.0.1:
    // loopback spellings canonicalize (the Python dead-end bug).
    let r = login(port, "hunter2", &format!("Origin: http://localhost:{port}\r\n"));
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
    assert!(r.contains("HttpOnly") && r.contains("SameSite=Strict"), "{r}");
    let sid = session_cookie(&r);
    assert!(sid.len() >= 40);
    let r = raw(port, &format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    assert!(r.starts_with("HTTP/1.1 200") && r.contains("\"services\""), "{r}");
    let r = raw(port, &format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session=forgedforgedforgedforgedforgedforged12\r\n\r\n"));
    assert!(r.starts_with("HTTP/1.1 401") && r.contains("application/json"), "{r}");
    let page = raw(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    let i = page.find("const CSRF = '").expect("csrf") + 14;
    let token = page[i..].split('\'').next().unwrap().to_string();
    let body = format!("csrf={token}");
    let r = raw(port, &format!("POST /logout HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
    let r = raw(port, &format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
}

#[test]
fn non_ascii_and_short_passwords() {
    let port = start("päss🔑", 32);
    let r = login(port, "p%C3%A4ss%F0%9F%94%91", "");
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
    let port = start("ab", 32); // short user-set password: accepted
    assert!(login(port, "ab", "").starts_with("HTTP/1.1 303"));
}

#[test]
fn rate_limit_burst_cannot_race() {
    let port = start("correct", 32);
    // 20 parallel wrong guesses: at most 5 may reach the check (401),
    // the rest must be 429 thanks to slot reservation.
    let handles: Vec<_> = (0..20).map(|_| std::thread::spawn(move || login(port, "wrong", ""))).collect();
    let resps: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let n401 = resps.iter().filter(|r| r.starts_with("HTTP/1.1 401")).count();
    let n429 = resps.iter().filter(|r| r.starts_with("HTTP/1.1 429")).count();
    assert_eq!(n401, 5, "{resps:?}");
    assert_eq!(n429, 15, "{resps:?}");
    assert!(login(port, "correct", "").starts_with("HTTP/1.1 429"));
}

#[test]
fn parser_rejects_smuggling_shapes() {
    let port = start("x", 32);
    let cases: Vec<(String, &str)> = vec![
        // Transfer-Encoding present (TE+CL smuggling)
        ("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n".to_string(), "400"),
        // Duplicate Content-Length
        ("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nabcd".to_string(), "400"),
        // POST without Content-Length
        ("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string(), "411"),
        // Oversize login body
        ("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999\r\n\r\n".to_string(), "413"),
        // Non-digit Content-Length
        ("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4x\r\n\r\nabcd".to_string(), "400"),
        // Bad version / method / absolute URI
        ("GET / HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n".into(), "505"),
        ("DELETE / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(), "405"),
        ("GET http://evil.example/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(), "400"),
        // Evil Host (DNS rebinding shape)
        ("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n".into(), "403"),
        // Cross-site Origin on POST
        (format!("POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nContent-Length: 11\r\n\r\npassword=x1"), "403"),
        // Expect: 100-continue unsupported
        ("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nabcd".into(), "417"),
    ];
    for (req, want) in cases {
        let r = raw(port, &req);
        assert!(r.starts_with(&format!("HTTP/1.1 {want}")), "want {want}, got: {r:.120} for {req:.80}");
    }
    let big = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {}\r\n\r\n", "a".repeat(20_000));
    assert!(raw(port, &big).starts_with("HTTP/1.1 431"));
    assert!(raw(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").contains("ok"));
}

#[test]
fn bounded_connections_503_not_thread_explosion() {
    let port = start("x", 4);
    // Hold 4 connections open with partial requests (slowloris shape).
    let mut held: Vec<TcpStream> = (0..4).map(|_| {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap(); // no terminator
        s
    }).collect();
    std::thread::sleep(Duration::from_millis(200));
    // 5th connection: immediate 503, not a 5th thread waiting.
    let r = raw(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    held.clear();
    std::thread::sleep(Duration::from_millis(300));
    let r = raw(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
}

#[test]
fn session_cap_evicts_oldest() {
    let port = start("pw", 32);
    let mut sids = Vec::new();
    for _ in 0..65 {
        sids.push(session_cookie(&login(port, "pw", "")));
    }
    let check = |sid: &str| raw(port, &format!(
        "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    assert!(check(&sids[0]).starts_with("HTTP/1.1 401"), "oldest evicted");
    assert!(check(&sids[64]).starts_with("HTTP/1.1 200"), "newest live");
}

#[test]
fn csrf_next_and_api_handler() {
    let port = start("hunter2", 32);
    let body = "password=hunter2";
    let r = raw(port, &format!("POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
    assert!(r.starts_with("HTTP/1.1 403") && r.contains("<html"), "{r}");
    let csrf = login_csrf(port);
    let body = format!("csrf={csrf}&next=%2Fconfigure&password=hunter2");
    let r = raw(port, &format!("POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
    assert!(r.contains("Location: /configure"), "{r}");
    let sid = session_cookie(&r);
    let body = format!("csrf={csrf}&next=https%3A%2F%2Fevil.example&password=hunter2");
    let r = raw(port, &format!("POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
    assert!(r.contains("Location: /\r\n"), "{r}");
    // API POST without session CSRF: 403; with it reaches handler.
    let r = raw(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    assert!(r.starts_with("HTTP/1.1 200") && r.contains("const CSRF = '"), "dashboard template");
    let i = r.find("const CSRF = '").unwrap() + 14;
    let token = r[i..].split('\'').next().unwrap().to_string();
    assert_eq!(token.len(), 64);
    let body = "{}";
    let r = raw(port, &format!("POST /api/services/sonarr/restart HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\nContent-Length: 2\r\n\r\n{body}"));
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    let body = format!("{{\"csrf\":\"{token}\"}}");
    let r = raw(port, &format!("POST /api/services/sonarr/restart HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
    assert!(r.starts_with("HTTP/1.1 404"), "handler reached: {r}");
    let r = raw(port, &format!("GET /configure HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    assert!(r.contains("Location: /login?next=/configure"), "{r}");
}

#[test]
fn login_csrf_token_is_not_a_password_verifier() {
    let port = start("hunter2", 32);
    let page1 = raw(port, &format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    let page2 = raw(port, &format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    let (tok1, tok2) = (csrf_from(&page1), csrf_from(&page2));
    assert_ne!(tok1, tok2, "login CSRF token must not be a stable value");
    let (nonce_part, mac) = tok1.split_once('.').expect("nonce.mac token");
    assert_eq!(nonce_part.len(), 32);
    assert!(nonce_part.bytes().all(|b| b.is_ascii_hexdigit()), "{tok1}");
    assert_eq!(mac.len(), 64);
    assert!(mac.bytes().all(|b| b.is_ascii_hexdigit()), "{tok1}");
    // Old scheme gave unauthenticated visitors an offline password
    // verifier; token/MAC must never equal that value.
    let marker = "script-src 'nonce-";
    let i = page1.find(marker).expect("csp nonce") + marker.len();
    let csp_nonce = page1[i..].split('\'').next().unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let old = hex(&sha256(
        format!("nyams-login-csrf\0{csp_nonce}\0{}", hex(&sha256(b"hunter2"))).as_bytes()));
    assert_ne!(tok1, old);
    assert_ne!(mac, old);
    for forged in [old, format!("{nonce_part}.{}", "0".repeat(64))] {
        let body = format!("csrf={forged}&password=hunter2");
        let r = raw(port, &format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()));
        assert!(r.starts_with("HTTP/1.1 403"), "forged csrf accepted: {r}");
    }
    let body = format!("csrf={tok1}&password=hunter2");
    let r = raw(port, &format!(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()));
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
}

#[test]
fn next_crlf_injection_is_rejected() {
    let port = start("hunter2", 32);
    let post_next = |next: &str| {
        let body = format!("csrf={}&next={next}&password=hunter2", login_csrf(port));
        raw(port, &format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()))
    };
    // Single-encoded CRLF (decodes to real CR/LF), double-encoded CRLF
    // (must not be decoded a second time into CR/LF), tab, DEL, and
    // encoded protocol-relative forms all fall back to / with no
    // injected header line.
    for next in [
        "%2Fx%0d%0aSet-Cookie%3A%20evil%3D1",
        "%2Fx%250d%250aSet-Cookie%3A%20evil%3D1",
        "%2Fx%09evil",
        "%2Fx%7fevil",
        "%2F%252fevil.example",
        "%2F%255cevil.example",
    ] {
        let r = post_next(next);
        assert!(r.starts_with("HTTP/1.1 303"), "{next}: {r}");
        assert!(r.contains("Location: /\r\n"), "{next}: {r}");
        assert!(!r.contains("evil"), "{next}: injected header in {r}");
    }
    let r = post_next("%2Fconfigure");
    assert!(r.contains("Location: /configure\r\n"), "{r}");
    let sid = session_cookie(&login(port, "hunter2", ""));
    for next in ["/x%250d%250aSet-Cookie:%20evil=1", "%2Fx%0d%0aSet-Cookie%3Aevil"] {
        let r = raw(port, &format!(
            "GET /login?next={next} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
        assert!(r.starts_with("HTTP/1.1 303"), "{next}: {r}");
        assert!(r.contains("Location: /\r\n"), "{next}: {r}");
        assert!(!r.contains("evil"), "{next}: injected header in {r}");
    }
}

#[test]
fn empty_and_changeme_passwords_are_rejected() {
    for pw in ["", "changeme", "ChangeMe", "CHANGEME"] {
        match Dashboard::try_new(Config::new(pw)) {
            Ok(_) => panic!("password {pw:?} must be rejected"),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{pw:?}: {e}"),
        }
    }
    assert!(Dashboard::try_new(Config::new("ab")).is_ok());
}

#[test]
#[should_panic(expected = "empty/'changeme'")]
fn new_panics_on_empty_password() {
    let _ = Dashboard::new(Config::new(""));
}

#[test]
#[should_panic(expected = "empty/'changeme'")]
fn new_panics_on_changeme_password() {
    let _ = Dashboard::new(Config::new("changeme"));
}

fn csp_nonce(resp: &str) -> String {
    let marker = "script-src 'nonce-";
    let i = resp.find(marker).expect("csp nonce") + marker.len();
    resp[i..].split('\'').next().unwrap().to_string()
}

#[test]
fn csp_nonce_is_per_response_and_matches_body() {
    let port = start("hunter2", 32);
    // Two unauthenticated login renders: different nonces, and each
    // body's script nonce is the one its own CSP header authorizes.
    let page1 = raw(port, &format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    let page2 = raw(port, &format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    let (n1, n2) = (csp_nonce(&page1), csp_nonce(&page2));
    assert_eq!(n1.len(), 32);
    assert_ne!(n1, n2, "login nonce reused across responses");
    assert!(page1.contains(&format!("<script nonce=\"{n1}\">")), "body/CSP nonce mismatch");
    assert!(!page1.contains("{{NONCE}}") && !page1.contains("{{CSRF}}"), "{page1:.200}");
    // The login nonce must not authorize the authenticated dashboard:
    // two dashboard renders also differ from each other and from login.
    let sid = session_cookie(&login(port, "hunter2", ""));
    let get_dash = || raw(port, &format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    let (dash1, dash2) = (get_dash(), get_dash());
    let (d1, d2) = (csp_nonce(&dash1), csp_nonce(&dash2));
    assert_ne!(d1, d2, "dashboard nonce reused across responses");
    assert_ne!(d1, n1, "login-page nonce reusable on the dashboard");
    assert_ne!(d1, n2, "login-page nonce reusable on the dashboard");
    assert!(dash1.contains(&format!("nonce=\"{d1}\"")), "dashboard body/CSP nonce mismatch");
    assert!(!dash1.contains("{{NONCE}}") && !dash1.contains("{{CSRF}}"), "raw placeholders shipped");
    // Inline theme script is nonced too (it was CSP-blocked before).
    assert!(dash1.contains(&format!("<script nonce=\"{d1}\">try{{var t=localStorage")),
        "theme script missing this response's nonce");
}

#[test]
fn configure_html_gets_nonce_and_csrf_substituted() {
    // Integrator returns the raw SPA file for /configure, exactly as
    // dashboard_api does; the server must substitute like `/`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cfg = Config::new("hunter2");
    cfg.api_handler = std::sync::Arc::new(|method, path, _| {
        if method == "GET" && path == "/configure" {
            (200, "text/html; charset=utf-8",
             "<script nonce=\"{{NONCE}}\">const CSRF = '{{CSRF}}';</script>".to_string())
        } else {
            (404, "application/json", "{\"error\":\"not found\"}".to_string())
        }
    });
    let dash = Dashboard::new(cfg);
    std::thread::spawn(move || { let _ = dash.serve_listener(listener); });

    let sid = session_cookie(&login(port, "hunter2", ""));
    let dash_page = raw(port, &format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    let i = dash_page.find("const CSRF = '").expect("csrf") + 14;
    let token = dash_page[i..].split('\'').next().unwrap().to_string();

    let r = raw(port, &format!(
        "GET /configure HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nyams_session={sid}\r\n\r\n"));
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(!r.contains("{{NONCE}}") && !r.contains("{{CSRF}}"), "raw placeholders: {r}");
    let nonce = csp_nonce(&r);
    assert!(r.contains(&format!("<script nonce=\"{nonce}\">")), "configure body/CSP mismatch: {r}");
    assert!(r.contains(&format!("const CSRF = '{token}';")), "configure CSRF != session CSRF: {r}");
    assert_ne!(nonce, csp_nonce(&dash_page), "configure reused the dashboard nonce");
}

#[test]
fn parse_errors_are_html_not_plain_text() {
    let port = start("x", 32);
    for (req, want) in [
        ("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999\r\n\r\n", "413"),
        ("DELETE / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "405"),
        ("GET / HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n", "505"),
    ] {
        let r = raw(port, req);
        assert!(r.starts_with(&format!("HTTP/1.1 {want}")), "{r:.120}");
        assert!(r.contains("Content-Type: text/html"), "parse error not HTML: {r:.200}");
        assert!(r.contains("<!doctype html>"), "parse error body not HTML: {r:.200}");
        assert!(!r.ends_with(&format!("\r\n\r\n{want}\n")), "bare status text body: {r:.200}");
    }
}

// Origin/host canonicalization matrix.

#[test]
fn origin_matrix_loopback_spellings_same_port() {
    let port = start("hunter2", 32);
    // Every canonical loopback spelling, as Host and as Origin, in
    // every combination at the same port: all the same site. Case
    // and a trailing root dot are spelling, not a different site.
    let hosts = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
        format!("LOCALHOST:{port}"),
        format!("LoCaLhOsT.:{port}"),
        format!("localhost.:{port}"),
        format!("127.0.0.1.:{port}"),
        format!("127.0.0.2:{port}"),
    ];
    let origins = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
        format!("http://LOCALHOST:{port}"),
        format!("http://LoCaLhOsT.:{port}"),
        format!("http://localhost.:{port}"),
        format!("http://127.0.0.1.:{port}"),
        format!("HTTP://LocalHost:{port}"),
    ];
    for host in &hosts {
        let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert!(r.starts_with("HTTP/1.1 200"), "Host {host}: {r:.160}");
        for origin in &origins {
            let r = login_with(port, host, &format!("Origin: {origin}\r\n"));
            assert!(r.starts_with("HTTP/1.1 303"),
                "Host {host} Origin {origin} must sign in: {r:.200}");
            assert!(r.contains("Set-Cookie: nyams_session="), "Host {host} Origin {origin}");
        }
    }
    // Same-port variants that are still the same site: https scheme,
    // one trailing slash, leading-zero port, default-port spellings
    // agreeing with each other.
    for (host, origin) in [
        (format!("127.0.0.1:{port}"), format!("https://localhost:{port}")),
        (format!("localhost:{port}"), format!("http://127.0.0.1:{port}/")),
        (format!("localhost:0{port}"), format!("http://127.0.0.1:{port}")),
        ("localhost".to_string(), "http://127.0.0.1".to_string()),
        ("localhost:80".to_string(), "http://[::1]".to_string()),
        ("localhost".to_string(), "https://127.0.0.1".to_string()),
        ("[::1]:443".to_string(), "https://localhost".to_string()),
    ] {
        let r = login_with(port, &host, &format!("Origin: {origin}\r\n"));
        assert!(r.starts_with("HTTP/1.1 303"), "Host {host} Origin {origin}: {r:.200}");
    }
}

#[test]
fn sec_fetch_site_does_not_veto_valid_origin() {
    let port = start("hunter2", 32);
    // Bug: Sec-Fetch-Site uses literal spelling (localhost vs
    // 127.0.0.1 reads cross-site); a valid same-port Origin is
    // decisive and must not be vetoed by it.
    for site in ["cross-site", "same-site", "same-origin", "none", "Cross-Site"] {
        for (host, origin) in [
            (format!("127.0.0.1:{port}"), format!("http://localhost:{port}")),
            (format!("localhost:{port}"), format!("http://127.0.0.1:{port}")),
            (format!("[::1]:{port}"), format!("http://LOCALHOST.:{port}")),
        ] {
            let extra = format!("Origin: {origin}\r\nSec-Fetch-Site: {site}\r\n");
            let r = login_with(port, &host, &extra);
            assert!(r.starts_with("HTTP/1.1 303"),
                "Sec-Fetch-Site {site} vetoed valid Origin {origin} (Host {host}): {r:.200}");
        }
    }
    // Without an Origin, Sec-Fetch-Site is the fallback signal:
    // same-origin/none/absent allow, same-site/cross-site reject.
    for (site, want) in [
        (Some("same-origin"), "303"),
        (Some("none"), "303"),
        (None, "303"),
        (Some("same-site"), "403"),
        (Some("cross-site"), "403"),
    ] {
        let extra = site.map(|s| format!("Sec-Fetch-Site: {s}\r\n")).unwrap_or_default();
        let r = login_with(port, &format!("127.0.0.1:{port}"), &extra);
        assert!(r.starts_with(&format!("HTTP/1.1 {want}")),
            "no Origin, Sec-Fetch-Site {site:?}: {r:.200}");
    }
    let extra = format!(
        "Origin: http://evil.example:{port}\r\nSec-Fetch-Site: same-origin\r\n");
    let r = login_with(port, &format!("127.0.0.1:{port}"), &extra);
    assert!(r.starts_with("HTTP/1.1 403"), "{r:.200}");
}

#[test]
fn origin_matrix_rejections_name_exact_url() {
    let port = start("hunter2", 32);
    let other = if port == 65535 { port - 1 } else { port + 1 };
    let url = format!("http://127.0.0.1:{port}/");
    let host = format!("127.0.0.1:{port}");
    // Different site in every costume — above all a loopback page on
    // a *different port* (another local service), which the old
    // port-blind check waved through.
    let origins = [
        format!("http://localhost:{other}"),
        format!("http://127.0.0.1:{other}"),
        format!("http://[::1]:{other}"),
        "http://localhost".to_string(),        // default 80 != Host port
        "https://localhost".to_string(),          // default 443 != Host port
        format!("http://evil.example:{port}"),
        format!("http://localhost.evil.example:{port}"),
        format!("http://sub.localhost:{port}"),
        format!("http://127.0.0.1.evil.example:{port}"),
        format!("http://192.168.1.5:{port}"),
        format!("http://[::2]:{port}"),
        format!("http://evil@127.0.0.1:{port}"),
        format!("http://127.0.0.1:{port}@evil.example"),
        format!("http://localhost..:{port}"),
        "http://localhost:0".to_string(),
        "http://localhost:99999".to_string(),
        "http://localhost:abc".to_string(),
        format!("http://localhost:{port}/path"),
        format!("http://localhost:{port}?x=1"),
        format!("ftp://localhost:{port}"),
        format!("//localhost:{port}"),
        "null".to_string(),
        "file://".to_string(),
    ];
    for origin in &origins {
        let r = login_with(port, &host, &format!("Origin: {origin}\r\n"));
        assert!(r.starts_with("HTTP/1.1 403"), "Origin {origin} must reject: {r:.200}");
        assert!(!r.contains("Set-Cookie: nyams_session="), "Origin {origin} set a cookie");
        assert!(r.contains(&format!("<a href=\"{url}\">{url}</a>")),
            "Origin {origin} rejection lacks exact URL {url}: {r:.300}");
    }
    let r = login_with(port, "localhost", &format!("Origin: http://localhost:{port}\r\n"));
    assert!(r.starts_with("HTTP/1.1 403"), "{r:.200}");
    // Duplicate Origin (either order) is rejected, never first-wins.
    for extra in [
        format!("Origin: http://localhost:{port}\r\nOrigin: http://evil.example\r\n"),
        format!("Origin: http://evil.example\r\nOrigin: http://localhost:{port}\r\n"),
    ] {
        let r = login_with(port, &host, &extra);
        assert!(r.starts_with("HTTP/1.1 403"), "duplicate Origin: {r:.200}");
    }
    let r = raw(port, &format!(
        "POST /api/state HTTP/1.1\r\nHost: {host}\r\nOrigin: http://evil.example\r\n\
         Content-Length: 2\r\n\r\n{{}}"));
    assert!(r.starts_with("HTTP/1.1 403") && r.contains("application/json"), "{r:.200}");
    assert!(r.contains(&format!("\"dashboard_url\":\"{url}\"")), "{r:.300}");
}

#[test]
fn host_matrix_rejections_name_exact_url() {
    let port = start("hunter2", 32);
    let url = format!("http://127.0.0.1:{port}/");
    for host in [
        "evil.example".to_string(),
        format!("localhost.evil.example:{port}"),
        format!("sub.localhost:{port}"),
        format!("127.0.0.1.evil.example:{port}"),
        format!("192.168.1.5:{port}"),
        format!("evil@127.0.0.1:{port}"),
        format!("localhost..:{port}"),
        "localhost:abc".to_string(),
        "localhost:0".to_string(),
        "localhost:99999".to_string(),
        format!("::1:{port}"),   // bare IPv6 is not a legal Host
        format!("[::1:{port}"),  // unclosed bracket
        format!("[::2]:{port}"),
    ] {
        let r = raw(port, &format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert!(r.starts_with("HTTP/1.1 403"), "Host {host} must reject: {r:.160}");
        assert!(r.contains(&format!("<a href=\"{url}\">{url}</a>")),
            "Host {host} rejection lacks exact URL {url}: {r:.300}");
        let r = raw(port, &format!("GET /api/state HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert!(r.starts_with("HTTP/1.1 403") && r.contains("application/json"), "Host {host}: {r:.160}");
        assert!(r.contains(&format!("\"dashboard_url\":\"{url}\"")), "Host {host}: {r:.300}");
    }
    // Duplicate Host is rejected even if both copies are loopback.
    let r = raw(port, &format!(
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: localhost:{port}\r\n\r\n"));
    assert!(r.starts_with("HTTP/1.1 403"), "duplicate Host: {r:.160}");
}

#[test]
fn extra_hosts_canonicalize_but_stay_exact() {
    // LAN opt-in names get the same case/trailing-dot
    // canonicalization, but stay exact: same name, same port, and
    // Sec-Fetch-Site cannot veto a valid extra-host Origin either.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let other = if port == 65535 { port - 1 } else { port + 1 };
    let mut cfg = Config::new("hunter2");
    cfg.extra_hosts = vec![format!("nas.local:{port}"), "plain.local".to_string()];
    let dash = Dashboard::new(cfg);
    std::thread::spawn(move || { let _ = dash.serve_listener(listener); });

    let extra = format!(
        "Origin: http://NAS.LOCAL.:{port}\r\nSec-Fetch-Site: cross-site\r\n");
    let r = login_with(port, &format!("nas.local:{port}"), &extra);
    assert!(r.starts_with("HTTP/1.1 303"), "extra host canonical: {r:.200}");
    let r = login_with(port, "plain.local", "Origin: http://PLAIN.local.\r\n");
    assert!(r.starts_with("HTTP/1.1 303"), "bare extra host: {r:.200}");
    let r = login_with(port, "plain.local:80", "Origin: http://plain.local\r\n");
    assert!(r.starts_with("HTTP/1.1 303"), "bare extra host :80: {r:.200}");

    for (host, origin) in [
        (format!("nas.local:{port}"), format!("http://other.local:{port}")),
        (format!("nas.local:{port}"), format!("http://nas.local:{other}")),
        (format!("nas.local:{port}"), format!("http://localhost:{port}")),
        (format!("other.local:{port}"), format!("http://other.local:{port}")),
        (format!("plain.local:{port}"), format!("http://plain.local:{port}")),
    ] {
        let r = login_with(port, &host, &format!("Origin: {origin}\r\n"));
        assert!(r.starts_with("HTTP/1.1 403"),
            "Host {host} Origin {origin} must reject: {r:.200}");
        assert!(!r.contains("Set-Cookie: nyams_session="), "Host {host} Origin {origin}");
    }
}

#[test]
fn firefox_exact_127_login_post() {
    // Regression: Firefox at exactly 127.0.0.1:8765/login must sign
    // in with its full same-origin form-POST header set.
    let port = start("hunter2", 32);
    let page = raw(port, &format!(
        "GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\r\n\
         Accept: text/html,application/xhtml+xml\r\n\
         Accept-Language: en-US,en;q=0.5\r\n\
         Connection: keep-alive\r\n\
         Upgrade-Insecure-Requests: 1\r\n\
         Sec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\n\
         Sec-Fetch-Site: none\r\nSec-Fetch-User: ?1\r\n\r\n"));
    assert!(page.starts_with("HTTP/1.1 200"), "{page:.200}");
    // same-origin (not no-referrer) so the POST below carries a
    // Referer the origin check can use as fallback evidence.
    assert!(page.contains("Referrer-Policy: same-origin"), "{page:.400}");
    let body = format!("csrf={}&password=hunter2", csrf_from(&page));
    let r = raw(port, &format!(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\r\n\
         Accept: text/html,application/xhtml+xml\r\n\
         Accept-Language: en-US,en;q=0.5\r\n\
         Accept-Encoding: gzip, deflate, br, zstd\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Origin: http://127.0.0.1:{port}\r\n\
         Connection: keep-alive\r\n\
         Referer: http://127.0.0.1:{port}/login\r\n\
         Upgrade-Insecure-Requests: 1\r\n\
         Sec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\n\
         Sec-Fetch-Site: same-origin\r\nSec-Fetch-User: ?1\r\n\
         Priority: u=0, i\r\n\r\n{body}", body.len()));
    assert!(r.starts_with("HTTP/1.1 303"), "Firefox exact-127 login: {r:.300}");
    assert!(r.contains("Set-Cookie: nyams_session="), "{r:.300}");
}

#[test]
fn origin_null_or_absent_falls_back_to_sec_fetch_and_referer() {
    let port = start("hunter2", 32);
    let other = if port == 65535 { port - 1 } else { port + 1 };
    let host = format!("127.0.0.1:{port}");
    let referer = format!("Referer: http://127.0.0.1:{port}/login\r\n");
    // Firefox privacy shapes (Origin: null / absent + Sec-Fetch/
    // Referer evidence) at 127.0.0.1:<port> must sign in.
    for extra in [
        format!("Origin: null\r\nSec-Fetch-Site: same-origin\r\n{referer}"),
        "Origin: null\r\nSec-Fetch-Site: same-origin\r\n".to_string(),
        format!("Origin: null\r\n{referer}"),
        format!("Origin: null\r\nReferer: http://localhost:{port}/login\r\n"),
        format!("Sec-Fetch-Site: same-origin\r\n{referer}"),
        referer.clone(),
        format!("Sec-Fetch-Site: cross-site\r\n{referer}"),
        format!("Origin: null\r\nSec-Fetch-Site: cross-site\r\n{referer}"),
    ] {
        let r = login_with(port, &host, &extra);
        assert!(r.starts_with("HTTP/1.1 303"),
            "fallback headers {extra:?} must sign in: {r:.200}");
    }
    // No positive evidence, or evidence pointing elsewhere: reject,
    // with the exact URL. A cross-site sandboxed form (Origin:
    // null, Sec-Fetch-Site: cross-site, foreign/suppressed
    // Referer) is exactly the first rows.
    for extra in [
        "Origin: null\r\n".to_string(),
        "Origin: null\r\nSec-Fetch-Site: cross-site\r\n".to_string(),
        "Origin: null\r\nSec-Fetch-Site: cross-site\r\n\
                 Referer: http://evil.example/login\r\n".to_string(),
        format!("Origin: null\r\nReferer: http://127.0.0.1:{other}/login\r\n"),
        "Sec-Fetch-Site: cross-site\r\nReferer: http://evil.example/\r\n".to_string(),
        "Referer: http://evil.example/\r\n".to_string(),
        format!("Origin: http://evil.example:{port}\r\n{referer}"),
    ] {
        let r = login_with(port, &host, &extra);
        assert!(r.starts_with("HTTP/1.1 403"),
            "headers {extra:?} must reject: {r:.200}");
        assert!(!r.contains("Set-Cookie: nyams_session="), "{extra:?}");
        assert!(r.contains(&format!("<a href=\"http://127.0.0.1:{port}/\">")),
            "headers {extra:?} rejection lacks exact URL: {r:.300}");
    }
}

#[test]
fn state_fresh_flag_forwarded_only_for_fresh_1_and_only_when_authed() {
    // Only `?fresh=1` forwards fresh=true (cache-buster/fresh=0/bare
    // poll are false); unauthenticated probes never reach builder.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cfg = Config::new("hunter2");
    cfg.state_json = Arc::new(move |fresh| {
        recorded.lock().unwrap().push(fresh);
        "{\"services\":[]}".to_string()
    });
    let dash = Dashboard::new(cfg);
    std::thread::spawn(move || { let _ = dash.serve_listener(listener); });

    let get = |target: &str, cookie: &str| raw(port, &format!(
        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{cookie}\r\n"));

    let r = get("/api/state?fresh=1&_=123", "");
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    assert!(seen.lock().unwrap().is_empty(), "unauthed probe reached builder");

    let sid = session_cookie(&login(port, "hunter2", ""));
    let cookie = format!("Cookie: nyams_session={sid}\r\n");
    for target in [
        "/api/state",
        "/api/state?fresh=1&_=123",
        "/api/state?fresh=0&_=123",
        "/api/state?_=123",
        "/api/state?fresh=true",
    ] {
        let r = get(target, &cookie);
        assert!(r.starts_with("HTTP/1.1 200"), "{target}: {r}");
        assert!(r.contains("Cache-Control: no-store"), "{target}: {r}");
    }
    assert_eq!(*seen.lock().unwrap(), vec![false, true, false, false, false]);
}

#[test]
fn wildcard_lan_private_host_login_post() {
    // Audit P0: allow_private_host loaded login via private IP but
    // every POST died origin-host-mismatch (private IP never in
    // extra_hosts; integrator puts 0.0.0.0 there).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let other = if port == 65535 { port - 1 } else { port + 1 };
    let mut cfg = Config::new("hunter2");
    cfg.allow_private_host = true;
    cfg.extra_hosts = vec![format!("0.0.0.0:{port}"), "0.0.0.0".to_string()];
    let dash = Dashboard::new(cfg);
    std::thread::spawn(move || { let _ = dash.serve_listener(listener); });

    let page = raw(port, &format!(
        "GET /login HTTP/1.1\r\nHost: 192.168.1.5:{port}\r\n\r\n"));
    assert!(page.starts_with("HTTP/1.1 200"), "{page:.200}");
    for (host, origin) in [
        (format!("192.168.1.5:{port}"), format!("http://192.168.1.5:{port}")),
        (format!("[::ffff:192.168.1.5]:{port}"), format!("http://192.168.1.5:{port}")),
        (format!("192.168.1.5:{port}"), format!("http://[::ffff:192.168.1.5]:{port}")),
        (format!("10.0.0.9:{port}"), format!("http://10.0.0.9:{port}")),
    ] {
        let r = login_with(port, &host, &format!("Origin: {origin}\r\n"));
        assert!(r.starts_with("HTTP/1.1 303"), "Host {host} Origin {origin}: {r:.200}");
        assert!(r.contains("Set-Cookie: nyams_session="), "Host {host}: {r:.200}");
    }
    let r = login_with(port, &format!("192.168.1.5:{port}"),
        &format!("Referer: http://192.168.1.5:{port}/login\r\nSec-Fetch-Site: same-origin\r\n"));
    assert!(r.starts_with("HTTP/1.1 303"), "referer fallback: {r:.200}");

    // Cross-site private origins, wrong port, and public IPs stay
    // rejected even with allow_private_host on.
    for (host, origin) in [
        (format!("192.168.1.5:{port}"), format!("http://192.168.1.6:{port}")),
        (format!("192.168.1.5:{port}"), format!("http://192.168.1.5:{other}")),
        (format!("192.168.1.5:{port}"), format!("http://evil.example:{port}")),
        (format!("8.8.8.8:{port}"), format!("http://8.8.8.8:{port}")),
        (format!("192.168.1.5:{other}"), format!("http://192.168.1.5:{other}")),
    ] {
        let r = login_with(port, &host, &format!("Origin: {origin}\r\n"));
        assert!(r.starts_with("HTTP/1.1 403"),
            "Host {host} Origin {origin} must reject: {r:.200}");
        assert!(!r.contains("Set-Cookie: nyams_session="), "Host {host} Origin {origin}");
    }
}
