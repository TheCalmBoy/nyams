#![allow(clippy::type_complexity)]
//! nyams dashboard HTTP server: std-only, bounded thread-per-connection.
//!
//! Hand-rolled: surface is tiny/fixed (login, dashboard, one polled JSON
//! endpoint, a few POSTs); no TLS/websockets/multipart/streaming/static tree.
//! tiny_http spawns unbounded threads (LAN-bind DoS) and supports
//! chunked/pipelining we *reject*. A strict parser beats wrapping a permissive one.
//!
//! Hardening invariants (tests in tests/http.rs):
//! - Bounded concurrency (`max_conns`); excess gets immediate 503 + close.
//! - One request per connection, `Connection: close`: no smuggling/pipelining.
//! - Strict parser: request line <=2KB, <=64 headers, header block <=16KB,
//!   5s header / 10s body *total* deadlines (trickling does not extend),
//!   Content-Length required on POST + capped per route, any
//!   Transfer-Encoding or duplicate Content-Length -> 400, HTTP/1.0|1.1 only.
//! - Password-only login. SHA-256 both sides, constant-time compare
//!   (non-ASCII safe, length-hiding). Empty/`changeme` refused by this crate.
//! - Login CSRF token is a MAC over a fresh nonce keyed by a per-process
//!   secret, never password-derived: login page is not an offline verifier.
//!   `next` decoded exactly once, controls/space/backslash rejected.
//! - Login rate limit 5/5min/IP, slot reserved under lock before the check
//!   (parallel burst cannot race past); map capped, expired pruned.
//! - Sessions: 32B from /dev/urandom, only SHA-256(sid) stored, bound to a
//!   credential fingerprint; `password_source` rotation hot-swaps and clears
//!   all sessions (~1s, no restart). Absolute TTL (default 24h), cap 64.
//!   Cookie: HttpOnly, SameSite=Strict, Path=/.
//! - Host allowlist + Origin check canonicalize loopback spellings (case,
//!   trailing dot) only at the same effective port as Host. Valid Origin is
//!   decisive; Sec-Fetch-Site only when Origin absent. `Origin: null`/absent
//!   falls back to Sec-Fetch-Site same-origin or same-site Referer.
//!   Rejections name the exact URL and log one throttled diagnostic line
//!   (never body/password/cookie/CSRF). See host.rs.
//! - Browser-route/parse errors are HTML; JSON errors only under /api/.
//! - CSP nonce fresh per response, body rendered with the same nonce.
//!   Handler HTML (`/configure`) gets {{NONCE}}/{{CSRF}} substituted here.

pub mod sha256;

mod host;
use host::{
    dashboard_url, dashboard_url_for_request, header_values, host_check, log_rejection,
    origin_check, parse_authority, Authority,
};
#[cfg(test)]
use host::{header_diag, private_host_allowed, rejection_log_line};

use sha256::{ct_eq, sha256};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, };

pub const DEFAULT_PORT: u16 = 8765;
pub const SESSION_COOKIE: &str = "nyams_session";
/// Version handshake on `GET /healthz`: distinguishes a still-running
/// pre-upgrade dashboard from a current one, so `nyams start` restarts
/// the stale service instead of reporting "already running" forever.
pub const VERSION_HEADER: &str = "X-Nyams-Version";
/// Bind handshake on `GET /healthz`: a dashboard still on loopback after
/// a LAN bind was saved answers via loopback and looks current;
/// bind mismatch must restart.
pub const BIND_HEADER: &str = "X-Nyams-Bind";

const MAX_REQUEST_LINE: usize = 2048;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BLOCK: usize = 16 * 1024;
const MAX_LOGIN_BODY: usize = 4 * 1024;
const MAX_BODY: usize = 128 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const RATE_MAX_FAILURES: usize = 5;
const RATE_WINDOW: Duration = Duration::from_secs(300);
const RATE_MAX_IPS: usize = 1024;
const MAX_SESSIONS: usize = 64;
const THREAD_STACK: usize = 256 * 1024;

#[derive(Clone)]
pub struct Config {
    /// Plaintext password (from .env); only its digest is kept.
    pub password: String,
    pub max_conns: usize,
    pub session_ttl: Duration,
    pub extra_hosts: Vec<String>,
    /// Wildcard LAN bind: allow private/CGNAT/link-local/ULA Host IPs at the
    /// bound port. Named hosts still rejected (DNS rebinding); Origin must match.
    pub allow_private_host: bool,
    /// JSON body for GET /api/state. Arg is the fresh-probe flag (`?fresh=1`
    /// exactly; cache-busters are normal polls). Coalescing fresh probes is
    /// the builder's job; forwarded only after auth.
    pub state_json: Arc<dyn Fn(bool) -> String + Send + Sync>,
    /// Hook for /api/* (except state) and GET /configure: (method, path+query,
    /// body) -> (status, content_type, body). Auth + CSRF already enforced.
    pub api_handler: Arc<dyn Fn(&str, &str, &[u8]) -> (u16, &'static str, String) + Send + Sync>,
    /// Live password source (e.g. re-read .env), polled throttled, never on
    /// /healthz. Changed valid password hot-swaps + revokes sessions;
    /// `None`/invalid keeps the current credential.
    pub password_source: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
}

impl Config {
    pub fn new(password: impl Into<String>) -> Self {
        Config {
            password: password.into(),
            max_conns: 32,
            session_ttl: Duration::from_secs(24 * 3600),
            extra_hosts: Vec::new(),
            allow_private_host: false,
            state_json: Arc::new(|_| "{\"services\":[]}".to_string()),
            api_handler: Arc::new(|_, _, _| (404, "application/json", "{\"error\":\"not found\"}".to_string())),
            password_source: None,
        }
    }
}

struct Session {
    expires: Instant,
    fingerprint: [u8; 32],
    seq: u64,
}

/// Live credential behind a lock so rotation swaps digest+fingerprint
/// atomically; old-fingerprint sessions then fail (cleared eagerly too).
struct Credential {
    password_digest: [u8; 32],
    fingerprint: [u8; 32],
}

fn credential_for(password: &str) -> Credential {
    Credential {
        password_digest: sha256(password.as_bytes()),
        fingerprint: sha256(format!("nyams-session-credential\0{password}").as_bytes()),
    }
}

struct Inner {
    credential: RwLock<Credential>,
    credential_checked: Mutex<Option<Instant>>,
    /// Per-process secret keying login CSRF tokens, unrelated to the password:
    /// a password-derived token handed unauthenticated visitors an offline verifier.
    login_csrf_secret: [u8; 32],
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    session_seq: Mutex<u64>,
    failures: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    /// Rejection-diagnostic throttle: a LAN peer must not flood the journal
    /// by POSTing with a bad Origin in a loop.
    reject_log: Mutex<RejectLog>,
    cfg: Config,
    /// `cfg.extra_hosts` parsed once; invalid entries never match.
    extra_hosts: Vec<Authority>,
    bind_addr: Mutex<Option<SocketAddr>>,
    active: AtomicUsize,
}

#[derive(Default)]
struct RejectLog {
    last: Option<Instant>,
    suppressed: u64,
}

impl RejectLog {
    /// `Some(suppressed)` when a line may log now (<=1 per 5s), else count quietly.
    fn due(&mut self, now: Instant) -> Option<u64> {
        match self.last {
            Some(t) if now.duration_since(t) < Duration::from_secs(5) => {
                self.suppressed += 1;
                None
            }
            _ => {
                let suppressed = self.suppressed;
                self.suppressed = 0;
                self.last = Some(now);
                Some(suppressed)
            }
        }
    }
}

pub struct Dashboard {
    inner: Arc<Inner>,
}

/// This crate itself refuses empty/placeholder passwords, so safety does
/// not depend on integrators. Short user passwords still accepted
/// (doctor warns; login must not fail on length).
fn validate_password(password: &str) -> io::Result<()> {
    if password.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "dashboard admin password is empty; set a real NYAMS_ADMIN_PASSWORD before serving"));
    }
    if password.eq_ignore_ascii_case("changeme") {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "dashboard admin password is the placeholder 'changeme'; set a real NYAMS_ADMIN_PASSWORD before serving"));
    }
    Ok(())
}

impl Dashboard {
    /// Construct, refusing empty/`changeme` with a surfaceable error. Prefer over `new`.
    pub fn try_new(mut cfg: Config) -> io::Result<Self> {
        validate_password(&cfg.password)?;
        if cfg.max_conns == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                "dashboard max_conns is 0; every connection would be refused"));
        }
        if cfg.session_ttl.is_zero() || cfg.session_ttl > Duration::from_secs(10 * 365 * 24 * 3600) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                "dashboard session_ttl must be between 1s and 10 years"));
        }
        let credential = credential_for(&cfg.password);
        // Drop plaintext from stored config: memory dump/Debug must not leak it.
        cfg.password.clear();
        cfg.password.shrink_to_fit();
        let extra_hosts = cfg.extra_hosts.iter()
            .filter_map(|e| parse_authority(e)).collect();
        let mut login_csrf_secret = [0u8; 32];
        login_csrf_secret.copy_from_slice(&random_bytes(32));
        Ok(Dashboard {
            inner: Arc::new(Inner {
                credential: RwLock::new(credential),
                credential_checked: Mutex::new(None),
                login_csrf_secret,
                sessions: Mutex::new(HashMap::new()),
                session_seq: Mutex::new(0),
                failures: Mutex::new(HashMap::new()),
                reject_log: Mutex::new(RejectLog::default()),
                cfg,
                extra_hosts,
                bind_addr: Mutex::new(None),
                active: AtomicUsize::new(0),
            }),
        })
    }

    /// Construct, panicking on empty/`changeme`: fail closed and loud.
    /// Use `try_new` if the error can be reported.
    pub fn new(cfg: Config) -> Self {
        Self::try_new(cfg).expect("refusing to serve dashboard with empty/'changeme' admin password")
    }

    /// Rotate now: new digest+fingerprint, all sessions revoked. False
    /// (keeping current) for empty/`changeme`/unchanged.
    pub fn rotate_password(&self, new_password: &str) -> bool {
        apply_password(&self.inner, new_password)
    }

    pub fn active_conns(&self) -> usize {
        self.inner.active.load(Ordering::SeqCst)
    }

    /// Bind and serve forever. Busy port is an error, never a randomized port.
    pub fn serve(&self, addr: &str) -> io::Result<()> {
        let listener = TcpListener::bind(addr).map_err(|e| {
            io::Error::new(e.kind(), format!(
                "dashboard cannot bind {addr}: {e}. Is another nyams dashboard \
                 already running? Set NYAMS_DASHBOARD_PORT / --port to use a different port."))
        })?;
        self.serve_listener(listener)
    }

    pub fn serve_listener(&self, listener: TcpListener) -> io::Result<()> {
        if let Ok(addr) = listener.local_addr() {
            *self.inner.bind_addr.lock().unwrap() = Some(addr);
        }
        let mut accept_errors: u32 = 0;
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => {
                    accept_errors = 0;
                    s
                }
                Err(e) => {
                    // EMFILE/ENFILE persists until a handler closes its socket; instant retry
                    // busy-spins and starves those handlers. Back off exponentially; EINTR at once.
                    if e.kind() != io::ErrorKind::Interrupted {
                        accept_errors = accept_errors.saturating_add(1);
                        std::thread::sleep(accept_backoff(accept_errors));
                    }
                    continue;
                }
            };
            // Claim a slot *before* spawning; fetch_add-then-check with rollback
            // keeps the cap exact under racing accepts.
            let prev = self.inner.active.fetch_add(1, Ordering::SeqCst);
            if prev >= self.inner.cfg.max_conns {
                self.inner.active.fetch_sub(1, Ordering::SeqCst);
                let mut s = stream;
                let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                let _ = s.write_all(RESPONSE_503);
                continue; // drop closes
            }
            let inner = Arc::clone(&self.inner);
            let spawned = std::thread::Builder::new()
                .stack_size(THREAD_STACK)
                .spawn(move || {
                    struct Guard(Arc<Inner>);
                    impl Drop for Guard {
                        fn drop(&mut self) { self.0.active.fetch_sub(1, Ordering::SeqCst); }
                    }
                    let _guard = Guard(Arc::clone(&inner));
                    handle(&inner, stream);
                });
            if spawned.is_err() {
                self.inner.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

const RESPONSE_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n\
    Content-Length: 19\r\nConnection: close\r\nRetry-After: 1\r\n\r\nserver busy, retry\n";


struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>, // lowercased names
    body: Vec<u8>,
    peer: SocketAddr,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

enum ParseError {
    Status(u16),
    Silent,
}

/// Time to `deadline`; sub-ms remainders count as expired — a socket
/// timeout truncating to zero `timeval` means "wait forever" on Unix.
fn remaining(deadline: Instant, now: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|d| *d >= Duration::from_millis(1))
}

/// Arm read timeout to *total* time left, re-armed per read: trickling
/// bytes still hits the same absolute deadline.
fn arm_deadline(stream: &TcpStream, deadline: Instant) -> Result<(), ParseError> {
    match remaining(deadline, Instant::now()) {
        Some(left) => {
            let _ = stream.set_read_timeout(Some(left));
            Ok(())
        }
        None => Err(ParseError::Silent), // deadline passed: just close
    }
}

/// Accept-error backoff: 10ms doubling to 1s. Pure for unit tests.
fn accept_backoff(consecutive_errors: u32) -> Duration {
    let shift = consecutive_errors.saturating_sub(1).min(7);
    Duration::from_millis((10u64 << shift).min(1_000))
}

fn read_until(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    needle: &[u8],
    cap: usize,
    deadline: Instant,
) -> Result<usize, ParseError> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find(buf, needle) {
            return Ok(pos + needle.len());
        }
        if buf.len() > cap {
            return Err(ParseError::Status(431));
        }
        arm_deadline(stream, deadline)?;
        match stream.read(&mut tmp) {
            Ok(0) => return Err(ParseError::Silent),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(ParseError::Silent), // timeout or reset
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_request(stream: &mut TcpStream, peer: SocketAddr) -> Result<Request, ParseError> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);

    // Absolute deadlines, not per-read timeouts (headers from connect,
    // body from headers completing).
    let header_deadline = Instant::now() + HEADER_TIMEOUT;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let head_end = read_until(stream, &mut buf, b"\r\n\r\n", MAX_HEADER_BLOCK, header_deadline)?;
    if head_end > MAX_HEADER_BLOCK {
        return Err(ParseError::Status(431));
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| ParseError::Status(400))?;
    let mut lines = head.split("\r\n");

    let request_line = lines.next().unwrap_or("");
    if request_line.len() > MAX_REQUEST_LINE {
        return Err(ParseError::Status(414));
    }
    let mut parts = request_line.split(' ');
    let (method, target, version) = (parts.next(), parts.next(), parts.next());
    if parts.next().is_some() {
        return Err(ParseError::Status(400));
    }
    let (method, target, version) = match (method, target, version) {
        (Some(m), Some(t), Some(v)) if !m.is_empty() && t.starts_with('/') => (m, t, v),
        _ => return Err(ParseError::Status(400)),
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ParseError::Status(505));
    }
    if !matches!(method, "GET" | "POST" | "HEAD") {
        return Err(ParseError::Status(405));
    }
    // Reject absolute URIs / authority form (proxy-style) outright.
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    if path.contains("://") || path.contains('\\')
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ParseError::Status(400));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_lengths: Vec<&str> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::Status(400)); // obs-fold: reject
        }
        let (name, value) = line.split_once(':').ok_or(ParseError::Status(400))?;
        // No whitespace before colon (`Host : x` is a smuggling shape).
        if name != name.trim() {
            return Err(ParseError::Status(400));
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
            return Err(ParseError::Status(400));
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ParseError::Status(400)); // control chars in value
        }
        if name == "transfer-encoding" {
            return Err(ParseError::Status(400)); // chunked etc.: not supported, never guess
        }
        if name == "expect" {
            return Err(ParseError::Status(417));
        }
        if name == "content-length" {
            content_lengths.push(value);
        }
        headers.push((name, value.to_string()));
        if headers.len() > MAX_HEADERS {
            return Err(ParseError::Status(431));
        }
    }
    if content_lengths.len() > 1 {
        return Err(ParseError::Status(400)); // duplicate CL: smuggling classic
    }

    let cap = if path == "/login" { MAX_LOGIN_BODY } else { MAX_BODY };
    let body_len: usize = match (method, content_lengths.first()) {
        ("POST", None) => return Err(ParseError::Status(411)),
        (_, Some(v)) => {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::Status(400));
            }
            v.parse::<usize>().map_err(|_| ParseError::Status(413))?
        }
        _ => 0,
    };
    if body_len > cap {
        return Err(ParseError::Status(413));
    }

    let mut body: Vec<u8> = buf[head_end..].to_vec();
    if body.len() > body_len {
        body.truncate(body_len); // pipelined junk: ignore, we close anyway
    }
    let body_deadline = Instant::now() + BODY_TIMEOUT;
    let mut tmp = [0u8; 8192];
    while body.len() < body_len {
        arm_deadline(stream, body_deadline)?;
        let want = (body_len - body.len()).min(tmp.len());
        match stream.read(&mut tmp[..want]) {
            Ok(0) => return Err(ParseError::Silent),
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(ParseError::Silent),
        }
    }

    Ok(Request { method: method.to_string(), path, query, headers, body, peer })
}


fn random_bytes(n: usize) -> Vec<u8> {
    // /dev/urandom via std, no rand crate. One process-wide handle (this runs
    // per response for the CSP nonce); `&File` reads are concurrent-safe.
    static URANDOM: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();
    let f = URANDOM.get_or_init(|| std::fs::File::open("/dev/urandom").expect("/dev/urandom"));
    let mut buf = vec![0u8; n];
    (&*f).read_exact(&mut buf).expect("read /dev/urandom");
    buf
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Fresh CSP nonce per render, never stored: one read off the login page
/// must not authorize scripts in any other response.
fn fresh_nonce() -> String {
    hex(&random_bytes(16))
}

fn b64url(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 { out.push(T[(n >> 6) as usize & 63] as char); }
        if chunk.len() > 2 { out.push(T[n as usize & 63] as char); }
    }
    out
}

/// Reserve a rate-limit slot *before* the password check so parallel
/// guesses cannot all pass; success releases it. Err(secs) = Retry-After.
fn rate_reserve(inner: &Inner, ip: IpAddr) -> Result<(), u64> {
    let now = Instant::now();
    let mut map = inner.failures.lock().unwrap();
    map.retain(|_, v| {
        v.retain(|t| now.duration_since(*t) < RATE_WINDOW);
        !v.is_empty()
    });
    if !map.contains_key(&ip) && map.len() >= RATE_MAX_IPS {
        if let Some(oldest) = map.iter()
            .min_by_key(|(_, v)| v.iter().max().copied())
            .map(|(k, _)| *k)
        {
            map.remove(&oldest);
        }
    }
    let entry = map.entry(ip).or_default();
    if entry.len() >= RATE_MAX_FAILURES {
        let oldest = entry.iter().min().copied().unwrap_or(now);
        let wait = RATE_WINDOW.saturating_sub(now.duration_since(oldest));
        return Err(wait.as_secs().max(1));
    }
    entry.push(now);
    Ok(())
}

fn rate_release(inner: &Inner, ip: IpAddr) {
    inner.failures.lock().unwrap().remove(&ip);
}

fn fingerprint(inner: &Inner) -> [u8; 32] {
    inner.credential.read().unwrap_or_else(|e| e.into_inner()).fingerprint
}

/// Hot-swap if valid+different: swap digest+fingerprint, clear sessions.
/// Invalid/unchanged is a no-op, so a corrupt .env never locks out or
/// downgrades to a placeholder.
fn apply_password(inner: &Inner, new_password: &str) -> bool {
    if validate_password(new_password).is_err() {
        return false;
    }
    let next = credential_for(new_password);
    {
        let mut cred = inner.credential.write().unwrap_or_else(|e| e.into_inner());
        if ct_eq(&cred.password_digest, &next.password_digest) {
            return false;
        }
        *cred = next;
    }
    inner.sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
    true
}

/// Poll `password_source` (throttled ~2/s) per request except /healthz,
/// so rotation revokes on the next request, not at restart.
fn refresh_credential(inner: &Inner) {
    let Some(source) = &inner.cfg.password_source else { return };
    {
        let mut checked = inner.credential_checked.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if checked.is_some_and(|t| now.duration_since(t) < Duration::from_millis(500)) {
            return;
        }
        *checked = Some(now);
    }
    // A panicking integrator hook must not kill the request thread.
    if let Ok(Some(password)) = std::panic::catch_unwind(
        std::panic::AssertUnwindSafe(|| source()))
    {
        apply_password(inner, &password);
    }
}

/// Session bound to the fingerprint current at verification. Checking it
/// under the sessions lock (same lock rotation clears under) closes the
/// race where an old-password login minted a new-fingerprint session
/// that survived the rotation meant to revoke it.
fn create_session(inner: &Inner, expected: [u8; 32]) -> Option<String> {
    let sid = b64url(&random_bytes(32));
    let key = sha256(sid.as_bytes());
    let mut seq = inner.session_seq.lock().unwrap();
    *seq += 1;
    let my_seq = *seq;
    drop(seq);
    let mut sessions = inner.sessions.lock().unwrap();
    if !ct_eq(&fingerprint(inner), &expected) {
        return None;
    }
    let now = Instant::now();
    sessions.retain(|_, s| s.expires > now);
    while sessions.len() >= MAX_SESSIONS {
        if let Some(oldest) = sessions.iter().min_by_key(|(_, s)| s.seq).map(|(k, _)| *k) {
            sessions.remove(&oldest);
        } else {
            break;
        }
    }
    sessions.insert(key, Session {
        expires: now + inner.cfg.session_ttl,
        fingerprint: expected,
        seq: my_seq,
    });
    Some(sid)
}

fn session_sid(inner: &Inner, req: &Request) -> Option<String> {
    let sid = cookie(req, SESSION_COOKIE)?;
    if sid.len() < 32 || sid.len() > 128 { return None; }
    let key = sha256(sid.as_bytes());
    let mut sessions = inner.sessions.lock().unwrap();
    match sessions.get(&key) {
        Some(s) if s.expires > Instant::now() && ct_eq(&s.fingerprint, &fingerprint(inner)) => Some(sid),
        Some(_) => { sessions.remove(&key); None }
        None => None,
    }
}
fn csrf_for(inner: &Inner, sid: &str) -> String {
    hex(&sha256(format!("nyams-csrf\0{sid}\0{}", hex(&fingerprint(inner))).as_bytes()))
}
/// Login CSRF token `<nonce>.<MAC>`, keyed by `login_csrf_secret`; password
/// is not an input, so a scraped token cannot be brute-forced offline.
/// Stateless until restart rotates the secret.
fn login_csrf(inner: &Inner) -> String {
    let nonce = hex(&random_bytes(16));
    let mac = login_csrf_mac(inner, &nonce);
    format!("{nonce}.{mac}")
}
fn login_csrf_mac(inner: &Inner, nonce: &str) -> String {
    hex(&sha256(format!("nyams-login-csrf\0{nonce}\0{}", hex(&inner.login_csrf_secret)).as_bytes()))
}
fn login_csrf_ok(inner: &Inner, supplied: &str) -> bool {
    let Some((nonce, mac)) = supplied.split_once('.') else { return false };
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let want = login_csrf_mac(inner, nonce);
    ct_eq(&sha256(mac.as_bytes()), &sha256(want.as_bytes()))
}
fn csrf_ok(inner: &Inner, req: &Request, sid: &str) -> bool {
    let want = csrf_for(inner, sid);
    let got = req.header("x-csrf-token").map(|v| v.to_string())
        .or_else(|| form_field(&req.body, "csrf"))
        .or_else(|| { // JSON body {"csrf":"..."} without a JSON parser dep
            let t = std::str::from_utf8(&req.body).ok()?;
            let i = t.find("\"csrf\"")?; let rest = &t[i+6..];
            let i = rest.find('"')?; let rest = &rest[i+1..];
            let i = rest.find('"')?; Some(rest[..i].to_string())
        }).unwrap_or_default();
    ct_eq(&sha256(got.as_bytes()), &sha256(want.as_bytes()))
}
fn safe_next(raw: &str) -> String {
    // `raw` was URL-decoded exactly once. Do NOT decode again: %250d%250a
    // would become literal CRLF in Location (response splitting).
    // Single-encoded controls arrive as real bytes and are rejected below;
    // space is rejected too (never needed unencoded in internal paths).
    let lower = raw.to_ascii_lowercase();
    let ok = raw.starts_with('/')
        && !raw.starts_with("//")
        && !lower.starts_with("/%2f") // encoded protocol-relative
        && !lower.starts_with("/%5c")
        && !raw.contains('\\')
        && !raw.bytes().any(|b| b <= 0x20 || b == 0x7f);
    if ok { raw.to_string() } else { "/".into() }
}
fn session_valid(inner: &Inner, req: &Request) -> bool {
    session_sid(inner, req).is_some()
}

fn cookie(req: &Request, name: &str) -> Option<String> {
    // Every Cookie header: splitting cookies must not hide the session cookie.
    for raw in header_values(req, "cookie") {
        for part in raw.split(';') {
            if let Some((n, v)) = part.trim().split_once('=') {
                if n.trim() == name {
                    return Some(v.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    None
}

fn form_field(body: &[u8], field: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    for pair in text.split('&') {
        if let Some((n, v)) = pair.split_once('=') {
            if url_decode(n) == field {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < bytes.len() => {
                let h = (bytes[i + 1] as char).to_digit(16);
                let l = (bytes[i + 2] as char).to_digit(16);
                match (h, l) {
                    (Some(h), Some(l)) => { out.push((h * 16 + l) as u8); i += 3; }
                    _ => { out.push(bytes[i]); i += 1; }
                }
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}


fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK", 303 => "See Other", 400 => "Bad Request",
        401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found",
        405 => "Method Not Allowed", 411 => "Length Required",
        413 => "Payload Too Large", 414 => "URI Too Long",
        417 => "Expectation Failed", 429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable", 505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

/// Parse failures get HTML: no trustworthy path to classify as /api/ JSON.
fn error_page(status: u16) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{status} {}</title></head><body><main>\
         <h1>{status} {}</h1><p>The request could not be read. \
         <a href=\"/\">Open the dashboard</a>.</p></main></body></html>",
        reason(status),
        reason(status)
    )
}

fn respond(stream: &mut TcpStream, nonce: &str, status: u16, ctype: &str,
           body: &[u8], extra: &[(&str, String)], head_only: bool)
{
    // Referrer-Policy: same-origin (not no-referrer) so login POST carries a
    // same-site Referer — fallback evidence for Origin: null/absent.
    // Integrator status/ctype sanitised likewise; 204/304 never carry a body.
    let status = if (100..=599).contains(&status) { status } else { 500 };
    let body: &[u8] = if matches!(status, 204 | 304) { &[] } else { body };
    let ctype: String = ctype.chars().filter(|c| !c.is_control()).collect();
    let reason = reason(status);
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {ctype}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: same-origin\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; \
         script-src 'nonce-{}'; connect-src 'self'; form-action 'self'; \
         frame-ancestors 'none'; base-uri 'none'\r\n",
        body.len(), nonce);
    for (n, v) in extra {
        // No caller-supplied header name/value may split the response: names keep
        // graphic ASCII minus ':', values lose all controls (CR/LF/NUL/DEL).
        let name: String = n.chars()
            .filter(|c| c.is_ascii_graphic() && *c != ':').collect();
        let value: String = v.chars().filter(|c| !c.is_control()).collect();
        if !name.is_empty() {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

const LOGIN_HTML: &str = include_str!("../templates/login.html");
/// Preact SPA embedded from `ui/dist/index.html` (built by build.rs);
/// {{NONCE}}/{{CSRF}} substituted per session by `dashboard_page`.
const DASHBOARD_HTML: &str = include_str!("../../../ui/dist/index.html");

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}
fn render(tpl: &str, vars: &[(&str, String)]) -> String {
    // Single-pass: substituted values are never rescanned (placeholder injection).
    let mut out = String::with_capacity(tpl.len());
    let mut rest = tpl;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 2..];
        match tail.find("}}") {
            Some(j) => {
                let key = &tail[..j];
                match vars.iter().find(|(k, _)| *k == key) {
                    Some((_, v)) => out.push_str(v),
                    None => { out.push_str("{{"); out.push_str(key); out.push_str("}}"); }
                }
                rest = &tail[j + 2..];
            }
            None => { out.push_str(&rest[i..]); rest = ""; }
        }
    }
    out.push_str(rest);
    out
}
fn login_page(inner: &Inner, nonce: &str, error: Option<&str>, next: &str) -> String {
    let err = error.map(|e| format!("<p class=\"error\" role=\"alert\">{}</p>", esc(e)))
        .unwrap_or_default();
    render_login(inner, nonce, err, next)
}

/// Login page with pre-built HTML error. Interpolate only server-built
/// values — `dashboard_url` is an IP literal + port, never request data.
fn login_page_html_error(inner: &Inner, nonce: &str, error_html: &str, next: &str) -> String {
    render_login(
        inner,
        nonce,
        format!("<p class=\"error\" role=\"alert\">{error_html}</p>"),
        next,
    )
}

fn render_login(inner: &Inner, nonce: &str, err: String, next: &str) -> String {
    render(LOGIN_HTML, &[
        ("NONCE", nonce.to_string()),
        ("CSRF", login_csrf(inner)),
        ("ERROR", err),
        ("NEXT", esc(next)),
    ])
}
fn dashboard_page(inner: &Inner, nonce: &str, sid: &str) -> String {
    render(DASHBOARD_HTML, &[
        ("NONCE", nonce.to_string()),
        ("CSRF", csrf_for(inner, sid)),
    ])
}

fn handle(inner: &Inner, mut stream: TcpStream) {
    // One request per connection, so one nonce per handle() is one per
    // response; minted before parsing so parse errors carry a fresh nonce.
    let nonce = fresh_nonce();
    let peer = stream.peer_addr().unwrap_or_else(|_| "127.0.0.1:0".parse().unwrap());
    let req = match parse_request(&mut stream, peer) {
        Ok(r) => r,
        Err(ParseError::Silent) => return,
        Err(ParseError::Status(code)) => {
            respond(&mut stream, &nonce, code, "text/html; charset=utf-8",
                    error_page(code).as_bytes(), &[], false);
            return;
        }
    };
    let head_only = req.method == "HEAD";
    let api = req.path.starts_with("/api/");

    if let Err(reason) = host_check(inner, &req, stream.local_addr().ok().map(|a| a.port())) {
        // Name/link the exact working URL, port included, not a guessable hint.
        let url = dashboard_url(stream.local_addr().ok());
        log_rejection(inner, &req, reason, &url);
        if api {
            respond(&mut stream, &nonce, 403, "application/json",
                    format!("{{\"error\":\"host not allowed\",\"dashboard_url\":\"{url}\"}}").as_bytes(),
                    &[], head_only);
        } else {
            respond(&mut stream, &nonce, 403, "text/html; charset=utf-8",
                    login_page_html_error(inner, &nonce,
                        &format!("This address is not allowed. Open the dashboard at \
                                  <a href=\"{url}\">{url}</a> instead."), "/").as_bytes(),
                    &[], head_only);
        }
        return;
    }
    if req.method == "POST" {
        if let Err(reason) = origin_check(inner, &req, stream.local_addr().ok().map(|a| a.port())) {
            let url = dashboard_url_for_request(inner, &req, stream.local_addr().ok());
            log_rejection(inner, &req, reason, &url);
            if api {
                respond(&mut stream, &nonce, 403, "application/json",
                        format!("{{\"error\":\"origin not allowed\",\"dashboard_url\":\"{url}\"}}").as_bytes(),
                        &[], head_only);
            } else {
                respond(&mut stream, &nonce, 403, "text/html; charset=utf-8",
                        login_page_html_error(inner, &nonce,
                            &format!("That request came from a different address, so it was \
                                      rejected. Open <a href=\"{url}\">{url}</a> and sign in \
                                      there."), "/").as_bytes(),
                        &[], head_only);
            }
            return;
        }
    }

    // Re-read password source (throttled) before any auth decision;
    // skip unauthenticated, frequently-probed /healthz.
    if req.path != "/healthz" {
        refresh_credential(inner);
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET" | "HEAD", "/login") => {
            let next = safe_next(&form_field(req.query.as_bytes(), "next").unwrap_or_default());
            if session_valid(inner, &req) {
                respond(&mut stream, &nonce, 303, "text/html; charset=utf-8", b"",
                        &[("Location", next)], head_only);
            } else {
                respond(&mut stream, &nonce, 200, "text/html; charset=utf-8",
                        login_page(inner, &nonce, None, &next).as_bytes(), &[], head_only);
            }
        }
        ("POST", "/login") => {
            let supplied_csrf = form_field(&req.body, "csrf").unwrap_or_default();
            if !login_csrf_ok(inner, &supplied_csrf) {
                respond(&mut stream, &nonce, 403, "text/html; charset=utf-8",
                        login_page(inner, &nonce, Some("Sign-in form expired. Reload and try again."), "/").as_bytes(),
                        &[], false);
                return;
            }
            if let Err(wait) = rate_reserve(inner, peer.ip()) {
                respond(&mut stream, &nonce, 429, "text/html; charset=utf-8",
                        login_page(inner, &nonce, Some("Too many failed attempts. Wait a few minutes and try again."), "/").as_bytes(),
                        &[("Retry-After", wait.to_string())], false);
                return;
            }
            let supplied = form_field(&req.body, "password").unwrap_or_default();
            let next = safe_next(&form_field(&req.body, "next").unwrap_or_default());
            // Digest both sides: constant-time, non-ASCII safe, short passwords
            // accepted. Digest+fingerprint read under one lock so the session binds
            // to the credential actually verified.
            let (digest, fp) = {
                let cred = inner.credential.read().unwrap_or_else(|e| e.into_inner());
                (cred.password_digest, cred.fingerprint)
            };
            let sid = if ct_eq(&sha256(supplied.as_bytes()), &digest) {
                create_session(inner, fp)
            } else {
                None
            };
            if let Some(sid) = sid {
                rate_release(inner, peer.ip());
                let cookie = format!(
                    "{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
                    inner.cfg.session_ttl.as_secs());
                respond(&mut stream, &nonce, 303, "text/html; charset=utf-8", b"",
                        &[("Location", next), ("Set-Cookie", cookie)], false);
            } else {
                // Reservation stands as the failure; `next` preserved across a typo.
                respond(&mut stream, &nonce, 401, "text/html; charset=utf-8",
                        login_page(inner, &nonce, Some("Wrong password."), &next).as_bytes(), &[], false);
            }
        }
        ("POST", "/logout") => {
            if let Some(sid) = session_sid(inner, &req) {
                if !csrf_ok(inner, &req, &sid) {
                    respond(&mut stream, &nonce, 403, "text/html; charset=utf-8",
                            login_page(inner, &nonce,
                                Some("Sign-out form expired. Reload and try again."), "/").as_bytes(),
                            &[], false);
                    return;
                }
            }
            if let Some(sid) = cookie(&req, SESSION_COOKIE) {
                inner.sessions.lock().unwrap().remove(&sha256(sid.as_bytes()));
            }
            respond(&mut stream, &nonce, 303, "text/html; charset=utf-8", b"",
                    &[("Location", "/login".into()),
                      ("Set-Cookie", format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"))],
                    false);
        }
        ("GET" | "HEAD", "/") => {
            if let Some(sid) = session_sid(inner, &req) {
                respond(&mut stream, &nonce, 200, "text/html; charset=utf-8",
                        dashboard_page(inner, &nonce, &sid).as_bytes(), &[], head_only);
            } else {
                respond(&mut stream, &nonce, 303, "text/html; charset=utf-8", b"",
                        &[("Location", "/login".into())], head_only);
            }
        }
        ("GET" | "HEAD", "/api/state") => {
            if session_valid(inner, &req) {
                // Only `fresh=1` exactly reprobes; `_` is a cache-buster (no-store anyway).
                let fresh = form_field(req.query.as_bytes(), "fresh").as_deref()
                    == Some("1");
                match std::panic::catch_unwind(
                    std::panic::AssertUnwindSafe(|| (inner.cfg.state_json)(fresh)))
                {
                    Ok(body) => respond(&mut stream, &nonce, 200, "application/json",
                        body.as_bytes(), &[], head_only),
                    Err(_) => respond(&mut stream, &nonce, 500, "application/json",
                        br#"{"error":"internal error"}"#, &[], head_only),
                }
            } else {
                respond(&mut stream, &nonce, 401, "application/json",
                        br#"{"error":"not signed in"}"#, &[], head_only);
            }
        }
        ("GET" | "HEAD", "/healthz") => {
            let bind = inner.bind_addr.lock().unwrap()
                .map(|a| a.to_string()).unwrap_or_default();
            respond(&mut stream, &nonce, 200, "text/plain", b"ok\n",
                    &[(VERSION_HEADER, env!("CARGO_PKG_VERSION").to_string()),
                      (BIND_HEADER, bind)], head_only);
        }
        _ if api || req.path == "/configure" => {
            let Some(sid) = session_sid(inner, &req) else {
                if api {
                    respond(&mut stream, &nonce, 401, "application/json",
                            br#"{"error":"not signed in"}"#, &[], head_only);
                } else {
                    respond(&mut stream, &nonce, 303, "text/html; charset=utf-8", b"",
                            &[("Location", "/login?next=/configure".into())], head_only);
                }
                return;
            };
            if req.method == "POST" && !csrf_ok(inner, &req, &sid) {
                respond(&mut stream, &nonce, 403, "application/json",
                        br#"{"error":"csrf token missing or invalid"}"#, &[], false);
                return;
            }
            // Handler gets the query too; routing stays on the bare path.
            let target = if req.query.is_empty() {
                req.path.clone()
            } else {
                format!("{}?{}", req.path, req.query)
            };
            let (status, ctype, body) = match std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| {
                    (inner.cfg.api_handler)(&req.method, &target, &req.body)
                })) {
                Ok(v) => v,
                Err(_) => (500, "application/json", "{\"error\":\"internal error\"}".to_string()),
            };
            // Handler HTML rendered like `/`: fresh nonce + session CSRF substituted,
            // so raw {{NONCE}}/{{CSRF}} never reaches a browser (CSP-blocked).
            let body = if ctype.starts_with("text/html") {
                render(&body, &[
                    ("NONCE", nonce.clone()),
                    ("CSRF", csrf_for(inner, &sid)),
                ])
            } else {
                body
            };
            respond(&mut stream, &nonce, status, ctype, body.as_bytes(), &[], head_only);
        }
        _ => {
            if api {
                respond(&mut stream, &nonce, 404, "application/json",
                        br#"{"error":"not found"}"#, &[], head_only);
            } else {
                respond(&mut stream, &nonce, 404, "text/html; charset=utf-8",
                        login_page(inner, &nonce, Some("Page not found."), "/").as_bytes(), &[], head_only);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_remaining_shrinks_and_expires() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(5);
        assert_eq!(remaining(deadline, start), Some(Duration::from_secs(5)));
        assert_eq!(
            remaining(deadline, start + Duration::from_millis(4_900)),
            Some(Duration::from_millis(100))
        );
        assert_eq!(remaining(deadline, deadline), None);
        assert_eq!(remaining(deadline, deadline + Duration::from_secs(60)), None);
        assert_eq!(
            remaining(deadline, deadline - Duration::from_micros(500)),
            None
        );
    }

    #[test]
    fn accept_backoff_grows_and_caps() {
        assert_eq!(accept_backoff(1), Duration::from_millis(10));
        assert_eq!(accept_backoff(2), Duration::from_millis(20));
        assert_eq!(accept_backoff(3), Duration::from_millis(40));
        assert!(accept_backoff(7) > accept_backoff(6));
        assert_eq!(accept_backoff(8), Duration::from_millis(1_000));
        assert_eq!(accept_backoff(10_000), Duration::from_millis(1_000));
        assert_eq!(accept_backoff(0), Duration::from_millis(10));
    }

    #[test]
    fn fresh_nonces_differ() {
        let (a, b) = (fresh_nonce(), fresh_nonce());
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b, "CSP nonce must be per-response, not per-process");
    }

    #[test]
    fn parse_error_page_is_html() {
        let page = error_page(413);
        assert!(page.starts_with("<!doctype html>"), "{page}");
        assert!(page.contains("413 Payload Too Large"), "{page}");
    }

    #[test]
    fn rejection_log_line_is_diagnostic_and_redacted() {
        // Line must show what the browser sent and why, while Referer path/query
        // and body (password, CSRF) never appear.
        let req = Request {
            method: "POST".into(),
            path: "/login".into(),
            query: String::new(),
            headers: vec![
                ("host".into(), "127.0.0.1:8765".into()),
                ("origin".into(), "null".into()),
                ("sec-fetch-site".into(), "cross-site".into()),
                ("referer".into(),
                 "http://127.0.0.1:8765/login?next=/configure&token=sekrit".into()),
                ("user-agent".into(), "Mozilla/5.0 Firefox/128.0".into()),
                ("cookie".into(), "nyams_session=sekrit".into()),
            ],
            body: b"csrf=sekrit&password=sekrit".to_vec(),
            peer: "127.0.0.1:54321".parse().unwrap(),
        };
        let line = rejection_log_line(
            &req,
            "origin-null-without-same-origin-evidence",
            "http://127.0.0.1:8765/",
            3,
        );
        for want in [
            "reason=origin-null-without-same-origin-evidence",
            "host=\"127.0.0.1:8765\"",
            "origin=\"null\"",
            "sec-fetch-site=\"cross-site\"",
            "referer-origin=\"http://127.0.0.1:8765\"",
            "Firefox/128.0",
            "expected-url=http://127.0.0.1:8765/",
            "suppressed=3",
        ] {
            assert!(line.contains(want), "missing {want} in {line}");
        }
        assert!(!line.contains("sekrit"), "secret leaked into log: {line}");
        assert!(!line.contains("next="), "referer query logged: {line}");
        assert!(!line.contains('\n'), "log line injection: {line}");
        let bare = Request { headers: Vec::new(), ..req };
        let line = rejection_log_line(&bare, "duplicate-origin", "http://127.0.0.1:8765/", 0);
        assert!(line.contains("origin=<absent>"), "{line}");
        assert!(line.contains("referer-origin=<absent>"), "{line}");
    }

    #[test]
    fn reject_log_throttles_and_counts_suppressed() {
        let start = Instant::now();
        let mut log = RejectLog::default();
        assert_eq!(log.due(start), Some(0));
        assert_eq!(log.due(start + Duration::from_secs(1)), None);
        assert_eq!(log.due(start + Duration::from_secs(4)), None);
        assert_eq!(log.due(start + Duration::from_secs(5)), Some(2));
        assert_eq!(log.due(start + Duration::from_secs(11)), Some(0));
    }

    #[test]
    fn password_rotation_revokes_sessions_and_old_password() {
        let dash = Dashboard::try_new(Config::new("old-password-1")).unwrap();
        let sid = create_session(&dash.inner, fingerprint(&dash.inner)).unwrap();
        let req = Request {
            method: "GET".into(),
            path: "/".into(),
            query: String::new(),
            headers: vec![("cookie".into(), format!("{SESSION_COOKIE}={sid}"))],
            body: Vec::new(),
            peer: "127.0.0.1:54321".parse().unwrap(),
        };
        assert!(session_valid(&dash.inner, &req));
        assert!(!dash.rotate_password("old-password-1"));
        assert!(!dash.rotate_password(""));
        assert!(!dash.rotate_password("changeme"));
        assert!(session_valid(&dash.inner, &req));
        assert!(dash.rotate_password("new-password-2"));
        assert!(!session_valid(&dash.inner, &req), "rotation must revoke sessions");
        assert!(dash.inner.sessions.lock().unwrap().is_empty());
        let digest = dash.inner.credential.read().unwrap().password_digest;
        assert!(ct_eq(&sha256(b"new-password-2"), &digest));
        assert!(!ct_eq(&sha256(b"old-password-1"), &digest));
        assert!(dash.inner.cfg.password.is_empty());
    }

    #[test]
    fn config_validation_and_stale_fingerprint_session() {
        let mut cfg = Config::new("real-password");
        cfg.max_conns = 0;
        assert!(Dashboard::try_new(cfg).is_err());
        let mut cfg = Config::new("real-password");
        cfg.session_ttl = Duration::ZERO;
        assert!(Dashboard::try_new(cfg).is_err());
        // Session for a no-longer-current fingerprint is refused.
        let dash = Dashboard::try_new(Config::new("real-password")).unwrap();
        let stale = fingerprint(&dash.inner);
        assert!(dash.rotate_password("rotated-password"));
        assert!(create_session(&dash.inner, stale).is_none());
        assert!(dash.inner.sessions.lock().unwrap().is_empty());
        assert!(create_session(&dash.inner, fingerprint(&dash.inner)).is_some());
    }

    #[test]
    fn private_mapped_ipv6_and_diag_userinfo() {
        let mut cfg = Config::new("real-password");
        cfg.allow_private_host = true;
        let dash = Dashboard::try_new(cfg).unwrap();
        let auth = parse_authority("[::ffff:192.168.1.5]:8765").unwrap();
        assert!(private_host_allowed(&dash.inner, &auth, Some(8765)));
        assert!(!private_host_allowed(&dash.inner, &auth, Some(9999)));
        let req = Request {
            method: "POST".into(), path: "/login".into(), query: String::new(),
            headers: vec![("host".into(), "user:sekrit@evil.example".into())],
            body: Vec::new(), peer: "127.0.0.1:54321".parse().unwrap(),
        };
        let diag = header_diag(&req, "host");
        assert!(!diag.contains("sekrit"), "{diag}");
    }

    #[test]
    fn password_source_poll_rotates_without_restart() {
        let current = Arc::new(Mutex::new("first-password".to_string()));
        let mut cfg = Config::new("first-password");
        let source = current.clone();
        cfg.password_source = Some(Arc::new(move || Some(source.lock().unwrap().clone())));
        let dash = Dashboard::try_new(cfg).unwrap();
        let sid = create_session(&dash.inner, fingerprint(&dash.inner)).unwrap();
        refresh_credential(&dash.inner); // unchanged on disk: no-op
        assert_eq!(dash.inner.sessions.lock().unwrap().len(), 1);
        *current.lock().unwrap() = "rotated-password".to_string();
        *dash.inner.credential_checked.lock().unwrap() = None;
        refresh_credential(&dash.inner);
        assert!(dash.inner.sessions.lock().unwrap().is_empty(),
            "session {sid} must be revoked by the source poll");
        let digest = dash.inner.credential.read().unwrap().password_digest;
        assert!(ct_eq(&sha256(b"rotated-password"), &digest));
    }
}
