#![allow(clippy::type_complexity)]
//! nyams dashboard HTTP server: std-only, bounded thread-per-connection.
//!
//! Why hand-rolled: the surface is tiny and fixed (login page, dashboard
//! page, one polled JSON endpoint, a few POSTs). No TLS, no websockets,
//! no multipart, no streaming, no static tree. tiny_http spawns an
//! unbounded thread per connection (LAN-bind DoS) and pulls deps for
//! chunked/pipelining support we *reject* instead. Owning ~600 lines of
//! strict parser is cheaper than wrapping someone else's permissive one.
//!
//! Hardening invariants (each covered by tests in tests/http.rs):
//! - Bounded concurrency: at most `max_conns` handler threads ever;
//!   excess connections get an immediate 503 + close, never a new thread.
//! - One request per connection, `Connection: close` always. Kills
//!   smuggling/pipelining/keep-alive state confusion by construction.
//! - Strict parser, reject-by-default: request line <=2KB, <=64 headers,
//!   header block <=16KB, 5s total header / 10s total body deadlines
//!   (slowloris: trickling bytes does not extend either deadline),
//!   Content-Length required on POST and capped per route,
//!   any Transfer-Encoding -> 400, duplicate Content-Length -> 400,
//!   HTTP/1.0|1.1 only, no Expect support.
//! - Password-only login (single-admin tool; a username field adds no
//!   security). SHA-256 both sides, constant-time digest compare:
//!   non-ASCII safe, length-hiding. Empty / `changeme` passwords are
//!   refused by this crate itself (`try_new`/`new`/`serve*`), never
//!   served, regardless of what the integrator remembered to generate.
//! - Login CSRF token is a MAC over a fresh random nonce keyed by a
//!   per-process random secret — never derived from the password, so
//!   the unauthenticated login page is not an offline password
//!   verifier. Redirect `next` is decoded exactly once and rejected
//!   if it contains controls/space/backslash (no CRLF header
//!   injection); extra response headers are sanitised again on write.
//! - Login rate limit: 5 failures / 5 min / IP, slot *reserved* under
//!   the lock before the credential check so a parallel burst cannot
//!   race past it. Map capped at 1024 IPs, expired entries pruned
//!   (the Python dict grew unbounded per source IP on LAN bind).
//! - Server-side sessions: 32 bytes from /dev/urandom, only
//!   SHA-256(sid) stored (memory dump never leaks live sids), bound to
//!   a credential fingerprint so password rotation revokes sessions.
//!   With `Config::password_source` set, the running server re-reads
//!   the password (throttled) and hot-swaps digest+fingerprint on
//!   change, clearing every session: rotating the password in .env /
//!   the settings UI kills the old password and all sessions within
//!   ~a second, no restart needed.
//!   absolute TTL (default 24h, no sliding), cap 64, evict oldest.
//!   Cookie: HttpOnly, SameSite=Strict, Path=/.
//! - Host allowlist (loopback spellings interchangeable) and Origin
//!   check that canonicalizes 127.0.0.1/localhost/[::1] — including
//!   case and a trailing dot — but only at the *same* effective port
//!   as the Host, so another local service on a different port cannot
//!   POST here. A valid Origin is decisive: Sec-Fetch-Site (which
//!   browsers compute from the un-canonicalized spelling, so
//!   localhost-vs-127.0.0.1 reads as same/cross-site) must not veto
//!   it; Sec-Fetch-Site is only consulted when Origin is absent.
//!   `Origin: null` / absent Origin (Firefox opaque/privacy cases)
//!   fall back to Sec-Fetch-Site: same-origin or a same-site
//!   Referer. Rejections name the exact dashboard URL to open
//!   instead and log one throttled diagnostic line (reason, Host,
//!   Origin, Sec-Fetch-Site, Referer origin, UA — never body,
//!   password, cookie, or CSRF) to stderr for doctor/journal.
//! - Browser-route errors are HTML pages, never raw JSON; JSON errors
//!   only under /api/. Parse errors are HTML too.
//! - CSP script nonce is generated fresh for every response and the
//!   page body rendered for that response carries the same nonce;
//!   a nonce scraped from the unauthenticated login page is useless
//!   for any other response. HTML returned by `api_handler` (the
//!   `/configure` SPA) gets `{{NONCE}}`/`{{CSRF}}` substituted here,
//!   exactly like `/`, so placeholders can never reach a browser.

pub mod sha256;

use sha256::{ct_eq, sha256};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, };

pub const DEFAULT_PORT: u16 = 8765;
pub const SESSION_COOKIE: &str = "nyams_session";
/// Version handshake header on `GET /healthz`: lets a newer `nyams`
/// binary tell a still-running pre-upgrade dashboard (old version, or
/// no header at all from a pre-handshake build) from a current one,
/// so `nyams start` can restart the stale service instead of
/// reporting "already running" forever after a package upgrade.
pub const VERSION_HEADER: &str = "X-Nyams-Version";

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
    /// Plaintext admin password (from .env). Only its digest is kept.
    pub password: String,
    /// Hard cap on simultaneous handler threads. Excess -> 503.
    pub max_conns: usize,
    pub session_ttl: Duration,
    /// Extra Host values to allow (e.g. LAN hostname), host[:port] form.
    pub extra_hosts: Vec<String>,
    /// Supplies the JSON body for GET /api/state (snapshot builder).
    /// Arg is the UI's fresh-probe flag (`?fresh=1` exactly; any
    /// other query, e.g. the `&_=<ts>` cache-buster, is a normal
    /// poll). Rate-limiting/coalescing fresh probes is the
    /// builder's job — this crate only forwards the flag, and only
    /// after auth.
    pub state_json: Arc<dyn Fn(bool) -> String + Send + Sync>,
    /// Integrator hook for /api/* (except state) and GET /configure.
    /// Args: method, path (with `?query` when present), body.
    /// Returns (status, content_type, body).
    /// Auth + CSRF already enforced by the server before this runs.
    pub api_handler: Arc<dyn Fn(&str, &str, &[u8]) -> (u16, &'static str, String) + Send + Sync>,
    /// Optional live password source (e.g. re-read .env). When set,
    /// the server polls it (throttled, never on /healthz) and, on a
    /// changed valid password, hot-swaps the credential and revokes
    /// all sessions immediately — rotation does not wait for a
    /// restart. `None`/invalid values keep the current credential.
    pub password_source: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
}

impl Config {
    pub fn new(password: impl Into<String>) -> Self {
        Config {
            password: password.into(),
            max_conns: 32,
            session_ttl: Duration::from_secs(24 * 3600),
            extra_hosts: Vec::new(),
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

/// The live credential: digest for login, fingerprint binding
/// sessions/CSRF. Behind a lock so rotation can hot-swap both
/// atomically; sessions minted under the old fingerprint then fail
/// validation (and are cleared eagerly on rotation).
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
    /// Last password_source poll (throttle: at most ~2/s).
    credential_checked: Mutex<Option<Instant>>,
    /// Per-process random secret keying login CSRF tokens. Deliberately
    /// unrelated to the password: a token derived from the password
    /// digest (the old scheme) handed every unauthenticated visitor a
    /// fast unsalted offline password verifier in the login form.
    login_csrf_secret: [u8; 32],
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    session_seq: Mutex<u64>,
    /// ip -> timestamps of failed/reserved login attempts in window.
    failures: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    /// Throttle for host/origin rejection diagnostics (stderr /
    /// service journal): a LAN peer must not be able to flood the
    /// journal by POSTing with a bad Origin in a loop.
    reject_log: Mutex<RejectLog>,
    cfg: Config,
    active: AtomicUsize,
}

#[derive(Default)]
struct RejectLog {
    last: Option<Instant>,
    suppressed: u64,
}

impl RejectLog {
    /// `Some(suppressed_since_last)` when a line may be logged now
    /// (at most one per 5s), else count and stay quiet.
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

/// Defence in depth: the dashboard crate itself refuses an empty or
/// placeholder password, so safety never depends on every integrator
/// remembering to generate/save a real one before serving. Short
/// user-chosen passwords are still accepted (doctor warns; login must
/// not fail on length) — only empty and `changeme` (any case) refuse.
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
    /// Construct, refusing an empty/`changeme` password with an error
    /// the integrator can surface cleanly. Prefer this over `new`.
    pub fn try_new(mut cfg: Config) -> io::Result<Self> {
        validate_password(&cfg.password)?;
        let credential = credential_for(&cfg.password);
        // Only the digest is kept: drop the plaintext from the stored
        // config so a memory dump / Debug print cannot leak it.
        cfg.password.clear();
        cfg.password.shrink_to_fit();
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
                active: AtomicUsize::new(0),
            }),
        })
    }

    /// Construct, panicking on an empty/`changeme` password: serving
    /// with a known/empty credential must fail closed and loud, never
    /// silently. Integrators that can report the error should use
    /// `try_new` instead.
    pub fn new(cfg: Config) -> Self {
        Self::try_new(cfg).expect("refusing to serve dashboard with empty/'changeme' admin password")
    }

    /// Rotate the password now: new digest+fingerprint, every
    /// existing session revoked, old password stops working
    /// immediately. Returns false (keeping the current credential)
    /// for an empty/`changeme` password or an unchanged one.
    pub fn rotate_password(&self, new_password: &str) -> bool {
        apply_password(&self.inner, new_password)
    }

    pub fn active_conns(&self) -> usize {
        self.inner.active.load(Ordering::SeqCst)
    }

    /// Bind and serve forever. Busy port is a clear error, never a
    /// silently randomized port (the bug that started all this).
    pub fn serve(&self, addr: &str) -> io::Result<()> {
        // Password was validated in try_new (the only constructor);
        // the plaintext is not retained to re-check here.
        let listener = TcpListener::bind(addr).map_err(|e| {
            io::Error::new(e.kind(), format!(
                "dashboard cannot bind {addr}: {e}. Is another nyams dashboard \
                 already running? Set NYAMS_DASHBOARD_PORT / --port to use a different port."))
        })?;
        self.serve_listener(listener)
    }

    pub fn serve_listener(&self, listener: TcpListener) -> io::Result<()> {
        let mut accept_errors: u32 = 0;
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => {
                    accept_errors = 0;
                    s
                }
                Err(e) => {
                    // EMFILE/ENFILE and friends persist until a
                    // handler closes its socket; retrying instantly
                    // busy-spins a core and starves the very handlers
                    // that would free a descriptor. Back off
                    // exponentially (capped); EINTR retries at once.
                    if e.kind() != io::ErrorKind::Interrupted {
                        accept_errors = accept_errors.saturating_add(1);
                        std::thread::sleep(accept_backoff(accept_errors));
                    }
                    continue;
                }
            };
            // Bounded thread-per-connection: claim a slot *before*
            // spawning. fetch_add-then-check with rollback keeps the
            // cap exact under racing accepts.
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

// ---------- request parsing ----------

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
    /// Respond with this status, then close.
    Status(u16),
    /// Client vanished / timed out: just close.
    Silent,
}

/// Time left until `deadline`, or `None` once it has (effectively)
/// passed. Sub-millisecond remainders count as expired: a socket
/// timeout that truncates to a zero `timeval` means "wait forever"
/// on Unix, which would silently resurrect the slowloris hole.
fn remaining(deadline: Instant, now: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|d| *d >= Duration::from_millis(1))
}

/// Arm the socket read timeout to the *total* time left until
/// `deadline`. Re-armed before every read, so a client trickling
/// one byte just inside each per-read timeout still hits the same
/// absolute deadline as a client that sends nothing.
fn arm_deadline(stream: &TcpStream, deadline: Instant) -> Result<(), ParseError> {
    match remaining(deadline, Instant::now()) {
        Some(left) => {
            let _ = stream.set_read_timeout(Some(left));
            Ok(())
        }
        None => Err(ParseError::Silent), // deadline passed: just close
    }
}

/// Accept-error backoff: 10ms doubling to a 1s cap. Pure so the
/// growth/cap is unit-testable without exhausting real descriptors.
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

    // Absolute deadlines, not per-read timeouts: the whole header
    // block must arrive within HEADER_TIMEOUT of connect, the whole
    // body within BODY_TIMEOUT of the headers completing.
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
    // Path only; query string is not used by any route. Reject absolute
    // URIs / authority form (proxy-style) outright.
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    if path.contains("://") || path.contains('\\') || path.contains('\0') {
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
        let name = name.trim().to_ascii_lowercase();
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
            // digits only: no sign, no spaces inside, no 0x tricks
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

// ---------- auth helpers ----------

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    // Linux: /dev/urandom via std, no rand/getrandom crate. A Windows
    // port would swap this for BCryptGenRandom behind cfg.
    let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    f.read_exact(&mut buf).expect("read /dev/urandom");
    buf
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Fresh CSP script nonce for one response. Generated per page
/// render, never stored on the process: a nonce read off the
/// unauthenticated login page must not authorize scripts in any
/// other response (the old per-process nonce was a public constant).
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

/// Reserve a rate-limit slot. Returns false if the IP is already at the
/// cap. Reservation happens *before* the password check so N parallel
/// guesses cannot all pass the gate; success releases the reservation.
fn rate_reserve(inner: &Inner, ip: IpAddr) -> bool {
    let now = Instant::now();
    let mut map = inner.failures.lock().unwrap();
    // Prune expired; cap map size (drop oldest-activity IPs first).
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
        return false;
    }
    entry.push(now);
    true
}

fn rate_release(inner: &Inner, ip: IpAddr) {
    // Successful login: clear the IP's failure history entirely.
    inner.failures.lock().unwrap().remove(&ip);
}

fn fingerprint(inner: &Inner) -> [u8; 32] {
    inner.credential.read().unwrap_or_else(|e| e.into_inner()).fingerprint
}

/// Hot-swap the credential if `new_password` is valid and different:
/// swap digest+fingerprint, then clear every session (they are bound
/// to the old fingerprint and would fail anyway; clearing makes the
/// revocation immediate and total). Invalid/unchanged = no-op false,
/// so a transiently corrupt .env never locks the admin out or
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

/// Poll `password_source` (throttled to ~2/s) and rotate if the
/// password on disk changed. Called per request except /healthz, so
/// a settings-UI / .env rotation revokes the old password + sessions
/// on the very next request instead of at some future restart.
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
    if let Some(password) = source() {
        apply_password(inner, &password);
    }
}

fn create_session(inner: &Inner) -> String {
    let sid = b64url(&random_bytes(32));
    let key = sha256(sid.as_bytes());
    let mut seq = inner.session_seq.lock().unwrap();
    *seq += 1;
    let my_seq = *seq;
    drop(seq);
    let mut sessions = inner.sessions.lock().unwrap();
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
        fingerprint: fingerprint(inner),
        seq: my_seq,
    });
    sid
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
/// Fresh login CSRF token per render: `<random nonce>.<MAC>`, where
/// the MAC is keyed by the per-process random `login_csrf_secret`.
/// The password (and its digest) is not an input, so a token scraped
/// from the unauthenticated login page verifies nothing about the
/// password and cannot be brute-forced offline. Stateless: any token
/// this process issued validates until restart rotates the secret.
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
    // `raw` was already URL-decoded exactly once by form_field (query
    // and body alike). Do NOT decode again: a second pass turned
    // %250d%250a into literal CRLF in the Location header (response
    // splitting / injected Set-Cookie). Single-encoded controls
    // (%0d%0a, %09, %7f) arrive here as real control bytes and are
    // rejected below; double-encoded ones stay harmless literal
    // %-text in the path. Space is rejected too: it has no business
    // unencoded in a Location value, and internal paths never need it.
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
    let Some(sid) = cookie(req, SESSION_COOKIE) else { return false };
    if sid.len() < 32 || sid.len() > 128 {
        return false;
    }
    let key = sha256(sid.as_bytes());
    let mut sessions = inner.sessions.lock().unwrap();
    match sessions.get(&key) {
        Some(s) if s.expires > Instant::now() && ct_eq(&s.fingerprint, &fingerprint(inner)) => true,
        Some(_) => { sessions.remove(&key); false }
        None => false,
    }
}

fn cookie(req: &Request, name: &str) -> Option<String> {
    let raw = req.header("cookie")?;
    for part in raw.split(';') {
        if let Some((n, v)) = part.trim().split_once('=') {
            if n.trim() == name {
                return Some(v.trim().trim_matches('"').to_string());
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

// ---------- host / origin ----------

/// A parsed `host[:port]` authority, canonicalized for comparison:
/// host lowercased, one trailing (root) dot stripped, IP literals in
/// canonical form, and every loopback spelling — `localhost`,
/// `127.0.0.0/8`, `[::1]` (incl. v4-mapped) — collapsed to
/// `Loopback`. This is the fix for the sign-in dead-end where
/// browsing via one spelling but the browser reporting another
/// (`LOCALHOST.`, `[::1]`, ...) got the POST rejected.
///
/// Canonicalization is spelling-only: the port is kept and compared
/// (see `origin_check`), because a page served by some *other*
/// local service on a different port is not this dashboard.
#[derive(Clone, Debug, PartialEq, Eq)]
enum AuthorityKind {
    Loopback,
    /// Canonical non-loopback host (lowercased name or IP literal).
    Named(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Authority {
    kind: AuthorityKind,
    /// Explicit port; `None` means the scheme default applies.
    port: Option<u16>,
}

impl Authority {
    fn effective_port(&self, scheme_default: u16) -> u16 {
        self.port.unwrap_or(scheme_default)
    }
}

fn parse_port(s: &str) -> Option<u16> {
    // Digits only, 1..=65535. Leading zeros are the same port
    // (`:08765` == `:8765`); `0`, signs, spaces, overflow reject.
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match s.parse::<u32>() {
        Ok(p) if (1..=65535).contains(&p) => Some(p as u16),
        _ => None,
    }
}

fn ip_authority_kind(ip: IpAddr) -> AuthorityKind {
    // [::ffff:127.0.0.1] is a loopback spelling too, but
    // Ipv6Addr::is_loopback only knows ::1.
    let mapped_loopback = match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[..5] == [0; 5] && s[5] == 0xffff && (s[6] >> 8) == 127
        }
        IpAddr::V4(_) => false,
    };
    if ip.is_loopback() || mapped_loopback {
        AuthorityKind::Loopback
    } else {
        AuthorityKind::Named(ip.to_string())
    }
}

/// Strict authority parse: anything a browser would never put in a
/// Host/Origin header (userinfo `@`, path/query/fragment, bare IPv6,
/// empty labels, `localhost..`, non-numeric port) is `None`, i.e.
/// rejected, never partially matched. The old check split on the
/// first `:` and ignored the rest, so `127.0.0.1:8765@evil.example`
/// read as loopback and any port at all was accepted.
fn parse_authority(raw: &str) -> Option<Authority> {
    let a = raw.trim();
    if a.is_empty()
        || a.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || a.contains(['@', '/', '?', '#', '\\'])
    {
        return None;
    }
    if let Some(rest) = a.strip_prefix('[') {
        // Bracketed IP literal (the only legal IPv6 form here).
        let (host, tail) = rest.split_once(']')?;
        let ip: IpAddr = host.to_ascii_lowercase().parse().ok()?;
        let port = match tail {
            "" => None,
            _ => Some(parse_port(tail.strip_prefix(':')?)?),
        };
        return Some(Authority { kind: ip_authority_kind(ip), port });
    }
    let (host, port) = match a.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return None; // bare IPv6 / extra colon: not an authority
            }
            (h, Some(parse_port(p)?))
        }
        None => (a, None),
    };
    // Case-insensitive, and one trailing root dot is the same host
    // (`localhost.` == `localhost`, `127.0.0.1.` == `127.0.0.1`).
    // A second dot (empty label) is not.
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '.' | '_'))
    {
        return None;
    }
    let kind = if host == "localhost" {
        AuthorityKind::Loopback
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        ip_authority_kind(ip)
    } else {
        AuthorityKind::Named(host.to_string())
    };
    Some(Authority { kind, port })
}

/// Extra (LAN opt-in) host match, canonicalized the same way as the
/// request authority, so `NAS.local.` in either place still matches.
/// An entry without a port means the scheme default only — it is
/// not a wildcard for every port on that host.
fn extra_host_matches(inner: &Inner, auth: &Authority, scheme_default: u16) -> bool {
    inner.cfg.extra_hosts.iter()
        .filter_map(|e| parse_authority(e))
        .any(|e| e.kind == auth.kind
            && e.effective_port(scheme_default) == auth.effective_port(scheme_default))
}

/// All values of a header. Host/Origin/Sec-Fetch-Site duplicated is
/// a smuggling shape browsers never produce; callers reject it
/// instead of silently trusting the first copy.
fn header_values<'a>(req: &'a Request, name: &str) -> Vec<&'a str> {
    req.headers.iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Host check with a diagnostic reason code (logged on rejection;
/// never contains request data). `Ok` = allowed.
fn host_check(inner: &Inner, req: &Request) -> Result<(), &'static str> {
    match header_values(req, "host").as_slice() {
        // HTTP/1.0 without Host: only acceptable from loopback peer.
        [] => {
            if req.peer.ip().is_loopback() { Ok(()) } else { Err("host-absent-non-loopback-peer") }
        }
        [h] => match parse_authority(h) {
            // Any port: Host names the site, and the Origin check
            // below is what binds a POST to this port. (A proxy may
            // also forward a Host whose port is its own.)
            Some(auth) if auth.kind == AuthorityKind::Loopback
                || extra_host_matches(inner, &auth, 80) => Ok(()),
            Some(_) => Err("host-not-allowed"),
            None => Err("host-malformed"),
        },
        _ => Err("duplicate-host"),
    }
}

/// Does a parsed Origin/Referer authority name the same site as the
/// Host, up to loopback spelling? Both must canonicalize to
/// loopback (or to the same extra-host name) *and* agree on the
/// effective port: explicit port, else the scheme's default —
/// applied to a portless Host too, so `https://localhost` +
/// `Host: localhost` (TLS proxy) and `http://localhost` +
/// `Host: localhost:80` both agree, while `http://localhost:9999` +
/// `Host: 127.0.0.1:8765` (another local service) does not. The
/// comparison is against the Host the browser used, never against
/// a server-constructed expected origin (localhost/https/portless
/// guesses are how exact-127.0.0.1 sign-in got rejected).
fn authority_matches_host(
    inner: &Inner,
    req: &Request,
    auth: &Authority,
    scheme_default: u16,
) -> Result<(), &'static str> {
    let host_auth = match header_values(req, "host").as_slice() {
        // No Host (HTTP/1.0): host_check already required a
        // loopback peer, and a browser always sends Host, so a
        // loopback authority is enough here.
        [] => {
            return if auth.kind == AuthorityKind::Loopback {
                Ok(())
            } else {
                Err("origin-host-mismatch")
            };
        }
        [h] => parse_authority(h).ok_or("host-malformed")?,
        _ => return Err("duplicate-host"),
    };
    if auth.effective_port(scheme_default) != host_auth.effective_port(scheme_default) {
        return Err("origin-port-mismatch");
    }
    match (&auth.kind, &host_auth.kind) {
        (AuthorityKind::Loopback, AuthorityKind::Loopback) => Ok(()),
        (AuthorityKind::Named(o), AuthorityKind::Named(h)) => {
            if o == h
                && (extra_host_matches(inner, &host_auth, scheme_default)
                    || extra_host_matches(inner, auth, scheme_default))
            {
                Ok(())
            } else {
                Err("origin-host-mismatch")
            }
        }
        _ => Err("origin-host-mismatch"),
    }
}

/// Parse an `http(s)://authority` prefix (Origin, or the head of a
/// Referer URL). Scheme is case-insensitive; anything else rejects.
fn parse_scheme_authority(value: &str) -> Result<(Authority, u16, &str), &'static str> {
    let (scheme, rest) = value.trim().split_once("://").ok_or("origin-malformed")?;
    let scheme_default = match scheme.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        _ => return Err("origin-scheme-not-http"),
    };
    let authority = rest.split('/').next().unwrap_or("");
    let auth = parse_authority(authority).ok_or("origin-malformed")?;
    Ok((auth, scheme_default, &rest[authority.len()..]))
}

fn sec_fetch_site(req: &Request) -> Result<Option<String>, &'static str> {
    match header_values(req, "sec-fetch-site").as_slice() {
        [] => Ok(None),
        [site] => Ok(Some(site.trim().to_ascii_lowercase())),
        _ => Err("duplicate-sec-fetch-site"),
    }
}

/// Referer fallback evidence: a single Referer whose scheme +
/// authority canonicalize to the Host site at the same port. A
/// browser cannot forge another site's Referer (policy can only
/// suppress/truncate it), so this is positive same-site evidence
/// when Origin is missing or opaque. Our own pages send
/// `Referrer-Policy: same-origin` precisely so this header exists
/// on the login POST (the old `no-referrer` suppressed it).
fn referer_matches_host(inner: &Inner, req: &Request) -> bool {
    match header_values(req, "referer").as_slice() {
        [referer] => match parse_scheme_authority(referer) {
            Ok((auth, scheme_default, _path)) => {
                authority_matches_host(inner, req, &auth, scheme_default).is_ok()
            }
            Err(_) => false,
        },
        _ => false,
    }
}

/// Origin check with a diagnostic reason code. `Ok` = allowed.
fn origin_check(inner: &Inner, req: &Request) -> Result<(), &'static str> {
    match header_values(req, "origin").as_slice() {
        [origin] if origin.trim().eq_ignore_ascii_case("null") => {
            // Opaque origin (`Origin: null`): Firefox and friends
            // send this for sandboxed/opaque documents and some
            // privacy configurations, including on loopback. It
            // proves nothing by itself, so require positive
            // browser-generated same-site evidence: Fetch Metadata
            // saying same-origin, or a Referer on this site. A
            // cross-site sandboxed form has neither (its
            // Sec-Fetch-Site is cross-site and its Referer is the
            // embedding site or suppressed).
            if sec_fetch_site(req)?.as_deref() == Some("same-origin")
                || referer_matches_host(inner, req)
            {
                Ok(())
            } else {
                Err("origin-null-without-same-origin-evidence")
            }
        }
        [origin] => {
            // A present, non-null Origin is decisive, in both
            // directions. In particular Sec-Fetch-Site must not
            // veto a valid one: the browser computes it from the
            // literal spelling, so a page on `localhost` posting to
            // `127.0.0.1` (or `localhost.`, `[::1]`) is same-site /
            // cross-site to it even though canonicalized Origin and
            // Host are the same loopback site at the same port.
            // That veto was a login dead-end. Conversely a bad
            // Origin is not rescued by Sec-Fetch-Site/Referer.
            let (auth, scheme_default, tail) = parse_scheme_authority(origin)?;
            // Serialized Origin has no path; tolerate one trailing
            // slash from non-browser clients, nothing more.
            if !matches!(tail, "" | "/") {
                return Err("origin-malformed");
            }
            authority_matches_host(inner, req, &auth, scheme_default)
        }
        [] => {
            // No Origin: some browsers/configurations omit it even
            // on a same-origin POST. Fall back to the other
            // browser-generated signals, in strength order:
            // Sec-Fetch-Site same-origin/none, then a Referer on
            // this site (which also overrides a same/cross-site
            // Sec-Fetch-Site caused by loopback spelling). Only a
            // request with *no* signal at all (non-browser client,
            // old browser; SameSite=Strict + CSRF tokens still
            // guard) is allowed through.
            match sec_fetch_site(req)?.as_deref() {
                Some("same-origin") | Some("none") => Ok(()),
                site => {
                    if referer_matches_host(inner, req) {
                        Ok(())
                    } else if site.is_some() {
                        Err("sec-fetch-site-not-same-origin-without-origin")
                    } else if header_values(req, "referer").is_empty() {
                        Ok(())
                    } else {
                        Err("referer-mismatch-without-origin")
                    }
                }
            }
        }
        _ => Err("duplicate-origin"),
    }
}

/// The exact URL to send the user to when their address is rejected:
/// built from the socket this request actually arrived on, so the
/// port is right even for a custom `--port`, never a guessed 8765.
/// An unspecified/loopback bind is spelled `127.0.0.1`; a specific
/// LAN bind keeps its own address (127.0.0.1 would not answer).
fn dashboard_url(local: Option<SocketAddr>) -> String {
    match local {
        Some(addr) => {
            let ip = addr.ip();
            if ip.is_unspecified() || ip.is_loopback() {
                format!("http://127.0.0.1:{}/", addr.port())
            } else if ip.is_ipv6() {
                format!("http://[{ip}]:{}/", addr.port())
            } else {
                format!("http://{ip}:{}/", addr.port())
            }
        }
        None => format!("http://127.0.0.1:{DEFAULT_PORT}/"),
    }
}

/// Exact URL for an *origin* rejection, where the Host already
/// passed the allowlist: prefer the user-facing authority the
/// browser actually used (its port survives port-forwarding/proxy
/// setups where the bound port differs), canonicalized to
/// 127.0.0.1 for loopback spellings and kept as-is for an extra
/// LAN host (127.0.0.1 would be the wrong machine for a LAN user).
fn dashboard_url_for_request(inner: &Inner, req: &Request, local: Option<SocketAddr>) -> String {
    if let [h] = header_values(req, "host").as_slice() {
        if let Some(auth) = parse_authority(h) {
            if let Some(port) = auth.port {
                match &auth.kind {
                    AuthorityKind::Loopback => {
                        return format!("http://127.0.0.1:{port}/");
                    }
                    AuthorityKind::Named(name) if extra_host_matches(inner, &auth, 80) => {
                        return if name.contains(':') {
                            format!("http://[{name}]:{port}/")
                        } else {
                            format!("http://{name}:{port}/")
                        };
                    }
                    AuthorityKind::Named(_) => {}
                }
            }
        }
    }
    dashboard_url(local)
}

/// One header's values for a diagnostic log line: duplicates joined,
/// truncated, `{:?}`-escaped so a hostile value cannot inject log
/// lines. `<absent>` distinguishes missing from empty — the exact
/// distinction that matters for Firefox Origin behaviour.
fn header_diag(req: &Request, name: &str) -> String {
    let values = header_values(req, name);
    if values.is_empty() {
        return "<absent>".to_string();
    }
    values.iter()
        .map(|v| {
            // Never log userinfo from a crafted Origin/Host value.
            let v = match v.split_once("://") {
                Some((scheme, rest)) if rest.contains('@') => {
                    format!("{scheme}://{}", rest.rsplit('@').next().unwrap_or(rest))
                }
                _ => v.to_string(),
            };
            let truncated: String = v.chars().take(200).collect();
            format!("{truncated:?}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Referer for diagnostics: scheme + authority only. The path/query
/// can carry `next=` targets and the like; they are never logged.
fn referer_diag(req: &Request) -> String {
    match header_values(req, "referer").as_slice() {
        [] => "<absent>".to_string(),
        [referer] => match referer.trim().split_once("://") {
            Some((scheme, rest)) => {
                let authority = rest.split('/').next().unwrap_or("");
                // Strip any userinfo: authority-only is not safe
                // while it can carry user:pass@.
                let authority = authority.rsplit('@').next().unwrap_or(authority);
                let shown: String = format!("{scheme}://{authority}").chars().take(200).collect();
                format!("{shown:?}")
            }
            None => "<non-url>".to_string(),
        },
        _ => "<duplicate>".to_string(),
    }
}

/// Diagnostic line for a host/origin rejection, for stderr / the
/// service journal (what `nyams doctor` / a debug paste should
/// surface). Header values only: never the body, password, cookie,
/// or CSRF token. This is what tells the next "origin mismatch at
/// exactly 127.0.0.1:8765" apart from a spelling issue — the
/// actual Host/Origin/Sec-Fetch-Site/Referer the browser sent,
/// the reason code, and the URL the user was sent to.
fn rejection_log_line(req: &Request, reason: &str, url: &str, suppressed: u64) -> String {
    let path: String = req.path.chars().take(200).collect();
    format!(
        "nyams dashboard: rejected {:?} {path:?} reason={reason} peer={} \
         host={} origin={} sec-fetch-site={} referer-origin={} user-agent={} \
         expected-url={url} suppressed={suppressed}",
        req.method,
        req.peer.ip(),
        header_diag(req, "host"),
        header_diag(req, "origin"),
        header_diag(req, "sec-fetch-site"),
        referer_diag(req),
        header_diag(req, "user-agent"),
    )
}

fn log_rejection(inner: &Inner, req: &Request, reason: &str, url: &str) {
    let suppressed = {
        let mut state = inner.reject_log.lock().unwrap();
        state.due(Instant::now())
    };
    if let Some(suppressed) = suppressed {
        eprintln!("{}", rejection_log_line(req, reason, url, suppressed));
    }
}

// ---------- responses ----------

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

/// HTML error page for parse failures: the crate's invariant is
/// browser errors are HTML, and a request that failed to parse has
/// no trustworthy path to classify as /api/ JSON.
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

/// `nonce` is this response's fresh CSP nonce; any page body sent
/// with it must have been rendered with the same value.
fn respond(stream: &mut TcpStream, nonce: &str, status: u16, ctype: &str,
           body: &[u8], extra: &[(&str, String)], head_only: bool)
{
    // Referrer-Policy: same-origin (not no-referrer): the login
    // POST then carries a Referer on this site, which is the
    // fallback evidence when a browser sends Origin: null / no
    // Origin. Cross-origin requests still get no Referer.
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
        // Defence in depth: no caller-supplied name/value may split
        // the response, whatever a future route passes in. Names keep
        // only graphic ASCII minus ':'; values lose all controls
        // (CR/LF/NUL/DEL included), so an injected header line can
        // never form. Legit values (Location, Set-Cookie, Retry-After)
        // contain none of these.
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
/// The Preact SPA (single self-contained file built by ui/build.py).
/// `{{NONCE}}` / `{{CSRF}}` placeholders in it are substituted per
/// session by `dashboard_page`, same as the old template.
const DASHBOARD_HTML: &str = include_str!("../../../ui/dist/index.html");

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
     .replace('"', "&quot;").replace('\'', "&#39;")
}
fn render(tpl: &str, vars: &[(&str, String)]) -> String {
    // Single-pass: substituted values are never rescanned (placeholder
    // injection bug in the Python sequential str.replace renderer).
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

/// Login page whose error is pre-built HTML (a clickable exact URL
/// for host/origin rejections). Callers must only interpolate
/// server-constructed values — `dashboard_url` output is an IP
/// literal and port, never request data.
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
    // One request per connection, so one nonce per handle() call is
    // one nonce per response. Minted before parsing so even parse
    // errors carry a fresh, unreused CSP nonce.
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

    if let Err(reason) = host_check(inner, &req) {
        // Friendly dead-end fix: name (and link) the exact URL that
        // works, port included, instead of "via 127.0.0.1 or
        // localhost" with no port to guess at.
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
        if let Err(reason) = origin_check(inner, &req) {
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

    // Password rotation takes effect now, not at restart: re-read
    // the configured source (throttled) before any auth decision.
    // /healthz is unauthenticated and probed often; skip it.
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
            if !rate_reserve(inner, peer.ip()) {
                respond(&mut stream, &nonce, 429, "text/html; charset=utf-8",
                        login_page(inner, &nonce, Some("Too many failed attempts. Wait 5 minutes and try again."), "/").as_bytes(),
                        &[("Retry-After", "300".into())], false);
                return;
            }
            let supplied = form_field(&req.body, "password").unwrap_or_default();
            // Digest both sides: constant-time, non-ASCII safe, and a
            // short user-set password is accepted (doctor warns; login
            // must not fail on length).
            let digest = inner.credential.read().unwrap_or_else(|e| e.into_inner()).password_digest;
            if ct_eq(&sha256(supplied.as_bytes()), &digest) {
                rate_release(inner, peer.ip());
                let sid = create_session(inner);
                let cookie = format!(
                    "{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
                    inner.cfg.session_ttl.as_secs());
                let next = safe_next(&form_field(&req.body, "next").unwrap_or_default());
                respond(&mut stream, &nonce, 303, "text/html; charset=utf-8", b"",
                        &[("Location", next), ("Set-Cookie", cookie)], false);
            } else {
                // Reservation stands as the recorded failure.
                respond(&mut stream, &nonce, 401, "text/html; charset=utf-8",
                        login_page(inner, &nonce, Some("Wrong password."), "/").as_bytes(), &[], false);
            }
        }
        ("POST", "/logout") => {
            if let Some(sid) = session_sid(inner, &req) {
                if !csrf_ok(inner, &req, &sid) {
                    respond(&mut stream, &nonce, 403, "application/json",
                            br#"{\"error\":\"csrf token missing or invalid\"}"#, &[], false);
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
                // `?fresh=1&_=<ts>`: only fresh=1 exactly asks for
                // a reprobe; `_` is just a cache-buster (responses
                // are already no-store).
                let fresh = form_field(req.query.as_bytes(), "fresh").as_deref()
                    == Some("1");
                let body = (inner.cfg.state_json)(fresh);
                respond(&mut stream, &nonce, 200, "application/json",
                        body.as_bytes(), &[], head_only);
            } else {
                respond(&mut stream, &nonce, 401, "application/json",
                        br#"{"error":"not signed in"}"#, &[], head_only);
            }
        }
        ("GET" | "HEAD", "/healthz") => {
            respond(&mut stream, &nonce, 200, "text/plain", b"ok\n",
                    &[(VERSION_HEADER, env!("CARGO_PKG_VERSION").to_string())], head_only);
        }
        _ if api || req.path == "/configure" => {
            let Some(sid) = session_sid(inner, &req) else {
                if api {
                    respond(&mut stream, &nonce, 401, "application/json",
                            br#"{\"error\":\"not signed in\"}"#, &[], head_only);
                } else {
                    respond(&mut stream, &nonce, 303, "text/html; charset=utf-8", b"",
                            &[("Location", "/login?next=/configure".into())], head_only);
                }
                return;
            };
            if req.method == "POST" && !csrf_ok(inner, &req, &sid) {
                respond(&mut stream, &nonce, 403, "application/json",
                        br#"{\"error\":\"csrf token missing or invalid\"}"#, &[], false);
                return;
            }
            // Handler gets the query too (e.g. /api/logs?service=sonarr);
            // routing above stays on the bare path.
            let target = if req.query.is_empty() {
                req.path.clone()
            } else {
                format!("{}?{}", req.path, req.query)
            };
            let (status, ctype, body) = (inner.cfg.api_handler)(&req.method, &target, &req.body);
            // HTML from the handler (the /configure SPA) is rendered
            // exactly like `/`: this response's fresh nonce and the
            // session CSRF replace the placeholders, so the raw
            // {{NONCE}}/{{CSRF}} file can never reach a browser
            // (CSP would block every script in it).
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
        // Full window at the start, less as time passes: trickling
        // bytes (each read re-arming from `remaining`) cannot push
        // the deadline out.
        assert_eq!(remaining(deadline, start), Some(Duration::from_secs(5)));
        assert_eq!(
            remaining(deadline, start + Duration::from_millis(4_900)),
            Some(Duration::from_millis(100))
        );
        // At/past the deadline, and in the sub-millisecond tail
        // (zero-timeval = wait forever), the read is refused.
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
        // Exact-127.0.0.1 Firefox shape: the line must show what
        // the browser actually sent and why it was rejected, while
        // the Referer path/query and the request body (password,
        // CSRF) never appear.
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
        // Absent vs empty is the Firefox distinction that matters.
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
        let sid = create_session(&dash.inner);
        let req = Request {
            method: "GET".into(),
            path: "/".into(),
            query: String::new(),
            headers: vec![("cookie".into(), format!("{SESSION_COOKIE}={sid}"))],
            body: Vec::new(),
            peer: "127.0.0.1:54321".parse().unwrap(),
        };
        assert!(session_valid(&dash.inner, &req));
        // Unchanged / invalid rotations are no-ops, session survives.
        assert!(!dash.rotate_password("old-password-1"));
        assert!(!dash.rotate_password(""));
        assert!(!dash.rotate_password("changeme"));
        assert!(session_valid(&dash.inner, &req));
        // Real rotation: session revoked, old digest gone, new live.
        assert!(dash.rotate_password("new-password-2"));
        assert!(!session_valid(&dash.inner, &req), "rotation must revoke sessions");
        assert!(dash.inner.sessions.lock().unwrap().is_empty());
        let digest = dash.inner.credential.read().unwrap().password_digest;
        assert!(ct_eq(&sha256(b"new-password-2"), &digest));
        assert!(!ct_eq(&sha256(b"old-password-1"), &digest));
        // Plaintext is not retained in the stored config.
        assert!(dash.inner.cfg.password.is_empty());
    }

    #[test]
    fn password_source_poll_rotates_without_restart() {
        let current = Arc::new(Mutex::new("first-password".to_string()));
        let mut cfg = Config::new("first-password");
        let source = current.clone();
        cfg.password_source = Some(Arc::new(move || Some(source.lock().unwrap().clone())));
        let dash = Dashboard::try_new(cfg).unwrap();
        let sid = create_session(&dash.inner);
        refresh_credential(&dash.inner); // unchanged on disk: no-op
        assert_eq!(dash.inner.sessions.lock().unwrap().len(), 1);
        *current.lock().unwrap() = "rotated-password".to_string();
        // Bypass the 500ms throttle the way time passing would.
        *dash.inner.credential_checked.lock().unwrap() = None;
        refresh_credential(&dash.inner);
        assert!(dash.inner.sessions.lock().unwrap().is_empty(),
            "session {sid} must be revoked by the source poll");
        let digest = dash.inner.credential.read().unwrap().password_digest;
        assert!(ct_eq(&sha256(b"rotated-password"), &digest));
    }
}
