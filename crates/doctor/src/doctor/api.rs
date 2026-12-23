use super::{Ctx, Outcome, Section};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const S: Section = Section::Api;

/// Local (container) qBittorrent WebUI port. Must match compose
/// `WEBUI_PORT=8081` (8080 is SABnzbd). Only the local-mode default:
/// external qBit is probed at its configured URL — see [`qbit_target`],
/// the one derivation the API probe and the wiring probe share, same
/// rules as reconcile.
pub const QBIT_WEBUI_PORT: u16 = 8081;

/// Where qBittorrent actually is, derived from config exactly as
/// reconcile derives it: local container on [`QBIT_WEBUI_PORT`], or
/// the external URL as entered (this-machine external qBit is commonly
/// `http://127.0.0.1:8080` — probing 8081 there checks the wrong
/// service and wiring to `host.containers.internal:8081` never lands).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct QbitTarget {
    /// Host as entered (`127.0.0.1` for local qBit).
    pub entered_host: String,
    /// Host doctor itself probes from the host: loopback for a
    /// this-machine target, the entered host for another machine.
    pub probe_host: String,
    pub port: u16,
    pub use_ssl: bool,
    /// qBit urlBase without surrounding slashes ("" if none).
    pub url_base: String,
    pub this_machine: bool,
    pub external: bool,
    /// Entered host is a private/local IP literal (not loopback):
    /// a this-machine candidate whose stored LAN IP may be stale
    /// (DHCP renumbered the host, e.g. entered 192.168.100.46, host
    /// now .50) — or another machine (NAS). Doctor probes both the
    /// entered address and loopback and lets the evidence decide;
    /// `this_machine` is only set when proven (see [`qbit_target`]).
    pub entered_private_ip: bool,
}

impl QbitTarget {
    fn local() -> Self {
        QbitTarget {
            entered_host: "127.0.0.1".to_string(),
            probe_host: "127.0.0.1".to_string(),
            port: QBIT_WEBUI_PORT,
            use_ssl: false,
            url_base: String::new(),
            this_machine: true,
            external: false,
            entered_private_ip: false,
        }
    }

    pub fn probe_authority(&self) -> String {
        authority(&self.probe_host, self.port)
    }

    pub fn version_path(&self) -> String {
        if self.url_base.is_empty() {
            "/api/v2/app/version".to_string()
        } else {
            format!("/{}/api/v2/app/version", self.url_base)
        }
    }

    pub fn login_path(&self) -> String {
        if self.url_base.is_empty() {
            "/api/v2/auth/login".to_string()
        } else {
            format!("/{}/api/v2/auth/login", self.url_base)
        }
    }

    /// WebUI root, for the unauthenticated identity probe: the
    /// login page qBittorrent serves there carries qBittorrent
    /// markers a bare 401/403 from some other service does not.
    pub fn root_path(&self) -> String {
        if self.url_base.is_empty() {
            "/".to_string()
        } else {
            format!("/{}/", self.url_base)
        }
    }

    /// Referer for the one login POST to `host`: qBittorrent's
    /// CSRF/host validation rejects logins whose Referer host does
    /// not match the Host header, so it is built from the exact
    /// host being posted to (never a different spelling).
    pub fn referer_for(&self, host: &str) -> String {
        if self.url_base.is_empty() {
            format!("http://{}/", authority(host, self.port))
        } else {
            format!("http://{}/{}/", authority(host, self.port), self.url_base)
        }
    }

    /// Host an Arr container must use for this target, from its
    /// network mode — reconcile's rule: the *local container* qBit
    /// is `qbittorrent` service DNS from a bridge Arr (gluetun
    /// carries the alias under VPN; the loopback-published port may
    /// not answer on the gateway under rootless pasta, so probing
    /// `host.containers.internal` here would FAIL a healthy stack
    /// reconcile wired by DNS), an external this-machine qBit is
    /// `host.containers.internal` from bridge, both are `127.0.0.1`
    /// from a host-net Arr, and another machine is used as entered
    /// either way.
    pub fn host_for_arr(&self, network_mode: &str) -> String {
        if !self.this_machine {
            self.entered_host.clone()
        } else if network_mode == "host" {
            "127.0.0.1".to_string()
        } else if self.external {
            "host.containers.internal".to_string()
        } else {
            "qbittorrent".to_string()
        }
    }
}

/// `host:port`, bracketing IPv6 hosts.
pub fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Same this-machine aliases reconcile/arr use.
pub fn is_this_machine(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "host.containers.internal" | "host.docker.internal"
    )
}

/// Loopback / RFC1918 / CGNAT / link-local / ULA IP literal. For
/// qBittorrent such an entered host is only a this-machine
/// candidate, never proof: a stored LAN IP goes stale when DHCP
/// renumbers the host (entered 192.168.100.46, host now .50 —
/// loopback answers, stored address times out), but the same
/// shape is a NAS qBittorrent on another machine. This-machine
/// treatment requires evidence (proven own address, or entered
/// probe fails while loopback answers); an entered address that
/// answers is used verbatim. Mirrors nyams-arr's
/// `is_private_or_local_ip` (doctor stays dependency-light).
pub fn is_private_or_local_ip(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let o = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        Ok(IpAddr::V6(ip)) => {
            let seg = ip.segments();
            ip.is_loopback()
                || ip.is_unspecified()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// This-machine candidate for qBittorrent: alias or private/local IP.
pub fn is_qbit_this_machine_candidate(host: &str) -> bool {
    is_this_machine(host) || is_private_or_local_ip(host)
}

/// Is `ip` still one of this host's own addresses? UDP-connect
/// trick: connect sends nothing, it only fixes the route; if the
/// source address is the destination itself, the address is ours.
/// Distinguishes a still-ours LAN IP (proxy/firewall timeout) from
/// a stale one (DHCP moved the host).
pub fn ip_is_own(ip: IpAddr) -> bool {
    let bind: IpAddr = if ip.is_ipv6() {
        match "::".parse() { Ok(v) => v, Err(_) => return false }
    } else {
        match "0.0.0.0".parse() { Ok(v) => v, Err(_) => return false }
    };
    let Ok(socket) = UdpSocket::bind((bind, 0)) else { return false };
    if socket.connect((ip, 9)).is_err() {
        return false;
    }
    socket.local_addr().is_ok_and(|a| a.ip() == ip)
}

/// Proxy variables present in a (name, value) list — pure core of
/// [`proxy_env_present`], for tests with the exact user fixture
/// (proxy on 127.0.0.1:7897, no_proxy covering localhost only).
pub fn proxy_env_set<'a>(vars: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
    vars.into_iter().any(|(k, v)| {
        matches!(
            k,
            "http_proxy" | "https_proxy" | "all_proxy"
                | "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY"
        ) && !v.trim().is_empty()
    })
}

/// Is a proxy set in this process environment? Doctor probes bypass
/// it always (raw TcpStream); this only feeds diagnosis messages.
pub fn proxy_env_present() -> bool {
    [
        "http_proxy", "https_proxy", "all_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    ]
    .iter()
    .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
}

/// Combined no_proxy/NO_PROXY value from the process environment.
pub fn no_proxy_value() -> String {
    ["no_proxy", "NO_PROXY"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .collect::<Vec<_>>()
        .join(",")
}

/// Does a `no_proxy` value bypass `host`? Exact, `.suffix`, `*`,
/// `192.168.*` wildcard and CIDR entries all count.
pub fn proxy_bypasses_host(no_proxy: &str, host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    no_proxy.split(',').any(|raw| {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            return false;
        }
        if entry == "*" || entry == host {
            return true;
        }
        if let Some(suffix) = entry.strip_prefix('.') {
            return host == suffix || host.ends_with(&entry);
        }
        if let Some(prefix) = entry.strip_suffix(".*") {
            return host.starts_with(&format!("{prefix}."));
        }
        if let Some((net, bits)) = entry.split_once('/') {
            if let (Ok(net), Ok(bits), Ok(ip)) = (
                net.parse::<std::net::Ipv4Addr>(),
                bits.parse::<u32>(),
                host.parse::<std::net::Ipv4Addr>(),
            ) {
                if bits <= 32 {
                    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                    return (u32::from(net) & mask) == (u32::from(ip) & mask);
                }
            }
        }
        false
    })
}

/// Derive the qBit target from `.env`. `Ok(None)` = disabled;
/// `Err(reason)` = enabled but unusable config (bad mode, external
/// without a URL, malformed URL) — reported, never probed at a
/// guessed 8081.
/// TCP connect probe for the evidence gate (raw socket: no proxy
/// env can hijack it, ~1500ms like reconcile).
fn tcp_answers(host: &str, port: u16) -> bool {
    let addrs: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(_) => return false,
    };
    addrs
        .iter()
        .any(|addr| TcpStream::connect_timeout(addr, Duration::from_millis(1500)).is_ok())
}

pub fn qbit_target(ctx: &Ctx) -> Result<Option<QbitTarget>, String> {
    qbit_target_with_probes(ctx, &tcp_answers)
}

/// [`qbit_target`] with the TCP probe injected, so the evidence
/// gate is testable without sockets: `answers(host, port)`.
pub fn qbit_target_with_probes(
    ctx: &Ctx,
    answers: &dyn Fn(&str, u16) -> bool,
) -> Result<Option<QbitTarget>, String> {
    if !ctx.enabled("QBITTORRENT_ENABLED", true) {
        return Ok(None);
    }
    match ctx
        .get("QBITTORRENT_MODE")
        .map(|m| m.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("" | "local") => Ok(Some(QbitTarget::local())),
        Some("external") => {
            let url = ctx.get("QBITTORRENT_EXTERNAL_URL").unwrap_or("").trim();
            if url.is_empty() {
                return Err(
                    "QBITTORRENT_MODE=external but QBITTORRENT_EXTERNAL_URL is not set"
                        .to_string(),
                );
            }
            let (host, port, use_ssl, url_base) =
                parse_qbit_url(url).map_err(|e| format!("QBITTORRENT_EXTERNAL_URL: {e}"))?;
            // Evidence gate, same as reconcile: this-machine only
            // when (a) proven (loopback alias or own interface IP)
            // over http, or (b) http private-IP candidate whose
            // entered host:port probe fails while loopback:port
            // answers (stale DHCP address). An entered address
            // that answers is another machine: probe/wire verbatim.
            // https is never rewritten (TLS name validation).
            let proven = is_this_machine(&host)
                || host.parse::<IpAddr>().is_ok_and(ip_is_own);
            let this_machine = if use_ssl {
                false
            } else if proven {
                true
            } else if is_private_or_local_ip(&host) && !answers(&host, port) {
                let loopback = if host.contains(':') { "::1" } else { "127.0.0.1" };
                answers(loopback, port)
            } else {
                false
            };
            let entered_private_ip =
                !use_ssl && is_private_or_local_ip(&host) && !is_this_machine(&host);
            Ok(Some(QbitTarget {
                probe_host: if this_machine {
                    "127.0.0.1".to_string()
                } else {
                    host.clone()
                },
                entered_host: host,
                port,
                use_ssl,
                url_base,
                this_machine,
                external: true,
                entered_private_ip,
            }))
        }
        Some(other) => Err(format!(
            "QBITTORRENT_MODE={other:?} is not \"local\" or \"external\""
        )),
    }
}

/// (host, port, use_ssl, url_base) from an http(s) URL; port defaults
/// to 80/443 by scheme, as reconcile does.
fn parse_qbit_url(url: &str) -> Result<(String, u16, bool, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url:?} is not an http:// or https:// URL"))?;
    let use_ssl = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return Err(format!("{url:?} is not an http:// or https:// URL")),
    };
    let (authority_part, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority_part = authority_part.rsplit('@').next().unwrap_or(authority_part);
    let (host, port) = if let Some(stripped) = authority_part.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("{url:?} has a malformed IPv6 host"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() => Some(parse_port(url, p)?),
            _ => None,
        };
        (host.to_string(), port)
    } else if authority_part.matches(':').count() > 1 {
        return Err(format!(
            "{url:?} has a malformed host (IPv6 addresses need [brackets])"
        ));
    } else {
        match authority_part.rsplit_once(':') {
            Some((host, p)) => (host.to_string(), Some(parse_port(url, p)?)),
            None => (authority_part.to_string(), None),
        }
    };
    if host.trim().is_empty() {
        return Err(format!("{url:?} has no host"));
    }
    let url_base = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/')
        .to_string();
    Ok((
        host.trim().to_string(),
        port.unwrap_or(if use_ssl { 443 } else { 80 }),
        use_ssl,
        url_base,
    ))
}

fn parse_port(url: &str, p: &str) -> Result<u16, String> {
    p.parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| format!("{url:?} has an invalid port {p:?}"))
}

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Diagnosed probe result: refused vs timeout vs answered is the
/// difference between "qBit down", "stale IP / firewall / proxy
/// hijack" and "ban", so doctor never collapses them into None.
/// `Unparseable` means something DID answer (a response was
/// received) but it was not parseable HTTP — reporting that as
/// "not reachable" is exactly the misdiagnosis this type prevents.
pub enum HttpProbe {
    Response(HttpResponse),
    Refused,
    Timeout,
    Unparseable,
    Other(String),
}

fn probe_error(e: &std::io::Error) -> HttpProbe {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::ConnectionRefused => HttpProbe::Refused,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => HttpProbe::Timeout,
        _ => HttpProbe::Other(e.to_string()),
    }
}

/// Minimal HTTP/1.1 GET over TcpStream, diagnosed. Raw socket: the
/// process proxy environment (http_proxy=127.0.0.1:7897 etc.) can
/// never hijack a doctor probe. Redirects are never followed
/// (API-key leak prevention). Hostnames resolve (external qBit on
/// another machine); each resolved address gets one connect attempt.
pub fn http_probe(host: &str, port: u16, path: &str, headers: &[(&str, &str)], timeout: Duration) -> HttpProbe {
    http_request("GET", host, port, path, headers, None, timeout)
}

/// The single qBittorrent login POST. Form-encoded credentials in
/// the body (never the URL), Referer matching the posted host.
/// Callers guarantee at most one call per doctor run: failed logins
/// count towards qBittorrent's IP ban, so there is no retry here
/// or anywhere above it.
pub fn http_post_form(
    host: &str,
    port: u16,
    path: &str,
    username: &str,
    password: &str,
    referer: &str,
    timeout: Duration,
) -> HttpProbe {
    let form = format!(
        "username={}&password={}",
        form_encode(username),
        form_encode(password)
    );
    // Origin is scheme://authority of the Referer (same host:port
    // being posted to): qBittorrent's CSRF check compares both
    // against the Host header and rejects logins missing either.
    let origin = referer
        .split_once("://")
        .map(|(scheme, rest)| {
            format!("{scheme}://{}", rest.split('/').next().unwrap_or(rest))
        })
        .unwrap_or_default();
    http_request(
        "POST",
        host,
        port,
        path,
        &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Referer", referer),
            ("Origin", &origin),
        ],
        Some(&form),
        timeout,
    )
}

fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn http_request(
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> HttpProbe {
    let addrs: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(e) => return HttpProbe::Other(format!("resolve {host}: {e}")),
    };
    if addrs.is_empty() {
        return HttpProbe::Other(format!("resolve {host}: no addresses"));
    }
    let mut stream = None;
    let mut last_err = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let Some(mut stream) = stream else {
        return last_err.as_ref().map_or_else(
            || HttpProbe::Other("connect failed".to_string()),
            probe_error,
        );
    };
    if let Err(e) = stream.set_read_timeout(Some(timeout)) {
        return probe_error(&e);
    }
    if let Err(e) = stream.set_write_timeout(Some(timeout)) {
        return probe_error(&e);
    }
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        authority(host, port)
    );
    for (k, v) in headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    if let Some(body) = body {
        let _ = write!(req, "Content-Length: {}\r\n", body.len());
    }
    req.push_str("\r\n");
    if let Some(body) = body {
        req.push_str(body);
    }
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return probe_error(&e);
    }
    read_response(&mut stream)
}

/// Read one HTTP response, honouring its framing instead of
/// waiting for EOF. The old read-to-EOF probe reported a false
/// timeout against a healthy qBittorrent: its 204 login success
/// (and other keep-alive answers) carries `Content-Length: 0`, so
/// curl returns at once, but the connection stays open and the
/// read blocked until the probe timeout discarded the complete
/// response already received. A response is complete at its
/// headers for 204/304, after `Content-Length` body bytes, or at
/// the terminal chunk; only an unframed body needs EOF. A timeout
/// after complete headers still yields the response — the status
/// was received, reporting "timeout" would be a lie.
fn read_response(stream: &mut TcpStream) -> HttpProbe {
    const CAP: usize = 256 * 1024;
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if response_complete(&raw) || raw.len() >= CAP {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break, // EOF: whatever arrived is the response
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) => {
                // Salvage a response whose headers fully arrived
                // before the error/timeout; only a probe with no
                // complete header block is a transport failure.
                if header_end(&raw).is_some() {
                    break;
                }
                if raw.is_empty() {
                    return probe_error(&e);
                }
                break;
            }
        }
    }
    if raw.is_empty() {
        // Connected, then closed without a byte: no response was
        // received, but it is not a refusal either.
        return HttpProbe::Other("connection closed without a response".to_string());
    }
    match parse_response(&String::from_utf8_lossy(&raw)) {
        Some(resp) => HttpProbe::Response(resp),
        None => HttpProbe::Unparseable,
    }
}

/// Byte offset just past the header block (`\r\n\r\n` or `\n\n`).
/// Byte search, not lossy-text search: replacement characters
/// would shift offsets on a non-UTF-8 body.
fn header_end(raw: &[u8]) -> Option<usize> {
    let find = |needle: &[u8]| {
        raw.windows(needle.len())
            .position(|w| w == needle)
            .map(|i| i + needle.len())
    };
    match (find(b"\r\n\r\n"), find(b"\n\n")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Is a complete response already buffered, per its own framing?
fn response_complete(raw: &[u8]) -> bool {
    let Some(end) = header_end(raw) else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..end]);
    let Some(status) = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
    else {
        return false;
    };
    // No body by definition, whatever Content-Length claims.
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return true;
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => content_length = value.trim().parse().ok(),
            "transfer-encoding" => {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    let body = &raw[end..];
    if chunked {
        return chunked_complete(body);
    }
    match content_length {
        Some(len) => body.len() >= len,
        // Unframed body: only EOF (or the cap) ends it.
        None => false,
    }
}

/// Terminal `0` chunk (plus optional trailers) fully buffered?
fn chunked_complete(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let mut rest: &str = &text;
    loop {
        let Some((size_line, after)) = rest.split_once('\n') else {
            return false;
        };
        let Ok(size) =
            usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("").trim(), 16)
        else {
            return false;
        };
        if size == 0 {
            // Trailers end at a blank line; a bare final CRLF is
            // the common no-trailer form.
            return after.is_empty()
                || after.starts_with('\n')
                || after.starts_with("\r\n")
                || after.contains("\n\n")
                || after.contains("\r\n\r\n");
        }
        if after.get(..size).is_none() {
            return false;
        }
        let Some(next) = after[size..]
            .strip_prefix("\r\n")
            .or_else(|| after[size..].strip_prefix('\n'))
        else {
            return false;
        };
        rest = next;
    }
}

pub fn http_get(host: &str, port: u16, path: &str, headers: &[(&str, &str)], timeout: Duration) -> Option<HttpResponse> {
    match http_probe(host, port, path, headers, timeout) {
        HttpProbe::Response(resp) => Some(resp),
        _ => None,
    }
}

pub fn parse_response(raw: &str) -> Option<HttpResponse> {
    let (head, body) = match raw.split_once("\r\n\r\n") {
        Some((head, body)) => (head, body),
        None => match raw.split_once("\n\n") {
            Some((head, body)) => (head, body),
            None => (raw, ""),
        },
    };
    let status: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
    // 204/304 carry no body by definition (qBittorrent 5.2+ login
    // success is a bare 204); anything buffered past the headers
    // is not part of this response.
    if status == 204 || status == 304 {
        return Some(HttpResponse {
            status,
            body: String::new(),
        });
    }
    // A chunked `Fails.`/`Ok.` login body must classify as itself,
    // not as chunk framing around it.
    let chunked = head.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        dechunk(body).unwrap_or_else(|| body.to_string())
    } else {
        // Honour Content-Length: bytes past it belong to the next
        // response on a keep-alive connection, not this body.
        let content_length = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        });
        match content_length {
            Some(len) => body
                .get(..len.min(body.len()))
                .unwrap_or(body)
                .to_string(),
            None => body.to_string(),
        }
    };
    Some(HttpResponse { status, body })
}

fn dechunk(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, after) = rest.split_once('\n')?;
        let size = usize::from_str_radix(size_line.trim().split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        let chunk = after.get(..size)?;
        out.push_str(chunk);
        rest = after[size..].strip_prefix("\r\n").or_else(|| after[size..].strip_prefix('\n'))?;
    }
}

/// Extract a top-level-ish string field from JSON without a JSON dep.
/// Good enough for identity fields (`appName`); never used for secrets.
pub fn json_string(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let start = body.find(&pat)? + pat.len();
    let rest = body[start..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

pub struct ArrService {
    pub name: &'static str,
    pub port: u16,
    pub api: &'static str,
    pub key_env: &'static str,
    pub enabled_env: &'static str,
    pub default_enabled: bool,
    pub mode_env: &'static str,
    pub external_url_env: &'static str,
    pub external_key_env: &'static str,
}

pub const ARR: &[ArrService] = &[
    ArrService {
        name: "sonarr", port: 8989, api: "v3", key_env: "SONARR_API_KEY",
        enabled_env: "SONARR_ENABLED", default_enabled: true,
        mode_env: "SONARR_MODE", external_url_env: "SONARR_EXTERNAL_URL",
        external_key_env: "SONARR_EXTERNAL_API_KEY",
    },
    ArrService {
        name: "radarr", port: 7878, api: "v3", key_env: "RADARR_API_KEY",
        enabled_env: "RADARR_ENABLED", default_enabled: true,
        mode_env: "RADARR_MODE", external_url_env: "RADARR_EXTERNAL_URL",
        external_key_env: "RADARR_EXTERNAL_API_KEY",
    },
    ArrService {
        name: "lidarr", port: 8686, api: "v1", key_env: "LIDARR_API_KEY",
        enabled_env: "LIDARR_ENABLED", default_enabled: false,
        mode_env: "LIDARR_MODE", external_url_env: "LIDARR_EXTERNAL_URL",
        external_key_env: "LIDARR_EXTERNAL_API_KEY",
    },
    ArrService {
        name: "prowlarr", port: 9696, api: "v1", key_env: "PROWLARR_API_KEY",
        enabled_env: "PROWLARR_ENABLED", default_enabled: true,
        mode_env: "PROWLARR_MODE", external_url_env: "EXTERNAL_PROWLARR_URL",
        external_key_env: "EXTERNAL_PROWLARR_API_KEY",
    },
];

/// Where one Arr app is probed, derived from config. Disabled apps are
/// never probed (Lidarr defaults disabled: probing it FAILed every
/// correct default install); external apps are probed at their
/// configured URL, never at the local container port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrTarget {
    Disabled,
    Local,
    External { host: String, port: u16, use_ssl: bool, url_base: String },
    /// Enabled but unusable config; reported, never probed at a guess.
    Broken(String),
}

pub fn arr_target(ctx: &Ctx, svc: &ArrService) -> ArrTarget {
    if !ctx.enabled(svc.enabled_env, svc.default_enabled) {
        return ArrTarget::Disabled;
    }
    match ctx.get(svc.mode_env).map(|m| m.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "local") => ArrTarget::Local,
        Some("external") => {
            let url = ctx.get(svc.external_url_env).unwrap_or("").trim();
            if url.is_empty() {
                return ArrTarget::Broken(format!(
                    "{}=external but {} is not set", svc.mode_env, svc.external_url_env
                ));
            }
            match parse_qbit_url(url) {
                Ok((host, port, use_ssl, url_base)) => {
                    let host = if is_this_machine(&host) { "127.0.0.1".to_string() } else { host };
                    ArrTarget::External { host, port, use_ssl, url_base }
                }
                Err(e) => ArrTarget::Broken(format!("{}: {e}", svc.external_url_env)),
            }
        }
        Some(other) => ArrTarget::Broken(format!(
            "{}={other:?} is not \"local\" or \"external\"", svc.mode_env
        )),
    }
}

/// Identity + health, not port-open. 401 fails fast (no retry loop —
/// Python's 15x2s "not reachable" hid API-key mismatch).
pub fn arr_outcome(svc: &ArrService, resp: Option<HttpResponse>) -> Outcome {
    arr_outcome_at(svc, resp, &authority("127.0.0.1", svc.port))
}

pub fn arr_outcome_at(svc: &ArrService, resp: Option<HttpResponse>, at: &str) -> Outcome {
    let id = format!("api.{}", svc.name);
    match resp {
        None => Outcome::fail(
            id,
            S,
            format!("{} not reachable on {at}", svc.name),
            format!("nyams logs {} ; nyams start", svc.name),
        ),
        Some(r) if r.status == 401 || r.status == 403 => Outcome::fail(
            id,
            S,
            format!("{} {} API key mismatch", svc.name, r.status),
            "nyams start (auto-reconcile rewrites the API key from .env)",
        ),
        Some(r) if r.status == 200 => {
            match json_string(&r.body, "appName") {
                Some(app) if app.eq_ignore_ascii_case(svc.name) => {
                    Outcome::pass(id, S, format!("{} API ok", svc.name))
                }
                Some(app) => Outcome::fail(
                    id,
                    S,
                    format!("{at} is {app}, expected {}", svc.name),
                    "check port assignments in dashboard Configuration",
                ),
                None => Outcome::warn(
                    id,
                    S,
                    format!("{} answered 200 without appName identity", svc.name),
                    "check the service on that port is really the Arr app",
                ),
            }
        }
        Some(r) => Outcome::fail(
            id,
            S,
            format!("{} HTTP {} from system/status", svc.name, r.status),
            format!("nyams logs {}", svc.name),
        ),
    }
}

pub fn arr_services(ctx: &Ctx) -> Vec<Outcome> {
    // Parallel probes, 2s each, bounded total. Disabled = SKIP row,
    // external = probed at the external URL with the external key.
    std::thread::scope(|scope| {
        let handles: Vec<_> = ARR
            .iter()
            .map(|svc| {
                scope.spawn(move || {
                    let id = format!("api.{}", svc.name);
                    match arr_target(ctx, svc) {
                        ArrTarget::Disabled => Outcome::skip(
                            id, S,
                            format!("{} disabled ({}=false)", svc.name, svc.enabled_env),
                        ),
                        ArrTarget::Broken(reason) => Outcome::fail(
                            id, S, reason,
                            "fix the mode/URL in dashboard Configuration, then nyams start",
                        ),
                        ArrTarget::Local => {
                            let key = ctx.get(svc.key_env).unwrap_or("");
                            let path = format!("/api/{}/system/status", svc.api);
                            let resp = http_get(
                                "127.0.0.1", svc.port, &path,
                                &[("X-Api-Key", key)], ctx.probe_timeout,
                            );
                            arr_outcome(svc, resp)
                        }
                        ArrTarget::External { host, port, use_ssl, url_base } => {
                            let at = authority(&host, port);
                            if use_ssl {
                                // Doctor's probe is plain HTTP; a TLS
                                // endpoint would only produce a misleading
                                // "not reachable" (reconcile talks TLS).
                                return Outcome::skip(
                                    id, S,
                                    format!("external {} at https://{at} not probed from host (no TLS in doctor)", svc.name),
                                );
                            }
                            let key = ctx.get(svc.external_key_env).unwrap_or("");
                            let base = if url_base.is_empty() { String::new() } else { format!("/{url_base}") };
                            let path = format!("{base}/api/{}/system/status", svc.api);
                            let resp = http_get(
                                &host, port, &path,
                                &[("X-Api-Key", key)], ctx.probe_timeout,
                            );
                            arr_outcome_at(svc, resp, &at)
                        }
                    }
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

/// Exact fix for a proven IP ban, shared by api.qbit and wiring.
pub const QBIT_BAN_FIX: &str = "restart qBittorrent to clear ban, then nyams start \
    (fix the credentials in dashboard/.env first if they are wrong; \
    doctor does not retry logins)";

/// qBittorrent's ban body: "Your IP address has been banned after
/// too many failed authentication attempts." A bare 403 without it
/// is auth-required (or host validation), NOT a proven ban — the
/// two have opposite fixes, so they are never merged.
pub fn is_qbit_banned_body(body: &str) -> bool {
    body.to_ascii_lowercase().contains("banned")
}

/// Identity proof from the unauthenticated WebUI root: qBittorrent
/// serves its login page there (`<title>qBittorrent Web UI</title>`,
/// `login.css`/`login.js`, `id="loginform"`). A bare 401/403 on
/// the version endpoint is NOT identity — any squatter service can
/// answer that, and doctor must not send the qBittorrent password
/// to an unproven service. Require the qBittorrent name plus a
/// login-page marker, so a page merely mentioning qBittorrent
/// does not qualify.
pub fn is_qbit_login_page(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("qbittorrent")
        && (lower.contains("loginform")
            || lower.contains("login.css")
            || lower.contains("login.js")
            || lower.contains("/api/v2/auth/login"))
}

/// Did this root probe prove the service is qBittorrent's WebUI?
pub fn qbit_identity_proven(probe: &HttpProbe) -> bool {
    matches!(probe, HttpProbe::Response(r) if r.status == 200 && is_qbit_login_page(&r.body))
}

/// A login doctor verified this run (200 `Ok.` or 204), recorded
/// so the wiring check can PASS its unauthenticated 401/403
/// instead of WARNing "identity unproven" about a service whose
/// identity and credentials api.qbit just proved. The two checks
/// run in parallel with no shared context field (adding one would
/// break every `Ctx` literal), so the verdict lives in a
/// thread-local: `run_all` runs wiring after api.qbit and hands
/// the verdict to the wiring threads; direct sequential callers on one
/// thread see it too. It is reset at the start of every doctor
/// run and matched against the wiring target, so a stale verdict
/// from another target/run never PASSes wiring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QbitLoginVerdict {
    pub entered_host: String,
    pub port: u16,
    pub url_base: String,
    pub this_machine: bool,
}

impl QbitLoginVerdict {
    fn of(target: &QbitTarget) -> Self {
        QbitLoginVerdict {
            entered_host: target.entered_host.clone(),
            port: target.port,
            url_base: target.url_base.clone(),
            this_machine: target.this_machine,
        }
    }

    /// Does this verdict cover `target` (same configured qBit)?
    pub fn covers(&self, target: &QbitTarget) -> bool {
        self.port == target.port
            && self.url_base == target.url_base
            && (self.entered_host == target.entered_host
                || (self.this_machine && target.this_machine))
    }
}

thread_local! {
    static QBIT_LOGIN_VERDICT: std::cell::RefCell<Option<QbitLoginVerdict>> =
        const { std::cell::RefCell::new(None) };
}

pub fn reset_qbit_login_verdict() {
    QBIT_LOGIN_VERDICT.with(|v| *v.borrow_mut() = None);
}

pub fn qbit_login_verdict() -> Option<QbitLoginVerdict> {
    QBIT_LOGIN_VERDICT.with(|v| v.borrow().clone())
}

pub fn set_qbit_login_verdict(verdict: Option<QbitLoginVerdict>) {
    QBIT_LOGIN_VERDICT.with(|v| *v.borrow_mut() = verdict);
}

fn record_login_verified(target: &QbitTarget) {
    set_qbit_login_verdict(Some(QbitLoginVerdict::of(target)));
}

/// Mismatch hints from a host-local `qBittorrent.conf` (detected
/// by nyams-config; the password hash is never extracted there,
/// so it cannot appear here) against what nyams is configured
/// with. Only meaningful for an external qBittorrent on this
/// machine — a local container's or another machine's qBittorrent
/// has its own conf, and comparing against this host's file would
/// mislead — so callers gate on that and this returns no hints
/// otherwise. `auth_required` is the version probe's evidence,
/// for the localhost-bypass comparison. Malformed conf values
/// (recorded as warnings by the parser) suppress the hint for
/// that key: the effective value would be a guessed default.
pub fn qbit_conf_hints(
    conf: &nyams_config::QbittorrentLocalConfig,
    target: &QbitTarget,
    configured_username: Option<&str>,
    auth_required: bool,
) -> Vec<String> {
    if !target.external || !target.this_machine {
        return Vec::new();
    }
    let malformed = |key: &str| conf.warnings.iter().any(|w| w.contains(key));
    let at = conf.path.display();
    let mut hints = Vec::new();
    if let Some(user) = configured_username.map(str::trim).filter(|u| !u.is_empty()) {
        if !malformed("WebUI\\Username") && !conf.username_matches(user) {
            hints.push(format!(
                "qBittorrent.conf at {at} expects WebUI username {:?} but nyams is \
                 configured with {user:?} (QBITTORRENT_EXTERNAL_USERNAME)",
                conf.effective_username()
            ));
        }
    }
    if !malformed("WebUI\\Port") && !conf.port_matches(target.port) {
        hints.push(format!(
            "qBittorrent.conf at {at} sets WebUI port {} but nyams probes {} \
             (QBITTORRENT_EXTERNAL_URL)",
            conf.effective_port(),
            target.port
        ));
    }
    if !malformed("WebUI\\Address") {
        let bind = conf.effective_address();
        if matches!(bind, "127.0.0.1" | "::1" | "localhost") {
            hints.push(format!(
                "qBittorrent.conf at {at} binds the WebUI to loopback only ({bind}); \
                 Arr containers reaching it via host.containers.internal cannot \
                 connect — set the WebUI bind address to *"
            ));
        } else if !matches!(bind, "*" | "0.0.0.0" | "::") {
            hints.push(format!(
                "qBittorrent.conf at {at} binds the WebUI to {bind} only; loopback \
                 and Arr-container (host.containers.internal) probes may not reach \
                 it — set the WebUI bind address to *"
            ));
        }
    }
    if auth_required && !malformed("WebUI\\LocalHostAuth") {
        if conf.bypass_localhost_auth() {
            hints.push(format!(
                "qBittorrent.conf at {at} has localhost auth bypass ON \
                 (WebUI\\LocalHostAuth=false) but the probe still got \
                 auth-required; the conf may not be applied yet (restart \
                 qBittorrent) or the answering service is a different instance"
            ));
        } else {
            hints.push(format!(
                "qBittorrent.conf at {at} requires auth even from localhost \
                 (localhost bypass off), so the configured credentials must \
                 match qBittorrent's"
            ));
        }
    }
    hints
}

/// Append conf hints to a non-PASS outcome's detail. PASS rows
/// stay clean: a stale conf next to a verified login is not a
/// finding, and doctor has no permanent-noise rows.
fn append_conf_hints(outcome: &mut Outcome, hints: &[String]) {
    if outcome.status == super::Status::Pass || hints.is_empty() {
        return;
    }
    outcome.detail.push_str("; ");
    outcome.detail.push_str(&hints.join("; "));
}

/// Credentials doctor may use for its one login attempt, derived
/// exactly as reconcile derives them: ONE canonical password,
/// QBITTORRENT_PASSWORD, in both modes — local qBit user is `admin`,
/// external user is QBITTORRENT_EXTERNAL_USERNAME. Doctor reads the
/// raw `.env`, which may predate the start/save migration, so the
/// legacy QBITTORRENT_EXTERNAL_PASSWORD alias is honoured as a
/// fallback only when the canonical field is empty/absent; when
/// both are set and differ the canonical field wins (same precedence
/// as config load). `None` when not completely configured — an
/// empty login is never tried (it would only count towards a ban).
pub fn qbit_credentials(ctx: &Ctx, target: &QbitTarget) -> Option<(String, String)> {
    let pass = match ctx.get("QBITTORRENT_PASSWORD").unwrap_or("") {
        "" => ctx.get("QBITTORRENT_EXTERNAL_PASSWORD").unwrap_or(""),
        canonical => canonical,
    };
    if pass.is_empty() {
        return None;
    }
    if target.external {
        let user = ctx.get("QBITTORRENT_EXTERNAL_USERNAME").unwrap_or("").trim();
        if user.is_empty() {
            None
        } else {
            Some((user.to_string(), pass.to_string()))
        }
    } else {
        Some(("admin".to_string(), pass.to_string()))
    }
}

fn qbit_cred_env_names(target: &QbitTarget) -> &'static str {
    if target.external {
        "QBITTORRENT_EXTERNAL_USERNAME/QBITTORRENT_PASSWORD"
    } else {
        "QBITTORRENT_PASSWORD (username admin)"
    }
}

fn qbit_auth_fix(target: &QbitTarget) -> String {
    format!(
        "fix the qBittorrent credentials in dashboard/.env ({}), then nyams start; \
         doctor made one login attempt and did not retry",
        qbit_cred_env_names(target)
    )
}

fn qbit_banned_outcome(at: &str) -> Outcome {
    Outcome::fail(
        "api.qbit",
        S,
        format!(
            "qBittorrent reachable at {at} but this IP is banned \
             (403 banned after too many failed logins); login not retried"
        ),
        QBIT_BAN_FIX,
    )
}

/// Login-failure cooldown shared with reconcile via
/// `qbit-state.json` in the install dir. Reconcile records
/// rejected (15m) / banned (60m) logins by credential
/// fingerprint and refuses to re-login inside the cooldown;
/// doctor used to ignore that file and spend a login every run,
/// so repeated `nyams doctor` with a wrong password walked
/// straight into the IP ban reconcile exists to prevent, and a
/// doctor failure was never recorded for the next `nyams start`.
/// Doctor is std-only (no serde/SHA-512 for the fingerprint), so
/// it matches records by `verifyBase` — conservative: any recent
/// failure for this qBittorrent suppresses doctor's login even
/// if the password was since fixed (the outcome says so, and
/// `nyams start` still retries immediately on a credential
/// change because reconcile matches the fingerprint). Doctor
/// records its own rejected/banned login the same way, as a
/// `doctor:<verifyBase>` fingerprint record reconcile's loader
/// keeps/prunes/clears by verifyBase like any other, and
/// reconcile honours a doctor-recorded ban (IP-level) before
/// spending its own login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QbitCooldownKind {
    Rejected,
    Banned,
}

impl QbitCooldownKind {
    fn as_str(self) -> &'static str {
        match self {
            QbitCooldownKind::Rejected => "rejected",
            QbitCooldownKind::Banned => "banned",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "rejected" => Some(QbitCooldownKind::Rejected),
            "banned" => Some(QbitCooldownKind::Banned),
            _ => None,
        }
    }
    fn cooldown_secs(self) -> u64 {
        match self {
            QbitCooldownKind::Rejected => 15 * 60,
            QbitCooldownKind::Banned => 60 * 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QbitCooldown {
    pub kind: QbitCooldownKind,
    pub remaining_secs: u64,
    pub verify_base: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `verifyBase` spellings reconcile may have recorded for this
/// target: loopback-normalised for this-machine, the entered URL
/// verbatim for another machine, plus the normalised entered
/// base. Doctor's own records use the probe-host base.
pub fn qbit_verify_bases(ctx: &Ctx, target: &QbitTarget) -> Vec<String> {
    let scheme = if target.use_ssl { "https" } else { "http" };
    let base = |host: &str| {
        if target.url_base.is_empty() {
            format!("{scheme}://{}", authority(host, target.port))
        } else {
            format!(
                "{scheme}://{}/{}",
                authority(host, target.port),
                target.url_base
            )
        }
    };
    let mut bases = vec![base(&target.probe_host), base(&target.entered_host)];
    if target.this_machine || target.entered_private_ip {
        bases.push(base("127.0.0.1"));
    }
    if let Some(url) = ctx.get("QBITTORRENT_EXTERNAL_URL") {
        let url = url.trim().trim_end_matches('/');
        if !url.is_empty() {
            bases.push(url.to_string());
        }
    }
    bases.sort();
    bases.dedup();
    bases
}

/// Minimal JSON string-field extraction from one object text
/// (std-only; the state file shape is ours). Handles `\"`/`\\`
/// escapes in the value; other escapes are kept verbatim, which
/// only ever makes a verifyBase not match (fail-open to one
/// login, never a false cooldown).
fn json_string_field(object: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let after_key = &object[object.find(&needle)? + needle.len()..];
    let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
    let mut chars = after_colon.strip_prefix('"')?.chars();
    let mut value = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                '"' => value.push('"'),
                '\\' => value.push('\\'),
                '/' => value.push('/'),
                other => {
                    value.push('\\');
                    value.push(other);
                }
            },
            ch => value.push(ch),
        }
    }
}

fn json_u64_field(object: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let after_key = &object[object.find(&needle)? + needle.len()..];
    let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Object substrings of a JSON text (brace-matched, string-aware).
/// The outer object is included; its first verifyBase/kind/atUnix
/// are the first record's, and inner record objects are scanned
/// separately, so an active later record is still found.
fn json_objects(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for start in 0..bytes.len() {
        if bytes[start] != b'{' {
            continue;
        }
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escaped = false;
        for end in start..bytes.len() {
            let b = bytes[end];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        out.push(&text[start..=end]);
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// Active cooldown in `qbit-state.json` text for any of `bases`.
/// Pure core for tests. Future-dated records (clock moved) and
/// expired records do not suppress a login.
pub fn qbit_cooldown_in_state(
    text: &str,
    bases: &[String],
    now: u64,
) -> Option<QbitCooldown> {
    let mut best: Option<QbitCooldown> = None;
    for object in json_objects(text) {
        let (Some(verify_base), Some(kind), Some(at_unix)) = (
            json_string_field(object, "verifyBase"),
            json_string_field(object, "kind")
                .and_then(|k| QbitCooldownKind::parse(&k)),
            json_u64_field(object, "atUnix"),
        ) else {
            continue;
        };
        if !bases.iter().any(|b| b == &verify_base) {
            continue;
        }
        if at_unix > now.saturating_add(300) {
            continue;
        }
        let elapsed = now.saturating_sub(at_unix);
        let cooldown = kind.cooldown_secs();
        if elapsed >= cooldown {
            continue;
        }
        let candidate = QbitCooldown {
            kind,
            remaining_secs: cooldown - elapsed,
            verify_base,
        };
        if best
            .as_ref()
            .map_or(true, |b| candidate.remaining_secs > b.remaining_secs)
        {
            best = Some(candidate);
        }
    }
    best
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => { use std::fmt::Write as _; let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out
}

/// State-file text with doctor's failure record added, preserving
/// everything else (applied-client fingerprints included) by
/// textual insertion into `loginFailures`. `None` = do not write
/// (corrupt/unexpected shape, or an active cooldown for this base
/// already covers it — never clobber reconcile's state).
pub fn qbit_state_with_doctor_record(
    text: Option<&str>,
    verify_base: &str,
    kind: QbitCooldownKind,
    now: u64,
) -> Option<String> {
    if let Some(existing) = text {
        if qbit_cooldown_in_state(existing, &[verify_base.to_string()], now).is_some() {
            return None;
        }
    }
    let record = format!(
        "{{\"fingerprint\":\"doctor:{}\",\"verifyBase\":\"{}\",\"kind\":\"{}\",\"atUnix\":{now}}}",
        json_escape(verify_base),
        json_escape(verify_base),
        kind.as_str()
    );
    let Some(existing) = text.filter(|t| !t.trim().is_empty()) else {
        return Some(format!(
            "{{\"version\":1,\"loginFailures\":[{record}],\"appliedClients\":{{}}}}"
        ));
    };
    // Insert into the existing loginFailures array.
    if let Some(key_at) = existing.find("\"loginFailures\"") {
        let after = &existing[key_at..];
        if let Some(open_rel) = after.find('[') {
            let open = key_at + open_rel;
            // Matching ']', string-aware (IPv6 verifyBase has ']').
            let bytes = existing.as_bytes();
            let mut depth = 0i32;
            let mut in_string = false;
            let mut escaped = false;
            for end in open..bytes.len() {
                let b = bytes[end];
                if in_string {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                    continue;
                }
                match b {
                    b'"' => in_string = true,
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            let inner = existing[open + 1..end].trim();
                            let sep = if inner.is_empty() { "" } else { "," };
                            return Some(format!(
                                "{}{sep}{record}{}",
                                &existing[..end],
                                &existing[end..]
                            ));
                        }
                    }
                    _ => {}
                }
            }
            return None;
        }
        return None;
    }
    // No loginFailures key: add it to the top-level object.
    let trimmed = existing.trim_end();
    let close = trimmed.rfind('}')?;
    let inner = trimmed[..close].trim_end();
    let sep = if inner.ends_with('{') { "" } else { "," };
    Some(format!(
        "{inner}{sep}\"loginFailures\":[{record}]}}"
    ))
}

fn qbit_state_path(ctx: &Ctx) -> Option<std::path::PathBuf> {
    if ctx.install_dir.as_os_str().is_empty() || !ctx.install_dir.is_dir() {
        return None;
    }
    Some(ctx.install_dir.join("qbit-state.json"))
}

/// Active cooldown for this target from the on-disk state file.
fn qbit_cooldown(ctx: &Ctx, target: &QbitTarget) -> Option<QbitCooldown> {
    let path = qbit_state_path(ctx)?;
    let text = std::fs::read_to_string(path).ok()?;
    qbit_cooldown_in_state(&text, &qbit_verify_bases(ctx, target), now_unix())
}

/// Record doctor's rejected/banned login so the next doctor run
/// (and reconcile's prune/clear logic) sees the cooldown.
/// Best-effort, atomic tmp+rename, 0600, never through a symlink,
/// never creates the install dir.
fn record_qbit_cooldown(ctx: &Ctx, target: &QbitTarget, kind: QbitCooldownKind) {
    let Some(path) = qbit_state_path(ctx) else {
        return;
    };
    if std::fs::symlink_metadata(&path)
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return;
    }
    let existing = std::fs::read_to_string(&path).ok();
    let bases = qbit_verify_bases(ctx, target);
    // Record under the probe-host base (first candidate is the
    // sorted list; prefer the exact probe base when present).
    let scheme = if target.use_ssl { "https" } else { "http" };
    let probe_base = if target.url_base.is_empty() {
        format!("{scheme}://{}", target.probe_authority())
    } else {
        format!("{scheme}://{}/{}", target.probe_authority(), target.url_base)
    };
    let verify_base = if bases.iter().any(|b| b == &probe_base) {
        probe_base
    } else {
        bases.into_iter().next().unwrap_or(probe_base)
    };
    let Some(updated) =
        qbit_state_with_doctor_record(existing.as_deref(), &verify_base, kind, now_unix())
    else {
        return;
    };
    let tmp = ctx
        .install_dir
        .join(format!(".qbit-state.json.tmp-{}", std::process::id()));
    let write = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(updated.as_bytes())?;
        file.sync_all()
    })();
    if write.is_err() || std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Failure kind to record from a finished api.qbit outcome, if
/// doctor's login (or a proven ban) just failed. Version-200 /
/// verified / unreachable outcomes record nothing.
fn doctor_login_failure_kind(outcome: &Outcome) -> Option<QbitCooldownKind> {
    if outcome.detail.contains("login failed (Fails.)")
        || outcome.detail.contains("login failed (HTTP 401)")
    {
        Some(QbitCooldownKind::Rejected)
    } else if outcome.detail.contains("this IP is banned") {
        Some(QbitCooldownKind::Banned)
    } else {
        None
    }
}

/// Whether/how doctor may spend its one login attempt.
enum QbitCreds<'a> {
    Configured(&'a str, &'a str),
    /// No complete credentials configured.
    Missing,
    /// Credentials exist (or are unknown to this probe) but must
    /// not be sent here; the phrase says why.
    NotAttempted(&'a str),
    /// The service answered 401/403 but its qBittorrent identity
    /// is unproven (no login-page fingerprint): credentials must
    /// not be sent to it, whatever is configured.
    UnprovenIdentity,
    /// A recent rejected/banned login for this qBittorrent is in
    /// cooldown (qbit-state.json): doctor must not spend another
    /// login attempt towards the ban.
    Cooldown(QbitCooldown),
}

/// Classify the single login attempt's result. Every arm says
/// "reachable": the version probe already got an HTTP answer, so
/// "not reachable" would be a lie in all of them.
fn qbit_login_outcome(
    target: &QbitTarget,
    at: &str,
    version_status: u16,
    login: &HttpProbe,
) -> Outcome {
    match login {
        HttpProbe::Response(r) if r.status == 403 && is_qbit_banned_body(&r.body) => {
            qbit_banned_outcome(at)
        }
        // Login success, both contracts: pre-5.2 answers 200
        // `Ok.`, 5.2+ answers a bare 204 No Content (empty body,
        // session cookie). Treating 204 as unverified was the
        // false-WARN/timeout against a healthy qBittorrent.
        HttpProbe::Response(r)
            if r.status == 204 || (r.status == 200 && r.body.trim() == "Ok.") =>
        {
            record_login_verified(target);
            Outcome::pass(
                "api.qbit",
                S,
                format!(
                    "qBittorrent reachable at {at}; login verified \
                     (one attempt, HTTP {}; version probe answered \
                     {version_status}, auth required)",
                    r.status
                ),
            )
        }
        HttpProbe::Response(r) if r.status == 200 && r.body.trim() == "Fails." => {
            Outcome::fail(
                "api.qbit",
                S,
                format!(
                    "qBittorrent reachable at {at} but login failed (Fails.): \
                     credentials rejected"
                ),
                qbit_auth_fix(target),
            )
        }
        HttpProbe::Response(r) if r.status == 401 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent reachable at {at} but login failed (HTTP 401): \
                 credentials rejected"
            ),
            qbit_auth_fix(target),
        ),
        HttpProbe::Response(r) if r.status == 403 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent reachable at {at} but login answered 403 without a ban \
                 notice (host-header/CSRF validation, or an unlabelled ban)"
            ),
            "check qBittorrent Web UI host-header validation / allowed hosts, or \
             restart qBittorrent to clear ban, then nyams start",
        ),
        HttpProbe::Response(r) if r.status == 200 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "something reachable at {at} answered the login POST with 200 but \
                 neither Ok. nor Fails.; not a proven qBittorrent login endpoint"
            ),
            "check QBITTORRENT_EXTERNAL_URL / port assignments in dashboard Configuration",
        ),
        HttpProbe::Response(r) => Outcome::warn(
            "api.qbit",
            S,
            format!(
                "qBittorrent reachable at {at} (version probe HTTP {version_status}) \
                 but the single login attempt answered HTTP {}; login unverified, \
                 not retried",
                r.status
            ),
            "check the qBittorrent Web UI / urlBase in dashboard Configuration, \
             then re-run nyams doctor",
        ),
        HttpProbe::Refused | HttpProbe::Timeout | HttpProbe::Unparseable | HttpProbe::Other(_) => {
            let what = match login {
                HttpProbe::Refused => "was refused".to_string(),
                HttpProbe::Timeout => "timed out".to_string(),
                HttpProbe::Unparseable => "answered unparseable HTTP".to_string(),
                HttpProbe::Other(detail) => format!("failed: {detail}"),
                HttpProbe::Response(_) => unreachable!(),
            };
            Outcome::warn(
                "api.qbit",
                S,
                format!(
                    "qBittorrent answered the version probe (HTTP {version_status}) \
                     at {at}, so it is reachable, but the single login probe {what}; \
                     login unverified, not retried"
                ),
                "re-run nyams doctor; if it persists, check qBittorrent logs and \
                 the Web UI bind address",
            )
        }
    }
}

/// Core qBit classification from a diagnosed version probe.
/// Reachable+ban (403 banned body), reachable+auth-failed (login
/// `Fails.`/401), reachable+auth-ok (login `Ok.` or 204), down
/// (refused), timeout/bind, squatter and unparseable are distinct
/// rows; a received HTTP response is never reported as "not
/// reachable". The login closure is invoked AT MOST ONCE, and
/// only when the version probe proves auth is required (401, or
/// 403 without a ban body), complete credentials are configured,
/// AND the service's qBittorrent identity is proven — never on a
/// ban, a version answer, or a bare 401/403 from an unproven
/// service (credentials are not sent to it).
#[allow(clippy::too_many_lines)]
fn qbit_outcome_inner(
    target: &QbitTarget,
    at: &str,
    version: &HttpProbe,
    creds: &QbitCreds<'_>,
    login: &dyn Fn(&str, &str) -> HttpProbe,
) -> Outcome {
    match version {
        HttpProbe::Response(r) if r.status == 403 && is_qbit_banned_body(&r.body) => {
            qbit_banned_outcome(at)
        }
        // Identity, not just 200: the version endpoint answers a bare
        // version string ("v5.0.0"); anything else is some other
        // service squatting the port, not qBittorrent.
        HttpProbe::Response(r) if r.status == 200 && is_qbit_version(r.body.trim()) => {
            Outcome::pass(
                "api.qbit",
                S,
                format!("qBittorrent {} at {at}", r.body.trim()),
            )
        }
        HttpProbe::Response(r) if r.status == 200 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "port {} answered 200 at {at} but not a qBittorrent version; \
                 another service is on the qBittorrent WebUI port",
                target.port
            ),
            "check port assignments in dashboard Configuration",
        ),
        HttpProbe::Response(r) if r.status == 401 || r.status == 403 => match creds {
            QbitCreds::Configured(user, pass) => {
                let login_probe = login(user, pass);
                qbit_login_outcome(target, at, r.status, &login_probe)
            }
            QbitCreds::Missing => Outcome::warn(
                "api.qbit",
                S,
                format!(
                    "qBittorrent reachable at {at} but auth is required \
                     (version probe HTTP {}) and no complete credentials are \
                     configured ({}); login not attempted",
                    r.status,
                    qbit_cred_env_names(target)
                ),
                format!(
                    "set the qBittorrent credentials in dashboard/.env ({}), then \
                     nyams start; or enable bypass-auth for localhost/subnet in \
                     qBittorrent Web UI settings if that is intended",
                    qbit_cred_env_names(target)
                ),
            ),
            QbitCreds::NotAttempted(why) => Outcome::warn(
                "api.qbit",
                S,
                format!(
                    "qBittorrent reachable at {at} but auth is required \
                     (version probe HTTP {}); login not attempted ({why})",
                    r.status
                ),
                format!(
                    "fix the qBittorrent credentials in dashboard/.env ({}), then \
                     nyams start",
                    qbit_cred_env_names(target)
                ),
            ),
            QbitCreds::UnprovenIdentity => Outcome::warn(
                "api.qbit",
                S,
                format!(
                    "something reachable at {at} answered HTTP {} on the \
                     qBittorrent version probe, but its identity is unproven \
                     (no qBittorrent login page at the WebUI root); login not \
                     attempted and credentials were not sent to an unproven \
                     service",
                    r.status
                ),
                "check QBITTORRENT_EXTERNAL_URL / port assignments in dashboard \
                 Configuration points at qBittorrent's WebUI (an alternative \
                 WebUI or reverse proxy that hides the login page also blocks \
                 this proof), then nyams start",
            ),
            QbitCreds::Cooldown(cooldown) => {
                let remaining = if cooldown.remaining_secs >= 60 {
                    format!("{}m", cooldown.remaining_secs.div_ceil(60))
                } else {
                    format!("{}s", cooldown.remaining_secs)
                };
                match cooldown.kind {
                    QbitCooldownKind::Banned => Outcome::fail(
                        "api.qbit",
                        S,
                        format!(
                            "qBittorrent reachable at {at} but a login ban is in \
                             cooldown ({remaining} remaining, recorded in \
                             qbit-state.json); login not attempted, to avoid \
                             extending the ban"
                        ),
                        QBIT_BAN_FIX,
                    ),
                    QbitCooldownKind::Rejected => Outcome::warn(
                        "api.qbit",
                        S,
                        format!(
                            "qBittorrent reachable at {at} but auth is required \
                             (version probe HTTP {}) and a recent login was \
                             rejected; login not attempted inside the {remaining} \
                             cooldown (qbit-state.json), to avoid an IP ban",
                            r.status
                        ),
                        format!(
                            "if the credentials in dashboard/.env ({}) were fixed \
                             since that failure, nyams start retries immediately; \
                             otherwise wait out the cooldown, fix the credentials, \
                             then nyams start",
                            qbit_cred_env_names(target)
                        ),
                    ),
                }
            }
        },
        HttpProbe::Response(r) => Outcome::warn(
            "api.qbit",
            S,
            format!(
                "something reachable at {at} answered HTTP {} on the qBittorrent \
                 version probe; not a proven qBittorrent API",
                r.status
            ),
            "check QBITTORRENT_EXTERNAL_URL (host, port, urlBase) in dashboard \
             Configuration, then nyams start",
        ),
        HttpProbe::Refused => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent not reachable on {at} (connection refused): \
                 qBittorrent is down or its Web UI port is not {}",
                target.port
            ),
            if target.external {
                "check the external qBittorrent is running and \
                 QBITTORRENT_EXTERNAL_URL points at its Web UI, then nyams start"
                    .to_string()
            } else {
                format!("start qBittorrent, check Web UI port {}, then nyams start", target.port)
            },
        ),
        HttpProbe::Timeout => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent probe times out on {at} (no response): firewall \
                 dropping it, bound to another interface only, or down"
            ),
            format!(
                "check `ss -tlnp` shows qBittorrent on *:{}, set Web UI bind to *, \
                 check firewall, then nyams start",
                target.port
            ),
        ),
        HttpProbe::Unparseable => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "something answered on {at} but the HTTP response was unparseable; \
                 not a proven qBittorrent Web UI"
            ),
            "check port assignments in dashboard Configuration (another service \
             may be on the qBittorrent WebUI port)",
        ),
        HttpProbe::Other(detail) => Outcome::fail(
            "api.qbit",
            S,
            format!("qBittorrent probe at {at} failed: {detail}"),
            "nyams start; check qBittorrent is running and the Web UI port in \
             dashboard Configuration",
        ),
    }
}

/// [`qbit_outcome_inner`] with credentials as an Option: `None`
/// means not completely configured (login never attempted).
/// `identity_proven` is the caller's root-login-page evidence
/// ([`qbit_identity_proven`]); without it a 401/403 service never
/// receives the credentials, however complete they are.
/// `login(username, password)` performs the one POST; it is called
/// at most once. Pure apart from that closure (and recording a
/// verified-login verdict for wiring), so the one-attempt and
/// no-creds-to-unproven guarantees are unit tests with a counting
/// closure.
pub fn qbit_outcome_with_login(
    target: &QbitTarget,
    at: &str,
    version: &HttpProbe,
    creds: Option<(&str, &str)>,
    identity_proven: bool,
    login: &dyn Fn(&str, &str) -> HttpProbe,
) -> Outcome {
    let creds = match (creds, identity_proven) {
        (Some((user, pass)), true) => QbitCreds::Configured(user, pass),
        (Some(_), false) => QbitCreds::UnprovenIdentity,
        (None, _) => QbitCreds::Missing,
    };
    qbit_outcome_inner(target, at, version, &creds, login)
}

/// Version-probe-only wrapper for callers with no config/credentials
/// at hand: auth-required is reported as reachable-but-unverified,
/// never as a ban and never as unreachable. Config-aware code uses
/// [`qbit_outcome_with_login`] so ban vs bad credentials is proven
/// with the one login attempt.
pub fn qbit_outcome(resp: Option<HttpResponse>) -> Outcome {
    qbit_outcome_for(resp, &QbitTarget::local())
}

pub fn qbit_outcome_for(resp: Option<HttpResponse>, target: &QbitTarget) -> Outcome {
    let at = target.probe_authority();
    match resp {
        None => Outcome::fail(
            "api.qbit",
            S,
            format!("qBittorrent not reachable on {at}"),
            if target.external {
                "check the external qBittorrent is running and \
                 QBITTORRENT_EXTERNAL_URL points at its Web UI"
                    .to_string()
            } else {
                format!("start qBittorrent, check Web UI port {}", target.port)
            },
        ),
        Some(r) => qbit_outcome_inner(
            target,
            &at,
            &HttpProbe::Response(r),
            &QbitCreds::NotAttempted("no credentials available to this probe"),
            &|_, _| HttpProbe::Refused,
        ),
    }
}

fn is_qbit_version(body: &str) -> bool {
    let v = body.strip_prefix('v').unwrap_or(body);
    let mut parts = v.split('.');
    matches!(parts.next(), Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && matches!(parts.next(), Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Diagnosed qBit row from loopback + entered-host probes, without
/// a login attempt (auth-required is reachable-but-unverified).
/// Config-aware code uses [`qbit_diagnosis_outcome_with_login`].
#[allow(clippy::too_many_arguments)]
pub fn qbit_diagnosis_outcome(
    target: &QbitTarget,
    loopback: &HttpProbe,
    entered: Option<&HttpProbe>,
    entered_is_own: bool,
    proxy_env: bool,
    no_proxy_covers_entered: bool,
) -> Outcome {
    qbit_diagnosis_inner(
        target,
        loopback,
        entered,
        entered_is_own,
        proxy_env,
        no_proxy_covers_entered,
        None,
        &|_| false,
        &|_, _, _| HttpProbe::Refused,
        false,
        None,
    )
}

/// Diagnosed qBit row from loopback + entered-host probes. Pure
/// apart from the login closure, so the exact user fixture is a
/// unit test: entered 192.168.100.46:8080 (stale, host now .50),
/// loopback 200 version, entered timeout, proxy env set with
/// no_proxy covering localhost only -> WARN stale-IP-healed, never
/// a bare timeout FAIL. Entered also answering is PASS (healthy; a
/// LAN IP is fragile, not stale). Down, ban (403 banned body),
/// auth-failed (one login, `Fails.`/401), bind/firewall (own LAN
/// IP answers, loopback refused; or loopback timeout) and proxy
/// hijack are distinct. `login(host, username, password)` is
/// invoked at most once, only against the proven primary host:
/// loopback when this-machine is proven (or the entered IP is
/// still ours), otherwise the entered host as configured — an
/// unproven loopback service never receives the credentials.
/// `identity_proven(host)` is the root-login-page evidence for
/// that host, consulted only when a login would otherwise be
/// spent; without it the credentials are not sent at all.
#[allow(clippy::too_many_arguments)]
pub fn qbit_diagnosis_outcome_with_login(
    target: &QbitTarget,
    loopback: &HttpProbe,
    entered: Option<&HttpProbe>,
    entered_is_own: bool,
    proxy_env: bool,
    no_proxy_covers_entered: bool,
    creds: Option<(&str, &str)>,
    identity_proven: &dyn Fn(&str) -> bool,
    login: &dyn Fn(&str, &str, &str) -> HttpProbe,
) -> Outcome {
    qbit_diagnosis_inner(
        target,
        loopback,
        entered,
        entered_is_own,
        proxy_env,
        no_proxy_covers_entered,
        creds,
        identity_proven,
        login,
        true,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
// Four independent evidence flags (own-IP, proxy env, no_proxy
// coverage, creds known) forwarded by the two public wrappers;
// bundling them into a struct would only move the lint to
// struct_excessive_bools (cf. QbitTarget).
#[allow(clippy::fn_params_excessive_bools)]
#[allow(clippy::too_many_lines)]
fn qbit_diagnosis_inner(
    target: &QbitTarget,
    loopback: &HttpProbe,
    entered: Option<&HttpProbe>,
    entered_is_own: bool,
    proxy_env: bool,
    no_proxy_covers_entered: bool,
    creds: Option<(&str, &str)>,
    identity_proven: &dyn Fn(&str) -> bool,
    login: &dyn Fn(&str, &str, &str) -> HttpProbe,
    creds_known: bool,
    cooldown: Option<&QbitCooldown>,
) -> Outcome {
    let entered_authority = authority(&target.entered_host, target.port);
    let loopback_authority = authority("127.0.0.1", target.port);
    let version_ok = |probe: &HttpProbe| {
        matches!(probe, HttpProbe::Response(r) if r.status == 200 && is_qbit_version(r.body.trim()))
    };
    let auth_answer = |probe: &HttpProbe| {
        matches!(probe, HttpProbe::Response(r) if r.status == 401 || r.status == 403)
    };

    // Loopback proves qBittorrent identity outright (auth bypassed
    // or not required from here): stale-vs-healthy entered address
    // is the only remaining question. No login is spent.
    if let HttpProbe::Response(r) = loopback {
        if r.status == 200 && is_qbit_version(r.body.trim()) {
            if !target.entered_private_ip {
                return Outcome::pass(
                    "api.qbit",
                    S,
                    format!("qBittorrent {} at {}", r.body.trim(), target.probe_authority()),
                );
            }
            // Entered also answers: healthy endpoint (own LAN
            // spelling or another machine), not a stale address.
            // PASS, with the LAN-IP fragility noted — never a
            // stale-healed WARN or a rewrite suggestion.
            if let Some(HttpProbe::Response(_)) = entered {
                return Outcome::pass(
                    "api.qbit",
                    S,
                    format!(
                        "qBittorrent {} at {entered_authority} (also up on \
                         {loopback_authority}); entered LAN IP is fragile — DHCP can \
                         renumber it, a hostname is sturdier",
                        r.body.trim()
                    ),
                );
            }
            let entered_note = match entered {
                Some(HttpProbe::Timeout) if entered_is_own && proxy_env && !no_proxy_covers_entered => {
                    format!(
                        "{entered_authority} times out even bypassing the proxy (doctor \
                         probes bypass it; firewall/bind on the LAN interface), and a proxy \
                         environment variable is set whose no_proxy does not cover {}, so the \
                         proxy may also hijack curl/browser requests to it",
                        target.entered_host
                    )
                }
                Some(HttpProbe::Timeout) => format!(
                    "{entered_authority} times out (stale LAN IP after DHCP renumbering, or firewall)"
                ),
                Some(HttpProbe::Refused) => {
                    format!("{entered_authority} refuses connections (stale LAN IP)")
                }
                _ => format!("stored LAN address {entered_authority} does not answer"),
            };
            return Outcome::warn(
                "api.qbit",
                S,
                format!(
                    "qBittorrent {} up on {loopback_authority}; stale LAN IP healed: \
                     {entered_note}; Arr uses host.containers.internal:{}",
                    r.body.trim(),
                    target.port
                ),
                format!(
                    "nyams start rewrites QBITTORRENT_EXTERNAL_URL to http://127.0.0.1:{} \
                     (or set it manually); never store a LAN IP for an own service",
                    target.port
                ),
            );
        }
    }

    // Entered proves identity: another machine (healthy as entered;
    // whatever loopback did is irrelevant) or our own LAN spelling
    // with loopback dead (bound to the LAN interface only).
    if let Some(entered_probe @ HttpProbe::Response(r)) = entered {
        if version_ok(entered_probe) {
            if entered_is_own {
                return Outcome::fail(
                    "api.qbit",
                    S,
                    format!(
                        "qBittorrent reachable at {entered_authority} but not on \
                         {loopback_authority}: bound to the LAN interface only"
                    ),
                    "set the qBittorrent Web UI bind address to * (all interfaces), \
                     then nyams start",
                );
            }
            return Outcome::pass(
                "api.qbit",
                S,
                format!(
                    "qBittorrent {} at {entered_authority}; entered LAN IP is fragile \
                     — DHCP can renumber it, a hostname is sturdier",
                    r.body.trim()
                ),
            );
        }
    }

    // Auth/ban answers: classify against the proven primary host,
    // spending the one login only there.
    let loopback_auth = auth_answer(loopback);
    let entered_auth = entered.is_some_and(auth_answer);
    if loopback_auth && (target.this_machine || entered_is_own || !entered_auth) {
        // Loopback is primary. Credentials go there only when
        // this-machine is proven or the entered IP is still ours;
        // otherwise loopback is an unproven service and the entered
        // address simply did not answer.
        let sanctioned = target.this_machine || entered_is_own;
        let creds = if sanctioned {
            if let Some(cooldown) = &cooldown {
                // Cooldown wins over spending the login (identity
                // proof is not even consulted).
                QbitCreds::Cooldown((*cooldown).clone())
            } else if !creds_known {
                QbitCreds::NotAttempted("no credentials available to this probe")
            } else {
            match creds {
                // Identity proof is consulted only when a login
                // would actually be spent (not on a proven ban).
                Some((user, pass))
                    if matches!(
                        loopback,
                        HttpProbe::Response(r)
                            if r.status == 403 && is_qbit_banned_body(&r.body)
                    ) || identity_proven("127.0.0.1") =>
                {
                    QbitCreds::Configured(user, pass)
                }
                Some(_) => QbitCreds::UnprovenIdentity,
                None => QbitCreds::Missing,
            }
            }
        } else {
            QbitCreds::NotAttempted(
                "the entered address did not answer and loopback is not proven to \
                 be the configured qBittorrent, so credentials were not sent to it",
            )
        };
        return qbit_outcome_inner(
            target,
            &loopback_authority,
            loopback,
            &creds,
            &|user, pass| login("127.0.0.1", user, pass),
        );
    }
    if entered_auth {
        let entered_probe = entered.expect("entered_auth implies entered probe");
        // Our own LAN spelling answers but loopback is dead: bind
        // is the proven fault; do not burn the login attempt (Arr
        // still could not reach it via loopback/gateway).
        if entered_is_own && matches!(loopback, HttpProbe::Refused | HttpProbe::Timeout) {
            let (status, banned) = match entered_probe {
                HttpProbe::Response(r) => (r.status, is_qbit_banned_body(&r.body)),
                _ => (0, false),
            };
            let ban_note = if banned {
                "; this IP is also banned after too many failed logins"
            } else {
                ""
            };
            return Outcome::fail(
                "api.qbit",
                S,
                format!(
                    "qBittorrent reachable at {entered_authority} (HTTP {status}, \
                     auth required{ban_note}) but not on {loopback_authority}: \
                     bound to the LAN interface only; login not attempted"
                ),
                if banned {
                    "set the qBittorrent Web UI bind address to * (all interfaces), \
                     restart qBittorrent to clear ban, then nyams start"
                } else {
                    "set the qBittorrent Web UI bind address to * (all interfaces), \
                     then nyams start"
                },
            );
        }
        let creds = if let Some(cooldown) = &cooldown {
            QbitCreds::Cooldown((*cooldown).clone())
        } else if creds_known {
            match creds {
                Some((user, pass))
                    if matches!(
                        entered_probe,
                        HttpProbe::Response(r)
                            if r.status == 403 && is_qbit_banned_body(&r.body)
                    ) || identity_proven(&target.entered_host) =>
                {
                    QbitCreds::Configured(user, pass)
                }
                Some(_) => QbitCreds::UnprovenIdentity,
                None => QbitCreds::Missing,
            }
        } else {
            QbitCreds::NotAttempted("no credentials available to this probe")
        };
        let mut outcome = qbit_outcome_inner(
            target,
            &entered_authority,
            entered_probe,
            &creds,
            &|user, pass| login(&target.entered_host, user, pass),
        );
        if outcome.status == super::Status::Pass {
            outcome.detail.push_str(
                "; entered LAN IP is fragile — DHCP can renumber it, a hostname is sturdier",
            );
        }
        return outcome;
    }

    // No identity and no auth answer anywhere: down / timeout /
    // squatter / unparseable, from the loopback evidence.
    match loopback {
        HttpProbe::Response(r) if r.status == 200 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "port {} answered 200 on {loopback_authority} but not a qBittorrent \
                 version; another service is on the qBittorrent WebUI port",
                target.port
            ),
            "check port assignments in dashboard Configuration",
        ),
        HttpProbe::Response(r) => Outcome::warn(
            "api.qbit",
            S,
            format!(
                "something reachable at {loopback_authority} answered HTTP {} on the \
                 qBittorrent version probe; not a proven qBittorrent API",
                r.status
            ),
            "check QBITTORRENT_EXTERNAL_URL (host, port, urlBase) in dashboard \
             Configuration, then nyams start",
        ),
        HttpProbe::Refused => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent not reachable on {loopback_authority} (connection \
                 refused): qBittorrent is down or its Web UI port is not {}",
                target.port
            ),
            format!("start qBittorrent, check Web UI port {}, then nyams start", target.port),
        ),
        HttpProbe::Timeout => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent probe times out even on {loopback_authority} (no \
                 response): firewall dropping loopback, or qBittorrent bound to \
                 another interface only"
            ),
            format!(
                "check `ss -tlnp` shows qBittorrent on *:{}, set Web UI bind to *, \
                 check firewall, then nyams start",
                target.port
            ),
        ),
        HttpProbe::Unparseable => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "something answered on {loopback_authority} but the HTTP response \
                 was unparseable; not a proven qBittorrent Web UI"
            ),
            "check port assignments in dashboard Configuration (another service \
             may be on the qBittorrent WebUI port)",
        ),
        HttpProbe::Other(detail) => Outcome::fail(
            "api.qbit",
            S,
            format!("qBittorrent probe at {loopback_authority} failed: {detail}"),
            "nyams start; check qBittorrent is running and the Web UI port in \
             dashboard Configuration",
        ),
    }
}

pub fn qbit(ctx: &Ctx) -> Vec<Outcome> {
    // Host-local qBittorrent.conf, for mismatch hints when the
    // configured qBittorrent is the host app (external, this
    // machine). Detection never extracts the password hash.
    let conf = nyams_config::detect_qbittorrent_local_config();
    qbit_with_local_config(ctx, conf.as_ref())
}

/// [`qbit`] with the detected local config injected, for tests.
#[allow(clippy::too_many_lines)] // one linear diagnosis flow, splitting obscures it
pub fn qbit_with_local_config(
    ctx: &Ctx,
    conf: Option<&nyams_config::QbittorrentLocalConfig>,
) -> Vec<Outcome> {
    reset_qbit_login_verdict();
    let target = match qbit_target(ctx) {
        Ok(None) => {
            return vec![Outcome::skip(
                "api.qbit",
                S,
                "qBittorrent disabled (QBITTORRENT_ENABLED=false)",
            )]
        }
        Ok(Some(target)) => target,
        Err(reason) => {
            return vec![Outcome::fail(
                "api.qbit",
                S,
                reason,
                "fix QBITTORRENT_MODE / QBITTORRENT_EXTERNAL_URL in dashboard Configuration",
            )]
        }
    };
    if target.use_ssl {
        // Doctor's probe is plain HTTP; a TLS endpoint would only
        // produce a misleading "not reachable". Wiring still probes
        // it from inside the Arr containers via curl.
        return vec![Outcome::skip(
            "api.qbit",
            S,
            format!(
                "external qBittorrent at https://{} not probed from host (no TLS in doctor)",
                target.probe_authority()
            ),
        )];
    }
    // Doctor's one login attempt for the whole run lives here (and
    // only here: wiring probes unauthenticated, so parallel checks
    // can never double-spend it). It fires only when the version
    // probe proves auth is required without a ban, the WebUI root
    // proves qBittorrent identity (a bare 401/403 service never
    // receives the credentials), against the proven primary host,
    // with completely-configured credentials.
    let creds = qbit_credentials(ctx, &target);
    let creds_ref = creds
        .as_ref()
        .map(|(user, pass)| (user.as_str(), pass.as_str()));
    let identity_proven = |host: &str| {
        qbit_identity_proven(&http_probe(
            host,
            target.port,
            &target.root_path(),
            &[],
            ctx.probe_timeout,
        ))
    };
    let auth_required = |probe: &HttpProbe| {
        matches!(probe, HttpProbe::Response(r) if r.status == 401 || r.status == 403)
    };
    // Login-failure cooldown from qbit-state.json (reconcile's
    // records and doctor's own): inside it, no login is spent.
    let cooldown = qbit_cooldown(ctx, &target);
    let finish = |mut outcome: Outcome, auth: bool| {
        // Record a rejected/banned login so repeated doctor runs
        // (and the next start's prune/clear logic) respect the
        // cooldown instead of burning another attempt.
        if let Some(kind) = doctor_login_failure_kind(&outcome) {
            record_qbit_cooldown(ctx, &target, kind);
        }
        if let Some(conf) = conf {
            let hints = qbit_conf_hints(
                conf,
                &target,
                ctx.get("QBITTORRENT_EXTERNAL_USERNAME"),
                auth,
            );
            append_conf_hints(&mut outcome, &hints);
        }
        vec![outcome]
    };
    if !target.entered_private_ip {
        let probe = http_probe(
            &target.probe_host,
            target.port,
            &target.version_path(),
            &[],
            ctx.probe_timeout,
        );
        let at = target.probe_authority();
        // Identity is probed only when a login would be spent:
        // auth required, no ban notice, credentials configured,
        // and no active login cooldown.
        let proven = cooldown.is_none()
            && creds_ref.is_some()
            && auth_required(&probe)
            && !matches!(
                &probe,
                HttpProbe::Response(r)
                    if r.status == 403 && is_qbit_banned_body(&r.body)
            )
            && identity_proven(&target.probe_host);
        let auth = auth_required(&probe);
        let login = |user: &str, pass: &str| {
            http_post_form(
                &target.probe_host,
                target.port,
                &target.login_path(),
                user,
                pass,
                &target.referer_for(&target.probe_host),
                ctx.probe_timeout,
            )
        };
        let outcome = match &cooldown {
            Some(cooldown) => qbit_outcome_inner(
                &target,
                &at,
                &probe,
                &QbitCreds::Cooldown((*cooldown).clone()),
                &login,
            ),
            None => {
                qbit_outcome_with_login(&target, &at, &probe, creds_ref, proven, &login)
            }
        };
        return finish(outcome, auth);
    }
    // Private-IP candidate: probe loopback and the entered address
    // separately and let the evidence classify stale vs healthy
    // other-machine vs proxy-hijack vs bind vs ban/auth. (probe_host
    // already encodes the gate for wiring; diagnosis needs both
    // answers, and the login goes only to the proven primary.)
    let loopback = http_probe(
        "127.0.0.1",
        target.port,
        &target.version_path(),
        &[],
        ctx.probe_timeout,
    );
    let entered = http_probe(
        &target.entered_host,
        target.port,
        &target.version_path(),
        &[],
        ctx.probe_timeout,
    );
    let entered_is_own = target
        .entered_host
        .parse::<IpAddr>()
        .is_ok_and(ip_is_own);
    let auth = auth_required(&loopback) || auth_required(&entered);
    let outcome = qbit_diagnosis_inner(
        &target,
        &loopback,
        Some(&entered),
        entered_is_own,
        proxy_env_present(),
        proxy_bypasses_host(&no_proxy_value(), &target.entered_host),
        creds_ref,
        &identity_proven,
        &|host, user, pass| {
            http_post_form(
                host,
                target.port,
                &target.login_path(),
                user,
                pass,
                &target.referer_for(host),
                ctx.probe_timeout,
            )
        },
        true,
        cooldown.as_ref(),
    );
    finish(outcome, auth)
}

/// Dashboard identity, not just any HTTP 200 on the port: the login
/// page must carry the NYAMS marker. A foreign service squatting the
/// dashboard port FAILs instead of PASSing as "dashboard".
pub fn dashboard_outcome(port: u16, resp: Option<HttpResponse>) -> Outcome {
    match resp {
        Some(r) if r.status == 200 && is_nyams_login(&r.body) => {
            Outcome::pass("api.dashboard", S, format!("nyams dashboard on 127.0.0.1:{port}"))
        }
        Some(r) if r.status == 200 => Outcome::fail(
            "api.dashboard",
            S,
            format!("port {port} answered 200 but is not the nyams dashboard login page; another service is on the dashboard port"),
            "stop the other service, or change NYAMS_DASHBOARD_PORT in .env",
        ),
        Some(r) => Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard port {port} answered HTTP {}", r.status),
            "restart dashboard: nyams dashboard",
        ),
        None => Outcome::warn(
            "api.dashboard",
            S,
            format!("dashboard not running on 127.0.0.1:{port}"),
            "nyams autostart enable (systemd user service)",
        ),
    }
}

fn is_nyams_login(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("nyams") && (lower.contains("password") || lower.contains("nyams_admin_password"))
}

pub fn dashboard(ctx: &Ctx) -> Vec<Outcome> {
    let port: u16 = ctx
        .get("NYAMS_DASHBOARD_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(8765);
    // Probe where it actually binds: a specific configured host is
    // probed there; wildcard binds are probed via loopback.
    let host = match ctx.get("NYAMS_DASHBOARD_HOST").map(str::trim) {
        Some(h) if !h.is_empty() && h != "0.0.0.0" && h != "::" => h,
        _ => "127.0.0.1",
    };
    vec![dashboard_outcome(
        port,
        http_get(host, port, "/login", &[], ctx.probe_timeout),
    )]
}

#[cfg(test)]
mod cooldown_tests {
    use super::*;
    use std::cell::Cell;

    const NOW: u64 = 1_700_000_000;

    #[test]
    fn cooldown_parsed_by_verify_base_and_expires() {
        let text = r#"{"version":1,"loginFailures":[{"fingerprint":"abc","verifyBase":"http://127.0.0.1:8081","kind":"rejected","atUnix":1699999940},{"fingerprint":"def","verifyBase":"http://nas.local:8080","kind":"banned","atUnix":1699999940}],"appliedClients":{"download-client:Sonarr":"fp"}}"#;
        let bases = vec!["http://127.0.0.1:8081".to_string()];
        let cooldown = qbit_cooldown_in_state(text, &bases, NOW).unwrap();
        assert_eq!(cooldown.kind, QbitCooldownKind::Rejected);
        assert_eq!(cooldown.remaining_secs, 15 * 60 - 60);
        // Other qBittorrent's record does not cool this one down.
        assert!(qbit_cooldown_in_state(
            text,
            &["http://other.local:8080".to_string()],
            NOW
        )
        .is_none());
        // Expired and future-dated records do not suppress a login.
        assert!(qbit_cooldown_in_state(text, &bases, NOW + 15 * 60).is_none());
        assert!(qbit_cooldown_in_state(text, &bases, NOW - 10_000).is_none());
        // Corrupt state is empty state, never a wedge.
        assert!(qbit_cooldown_in_state("not json", &bases, NOW).is_none());
    }

    #[test]
    fn doctor_record_preserves_applied_clients() {
        let existing = r#"{"version":1,"loginFailures":[],"appliedClients":{"download-client:Sonarr":"fp-keep"}}"#;
        let updated = qbit_state_with_doctor_record(
            Some(existing),
            "http://127.0.0.1:8081",
            QbitCooldownKind::Rejected,
            NOW,
        )
        .unwrap();
        assert!(updated.contains("fp-keep"), "{updated}");
        let cooldown = qbit_cooldown_in_state(
            &updated,
            &["http://127.0.0.1:8081".to_string()],
            NOW + 30,
        )
        .unwrap();
        assert_eq!(cooldown.remaining_secs, 15 * 60 - 30);
        // Already cooling down: no duplicate record.
        assert!(qbit_state_with_doctor_record(
            Some(&updated),
            "http://127.0.0.1:8081",
            QbitCooldownKind::Rejected,
            NOW + 30,
        )
        .is_none());
        // Missing file: fresh state; IPv6 base with ']' survives
        // a second insertion into the array.
        let fresh = qbit_state_with_doctor_record(
            None,
            "http://[::1]:8080",
            QbitCooldownKind::Banned,
            NOW,
        )
        .unwrap();
        let again = qbit_state_with_doctor_record(
            Some(&fresh),
            "http://127.0.0.1:8081",
            QbitCooldownKind::Rejected,
            NOW,
        )
        .unwrap();
        assert!(again.contains("[::1]"), "{again}");
        assert!(qbit_cooldown_in_state(
            &again,
            &["http://[::1]:8080".to_string()],
            NOW
        )
        .is_some());
        // Corrupt existing state is never clobbered.
        assert!(qbit_state_with_doctor_record(
            Some("garbage"),
            "http://127.0.0.1:8081",
            QbitCooldownKind::Rejected,
            NOW,
        )
        .is_none());
    }

    #[test]
    fn cooldown_suppresses_login_attempt() {
        let target = QbitTarget::local();
        let version = HttpProbe::Response(HttpResponse {
            status: 403,
            body: "Forbidden".into(),
        });
        let calls = Cell::new(0);
        let cooldown = QbitCooldown {
            kind: QbitCooldownKind::Rejected,
            remaining_secs: 600,
            verify_base: "http://127.0.0.1:8081".into(),
        };
        let out = qbit_outcome_inner(
            &target,
            "127.0.0.1:8081",
            &version,
            &QbitCreds::Cooldown(cooldown),
            &|_, _| {
                calls.set(calls.get() + 1);
                HttpProbe::Response(HttpResponse {
                    status: 204,
                    body: String::new(),
                })
            },
        );
        assert_eq!(calls.get(), 0, "login spent inside cooldown");
        assert!(out.detail.contains("cooldown"), "{}", out.detail);
        assert!(out.detail.contains("login not attempted"), "{}", out.detail);
    }
}
