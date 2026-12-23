//! Host allowlist + Origin/Referer/Sec-Fetch-Site checks and rejection diagnostics.

use super::{Inner, Request, DEFAULT_PORT};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;


/// Parsed `host[:port]`, canonicalized: lowercased, one trailing root dot
/// stripped, IP literals canonical, every loopback spelling (`localhost`,
/// `127.0.0.0/8`, `[::1]` incl. v4-mapped) collapsed to `Loopback` — so
/// browsing via one spelling and the browser reporting another still matches.
///
/// Port is kept and compared (see `origin_check`): another local service
/// on a different port is not this dashboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthorityKind {
    Loopback,
    Named(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Authority {
    pub(crate) kind: AuthorityKind,
    /// Explicit port; `None` means the scheme default applies.
    pub(crate) port: Option<u16>,
}

impl Authority {
    fn effective_port(&self, scheme_default: u16) -> u16 {
        self.port.unwrap_or(scheme_default)
    }
}

fn parse_port(s: &str) -> Option<u16> {
    // Digits only, 1..=65535; leading zeros are the same port (`:08765` == `:8765`).
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match s.parse::<u32>() {
        Ok(p) if (1..=65535).contains(&p) => Some(p as u16),
        _ => None,
    }
}

fn ip_authority_kind(ip: IpAddr) -> AuthorityKind {
    // V4-mapped IPv6 is the IPv4 address spelled differently: canonicalize
    // so Host/Origin spellings compare equal. `is_loopback` only knows `::1`.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if ip.is_loopback() {
        AuthorityKind::Loopback
    } else {
        AuthorityKind::Named(ip.to_string())
    }
}

/// Strict authority parse: anything a browser would never put in Host/Origin
/// (userinfo `@`, path/query/fragment, bare IPv6, empty labels, bad port)
/// is `None` — rejected, never partially matched (e.g. `127.0.0.1:8765@evil`).
pub(crate) fn parse_authority(raw: &str) -> Option<Authority> {
    let a = raw.trim();
    if a.is_empty()
        || a.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || a.contains(['@', '/', '?', '#', '\\'])
    {
        return None;
    }
    if let Some(rest) = a.strip_prefix('[') {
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
    // One trailing root dot is the same host; a second dot (empty label) is not.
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

/// Extra (LAN opt-in) host match, canonicalized like the request authority.
/// No port in the entry means scheme default only, not every port.
pub(crate) fn extra_host_matches(inner: &Inner, auth: &Authority, scheme_default: u16) -> bool {
    inner.extra_hosts.iter()
        .any(|e| e.kind == auth.kind
            && e.effective_port(scheme_default) == auth.effective_port(scheme_default))
}

/// All values of a header: duplicated Host/Origin/Sec-Fetch-Site is a
/// smuggling shape; callers reject it rather than trust the first copy.
pub(crate) fn header_values<'a>(req: &'a Request, name: &str) -> Vec<&'a str> {
    req.headers.iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

pub(crate) fn private_host_allowed(inner: &Inner, auth: &Authority, local_port: Option<u16>) -> bool {
    if !inner.cfg.allow_private_host { return false; }
    let AuthorityKind::Named(name) = &auth.kind else { return false };
    let Ok(ip) = name.parse::<IpAddr>() else { return false };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    let private = match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local()
            || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    };
    if !private { return false; }
    // Port this connection arrived on, else the recorded bind: a second
    // listener must not be judged by the first one's bind.
    let bound = local_port.or_else(|| inner.bind_addr.lock().unwrap().map(|a| a.port()));
    match bound {
        Some(port) => auth.effective_port(80) == port,
        None => false,
    }
}

pub(crate) fn host_check(inner: &Inner, req: &Request, local_port: Option<u16>) -> Result<(), &'static str> {
    match header_values(req, "host").as_slice() {
        // HTTP/1.0 without Host: only acceptable from loopback peer.
        [] => {
            if req.peer.ip().is_loopback() { Ok(()) } else { Err("host-absent-non-loopback-peer") }
        }
        [h] => match parse_authority(h) {
            // Any port: Origin check binds a POST to this port; a proxy may forward
            // a Host whose port is its own.
            Some(auth) if auth.kind == AuthorityKind::Loopback
                || extra_host_matches(inner, &auth, 80)
                || private_host_allowed(inner, &auth, local_port) => Ok(()),
            Some(_) => Err("host-not-allowed"),
            None => Err("host-malformed"),
        },
        _ => Err("duplicate-host"),
    }
}

/// Origin/Referer authority vs Host, up to loopback spelling: same
/// canonical site *and* same effective port (explicit, else scheme default,
/// applied to a portless Host too). Compared against the Host the browser
/// used, never a server-guessed expected origin — those guesses rejected
/// exact-127.0.0.1 sign-in.
fn authority_matches_host(
    inner: &Inner,
    req: &Request,
    auth: &Authority,
    scheme_default: u16,
    local_port: Option<u16>,
) -> Result<(), &'static str> {
    let host_auth = match header_values(req, "host").as_slice() {
        // No Host (HTTP/1.0): host_check already required a loopback peer,
        // so a loopback authority suffices.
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
            // Same name/port, and a name this dashboard answers to (extra host, or
            // private-IP Host already allowed). Without the private arm, LAN login
            // loaded but every POST died: a private IP is never in extra_hosts.
            if o == h
                && (extra_host_matches(inner, &host_auth, scheme_default)
                    || extra_host_matches(inner, auth, scheme_default)
                    || private_host_allowed(inner, &host_auth, local_port))
            {
                Ok(())
            } else {
                Err("origin-host-mismatch")
            }
        }
        _ => Err("origin-host-mismatch"),
    }
}

/// Parse `http(s)://authority` (Origin / Referer head); scheme case-insensitive.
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

/// Referer fallback: a browser cannot forge another site's Referer, so a
/// same-site Referer is positive evidence when Origin is missing/opaque.
/// Our pages send `Referrer-Policy: same-origin` so it exists on login POST.
fn referer_matches_host(inner: &Inner, req: &Request, local_port: Option<u16>) -> bool {
    match header_values(req, "referer").as_slice() {
        [referer] => match parse_scheme_authority(referer) {
            Ok((auth, scheme_default, _path)) => {
                authority_matches_host(inner, req, &auth, scheme_default, local_port).is_ok()
            }
            Err(_) => false,
        },
        _ => false,
    }
}

pub(crate) fn origin_check(
    inner: &Inner,
    req: &Request,
    local_port: Option<u16>,
) -> Result<(), &'static str> {
    match header_values(req, "origin").as_slice() {
        [origin] if origin.trim().eq_ignore_ascii_case("null") => {
            // Opaque origin (`Origin: null`, sandboxed/privacy configs incl. loopback)
            // proves nothing: require same-origin Fetch Metadata or a same-site
            // Referer. A cross-site sandboxed form has neither.
            if sec_fetch_site(req)?.as_deref() == Some("same-origin")
                || referer_matches_host(inner, req, local_port)
            {
                Ok(())
            } else {
                Err("origin-null-without-same-origin-evidence")
            }
        }
        [origin] => {
            // A present non-null Origin is decisive both ways. Sec-Fetch-Site must not
            // veto a valid one: browsers compute it from the literal spelling, so
            // localhost-vs-127.0.0.1 reads cross-site though canonicalized Origin/Host
            // are the same loopback site/port. A bad Origin is not rescued either.
            let (auth, scheme_default, tail) = parse_scheme_authority(origin)?;
            // Serialized Origin has no path; tolerate one trailing slash only.
            if !matches!(tail, "" | "/") {
                return Err("origin-malformed");
            }
            authority_matches_host(inner, req, &auth, scheme_default, local_port)
        }
        [] => {
            // No Origin: fall back in strength order — Sec-Fetch-Site same-origin/none,
            // then same-site Referer (also overrides spelling-caused cross-site).
            // No signal at all (non-browser/old browser) passes; SameSite=Strict +
            // CSRF tokens still guard.
            match sec_fetch_site(req)?.as_deref() {
                Some("same-origin") | Some("none") => Ok(()),
                site => {
                    if referer_matches_host(inner, req, local_port) {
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

/// URL to send a rejected user to, from the socket the request arrived on
/// (right port, never guessed). Unspecified/loopback bind spells `127.0.0.1`;
/// a specific LAN bind keeps its address.
pub(crate) fn dashboard_url(local: Option<SocketAddr>) -> String {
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

/// URL for an origin rejection (Host already allowed): prefer the authority
/// the browser used (port survives proxy/port-forwarding), loopback
/// canonicalized to 127.0.0.1, extra LAN host kept as-is.
pub(crate) fn dashboard_url_for_request(inner: &Inner, req: &Request, local: Option<SocketAddr>) -> String {
    if let [h] = header_values(req, "host").as_slice() {
        if let Some(auth) = parse_authority(h) {
            if let Some(port) = auth.port {
                match &auth.kind {
                    AuthorityKind::Loopback => {
                        return format!("http://127.0.0.1:{port}/");
                    }
                    AuthorityKind::Named(name)
                        if extra_host_matches(inner, &auth, 80)
                            || private_host_allowed(inner, &auth, local.map(|a| a.port())) => {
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

/// Header values for a diagnostic line: truncated, `{:?}`-escaped against
/// log injection. `<absent>` vs empty matters for Firefox Origin behaviour.
pub(crate) fn header_diag(req: &Request, name: &str) -> String {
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
                _ if v.contains('@') => {
                    v.rsplit('@').next().unwrap_or(v).to_string()
                }
                _ => v.to_string(),
            };
            let truncated: String = v.chars().take(200).collect();
            format!("{truncated:?}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Referer diagnostics: scheme + authority only; path/query never logged.
fn referer_diag(req: &Request) -> String {
    match header_values(req, "referer").as_slice() {
        [] => "<absent>".to_string(),
        [referer] => match referer.trim().split_once("://") {
            Some((scheme, rest)) => {
                let authority = rest.split('/').next().unwrap_or("");
                // Strip userinfo: authority can carry user:pass@.
                let authority = authority.rsplit('@').next().unwrap_or(authority);
                let shown: String = format!("{scheme}://{authority}").chars().take(200).collect();
                format!("{shown:?}")
            }
            None => "<non-url>".to_string(),
        },
        _ => "<duplicate>".to_string(),
    }
}

/// Rejection diagnostic for stderr/journal: reason + actual Host/Origin/
/// Sec-Fetch-Site/Referer/UA + expected URL. Never body, password,
/// cookie, or CSRF token.
pub(crate) fn rejection_log_line(req: &Request, reason: &str, url: &str, suppressed: u64) -> String {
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

pub(crate) fn log_rejection(inner: &Inner, req: &Request, reason: &str, url: &str) {
    let suppressed = {
        let mut state = inner.reject_log.lock().unwrap();
        state.due(Instant::now())
    };
    if let Some(suppressed) = suppressed {
        eprintln!("{}", rejection_log_line(req, reason, url, suppressed));
    }
}

