use super::qbit_target::authority;
use nyams_arr::{form_encode, ApiError, Transport, UreqTransport};
use std::time::Duration;

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Diagnosed probe result: refused vs timeout vs answered vs
/// unparseable (something DID answer, not HTTP) are different
/// diagnoses — never collapse to None / "not reachable".
pub enum HttpProbe {
    Response(HttpResponse),
    Refused,
    Timeout,
    Unparseable,
    Other(String),
}

/// Map transport failure to diagnosed cases. ureq collapses failures
/// into `Unreachable` + source string; refused/timeout/unparseable is
/// recovered from its actual phrases (pinned by mock tests).
/// Unrecognised stays `Other` — never guessed into a diagnosis.
fn probe_error(error: &ApiError, host: &str) -> HttpProbe {
    match error {
        ApiError::Unreachable { source, .. } => probe_error_source(source, host),
        // Oversized body / unsupported method: not refused/timeout.
        ApiError::Malformed { detail, .. } => HttpProbe::Other(detail.clone()),
        other => HttpProbe::Other(other.to_string()),
    }
}

fn probe_error_source(source: &str, host: &str) -> HttpProbe {
    let lower = source.to_ascii_lowercase();
    if lower.contains("connection refused") || lower.contains("actively refused") {
        HttpProbe::Refused
    } else if lower.starts_with("timeout")
        || lower.contains("timed out")
        || lower.contains("deadline")
    {
        HttpProbe::Timeout
    } else if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || lower.contains("nodename nor servname")
    {
        HttpProbe::Other(format!("resolve {host}: {source}"))
    } else if lower.contains("http parse fail") || lower.contains("invalid http") {
        HttpProbe::Unparseable
    } else if lower.contains("peer disconnected")
        || lower.contains("connection closed")
        || lower.contains("unexpected eof")
    {
        HttpProbe::Other("connection closed without a response".to_string())
    } else {
        HttpProbe::Other(source.to_string())
    }
}

/// Diagnosed GET via shared transport: proxy env can never hijack
/// (`.proxy(None)`), redirects never followed (API-key leak), body
/// capped, framed responses need no EOF wait. Plain HTTP only —
/// https is SKIPped by callers, not turned into a misleading FAIL.
pub fn http_probe(host: &str, port: u16, path: &str, headers: &[(&str, &str)], timeout: Duration) -> HttpProbe {
    http_request("GET", host, port, path, headers, None, timeout)
}

/// The single login POST: credentials in body (never URL), matching
/// Referer. At most one per run — failures count towards the IP ban,
/// so no retry here or above.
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
    // Origin = Referer's scheme://authority: CSRF check compares both
    // to Host and rejects logins missing either.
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

fn http_request(
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> HttpProbe {
    let url = format!("http://{}{path}", authority(host, port));
    match UreqTransport::new().request(
        "doctor",
        method,
        &url,
        headers,
        body.map(str::as_bytes),
        timeout,
    ) {
        Ok(resp) => HttpProbe::Response(HttpResponse {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        }),
        Err(error) => probe_error(&error, host),
    }
}

pub fn http_get(host: &str, port: u16, path: &str, headers: &[(&str, &str)], timeout: Duration) -> Option<HttpResponse> {
    match http_probe(host, port, path, headers, timeout) {
        HttpProbe::Response(resp) => Some(resp),
        _ => None,
    }
}
