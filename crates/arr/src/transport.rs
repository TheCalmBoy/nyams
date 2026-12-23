use std::time::Duration;

use super::error::ApiResult;
#[cfg(feature = "http")]
use super::error::{redact_credentials, redact_url_userinfo, ApiError, MAX_BODY};

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One blocking HTTP request. Implementations must NOT follow redirects
/// and must cap the response body at MAX_BODY.
pub trait Transport: Send + Sync {
    fn request(
        &self,
        service: &'static str,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> ApiResult<Response>;
}

#[cfg(feature = "http")]
pub struct UreqTransport;

#[cfg(feature = "http")]
impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "http")]
impl UreqTransport {
    pub fn new() -> Self {
        UreqTransport
    }
}

/// Service-call agent. `.proxy(None)` is load-bearing: ureq otherwise
/// reads proxy env, routing loopback/LAN calls through a local proxy
/// that may be down. Own services are always direct; indexer proxy
/// belongs in the Arr app's host config.
#[cfg(feature = "http")]
fn build_agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(3)))
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .user_agent(concat!("nyams/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

#[cfg(feature = "http")]
impl Transport for UreqTransport {
    fn request(
        &self,
        service: &'static str,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> ApiResult<Response> {
        use std::io::Read;
        // Per-request agent so timeout_global is exact; no shared pool.
        let agent = build_agent(timeout);
        let resp = match method {
            "GET" | "DELETE" => {
                let mut req = if method == "GET" { agent.get(url) } else { agent.delete(url) };
                for (k, v) in headers {
                    req = req.header(*k, *v);
                }
                req.call()
            }
            "POST" | "PUT" => {
                let mut req = if method == "POST" { agent.post(url) } else { agent.put(url) };
                for (k, v) in headers {
                    req = req.header(*k, *v);
                }
                req.send(body.unwrap_or(&[]))
            }
            other => {
                return Err(ApiError::Malformed {
                    service,
                    what: "request",
                    detail: format!("unsupported method {other}"),
                })
            }
        };
        let mut resp = resp.map_err(|e| ApiError::Unreachable {
            service,
            // Base may carry userinfo and ureq echoes URLs: redact at source.
            url: redact_url_userinfo(url),
            source: redact_credentials(&e.to_string()),
        })?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string())))
            .collect();
        let mut buf = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| ApiError::Unreachable {
                service,
                url: redact_url_userinfo(url),
                source: redact_credentials(&format!("read body: {e}")),
            })?;
        if buf.len() > MAX_BODY {
            return Err(ApiError::Malformed {
                service,
                what: "response",
                detail: "body exceeds 4MiB cap".into(),
            });
        }
        Ok(Response { status, headers, body: buf })
    }
}
