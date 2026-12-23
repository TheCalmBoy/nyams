use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

use super::error::{
    check_status, redact_url_userinfo, summarize_error_body, ApiError, ApiResult, Secret,
};
use super::transport::{Response, Transport};

/// True only for the ban body; bare 403 is auth/Host-header rejection.
/// Calling those a ban sends the user restarting for nothing.
pub fn qbit_body_is_ban(body: &[u8]) -> bool {
    String::from_utf8_lossy(body)
        .to_ascii_lowercase()
        .contains("banned")
}

/// Login-response classification across both contracts (<5.2: 200
/// `Ok.`/`Fails.`; 5.2+: 204 success, 401 wrong credentials; 403+ban
/// body = ban, other 403 = auth/Host; no response = unreachable).
/// Cases must never collapse into each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QbitLoginOutcome {
    /// 204 (5.2+) or 200 `Ok.`: logged in.
    Ok,
    /// 200 `Fails.` or 401: wrong credentials.
    WrongCredentials,
    Banned,
    Forbidden,
    /// Anything else: neither success nor credential proof.
    Unexpected { status: u16 },
}

/// Shared login classification so every surface names the same case.
pub fn classify_qbit_login_response(status: u16, body: &[u8]) -> QbitLoginOutcome {
    let text = String::from_utf8_lossy(body);
    match status {
        // 204 has no body by definition; nothing to check.
        204 => QbitLoginOutcome::Ok,
        200 if text.trim() == "Ok." => QbitLoginOutcome::Ok,
        200 if text.trim() == "Fails." => QbitLoginOutcome::WrongCredentials,
        401 | 403 if qbit_body_is_ban(body) => QbitLoginOutcome::Banned,
        // 401 here = presented credentials refused, not generic auth.
        401 => QbitLoginOutcome::WrongCredentials,
        403 => QbitLoginOutcome::Forbidden,
        _ => QbitLoginOutcome::Unexpected { status },
    }
}

/// Gate for Arr writes: only `Proven` may PUT credentials into a
/// managed client. Unproven pairs stomp stored credentials and make
/// Servarr re-test towards a ban. Routing-only adopted correction
/// (stored credentials kept) is not gated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QbitVerifyGate {
    Proven,
    Rejected,
    Banned,
    /// Credentials unproven either way. Do not PUT to Arr.
    Unproven,
}

pub fn qbit_verify_gate(result: &ApiResult<String>) -> QbitVerifyGate {
    match result {
        Ok(_) => QbitVerifyGate::Proven,
        Err(ApiError::LoginFailed) => QbitVerifyGate::Rejected,
        Err(ApiError::Banned) => QbitVerifyGate::Banned,
        Err(_) => QbitVerifyGate::Unproven,
    }
}

/// Sanitized error excerpt: credential values redacted, exact password
/// (raw + form-encoded) scrubbed even if echoed bare.
fn qbit_error_excerpt(body: &[u8], password: Option<&Secret>) -> String {
    let mut excerpt = summarize_error_body(body);
    if let Some(password) = password {
        for needle in [password.expose().to_string(), form_encode(password.expose())] {
            if !needle.is_empty() {
                excerpt = excerpt.replace(&needle, "<redacted>");
            }
        }
    }
    excerpt
}

/// Minimal qBittorrent client. Exactly one login attempt per call;
/// success 204/`Ok.`, failure 401/`Fails.` (see classification).
pub struct QbitClient {
    transport: Arc<dyn Transport>,
    base: String,
}

impl QbitClient {
    pub fn new(transport: Arc<dyn Transport>, base: &str) -> Self {
        // Verbatim base: healing private-IP to loopback would send
        // another machine's credentials to whatever answers there.
        QbitClient {
            transport,
            base: base.trim().trim_end_matches('/').to_string(),
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// Exactly ONE login attempt, never retried (ban risk). Returns
    /// session cookie pair (empty if none issued — auth bypass; the
    /// 204/`Ok.` is the proof). Transport failure = `Unreachable`;
    /// every HTTP answer classified by status+body
    pub fn verify_login(&self, username: &str, password: &Secret) -> ApiResult<String> {
        let form = format!(
            "username={}&password={}",
            form_encode(username),
            form_encode(password.expose())
        );
        let referer = format!("{}/", self.base);
        let resp = self.transport.request(
            "qBittorrent",
            "POST",
            &format!("{}/api/v2/auth/login", self.base),
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Referer", &referer),
            ],
            Some(form.as_bytes()),
            Duration::from_secs(10),
        )?;
        match classify_qbit_login_response(resp.status, &resp.body) {
            QbitLoginOutcome::Ok => {}
            QbitLoginOutcome::WrongCredentials => return Err(ApiError::LoginFailed),
            QbitLoginOutcome::Banned => return Err(ApiError::Banned),
            QbitLoginOutcome::Forbidden => {
                return Err(ApiError::QbitForbidden {
                    url: redact_url_userinfo(&self.base),
                    status: resp.status,
                    body: qbit_error_excerpt(&resp.body, Some(password)),
                })
            }
            QbitLoginOutcome::Unexpected { status } => {
                // Redirect refused; unexpected 200 proves neither way.
                return Err(match status {
                    200..=299 => ApiError::Malformed {
                        service: "qBittorrent",
                        what: "login",
                        detail: format!(
                            "HTTP {status} with unexpected body ({}), expected \
                             204 (empty), \"Ok.\" or \"Fails.\"",
                            qbit_error_excerpt(&resp.body, Some(password))
                        ),
                    },
                    301 | 302 | 303 | 307 | 308 => ApiError::Redirect {
                        service: "qBittorrent",
                        status,
                    },
                    _ => ApiError::Http {
                        service: "qBittorrent",
                        status,
                        body: qbit_error_excerpt(&resp.body, Some(password)),
                    },
                })
            }
        }
        // Replay session pair under either name (SID / QBT_SID_<port>,
        // whose port cannot be derived from base URL); prefer
        // session-named cookie; none (auth bypass) is still proven.
        let pairs: Vec<String> = resp
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, v)| v.split(';').next())
            .map(|c| c.trim().to_string())
            .filter(|c| c.contains('='))
            .collect();
        let cookie = pairs
            .iter()
            .find(|c| {
                let name = c.split('=').next().unwrap_or("");
                name == "SID" || name.starts_with("QBT_SID")
            })
            .or_else(|| pairs.first())
            .cloned()
            .unwrap_or_default();
        Ok(cookie)
    }

    pub fn version(&self, cookie: &str) -> ApiResult<String> {
        let resp = self.transport.request(
            "qBittorrent",
            "GET",
            &format!("{}/api/v2/app/version", self.base),
            &[("Cookie", cookie)],
            None,
            Duration::from_secs(10),
        )?;
        // 403 split as login: ban body vs auth/Host, never "unreachable".
        match resp.status {
            403 if qbit_body_is_ban(&resp.body) => return Err(ApiError::Banned),
            401 | 403 => {
                return Err(ApiError::QbitForbidden {
                    url: redact_url_userinfo(&self.base),
                    status: resp.status,
                    body: qbit_error_excerpt(&resp.body, None),
                })
            }
            _ => {}
        }
        check_status("qBittorrent", resp.status, &resp.body)?;
        Ok(String::from_utf8_lossy(&resp.body).trim().to_string())
    }

    /// Authenticated request reusing the single login's cookie; never
    /// logs in itself (category work must not burn another login).
    fn authed(
        &self,
        cookie: &str,
        method: &str,
        path: &str,
        form: Option<&str>,
    ) -> ApiResult<Response> {
        let referer = format!("{}/", self.base);
        let mut headers: Vec<(&str, &str)> =
            vec![("Cookie", cookie), ("Referer", &referer)];
        if form.is_some() {
            headers.push(("Content-Type", "application/x-www-form-urlencoded"));
        }
        let resp = self.transport.request(
            "qBittorrent",
            method,
            &format!("{}{path}", self.base),
            &headers,
            form.map(str::as_bytes),
            Duration::from_secs(10),
        )?;
        match resp.status {
            403 if qbit_body_is_ban(&resp.body) => Err(ApiError::Banned),
            401 | 403 => Err(ApiError::QbitForbidden {
                url: redact_url_userinfo(&self.base),
                status: resp.status,
                body: qbit_error_excerpt(&resp.body, None),
            }),
            _ => {
                check_status("qBittorrent", resp.status, &resp.body)?;
                Ok(resp)
            }
        }
    }

    /// Categories: name -> savePath ("" = inherits default path).
    pub fn categories(
        &self,
        cookie: &str,
    ) -> ApiResult<std::collections::BTreeMap<String, String>> {
        let resp = self.authed(cookie, "GET", "/api/v2/torrents/categories", None)?;
        let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            ApiError::Malformed {
                service: "qBittorrent",
                what: "categories",
                detail: e.to_string(),
            }
        })?;
        let obj = parsed.as_object().ok_or_else(|| ApiError::Malformed {
            service: "qBittorrent",
            what: "categories",
            detail: "expected a JSON object".into(),
        })?;
        Ok(obj
            .iter()
            .map(|(name, v)| {
                let save = v
                    .get("savePath")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                (name.clone(), save)
            })
            .collect())
    }

    pub fn set_preferences(&self,cookie:&str,json:&str)->ApiResult<()>{let form=format!("json={}",form_encode(json));self.authed(cookie,"POST","/api/v2/app/setPreferences",Some(&form))?;Ok(())}
    pub fn create_category(
        &self,
        cookie: &str,
        category: &str,
        save_path: &str,
    ) -> ApiResult<()> {
        let form = format!(
            "category={}&savePath={}",
            form_encode(category),
            form_encode(save_path)
        );
        self.authed(cookie, "POST", "/api/v2/torrents/createCategory", Some(&form))?;
        Ok(())
    }

    /// Set save path only where none exists; explicit user path never overwritten.
    pub fn edit_category(
        &self,
        cookie: &str,
        category: &str,
        save_path: &str,
    ) -> ApiResult<()> {
        let form = format!(
            "category={}&savePath={}",
            form_encode(category),
            form_encode(save_path)
        );
        self.authed(cookie, "POST", "/api/v2/torrents/editCategory", Some(&form))?;
        Ok(())
    }
}

/// Form-urlencoded component encoding (unreserved only), shared with doctor.
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
