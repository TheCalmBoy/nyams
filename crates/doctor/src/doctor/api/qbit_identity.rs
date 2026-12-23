use super::http::HttpProbe;
use super::qbit_target::QbitTarget;
use super::super::{Ctx, Outcome};
use super::S;
use nyams_arr::{qbit_body_is_ban, qbit_probe_from_http, QbitProbe};

pub const QBIT_BAN_FIX: &str = "restart qBittorrent to clear ban, then nyams start \
    (fix the credentials in dashboard/.env first if they are wrong; \
    doctor does not retry logins)";

/// Ban body only proves a ban; bare 403 is auth-required/host
/// validation. Opposite fixes — never merged.
pub fn is_qbit_banned_body(body: &str) -> bool {
    qbit_body_is_ban(body.as_bytes())
}

/// Shared version-string classifier, so all surfaces agree on identity.
pub fn is_qbit_version(body: &str) -> bool {
    matches!(
        qbit_probe_from_http(200, body.trim().as_bytes()),
        QbitProbe::Qbit(_)
    )
}

/// Identity from WebUI root login page (title + login marker). Bare
/// 401/403 is NOT identity — any squatter can answer that, and the
/// password must not go to an unproven service.
pub fn is_qbit_login_page(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("qbittorrent")
        && (lower.contains("loginform")
            || lower.contains("login.css")
            || lower.contains("login.js")
            || lower.contains("/api/v2/auth/login"))
}

pub fn qbit_identity_proven(probe: &HttpProbe) -> bool {
    matches!(probe, HttpProbe::Response(r) if r.status == 200 && is_qbit_login_page(&r.body))
}

/// Verified-login verdict for wiring (PASS its 401/403 instead of
/// "identity unproven"). Thread-local (no shared Ctx field): reset
/// every run, handed to wiring threads, matched to target so a stale
/// verdict never PASSes another target/run.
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

pub(super) fn record_login_verified(target: &QbitTarget) {
    set_qbit_login_verdict(Some(QbitLoginVerdict::of(target)));
}

/// Conf mismatch hints vs nyams config (password hash never extracted,
/// so cannot appear). External this-machine only — another machine's
/// conf would mislead. Malformed values suppress that key's hint:
/// the effective value would be a guessed default.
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

/// Append hints to non-PASS rows only; PASS stays clean (no noise rows).
pub(super) fn append_conf_hints(outcome: &mut Outcome, hints: &[String]) {
    if outcome.status == super::super::Status::Pass || hints.is_empty() {
        return;
    }
    outcome.detail.push_str("; ");
    outcome.detail.push_str(&hints.join("; "));
}

/// Login credentials as reconcile derives them: canonical
/// QBITTORRENT_PASSWORD both modes (local user `admin`, external
/// QBITTORRENT_EXTERNAL_USERNAME); legacy external-password alias only
/// if canonical empty. `None` if incomplete — never try empty login.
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

pub(super) fn qbit_cred_env_names(target: &QbitTarget) -> &'static str {
    if target.external {
        "QBITTORRENT_EXTERNAL_USERNAME/QBITTORRENT_PASSWORD"
    } else {
        "QBITTORRENT_PASSWORD (username admin)"
    }
}

pub(super) fn qbit_auth_fix(target: &QbitTarget) -> String {
    format!(
        "fix the qBittorrent credentials in dashboard/.env ({}), then nyams start; \
         doctor made one login attempt and did not retry",
        qbit_cred_env_names(target)
    )
}

pub(super) fn qbit_banned_outcome(at: &str) -> Outcome {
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
