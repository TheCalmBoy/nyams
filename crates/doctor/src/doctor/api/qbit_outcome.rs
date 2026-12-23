use super::http::{HttpProbe, HttpResponse};
use super::qbit_cooldown::{QbitCooldown, QbitCooldownKind};
use super::qbit_diagnosis::qbit_diagnosis_inner;
use super::qbit_identity::{
    is_qbit_banned_body, is_qbit_version, qbit_auth_fix, qbit_banned_outcome,
    qbit_cred_env_names, record_login_verified, QBIT_BAN_FIX,
};
use super::qbit_target::QbitTarget;
use super::super::Outcome;
use super::S;
use nyams_arr::{classify_qbit_login_response, QbitLoginOutcome};

pub(super) enum QbitCreds<'a> {
    Configured(&'a str, &'a str),
    Missing,
    /// Must not be sent here; phrase says why.
    NotAttempted(&'a str),
    /// Identity unproven: credentials must not be sent, whatever is set.
    UnprovenIdentity,
    /// In login cooldown: must not spend another attempt towards ban.
    Cooldown(QbitCooldown),
}

/// Classify the one login result; every arm is "reachable" (version
/// probe already got an HTTP answer).
fn qbit_login_outcome(
    target: &QbitTarget,
    at: &str,
    version_status: u16,
    login: &HttpProbe,
) -> Outcome {
    // Shared classification (both contracts + 403 ban split); doctor
    // adds wording, matching status where its rows are finer (401 stays
    // login-failed even with ban-shaped body — ban answer is 403).
    let classified = match login {
        HttpProbe::Response(r) => {
            Some((r, classify_qbit_login_response(r.status, r.body.as_bytes())))
        }
        _ => None,
    };
    match classified {
        Some((r, QbitLoginOutcome::Banned)) if r.status == 403 => {
            qbit_banned_outcome(at)
        }
        Some((r, QbitLoginOutcome::Ok)) => {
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
        Some((r, QbitLoginOutcome::WrongCredentials)) if r.status == 200 => {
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
        Some((r, _)) if r.status == 401 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent reachable at {at} but login failed (HTTP 401): \
                 credentials rejected"
            ),
            qbit_auth_fix(target),
        ),
        Some((_, QbitLoginOutcome::Forbidden)) => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "qBittorrent reachable at {at} but login answered 403 without a ban \
                 notice (host-header/CSRF validation, or an unlabelled ban)"
            ),
            "check qBittorrent Web UI host-header validation / allowed hosts, or \
             restart qBittorrent to clear ban, then nyams start",
        ),
        Some((r, QbitLoginOutcome::Unexpected { .. })) if r.status == 200 => Outcome::fail(
            "api.qbit",
            S,
            format!(
                "something reachable at {at} answered the login POST with 200 but \
                 neither Ok. nor Fails.; not a proven qBittorrent login endpoint"
            ),
            "check QBITTORRENT_EXTERNAL_URL / port assignments in dashboard Configuration",
        ),
        Some((r, _)) => Outcome::warn(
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
        None => {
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

/// Core classification: ban/auth-failed/auth-ok/down/timeout/
/// squatter/unparseable are distinct; an HTTP response is never
/// "not reachable". Login closure at most once, only on auth-required
/// + complete credentials + proven identity.
#[allow(clippy::too_many_lines)]
pub(super) fn qbit_outcome_inner(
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
        // Bare version string only; other 200 = squatter, not qBittorrent.
        HttpProbe::Response(r) if r.status == 200 && is_qbit_version(&r.body) => {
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

/// `qbit_outcome_inner` with optional credentials (`None` = never
/// attempt). Without proven identity a 401/403 service never receives
/// credentials. Login at most once; counting closure tests both.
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

/// Version-only wrapper (no credentials): auth-required =
/// reachable-but-unverified, never ban/unreachable.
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


/// Diagnosed row without login; config-aware code uses the login variant.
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

/// Diagnosed row from loopback + entered probes. Stale entered IP +
/// loopback version = WARN healed; entered answering broken FAILs as
/// itself even if loopback is up (no PASS-on-broken); entered version
/// = PASS. Login at most once, only to proven primary host, only
/// with root-page identity proof.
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
