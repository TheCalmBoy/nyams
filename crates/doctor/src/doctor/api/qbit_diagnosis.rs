use super::http::{http_post_form, http_probe, HttpProbe};
use super::qbit_cooldown::{
    doctor_login_failure_kind, qbit_cooldown, record_qbit_cooldown, QbitCooldown,
};
use super::qbit_identity::{
    append_conf_hints, is_qbit_banned_body, is_qbit_version, qbit_banned_outcome,
    qbit_conf_hints, qbit_credentials, qbit_identity_proven, reset_qbit_login_verdict,
};
use super::qbit_outcome::{qbit_outcome_inner, qbit_outcome_with_login, QbitCreds};
use super::qbit_target::{
    authority, ip_is_own, no_proxy_value, proxy_bypasses_host, proxy_env_present,
    qbit_target, QbitTarget,
};
use super::super::{Ctx, Outcome};
use super::S;
use nyams_arr::{qbit_probe_from_http, QbitProbe};
use std::net::IpAddr;

#[allow(clippy::too_many_arguments)]
// Four evidence flags forwarded by wrappers; a struct only moves the lint.
#[allow(clippy::fn_params_excessive_bools)]
#[allow(clippy::too_many_lines)]
pub(super) fn qbit_diagnosis_inner(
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
        matches!(probe, HttpProbe::Response(r) if r.status == 200 && is_qbit_version(&r.body))
    };
    let auth_answer = |probe: &HttpProbe| {
        matches!(probe, HttpProbe::Response(r) if r.status == 401 || r.status == 403)
    };

    // Loopback proves identity; only stale-vs-healthy entered remains.
    // No login spent.
    if let HttpProbe::Response(r) = loopback {
        if r.status == 200 && is_qbit_version(&r.body) {
            if !target.entered_private_ip {
                return Outcome::pass(
                    "api.qbit",
                    S,
                    format!("qBittorrent {} at {}", r.body.trim(), target.probe_authority()),
                );
            }
            // Entered answering broken is the verdict (no PASS-on-broken):
            // banned/forbidden/squatter on configured address never PASSes
            // via loopback. Only dead entered (below) is stale-healed.
            if let Some(HttpProbe::Response(er)) = entered {
                match qbit_probe_from_http(er.status, er.body.as_bytes()) {
                    QbitProbe::Qbit(_) => {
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
                    QbitProbe::Banned => return qbit_banned_outcome(&entered_authority),
                    QbitProbe::Forbidden => {
                        return Outcome::fail(
                            "api.qbit",
                            S,
                            format!(
                                "qBittorrent reachable at {entered_authority} but answered \
                                 HTTP {} without an IP-ban message (auth required or Host \
                                 header rejected) while loopback {loopback_authority} answers \
                                 {}; the configured entered address is not healthy — this is \
                                 not a ban and qBittorrent is not unreachable",
                                er.status,
                                r.body.trim()
                            ),
                            "check qBittorrent Options > Web UI (bypass authentication / \
                             whitelisted subnets, and server domains for host header \
                             validation — add host.containers.internal if Arr reaches \
                             qBittorrent by that name), then nyams start; do not retry \
                             the login repeatedly",
                        );
                    }
                    QbitProbe::Other(detail) => {
                        return Outcome::fail(
                            "api.qbit",
                            S,
                            format!(
                                "the configured qBittorrent address {entered_authority} \
                                 answered but is not qBittorrent ({detail}) while loopback \
                                 {loopback_authority} answers {}; another service is on \
                                 that address",
                                r.body.trim()
                            ),
                            "check QBITTORRENT_EXTERNAL_URL (host, port, urlBase) in \
                             dashboard Configuration, then nyams start",
                        );
                    }
                    QbitProbe::Refused | QbitProbe::Timeout => {}
                }
            }
            // Unparseable/closed on entered: broken endpoint, not stale.
            match entered {
                Some(HttpProbe::Unparseable) => {
                    return Outcome::fail(
                        "api.qbit",
                        S,
                        format!(
                            "something answered on the configured qBittorrent address \
                             {entered_authority} but the HTTP response was unparseable \
                             while loopback {loopback_authority} answers {}; not a \
                             proven qBittorrent Web UI at the entered address",
                            r.body.trim()
                        ),
                        "check QBITTORRENT_EXTERNAL_URL (host, port, urlBase) in \
                         dashboard Configuration, then nyams start",
                    );
                }
                Some(HttpProbe::Other(detail)) => {
                    return Outcome::fail(
                        "api.qbit",
                        S,
                        format!(
                            "qBittorrent probe at the configured entered address \
                             {entered_authority} failed: {detail} (loopback \
                             {loopback_authority} answers {})",
                            r.body.trim()
                        ),
                        "check QBITTORRENT_EXTERNAL_URL (host, port, urlBase) in \
                         dashboard Configuration, then nyams start",
                    );
                }
                _ => {}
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

    // Entered proves identity: other machine, or own LAN spelling with
    // loopback dead (LAN-bound only).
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

    let loopback_auth = auth_answer(loopback);
    let entered_auth = entered.is_some_and(auth_answer);
    if loopback_auth && (target.this_machine || entered_is_own || !entered_auth) {
        // Credentials to loopback only if this-machine proven / IP ours;
        // else it is an unproven service.
        let sanctioned = target.this_machine || entered_is_own;
        let creds = if sanctioned {
            if let Some(cooldown) = &cooldown {
                QbitCreds::Cooldown((*cooldown).clone())
            } else if !creds_known {
                QbitCreds::NotAttempted("no credentials available to this probe")
            } else {
            match creds {
                // Identity consulted only if a login would be spent.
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
        // Own LAN answers, loopback dead: bind is proven fault; do not
        // burn the login (Arr could not reach it via gateway either).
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
        if outcome.status == super::super::Status::Pass {
            outcome.detail.push_str(
                "; entered LAN IP is fragile — DHCP can renumber it, a hostname is sturdier",
            );
        }
        return outcome;
    }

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
    // Host-local conf for hints (external this-machine only);
    // detection never extracts the password hash.
    let conf = nyams_config::detect_qbittorrent_local_config();
    qbit_with_local_config(ctx, conf.as_ref())
}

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
        // Plain HTTP only; wiring still probes https from Arr containers.
        return vec![Outcome::skip(
            "api.qbit",
            S,
            format!(
                "external qBittorrent at https://{} not probed from host (no TLS in doctor)",
                target.probe_authority()
            ),
        )];
    }
    // Doctor's one login lives here only (wiring is unauthenticated).
    // Fires only on auth-required without ban + proven identity +
    // proven primary host + complete credentials.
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
    let cooldown = qbit_cooldown(ctx, &target);
    let finish = |mut outcome: Outcome, auth: bool| {
        // Record failure so repeated runs respect the cooldown.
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
        // Identity probed only when a login would be spent.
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
    // Probe loopback + entered separately; evidence classifies stale /
    // healthy / proxy / bind / ban. Login only to proven primary.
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
