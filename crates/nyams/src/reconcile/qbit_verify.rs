use crate::App;
use crate::provision::secret_fingerprint;
use crate::qbit_state::{LoginFailureKind, QbitState, now_unix};
use nyams_arr::{ApiError, QbitClient, Secret, Transport, is_masked_secret};
use nyams_compose::DesiredState;
use std::sync::Arc;
use super::{EnvLogin, LOCAL_QBIT_USER, QbitTarget, adopt_stored_credentials, service_enabled};

/// Whether client writes may proceed. `Proceed` = credentials
/// *proven*; unproven (rejected/banned/cooldown/unreachable/unset)
/// are never written to an Arr. A blocked gate still allows the
/// read-only already-correct check.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum QbitGate {
    Proceed,
    BlockClientWrites(String),
}

/// Login identity fingerprint: any URL/username/password change
/// differs and bypasses the cooldown.
pub(super) fn login_fingerprint(verify_base: &str, username: &str, password: &str) -> String {
    secret_fingerprint("nyams-qbit-login-v1", &[verify_base, username, password])
}

/// Doctor-recorded ban cooldown from `qbit-state.json`. Doctor
/// records a ban as `doctor:<verifyBase>`; a ban is IP-level, so
/// reconcile honours it by verifyBase regardless of credentials.
/// Doctor *rejected* records are doctor's cooldown only.
pub(super) fn doctor_ban_remaining_in_state(text: &str, bases: &[String], now: u64) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let records = value.get("loginFailures")?.as_array()?;
    records
        .iter()
        .filter(|record| {
            record
                .get("fingerprint")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|fp| fp.starts_with("doctor:"))
                && record.get("kind").and_then(serde_json::Value::as_str)
                    == Some("banned")
                && record
                    .get("verifyBase")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|base| bases.iter().any(|b| b == base))
        })
        .filter_map(|record| record.get("atUnix").and_then(serde_json::Value::as_u64))
        .filter(|at| *at <= now.saturating_add(300))
        .map(|at| {
            LoginFailureKind::Banned
                .cooldown_secs()
                .saturating_sub(now.saturating_sub(at))
        })
        .filter(|remaining| *remaining > 0)
        .max()
}

pub(super) fn doctor_ban_cooldown(app: &App, target: &QbitTarget) -> Option<u64> {
    let text =
        std::fs::read_to_string(app.install_dir.join("qbit-state.json")).ok()?;
    let scheme = if target.use_ssl { "https" } else { "http" };
    let entered_host = if target.entered_host.contains(':') {
        format!("[{}]", target.entered_host)
    } else {
        target.entered_host.clone()
    };
    let mut bases = vec![
        target.verify_base.clone(),
        format!("{scheme}://{entered_host}:{}", target.port),
    ];
    if !target.url_base.is_empty() {
        bases.push(format!(
            "{scheme}://{entered_host}:{}/{}",
            target.port, target.url_base
        ));
        bases.push(format!(
            "http://127.0.0.1:{}/{}",
            target.port, target.url_base
        ));
    }
    if target.this_machine {
        bases.push(format!("http://127.0.0.1:{}", target.port));
    }
    doctor_ban_remaining_in_state(&text, &bases, now_unix())
}

pub(super) fn cooldown_text(remaining_secs: u64) -> String {
    if remaining_secs >= 60 {
        format!("{}m", remaining_secs.div_ceil(60))
    } else {
        format!("{remaining_secs}s")
    }
}

/// Is this a Servarr mask (`********`, unverifiable), not a readable
/// value? Empty/absent/short all-`*` is verifiably wrong (cleared
/// secret) and must force the repairing PUT. Same definition as
/// the planner's `is_masked_secret` (>= 4 stars).
pub(super) fn secret_field_masked(value: Option<&serde_json::Value>) -> bool {
    value
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_masked_secret)
}

/// Suspicious local qBittorrent.conf settings to surface on login
/// failure (the conf is the other half of the pair). Pure over conf
/// text; never includes the stored hash.
pub(super) fn qbit_conf_value<'a>(conf: &'a str, key: &str) -> Option<&'a str> {
    conf.lines().find_map(|line| {
        line.trim()
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|v| v.trim().trim_matches('"'))
    })
}

pub(super) fn qbit_conf_hints(conf: &str, expected_port: u16) -> Vec<String> {
    let mut hints = Vec::new();
    let value = |key: &str| qbit_conf_value(conf, key);
    if value("WebUI\\Password_PBKDF2").is_none() {
        hints.push(
            "no WebUI\\Password_PBKDF2 stored (temporary-password state; \
             the .env password is not what qBittorrent expects)"
                .to_string(),
        );
    }
    if let Some(user) = value("WebUI\\Username") {
        if user != LOCAL_QBIT_USER {
            hints.push(format!(
                "WebUI\\Username is {user:?}, not \"admin\" (local qBittorrent \
                 has no username setting in .env)"
            ));
        }
    }
    if let Some(port) = value("WebUI\\Port").and_then(|p| p.parse::<u16>().ok()) {
        if port != expected_port {
            hints.push(format!(
                "WebUI\\Port is {port}, nyams/Arr containers expect {expected_port}"
            ));
        }
    }
    if value("WebUI\\HostHeaderValidation")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        hints.push(
            "WebUI\\HostHeaderValidation=true (logins via host.containers.internal \
             / service DNS are rejected unless WebUI\\ServerDomains covers them)"
                .to_string(),
        );
    }
    if value("WebUI\\AuthSubnetWhitelistEnabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        hints.push(
            "WebUI\\AuthSubnetWhitelistEnabled=true (whitelisted subnets skip \
             login, so a verified login may not prove the password)"
                .to_string(),
        );
    }
    hints
}

/// Conf-hint suffix for a local-qBit login failure; a missing conf
/// is itself the hint (qBit never ran / wrong dir).
pub(super) fn qbit_conf_hint_suffix(app: &App, target: &QbitTarget) -> String {
    if !target.local {
        return String::new();
    }
    let path = app
        .install_dir
        .join("config/qbittorrent/qBittorrent/qBittorrent.conf");
    match std::fs::read_to_string(&path) {
        Ok(conf) => {
            let hints = qbit_conf_hints(&conf, target.port);
            if hints.is_empty() {
                String::new()
            } else {
                format!("; qBittorrent.conf ({}): {}", path.display(), hints.join("; "))
            }
        }
        Err(_) => format!(
            "; qBittorrent.conf not found at {} (qBittorrent has not created \
             it yet, or its config directory moved)",
            path.display()
        ),
    }
}

/// `.env` keys `qbit_target` actually uses. No `QBITTORRENT_USERNAME`
/// exists: local user is `admin`, external is
/// QBITTORRENT_EXTERNAL_USERNAME, password is canonical
/// QBITTORRENT_PASSWORD both modes. Writing an invented key would
/// leave the next start burning another failed login.
pub(super) fn qbit_env_keys(local: bool) -> &'static str {
    if local {
        "QBITTORRENT_PASSWORD"
    } else {
        "QBITTORRENT_EXTERNAL_USERNAME / QBITTORRENT_PASSWORD"
    }
}

/// Exact ban recovery, per where qBittorrent actually runs. A ban is
/// cleared by restarting qBittorrent; nyams can only do that for the
/// local container.
pub(super) fn qbit_ban_restart_hint(local: bool) -> &'static str {
    if local {
        "restart qBittorrent to clear the ban: run `nyams restart qbittorrent`, \
         then `nyams start`"
    } else {
        "restart qBittorrent on the machine it runs on to clear the ban, \
         then run `nyams start` again"
    }
}

/// Verify login: one `.env` attempt, plus — only on `Fails.`
/// rejection or no `.env` pair — one adoption attempt. Ban or
/// unreachable never triggers adoption.
///
/// Rejected/banned pairs persist in qbit-state.json and are not
/// re-tried in cooldown (repeated `start` must not re-ban); the
/// fingerprint key means fixing `.env`/URL retries at once, a
/// proven login clears records. In rejected-cooldown, adoption
/// may run with a non-cooldown candidate. Every non-proven
/// outcome blocks client writes; read-only check still runs.
pub(super) fn verify_qbit_with_adoption(
    app: &mut App,
    target: &mut Result<QbitTarget, String>,
    t: &Arc<dyn Transport>,
) -> (String, QbitGate) {
    let target = match target {
        Ok(target) => target,
        Err(reason) => return (format!("qBittorrent: skipped ({reason})"), QbitGate::Proceed),
    };
    let mut state = QbitState::load(&app.install_dir);
    let (line, gate) = verify_qbit_inner(app, target, t, &mut state);
    // Local qBit: the conf is the other half of the pair; surface
    // its suspicious settings on every blocked outcome.
    if matches!(gate, QbitGate::BlockClientWrites(_)) {
        let suffix = qbit_conf_hint_suffix(app, target);
        if !suffix.is_empty() {
            return (format!("{line}{suffix}"), gate);
        }
    }
    (line, gate)
}

pub(super) fn verify_qbit_inner(
    app: &mut App,
    target: &mut QbitTarget,
    t: &Arc<dyn Transport>,
    state: &mut QbitState,
) -> (String, QbitGate) {
    // Doctor IP ban checked first, independently: it blocks `.env`
    // and adoption logins even beside a rejected-cooldown record.
    if let Some(remaining) = doctor_ban_cooldown(app, target) {
        return (
            format!(
                "qBittorrent: IP banned after failed logins at {}; login not retried (ban cooldown {} left, recorded by doctor); {}",
                target.verify_base,
                cooldown_text(remaining),
                qbit_ban_restart_hint(target.local)
            ),
            QbitGate::BlockClientWrites(
                "qBittorrent has banned this IP; download client left untouched so Servarr does not deepen the ban"
                    .to_string(),
            ),
        );
    }
    if target.username.is_empty() || target.password.is_empty() {
        // No `.env` pair to attempt (an empty login would only count
        // towards a ban; external auth may also be bypassed). Stored
        // Arr credentials, if any, get the single attempt instead.
        return adopt_stored_credentials(app, target, t, EnvLogin::NotSet, state);
    }
    let fingerprint =
        login_fingerprint(&target.verify_base, &target.username, &target.password);
    let cooldown = state.cooldown_remaining(&fingerprint, now_unix());
    if let Some((kind, remaining)) = cooldown {
        match kind {
            LoginFailureKind::Banned => {
                return (
                    format!(
                        "qBittorrent: IP banned after failed logins at {}; login not retried (ban cooldown {} left; repeated starts do not re-login and re-ban); fix {} in .env — a config change clears the cooldown — or delete {} after restarting qBittorrent to retry immediately; {}",
                        target.verify_base,
                        cooldown_text(remaining),
                        qbit_env_keys(target.local),
                        state.path().display(),
                        qbit_ban_restart_hint(target.local)
                    ),
                    QbitGate::BlockClientWrites(
                        "qBittorrent has banned this IP; download client left untouched so Servarr does not deepen the ban"
                            .to_string(),
                    ),
                );
            }
            LoginFailureKind::Rejected => {
                // Same pair already rejected recently: do not burn
                // another attempt towards a ban. Adoption with a
                // different stored pair may still heal this run.
                return adopt_stored_credentials(
                    app,
                    target,
                    t,
                    EnvLogin::RejectedCooldown {
                        remaining_secs: remaining,
                    },
                    state,
                );
            }
        }
    }
    let client = QbitClient::new(t.clone(), &target.verify_base);
    match client.verify_login(&target.username, &Secret::new(target.password.clone())) {
        Ok(cookie) => {
            target.session_cookie = Some(cookie);
            state.clear_logins_for(&target.verify_base);
            (
                format!(
                    "qBittorrent: login verified at {} (one attempt)",
                    target.verify_base
                ),
                QbitGate::Proceed,
            )
        }
        Err(ApiError::LoginFailed) => {
            state.record_failure(
                &fingerprint,
                &target.verify_base,
                LoginFailureKind::Rejected,
                now_unix(),
            );
            adopt_stored_credentials(app, target, t, EnvLogin::Rejected, state)
        }
        Err(ApiError::Banned) => {
            state.record_failure(
                &fingerprint,
                &target.verify_base,
                LoginFailureKind::Banned,
                now_unix(),
            );
            (
                format!(
                    "qBittorrent: IP banned after failed logins (HTTP 403) at {}; no credential adoption attempted; repeated starts will not re-login for {} (delete {} after restarting qBittorrent to retry immediately); {}",
                    target.verify_base,
                    cooldown_text(LoginFailureKind::Banned.cooldown_secs()),
                    state.path().display(),
                    qbit_ban_restart_hint(target.local)
                ),
                QbitGate::BlockClientWrites(
                    "qBittorrent has banned this IP; download client left untouched so Servarr does not deepen the ban"
                        .to_string(),
                ),
            )
        }
        // Unreachable/HTTP error proves nothing: credentials unproven,
        // never written over a stored pair. No cooldown record
        // (reachability can heal; no login counted towards a ban) and
        // no adoption (candidate would hit the same wall).
        Err(e) => (
            format!(
                "qBittorrent: login check failed ({e}); credentials unproven, so download clients are left untouched (an already-correct client is still reported as such); fix reachability, then run `nyams start` again"
            ),
            QbitGate::BlockClientWrites(format!(
                "qBittorrent credentials are unproven ({e}); download client left untouched so unproven credentials are not written"
            )),
        ),
    }
}

/// Local qBit categories for enabled Arr apps, via the proven
/// login's session cookie — never a second login, never external
/// qBit. Missing category created with save path; no-own-path
/// category (inherits default, downloads land in torrent root)
/// pointed at desired path; user's explicit path kept and noted.
pub(super) fn ensure_qbit_categories(
    app: &App,
    target: &QbitTarget,
    desired: &DesiredState,
    t: &Arc<dyn Transport>,
) -> Option<String> {
    if !target.local {
        return None;
    }
    let cookie = target.session_cookie.as_deref()?;
    let wanted: Vec<(&str, &String)> = [
        ("tv", service_enabled(app, "sonarr")||service_enabled(app,"holyarrs")||service_enabled(app,"unarr")||service_enabled(app,"scryer")),
        ("movies", service_enabled(app, "radarr")||service_enabled(app,"holyarrs")||service_enabled(app,"unarr")||service_enabled(app,"scryer")),
        ("music", service_enabled(app, "lidarr")||service_enabled(app,"holyarrs")||service_enabled(app,"unarr")),
    ]
    .iter()
    .filter(|(_, enabled)| *enabled)
    .filter_map(|(cat, _)| desired.categories.get(*cat).map(|path| (*cat, path)))
    .collect();
    if wanted.is_empty() {
        return None;
    }
    let client = QbitClient::new(t.clone(), &target.verify_base);
    // Automatic Torrent Management: category save paths actually apply.
    let _=client.set_preferences(cookie,r#"{"auto_tmm_enabled":true,"torrent_changed_tmm_enabled":true,"save_path_changed_tmm_enabled":true,"category_changed_tmm_enabled":true}"#);
    let existing = match client.categories(cookie) {
        Ok(v) => v,
        Err(e) => return Some(format!("qBittorrent categories failed: {e}")),
    };
    let (mut done, mut kept, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    for (cat, path) in wanted {
        let result = match existing.get(cat) {
            None => client
                .create_category(cookie, cat, path)
                .map(|_| format!("created {cat} -> {path}")),
            Some(save) if save.trim().is_empty() => client
                .edit_category(cookie, cat, path)
                .map(|_| format!("set {cat} save path -> {path}")),
            Some(save) if save.trim().trim_end_matches('/') == path.trim_end_matches('/') => {
                continue;
            }
            Some(save) => {
                kept.push(format!("kept existing save path for {cat} ({save})"));
                continue;
            }
        };
        match result {
            Ok(note) => done.push(note),
            Err(e) => failed.push(format!("{cat}: {e}")),
        }
    }
    if done.is_empty() && kept.is_empty() && failed.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if !done.is_empty() {
        parts.push(done.join(", "));
    }
    parts.extend(kept);
    if failed.is_empty() {
        Some(format!("qBittorrent categories: {}", parts.join("; ")))
    } else {
        parts.push(format!("failed for {}", failed.join(", ")));
        Some(format!("qBittorrent categories: {}", parts.join("; ")))
    }
}
