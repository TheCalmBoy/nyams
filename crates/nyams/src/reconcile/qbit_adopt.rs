use crate::App;
use crate::qbit_state::{LoginFailureKind, QbitState, now_unix};
use nyams_arr::{
    ApiError, ArrKind, MANAGED_CLIENT_NAME, QbitClient, Secret, Transport, field_value,
    is_private_or_local_ip, is_this_machine,
};
use nyams_config::Mode;
use std::sync::Arc;
use super::{
    LOCAL_QBIT_USER, QbitGate, QbitTarget, WAIT_READY, arr_endpoint, arr_specs, cooldown_text,
    doctor_ban_cooldown, login_fingerprint, own_hosts, qbit_ban_restart_hint, qbit_env_keys,
};

/// Arr-stored credentials candidate for adoption. Password in a
/// `Secret` (redacted `Debug`, wiped on drop), never in a report.
pub(super) struct AdoptCandidate {
    pub(super) source: ArrKind,
    /// Evidence rank, lower stronger: (host tier, managed, disabled).
    /// Compared across apps: the one adoption login goes to the
    /// strongest candidate anywhere.
    pub(super) rank: (u8, u8, u8),
    pub(super) username: String,
    pub(super) password: Secret,
}

impl std::fmt::Debug for AdoptCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdoptCandidate")
            .field("source", &self.source)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// How strongly a stored client's host/port identify it as *this*
/// qBit (lower stronger), or `None` for elsewhere — adopting
/// another instance's credentials burns a login towards a ban.
/// Exact entered host, then proven this-machine spellings, then
/// private-IP only with matching port (stale-DHCP legacy client).
/// Port must be present and equal: different port, different qBit.
pub(super) fn stored_client_tier(
    host: &str,
    port: Option<u16>,
    target: &QbitTarget,
    own_hosts: &[String],
) -> Option<u8> {
    if port != Some(target.port) {
        return None;
    }
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let entered = target
        .entered_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.eq_ignore_ascii_case(entered) {
        return Some(0);
    }
    if !target.this_machine {
        // Another machine's qBittorrent: only a client pointing at
        // the entered host itself stores its credentials.
        return None;
    }
    if is_this_machine(host)
        || own_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
        || (target.local && host.eq_ignore_ascii_case("qbittorrent"))
    {
        return Some(1);
    }
    // Port already proven equal above: the stale-DHCP spelling.
    if is_private_or_local_ip(host) {
        return Some(2);
    }
    None
}

/// Adoptable stored credentials from one local Arr app, or why
/// none. Pure, no login. Must point at this qBit (same host/port/
/// `useSsl`/`urlBase` — different scheme or proxy path is a
/// different instance), non-empty user/pass (masked is not a
/// credential), and differ from the rejected `.env` pair. Strongest
/// host evidence wins; foreign beats managed (managed was written
/// from `.env`, likelier the wrong pair); enabled beats disabled.
pub(super) fn stored_qbit_candidate(
    source: ArrKind,
    clients: &[serde_json::Map<String, serde_json::Value>],
    target: &QbitTarget,
    own_hosts: &[String],
) -> Result<AdoptCandidate, &'static str> {
    fn field_str<'a>(
        obj: &'a serde_json::Map<String, serde_json::Value>,
        name: &str,
    ) -> &'a str {
        field_value(obj, name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    }
    let mut ranked: Vec<((u8, u8, u8), usize, AdoptCandidate)> = Vec::new();
    let (mut saw_qbit, mut saw_host_match, mut saw_identical, mut saw_incomplete) =
        (false, false, false, false);
    for (index, client) in clients.iter().enumerate() {
        if client.get("implementation").and_then(serde_json::Value::as_str)
            != Some("QBittorrent")
        {
            continue;
        }
        saw_qbit = true;
        let port = match field_value(client, "port") {
            Some(serde_json::Value::Number(n)) => {
                n.as_u64().and_then(|p| u16::try_from(p).ok())
            }
            Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
            _ => None,
        };
        let Some(tier) = stored_client_tier(field_str(client, "host"), port, target, own_hosts)
        else {
            continue;
        };
        // Different scheme/urlBase = different qBit (e.g. behind a proxy
        // path). Absent fields take Servarr defaults; wrong-typed present
        // field fails closed.
        let use_ssl = match field_value(client, "useSsl") {
            None => Some(false),
            Some(serde_json::Value::Bool(b)) => Some(*b),
            Some(_) => None,
        };
        let url_base = match field_value(client, "urlBase") {
            None => Some(""),
            Some(serde_json::Value::String(s)) => Some(s.trim().trim_matches('/')),
            Some(_) => None,
        };
        if use_ssl != Some(target.use_ssl)
            || url_base != Some(target.url_base.trim().trim_matches('/'))
        {
            continue;
        }
        saw_host_match = true;
        let username = field_str(client, "username").trim().to_string();
        let password = field_str(client, "password");
        if username.is_empty()
            || password.is_empty()
            || password.chars().all(|c| c == '*')
        {
            saw_incomplete = true;
            continue;
        }
        if username == target.username && password == target.password {
            saw_identical = true;
            continue;
        }
        let managed = client.get("name").and_then(serde_json::Value::as_str)
            == Some(MANAGED_CLIENT_NAME);
        let disabled =
            client.get("enable").and_then(serde_json::Value::as_bool) != Some(true);
        let rank = (tier, u8::from(managed), u8::from(disabled));
        ranked.push((
            rank,
            index,
            AdoptCandidate {
                source,
                rank,
                username,
                password: Secret::new(password.to_string()),
            },
        ));
    }
    ranked.sort_by_key(|a| (a.0, a.1));
    if let Some((_, _, candidate)) = ranked.into_iter().next() {
        return Ok(candidate);
    }
    Err(if !saw_qbit {
        "no qBittorrent download client stored"
    } else if !saw_host_match {
        "no stored qBittorrent client points at this qBittorrent (host/port/useSsl/urlBase)"
    } else if saw_identical && !saw_incomplete {
        "stored credentials are identical to .env, so they were not retried"
    } else {
        "stored qBittorrent credentials are empty or masked"
    })
}

/// Strongest adoptable credentials across Sonarr/Radarr/Lidarr
/// (that order breaks ties): the one adoption login goes to the
/// best evidence anywhere; an optimal candidate returns without
/// reading later apps. Local-mode Arr only — an external Arr may
/// run elsewhere (its URL spelling this machine proves nothing)
/// and its stored credentials must never be sent to or adopted
/// for this qBit, so external apps are skipped unread. Read-only;
/// caller makes the single login attempt, never a second. Each
/// app gets the readiness wait (may still be coming up on start).
pub(super) fn fetch_adopt_candidate(
    app: &App,
    target: &QbitTarget,
    t: &Arc<dyn Transport>,
) -> Result<AdoptCandidate, String> {
    let mut notes: Vec<String> = Vec::new();
    let mut best: Option<AdoptCandidate> = None;
    for (kind, service, enabled, mode, external_url, external_key, local_key, lk, eu, ek) in
        arr_specs(app)
    {
        if !enabled {
            notes.push(format!("{} disabled", kind.name()));
            continue;
        }
        if mode != Mode::Local {
            // Never even read: gate is the mode, not the URL.
            notes.push(format!(
                "{} external, not read for credential adoption \
                 (only local Arr apps on this machine are)",
                kind.name()
            ));
            continue;
        }
        let ep = match arr_endpoint(
            kind, service, mode, external_url, external_key, local_key, lk, eu, ek,
        ) {
            Ok(ep) => ep,
            Err(reason) => {
                notes.push(format!("{}: {reason}", kind.name()));
                continue;
            }
        };
        let client = ep.client(t);
        if let Err(e) = client.wait_ready(WAIT_READY) {
            notes.push(format!("{} not ready: {e}", kind.name()));
            continue;
        }
        let clients = match client.download_clients() {
            Ok(v) => v,
            Err(e) => {
                notes.push(format!(
                    "{} download clients could not be read: {e}",
                    kind.name()
                ));
                continue;
            }
        };
        match stored_qbit_candidate(kind, &clients, target, &own_hosts()) {
            Ok(candidate) => {
                // Nothing can beat exact-host + foreign + enabled:
                // stop here, later apps are not even read.
                if candidate.rank == (0, 0, 0) {
                    return Ok(candidate);
                }
                if best.as_ref().is_none_or(|b| candidate.rank < b.rank) {
                    best = Some(candidate);
                }
            }
            Err(reason) => notes.push(format!("{}: {reason}", kind.name())),
        }
    }
    match best {
        Some(candidate) => Ok(candidate),
        None => Err(notes.join("; ")),
    }
}

/// Persist proven adopted credentials via `Config::save` (atomic,
/// 0600, symlink-refusing) and in memory, so later saves this run
/// cannot write the old pair back. In-memory update even if save
/// fails: proven for this run either way.
pub(super) fn persist_adopted_credentials(
    app: &mut App,
    local: bool,
    candidate: &AdoptCandidate,
) -> Result<(), String> {
    if local {
        // has a key.
        app.cfg.qbittorrent_password = candidate.password.expose().to_string();
    } else {
        app.cfg.qbittorrent_external_username = candidate.username.clone();
        // Canonical password only; no legacy alias duplicate rendered.
        app.cfg.qbittorrent_password = candidate.password.expose().to_string();
    }
    app.cfg
        .save(&app.env_path)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Why adoption is tried: `.env` pair rejected, still in cooldown
/// (adoption then is the only login allowed, candidate permitting),
/// or no `.env` pair exists (adoption costs the only attempt).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EnvLogin {
    Rejected,
    RejectedCooldown { remaining_secs: u64 },
    NotSet,
}

/// After `.env` rejection (or no pair): exactly one login attempt
/// with the strongest stored candidate. Success adopts into `.env`;
/// any failure stops — no second candidate, ever (bans). Client
/// writes stay blocked on failure: writing the known-bad pair
/// would stomp the stored pair and make Servarr re-test it.
pub(super) fn adopt_stored_credentials(
    app: &mut App,
    target: &mut QbitTarget,
    t: &Arc<dyn Transport>,
    env_login: EnvLogin,
    state: &mut QbitState,
) -> (String, QbitGate) {
    let env_state = match env_login {
        EnvLogin::Rejected => ".env credentials rejected (Fails.)".to_string(),
        EnvLogin::RejectedCooldown { remaining_secs } => format!(
            ".env credentials rejected on a previous start (login cooldown \
             {} left; not retried, to avoid an IP ban)",
            cooldown_text(remaining_secs)
        ),
        EnvLogin::NotSet => ".env credentials not set".to_string(),
    };
    // Doctor-recorded IP ban beats every adoption path, checked here
    // too so no caller can spend the adoption login inside a ban.
    if let Some(remaining) = doctor_ban_cooldown(app, target) {
        return (
            format!(
                "qBittorrent: {env_state}; IP banned after failed logins at {}; \
                 no adoption login attempted (ban cooldown {} left, recorded \
                 by doctor); {}",
                target.verify_base,
                cooldown_text(remaining),
                qbit_ban_restart_hint(target.local)
            ),
            QbitGate::BlockClientWrites(
                "qBittorrent has banned this IP; download client left untouched \
                 so Servarr does not deepen the ban"
                    .to_string(),
            ),
        );
    }
    let candidate = match fetch_adopt_candidate(app, target, t) {
        Ok(candidate) => candidate,
        Err(notes) => {
            // Nothing to adopt: unproven credentials block client writes
            // (already-correct still reports; unset external credentials are
            // never written over a stored pair guessing auth is bypassed).
            return match (env_login, target.local) {
                (EnvLogin::NotSet, false) => (
                    format!(
                        "qBittorrent: login not verified (external username/password \
                         not both set); no stored credentials to adopt ({notes})"
                    ),
                    QbitGate::BlockClientWrites(
                        "qBittorrent credentials are not set in .env, so they are \
                         unproven and will not be written to the Arr apps; set \
                         QBITTORRENT_EXTERNAL_USERNAME / QBITTORRENT_PASSWORD, \
                         then run `nyams start` again"
                            .to_string(),
                    ),
                ),
                (EnvLogin::NotSet, true) => (
                    format!(
                        "qBittorrent: login not verified (QBITTORRENT_PASSWORD is not \
                         set; no default password is tried); no stored credentials \
                         to adopt ({notes})"
                    ),
                    QbitGate::BlockClientWrites(
                        "QBITTORRENT_PASSWORD is not set, so the local qBittorrent \
                         password is unknown and will not be overwritten with an \
                         empty one"
                            .to_string(),
                    ),
                ),
                (EnvLogin::Rejected, _) | (EnvLogin::RejectedCooldown { .. }, _) => (
                    format!(
                        "qBittorrent: {env_state}; no stored credentials to \
                         adopt ({notes}); fix {} in .env to match qBittorrent, then \
                         run `nyams start` again (no further login attempted, to \
                         avoid an IP ban)",
                        qbit_env_keys(target.local)
                    ),
                    QbitGate::BlockClientWrites(
                        "qBittorrent login check failed (credentials rejected); \
                         download client left untouched so Servarr does not re-test \
                         the same credentials"
                            .to_string(),
                    ),
                ),
            };
        }
    };

    let source = candidate.source.name();
    // The candidate itself may be the pair that failed/banned on a
    // previous start: do not spend another login on it inside its
    // cooldown, even though the `.env` pair was not retried either.
    let candidate_fingerprint = login_fingerprint(
        &target.verify_base,
        &candidate.username,
        candidate.password.expose(),
    );
    if let Some((kind, remaining)) =
        state.cooldown_remaining(&candidate_fingerprint, now_unix())
    {
        return (
            format!(
                "qBittorrent: {env_state}; the credentials stored in {source} \
                 {} on a previous start (login cooldown {} left; no login \
                 attempted, to avoid an IP ban); fix {} in .env and the \
                 {source} download client to match qBittorrent — a config \
                 change clears the cooldown — or delete {} to retry now",
                match kind {
                    LoginFailureKind::Rejected => "were also rejected",
                    LoginFailureKind::Banned => "hit an IP ban",
                },
                cooldown_text(remaining),
                qbit_env_keys(target.local),
                state.path().display()
            ),
            QbitGate::BlockClientWrites(
                "qBittorrent credentials are unproven and in login cooldown; \
                 download client left untouched so Servarr does not re-test them"
                    .to_string(),
            ),
        );
    }
    let client = QbitClient::new(t.clone(), &target.verify_base);
    match client.verify_login(&candidate.username, &candidate.password) {
        Ok(cookie) => {
            target.session_cookie = Some(cookie);
            // Proven: clear every failure record for this
            // qBittorrent (env pair + candidate alike).
            state.clear_logins_for(&target.verify_base);
            let saved = persist_adopted_credentials(app, target.local, &candidate);
            target.username = candidate.username.clone();
            target.password = candidate.password.expose().to_string();
            let mut line = format!(
                "qBittorrent: {env_state}; adopted the credentials stored in {source} \
                 (one login attempt, verified at {})",
                target.verify_base
            );
            match saved {
                Ok(()) => line.push_str(&format!(
                    "; updated {} in .env",
                    qbit_env_keys(target.local)
                )),
                Err(e) => line.push_str(&format!(
                    "; updating {} in .env failed: {e} (adopted credentials used \
                     for this run only; fix .env, then run `nyams start` again)",
                    qbit_env_keys(target.local)
                )),
            }
            if target.local && candidate.username != LOCAL_QBIT_USER {
                line.push_str(
                    "; note: the adopted username is not `admin` and local \
                     qBittorrent has no username setting in .env, so only the \
                     password was saved — set the qBittorrent WebUI username \
                     back to `admin` to stop re-adopting on every start",
                );
            }
            (line, QbitGate::Proceed)
        }
        Err(ApiError::Banned) => {
            state.record_failure(
                &candidate_fingerprint,
                &target.verify_base,
                LoginFailureKind::Banned,
                now_unix(),
            );
            (
                format!(
                    "qBittorrent: {env_state}; the one adoption attempt with the \
                     credentials stored in {source} hit an IP ban (HTTP 403); no \
                     further logins attempted; repeated starts will not re-login \
                     for {} (delete {} after restarting qBittorrent to retry \
                     immediately); {}",
                    cooldown_text(LoginFailureKind::Banned.cooldown_secs()),
                    state.path().display(),
                    qbit_ban_restart_hint(target.local)
                ),
                QbitGate::BlockClientWrites(
                    "qBittorrent has banned this IP; download client left untouched \
                     so Servarr does not deepen the ban"
                        .to_string(),
                ),
            )
        }
        Err(ApiError::LoginFailed) => {
            state.record_failure(
                &candidate_fingerprint,
                &target.verify_base,
                LoginFailureKind::Rejected,
                now_unix(),
            );
            (
                format!(
                    "qBittorrent: {env_state} and the credentials stored in {source} \
                     were also rejected (one adoption attempt; no further logins \
                     attempted, to avoid an IP ban); fix {} in .env and the {source} \
                     download client to match qBittorrent, then run `nyams start` \
                     again (a config change clears the {} login cooldown)",
                    qbit_env_keys(target.local),
                    cooldown_text(LoginFailureKind::Rejected.cooldown_secs())
                ),
                QbitGate::BlockClientWrites(
                    "qBittorrent login check failed (credentials rejected); download \
                     client left untouched so Servarr does not re-test the same \
                     credentials"
                        .to_string(),
                ),
            )
        }
        Err(e) => (
            format!(
                "qBittorrent: {env_state}; the one adoption attempt with the \
                 credentials stored in {source} failed ({e}); no further logins \
                 attempted"
            ),
            QbitGate::BlockClientWrites(format!(
                "qBittorrent credentials are unproven ({e}); download client left \
                 untouched so the stored credentials are not overwritten"
            )),
        ),
    }
}
