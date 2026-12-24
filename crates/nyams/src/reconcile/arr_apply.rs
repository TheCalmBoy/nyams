use crate::App;
use crate::provision::secret_fingerprint;
use nyams_arr::{
    Action, ApiError, ArrClient, ArrKind, ChangeKind, DesiredClient, DesiredMapping,
    DesiredProxy, HostProxyPlan, MANAGED_CLIENT_NAME, Secret, Transport, build_create_client,
    diff_desired_fields, diff_download_client, diff_remote_path_mapping, field_value,
    is_this_machine, merge_fields, own_interface_ips, plan_desired_proxy, plan_hardlinks,
    plan_download_client_with_hosts, plan_host_proxy_fix, plan_remote_path_mapping_with_hosts,
    retry_connection_refused, translate_container_path_to_host, translate_host_path_to_container,
};
use nyams_compose::DesiredState;
use std::sync::Arc;
use std::time::Duration;
use super::{service_enabled,
    Endpoint, QbitGate, QbitTarget, SharedQbitState, WAIT_READY, changed_note, parse_url,
    retry_note, root_for, secret_field_masked,
};

pub(super) fn norm_path(p: &str) -> &str {
    let t = p.trim();
    if t.len() > 1 {
        t.trim_end_matches('/')
    } else {
        t
    }
}

pub(super) fn own_hosts() -> Vec<String> {
    own_interface_ips().iter().map(|ip| ip.to_string()).collect()
}

/// This-machine hosts for planner adoption: own IPs, plus
/// `qbittorrent` service DNS when that is the desired host (only
/// derived for local Arr -> local qBit on bridge/gluetun alias,
/// so such a client is this stack's own, not a duplicate). A
/// foreign stack's `qbittorrent` is never adopted this way.
pub(super) fn adoption_hosts(desired_host: &str) -> Vec<String> {
    let mut hosts = own_hosts();
    if desired_host.eq_ignore_ascii_case("qbittorrent") {
        hosts.push("qbittorrent".to_string());
    }
    hosts
}

/// Local containers always; external when host is loopback/own LAN.
pub(super) fn endpoint_this_machine(ep: &Endpoint) -> bool {
    ep.local
        || parse_url(&ep.base)
            .map(|p| is_this_machine(&p.host))
            .unwrap_or(false)
}

/// Translate path to the reading side: local container sees
/// MEDIA_DIRECTORY at /data, host-native Arr sees host path.
/// Already-right, outside-tree, and other-machine paths pass
/// through — entered paths are never second-guessed beyond this.
pub(super) fn path_for_endpoint(ep: &Endpoint, media_directory: &str, path: &str) -> String {
    if ep.local {
        translate_host_path_to_container(path, media_directory)
            .unwrap_or_else(|| path.to_string())
    } else if endpoint_this_machine(ep) {
        translate_container_path_to_host(path, media_directory)
            .unwrap_or_else(|| path.to_string())
    } else {
        path.to_string()
    }
}

/// Repair persisted Servarr proxy dead in this local container
/// (loopback proxy on bridge, local not bypassed), before any
/// outbound-testing write. External endpoints never touched.
pub(super) fn apply_host_proxy_fix(app: &App, ep: &Endpoint, client: &ArrClient) -> Option<String> {
    if !ep.local {
        return None;
    }
    let mut note = String::new();
    let host_network = match app.podman.is_host_network(ep.service) {
        Ok(v) => v,
        Err(e) => {
            note = format!(" (network mode of {} unknown: {e}; assumed bridge)", ep.service);
            false
        }
    };
    let actual = match client.host_config() {
        Ok(v) => v,
        Err(e) => return Some(format!("proxy fix failed: {e}")),
    };
    let assigned = nyams_config::resolve_service_proxies(&app.cfg.proxies, &app.cfg.service_proxies)
        .ok().and_then(|m| m.get(ep.service).cloned());
    let plan = match &assigned {
        Some(proxy) => plan_desired_proxy(&actual, &DesiredProxy {
            scheme: proxy.scheme.clone(),
            host: nyams_config::container_host(&proxy.host),
            port: proxy.port,
            username: proxy.username.clone(),
            password: proxy.password.clone(),
        }),
        None => plan_host_proxy_fix(&actual, host_network),
    };
    match plan {
        HostProxyPlan::Noop { .. } => None,
        HostProxyPlan::Skip { reason } => Some(format!("proxy fix skipped: {reason}")),
        HostProxyPlan::Update { payload, description } => {
            match client.update_host_config(&payload) {
                Ok(()) => Some(format!("proxy corrected ({description}){note}")),
                Err(e) => Some(format!("proxy fix failed: {e}")),
            }
        }
    }
}

/// Disable every enabled download client in a fallback Arr app
/// (original Sonarr/Radarr/Lidarr while an alt stack is primary,
/// or Unarr personalities while it is not). Stored wiring/data is
/// kept — switching primary back re-enables via the normal
/// reconcile planner — but a running fallback can no longer grab.
/// Force-save PUTs: Servarr must not connection-test a client we
/// are switching off (qBit may be unreachable from it by design).
/// A stopped local fallback is dormant, not a failure: whole-stack
/// start does not start it, and an explicit named start runs this
/// same reconcile before reporting success.
pub(super) fn disable_fallback_download_clients(
    app: &App,
    ep: &Endpoint,
    t: &Arc<dyn Transport>,
    primary: &str,
) -> String {
    let name = ep.kind.name();
    if ep.local {
        match app.podman.container_state(ep.service) {
            Ok(Some(state)) if state.is_running() => {}
            Ok(_) => {
                return format!(
                    "{name}: fallback ({primary} is primary) — container not \
                     running, download clients dormant; data kept, switch \
                     primary back to re-wire"
                );
            }
            Err(_) => {} // state unknown: probe the API, it decides
        }
    }
    let client = ep.client(t);
    if ep.local {
        if let Err(e) = client.wait_ready(WAIT_READY) {
            return match e {
                ApiError::Unreachable { .. } => format!(
                    "{name}: fallback ({primary} is primary) — not reachable, \
                     download clients dormant; data kept"
                ),
                other => format!(
                    "{name}: fallback download-client disable failed: {other}; \
                     it may still grab alongside {primary} — fix the API \
                     key/reachability, then run `nyams start` again"
                ),
            };
        }
    }
    let clients = match client.download_clients() {
        Ok(v) => v,
        Err(ApiError::Unreachable { .. }) => {
            return format!(
                "{name}: fallback ({primary} is primary) — not reachable, \
                 download clients dormant; data kept"
            );
        }
        Err(e) => {
            return format!(
                "{name}: fallback download-client disable failed: {e}; it may \
                 still grab alongside {primary}"
            );
        }
    };
    let mut disabled: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for existing in &clients {
        if existing.get("enable").and_then(serde_json::Value::as_bool) != Some(true) {
            continue;
        }
        let label = existing
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("download client")
            .to_string();
        let Some(id) = existing
            .get("id")
            .and_then(serde_json::Value::as_i64)
            .filter(|id| *id > 0)
        else {
            errors.push(format!("{label} has no valid id"));
            continue;
        };
        let mut payload = serde_json::Value::Object(existing.clone());
        payload["enable"] = serde_json::json!(false);
        match client.update_download_client_force_save(id, &payload) {
            Ok(()) => disabled.push(label),
            Err(e) => errors.push(format!("{label}: {e}")),
        }
    }
    if !errors.is_empty() {
        return format!(
            "{name}: fallback download-client disable failed: {}; it may \
             still grab alongside {primary}",
            errors.join("; ")
        );
    }
    if disabled.is_empty() {
        format!(
            "{name}: fallback ({primary} is primary) — download clients \
             already disabled, cannot grab; data kept"
        )
    } else {
        format!(
            "{name}: fallback ({primary} is primary) — disabled download \
             client(s) {} so it cannot grab; data kept, switch primary \
             back to re-wire",
            disabled.join(", ")
        )
    }
}

/// Fingerprint of the desired managed download client, recorded
/// after a successful write (or an already-correct read) so a
/// masked-password GET can still no-op next start.
pub(super) fn desired_client_fingerprint(kind: ArrKind, desired: &DesiredClient) -> String {
    secret_fingerprint(
        "nyams-download-client-v1",
        &[
            kind.name(),
            &desired.host,
            &desired.port.to_string(),
            if desired.use_ssl { "ssl" } else { "plain" },
            &desired.url_base,
            &desired.username,
            desired.password.expose(),
            &desired.category,
        ],
    )
}

pub(super) fn applied_client_key(kind: ArrKind) -> String {
    format!("download-client:{}", kind.name())
}

/// Managed client matching on every readable field with masked
/// GET password (Sonarr/Radarr v3; Lidarr readable, hence no-ops).
/// Caller also requires applied-fingerprint match, so a rotated
/// `.env` password still forces one real PUT.
pub(super) fn managed_client_masked_noop(
    kind: ArrKind,
    desired: &DesiredClient,
    actual: &[serde_json::Map<String, serde_json::Value>],
) -> bool {
    let Some(managed) = actual.iter().find(|c| {
        c.get("implementation").and_then(serde_json::Value::as_str) == Some("QBittorrent")
            && c.get("name").and_then(serde_json::Value::as_str) == Some(MANAGED_CLIENT_NAME)
    }) else {
        return false;
    };
    if managed.get("enable").and_then(serde_json::Value::as_bool) != Some(true) {
        return false;
    }
    let (cat_field, _) = kind.category_field();
    let text = |name: &str| {
        field_value(managed, name).and_then(serde_json::Value::as_str)
    };
    let port = match field_value(managed, "port") {
        Some(serde_json::Value::Number(n)) => {
            n.as_u64().and_then(|p| u16::try_from(p).ok())
        }
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    };
    text("host") == Some(desired.host.as_str())
        && port == Some(desired.port)
        && field_value(managed, "useSsl").and_then(serde_json::Value::as_bool)
            == Some(desired.use_ssl)
        && text("urlBase").unwrap_or("") == desired.url_base
        && text(cat_field) == Some(desired.category.as_str())
        && text("username") == Some(desired.username.as_str())
        && secret_field_masked(field_value(managed, "password"))
}

/// Client-write connection-failure retry window: Servarr
/// validates by connecting to qBit, which may lag right after
/// `start` (DNS, just-applied proxy fix). Auth failures are never
/// retried — each burns a login towards a ban.
pub(super) const CLIENT_WRITE_RETRY_DEADLINE: Duration = Duration::from_secs(20);

pub(super) fn client_write_with_retry<F, S>(
    deadline: Duration,
    sleep: S,
    mut op: F,
) -> (Result<(), ApiError>, u32)
where
    F: FnMut() -> Result<(), ApiError>,
    S: FnMut(Duration),
{
    let attempts = std::cell::Cell::new(0u32);
    let result = retry_connection_refused(deadline, sleep, || {
        attempts.set(attempts.get() + 1);
        op()
    });
    (result, attempts.get())
}

pub(super) fn apply_download_client(
    client: &ArrClient,
    kind: ArrKind,
    desired: &DesiredClient,
    gate: &QbitGate,
    state: &SharedQbitState,
) -> String {
    apply_download_client_inner(
        client,
        kind,
        desired,
        gate,
        state,
        CLIENT_WRITE_RETRY_DEADLINE,
        std::thread::sleep,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_download_client_inner<S>(
    client: &ArrClient,
    kind: ArrKind,
    desired: &DesiredClient,
    gate: &QbitGate,
    state: &SharedQbitState,
    retry_deadline: Duration,
    sleep: S,
) -> String
where
    S: FnMut(Duration),
{
    let actual = match client.download_clients() {
        Ok(v) => v,
        Err(e) => return format!("download client failed: {e}"),
    };
    let fingerprint = desired_client_fingerprint(kind, desired);
    let key = applied_client_key(kind);
    let record_applied = |state: &SharedQbitState| {
        if let Ok(mut guard) = state.lock() {
            guard.record_applied(&key, &fingerprint);
        }
    };
    // Blocked gate: unproven credentials are never written. The
    // read-only already-correct checks below still run, so a
    // client that already matches reports as correct, not skipped.
    let blocked = match gate {
        QbitGate::Proceed => None,
        QbitGate::BlockClientWrites(reason) => Some(reason.as_str()),
    };
    match plan_download_client_with_hosts(kind, desired, &actual, &adoption_hosts(&desired.host)) {
        Action::Noop { .. } => {
            // Planner Noop is not proof: Servarr masks the secret and the
            // planner counts a mask as matching. Recording the fingerprint
            // on masked first sight poisons rotation forever (stored secret
            // may be old, repairing PUT always skipped). Record only after
            // a successful write or readable-secret Noop — never masked
            // first sight, blocked gate, or adopted foreign client.
            let managed = actual.iter().find(|c| {
                c.get("implementation").and_then(serde_json::Value::as_str)
                    == Some("QBittorrent")
                    && c.get("name").and_then(serde_json::Value::as_str)
                        == Some(MANAGED_CLIENT_NAME)
            });
            let masked = managed.is_some_and(|c| {
                secret_field_masked(field_value(c, "password"))
            });
            if masked {
                let recorded = state
                    .lock()
                    .ok()
                    .and_then(|guard| guard.applied_fingerprint(&key).map(str::to_string));
                if recorded.as_deref() == Some(fingerprint.as_str()) {
                    // This exact desired client is what nyams last
                    // successfully wrote: read-only already-correct,
                    // even under a blocked gate.
                    return format!(
                        "download client already correct ({}:{}; stored password is masked by {}, last-applied fingerprint matches)",
                        desired.host,
                        desired.port,
                        kind.name()
                    );
                }
                // Unknown/rotated stored secret: one repairing PUT, then record.
                // Blocked gate: nothing written or recorded, later proven start
                // still repairs.
                if let Some(reason) = blocked {
                    return format!("download client skipped: {reason}");
                }
                let managed = managed.expect("masked implies managed");
                let Some(id) = managed
                    .get("id")
                    .and_then(serde_json::Value::as_i64)
                    .filter(|id| *id > 0)
                else {
                    return format!(
                        "download client failed: {MANAGED_CLIENT_NAME} has no valid id; fix it in {} manually",
                        kind.name()
                    );
                };
                let mut payload = serde_json::Value::Object(managed.clone());
                if let Some(fields) =
                    payload.get_mut("fields").and_then(serde_json::Value::as_array_mut)
                {
                    for field in fields.iter_mut() {
                        if field.get("name").and_then(serde_json::Value::as_str)
                            == Some("password")
                        {
                            field["value"] = serde_json::Value::String(
                                desired.password.expose().to_string(),
                            );
                        }
                    }
                }
                let (result, attempts) =
                    client_write_with_retry(retry_deadline, sleep, || {
                        client.update_download_client(id, &payload)
                    });
                return match result {
                    Ok(()) => {
                        record_applied(state);
                        format!(
                            "download client updated (-> {}:{}){}",
                            desired.host,
                            desired.port,
                            retry_note(attempts)
                        )
                    }
                    Err(e) => format!(
                        "download client failed: {e}{}",
                        retry_note(attempts)
                    ),
                };
            }
            // Readable secret already equal (planner compared it),
            // or an adopted foreign client whose credentials are
            // deliberately kept. Only the managed readable case is
            // proof nyams' desired client is applied; adopted and
            // blocked-gate reads record nothing.
            if managed.is_some() && blocked.is_none() {
                record_applied(state);
            }
            format!(
                "download client already correct ({}:{})",
                desired.host, desired.port
            )
        }
        Action::Skip { reason } => format!("download client skipped: {reason}"),
        Action::CreateClient { fields } => {
            if let Some(reason) = blocked {
                return format!("download client skipped: {reason}");
            }
            let schema = match client.download_client_schema() {
                Ok(v) => v,
                Err(e) => return format!("download client failed: {e}"),
            };
            let Some(payload) = build_create_client(&schema, &fields) else {
                return format!(
                    "download client failed: {} download client schema has no QBittorrent template",
                    kind.name()
                );
            };
            // Duplicate guard: before any retry POST, re-list — if
            // the first create actually landed (response lost), the
            // managed client exists and re-POSTing would duplicate
            // it (planners only ever find the first).
            let create_attempts = std::cell::Cell::new(0u32);
            let (result, attempts) = client_write_with_retry(retry_deadline, sleep, || {
                create_attempts.set(create_attempts.get() + 1);
                if create_attempts.get() > 1 {
                    if let Ok(existing) = client.download_clients() {
                        if existing.iter().any(|c| {
                            c.get("implementation")
                                .and_then(serde_json::Value::as_str)
                                == Some("QBittorrent")
                                && c.get("name").and_then(serde_json::Value::as_str)
                                    == Some(MANAGED_CLIENT_NAME)
                        }) {
                            return Ok(());
                        }
                    }
                }
                client.create_download_client(&payload).map(|_| ())
            });
            match result {
                Ok(()) => {
                    record_applied(state);
                    format!(
                        "download client created (qBittorrent (NYAMS) -> {}:{}{}){}",
                        desired.host,
                        desired.port,
                        changed_note(&diff_download_client(kind, desired, None, true)),
                        retry_note(attempts)
                    )
                }
                Err(e) => format!("download client failed: {e}{}", retry_note(attempts)),
            }
        }
        Action::UpdateClient { id, payload, adopted } => {
            // Masked-password no-op: readable fields match and this exact
            // client is what nyams last wrote, so a PUT would only make
            // Servarr re-test login. Skip even under a blocked gate.
            if !adopted && managed_client_masked_noop(kind, desired, &actual) {
                let recorded = state
                    .lock()
                    .ok()
                    .and_then(|guard| guard.applied_fingerprint(&key).map(str::to_string));
                if recorded.as_deref() == Some(fingerprint.as_str()) {
                    return format!(
 "download client already correct ({}:{}; stored password is masked by {}, last-applied fingerprint matches)",
                        desired.host,
                        desired.port,
                        kind.name()
                    );
                }
            }
            if let Some(reason) = blocked {
                return format!("download client skipped: {reason}");
            }
            // Field-level diff names what drifted (password by
            // name only); adopted clients keep credentials/category.
            let existing = actual
                .iter()
                .find(|c| c.get("id").and_then(serde_json::Value::as_i64) == Some(id));
            let note = changed_note(&diff_download_client(
                kind,
                desired,
                existing,
                !adopted,
            ));
            let (result, attempts) = client_write_with_retry(retry_deadline, sleep, || {
                client.update_download_client(id, &payload)
            });
            match result {
                Ok(()) => {
                    if !adopted {
                        record_applied(state);
                    }
                    format!(
                        "download client {} (-> {}:{}{}){}",
                        if adopted { "adopted and corrected" } else { "updated" },
                        desired.host,
                        desired.port,
                        note,
                        retry_note(attempts)
                    )
                }
                Err(e) => format!("download client failed: {e}{}", retry_note(attempts)),
            }
        }
        other => format!("download client skipped: unexpected plan {other:?}"),
    }
}

pub(super) fn apply_mapping(client: &ArrClient, desired: &DesiredMapping) -> String {
    let actual = match client.remote_path_mappings() {
        Ok(v) => v,
        Err(e) => return format!("remote path mapping failed: {e}"),
    };
    match plan_remote_path_mapping_with_hosts(desired, &actual, &adoption_hosts(&desired.host)) {
        Action::Noop { .. } => format!(
            "remote path mapping already correct ({} -> {})",
            desired.remote_path, desired.local_path
        ),
        Action::Skip { reason } => format!("remote path mapping skipped: {reason}"),
        Action::CreateMapping { payload } => match client.create_remote_path_mapping(&payload) {
            Ok(()) => format!(
                "remote path mapping created ({} -> {}{})",
                desired.remote_path,
                desired.local_path,
                changed_note(&diff_remote_path_mapping(desired, None))
            ),
            Err(e) => format!("remote path mapping failed: {e}"),
        },
        Action::UpdateMapping { id, payload } => {
            let existing = actual
                .iter()
                .find(|m| m.get("id").and_then(serde_json::Value::as_i64) == Some(id));
            let note = changed_note(&diff_remote_path_mapping(desired, existing));
            match client.update_remote_path_mapping(id, &payload) {
                Ok(()) => format!(
                    "remote path mapping corrected ({} -> {}{})",
                    desired.remote_path, desired.local_path, note
                ),
                Err(e) => format!("remote path mapping failed: {e}"),
            }
        }
        other => format!("remote path mapping skipped: unexpected plan {other:?}"),
    }
}

pub(super) fn apply_root_folder(client: &ArrClient, root: &str) -> String {
    let actual = match client.root_folders() {
        Ok(v) => v,
        Err(e) => return format!("root folder failed: {e}"),
    };
    let present = actual.iter().any(|f| {
        f.get("path")
            .and_then(serde_json::Value::as_str)
            .map(|p| norm_path(p) == norm_path(root))
            .unwrap_or(false)
    });
    if present {
        return format!("root folder already present ({root})");
    }
    // Add the desired root; foreign roots are never deleted.
    match client.create_root_folder(root) {
        Ok(()) => format!("root folder created ({root})"),
        Err(e) => format!("root folder failed: {e}"),
    }
}

/// Diff desired top-level config fields against the actual
/// object and PUT (full-object, unknown fields preserved) only
/// on drift. Returns the change either way.
pub(super) fn apply_config_fields(
    client: &ArrClient,
    path: &str,
    actual: &serde_json::Value,
    desired: &[(&str, serde_json::Value)],
) -> Result<nyams_arr::Change, ApiError> {
    let Some(obj) = actual.as_object() else {
        return Ok(diff_desired_fields(path, None, &[]));
    };
    let desired: Vec<(String, serde_json::Value)> = desired
        .iter()
        .map(|(n, v)| (n.to_string(), v.clone()))
        .collect();
    let change = diff_desired_fields(path, Some(obj), &desired);
    if change.kind == ChangeKind::Update {
        let mut payload = obj.clone();
        for (name, value) in &desired {
            payload.insert(name.clone(), value.clone());
        }
        let id = payload
            .get("id")
            .and_then(serde_json::Value::as_i64)
            .filter(|id| *id > 0)
            .unwrap_or(1);
        client.send_json("PUT", &format!("{path}/{id}"), &serde_json::Value::Object(payload))?;
    }
    Ok(change)
}

/// Managed SABnzbd client reconcile: create when absent, correct
/// drifted fields in place when present, noop when exact.
/// The API key is named in changed-field notes, never valued.
pub(super) fn apply_sabnzbd_client(client: &ArrClient, api_key: &str) -> String {
    let desired: Vec<(String, serde_json::Value)> = vec![
        ("host".into(), serde_json::json!("sabnzbd")),
        ("port".into(), serde_json::json!(8080)),
        ("useSsl".into(), serde_json::json!(false)),
        ("apiKey".into(), serde_json::json!(api_key)),
        ("tvCategory".into(), serde_json::json!("tv")),
        ("movieCategory".into(), serde_json::json!("movies")),
        ("musicCategory".into(), serde_json::json!("music")),
        ("enable".into(), serde_json::json!(true)),
    ];
    let existing = client.download_clients().unwrap_or_default();
    let managed = existing.iter().find(|c| {
        c.get("name").and_then(serde_json::Value::as_str) == Some("SABnzbd (NYAMS)")
    });
    let change = diff_desired_fields("SABnzbd client", managed, &desired);
    match change.kind {
        ChangeKind::Noop => "SABnzbd client already correct".into(),
        ChangeKind::Create => {
            let payload = serde_json::json!({"name":"SABnzbd (NYAMS)","enable":true,"protocol":"usenet","priority":1,"implementation":"Sabnzbd","configContract":"SabnzbdSettings","fields":[{"name":"host","value":"sabnzbd"},{"name":"port","value":8080},{"name":"useSsl","value":false},{"name":"apiKey","value":api_key},{"name":"tvCategory","value":"tv"},{"name":"movieCategory","value":"movies"},{"name":"musicCategory","value":"music"}]});
            match client.create_download_client(&payload) {
                Ok(_) => format!("SABnzbd client wired{}", changed_note(&change)),
                Err(e) => format!("SABnzbd client failed: {e}"),
            }
        }
        ChangeKind::Update => {
            let (Some(managed), Some(id)) = (managed, change.id) else {
                return "SABnzbd client failed: SABnzbd (NYAMS) has no valid id".into();
            };
            let mut payload = managed.clone();
            payload.insert("enable".into(), serde_json::json!(true));
            let updates: Vec<(&str, serde_json::Value)> = desired
                .iter()
                .filter(|(n, _)| n != "enable")
                .map(|(n, v)| (n.as_str(), v.clone()))
                .collect();
            let merged = merge_fields(payload.get("fields"), &updates);
            payload.insert("fields".into(), merged);
            match client.update_download_client(id, &serde_json::Value::Object(payload)) {
                Ok(()) => format!("SABnzbd client corrected{}", changed_note(&change)),
                Err(e) => format!("SABnzbd client failed: {e}"),
            }
        }
    }
}

pub(super) fn reconcile_arr(
    app: &App,
    ep: &Endpoint,
    desired_state: &DesiredState,
    qbit: &Result<QbitTarget, String>,
    gate: &QbitGate,
    t: &Arc<dyn Transport>,
    state: &SharedQbitState,
) -> String {
    let name = ep.kind.name();
    let client = ep.client(t);
    if let Err(e) = client.wait_ready(WAIT_READY) {
        return format!("{name}: not ready, skipped: {e}");
    }
    let mut parts: Vec<String> = Vec::new();

    // Dead persisted proxy first: it breaks every outbound test
    // Servarr runs while saving the objects below.
    if let Some(part) = apply_host_proxy_fix(app, ep, &client) {
        parts.push(part);
    }
    if let Some(part) = apply_hardlink_fix(ep, &client) {
        parts.push(part);
    }
    if ep.local {
        // Naming: rename on, season folders (Tomodachi lesson),
        // extra files. Field-diff gated: PUT only on drift, so
        // an already-correct start writes nothing.
        if let Ok(naming) = client.get_json("/config/naming") {
            let desired = [
                ("renameEpisodes", serde_json::json!(true)),
                ("renameMovies", serde_json::json!(true)),
                ("seasonFolderFormat", serde_json::json!("Season {season:00}")),
            ];
            match apply_config_fields(&client, "/config/naming", &naming, &desired) {
                Ok(change) => parts.push(format!(
                    "naming rename + Season folders on{}",
                    changed_note(&change)
                )),
                Err(e) => parts.push(format!("naming failed: {e}")),
            }
        }
        if let Ok(mm) = client.get_json("/config/mediamanagement") {
            let desired = [
                ("importExtraFiles", serde_json::json!(true)),
                ("extraFileExtensions", serde_json::json!("srt,ass,ssa,nfo")),
                ("enableMediaInfo", serde_json::json!(true)),
            ];
            let _ = apply_config_fields(&client, "/config/mediamanagement", &mm, &desired);
        }
        // SABnzbd download client: field-level diff, not
        // skip-by-name — a rotated key / drifted host / disabled
        // client is corrected, an exact one is left alone.
        if service_enabled(app, "sabnzbd") && !app.cfg.sabnzbd_api_key.trim().is_empty() {
            parts.push(apply_sabnzbd_client(&client, &app.cfg.sabnzbd_api_key));
        }
    }

    match qbit {
        Err(reason) => parts.push(format!("download client skipped: {reason}")),
        Ok(target) => {
            // Host resolution: only a local Arr container has a network
            // mode to ask Podman about. An external Arr gets the entered
            // host as-is (127.0.0.1 for local qBit = same machine).
            let mut note = String::new();
            let host = if ep.local && target.local {
                // Local Arr -> local qBit by service DNS: `qbittorrent` on the
                // bridge, gluetun alias under VPN. Replaces
                // host.containers.internal + published port, which may not answer
                // on the gateway under rootless pasta. Host-net gets loopback;
                // unknown mode is noted, not assumed.
                let host_network = match app.podman.is_host_network(ep.service) {
                    Ok(v) => v,
                    Err(e) => {
                        note = format!(
                            " (network mode of {} unknown: {e}; assumed bridge)",
                            ep.service
                        );
                        false
                    }
                };
                if host_network {
                    "127.0.0.1".to_string()
                } else {
                    "qbittorrent".to_string()
                }
            } else if ep.local && target.this_machine {
                let host_network = match app.podman.is_host_network(ep.service) {
                    Ok(v) => v,
                    Err(e) => {
                        note = format!(
                            " (network mode of {} unknown: {e}; assumed bridge)",
                            ep.service
                        );
                        false
                    }
                };
                // this_machine is evidence-proven (see qbit_target):
                // gateway on bridge, loopback on host-net — never
                // the entered (possibly stale) LAN IP.
                if host_network {
                    "127.0.0.1".to_string()
                } else {
                    "host.containers.internal".to_string()
                }
            } else {
                target.entered_host.clone()
            };

            let client_part = parts.len();
            // The gate travels into apply: blocked = read-only
            // already-correct check, never a write of unproven
            // credentials.
            let desired_client = DesiredClient {
                host: host.clone(),
                port: target.port,
                use_ssl: target.use_ssl,
                url_base: target.url_base.clone(),
                username: target.username.clone(),
                password: Secret::new(target.password.clone()),
                category: ep.kind.category_field().1.to_string(),
                this_machine: target.this_machine,
            };
            parts.push(apply_download_client(
                &client,
                ep.kind,
                &desired_client,
                gate,
                state,
            ));

            match &target.mapping {
                Ok((remote_path, local_path)) => {
                    // localPath is read by the Arr side: a host path
                    // under MEDIA_DIRECTORY becomes /data/... inside a
                    // local container (and back for a host-native Arr).
                    let media = app.cfg.media_directory.to_string_lossy();
                    let desired_mapping = DesiredMapping {
                        host,
                        remote_path: remote_path.clone(),
                        local_path: path_for_endpoint(ep, &media, local_path),
                        this_machine: target.this_machine,
                    };
                    parts.push(apply_mapping(&client, &desired_mapping));
                }
                Err(reason) => parts.push(format!("remote path mapping skipped: {reason}")),
            }
            if !note.is_empty() {
                if let Some(part) = parts.get_mut(client_part) {
                    part.push_str(&note);
                }
            }
        }
    }

    let media = app.cfg.media_directory.to_string_lossy();
    let root = path_for_endpoint(ep, &media, root_for(ep.kind, desired_state));
    parts.push(apply_root_folder(&client, &root));
    format!("{name}: {}", parts.join("; "))
}

/// Imports must hardlink instead of copy (double disk otherwise).
/// Local Servarr only; external never touched.
pub(super) fn apply_hardlink_fix(ep: &Endpoint, client: &ArrClient) -> Option<String> {
    if !ep.local {
        return None;
    }
    let actual = match client.media_management_config() {
        Ok(v) => v,
        Err(e) => return Some(format!("hardlink fix failed: {e}")),
    };
    let payload = plan_hardlinks(&actual)?;
    match client.update_media_management_config(&payload) {
        Ok(()) => Some("hardlinks enabled (Use Hardlinks instead of Copy)".into()),
        Err(e) => Some(format!("hardlink fix failed: {e}")),
    }
}
