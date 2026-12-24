use crate::App;
use crate::provision::secret_fingerprint;
use nyams_arr::{
    Action, ApiError, ArrClient, ArrKind, Change, ChangeKind, DesiredApplication, RetryContext,
    Secret, Transport, build_create_application, diff_application, diff_desired_fields,
    field_value, is_this_machine, merge_fields, plan_application, retry_classified,
};
use nyams_config::Mode;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;
use super::{
    Endpoint, ParsedUrl, SharedQbitState, WAIT_READY, apply_host_proxy_fix, arr_specs,
    endpoint_this_machine, endpoints::fallback_arr, parse_url, prowlarr_endpoint,
    secret_field_masked, service_enabled, shared_qbit_state, transport,
};

pub(super) struct ProwlarrReport {
    pub(super) lines: Vec<String>,
    /// Nothing could be done (disabled / unconfigured / unreachable).
    pub(super) fatal: Option<String>,
    /// At least one application or the indexer sync failed.
    pub(super) any_error: bool,
    pub(super) synced: usize,
    pub(super) skipped: usize,
}

pub(super) fn rewrite_url_host(parsed: &ParsedUrl, host: &str) -> String {
    let port = parsed
        .port
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    if parsed.url_base.is_empty() {
        format!("{}://{host}{port}", parsed.scheme)
    } else {
        format!("{}://{host}{port}/{}", parsed.scheme, parsed.url_base)
    }
}

/// Desired Prowlarr application for one enabled Arr, or skip reason.
pub(super) fn desired_application(
    app: &App,
    prowlarr: &Endpoint,
    kind: ArrKind,
    service: &'static str,
    mode: Mode,
    external_url: &str,
    external_key: &str,
    local_key: &str,
) -> Result<DesiredApplication, String> {
    let c = &app.cfg;
    let prowlarr_url_override = match kind {
        ArrKind::Sonarr => c.sonarr_prowlarr_url.as_str(),
        ArrKind::Radarr => c.radarr_prowlarr_url.as_str(),
        ArrKind::Lidarr => c.lidarr_prowlarr_url.as_str(),
        ArrKind::Prowlarr => "",
    };
    let (mut app_url, api_key) = match mode {
        Mode::Local => {
            if local_key.trim().is_empty() {
                return Err(format!("{} API key is not set", kind.name()));
            }
            let url = if !prowlarr_url_override.trim().is_empty() {
                prowlarr_url_override.trim().trim_end_matches('/').to_string()
            } else if prowlarr.local {
                if c.primary_arr_stack=="unarr" { format!("http://unarr:{}", kind.default_port()) } else { format!("http://{service}:{}", kind.default_port()) }
            } else if endpoint_this_machine(prowlarr) {
                // Host-native Prowlarr on this machine reaches the
                // Arr container's loopback-published port directly.
                format!("http://127.0.0.1:{}", kind.default_port())
            } else {
                // External Prowlarr on another machine cannot reach a
                // loopback/container address; the user must give it a
                // reachable URL.
                return Err(format!(
                    "{}_PROWLARR_URL is not set; external Prowlarr has no URL to reach local {}",
                    service.to_ascii_uppercase(),
                    kind.name()
                ));
            };
            (url, local_key.to_string())
        }
        Mode::External => {
            if external_url.trim().is_empty() || external_key.trim().is_empty() {
                return Err(format!(
                    "external {} URL/API key not both set",
                    kind.name()
                ));
            }
            (
                external_url.trim().trim_end_matches('/').to_string(),
                external_key.to_string(),
            )
        }
    };
    // Local Prowlarr container -> host-native Arr entered by LAN IP:
    // the LAN IP may not reach a loopback-bound Arr from the bridge;
    // the container-gateway/loopback spelling for its network mode
    // does.
    if prowlarr.local && mode == Mode::External {
        if let Ok(parsed) = parse_url(&app_url) {
            if parsed.scheme == "http" && is_this_machine(&parsed.host) {
                let host_network =
                    app.podman.is_host_network("prowlarr").unwrap_or(false);
                app_url = rewrite_url_host(
                    &parsed,
                    if host_network {
                        "127.0.0.1"
                    } else {
                        "host.containers.internal"
                    },
                );
            }
        }
    }
    let prowlarr_url = if !prowlarr.local {
        // Local Arr container -> host-native Prowlarr on this
        // machine: same gateway/loopback rewrite as above.
        match parse_url(&prowlarr.base) {
            Ok(parsed)
                if mode == Mode::Local
                    && parsed.scheme == "http"
                    && is_this_machine(&parsed.host) =>
            {
                let host_network = app.podman.is_host_network(service).unwrap_or(false);
                rewrite_url_host(
                    &parsed,
                    if host_network {
                        "127.0.0.1"
                    } else {
                        "host.containers.internal"
                    },
                )
            }
            _ => prowlarr.base.clone(),
        }
    } else if mode == Mode::Local {
        "http://prowlarr:9696".to_string()
    } else {
        // External Arr + local Prowlarr: same-machine loopback is the
        // only address nyams can offer (Prowlarr publishes on loopback).
        "http://127.0.0.1:9696".to_string()
    };
    Ok(DesiredApplication {
        kind,
        app_url,
        prowlarr_url,
        api_key: Secret::new(api_key),
    })
}

/// Prowlarr write retry window: it validates by connecting to the
/// Arr, which may still be coming up / DNS-lagging after `start`.
pub(super) const PROWLARR_RETRY_DEADLINE: Duration = Duration::from_secs(60);

pub(super) fn prowlarr_write_with_retry<F>(mut op: F) -> (Result<(), ApiError>, u32)
where
    F: FnMut() -> Result<(), ApiError>,
{
    // Classified write retry: refused/DNS validation text and
    // 502/503/504 gateway answers retry (the Arr/proxy is still
    // coming up); 401/auth early-stops on first sight — waiting
    // cannot fix a wrong key and must not burn the deadline.
    // Create callers keep their re-list duplicate guard, so a
    // retried POST cannot create a second managed application.
    retry_classified(
        PROWLARR_RETRY_DEADLINE,
        RetryContext::Write,
        std::thread::sleep,
        &mut op,
    )
}

pub(super) fn retry_note(attempts: u32) -> String {
    if attempts > 1 {
        format!(" (after {attempts} attempts; the Arr app was still coming up)")
    } else {
        String::new()
    }
}

/// Fingerprint of the desired Prowlarr application (incl. API key),
/// recorded after a successful write / already-correct read.
pub(super) fn desired_application_fingerprint(desired: &DesiredApplication) -> String {
    let cats = desired
        .kind
        .sync_categories()
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    secret_fingerprint(
        "nyams-prowlarr-application-v1",
        &[
            desired.kind.name(),
            &desired.app_url,
            &desired.prowlarr_url,
            desired.api_key.expose(),
            &cats,
            "fullSync",
        ],
    )
}

/// Managed application matching readable fields, API key masked
/// in GET: planner would PUT and re-validate every start. Caller
/// also requires applied-fingerprint match.
pub(super) fn managed_application_masked_noop(
    desired: &DesiredApplication,
    actual: &[serde_json::Map<String, serde_json::Value>],
) -> bool {
    let managed_name = desired.kind.managed_app_name();
    let Some(app) = actual
        .iter()
        .find(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(managed_name.as_str()))
    else {
        return false;
    };
    if app.get("syncLevel").and_then(serde_json::Value::as_str) != Some("fullSync") {
        return false;
    }
    let text = |name: &str| field_value(app, name).and_then(serde_json::Value::as_str);
    let cats_match = field_value(app, "syncCategories")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|values| {
            values.iter().filter_map(serde_json::Value::as_i64).collect::<Vec<_>>()
                == desired.kind.sync_categories()
        });
    text("prowlarrUrl") == Some(desired.prowlarr_url.as_str())
        && text("baseUrl") == Some(desired.app_url.as_str())
        && cats_match
        && secret_field_masked(field_value(app, "apiKey"))
}

/// `; changed: baseUrl, syncCategories` for a report line, from
/// the field-level diff (names only — values, secret or not,
/// stay out of report lines). Empty for a noop.
pub(super) fn changed_note(change: &Change) -> String {
    if change.fields.is_empty() {
        String::new()
    } else {
        format!("; changed: {}", change.field_names().join(", "))
    }
}

/// Indexer sync is a side effect, not a no-op: trigger it only
/// when an application was actually created/updated this run.
pub(super) fn prowlarr_should_trigger_sync(synced: usize, changed: usize) -> bool {
    synced > 0 && changed > 0
}

pub(super) const FLARESOLVERR_TAG: &str = "flaresolverr";
pub(super) const FLARESOLVERR_PROXY_NAME: &str = "FlareSolverr (NYAMS)";
pub(super) const FLARESOLVERR_HOST: &str = "http://flaresolverr:8191";

/// Id of the `flaresolverr` tag in a GET /tag list, if present.
/// Never assume id 1 — on an existing Prowlarr that tag is
/// usually something else, and a proxy tagged with it routes
/// the wrong indexers through FlareSolverr.
pub(super) fn flaresolverr_tag_id(tags: &serde_json::Value) -> Option<i64> {
    tags.as_array()?.iter().find_map(|tag| {
        let label = tag.get("label").and_then(serde_json::Value::as_str)?;
        if label.eq_ignore_ascii_case(FLARESOLVERR_TAG) {
            tag.get("id")
                .and_then(serde_json::Value::as_i64)
                .filter(|id| *id > 0)
        } else {
            None
        }
    })
}

fn flaresolverr_proxy_desired(tag_id: i64) -> Vec<(String, serde_json::Value)> {
    vec![
        ("host".into(), serde_json::json!(FLARESOLVERR_HOST)),
        ("requestTimeout".into(), serde_json::json!(60)),
        ("tags".into(), serde_json::json!([tag_id])),
    ]
}

/// Field-level diff of the managed FlareSolverr proxy against a
/// GET /indexerproxy list: create when absent, update naming the
/// drifted fields (host/timeout/tag) when present-but-wrong,
/// noop when exact. Returns the change and the existing object.
pub(super) fn flaresolverr_proxy_change(
    actual: &serde_json::Value,
    tag_id: i64,
) -> (Change, Option<serde_json::Map<String, serde_json::Value>>) {
    let existing = actual.as_array().and_then(|list| {
        list.iter()
            .find(|e| {
                e.get("name").and_then(serde_json::Value::as_str)
                    == Some(FLARESOLVERR_PROXY_NAME)
            })
            .and_then(|e| e.as_object().cloned())
    });
    let change = diff_desired_fields(
        "flaresolverr indexer proxy",
        existing.as_ref(),
        &flaresolverr_proxy_desired(tag_id),
    );
    (change, existing)
}

/// Tag before proxy, always: ensure the `flaresolverr` tag
/// exists (creating it if needed), then create/correct the
/// managed proxy carrying that tag id. If the tag cannot be
/// ensured the proxy is not written with a guessed tag.
pub(super) fn ensure_flaresolverr_proxy(client: &ArrClient, lines: &mut Vec<String>) {
    let tag_id = match client.get_json("/tag") {
        Ok(tags) => match flaresolverr_tag_id(&tags) {
            Some(id) => id,
            None => {
                let created = client
                    .send_json("POST", "/tag", &serde_json::json!({"label": FLARESOLVERR_TAG}));
                match created {
                    Ok(v) => match flaresolverr_tag_id(&serde_json::json!([v])) {
                        Some(id) => id,
                        // POST answered without the object: re-list.
                        None => match client.get_json("/tag") {
                            Ok(tags) => match flaresolverr_tag_id(&tags) {
                                Some(id) => id,
                                None => {
                                    lines.push(
                                        "Prowlarr: FlareSolverr tag created but not \
                                         listed afterwards; proxy not wired"
                                            .into(),
                                    );
                                    return;
                                }
                            },
                            Err(e) => {
                                lines.push(format!(
                                    "Prowlarr: FlareSolverr tag check failed: {e}; \
                                     proxy not wired"
                                ));
                                return;
                            }
                        },
                    },
                    Err(e) => {
                        lines.push(format!(
                            "Prowlarr: FlareSolverr tag failed: {e}; proxy not wired \
                             (the tag must exist before the proxy/indexers using it)"
                        ));
                        return;
                    }
                }
            }
        },
        Err(e) => {
            lines.push(format!(
                "Prowlarr: FlareSolverr tag check failed: {e}; proxy not wired \
                 (the tag must exist before the proxy/indexers using it)"
            ));
            return;
        }
    };
    let actual = match client.get_json("/indexerproxy") {
        Ok(v) => v,
        Err(e) => {
            lines.push(format!("Prowlarr: FlareSolverr proxy check failed: {e}"));
            return;
        }
    };
    let (change, existing) = flaresolverr_proxy_change(&actual, tag_id);
    match change.kind {
        ChangeKind::Noop => lines.push(format!(
            "Prowlarr: FlareSolverr proxy already correct (tag '{FLARESOLVERR_TAG}')"
        )),
        ChangeKind::Create => {
            let payload = serde_json::json!({
                "name": FLARESOLVERR_PROXY_NAME,
                "implementation": "FlareSolverr",
                "configContract": "FlareSolverrSettings",
                "tags": [tag_id],
                "fields": [
                    {"name": "host", "value": FLARESOLVERR_HOST},
                    {"name": "requestTimeout", "value": 60}
                ]
            });
            match client.send_json("POST", "/indexerproxy", &payload) {
                Ok(_) => lines.push(
                    "Prowlarr: FlareSolverr proxy wired (tag indexers 'flaresolverr' to use)"
                        .into(),
                ),
                Err(e) => lines.push(format!("Prowlarr: FlareSolverr proxy failed: {e}")),
            }
        }
        ChangeKind::Update => {
            let Some(existing) = existing else {
                lines.push("Prowlarr: FlareSolverr proxy failed: existing proxy vanished".into());
                return;
            };
            let Some(id) = change.id else {
                lines.push(format!(
                    "Prowlarr: FlareSolverr proxy failed: {FLARESOLVERR_PROXY_NAME} has no valid id"
                ));
                return;
            };
            // PUT is full-object replace: start from the actual
            // object so unknown fields survive, merge desired.
            let mut payload = existing.clone();
            payload.insert("tags".into(), serde_json::json!([tag_id]));
            let merged = merge_fields(
                payload.get("fields"),
                &[
                    ("host", serde_json::json!(FLARESOLVERR_HOST)),
                    ("requestTimeout", serde_json::json!(60)),
                ],
            );
            payload.insert("fields".into(), merged);
            match client.send_json(
                "PUT",
                &format!("/indexerproxy/{id}"),
                &serde_json::Value::Object(payload),
            ) {
                Ok(_) => lines.push(format!(
                    "Prowlarr: FlareSolverr proxy corrected (changed: {}; \
                     tag indexers 'flaresolverr' to use)",
                    change.field_names().join(", ")
                )),
                Err(e) => lines.push(format!("Prowlarr: FlareSolverr proxy failed: {e}")),
            }
        }
    }
}

pub(super) fn prowlarr_report(
    app: &App,
    t: &Arc<dyn Transport>,
    state: &SharedQbitState,
) -> ProwlarrReport {
    let ep = match prowlarr_endpoint(app) {
        Ok(ep) => ep,
        Err(reason) => {
            return ProwlarrReport {
                lines: vec![format!("Prowlarr: skipped ({reason})")],
                fatal: Some(reason),
                any_error: false,
                synced: 0,
                skipped: 0,
            }
        }
    };
    let client = ep.client(t);
    if let Err(e) = client.wait_ready(WAIT_READY) {
        let line = format!("Prowlarr: not ready, skipped: {e}");
        return ProwlarrReport {
            fatal: Some(line.clone()),
            lines: vec![line],
            any_error: true,
            synced: 0,
            skipped: 0,
        };
    }
    let mut lines = Vec::new();
    // Ordering guarantee (LavX sequence): FlareSolverr tag first,
    // then the indexer proxy carrying that tag, and only then
    // applications + indexer sync below — an indexer pushed to an
    // Arr before its proxy/tag exist syncs without them and
    // tagging after create does not clear its cooldown.
    if super::service_enabled(app, "flaresolverr") {
        ensure_flaresolverr_proxy(&client, &mut lines);
    }
    // Prowlarr's own persisted proxy breaks its validation
    // connections to the Arr apps; repair before writing applications.
    if let Some(part) = apply_host_proxy_fix(app, &ep, &client) {
        lines.push(format!("Prowlarr: {part}"));
    }
    let actual = match client.applications() {
        Ok(v) => v,
        Err(e) => {
            let line = format!("Prowlarr: could not list applications: {e}");
            lines.push(line.clone());
            return ProwlarrReport {
                fatal: Some(line),
                lines,
                any_error: true,
                synced: 0,
                skipped: 0,
            };
        }
    };
    let mut any_error = false;
    let (mut synced, mut skipped) = (0usize, 0usize);
    // Applications actually created/updated this run. The indexer
    // sync fires only when something changed: firing it on every
    // all-already-correct start queues a full sync (and fullSync
    // can stomp Arr-side indexer edits) on a no-op run.
    let mut changed = 0usize;
    let mut schema: Option<Result<Vec<serde_json::Map<String, serde_json::Value>>, String>> = None;

    for (kind, service, enabled, mode, external_url, external_key, local_key, ..) in arr_specs(app) {
        if !enabled {
            // Fallback original Arr: switch Prowlarr sync to it
            // off, or indexer sync keeps feeding a stack that must
            // not grab. Application/data kept; switching primary
            // back restores fullSync via the normal planner.
            if fallback_arr(app)
                && app.cfg.primary_arr_stack != "unarr"
                && service_enabled(app, service)
            {
                let managed_name = kind.managed_app_name();
                if let Some(existing) = actual.iter().find(|a| {
                    a.get("name").and_then(serde_json::Value::as_str)
                        == Some(managed_name.as_str())
                }) {
                    if existing.get("syncLevel").and_then(serde_json::Value::as_str)
                        == Some("disabled")
                    {
                        lines.push(format!(
                            "Prowlarr/{}: fallback application sync already \
                             disabled ({} is primary)",
                            kind.name(),
                            app.cfg.primary_arr_stack
                        ));
                    } else if let Some(id) = existing
                        .get("id")
                        .and_then(serde_json::Value::as_i64)
                        .filter(|id| *id > 0)
                    {
                        let mut payload = serde_json::Value::Object(existing.clone());
                        payload["syncLevel"] = serde_json::json!("disabled");
                        match client.update_application(id, &payload) {
                            Ok(()) => lines.push(format!(
                                "Prowlarr/{}: fallback application sync \
                                 disabled ({} is primary); indexers no \
                                 longer sync to it",
                                kind.name(),
                                app.cfg.primary_arr_stack
                            )),
                            Err(e) => {
                                any_error = true;
                                lines.push(format!(
                                    "Prowlarr/{}: fallback sync disable \
                                     failed: {e}",
                                    kind.name()
                                ));
                            }
                        }
                    }
                }
            }
            continue;
        }
        let desired = match desired_application(
            app, &ep, kind, service, mode, external_url, external_key, local_key,
        ) {
            Ok(d) => d,
            Err(reason) => {
                skipped += 1;
                lines.push(format!("Prowlarr/{}: skipped ({reason})", kind.name()));
                continue;
            }
        };
        let cats = kind
            .sync_categories()
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let app_key = format!("prowlarr-app:{}", kind.name());
        let app_fingerprint = desired_application_fingerprint(&desired);
        let record_applied = |state: &SharedQbitState| {
            if let Ok(mut guard) = state.lock() {
                guard.record_applied(&app_key, &app_fingerprint);
            }
        };
        match plan_application(&desired, &actual) {
            Action::Noop { .. } => {
                // Masked-secret poisoning, as for clients: Noop on first sight
                // proves nothing about the stored key. One PUT with desired key,
                // record only after success. Readable-equal or fingerprint-
                // matching masked key is genuinely already correct.
                let managed_name = kind.managed_app_name();
                let managed = actual.iter().find(|a| {
                    a.get("name").and_then(serde_json::Value::as_str)
                        == Some(managed_name.as_str())
                });
                let masked = managed.is_some_and(|a| {
                    secret_field_masked(field_value(a, "apiKey"))
                });
                let recorded = state.lock().ok().and_then(|guard| {
                    guard.applied_fingerprint(&app_key).map(str::to_string)
                });
                if masked && recorded.as_deref() != Some(app_fingerprint.as_str()) {
                    let managed = managed.expect("masked implies managed");
                    let Some(id) = managed
                        .get("id")
                        .and_then(serde_json::Value::as_i64)
                        .filter(|id| *id > 0)
                    else {
                        any_error = true;
                        lines.push(format!(
                            "Prowlarr/{}: application failed: {managed_name} has no valid id",
                            kind.name()
                        ));
                        continue;
                    };
                    let mut payload = serde_json::Value::Object(managed.clone());
                    if let Some(fields) = payload
                        .get_mut("fields")
                        .and_then(serde_json::Value::as_array_mut)
                    {
                        for field in fields.iter_mut() {
                            if field.get("name").and_then(serde_json::Value::as_str)
                                == Some("apiKey")
                            {
                                field["value"] = serde_json::Value::String(
                                    desired.api_key.expose().to_string(),
                                );
                            }
                        }
                    }
                    let (result, attempts) = prowlarr_write_with_retry(|| {
                        client.update_application(id, &payload)
                    });
                    match result {
                        Ok(()) => {
                            record_applied(state);
                            synced += 1;
                            changed += 1;
                            lines.push(format!(
                                "Prowlarr/{}: application updated (fullSync, categories {cats}; changed: apiKey){}",
                                kind.name(),
                                retry_note(attempts)
                            ));
                        }
                        Err(e) => {
                            any_error = true;
                            lines.push(format!(
                                "Prowlarr/{}: application failed: {e}",
                                kind.name()
                            ));
                        }
                    }
                    continue;
                }
                if managed.is_some() && !masked {
                    record_applied(state);
                }
                synced += 1;
                lines.push(format!(
                    "Prowlarr/{}: application already correct (fullSync, categories {cats})",
                    kind.name()
                ));
            }
            Action::Skip { reason } => {
                skipped += 1;
                lines.push(format!("Prowlarr/{}: skipped: {reason}", kind.name()));
            }
            Action::CreateApplication { fields } => {
                if schema.is_none() {
                    schema = Some(
                        client
                            .application_schema()
                            .map_err(|e| e.to_string()),
                    );
                }
                let schema_maps = match &schema {
                    Some(Ok(maps)) => maps.clone(),
                    Some(Err(e)) => {
                        any_error = true;
                        lines.push(format!(
                            "Prowlarr/{}: application failed: {e}",
                            kind.name()
                        ));
                        continue;
                    }
                    None => Vec::new(),
                };
                let Some(payload) = build_create_application(&schema_maps, &desired, &fields)
                else {
                    any_error = true;
                    lines.push(format!(
                        "Prowlarr/{}: application failed: Prowlarr application schema has no {} template",
                        kind.name(),
                        kind.name()
                    ));
                    continue;
                };
                // Duplicate guard, as for download clients: re-list
                // before any retry POST; if the managed application
                // already landed, do not create a second one.
                let create_attempts = std::cell::Cell::new(0u32);
                let managed_name = kind.managed_app_name();
                let (result, attempts) = prowlarr_write_with_retry(|| {
                    create_attempts.set(create_attempts.get() + 1);
                    if create_attempts.get() > 1 {
                        if let Ok(existing) = client.applications() {
                            if existing.iter().any(|a| {
                                a.get("name").and_then(serde_json::Value::as_str)
                                    == Some(managed_name.as_str())
                            }) {
                                return Ok(());
                            }
                        }
                    }
                    client.create_application(&payload)
                });
                match result {
                    Ok(()) => {
                        record_applied(state);
                        synced += 1;
                        changed += 1;
                        lines.push(format!(
                            "Prowlarr/{}: application created (fullSync, categories {cats}{}){}",
                            kind.name(),
                            changed_note(&diff_application(&desired, None)),
                            retry_note(attempts)
                        ));
                    }
                    Err(e) => {
                        any_error = true;
                        lines.push(format!("Prowlarr/{}: application failed: {e}", kind.name()));
                    }
                }
            }
            Action::UpdateApplication { id, payload } => {
                // Masked-key no-op: skip PUT that only re-validates.
                if managed_application_masked_noop(&desired, &actual) {
                    let recorded = state.lock().ok().and_then(|guard| {
                        guard.applied_fingerprint(&app_key).map(str::to_string)
                    });
                    if recorded.as_deref() == Some(app_fingerprint.as_str()) {
                        synced += 1;
                        lines.push(format!(
                            "Prowlarr/{}: application already correct (fullSync, \
                             categories {cats}; stored API key is masked by \
                             Prowlarr, last-applied fingerprint matches)",
                            kind.name()
                        ));
                        continue;
                    }
                }
                // Field-level diff vs the actual managed app, so
                // the report names exactly what drifted (apiKey
                // by name only, never value).
                let existing = actual.iter().find(|a| {
                    a.get("id").and_then(serde_json::Value::as_i64) == Some(id)
                });
                let note = changed_note(&diff_application(&desired, existing));
                let (result, attempts) =
                    prowlarr_write_with_retry(|| client.update_application(id, &payload));
                match result {
                    Ok(()) => {
                        record_applied(state);
                        synced += 1;
                        changed += 1;
                        lines.push(format!(
                            "Prowlarr/{}: application updated (fullSync, categories {cats}{note}){}",
                            kind.name(),
                            retry_note(attempts)
                        ));
                    }
                    Err(e) => {
                        any_error = true;
                        lines.push(format!("Prowlarr/{}: application failed: {e}", kind.name()));
                    }
                }
            }
            other => {
                skipped += 1;
                lines.push(format!(
                    "Prowlarr/{}: skipped: unexpected plan {other:?}",
                    kind.name()
                ));
            }
        }
    }

    // A skipped enabled app is an error even when others synced:
    // sync-prowlarr must not exit 0 with an enabled app unwired.
    if skipped > 0 {
        any_error = true;
    }
    if prowlarr_should_trigger_sync(synced, changed) {
        match client.trigger_indexer_sync() {
            Ok(()) => lines.push("Prowlarr: indexer sync triggered".to_string()),
            Err(e) => {
                any_error = true;
                lines.push(format!("Prowlarr: indexer sync failed: {e}"));
            }
        }
    } else if synced > 0 {
        lines.push(
            "Prowlarr: indexer sync not triggered (applications already correct; nothing changed)"
                .to_string(),
        );
    } else {
        lines.push("Prowlarr: indexer sync not triggered (no application synced)".to_string());
    }

    ProwlarrReport {
        lines,
        fatal: None,
        any_error,
        synced,
        skipped,
    }
}

/// `nyams sync-prowlarr`: register/update enabled Arr apps, sync
/// indexers only if an application changed. Err carries the full
/// report on failure/skip; no enabled Arr is deliberate, not error.
pub fn sync_prowlarr(app: &App) -> Result<String, String> {
    let t = transport();
    let state = shared_qbit_state(app);
    let report = match catch_unwind(AssertUnwindSafe(|| prowlarr_report(app, &t, &state))) {
        Ok(r) => r,
        Err(_) => return Err("Prowlarr: internal error while reconciling (no changes reported)".to_string()),
    };
    let mut text = report.lines.join("\n");
    // All enabled apps skipped synced nothing: that is a failure,
    // not a success with skipped lines. None enabled at all is a
    // deliberate configuration and succeeds with nothing to do.
    if report.fatal.is_none() && report.synced == 0 && report.skipped > 0 {
        text.push_str(&format!(
            "\nProwlarr: nothing synced ({} enabled app(s) skipped); set the missing API keys/URLs, then run `nyams sync-prowlarr` again",
            report.skipped
        ));
        return Err(text);
    }
    if report.fatal.is_none() && report.synced == 0 && report.skipped == 0 {
        text.push_str("\nProwlarr: nothing to sync (no enabled Arr apps)");
        return Ok(text);
    }
    if report.fatal.is_some() || report.any_error {
        Err(text)
    } else {
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyams_arr::Response;
    use std::sync::Mutex;

    #[test]
    fn flaresolverr_tag_id_never_assumed_and_proxy_diff() {
        // Tag id is looked up, not assumed to be 1.
        let tags = serde_json::json!([
            {"id": 1, "label": "anime"},
            {"id": 7, "label": "FlareSolverr"}
        ]);
        assert_eq!(flaresolverr_tag_id(&tags), Some(7));
        assert_eq!(flaresolverr_tag_id(&serde_json::json!([])), None);

        // Absent proxy = create naming host/timeout/tags.
        let (change, existing) = flaresolverr_proxy_change(&serde_json::json!([]), 7);
        assert_eq!(change.kind, ChangeKind::Create);
        assert!(existing.is_none());
        assert_eq!(change.field_names(), vec!["host", "requestTimeout", "tags"]);

        // Present but drifted (old guessed tag 1, wrong host):
        // update naming exactly those fields, not skip-by-name.
        let actual = serde_json::json!([{
            "id": 4, "name": "FlareSolverr (NYAMS)", "tags": [1],
            "fields": [
                {"name": "host", "value": "http://127.0.0.1:8191"},
                {"name": "requestTimeout", "value": 60}
            ]
        }]);
        let (change, existing) = flaresolverr_proxy_change(&actual, 7);
        assert_eq!(change.kind, ChangeKind::Update);
        assert_eq!(change.id, Some(4));
        assert_eq!(change.field_names(), vec!["host", "tags"], "{}", change.summary());
        assert!(existing.is_some());

        // Exact = noop.
        let actual = serde_json::json!([{
            "id": 4, "name": "FlareSolverr (NYAMS)", "tags": [7],
            "fields": [
                {"name": "host", "value": "http://flaresolverr:8191"},
                {"name": "requestTimeout", "value": 60}
            ]
        }]);
        let (change, _) = flaresolverr_proxy_change(&actual, 7);
        assert_eq!(change.kind, ChangeKind::Noop);
    }

    /// Records (method, url, body); answers tag/proxy routes.
    struct FakeProwlarr {
        seen: Mutex<Vec<(String, String, String)>>,
        tag_exists: bool,
    }

    impl Transport for FakeProwlarr {
        fn request(
            &self,
            _service: &'static str,
            method: &str,
            url: &str,
            _headers: &[(&str, &str)],
            body: Option<&[u8]>,
            _timeout: Duration,
        ) -> Result<Response, ApiError> {
            let body = String::from_utf8_lossy(body.unwrap_or(&[])).to_string();
            self.seen
                .lock()
                .unwrap()
                .push((method.to_string(), url.to_string(), body));
            let (status, text) = if url.ends_with("/api/v1/tag") && method == "GET" {
                if self.tag_exists {
                    (200, r#"[{"id":7,"label":"flaresolverr"}]"#)
                } else {
                    (200, r#"[{"id":1,"label":"anime"}]"#)
                }
            } else if url.ends_with("/api/v1/tag") && method == "POST" {
                (201, r#"{"id":9,"label":"flaresolverr"}"#)
            } else if url.ends_with("/api/v1/indexerproxy") && method == "GET" {
                (200, "[]")
            } else if url.ends_with("/api/v1/indexerproxy") && method == "POST" {
                (201, "{}")
            } else {
                (404, "{}")
            };
            Ok(Response {
                status,
                headers: Vec::new(),
                body: text.as_bytes().to_vec(),
            })
        }
    }

    #[test]
    fn flaresolverr_tag_created_before_proxy_with_real_tag_id() {
        // Ordering guarantee: GET tag -> POST tag -> GET proxy ->
        // POST proxy, and the proxy carries the created tag id
        // (9), never the old guessed 1.
        let fake = Arc::new(FakeProwlarr {
            seen: Mutex::new(Vec::new()),
            tag_exists: false,
        });
        let t: Arc<dyn Transport> = fake.clone();
        let client = ArrClient::new(t, "http://prowlarr:9696", Secret::new("k"), ArrKind::Prowlarr);
        let mut lines = Vec::new();
        ensure_flaresolverr_proxy(&client, &mut lines);
        assert!(lines[0].contains("proxy wired"), "{lines:?}");
        let seen = fake.seen.lock().unwrap();
        let order: Vec<(&str, &str)> = seen
            .iter()
            .map(|(m, u, _)| (m.as_str(), u.rsplit('/').next().unwrap()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("GET", "tag"),
                ("POST", "tag"),
                ("GET", "indexerproxy"),
                ("POST", "indexerproxy")
            ]
        );
        assert!(seen[3].2.contains(r#""tags":[9]"#), "{}", seen[3].2);
        drop(seen);

        // Existing tag: no POST /tag, proxy uses its id.
        let fake = Arc::new(FakeProwlarr {
            seen: Mutex::new(Vec::new()),
            tag_exists: true,
        });
        let t: Arc<dyn Transport> = fake.clone();
        let client = ArrClient::new(t, "http://prowlarr:9696", Secret::new("k"), ArrKind::Prowlarr);
        let mut lines = Vec::new();
        ensure_flaresolverr_proxy(&client, &mut lines);
        let seen = fake.seen.lock().unwrap();
        assert!(!seen.iter().any(|(m, u, _)| m == "POST" && u.ends_with("/tag")));
        assert!(seen
            .iter()
            .any(|(m, u, b)| m == "POST" && u.ends_with("/indexerproxy") && b.contains(r#""tags":[7]"#)));
    }
}
