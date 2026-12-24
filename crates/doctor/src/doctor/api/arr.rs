use super::http::{http_get, HttpResponse};
use super::qbit_target::{authority, is_this_machine, parse_qbit_url};
use super::super::{Ctx, Outcome};
use super::S;
use nyams_arr::serde_json::{self, Value};
use nyams_arr::ArrKind;

/// One Arr app probed; `kind` (nyams-arr) is identity/port/API source,
/// lowercase spellings kept for ids/details and pinned by test.
pub struct ArrService {
    pub kind: ArrKind,
    pub name: &'static str,
    pub port: u16,
    pub api: &'static str,
    pub key_env: &'static str,
    pub enabled_env: &'static str,
    pub default_enabled: bool,
    pub mode_env: &'static str,
    pub external_url_env: &'static str,
    pub external_key_env: &'static str,
}

pub const ARR: &[ArrService] = &[
    ArrService {
        kind: ArrKind::Sonarr, name: "sonarr", port: 8989, api: "v3", key_env: "SONARR_API_KEY",
        enabled_env: "SONARR_ENABLED", default_enabled: true,
        mode_env: "SONARR_MODE", external_url_env: "SONARR_EXTERNAL_URL",
        external_key_env: "SONARR_EXTERNAL_API_KEY",
    },
    ArrService {
        kind: ArrKind::Radarr, name: "radarr", port: 7878, api: "v3", key_env: "RADARR_API_KEY",
        enabled_env: "RADARR_ENABLED", default_enabled: true,
        mode_env: "RADARR_MODE", external_url_env: "RADARR_EXTERNAL_URL",
        external_key_env: "RADARR_EXTERNAL_API_KEY",
    },
    ArrService {
        kind: ArrKind::Lidarr, name: "lidarr", port: 8686, api: "v1", key_env: "LIDARR_API_KEY",
        enabled_env: "LIDARR_ENABLED", default_enabled: false,
        mode_env: "LIDARR_MODE", external_url_env: "LIDARR_EXTERNAL_URL",
        external_key_env: "LIDARR_EXTERNAL_API_KEY",
    },
    ArrService {
        kind: ArrKind::Prowlarr, name: "prowlarr", port: 9696, api: "v1", key_env: "PROWLARR_API_KEY",
        enabled_env: "PROWLARR_ENABLED", default_enabled: true,
        mode_env: "PROWLARR_MODE", external_url_env: "EXTERNAL_PROWLARR_URL",
        external_key_env: "EXTERNAL_PROWLARR_API_KEY",
    },
];

/// Where an Arr app is probed: disabled never probed, external at its
/// configured URL, never the local port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrTarget {
    Disabled,
    Local,
    External { host: String, port: u16, use_ssl: bool, url_base: String },
    Broken(String),
}

pub fn arr_target(ctx: &Ctx, svc: &ArrService) -> ArrTarget {
    if !ctx.enabled(svc.enabled_env, svc.default_enabled) {
        return ArrTarget::Disabled;
    }
    match ctx.get(svc.mode_env).map(|m| m.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "local") => ArrTarget::Local,
        Some("external") => {
            let url = ctx.get(svc.external_url_env).unwrap_or("").trim();
            if url.is_empty() {
                return ArrTarget::Broken(format!(
                    "{}=external but {} is not set", svc.mode_env, svc.external_url_env
                ));
            }
            match parse_qbit_url(url) {
                Ok((host, port, use_ssl, url_base)) => {
                    let host = if is_this_machine(&host) { "127.0.0.1".to_string() } else { host };
                    ArrTarget::External { host, port, use_ssl, url_base }
                }
                Err(e) => ArrTarget::Broken(format!("{}: {e}", svc.external_url_env)),
            }
        }
        Some(_other) => ArrTarget::Broken(format!(
            "{} is not \"local\" or \"external\"", svc.mode_env
        )),
    }
}

/// Identity + health, not port-open. 401 fails fast (no retry loop).
pub fn arr_outcome(svc: &ArrService, resp: Option<HttpResponse>) -> Outcome {
    arr_outcome_at(svc, resp, &authority("127.0.0.1", svc.port))
}

pub fn arr_outcome_at(svc: &ArrService, resp: Option<HttpResponse>, at: &str) -> Outcome {
    let id = format!("api.{}", svc.name);
    match resp {
        None => Outcome::fail(
            id,
            S,
            format!("{} not reachable on {at}", svc.name),
            format!("nyams logs {} ; nyams start", svc.name),
        ),
        Some(r) if r.status == 401 || r.status == 403 => Outcome::fail(
            id,
            S,
            format!("{} {} API key mismatch", svc.name, r.status),
            "nyams start (auto-reconcile rewrites the API key from .env)",
        ),
        Some(r) if r.status == 200 => {
            // Real JSON, top-level appName only: a nested mention in
            // another service's body is not identity proof.
            match serde_json::from_str::<Value>(&r.body)
                .ok()
                .and_then(|v| v.get("appName").and_then(Value::as_str).map(str::to_string))
            {
                Some(app) if app.eq_ignore_ascii_case(svc.name) => {
                    Outcome::pass(id, S, format!("{} API ok", svc.name))
                }
                Some(app) => Outcome::fail(
                    id,
                    S,
                    format!("{at} is {app}, expected {}", svc.name),
                    "check port assignments in dashboard Configuration",
                ),
                None => Outcome::warn(
                    id,
                    S,
                    format!("{} answered 200 without appName identity", svc.name),
                    "check the service on that port is really the Arr app",
                ),
            }
        }
        Some(r) => Outcome::fail(
            id,
            S,
            format!("{} HTTP {} from system/status", svc.name, r.status),
            format!("nyams logs {}", svc.name),
        ),
    }
}

pub fn arr_services(ctx: &Ctx) -> Vec<Outcome> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = ARR
            .iter()
            .map(|svc| {
                scope.spawn(move || {
                    let id = format!("api.{}", svc.name);
                    // Fallback original Arr is stopped by design
                    // (alt primary): probing it FAILs a correct
                    // stack. Unarr primary probes its personalities
                    // (+10000) in the Local branch below instead.
                    let primary = super::super::containers::effective_primary_arr(ctx);
                    if primary != "arr" && primary != "unarr" && svc.name != "prowlarr"
                        && ctx.enabled(svc.enabled_env, svc.default_enabled)
                    {
                        return Outcome::skip(
                            id, S,
                            format!(
                                "{} fallback ({} is primary); not probed,                                  download clients disabled by reconcile",
                                svc.name, primary
                            ),
                        );
                    }
                    match arr_target(ctx, svc) {
                        ArrTarget::Disabled => Outcome::skip(
                            id, S,
                            format!("{} disabled ({}=false)", svc.name, svc.enabled_env),
                        ),
                        ArrTarget::Broken(reason) => Outcome::fail(
                            id, S, reason,
                            "fix the mode/URL in dashboard Configuration, then nyams start",
                        ),
                        ArrTarget::Local => {
                            let key = ctx.get(svc.key_env).unwrap_or("");
                            let path = format!("/api/{}/system/status", svc.kind.api_version());
                            // Unarr personalities listen on the
                            // original ports +10000.
                            // Prowlarr here means the original
                            // container (enabled), so canonical port;
                            // the Unarr prowlarr personality is only
                            // used when original Prowlarr is disabled,
                            // which this loop never probes.
                            let port = if primary == "unarr" && svc.name != "prowlarr" {
                                svc.port + 10000
                            } else {
                                svc.port
                            };
                            let resp = http_get(
                                "127.0.0.1", port, &path,
                                &[("X-Api-Key", key)], ctx.probe_timeout,
                            );
                            arr_outcome_at(svc, resp, &authority("127.0.0.1", port))
                        }
                        ArrTarget::External { host, port, use_ssl, url_base } => {
                            let at = authority(&host, port);
                            if use_ssl {
                                // Plain HTTP only: https external would
                                // mislead here; reconcile talks TLS.
                                return Outcome::skip(
                                    id, S,
                                    format!("external {} at https://{at} not probed from host (no TLS in doctor)", svc.name),
                                );
                            }
                            let key = ctx.get(svc.external_key_env).unwrap_or("");
                            let base = if url_base.is_empty() { String::new() } else { format!("/{url_base}") };
                            let path = format!("{base}/api/{}/system/status", svc.kind.api_version());
                            let resp = http_get(
                                &host, port, &path,
                                &[("X-Api-Key", key)], ctx.probe_timeout,
                            );
                            arr_outcome_at(svc, resp, &at)
                        }
                    }
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}
