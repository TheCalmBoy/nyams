use std::time::Duration;

use super::error::{ApiError, Secret};
use super::retry::{classify_retry, retry_backoff, RetryClass, RetryContext};
use super::transport::Transport;

// Semantic readiness: a bare health/status 200 lies — a reverse
// proxy, a half-booted app, or the wrong service on the port all
// answer 200 while the API nyams is about to wire is not there
// (LavX/arrstack lesson, MIT, reimplemented). Probe the endpoint
// whose shape only the real, booted app produces: Jellyfin
// `/Startup/User`, Seerr `/api/v1/settings/public`. Shape is
// checked, not just status; gateway/auth answers are classified
// by the shared retry table (502/503/504 retry, 401 early-stop).

/// Outcome of one semantic probe.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Readiness {
    /// The real app answered with the expected shape. Detail is
    /// display-safe (never a key/body echo).
    Ready { detail: String },
    /// Not ready yet; polling until the deadline may fix it.
    Retry { reason: String },
    /// Polling cannot fix this (auth rejected, proxy auth wall,
    /// redirect): stop now and surface it.
    EarlyStop { reason: String },
}

fn json_object(body: &[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()?
        .as_object()
        .cloned()
}

/// Classify a Jellyfin/Ferrofin `GET /Startup/User` response.
/// 200 + JSON object = startup subsystem answering (wizard state
/// included). 401/403 to an *unauthenticated* probe also proves
/// semantic readiness — the wizard is complete and auth is
/// enforced — while the same answer to a keyed probe means the
/// key is wrong and waiting will not fix it (early-stop).
/// 200 with a non-object body is some other service/proxy lying.
pub fn classify_jellyfin_startup_user(
    status: u16,
    body: &[u8],
    authenticated: bool,
) -> Readiness {
    match status {
        200 => match json_object(body) {
            Some(obj) => {
                let named = obj
                    .get("Name")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|n| !n.trim().is_empty());
                Readiness::Ready {
                    detail: if named {
                        "startup user present".into()
                    } else {
                        "startup endpoint answering (no startup user yet)".into()
                    },
                }
            }
            None => Readiness::Retry {
                reason: "HTTP 200 but /Startup/User did not return a JSON object \
                         (wrong service or proxy on this port?)"
                    .into(),
            },
        },
        401 | 403 if !authenticated => Readiness::Ready {
            detail: "startup complete, authentication enforced".into(),
        },
        401 | 403 => Readiness::EarlyStop {
            reason: format!(
                "Jellyfin rejected the API key on /Startup/User (HTTP {status}); \
                 check the key matches Jellyfin Dashboard > API Keys"
            ),
        },
        _ => classify_status("Jellyfin", status),
    }
}

/// Classify a Seerr `GET /api/v1/settings/public` response.
/// Ready only on 200 + JSON object carrying the boolean
/// `initialized` flag only Seerr's public-settings route emits;
/// `initialized: false` is still ready (setup wizard reachable,
/// just unconfigured — callers must not fabricate config).
/// 401/403 here means an auth wall in front of a route that is
/// unauthenticated by design: early-stop, polling cannot fix it.
pub fn classify_seerr_public_settings(status: u16, body: &[u8]) -> Readiness {
    match status {
        200 => match json_object(body)
            .and_then(|obj| obj.get("initialized").and_then(serde_json::Value::as_bool))
        {
            Some(true) => Readiness::Ready {
                detail: "public settings answering, initialized".into(),
            },
            Some(false) => Readiness::Ready {
                detail: "public settings answering, not initialized yet".into(),
            },
            None => Readiness::Retry {
                reason: "HTTP 200 but /settings/public did not return Seerr public \
                         settings (no boolean `initialized`; wrong service or proxy \
                         on this port?)"
                    .into(),
            },
        },
        401 | 403 => Readiness::EarlyStop {
            reason: format!(
                "Seerr /settings/public answered HTTP {status} although it is \
                 unauthenticated by design; an auth proxy is likely in front of it"
            ),
        },
        _ => classify_status("Seerr", status),
    }
}

fn classify_status(service: &'static str, status: u16) -> Readiness {
    let err = ApiError::Http {
        service,
        status,
        body: String::new(),
    };
    match classify_retry(&err, 0, RetryContext::Readiness) {
        RetryClass::Retry => Readiness::Retry {
            reason: format!("{service} HTTP {status} (still booting?)"),
        },
        RetryClass::EarlyStop => Readiness::EarlyStop {
            reason: format!("{service} HTTP {status}"),
        },
        RetryClass::NoRetry => Readiness::Retry {
            // Bounded by the poll deadline; a 404 while routes are
            // still registering (or a wrong urlBase) must not be
            // reported as ready, nor abort a booting app outright.
            reason: format!("{service} HTTP {status} (routes not up yet, or wrong URL base?)"),
        },
    }
}

fn classify_transport_error(service: &'static str, err: &ApiError) -> Readiness {
    match classify_retry(err, 0, RetryContext::Readiness) {
        RetryClass::EarlyStop => Readiness::EarlyStop {
            reason: format!("{service}: {err}"),
        },
        _ => Readiness::Retry {
            reason: format!("{service}: {err}"),
        },
    }
}

/// Poll `probe` with classified backoff until Ready, EarlyStop,
/// or `deadline` of sleep spent (injected for fake-clock tests).
/// Err carries the last reason; EarlyStop returns immediately.
pub fn poll_semantic_ready<F, S>(
    deadline: Duration,
    mut sleep: S,
    mut probe: F,
) -> Result<String, String>
where
    F: FnMut() -> Readiness,
    S: FnMut(Duration),
{
    let mut slept = Duration::ZERO;
    let mut attempt: u32 = 0;
    loop {
        match probe() {
            Readiness::Ready { detail } => return Ok(detail),
            Readiness::EarlyStop { reason } => return Err(reason),
            Readiness::Retry { reason } => {
                if slept >= deadline {
                    return Err(reason);
                }
                let wait = retry_backoff(attempt).min(deadline - slept);
                sleep(wait);
                slept += wait;
                attempt += 1;
            }
        }
    }
}

fn probe(
    t: &dyn Transport,
    service: &'static str,
    url: &str,
    headers: &[(&str, &str)],
    classify: impl Fn(u16, &[u8]) -> Readiness,
) -> Readiness {
    match t.request(service, "GET", url, headers, None, Duration::from_secs(5)) {
        Ok(resp) => classify(resp.status, &resp.body),
        Err(e) => classify_transport_error(service, &e),
    }
}

/// Wait for Jellyfin/Ferrofin semantic readiness at `base`
/// (scheme://host:port[/urlBase], no trailing slash needed).
/// With a key, sends it as `X-Emby-Token` plus the MediaBrowser
/// authorization header Jellyfin expects; a rejected key
/// early-stops instead of polling to the deadline.
pub fn jellyfin_semantic_ready(
    t: &dyn Transport,
    base: &str,
    api_key: Option<&Secret>,
    deadline: Duration,
) -> Result<String, String> {
    let url = format!("{}/Startup/User", base.trim_end_matches('/'));
    let auth = api_key.map(|k| format!("MediaBrowser Token=\"{}\"", k.expose()));
    poll_semantic_ready(deadline, std::thread::sleep, || {
        let mut headers: Vec<(&str, &str)> = vec![("Accept", "application/json")];
        if let (Some(key), Some(auth)) = (api_key, auth.as_deref()) {
            headers.push(("X-Emby-Token", key.expose()));
            headers.push(("Authorization", auth));
        }
        probe(t, "Jellyfin", &url, &headers, |status, body| {
            classify_jellyfin_startup_user(status, body, api_key.is_some())
        })
    })
}

/// Wait for Seerr semantic readiness at `base`
/// (scheme://host:port[/urlBase]). Unauthenticated by design.
pub fn seerr_semantic_ready(
    t: &dyn Transport,
    base: &str,
    deadline: Duration,
) -> Result<String, String> {
    let url = format!(
        "{}/api/v1/settings/public",
        base.trim_end_matches('/')
    );
    poll_semantic_ready(deadline, std::thread::sleep, || {
        probe(
            t,
            "Seerr",
            &url,
            &[("Accept", "application/json")],
            classify_seerr_public_settings,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::Mutex;

    #[test]
    fn jellyfin_startup_user_shapes() {
        assert!(matches!(
            classify_jellyfin_startup_user(200, br#"{"Name":"pedi","Id":"1"}"#, false),
            Readiness::Ready { .. }
        ));
        assert!(matches!(
            classify_jellyfin_startup_user(200, b"{}", false),
            Readiness::Ready { .. }
        ));
        // Health-200 lies: HTML / array bodies are not Jellyfin.
        assert!(matches!(
            classify_jellyfin_startup_user(200, b"<html>ok</html>", false),
            Readiness::Retry { .. }
        ));
        assert!(matches!(
            classify_jellyfin_startup_user(200, b"[]", false),
            Readiness::Retry { .. }
        ));
        // Unauthenticated 401 = wizard done, auth enforced = ready.
        assert!(matches!(
            classify_jellyfin_startup_user(401, b"", false),
            Readiness::Ready { .. }
        ));
        // Keyed 401 = wrong key, early-stop (never poll a bad key).
        assert!(matches!(
            classify_jellyfin_startup_user(401, b"", true),
            Readiness::EarlyStop { .. }
        ));
        for status in [502, 503, 504, 404] {
            assert!(
                matches!(
                    classify_jellyfin_startup_user(status, b"", false),
                    Readiness::Retry { .. }
                ),
                "{status}"
            );
        }
    }

    #[test]
    fn seerr_public_settings_shapes() {
        match classify_seerr_public_settings(200, br#"{"initialized":true,"applicationTitle":"Seerr"}"#) {
            Readiness::Ready { detail } => assert!(detail.contains("initialized"), "{detail}"),
            other => panic!("expected ready, got {other:?}"),
        }
        match classify_seerr_public_settings(200, br#"{"initialized":false}"#) {
            Readiness::Ready { detail } => {
                assert!(detail.contains("not initialized"), "{detail}")
            }
            other => panic!("expected ready-uninitialized, got {other:?}"),
        }
        // Status-endpoint shape / wrong service: not semantic-ready.
        for body in [&b"{}"[..], b"<html>ok</html>", br#"{"initialized":"yes"}"#] {
            assert!(
                matches!(
                    classify_seerr_public_settings(200, body),
                    Readiness::Retry { .. }
                ),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert!(matches!(
            classify_seerr_public_settings(401, b""),
            Readiness::EarlyStop { .. }
        ));
        for status in [502, 503, 504] {
            assert!(matches!(
                classify_seerr_public_settings(status, b""),
                Readiness::Retry { .. }
            ));
        }
    }

    type SeenRequests = Vec<(String, Vec<(String, String)>)>;

    struct FakeTransport {
        responses: Mutex<Vec<(u16, Vec<u8>)>>,
        seen: Mutex<SeenRequests>,
    }

    impl Transport for FakeTransport {
        fn request(
            &self,
            _service: &'static str,
            _method: &str,
            url: &str,
            headers: &[(&str, &str)],
            _body: Option<&[u8]>,
            _timeout: Duration,
        ) -> Result<super::super::transport::Response, ApiError> {
            self.seen.lock().unwrap().push((
                url.to_string(),
                headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ));
            let mut responses = self.responses.lock().unwrap();
            let (status, body) = if responses.len() > 1 {
                responses.remove(0)
            } else {
                responses[0].clone()
            };
            Ok(super::super::transport::Response {
                status,
                headers: Vec::new(),
                body,
            })
        }
    }

    #[test]
    fn semantic_ready_polls_gateway_then_ready_and_early_stops_auth() {
        // Seerr: 503 (booting) -> lying 200 -> real public settings.
        let fake = FakeTransport {
            responses: Mutex::new(vec![
                (503, b"".to_vec()),
                (200, b"{}".to_vec()),
                (200, br#"{"initialized":true}"#.to_vec()),
            ]),
            seen: Mutex::new(Vec::new()),
        };
        let detail =
            seerr_semantic_ready(&fake, "http://127.0.0.1:5055/", Duration::from_secs(10))
                .unwrap();
        assert!(detail.contains("initialized"), "{detail}");
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen
            .iter()
            .all(|(url, _)| url == "http://127.0.0.1:5055/api/v1/settings/public"));
        drop(seen);

        // Jellyfin with a wrong key: one probe, early-stop.
        let fake = FakeTransport {
            responses: Mutex::new(vec![(401, b"".to_vec())]),
            seen: Mutex::new(Vec::new()),
        };
        let key = Secret::new("wrong-key");
        let err = jellyfin_semantic_ready(
            &fake,
            "http://jellyfin:8096",
            Some(&key),
            Duration::from_secs(60),
        )
        .unwrap_err();
        assert!(err.contains("rejected the API key"), "{err}");
        assert!(!err.contains("wrong-key"), "key never in reason: {err}");
        let seen = fake.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "401 early-stops, no polling");
        assert_eq!(seen[0].0, "http://jellyfin:8096/Startup/User");
        assert!(seen[0]
            .1
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("MediaBrowser Token=")));
    }

    #[test]
    fn poll_semantic_ready_fake_clock_deadline() {
        let probes = Cell::new(0u32);
        let err = poll_semantic_ready(Duration::from_millis(600), |_| {}, || {
            probes.set(probes.get() + 1);
            Readiness::Retry { reason: "booting".into() }
        })
        .unwrap_err();
        assert_eq!(err, "booting");
        assert_eq!(probes.get(), 3, "500ms + 100ms capped, then deadline");
    }
}
