use super::*;

#[test]
fn retry_only_unambiguous_refused_or_dns() {
    let http = |body: &str| ApiError::Http {
        service: "Sonarr",
        status: 400,
        body: body.into(),
    };
    assert!(is_connection_refused_error(&http(
        "Host: Unable to connect to qBittorrent, Connection refused"
    )));
    assert!(is_connection_refused_error(&http(
        "Host: No such host is known"
    )));
    // Generic text must not retry credential writes (ban risk).
    assert!(!is_connection_refused_error(&http(
        "Host: Unable to connect to qBittorrent"
    )));
    assert!(!is_connection_refused_error(&http(
        "Host: Failed to connect to qBittorrent"
    )));
    assert!(!is_connection_refused_error(&ApiError::Unreachable {
        service: "Sonarr",
        url: "http://127.0.0.1:8989".into(),
        source: "connection reset by peer".into(),
    }));
    assert!(!is_connection_refused_error(&ApiError::Unreachable {
        service: "Sonarr",
        url: "http://127.0.0.1:8989".into(),
        source: "connection timed out".into(),
    }));
}

fn http(status: u16) -> ApiError {
    ApiError::Http { service: "Prowlarr", status, body: String::new() }
}

#[test]
fn retry_classification_gateway_retries_auth_early_stops() {
    for ctx in [RetryContext::Readiness, RetryContext::Write] {
        for status in [429, 502, 503, 504] {
            assert_eq!(classify_retry(&http(status), 5, ctx), RetryClass::Retry, "{status}");
        }
        for status in [401, 403] {
            assert_eq!(classify_retry(&http(status), 0, ctx), RetryClass::EarlyStop, "{status}");
        }
        assert_eq!(
            classify_retry(&ApiError::Auth { service: "Sonarr", status: 401 }, 0, ctx),
            RetryClass::EarlyStop
        );
        assert_eq!(classify_retry(&ApiError::Banned, 0, ctx), RetryClass::EarlyStop);
        assert_eq!(classify_retry(&ApiError::LoginFailed, 0, ctx), RetryClass::EarlyStop);
        for status in [400, 404, 409, 422] {
            assert_eq!(classify_retry(&http(status), 0, ctx), RetryClass::NoRetry, "{status}");
        }
        assert_eq!(
            classify_retry(&ApiError::Redirect { service: "Sonarr", status: 302 }, 0, ctx),
            RetryClass::NoRetry
        );
    }
    // 500: early readiness only (boot/migration), never a write
    // (may have landed) and not forever.
    assert_eq!(classify_retry(&http(500), 0, RetryContext::Readiness), RetryClass::Retry);
    assert_eq!(classify_retry(&http(500), 1, RetryContext::Readiness), RetryClass::Retry);
    assert_eq!(classify_retry(&http(500), 2, RetryContext::Readiness), RetryClass::NoRetry);
    assert_eq!(classify_retry(&http(500), 0, RetryContext::Write), RetryClass::NoRetry);
    // Unreachable: readiness always; writes only refused/DNS proof.
    let refused = ApiError::Unreachable {
        service: "Sonarr",
        url: "http://127.0.0.1:8989".into(),
        source: "connection refused".into(),
    };
    let reset = ApiError::Unreachable {
        service: "Sonarr",
        url: "http://127.0.0.1:8989".into(),
        source: "connection reset by peer".into(),
    };
    assert_eq!(classify_retry(&refused, 0, RetryContext::Write), RetryClass::Retry);
    assert_eq!(classify_retry(&reset, 0, RetryContext::Write), RetryClass::NoRetry);
    assert_eq!(classify_retry(&reset, 0, RetryContext::Readiness), RetryClass::Retry);
    // Servarr validation text: far end refused while validating.
    let validation = ApiError::Http {
        service: "Prowlarr",
        status: 400,
        body: "Unable to connect to Sonarr, Connection refused".into(),
    };
    assert_eq!(classify_retry(&validation, 0, RetryContext::Write), RetryClass::Retry);
}

#[test]
fn retry_classified_fake_clock() {
    use std::cell::Cell;
    // 503, 502, then success: two backoff sleeps, 500ms then 1s.
    let calls = Cell::new(0u32);
    let sleeps = std::cell::RefCell::new(Vec::new());
    let (result, attempts) = retry_classified(
        Duration::from_secs(60),
        RetryContext::Write,
        |d| sleeps.borrow_mut().push(d),
        || {
            calls.set(calls.get() + 1);
            match calls.get() {
                1 => Err(http(503)),
                2 => Err(http(502)),
                _ => Ok(()),
            }
        },
    );
    assert!(result.is_ok());
    assert_eq!(attempts, 3);
    assert_eq!(
        *sleeps.borrow(),
        vec![Duration::from_millis(500), Duration::from_secs(1)]
    );
    // 401 early-stops: exactly one attempt, no sleep, even with
    // a generous deadline.
    let calls = Cell::new(0u32);
    let (result, attempts) = retry_classified(
        Duration::from_secs(60),
        RetryContext::Write,
        |_| panic!("401 must not sleep/retry"),
        || {
            calls.set(calls.get() + 1);
            Err::<(), _>(ApiError::Auth { service: "Sonarr", status: 401 })
        },
    );
    assert!(result.is_err());
    assert_eq!(attempts, 1);
    assert_eq!(calls.get(), 1);
    // Deadline bounds gateway retries; backoff caps at 8s.
    assert_eq!(retry_backoff(0), Duration::from_millis(500));
    assert_eq!(retry_backoff(4), Duration::from_secs(8));
    assert_eq!(retry_backoff(30), Duration::from_secs(8));
    let (result, attempts) = retry_classified(
        Duration::from_millis(600),
        RetryContext::Readiness,
        |_| {},
        || Err::<(), _>(http(504)),
    );
    assert!(result.is_err());
    assert_eq!(attempts, 3, "500ms + 100ms capped sleep, then stop");
}
