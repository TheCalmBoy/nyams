use std::time::Duration;

use super::error::{ApiError, ApiResult};

// Retry: Prowlarr validates by connecting to Arr; right after start
// that can refuse transiently (boot/DNS lag), so retry with backoff
// instead of failing what a re-run would fix.

/// Transient refused/DNS only — far end provably never got a login.
/// Generic "unable to connect" is NOT retryable for credential writes
/// (cause may be auth/proxy; each retry is another qBittorrent login
/// towards the ban). Reset/timeout are ambiguous creates (may have
/// landed; retry duplicates). Refused/DNS validation text retries.
pub fn is_connection_refused_error(err: &ApiError) -> bool {
    let text = match err {
        ApiError::Http { body, .. } => body.to_ascii_lowercase(),
        ApiError::Unreachable { source, .. } => source.to_ascii_lowercase(),
        _ => return false,
    };
    [
        "connection refused",
        "actively refused",
        "no connection could be made",
        "name or service not known",
        "temporary failure in name resolution",
        "no such host",
        "nodename nor servname",
        "failed to lookup address",
    ]
    .iter()
    .any(|p| text.contains(p))
}

pub fn connection_refused_backoff(attempt: u32) -> Duration {
    let secs = 1u64.checked_shl(attempt.min(5)).unwrap_or(30).min(30);
    Duration::from_secs(secs)
}

/// Run `op`, retrying refused failures to `deadline` of sleep (injected
/// for fake-clock tests). Non-transient/final errors returned as-is.
pub fn retry_connection_refused<T, F, S>(
    deadline: Duration,
    mut sleep: S,
    mut op: F,
) -> ApiResult<T>
where
    F: FnMut() -> ApiResult<T>,
    S: FnMut(Duration),
{
    let mut slept = Duration::ZERO;
    let mut attempt: u32 = 0;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) => {
                if !is_connection_refused_error(&err) || slept >= deadline {
                    return Err(err);
                }
                let wait = connection_refused_backoff(attempt).min(deadline - slept);
                sleep(wait);
                slept += wait;
                attempt += 1;
            }
        }
    }
}

/// What a failed attempt means for the next one. Adapted from
/// LavX/arrstack's retry table (MIT; reimplemented): gateway errors
/// retry, auth stops early, everything else is a real answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RetryClass {
    /// Transient: back off and try again (within the deadline).
    Retry,
    /// Waiting cannot fix this and retrying can hurt (wrong key,
    /// qBittorrent ban/login rejection): abort this service's
    /// reconcile immediately, do not burn more attempts/logins.
    EarlyStop,
    /// A definitive non-auth answer (other 4xx, redirect, malformed,
    /// ambiguous write): fail this operation, no retry.
    NoRetry,
}

/// Retry policy differs by what a repeat would do. A readiness GET
/// is idempotent, so unreachable/early-500 just mean "still
/// booting". A write may have landed, so only failures that prove
/// it did not (refused/DNS, gateway never reached the app) retry;
/// reset/timeout/500 are ambiguous and must not duplicate a create
/// or re-run a credential test towards a qBittorrent ban.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RetryContext {
    Readiness,
    Write,
}

/// Classify `err` from attempt `attempt` (0-based). 502/503/504
/// (and 429) always retry; 401/403 auth and ban/login failures
/// early-stop; 500 retries only on early readiness attempts
/// (boot/migration), never for writes.
pub fn classify_retry(err: &ApiError, attempt: u32, context: RetryContext) -> RetryClass {
    match err {
        ApiError::Auth { .. } | ApiError::Banned | ApiError::LoginFailed => {
            RetryClass::EarlyStop
        }
        ApiError::QbitForbidden { .. } => RetryClass::EarlyStop,
        ApiError::Http { status, .. } => match status {
            401 | 403 => RetryClass::EarlyStop,
            429 | 502 | 503 | 504 => RetryClass::Retry,
            500 if context == RetryContext::Readiness && attempt < 2 => RetryClass::Retry,
            // Servarr validation text proving the far end refused /
            // DNS-lagged (Prowlarr validating against a booting Arr).
            _ if is_connection_refused_error(err) => RetryClass::Retry,
            _ => RetryClass::NoRetry,
        },
        ApiError::Unreachable { .. } => match context {
            RetryContext::Readiness => RetryClass::Retry,
            RetryContext::Write if is_connection_refused_error(err) => RetryClass::Retry,
            RetryContext::Write => RetryClass::NoRetry,
        },
        ApiError::Redirect { .. } | ApiError::Malformed { .. } => RetryClass::NoRetry,
    }
}

/// Backoff for classified retries: 500ms doubling to an 8s cap
/// (LavX shape), independent of the slower refused-write ladder.
pub fn retry_backoff(attempt: u32) -> Duration {
    let ms = 500u64
        .checked_shl(attempt.min(4))
        .unwrap_or(8_000)
        .min(8_000);
    Duration::from_millis(ms)
}

/// Run `op`, retrying only [`RetryClass::Retry`] failures until
/// `deadline` of sleep is spent (injected for fake-clock tests).
/// Early-stop/no-retry errors return on first sight. Returns the
/// result and the number of attempts made.
pub fn retry_classified<T, F, S>(
    deadline: Duration,
    context: RetryContext,
    mut sleep: S,
    mut op: F,
) -> (ApiResult<T>, u32)
where
    F: FnMut() -> ApiResult<T>,
    S: FnMut(Duration),
{
    let mut slept = Duration::ZERO;
    let mut attempt: u32 = 0;
    loop {
        attempt += 1;
        match op() {
            Ok(value) => return (Ok(value), attempt),
            Err(err) => {
                if classify_retry(&err, attempt - 1, context) != RetryClass::Retry
                    || slept >= deadline
                {
                    return (Err(err), attempt);
                }
                let wait = retry_backoff(attempt - 1).min(deadline - slept);
                sleep(wait);
                slept += wait;
            }
        }
    }
}

#[cfg(test)]
mod tests;
