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

#[cfg(test)]
mod tests;
