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
