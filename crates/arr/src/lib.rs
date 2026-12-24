//! Arr / Prowlarr / qBittorrent clients + reconcile planner.
//!
//! Blocking IO only (no tokio/reqwest); transport is a trait, testable
//! against a std-TcpListener mock, production is ureq (TLS gated).
//!
//! Invariants: only `qBittorrent (NYAMS)` / `<App> (NYAMS)` objects are
//! fully managed (foreign never renamed/overwritten); this-machine
//! adoption only when entered qBittorrent is this machine (adopted
//! clients keep name/category/credentials, routing corrected, disabled
//! re-enabled); redirects refused (API keys never forwarded); unknown
//! Arr fields survive round-trips (PUT is full-object replace);
//! qBittorrent login is one body-checked attempt (5.2+: 204 = success,
//! 401 = wrong credentials; older: 200 `Ok.` / `Fails.`); Servarr
//! `proxyBypassFilter` is a comma-separated wildcard list, NOT a regex.

/// Re-exported so dependent crates share one JSON implementation.
pub use serde_json;

mod client;
mod error;
mod host;
mod media;
mod paths;
mod plan;
mod proxy;
mod qbit_client;
mod readiness;
mod qbit_host;
mod retry;
mod transport;

pub use self::client::{
    field_value, lidarr_root_folder_payload, merge_fields, order_mapped_categories, ArrClient,
    ArrKind,
};
pub use self::error::{
    redact_url_userinfo, sanitize_body, summarize_error_body, ApiError, ApiResult, Secret,
    MANAGED_CLIENT_NAME, MAX_BODY,
};
pub use self::host::{
    is_private_or_local_ip, is_qbit_this_machine_candidate,
    is_qbit_this_machine_candidate_with_own_ips, is_this_machine, is_this_machine_alias,
    is_this_machine_with_own_ips, own_interface_ips, udp_source_ip,
};
pub use self::media::plan_hardlinks;
pub use self::paths::{translate_container_path_to_host, translate_host_path_to_container};
pub use self::plan::{
    build_create_application, build_create_client, diff_application, diff_desired_fields,
    diff_download_client, diff_remote_path_mapping, is_masked_secret, normalize_qbit_host_field,
    plan_application, plan_download_client, plan_download_client_with_hosts,
    plan_remote_path_mapping, plan_remote_path_mapping_with_hosts, summarize_changes, Action,
    Change, ChangeKind, DesiredApplication, DesiredClient, DesiredMapping, FieldChange,
};
pub use self::readiness::{
    classify_jellyfin_startup_user, classify_seerr_public_settings, jellyfin_semantic_ready,
    poll_semantic_ready, seerr_semantic_ready, Readiness,
};
pub use self::proxy::{
    plan_desired_proxy, plan_host_proxy_fix, proxy_bypasses_host, proxy_env_present, DesiredProxy,
    HostProxyPlan, PROXY_BYPASS_FILTER, PROXY_BYPASS_HOSTS,
};
pub use self::qbit_client::{
    classify_qbit_login_response, form_encode, qbit_body_is_ban, qbit_verify_gate, QbitClient,
    QbitLoginOutcome, QbitVerifyGate,
};
pub use self::qbit_host::{
    authority_host_port, diagnose_qbit, heal_qbit_base, healed_external_qbit_url,
    qbit_probe_from_http, qbit_verify_base, resolve_qbit_host, resolve_qbit_host_with_own_ips,
    QbitDiagnosis, QbitProbe,
};
pub use self::retry::{
    classify_retry, connection_refused_backoff, is_connection_refused_error, retry_backoff,
    retry_classified, retry_connection_refused, RetryClass, RetryContext,
};
pub use self::transport::{Response, Transport};
#[cfg(feature = "http")]
pub use self::transport::UreqTransport;
