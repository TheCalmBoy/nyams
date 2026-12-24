//! Stack lifecycle: config -> compose mapping, compose regeneration,
//! podman up/stop/restart/down/status/logs.
//!
//! Invariants:
//! - `start`/`restart` regenerate compose first (validation aborts
//!   before podman); `stop`/`remove`/`destroy` never regenerate, so
//!   broken config cannot block teardown.
//! - Watchtower is legacy, removed, never started: start/restart
//!   force-migrate it off in `.env`, regenerate without it, remove
//!   the orphan only if it carries this project's labels (foreign
//!   namesake untouched). `compose_config` hard-codes it false, so
//!   no caller can re-add the socket-holding container.
//! - `start`/`restart`/`recycle` provision first (`crate::provision`):
//!   Arr keys + distinct qBit password into `.env`, pre-seed missing
//!   service configs, so a fresh install wires itself.
//! - `restart` recreates (`up -d --force-recreate`); plain `compose
//!   restart` would ignore new env/ports/topology.
//! - One shared mapping (`compose_config`) for stack, doctor --fix,
//!   reconcile: layout, LAN opt-ins, custom services identical.
//! - Enabled-set + primary (`enabled_set`, shared by stack/provision/
//!   reconcile/dashboard/state): several media servers may run, one
//!   effective primary Seerr/Bazarr follow. Canonical spelling only:
//!   `MEDIA_SERVERS_ENABLED` + `PRIMARY_MEDIA_SERVER` + `*_ENABLED`;
//!   legacy `ENABLED_SERVICES` is migrated once, never rewritten,
//!   canonical wins when both present. Disabling removes only the
//!   container on next `up --remove-orphans` — config/data/secrets/
//!   persisted port are never deleted (disable keeps data).
//! - Dashboard-ensure after start/restart/recycle is best-effort;
//!   reconcile is not: core wiring failure is exit 1 with report.
//! - podman-compose output is filtered (bare name/ID lines, provider
//!   banner, command echoes are spam; status line is ours).

mod compose_config;
mod enabled;
mod layout;
mod lifecycle;
mod migrate;
mod port_holder;
mod primary;
mod recovery;
mod status;
#[cfg(test)]
mod test_support;

pub use self::compose_config::{
    compose_config, compose_config_for, parse_lan_services, regenerate, LAN_ADMIN_SERVICES,
    LAN_DEFAULT_SERVICES, LAN_OPT_IN_SERVICES,
};
#[allow(unused_imports)] // preserve crate::stack:: paths; some have no caller outside stack yet
pub(crate) use self::compose_config::{
    compose_config_from, human_compose_output, regenerate_into, vaapi_group_add, vaapi_passthrough,
};
pub(crate) use self::enabled::{
    effective_primary_arr, enabled_set, fallback_grabbing_services,
    migrate_legacy_enabled_services, parse_legacy_enabled_services, EnabledSet,
    BUILTIN_SERVICES, MEDIA_SERVERS,
};
#[allow(unused_imports)]
pub(crate) use self::layout::{detect_layout, detect_layout_from_names};
pub use self::lifecycle::{destroy_containers, recycle, remove, restart, start, stop};
#[allow(unused_imports)]
pub(crate) use self::lifecycle::{migrate_legacy_project, restart_running_service, ConfigRestart};
#[allow(unused_imports)]
pub(crate) use self::migrate::{migrated_app, podman_migrate_recovery, remove_orphan_watchtower};
pub(crate) use self::primary::{
    effective_lan_services, media_host_port, primary_media_endpoint, PrimaryMediaEndpoint,
};
pub(crate) use self::recovery::{compose_up_recovering, desired_services_from_compose};
pub use self::status::{logs, status_text};

/// Serializes compose mutations (regenerate + compose up/recovery)
/// across parallel dashboard operations on independent services:
/// service jobs may overlap, but two compose writers/up runs on one
/// project never do. Held only inside those phases, never across a
/// whole operation, and never nested (regenerate and compose-up are
/// sequential phases of start/restart).
pub(crate) fn compose_mutation_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn podman_err(e: nyams_podman::Error) -> String {
    // Pause-process/corrupt-state class: every surface that reports
    // a podman failure (start/status/stop/logs/…) names the real
    // recovery and its consequences instead of leaving the raw
    // conmon.pid error for the user to decode. Guidance only —
    // nothing here runs migrate or reboots.
    let pause = e.is_pause_process_failure();
    let detail = human_compose_output(e.detail());
    let base = if detail.is_empty() {
        e.to_string()
    } else {
        format!("{e}: {detail}")
    };
    if pause {
        format!("{base}\n{}", nyams_podman::PAUSE_PROCESS_RECOVERY)
    } else {
        base
    }
}
