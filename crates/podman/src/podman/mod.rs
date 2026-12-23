//! Podman subprocess management for NYAMS, `std::process::Command` only,
//! zero dependencies (`ps`/`stats --format json` read by the JSON parser submodule).
//!
//! Invariants:
//! - Every invocation gets `PODMAN_COMPOSE_PROVIDER=podman-compose`; compose
//!   is `podman compose --project-name <p> --file podman-compose.yml …`,
//!   cwd = install dir.
//! - Finite timeouts everywhere; on expiry the child's whole process group
//!   is killed (see [`own_process_group`]) so a timed-out compose cannot
//!   leave a grandchild mutating after failure is reported. Partial output kept.
//! - Service/container names validated before spawning (`--all` is never a flag).
//! - `ps` filtered to this install's project; service from compose labels,
//!   falling back to container name.
//! - Default install keeps project `nyams`; other dirs get `nyams-<hash>` so
//!   installs never share containers/networks. Legacy old-project containers
//!   are removed only when `nyams.install-id` proves ownership.
//! - Direct ops (pause/unpause/rm/exec) re-verify project+service+install-id
//!   labels and act on the verified ID: foreign same-named containers are
//!   refused. Missing install-id tolerated only for the default project.
//! - Stats CPU % is podman's raw per-core figure; normalising is the caller's job.
//! - Captured output tail-capped ([`MAX_CAPTURE_BYTES`]) *as it arrives* via
//!   bounded buffers/queues, never unbounded: a chatty run cannot OOM us.
//!   Binary path injectable ([`Podman::with_binary`]) for fake-podman tests.

mod client;
mod error;
mod json;
mod ops;
mod process;
mod status;

#[cfg(test)]
mod test_support;

pub use self::client::{
    install_id_for, project_name_for, valid_service_name, validate_service_names, Output, Podman,
};
pub use self::error::{
    is_pause_process_failure, Error, Result, COMPOSE_FILE, MAX_CAPTURE_BYTES,
    MAX_JOB_OUTPUT_CHARS, MAX_STREAM_CHUNK_BYTES, PAUSE_PROCESS_CONFIRM, PAUSE_PROCESS_FIXTURE,
    PAUSE_PROCESS_RECOVERY, PROJECT_NAME, STREAM_QUEUE_CHUNKS, TIMEOUT_ACTION, TIMEOUT_COMPOSE,
    TIMEOUT_PS, TIMEOUT_STOP,
};
pub use self::process::{kill_process_group, own_process_group, push_tail, tail_chars};
pub use self::status::{
    merge_service_status, parse_bytes, parse_bytes_pair, parse_percent, parse_ps_json,
    parse_stats_json, parse_used_bytes, parse_version, ContainerState, ContainerStats,
    ContainerStatus, PortMapping, ServiceStatus,
};
