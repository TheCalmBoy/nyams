//! Doctor engine: registry of checks, parallel runner, shared context.
//! Std-only. Read-only: doctor never mutates; its single qBittorrent
//! login attempt (api.qbit only, to tell ban from bad credentials)
//! is never retried.
pub mod api;
pub mod check;
pub mod config;
pub mod containers;
pub mod host;
pub mod render;
pub mod wiring;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub use check::{Outcome, Section, Status};

/// Everything checks share, built once. No per-check file re-reads,
/// no global mutable settings (the Python anti-pattern).
#[derive(Debug, Default)]
pub struct Ctx {
    pub install_dir: PathBuf,
    /// Parsed .env (last value wins; duplicates reported by env lint).
    pub env: BTreeMap<String, String>,
    pub env_raw: String,
    pub compose_raw: String,
    /// `podman ps -a` snapshot rows, tab-separated, captured once.
    pub ps_snapshot: String,
    pub probe_timeout: Duration,
}

impl Ctx {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.env.get(key).map(String::as_str)
    }
    pub fn enabled(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"),
            None => default,
        }
    }
}

pub type CheckFn = fn(&Ctx) -> Vec<Outcome>;

pub struct Check {
    pub id: &'static str,
    pub section: Section,
    pub run: CheckFn,
}

/// Default registry. Order = section order in output.
pub fn registry() -> Vec<Check> {
    vec![
        Check { id: "podman.present", section: Section::Host, run: host::podman_present },
        Check { id: "disk", section: Section::Host, run: host::disks },
        Check { id: "inotify", section: Section::Host, run: host::inotify },
        Check { id: "uid.match", section: Section::Host, run: host::uid_match },
        Check { id: "env.file", section: Section::Config, run: config::env_lint },
        Check { id: "compose.drift", section: Section::Config, run: config::compose_drift },
        Check { id: "paths.hardlink", section: Section::Config, run: config::hardlink_paths },
        Check { id: "containers", section: Section::Containers, run: containers::states },
        Check { id: "api.arr", section: Section::Api, run: api::arr_services },
        Check { id: "api.qbit", section: Section::Api, run: api::qbit },
        Check { id: "api.dashboard", section: Section::Api, run: api::dashboard },
        Check { id: "wiring.arr_qbit", section: Section::Wiring, run: wiring::arr_to_qbit },
    ]
}

/// Run checks in parallel (scoped thread per check), collect outcomes.
/// A panicking check becomes a FAIL row, never crashes doctor.
pub fn run_all(ctx: &Ctx, checks: &[Check]) -> Vec<Outcome> {
    let start = Instant::now();
    let mut out: Vec<Outcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = checks
            .iter()
            .map(|c| {
                scope.spawn(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (c.run)(ctx)))
                        .unwrap_or_else(|_| {
                            vec![Outcome::fail(
                                c.id,
                                c.section,
                                "check panicked (bug in doctor)",
                                "report this bug; re-run nyams doctor --json and include the output",
                            )]
                        })
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    out.sort_by_key(|o| (o.section as u8, o.status.rank()));
    let _ = start.elapsed();
    out
}

pub fn exit_code(outcomes: &[Outcome]) -> i32 {
    i32::from(outcomes.iter().any(|o| o.status == Status::Fail))
}
