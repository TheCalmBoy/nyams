//! Doctor engine: check registry, parallel runner, shared context.
//! HTTP/JSON/classification come from nyams-arr, shared with reconcile.
//! Read-only except one safety write: api.qbit's single, never-retried
//! qBittorrent login respects/records the `qbit-state.json` cooldown
//! reconcile uses, so repeated runs cannot walk into the IP ban.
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

/// Shared check context, built once (no per-check re-reads). `Debug`
/// is hand-written/redacting: `env`/`env_raw` hold every secret, so a
/// derived Debug would dump them into any log/panic.
#[derive(Default)]
pub struct Ctx {
    pub install_dir: PathBuf,
    /// Parsed .env (last value wins; duplicates reported by env lint).
    pub env: BTreeMap<String, String>,
    pub env_raw: String,
    pub compose_raw: String,
    pub ps_snapshot: String,
    /// `podman ps` stderr ONLY for the rootless pause/corrupt-state
    /// failure (classified in nyams-podman; doctor just renders it).
    /// Empty = ps worked or failed otherwise. `--version` passes in
    /// this state, so without this doctor PASSed dead containers.
    pub podman_pause_error: String,
    pub probe_timeout: Duration,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keys/lengths only: compose_raw/ps_snapshot can carry secrets.
        f.debug_struct("Ctx")
            .field("install_dir", &self.install_dir)
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("env_raw_len", &self.env_raw.len())
            .field("compose_raw_len", &self.compose_raw.len())
            .field("ps_snapshot_len", &self.ps_snapshot.len())
            .field("podman_pause_error_len", &self.podman_pause_error.len())
            .field("probe_timeout", &self.probe_timeout)
            .finish()
    }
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

pub fn registry() -> Vec<Check> {
    vec![
        Check { id: "podman.present", section: Section::Host, run: host::podman_present },
        Check { id: "podman.pause", section: Section::Host, run: host::podman_pause },
        Check { id: "disk", section: Section::Host, run: host::disks },
        Check { id: "inotify", section: Section::Host, run: host::inotify },
        Check { id: "uid.match", section: Section::Host, run: host::uid_match },
        Check { id: "env.file", section: Section::Config, run: config::env_lint },
        Check { id: "compose.drift", section: Section::Config, run: config::compose_drift },
        Check { id: "bind.lan", section: Section::Config, run: config::lan_bind },
        Check { id: "proxy", section: Section::Config, run: config::proxy },
        Check { id: "backup.coverage", section: Section::Config, run: config::backup_coverage },
        Check { id: "arr.primary", section: Section::Config, run: config::arr_alternatives },
        Check { id: "media.ferrofin", section: Section::Config, run: config::ferrofin },
        Check { id: "media.vaapi", section: Section::Config, run: config::vaapi },
        Check { id: "paths.hardlink", section: Section::Config, run: config::hardlink_paths },
        Check { id: "containers", section: Section::Containers, run: containers::states },
        Check { id: "ports.holder", section: Section::Containers, run: containers::port_holders },
        Check { id: "api.arr", section: Section::Api, run: api::arr_services },
        Check { id: "api.qbit", section: Section::Api, run: api::qbit },
        Check { id: "api.dashboard", section: Section::Api, run: api::dashboard },
        Check { id: "wiring.arr_qbit", section: Section::Wiring, run: wiring::arr_to_qbit },
    ]
}

/// Run checks in parallel; a panicking check is a FAIL row, never a
/// crash. Sequencing exception: wiring runs after `api.qbit` (on this
/// thread, parallel with the rest) because its verdict depends on that
/// login — verified there, wiring's 401/403 is proven identity (PASS).
/// Verdict is reset every run and handed to the wiring threads.
pub fn run_all(ctx: &Ctx, checks: &[Check]) -> Vec<Outcome> {
    let start = Instant::now();
    api::reset_qbit_login_verdict();
    let run_one = |c: &Check| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (c.run)(ctx))).unwrap_or_else(
            |_| {
                vec![Outcome::fail(
                    c.id,
                    c.section,
                    "check panicked (bug in doctor)",
                    "report this bug; re-run nyams doctor --json and include the output",
                )]
            },
        )
    };
    let (qbit_checks, rest): (Vec<&Check>, Vec<&Check>) =
        checks.iter().partition(|c| c.id == "api.qbit");
    let (wiring_checks, parallel_checks): (Vec<&Check>, Vec<&Check>) =
        rest.into_iter().partition(|c| c.id.starts_with("wiring."));
    let mut out: Vec<Outcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = parallel_checks
            .iter()
            .map(|c| (c.id, c.section, scope.spawn(move || run_one(c))))
            .collect();
        let mut out: Vec<Outcome> = qbit_checks.iter().flat_map(|c| run_one(c)).collect();
        out.extend(join_all(handles));
        let verdict = api::qbit_login_verdict();
        let handles: Vec<_> = wiring_checks
            .iter()
            .map(|c| {
                let verdict = verdict.clone();
                (
                    c.id,
                    c.section,
                    scope.spawn(move || {
                        api::set_qbit_login_verdict(verdict);
                        run_one(c)
                    }),
                )
            })
            .collect();
        out.extend(join_all(handles));
        out
    });
    out.sort_by_key(|o| (o.section as u8, o.status.rank()));
    let _ = start.elapsed();
    out
}

/// Join check threads; a failed join is a FAIL row, never dropped.
fn join_all(
    handles: Vec<(
        &'static str,
        Section,
        std::thread::ScopedJoinHandle<'_, Vec<Outcome>>,
    )>,
) -> Vec<Outcome> {
    handles
        .into_iter()
        .flat_map(|(id, section, h)| {
            h.join().unwrap_or_else(|_| {
                vec![Outcome::fail(
                    id,
                    section,
                    "check thread died (bug in doctor); result unknown",
                    "report this bug; re-run nyams doctor --json and include the output",
                )]
            })
        })
        .collect()
}

/// Exit 1 on any FAIL and on core-broken/unproven WARNs (Api except
/// `api.dashboard`, and Wiring): wrong credentials/unproven wiring
/// must not report success to scripts. Advisory WARNs (disk, LAN
/// exposure, dashboard off) exit 0 — not proof the stack is broken,
/// and permanent advisories must not make doctor unusable as a gate.
pub fn exit_code(outcomes: &[Outcome]) -> i32 {
    let core_broken = outcomes.iter().any(|o| {
        o.status == Status::Fail
            || (o.status == Status::Warn
                && (o.section == Section::Wiring
                    || (o.section == Section::Api && o.id != "api.dashboard")))
    });
    i32::from(core_broken)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_core_warn_fails_advisory_warn_passes() {
        let warn = |id: &str, section: Section| {
            Outcome::warn(id, section, "detail", "fix")
        };
        assert_eq!(exit_code(&[warn("api.qbit", Section::Api)]), 1);
        assert_eq!(exit_code(&[warn("wiring.sonarr_qbit", Section::Wiring)]), 1);
        assert_eq!(exit_code(&[warn("api.sonarr", Section::Api)]), 1);
        assert_eq!(exit_code(&[warn("disk.media", Section::Host)]), 0);
        assert_eq!(exit_code(&[warn("compose.lanport", Section::Config)]), 0);
        assert_eq!(exit_code(&[warn("api.dashboard", Section::Api)]), 0);
        assert_eq!(
            exit_code(&[Outcome::pass("api.qbit", Section::Api, "ok")]),
            0
        );
        assert_eq!(
            exit_code(&[Outcome::fail("disk.media", Section::Host, "full", "free")]),
            1
        );
        assert_eq!(exit_code(&[]), 0);
    }
}
