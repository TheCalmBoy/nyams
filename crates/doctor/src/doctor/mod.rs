//! Doctor engine: registry of checks, parallel runner, shared context.
//! Std-only. Read-only with one safety exception: doctor never
//! mutates the stack, but its single qBittorrent login attempt
//! (api.qbit only, to tell ban from bad credentials, never
//! retried) respects and records the login-failure cooldown in
//! `qbit-state.json` — the same file reconcile uses — so repeated
//! `nyams doctor` runs cannot walk into the IP ban.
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
    /// The `podman ps` stderr, but ONLY when the caller classified
    /// it as the rootless pause-process/corrupt-state failure
    /// (classification lives in nyams-podman, the one source; doctor
    /// stays dependency-free and just renders the row). Empty =
    /// ps worked, or failed some other way (podman.present /
    /// containers rows cover those). `podman --version` succeeds
    /// in this state, so without this field doctor said PASS +
    /// SKIP while every container command was dead.
    pub podman_pause_error: String,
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
        Check { id: "podman.pause", section: Section::Host, run: host::podman_pause },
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
/// One sequencing exception: wiring checks run after `api.qbit`
/// (which runs on this thread, in parallel with everything else),
/// because wiring's verdict depends on its login result — when
/// doctor's one login is verified there, wiring's unauthenticated
/// container-side 401/403 is proven identity and PASSes instead
/// of WARNing "identity unproven". The verdict is reset every run
/// and handed to the wiring threads.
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
        // api.qbit on this thread, concurrently with the spawned
        // checks, so its verdict can be handed to wiring below.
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

/// Join check threads; a thread that fails to join is a FAIL row,
/// never a silently dropped check (a dropped FAIL used to exit 0).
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

/// Exit 1 on any FAIL, and on WARN rows that mean the core stack
/// is broken or unproven: service-API WARNs (qBit auth required
/// with no credentials, unproven qBit identity, wrong-urlBase
/// HTTP answers, login unverified) and wiring WARNs (Arr reaches
/// something auth-required whose identity/credentials were not
/// verified). Those used to exit 0 — a stack with wrong qBit
/// credentials and unproven wiring reported success to scripts.
/// Advisory WARNs (disk nearly full, LAN exposure, stale-but-healed
/// LAN IP is api.qbit and does count, dashboard not running) keep
/// exiting 0: they are not proof the stack does not work, and
/// permanent advisory WARNs must not make doctor unusable as a
/// health gate. `api.dashboard` is excluded for the same reason
/// (deliberately-off dashboard is a choice).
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
        // Broken/unproven core wiring must not exit 0.
        assert_eq!(exit_code(&[warn("api.qbit", Section::Api)]), 1);
        assert_eq!(exit_code(&[warn("wiring.sonarr_qbit", Section::Wiring)]), 1);
        assert_eq!(exit_code(&[warn("api.sonarr", Section::Api)]), 1);
        // Advisory warnings still pass.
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
