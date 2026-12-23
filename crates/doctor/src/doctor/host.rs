use super::{Ctx, Outcome, Section};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const S: Section = Section::Host;

/// Own process group for a probe child, so a timeout kills its
/// whole tree (a hung `podman exec … curl` must not orphan the
/// exec/curl grandchildren). Duplicated from nyams-podman's
/// `own_process_group`/`kill_process_group` — doctor deliberately
/// has no podman dependency; keep the two in sync.
pub(crate) fn own_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// SIGKILL the child's process group (fallback: the child alone).
/// Call before `wait()`, while the unreaped pid still names its
/// group and cannot have been recycled.
pub(crate) fn kill_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGKILL: i32 = 9;
        let pid = child.id();
        if pid > 1 {
            if let Ok(pid) = i32::try_from(pid) {
            // SAFETY: kill(2) on a negative pid signals the group;
            // plain ints, no memory effects, ESRCH ignored.
            if unsafe { kill(-pid, SIGKILL) } == 0 {
                return;
            }
            }
        }
    }
    let _ = child.kill();
}

/// Run a command with a hard deadline; None on spawn error/timeout/non-zero.
/// On timeout the child's whole process group is killed.
pub fn run_timeout(cmd: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut command = Command::new(cmd);
    command.args(args).stdout(Stdio::piped()).stderr(Stdio::null());
    own_process_group(&mut command);
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut s = String::new();
                child.stdout.take()?.read_to_string(&mut s).ok()?;
                return Some(s);
            }
            Ok(None) => {
                if Instant::now() > deadline {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

pub fn podman_present(_ctx: &Ctx) -> Vec<Outcome> {
    match run_timeout("podman", &["--version"], Duration::from_secs(5)) {
        Some(v) => vec![Outcome::pass("podman.present", S, v.trim().to_string())],
        None => vec![Outcome::fail(
            "podman.present",
            S,
            "podman not found or not responding",
            "install podman: sudo pacman -S podman podman-compose",
        )],
    }
}

/// Rootless pause-process/corrupt-runtime-state failure: `podman
/// --version` still passes and the ps snapshot is empty (containers
/// SKIP), so this row is the only FAIL naming the real problem.
/// Emits nothing when ps did not fail that way. Doctor never runs
/// the fix: `podman system migrate` stops ALL of the user's
/// rootless containers, so it needs explicit user action (dashboard
/// Repair Podman button with typed confirmation, or the manual
/// command in the fix text). Never auto-migrate, never reboot.
pub fn podman_pause(ctx: &Ctx) -> Vec<Outcome> {
    if ctx.podman_pause_error.trim().is_empty() {
        return Vec::new();
    }
    vec![Outcome::fail(
        "podman.pause",
        S,
        format!(
            "podman pause process / runtime state is corrupt; podman cannot list or start any container: {}",
            ctx.podman_pause_error.trim()
        ),
        "podman system migrate (stops ALL your rootless containers, not just nyams, and restarts none; deletes nothing), then nyams start; or use the dashboard Repair Podman button. If migrate fails the same way, reboot yourself, then nyams start. Diagnose recurrence: journalctl --user -u nyams-dashboard.service --since -2h (restart/OOM kills pause if it lived in dashboard cgroup; fixed 0.2.9 KillMode=process), journalctl --user -b -p warning | grep -i oom",
    )]
}

/// Parse `df -kP <path>` output -> (used_percent, free_gb). Pure, fixture-tested.
pub fn parse_df(out: &str) -> Option<(u32, f64)> {
    let line = out.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    // Filesystem 1024-blocks Used Available Capacity Mounted
    let avail_kb: f64 = cols.get(3)?.parse().ok()?;
    let pct: u32 = cols.get(4)?.trim_end_matches('%').parse().ok()?;
    Some((pct, avail_kb / 1_048_576.0))
}

pub fn disk_outcome(id: &str, path: &str, pct: u32, free_gb: f64) -> Outcome {
    let detail = format!("{path} {pct}% used, {free_gb:.0}GB free");
    if free_gb <= 2.0 {
        Outcome::fail(id, S, detail, "free space now: downloads/imports will fail")
    } else if pct >= 85 || free_gb <= 10.0 {
        Outcome::warn(id, S, detail, "free space or move library; Arr imports need headroom")
    } else {
        Outcome::pass(id, S, detail)
    }
}

/// Disk per distinct path: install, media, downloads. Media disk is
/// mandatory when the media server is local (Python doctor measured
/// the home fs; an 89% media disk was invisible). External/disabled
/// media and a remote qBittorrent path are not statted locally: that
/// FAILed correct setups for paths on other machines.
pub fn disks(ctx: &Ctx) -> Vec<Outcome> {
    let mut targets: Vec<(&str, String)> =
        vec![("disk.install", ctx.install_dir.display().to_string())];
    let mut out = Vec::new();
    let media_local = ctx.enabled("MEDIA_SERVER_ENABLED", true)
        && matches!(
            ctx.get("MEDIA_SERVER_MODE").map(|m| m.trim().to_ascii_lowercase()).as_deref(),
            None | Some("" | "local")
        );
    if media_local {
        if let Some(m) = ctx.get("MEDIA_DIRECTORY") {
            targets.push(("disk.media", m.to_string()));
        }
    } else {
        out.push(Outcome::skip(
            "disk.media",
            S,
            "media server disabled/external; media path not checked locally",
        ));
    }
    match ctx.get("QBITTORRENT_EXTERNAL_LOCAL_PATH") {
        Some(d) if !d.trim().is_empty() => targets.push(("disk.downloads", d.to_string())),
        _ if ctx.get("QBITTORRENT_MODE").is_some_and(|m| m.trim().eq_ignore_ascii_case("external"))
            && ctx.get("QBITTORRENT_EXTERNAL_REMOTE_PATH").is_some_and(|d| !d.trim().is_empty()) =>
        {
            out.push(Outcome::skip(
                "disk.downloads",
                S,
                "external qBittorrent remote path is not on this machine; not checked",
            ));
        }
        _ => {}
    }
    let mut seen = Vec::new();
    for (id, path) in targets {
        if seen.contains(&path) {
            continue;
        }
        seen.push(path.clone());
        match run_timeout("df", &["-kP", &path], Duration::from_secs(5))
            .and_then(|o| parse_df(&o))
        {
            Some((pct, free)) => out.push(disk_outcome(id, &path, pct, free)),
            None => out.push(Outcome::fail(
                id,
                S,
                format!("cannot stat {path} (missing?)"),
                "check the path exists and the drive is mounted",
            )),
        }
    }
    out
}

pub fn inotify(_ctx: &Ctx) -> Vec<Outcome> {
    let v = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    match v {
        Some(n) if n >= 65_536 => {
            vec![Outcome::pass("inotify", S, format!("max_user_watches={n}"))]
        }
        Some(n) => vec![Outcome::warn(
            "inotify",
            S,
            format!("max_user_watches={n} low; Jellyfin/Arr watching may miss files"),
            "echo fs.inotify.max_user_watches=524288 | sudo tee /etc/sysctl.d/99-nyams.conf && sudo sysctl -p /etc/sysctl.d/99-nyams.conf",
        )],
        None => vec![Outcome::skip("inotify", S, "cannot read inotify limit")],
    }
}

/// Real uid/gid of this process (first field of Uid:/Gid:), std-only.
pub fn real_ids() -> Option<(u32, u32)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let get = |name: &str| {
        status
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u32>().ok())
    };
    Some((get("Uid:")?, get("Gid:")?))
}

/// PUID/PGID against the real uid/gid, not just "not 0": a stale
/// 1000 on a 1001 account silently breaks file ownership.
pub fn uid_match_outcome(ctx: &Ctx, real: Option<(u32, u32)>) -> Vec<Outcome> {
    let parse = |key: &str| -> Option<Result<u32, String>> {
        ctx.get(key).map(|v| {
            v.trim()
                .parse::<u32>()
                .map_err(|_| format!("{key}={v:?} is not a numeric id"))
        })
    };
    let (user_id, group_id) = (parse("PUID"), parse("PGID"));
    for parsed in [&user_id, &group_id] {
        if let Some(Err(e)) = parsed {
            return vec![Outcome::fail(
                "uid.match", S, e.clone(),
                "set PUID/PGID to your uid/gid in dashboard Configuration, then nyams start",
            )];
        }
    }
    let user_id = match user_id { Some(Ok(v)) => Some(v), _ => None };
    let group_id = match group_id { Some(Ok(v)) => Some(v), _ => None };
    if user_id == Some(0) || group_id == Some(0) {
        return vec![Outcome::fail(
            "uid.match",
            S,
            "PUID/PGID=0 (root) with rootless podman breaks file ownership",
            "set PUID/PGID to your uid/gid in dashboard Configuration, then nyams start",
        )];
    }
    match (user_id, group_id, real) {
        (None, None, _) => vec![Outcome::skip(
            "uid.match", S, "PUID/PGID unset; defaults are your uid/gid",
        )],
        (_, _, None) => vec![Outcome::skip(
            "uid.match", S, "cannot read real uid/gid from /proc/self/status",
        )],
        (p, g, Some((uid, gid))) => {
            let mut bad = Vec::new();
            if let Some(p) = p.filter(|p| *p != uid) {
                bad.push(format!("PUID={p} but your uid is {uid}"));
            }
            if let Some(g) = g.filter(|g| *g != gid) {
                bad.push(format!("PGID={g} but your gid is {gid}"));
            }
            if bad.is_empty() {
                vec![Outcome::pass(
                    "uid.match", S,
                    format!("PUID/PGID match your uid/gid ({uid}:{gid})"),
                )]
            } else {
                vec![Outcome::warn(
                    "uid.match",
                    S,
                    bad.join("; "),
                    "set PUID/PGID to your uid/gid in dashboard Configuration, then nyams start",
                )]
            }
        }
    }
}

pub fn uid_match(ctx: &Ctx) -> Vec<Outcome> {
    uid_match_outcome(ctx, real_ids())
}

#[cfg(all(test, unix))]
mod timeout_tree_tests {
    use super::run_timeout;
    use std::time::Duration;

    // A timed-out probe must not orphan its grandchildren: the
    // shell spawns a sleeper that writes a marker after the
    // deadline; killing only the shell would let it write.
    #[test]
    fn run_timeout_kills_grandchildren() {
        let dir = std::env::temp_dir().join(format!(
            "nyams-doctor-timeout-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("orphan.txt");
        let script = format!(
            "(sleep 1; echo orphan > {}) & sleep 30",
            marker.display()
        );
        assert!(run_timeout("sh", &["-c", &script], Duration::from_millis(300)).is_none());
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!marker.exists(), "grandchild survived the timeout kill");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
