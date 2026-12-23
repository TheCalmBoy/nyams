use super::{Ctx, Outcome, Section};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const S: Section = Section::Host;

/// Run a command with a hard deadline; None on spawn error/timeout/non-zero.
pub fn run_timeout(cmd: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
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
                    let _ = child.kill();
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
