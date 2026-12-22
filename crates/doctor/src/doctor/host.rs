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
/// mandatory (Python doctor measured home fs, 89% media disk invisible).
pub fn disks(ctx: &Ctx) -> Vec<Outcome> {
    let mut targets: Vec<(&str, String)> =
        vec![("disk.install", ctx.install_dir.display().to_string())];
    if let Some(m) = ctx.get("MEDIA_DIRECTORY") {
        targets.push(("disk.media", m.to_string()));
    }
    if let Some(d) = ctx.get("QBITTORRENT_EXTERNAL_REMOTE_PATH") {
        targets.push(("disk.downloads", d.to_string()));
    }
    let mut seen = Vec::new();
    let mut out = Vec::new();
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
            "echo fs.inotify.max_user_watches=524288 | sudo tee /etc/sysctl.d/99-nyams.conf",
        )],
        None => vec![Outcome::skip("inotify", S, "cannot read inotify limit")],
    }
}

pub fn uid_match(ctx: &Ctx) -> Vec<Outcome> {
    let puid = ctx.get("PUID").unwrap_or("1000");
    if puid == "0" {
        return vec![Outcome::fail(
            "uid.match",
            S,
            "PUID=0 (root) with rootless podman breaks file ownership",
            "set PUID/PGID to your uid in dashboard Configuration, re-save",
        )];
    }
    vec![Outcome::pass("uid.match", S, format!("PUID={puid}"))]
}
