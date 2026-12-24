//! `nyams update`: pull images, recreate only what changed. No daemon/
//! socket container; `watchtower` never a target (legacy container left
//! for next `compose up --remove-orphans`).
//! Pipeline (transaction): disk preflight → regenerate compose →
//! hold/ignore filter → record previous digest per service → stop
//! running targets → per-service config-only snapshot (+ Ferrofin
//! DB-subset guard; one-way migration) → restart → pull →
//! ignore-version filter → recovering `up -d` (unchanged not
//! restarted) → health gate → COMPLETE + keep-3 undo pruning.
//! Snapshot impossible (disk/copy) refuses the update before pull;
//! health-gate failure auto-holds the bad digest and reports
//! rollback info (previous digest + undo snapshot). Targets ∩
//! desired: orphans never poison pull, named-undesired/held errors
//! before anything runs. Old images never pruned.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nyams_podman::{validate_service_names, ContainerState, ContainerStatus};

use crate::{jobs, App};

/// Refuse pull below this free: Arr layers >1GiB, full disk half-updates.
const MIN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const WARN_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Health budget: Arr first-boot migrations are slow case.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(120);
const HEALTH_POLL: Duration = Duration::from_secs(2);

fn err_string(e: &nyams_podman::Error) -> String {
    let detail = e.detail();
    if detail.is_empty() {
        e.to_string()
    } else {
        format!("{e}: {detail}")
    }
}

/// Free bytes via `df -kP` (std has no statvfs). `None`=unmeasurable:
/// preflight warns, never blocks on measurement failure.
pub(crate) fn free_bytes(path: &Path) -> Option<u64> {
    let mut probe = path;
    while !probe.exists() {
        probe = probe.parent()?;
    }
    let out = std::process::Command::new("df")
        .args(["-kP", "--"])
        .arg(probe)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_df_free_bytes(&String::from_utf8_lossy(&out.stdout))
}

/// Parse `df -kP` (Available column).
fn parse_df_free_bytes(text: &str) -> Option<u64> {
    let line = text.lines().nth(1)?;
    let avail_kib: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(avail_kib * 1024)
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

/// Preflight install + image-store filesystems; min wins.
fn disk_preflight(app: &App) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let mut targets = vec![app.install_dir.clone()];
    if let Some(home) = std::env::var_os("HOME") {
        targets.push(
            std::path::PathBuf::from(home).join(".local/share/containers"),
        );
    }
    for target in &targets {
        match free_bytes(target) {
            Some(free) if free < MIN_FREE_BYTES => {
                return Err(format!(
                    "disk preflight: only {} free on the filesystem holding {} \
                     (need at least {} headroom to pull images safely). \
                     Free space first — `podman image prune` reclaims old \
                     images — then retry. Nothing was pulled or restarted.",
                    gib(free),
                    target.display(),
                    gib(MIN_FREE_BYTES),
                ));
            }
            Some(free) if free < WARN_FREE_BYTES => notes.push(format!(
                "warning: only {} free on the filesystem holding {}",
                gib(free),
                target.display()
            )),
            Some(_) => {}
            None => notes.push(format!(
                "warning: could not measure free space for {} (df failed); proceeding",
                target.display()
            )),
        }
    }
    Ok(notes)
}

fn by_service(containers: &[ContainerStatus]) -> BTreeMap<String, &ContainerStatus> {
    containers
        .iter()
        .map(|c| (c.service_or_name().to_owned(), c))
        .collect()
}

/// Gluetun netns tenants recreate after gluetun or keep stale netns;
/// detect via live NetworkMode, not hard-coded VPN list.
fn gluetun_dependents(
    app: &App,
    containers: &[ContainerStatus],
    desired: &[String],
) -> Vec<String> {
    let Some(gluetun) = containers.iter().find(|c| c.service_or_name() == "gluetun") else {
        return Vec::new();
    };
    let mut deps = Vec::new();
    for c in containers {
        let svc = c.service_or_name();
        if svc == "gluetun" || svc == "watchtower" {
            continue;
        }
        if let Ok(Some(mode)) = app.podman.network_mode(&c.name) {
            if mode == format!("container:{}", gluetun.id)
                || mode == format!("container:{}", gluetun.name)
                || mode == "service:gluetun"
            {
                deps.push(svc.to_owned());
            }
        }
    }
    // Inspect failure: union config-declared tenants, don't strand.
    if app.cfg.use_vpn {
        let mut tenants = vec!["qbittorrent"];
        if app.cfg.use_prowlarr_vpn {
            tenants.push("prowlarr");
        }
        if app.cfg.use_sabnzbd_vpn {
            tenants.push("sabnzbd");
        }
        for tenant in tenants {
            if desired.iter().any(|d| d == tenant) && !deps.iter().any(|d| d == tenant) {
                deps.push(tenant.to_string());
            }
        }
    }
    deps
}

/// Recreated targets must reach Running/not-unhealthy in timeout;
/// Exited/Dead fails fast.
fn health_gate(app: &App, targets: &[String]) -> Result<Vec<String>, String> {
    let deadline = Instant::now() + HEALTH_TIMEOUT;
    loop {
        let containers = app.podman.list_containers().map_err(|e| {
            format!("health gate: could not list containers: {}", err_string(&e))
        })?;
        let map = by_service(&containers);
        let mut lines = Vec::new();
        let mut pending = Vec::new();
        for svc in targets {
            match map.get(svc) {
                None => pending.push(format!("{svc}: no container yet")),
                Some(c) => {
                    let unhealthy = c.status.to_ascii_lowercase().contains("unhealthy");
                    match (&c.state, unhealthy) {
                        (ContainerState::Running, false) => {
                            lines.push(format!("{svc}: running ({})", c.image))
                        }
                        (ContainerState::Running, true) => {
                            pending.push(format!("{svc}: running but unhealthy"))
                        }
                        (ContainerState::Exited | ContainerState::Dead, _) => {
                            return Err(format!(
                                "health gate: {svc} is {} after update ({}). \
                                 Check `nyams logs {svc}`; the previous image \
                                 was kept, so this is recoverable.",
                                c.state.as_str(),
                                c.status.trim(),
                            ));
                        }
                        (state, _) => {
                            pending.push(format!("{svc}: {}", state.as_str()))
                        }
                    }
                }
            }
        }
        if pending.is_empty() {
            return Ok(lines);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "health gate: not healthy after {}s — {}. \
                 Containers were left as-is; check logs before retrying.",
                HEALTH_TIMEOUT.as_secs(),
                pending.join(", ")
            ));
        }
        std::thread::sleep(HEALTH_POLL);
    }
}

/// Empty/`<no value>` digest (local build) falls through to id.
fn parse_image_identity(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    let (digest, id) = line.split_once('|').unwrap_or((line, ""));
    let clean = |v: &str| {
        let v = v.trim();
        (!v.is_empty() && v != "<no value>").then(|| v.to_owned())
    };
    if let Some(digest) = clean(digest) {
        return Some(format!("digest {digest}"));
    }
    clean(id).map(|id| format!("image id {id}"))
}

/// Image identity for reporting (digest, else id, else None): shows if
/// floating tag actually changed. Reporting never fails update; 15s bound
/// so wedged podman cannot hang it.
fn image_identity(app: &App, image: &str) -> Option<String> {
    use std::io::Read;
    // Flag-injection guard: leading '-'/whitespace never valid here.
    if image.is_empty()
        || image.starts_with('-')
        || image.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let mut child = std::process::Command::new(app.podman.binary())
        .args([
            "image",
            "inspect",
            "--format",
            "{{.Digest}}|{{.Id}}",
            "--",
            image,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut out = String::new();
                child.stdout.take()?.read_to_string(&mut out).ok()?;
                return parse_image_identity(&out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
}

/// Service `image:` from rendered compose (overrides included).
fn parse_service_image(yaml: &str, service: &str) -> Option<String> {
    let header = format!("\n  {service}:\n");
    let start = yaml.find(&header)? + header.len();
    for line in yaml[start..].lines() {
        if !line.is_empty() && !line.starts_with("    ") {
            break;
        }
        if let Some(rest) = line.trim_start().strip_prefix("image:") {
            let image = rest.trim().trim_matches('"');
            if !image.is_empty() {
                return Some(image.to_owned());
            }
        }
    }
    None
}

/// Never in DB subset: regenerate/re-fetchable, not migrated.
const FERROFIN_BACKUP_SKIP_DIRS: &[&str] = &["cache", "metadata", "trickplay", "transcoding-temp"];

fn is_ferrofin_db_file(rel: &Path) -> bool {
    let name = rel.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
    name.ends_with(".db")
        || name.ends_with(".db-wal")
        || name.ends_with(".db-shm")
        // Device identity is part of adoption subset.
        || rel == Path::new("data/device.txt")
}

/// DB subset: `*.db{,-wal,-shm}` + device.txt, depth 3, skip cache/
/// metadata. Symlinked DB is hard error: following copies outside tree,
/// skipping silently incompletes backup.
fn collect_ferrofin_db_files(
    dir: &Path,
    rel: &Path,
    depth: u32,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let child_rel = rel.join(&name);
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|e| format!("cannot stat {}: {e}", entry.path().display()))?;
        if meta.file_type().is_symlink() {
            if is_ferrofin_db_file(&child_rel) {
                return Err(format!(
                    "{} is a symlink; refusing to back up a Ferrofin database \
                     through a symlink (replace it with the real file first)",
                    entry.path().display()
                ));
            }
            continue;
        }
        if meta.is_dir() {
            if depth < 3 && !FERROFIN_BACKUP_SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                collect_ferrofin_db_files(&entry.path(), &child_rel, depth + 1, out)?;
            }
        } else if meta.is_file() && is_ferrofin_db_file(&child_rel) {
            out.push(child_rel);
        }
    }
    Ok(())
}

/// Copy subset to `backups/ferrofin-pre-update-<epoch>/` (0700/0600:
/// hashes inside). `Ok(None)`=no DB yet. Failure removes partial, Err
/// aborts pre-pull: half-backup as rollback worse than none.
fn backup_ferrofin_db(install_dir: &Path, epoch: u64) -> Result<Option<PathBuf>, String> {
    let src = install_dir.join("config").join("ferrofin");
    if !src.is_dir() {
        return Ok(None);
    }
    let mut files = Vec::new();
    collect_ferrofin_db_files(&src, Path::new(""), 0, &mut files)?;
    if files.is_empty() {
        return Ok(None);
    }
    let backups = install_dir.join("backups");
    let mut dest = backups.join(format!("ferrofin-pre-update-{epoch}"));
    let mut suffix = 1;
    while dest.exists() {
        dest = backups.join(format!("ferrofin-pre-update-{epoch}-{suffix}"));
        suffix += 1;
    }
    let copy_all = |dest: &Path| -> Result<(), String> {
        std::fs::create_dir_all(dest)
            .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
        let _ = std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o700));
        for rel in &files {
            let to = dest.join(rel);
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
            std::fs::copy(src.join(rel), &to).map_err(|e| {
                format!("cannot copy {} to {}: {e}", src.join(rel).display(), to.display())
            })?;
            let _ = std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600));
        }
        let manifest = format!(
            "Ferrofin pre-upgrade database backup\n\
             source: {}\n\
             taken: epoch {epoch} (before `nyams update` pulled/recreated Ferrofin)\n\
             files:\n{}\n\
             Restore by stopping Ferrofin, copying these files back over \
             config/ferrofin at the same relative paths, then starting the \
             Ferrofin version that wrote them. Ferrofin migrations are \
             one-way: an older binary against a newer migrated database \
             can fail or corrupt it.\n",
            src.display(),
            files
                .iter()
                .map(|f| format!("  {}", f.display()))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let manifest_path = dest.join("PRE-UPDATE-BACKUP.txt");
        std::fs::write(&manifest_path, manifest)
            .map_err(|e| format!("cannot write {}: {e}", manifest_path.display()))?;
        let _ = std::fs::set_permissions(&manifest_path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    };
    match copy_all(&dest) {
        Ok(()) => Ok(Some(dest)),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dest);
            Err(format!("{e} (partial backup {} removed)", dest.display()))
        }
    }
}

fn epoch_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Hold/ignore-version file in the install dir, one rule per line:
/// `<service>` or `<service> *` holds the service (skipped by
/// update-all, refused when named); `<service> sha256:<digest>` (or
/// `digest:sha256:…` / `id:sha256:…`) ignores that exact image
/// version — pulled but never recreated onto. `#` comments and blank
/// lines allowed. A malformed line refuses the update: a typo must
/// never silently un-hold a service. Health-gate failures append an
/// ignore rule for the bad digest automatically (held until the user
/// deletes the line or names the service explicitly).
pub(crate) const HOLDS_FILE: &str = ".nyams-update-holds";
/// Pre-update undo snapshots kept (SparkBox-style keep-N).
const KEEP_PRE_UPDATE: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Hold {
    All,
    IgnoreIdentity(String),
}

/// Normalize an image identity (`digest sha256:x`, `image id
/// sha256:x`, `sha256:x`, `digest:sha256:x`) to one comparable form.
fn normalize_identity(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let normalized = if let Some(rest) = raw.strip_prefix("digest ") {
        format!("digest:{}", rest.trim())
    } else if let Some(rest) = raw.strip_prefix("image id ") {
        format!("id:{}", rest.trim())
    } else if raw.starts_with("sha256:") {
        format!("digest:{raw}")
    } else {
        raw.to_string()
    };
    let valid = normalized
        .strip_prefix("digest:")
        .or_else(|| normalized.strip_prefix("id:"))
        .is_some_and(|hex| {
            hex.strip_prefix("sha256:").is_some_and(|h| {
                h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
            })
        });
    valid.then_some(normalized)
}

fn parse_holds(text: &str) -> Result<BTreeMap<String, Vec<Hold>>, String> {
    let mut holds: BTreeMap<String, Vec<Hold>> = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let service = parts.next().unwrap_or("");
        let rule = parts.next();
        if service.is_empty()
            || !service.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || parts.next().is_some()
        {
            return Err(format!(
                "{HOLDS_FILE} line {} is malformed: {line:?} (expected \
                 `<service>`, `<service> *`, or `<service> sha256:<digest>`); \
                 refusing to update with unreadable holds",
                i + 1
            ));
        }
        let hold = match rule {
            None | Some("*") | Some("hold") => Hold::All,
            Some(raw) => match normalize_identity(raw) {
                Some(id) => Hold::IgnoreIdentity(id),
                None => {
                    return Err(format!(
                        "{HOLDS_FILE} line {}: {raw:?} is not a digest to ignore \
                         (expected sha256:<64 hex>); refusing to update",
                        i + 1
                    ));
                }
            },
        };
        holds.entry(service.to_string()).or_default().push(hold);
    }
    Ok(holds)
}

fn load_holds(install_dir: &Path) -> Result<BTreeMap<String, Vec<Hold>>, String> {
    let path = install_dir.join(HOLDS_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_holds(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(format!(
            "cannot read {}: {e}; refusing to update without knowing holds",
            path.display()
        )),
    }
}

fn is_held(holds: &BTreeMap<String, Vec<Hold>>, service: &str) -> bool {
    holds.get(service).is_some_and(|rules| rules.contains(&Hold::All))
}

fn ignored_identities(holds: &BTreeMap<String, Vec<Hold>>, service: &str) -> Vec<String> {
    holds
        .get(service)
        .map(|rules| {
            rules
                .iter()
                .filter_map(|r| match r {
                    Hold::IgnoreIdentity(id) => Some(id.clone()),
                    Hold::All => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Append an ignore rule for a digest that failed the health gate,
/// so the next update-all does not retry the same bad version.
/// Best-effort: failure is reported in the error text, never hidden.
fn append_ignore_hold(install_dir: &Path, service: &str, identity: &str) -> Result<(), String> {
    let normalized = normalize_identity(identity)
        .ok_or_else(|| format!("identity {identity:?} is not a digest"))?;
    let existing = load_holds(install_dir)?;
    if ignored_identities(&existing, service).contains(&normalized) {
        return Ok(());
    }
    let path = install_dir.join(HOLDS_FILE);
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("cannot append to {}: {e}", path.display()))?;
    writeln!(file, "{service} {normalized} # auto-held after failed update")
        .map_err(|e| format!("cannot append to {}: {e}", path.display()))?;
    Ok(())
}


/// Dashboard/state view of holds: service -> (held, ignored digests).
/// Unreadable/malformed holds file is an error, never "nothing held".
pub(crate) fn holds_snapshot(
    install_dir: &Path,
) -> Result<BTreeMap<String, (bool, Vec<String>)>, String> {
    let holds = load_holds(install_dir)?;
    Ok(holds
        .keys()
        .map(|svc| {
            (
                svc.clone(),
                (is_held(&holds, svc), ignored_identities(&holds, svc)),
            )
        })
        .collect())
}

/// Set or release the whole-service update hold, preserving other
/// rules (ignore-digest lines, comments) byte-for-byte where kept.
/// Releasing removes only `<service>` / `<service> *` / `<service>
/// hold` lines; auto-held bad digests stay until edited by hand.
pub(crate) fn set_hold(install_dir: &Path, service: &str, hold: bool) -> Result<String, String> {
    if service.is_empty()
        || !service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("invalid service name {service:?} for an update hold"));
    }
    // Validate existing file first: never rewrite over malformed holds.
    let existing = load_holds(install_dir)?;
    let already = is_held(&existing, service);
    if hold == already {
        return Ok(if hold {
            format!("updates for {service} are already held ({HOLDS_FILE})")
        } else {
            format!("updates for {service} are not held; nothing changed")
        });
    }
    let path = install_dir.join(HOLDS_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        let mut parts = code.split_whitespace();
        let is_hold_line = parts.next() == Some(service)
            && matches!(parts.next(), None | Some("*") | Some("hold"))
            && parts.next().is_none();
        if !hold && is_hold_line {
            continue;
        }
        lines.push(line.to_string());
    }
    if hold {
        lines.push(format!("{service} # held from dashboard"));
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    std::fs::create_dir_all(install_dir)
        .map_err(|e| format!("cannot create {}: {e}", install_dir.display()))?;
    nyams_config::atomic_write(&path, &out)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    Ok(if hold {
        format!(
            "updates for {service} held: update-all skips it and naming it \
             is refused until the hold is released"
        )
    } else {
        format!("update hold on {service} released; it updates normally again")
    })
}

/// One service's undo availability from the newest pre-update
/// transaction that recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UndoInfo {
    pub service: String,
    pub snapshot_dir: PathBuf,
    pub epoch: u64,
    pub image: Option<String>,
    pub previous: Option<String>,
    pub after: Option<String>,
    /// True only when undo can actually run: previous identity is a
    /// registry digest (pinnable) and the config snapshot exists.
    pub available: bool,
    pub detail: String,
}

/// (service, image, previous, after) from TRANSACTION.txt.
type TransactionRow = (String, Option<String>, Option<String>, Option<String>);

fn parse_transaction(text: &str) -> Vec<TransactionRow> {
    // (service, image, previous, after); later `after=` lines merge in.
    let mut rows: Vec<TransactionRow> = Vec::new();
    for line in text.lines() {
        let mut service = None;
        let mut image = None;
        let mut previous = None;
        let mut after = None;
        // Identities are two tokens: `previous=digest sha256:<hex>`.
        let mut tokens = line.split_whitespace().peekable();
        while let Some(token) = tokens.next() {
            let identity = |v: &str, tokens: &mut std::iter::Peekable<std::str::SplitWhitespace<'_>>| {
                if matches!(v, "digest" | "id")
                    && tokens.peek().is_some_and(|t| t.starts_with("sha256:"))
                {
                    format!("{v} {}", tokens.next().unwrap_or_default())
                } else {
                    v.to_string()
                }
            };
            if let Some(v) = token.strip_prefix("service=") {
                service = Some(v.to_string());
            } else if let Some(v) = token.strip_prefix("image=") {
                image = Some(v.to_string());
            } else if let Some(v) = token.strip_prefix("previous=") {
                previous = Some(identity(v, &mut tokens));
            } else if let Some(v) = token.strip_prefix("after=") {
                after = Some(identity(v, &mut tokens));
            }
        }
        let Some(service) = service else { continue };
        if let Some(row) = rows.iter_mut().find(|r| r.0 == service) {
            if image.is_some() {
                row.1 = image;
            }
            if previous.is_some() {
                row.2 = previous;
            }
            if after.is_some() {
                row.3 = after;
            }
        } else {
            rows.push((service, image, previous, after));
        }
    }
    rows
}

/// `digest sha256:<hex>` / `digest:sha256:<hex>` -> `sha256:<hex>`.
fn previous_digest(previous: Option<&str>) -> Option<String> {
    let raw = previous?.trim();
    let hex = raw
        .strip_prefix("digest sha256:")
        .or_else(|| raw.strip_prefix("digest:sha256:"))
        .or_else(|| raw.strip_prefix("sha256:"))?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("sha256:{hex}"))
}

/// Image reference pinned to a digest: strip tag/digest from the
/// recorded image, append `@sha256:...`.
fn pinned_image(image: &str, digest: &str) -> Option<String> {
    let base = image.split('@').next()?.trim();
    if base.is_empty() || base.chars().any(|c| c.is_whitespace() || c == ',') {
        return None;
    }
    // Tag is a ':' after the last '/' (registry ports keep theirs).
    let base = match base.rfind('/') {
        Some(slash) => match base[slash..].find(':') {
            Some(colon) => &base[..slash + colon],
            None => base,
        },
        None => base.split(':').next().unwrap_or(base),
    };
    (!base.is_empty()).then(|| format!("{base}@{digest}"))
}

/// Newest undo info per service across kept pre-update transactions.
pub(crate) fn undo_snapshot(install_dir: &Path) -> Vec<UndoInfo> {
    let backups = install_dir.join("backups");
    let mut dirs: Vec<(u64, PathBuf)> = std::fs::read_dir(&backups)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter_map(|p| {
                    let name = p.file_name()?.to_string_lossy().into_owned();
                    let epoch: u64 = name
                        .strip_prefix("pre-update-")?
                        .split('-')
                        .next()?
                        .parse()
                        .ok()?;
                    (p.is_dir() && !p.is_symlink()).then_some((epoch, p))
                })
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    let mut by_service: BTreeMap<String, UndoInfo> = BTreeMap::new();
    for (epoch, dir) in dirs {
        let Ok(text) = std::fs::read_to_string(dir.join("TRANSACTION.txt")) else {
            continue;
        };
        for (service, image, previous, after) in parse_transaction(&text) {
            let digest = previous_digest(previous.as_deref());
            let snapshot_exists = dir.join(&service).is_dir();
            let (available, detail) = match (&digest, &image, snapshot_exists) {
                (Some(_), Some(_), true) => (
                    true,
                    format!(
                        "undo restores the pre-update config snapshot in {} \
                         and pins the previous image digest",
                        dir.display()
                    ),
                ),
                (None, _, _) => (
                    false,
                    "no previous registry digest was recorded (image was not \
                     pulled before, or only a local image id exists), so the \
                     previous image cannot be pinned"
                        .to_string(),
                ),
                (_, None, _) => (
                    false,
                    "no image reference was recorded for this service".to_string(),
                ),
                (_, _, false) => (
                    false,
                    format!("config snapshot {} is missing", dir.join(&service).display()),
                ),
            };
            by_service.insert(
                service.clone(),
                UndoInfo {
                    service,
                    snapshot_dir: dir.clone(),
                    epoch,
                    image,
                    previous,
                    after,
                    available,
                    detail,
                },
            );
        }
    }
    by_service.into_values().collect()
}

/// Undo one service's last update: stop it, copy the pre-update
/// config snapshot back over `config/<service>`, pin the previous
/// image digest via NYAMS_IMAGE_OVERRIDES, start it again. Every
/// step's failure is named with what already changed; nothing here
/// deletes media or other services' config.
pub(crate) fn undo_update(app: &App, service: &str) -> Result<String, String> {
    let info = undo_snapshot(&app.install_dir)
        .into_iter()
        .find(|u| u.service == service)
        .ok_or_else(|| {
            format!(
                "no pre-update snapshot records {service}; there is no \
                 update to undo (snapshots are kept for the last \
                 {KEEP_PRE_UPDATE} updates)"
            )
        })?;
    if !info.available {
        return Err(format!("cannot undo update of {service}: {}", info.detail));
    }
    let digest = previous_digest(info.previous.as_deref()).expect("available implies digest");
    let image = info.image.clone().expect("available implies image");
    let pinned = pinned_image(&image, &digest)
        .ok_or_else(|| format!("cannot pin recorded image {image:?} to {digest}"))?;

    // Stop first: copying a live database back under a running
    // container is how configs corrupt. Not-running is fine.
    let stop_note = match crate::stack::stop(app, &[service.to_string()]) {
        Ok(_) => format!("{service} stopped"),
        Err(e) => format!("{service} stop reported: {e} (continuing; it may already be stopped)"),
    };
    // Copy snapshot files back, regular files only, no symlinks.
    let src_root = info.snapshot_dir.join(service);
    let dst_root = app.install_dir.join("config").join(service);
    let mut copied = 0usize;
    let mut stack = vec![src_root.clone()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("cannot read snapshot {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot read snapshot entry: {e}"))?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "snapshot contains a symlink ({}); refusing to restore \
                     it — {copied} file(s) were already copied back",
                    path.display()
                ));
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let rel = path.strip_prefix(&src_root).expect("walk stays under root");
            let dest = dst_root.join(rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
            // Write through the existing file where present so its
            // mode/owner (container uid) survive; new files get 0600
            // (snapshot contents are config/secrets).
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let existed = dest.exists();
            std::fs::write(&dest, &bytes)
                .map_err(|e| format!("cannot restore {}: {e}", dest.display()))?;
            if !existed {
                let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600));
            }
            copied += 1;
        }
    }
    // Pin the previous digest (merge with existing overrides).
    let mut overrides: Vec<String> = app
        .cfg
        .image_overrides
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty() && !e.starts_with(&format!("{service}=")))
        .map(str::to_string)
        .collect();
    overrides.push(format!("{service}={pinned}"));
    let patch = serde_json::json!({ "NYAMS_IMAGE_OVERRIDES": overrides.join(",") });
    crate::configure::save_json(app, patch.to_string().as_bytes()).map_err(|e| {
        format!(
            "{stop_note}; {copied} config file(s) restored from {}, but \
             pinning {pinned} failed: {e}; {service} was NOT restarted — \
             set NYAMS_IMAGE_OVERRIDES={service}={pinned} and start it",
            info.snapshot_dir.display()
        )
    })?;
    let app = App::load()?;
    let output = crate::stack::start(&app, &[service.to_string()]).map_err(|e| {
        format!(
            "{stop_note}; {copied} config file(s) restored and image pinned \
             to {pinned}, but starting {service} failed: {e}; the pin and \
             restored config are in place — fix the start failure and \
             start {service} again"
        )
    })?;
    Ok(format!(
        "{output}\nUndo complete for {service}: {copied} config file(s) \
         restored from {}, image pinned to {pinned} via \
         NYAMS_IMAGE_OVERRIDES (remove that pin to float on latest again). \
         Media was not touched.",
        info.snapshot_dir.display()
    ))
}

/// One service's planned snapshot: config-only files to copy.
#[derive(Debug, Default)]
struct SnapshotPlan {
    service: String,
    files: Vec<(PathBuf, PathBuf, u64)>, // (relative, source, size)
    bytes: u64,
    skipped: Vec<String>,
}

/// Walk `config/<service>` applying the same config-only policy as
/// backup (no metadata/images/cache/logs/transcode): the undo data
/// is configuration, never a second media archive. Symlinks and
/// special files are skipped and recorded, never followed.
fn plan_service_snapshot(install_dir: &Path, service: &str) -> Result<SnapshotPlan, String> {
    let mut plan = SnapshotPlan { service: service.to_string(), ..Default::default() };
    if matches!(service, "flaresolverr" | "watchtower") {
        plan.skipped.push(format!("{service} is stateless/removed; nothing to snapshot"));
        return Ok(plan);
    }
    let root = install_dir.join("config").join(service);
    if !root.is_dir() {
        plan.skipped.push(format!("no config/{service} yet; nothing to snapshot"));
        return Ok(plan);
    }
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| format!("cannot read {} for pre-update snapshot: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("cannot read {} for pre-update snapshot: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path.strip_prefix(&root).unwrap().to_path_buf();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                plan.skipped.push(format!("symlink {}", rel.display()));
            } else if meta.is_dir() {
                // Same path-aware policy as backup creation: plugin
                // frontend/bundles and Silo DB data dirs must not bloat
                // the pre-update undo snapshot either.
                let rel_str = format!(
                    "config/{service}/{}",
                    rel.to_string_lossy().replace('\\', "/")
                );
                if nyams_config::backup_excluded_config_path(&rel_str, true) {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() {
                let rel_str = format!(
                    "config/{service}/{}",
                    rel.to_string_lossy().replace('\\', "/")
                );
                if nyams_config::backup_excluded_config_path(&rel_str, false) {
                    continue;
                }
                plan.bytes = plan.bytes.saturating_add(meta.len());
                plan.files.push((rel, path, meta.len()));
            } else {
                plan.skipped.push(format!("special file {}", rel.display()));
            }
        }
    }
    plan.files.sort();
    Ok(plan)
}

/// Transaction record kept with the undo snapshot: previous image
/// identity per service (rollback target), snapshot contents, and
/// appended state lines (STARTED/COMPLETE/FAILED + after-identities).
fn transaction_note(dir: &Path, line: &str) {
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("TRANSACTION.txt"))
    {
        let _ = writeln!(file, "{line}");
        let _ = file.sync_all();
    }
}

fn rollback_instructions(dir: &Path, snapshots: &[(String, Option<String>, Option<String>)]) -> String {
    let mut out = format!(
        "undo data kept at {} (config snapshots + TRANSACTION.txt). To roll back: \
         stop the service, copy its snapshot files back over config/<service> at \
         the same relative paths, pin the previous image below in a compose \
         override, then `nyams start <service>`:",
        dir.display()
    );
    for (service, image, previous) in snapshots {
        out.push_str(&format!(
            "\n  {service}: image {} previous {}",
            image.as_deref().unwrap_or("<unknown>"),
            previous.as_deref().unwrap_or("<none recorded; not pulled before>")
        ));
    }
    out
}

/// Copy planned snapshots into `backups/pre-update-<epoch>/` (0700/
/// 0600: configs contain secrets). Any failure removes the partial
/// transaction and errors — the caller refuses the update, because
/// an update without undo data is exactly what this prevents.
fn create_update_snapshot(
    install_dir: &Path,
    epoch: u64,
    plans: &[SnapshotPlan],
    identities: &[(String, Option<String>, Option<String>)],
) -> Result<PathBuf, String> {
    let backups = install_dir.join("backups");
    std::fs::create_dir_all(&backups)
        .map_err(|e| format!("cannot create {}: {e}", backups.display()))?;
    let _ = std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700));
    let mut dest = backups.join(format!("pre-update-{epoch}"));
    let mut suffix = 1;
    while dest.exists() {
        dest = backups.join(format!("pre-update-{epoch}-{suffix}"));
        suffix += 1;
    }
    let build = |dest: &Path| -> Result<(), String> {
        std::fs::create_dir(dest)
            .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
        let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o700));
        let mut record = format!(
            "nyams pre-update transaction\nstate=STARTED\nepoch={epoch}\n\
             snapshot=config-only per service (metadata/images/cache/logs excluded)\n"
        );
        for plan in plans {
            let (image, previous) = identities
                .iter()
                .find(|(svc, _, _)| svc == &plan.service)
                .map(|(_, image, previous)| (image.clone(), previous.clone()))
                .unwrap_or_default();
            record.push_str(&format!(
                "service={} image={} previous={} files={} bytes={}\n",
                plan.service,
                image.as_deref().unwrap_or("<unknown>"),
                previous.as_deref().unwrap_or("<none>"),
                plan.files.len(),
                plan.bytes
            ));
            for skipped in &plan.skipped {
                record.push_str(&format!("service={} skipped={skipped}\n", plan.service));
            }
            for (rel, source, _) in &plan.files {
                let to = dest.join(&plan.service).join(rel);
                if let Some(parent) = to.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                    let _ = std::fs::set_permissions(
                        parent,
                        std::fs::Permissions::from_mode(0o700),
                    );
                }
                std::fs::copy(source, &to).map_err(|e| {
                    format!("cannot snapshot {} to {}: {e}", source.display(), to.display())
                })?;
                let _ = std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600));
            }
        }
        record.push_str(&format!("{}\n", rollback_instructions(dest, identities)));
        let record_path = dest.join("TRANSACTION.txt");
        std::fs::write(&record_path, record)
            .map_err(|e| format!("cannot write {}: {e}", record_path.display()))?;
        let _ = std::fs::set_permissions(&record_path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    };
    match build(&dest) {
        Ok(()) => Ok(dest),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dest);
            Err(format!("{e} (partial pre-update snapshot {} removed)", dest.display()))
        }
    }
}

/// Keep the newest `KEEP_PRE_UPDATE` undo transactions; the
/// just-created one is never pruned. Only exact `pre-update-<epoch>`
/// dirs are touched.
fn prune_pre_update(install_dir: &Path, protect: &Path) -> Vec<PathBuf> {
    let backups = install_dir.join("backups");
    let epoch_of = |p: &Path| -> Option<u64> {
        let name = p.file_name()?.to_string_lossy();
        let rest = name.strip_prefix("pre-update-")?;
        let epoch = rest.split('-').next()?;
        if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        epoch.parse().ok()
    };
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&backups)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    epoch_of(p).is_some()
                        && std::fs::symlink_metadata(p)
                            .map(|m| m.is_dir() && !m.file_type().is_symlink())
                            .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    dirs.sort_by_key(|p| (epoch_of(p).unwrap_or(0), p.clone()));
    let mut pruned = Vec::new();
    while dirs.len() > KEEP_PRE_UPDATE {
        let old = dirs.remove(0);
        if old == protect {
            continue;
        }
        if std::fs::remove_dir_all(&old).is_ok() {
            pruned.push(old);
        } else {
            break;
        }
    }
    pruned
}

/// Empty = services with containers (fresh: whole project). Outcome
/// recorded as job either way; never touches watchtower.
pub fn update(app: &App, services: &[String]) -> Result<String, String> {
    let label = if services.is_empty() {
        "Update all services".to_owned()
    } else {
        format!("Update {}", services.join(", "))
    };
    match update_inner(app, services) {
        Ok(summary) => {
            jobs::record_in(&app.install_dir, &label, "succeeded", &summary);
            Ok(summary)
        }
        Err(e) => {
            jobs::record_in(&app.install_dir, &label, "failed", &e);
            Err(e)
        }
    }
}

fn update_inner(app: &App, services: &[String]) -> Result<String, String> {
    validate_service_names(services).map_err(|e| err_string(&e))?;
    if services.iter().any(|s| s == "watchtower") {
        return Err(
            "watchtower is not updated by nyams: it is removed in favour of \
             `nyams update` itself (no socket-holding container). Regenerate \
             the compose file and start the stack to drop the legacy container."
                .into(),
        );
    }

    let mut notes = disk_preflight(app)?;

    // Regenerate first: stale compose rides unapplied edits/legacy
    // Watchtower; rendered desired set filters targets.
    let rendered = crate::stack::regenerate(app)
        .map_err(|e| format!("could not regenerate compose before update: {e}"))?;
    for warning in &rendered.warnings {
        notes.push(format!("warning: {warning}"));
    }
    let desired = rendered.desired.services.clone();
    let unknown: Vec<&String> = services.iter().filter(|s| !desired.contains(s)).collect();
    if !unknown.is_empty() {
        return Err(format!(
            "service(s) {} are not in the desired compose configuration \
             (disabled, external, or unknown; desired: {}); nothing was pulled or restarted",
            unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            desired.join(", ")
        ));
    }

    // Snapshot decides targets/running (never start deliberately stopped
    // stack) and change reporting.
    let before = app
        .podman
        .list_containers()
        .map_err(|e| format!("could not list containers before update: {}", err_string(&e)))?;
    let before_map = by_service(&before);

    let explicit = !services.is_empty();
    let mut targets: Vec<String> = if explicit {
        services.to_vec()
    } else {
        // Only desired containers target; orphans must not poison pull.
        let (kept, excluded): (Vec<String>, Vec<String>) = before_map
            .keys()
            .cloned()
            .partition(|s| desired.contains(s));
        if !excluded.is_empty() {
            notes.push(format!(
                "warning: not updating container(s) outside the desired compose \
                 configuration (orphan/disabled/legacy): {}; run `nyams start` to clean up",
                excluded.join(", ")
            ));
        }
        kept
    };
    if targets.iter().any(|s| s == "gluetun") {
        for dep in gluetun_dependents(app, &before, &desired) {
            if !targets.contains(&dep) {
                notes.push(format!(
                    "{dep} shares gluetun's network namespace; recreating it too"
                ));
                targets.push(dep);
            }
        }
        targets.sort_by_key(|s| s != "gluetun");
    }

    // Hold/ignore rules: held services are skipped by update-all and
    // refused when named (explicit un-hold = delete the line).
    let holds = load_holds(&app.install_dir)?;
    for svc in holds.keys() {
        if !desired.contains(svc) {
            notes.push(format!(
                "warning: {HOLDS_FILE} holds {svc}, which is not a desired                  service (typo?); the rule has no effect"
            ));
        }
    }
    let whole_stack = targets.is_empty();
    let mut update_set: Vec<String> = if whole_stack {
        desired.clone()
    } else {
        targets.clone()
    };
    let held: Vec<String> = update_set
        .iter()
        .filter(|svc| is_held(&holds, svc))
        .cloned()
        .collect();
    if explicit && !held.is_empty() {
        return Err(format!(
            "service(s) {} are held in {}; refusing to update them.              Delete their line(s) in {} to un-hold, then retry.              Nothing was pulled or restarted.",
            held.join(", "),
            app.install_dir.join(HOLDS_FILE).display(),
            HOLDS_FILE
        ));
    }
    if !held.is_empty() {
        notes.push(format!(
            "held, not updated: {} (see {})",
            held.join(", "),
            HOLDS_FILE
        ));
        update_set.retain(|svc| !held.contains(svc));
    }
    if update_set.is_empty() {
        notes.push("nothing to update: every targeted service is held".into());
        return Ok(notes.join("\n"));
    }

    // Recreate running + explicit targets only (whole-stack: all).
    let mut recreate: Vec<String> = update_set
        .iter()
        .filter(|svc| {
            explicit
                || whole_stack
                || before_map
                    .get(svc.as_str())
                    .is_some_and(|c| c.state.is_running())
        })
        .cloned()
        .collect();
    let stayed_stopped: Vec<String> = update_set
        .iter()
        .filter(|svc| !recreate.contains(svc))
        .cloned()
        .collect();

    // Previous image identity per service, recorded before pull:
    // this is the rollback target, not an afterthought.
    let identities: Vec<(String, Option<String>, Option<String>)> = update_set
        .iter()
        .map(|svc| {
            let image = parse_service_image(&rendered.compose_yaml, svc);
            let previous = image
                .as_deref()
                .and_then(|image| image_identity(app, image));
            (svc.clone(), image, previous)
        })
        .collect();

    // Pre-update config snapshot per service. Refuse the whole
    // update if the snapshot is impossible (disk): updating without
    // undo data is the failure this transaction exists to prevent.
    let mut plans: Vec<SnapshotPlan> = Vec::new();
    for svc in &update_set {
        plans.push(plan_service_snapshot(&app.install_dir, svc).map_err(|e| {
            format!("pre-update snapshot impossible; update refused before pull: {e}")
        })?);
    }
    let snapshot_bytes: u64 = plans.iter().map(|p| p.bytes).sum();
    let required = snapshot_bytes
        .saturating_add(snapshot_bytes / 100)
        .saturating_add(64 * 1024 * 1024);
    match free_bytes(&app.install_dir) {
        Some(free) if free < required => {
            return Err(format!(
                "pre-update config snapshot needs ~{} free on {} but only {}                  is available; update refused before pull (no undo data, no                  update). Free space and retry; nothing was pulled or restarted.",
                gib(required),
                app.install_dir.display(),
                gib(free)
            ));
        }
        Some(_) => {}
        None => {
            return Err(format!(
                "could not measure free space on {} (df failed), so the                  pre-update config snapshot cannot be proven possible;                  update refused before pull. Nothing was pulled or restarted.",
                app.install_dir.display()
            ));
        }
    }

    // Stop running targets for a consistent snapshot, then restart
    // them before pull (pull-while-running behaviour unchanged).
    // Gluetun + its netns tenants are snapshotted live: stopping
    // gluetun would strand tenants in a dead namespace even if the
    // image turns out unchanged.
    let netns_live: Vec<String> = if update_set.iter().any(|s| s == "gluetun") {
        let mut live = vec!["gluetun".to_string()];
        live.extend(gluetun_dependents(app, &before, &desired));
        live
    } else {
        Vec::new()
    };
    let to_stop: Vec<String> = update_set
        .iter()
        .filter(|svc| {
            !netns_live.contains(svc)
                && before_map
                    .get(svc.as_str())
                    .is_some_and(|c| c.state.is_running())
        })
        .cloned()
        .collect();
    if !netns_live.is_empty() {
        notes.push(format!(
            "gluetun netns services snapshotted live (stopping them would              strand the namespace): {}",
            netns_live.join(", ")
        ));
    }
    let restart_stopped = |app: &App, stopped: &[String]| -> Result<(), String> {
        if stopped.is_empty() {
            return Ok(());
        }
        crate::stack::compose_up_recovering(app, stopped, &desired, false)
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    if !to_stop.is_empty() {
        let refs: Vec<&str> = to_stop.iter().map(String::as_str).collect();
        app.podman.stop(&refs).map_err(|e| {
            format!(
                "could not stop {} for the pre-update snapshot; update                  aborted before pull: {}",
                to_stop.join(", "),
                err_string(&e)
            )
        })?;
    }

    // Ferrofin floats :latest, migrations one-way: image downgrade
    // alone is not rollback. Its DB-subset backup runs inside the
    // same stopped window; failure aborts before pull.
    let ferrofin_in_update = update_set.iter().any(|s| s == "ferrofin");
    let mut ferrofin_image: Option<String> = None;
    let mut ferrofin_before_identity: Option<String> = None;
    let mut ferrofin_backup: Option<PathBuf> = None;
    let mut snapshot_result: Result<PathBuf, String> =
        create_update_snapshot(&app.install_dir, epoch_now(), &plans, &identities);
    if snapshot_result.is_ok() && ferrofin_in_update {
        notes.push(
            "warning: Ferrofin floats on :latest and its database migrations are \
             one-way; backing up the config/ferrofin database subset before \
             pulling/recreating it (downgrading the image later without \
             restoring that backup can fail or corrupt the database)"
                .into(),
        );
        ferrofin_image = parse_service_image(&rendered.compose_yaml, "ferrofin");
        if let Some(image) = &ferrofin_image {
            ferrofin_before_identity = image_identity(app, image);
            notes.push(format!(
                "ferrofin image before update: {image} ({})",
                ferrofin_before_identity
                    .as_deref()
                    .unwrap_or("not pulled yet, or digest/id unavailable")
            ));
        }
        match backup_ferrofin_db(&app.install_dir, epoch_now()) {
            Ok(Some(path)) => {
                notes.push(format!(
                    "ferrofin pre-upgrade database backup: {}",
                    path.display()
                ));
                ferrofin_backup = Some(path);
            }
            Ok(None) => notes.push(
                "ferrofin: no existing database in config/ferrofin yet; \
                 nothing to back up before this update"
                    .into(),
            ),
            Err(e) => {
                snapshot_result = Err(format!(
                    "ferrofin pre-upgrade database backup failed (mandatory \
                     with one-way migrations): {e}"
                ));
            }
        }
    }
    let transaction_dir = match snapshot_result {
        Ok(dir) => dir,
        Err(e) => {
            let mut msg = format!(
                "pre-update snapshot failed; update refused before pull: {e}"
            );
            match restart_stopped(app, &to_stop) {
                Ok(()) => {
                    if !to_stop.is_empty() {
                        msg.push_str("; stopped services have been started again");
                    }
                }
                Err(re) => msg.push_str(&format!(
                    "; WARNING restarting {} failed: {re}; run `nyams start`",
                    to_stop.join(", ")
                )),
            }
            return Err(msg);
        }
    };
    notes.push(format!(
        "pre-update config snapshot: {} ({} service(s), {} config-only); {}",
        transaction_dir.display(),
        plans.len(),
        gib(snapshot_bytes),
        rollback_instructions(&transaction_dir, &identities)
    ));
    if let Err(e) = restart_stopped(app, &to_stop) {
        transaction_note(&transaction_dir, &format!("state=FAILED restart-after-snapshot: {e}"));
        return Err(format!(
            "services stopped for the pre-update snapshot could not be \
             restarted ({e}); update aborted before pull. Undo data kept at \
             {}. Run `nyams start`.",
            transaction_dir.display()
        ));
    }
    let ferrofin_backup_suffix = ferrofin_backup
        .as_ref()
        .map(|p| format!("; ferrofin pre-upgrade database backup kept at {}", p.display()))
        .unwrap_or_default();
    let undo_suffix = format!(
        "; undo data kept at {}{ferrofin_backup_suffix}",
        transaction_dir.display()
    );

    let pull_refs: Vec<&str> = update_set.iter().map(String::as_str).collect();
    if let Err(e) = app.podman.pull(&pull_refs) {
        transaction_note(&transaction_dir, &format!("state=FAILED pull: {}", err_string(&e)));
        return Err(format!(
            "pull failed, nothing restarted: {}{undo_suffix}",
            err_string(&e)
        ));
    }

    // Ignore-version: a pulled digest the user (or a previous failed
    // update) marked ignored is never recreated onto; the running
    // container stays on its previous image. Explicitly naming the
    // service overrides the ignore (deliberate retry).
    let mut after_identities: Vec<(String, Option<String>)> = Vec::new();
    for (svc, image, previous) in &identities {
        let after = image.as_deref().and_then(|image| image_identity(app, image));
        if !explicit {
            if let Some(after_id) = after.as_deref().and_then(normalize_identity) {
                let previous_id = previous.as_deref().and_then(normalize_identity);
                if previous_id.as_deref() != Some(after_id.as_str())
                    && ignored_identities(&holds, svc).contains(&after_id)
                {
                    notes.push(format!(
                        "{svc}: pulled version {after_id} is ignored in {HOLDS_FILE}; \
                         left running on its previous image (delete the line to accept it)"
                    ));
                    recreate.retain(|s| s != svc);
                }
            }
        }
        after_identities.push((svc.clone(), after));
    }

    if !recreate.is_empty() {
        // Recovering ladder: half-recreated state recovered/verified.
        let (_output, recovery_notes) =
            crate::stack::compose_up_recovering(app, &recreate, &desired, false)
                .map_err(|e| {
                    transaction_note(&transaction_dir, &format!("state=FAILED recreate: {e}"));
                    format!("images pulled, but recreate failed: {e}{undo_suffix}")
                })?;
        notes.extend(recovery_notes);
    }

    let after = app.podman.list_containers().map_err(|e| {
        format!("updated, but could not verify containers after: {}", err_string(&e))
    })?;
    let after_map = by_service(&after);
    let mut changed = Vec::new();
    let mut unchanged = Vec::new();
    for svc in &recreate {
        match (before_map.get(svc), after_map.get(svc)) {
            (Some(old), Some(new)) if old.id != new.id => changed.push(svc.clone()),
            (None, Some(_)) => changed.push(svc.clone()),
            _ => unchanged.push(svc.clone()),
        }
    }

    let health = if recreate.is_empty() {
        Vec::new()
    } else {
        match health_gate(app, &recreate) {
            Ok(lines) => lines,
            Err(e) => {
                // Hold the bad version(s): next update-all must not
                // retry the digest that just failed the gate.
                let mut hold_notes = Vec::new();
                for svc in &changed {
                    if let Some((_, Some(after_id))) =
                        after_identities.iter().find(|(s, _)| s == svc)
                    {
                        match append_ignore_hold(&app.install_dir, svc, after_id) {
                            Ok(()) => hold_notes.push(format!(
                                "{svc} version {after_id} auto-held in {HOLDS_FILE} \
                                 (delete the line, or name {svc} explicitly, to retry)"
                            )),
                            Err(he) => hold_notes.push(format!(
                                "WARNING could not auto-hold {svc} {after_id}: {he}"
                            )),
                        }
                    }
                }
                transaction_note(&transaction_dir, &format!("state=FAILED health-gate: {e}"));
                return Err(format!(
                    "{e}{undo_suffix}; {}{}",
                    rollback_instructions(&transaction_dir, &identities),
                    if hold_notes.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", hold_notes.join("; "))
                    }
                ));
            }
        }
    };
    for (svc, after_id) in &after_identities {
        transaction_note(
            &transaction_dir,
            &format!("service={svc} after={}", after_id.as_deref().unwrap_or("<unknown>")),
        );
    }
    transaction_note(&transaction_dir, "state=COMPLETE");
    for pruned in prune_pre_update(&app.install_dir, &transaction_dir) {
        notes.push(format!("pruned old pre-update snapshot: {}", pruned.display()));
    }

    let mut lines = notes;
    if whole_stack {
        lines.push("pulled and started the whole stack (no containers existed)".into());
    } else {
        lines.push(format!(
            "pulled {} service(s): {}",
            update_set.len(),
            update_set.join(", ")
        ));
    }
    if !changed.is_empty() {
        lines.push(format!("recreated on new image: {}", changed.join(", ")));
    }
    if !unchanged.is_empty() {
        lines.push(format!(
            "already up to date, left running: {}",
            unchanged.join(", ")
        ));
    }
    if !stayed_stopped.is_empty() {
        lines.push(format!(
            "pulled but left stopped (was not running): {}",
            stayed_stopped.join(", ")
        ));
    }
    if ferrofin_in_update {
        if let Some(image) = &ferrofin_image {
            let after_identity = image_identity(app, image);
            let verdict = match (&ferrofin_before_identity, &after_identity) {
                (Some(before), Some(after)) if before != after => " — changed",
                (Some(before), Some(after)) if before == after => " — unchanged",
                _ => "",
            };
            lines.push(format!(
                "ferrofin image after update: {image} ({}){verdict}",
                after_identity
                    .as_deref()
                    .unwrap_or("digest/id unavailable")
            ));
        }
    }
    lines.extend(health);
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_identity_digest_id_and_missing() {
        assert_eq!(
            parse_image_identity("sha256:aaa|sha256:bbb\n").as_deref(),
            Some("digest sha256:aaa")
        );
        assert_eq!(
            parse_image_identity("|sha256:bbb\n").as_deref(),
            Some("image id sha256:bbb")
        );
        assert_eq!(
            parse_image_identity("<no value>|sha256:bbb").as_deref(),
            Some("image id sha256:bbb")
        );
        assert_eq!(parse_image_identity("|\n"), None);
        assert_eq!(parse_image_identity(""), None);
    }

    #[test]
    fn parse_service_image_from_rendered_compose() {
        let yaml = "services:\n  ferrofin:\n    image: ghcr.io/mangoleaf/ferrofin:latest\n    ports:\n      - \"0.0.0.0:8096:8096\"\n  sonarr:\n    image: lscr.io/linuxserver/sonarr:latest\n";
        assert_eq!(
            parse_service_image(yaml, "ferrofin").as_deref(),
            Some("ghcr.io/mangoleaf/ferrofin:latest")
        );
        assert_eq!(
            parse_service_image(yaml, "sonarr").as_deref(),
            Some("lscr.io/linuxserver/sonarr:latest")
        );
        assert_eq!(parse_service_image(yaml, "jellyfin"), None);
        let yaml = "services:\n  ferrofin:\n    image: ghcr.io/mangoleaf/ferrofin:v1.6.0\n";
        assert_eq!(
            parse_service_image(yaml, "ferrofin").as_deref(),
            Some("ghcr.io/mangoleaf/ferrofin:v1.6.0")
        );
    }

    fn tmp_install(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nyams-update-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ferrofin_db_backup_copies_subset_only() {
        let install = tmp_install("backup-subset");
        let ff = install.join("config/ferrofin");
        for (rel, body) in [
            ("ferrofin.db", "main-db"),
            ("ferrofin.db-wal", "wal"),
            ("data/jellyfin.db", "adopted-db"),
            ("data/jellyfin.db-shm", "shm"),
            ("data/device.txt", "device"),
            ("data/library.db", "split-db"),
            ("cache/thumb.db", "cache-db"),
            ("metadata/poster.db", "metadata-db"),
            ("config/system.xml", "<xml/>"),
            ("notes.txt", "notes"),
        ] {
            let path = ff.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
        }
        let dest = backup_ferrofin_db(&install, 1_700_000_000)
            .unwrap()
            .expect("backup created");
        assert_eq!(
            dest,
            install.join("backups/ferrofin-pre-update-1700000000")
        );
        for rel in [
            "ferrofin.db",
            "ferrofin.db-wal",
            "data/jellyfin.db",
            "data/jellyfin.db-shm",
            "data/device.txt",
            "data/library.db",
            "PRE-UPDATE-BACKUP.txt",
        ] {
            assert!(dest.join(rel).is_file(), "missing {rel} in {dest:?}");
        }
        assert_eq!(std::fs::read_to_string(dest.join("data/jellyfin.db")).unwrap(), "adopted-db");
        for rel in ["cache/thumb.db", "metadata/poster.db", "config/system.xml", "notes.txt"] {
            assert!(!dest.join(rel).exists(), "{rel} must not be in the DB subset");
        }
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dest.join("ferrofin.db")), 0o600);
        assert_eq!(mode(&dest), 0o700);
        let manifest = std::fs::read_to_string(dest.join("PRE-UPDATE-BACKUP.txt")).unwrap();
        assert!(manifest.contains("one-way"), "{manifest}");
        assert!(manifest.contains("data/jellyfin.db"), "{manifest}");
        let dest2 = backup_ferrofin_db(&install, 1_700_000_000).unwrap().unwrap();
        assert_ne!(dest, dest2);
        assert!(dest.join("ferrofin.db").is_file() && dest2.join("ferrofin.db").is_file());
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn ferrofin_db_backup_none_when_no_database() {
        let install = tmp_install("backup-none");
        assert_eq!(backup_ferrofin_db(&install, 1).unwrap(), None);
        std::fs::create_dir_all(install.join("config/ferrofin/cache")).unwrap();
        std::fs::write(install.join("config/ferrofin/cache/x.db"), "cache").unwrap();
        assert_eq!(backup_ferrofin_db(&install, 1).unwrap(), None);
        assert!(!install.join("backups").exists(), "no empty backup dir");
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn ferrofin_db_backup_refuses_symlinked_database() {
        let install = tmp_install("backup-symlink");
        let ff = install.join("config/ferrofin");
        std::fs::create_dir_all(&ff).unwrap();
        std::fs::write(install.join("outside.db"), "outside").unwrap();
        std::os::unix::fs::symlink(install.join("outside.db"), ff.join("ferrofin.db")).unwrap();
        let err = backup_ferrofin_db(&install, 1).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(
            !install.join("backups/ferrofin-pre-update-1").exists(),
            "refused backup must not leave a trusted-looking directory"
        );
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn df_parse() {
        let text = "Filesystem     1024-blocks    Used Available Capacity Mounted on\n\
                    /dev/sda1        100000000 89000000  11000000      89% /\n";
        assert_eq!(parse_df_free_bytes(text), Some(11_000_000 * 1024));
        assert_eq!(parse_df_free_bytes("garbage"), None);
        assert_eq!(parse_df_free_bytes(""), None);
    }

    #[test]
    fn holds_parse_hold_ignore_and_refuse_malformed() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let holds = parse_holds(&format!(
            "# comment\nsonarr\nradarr *\njellyfin {digest}\nferrofin digest:{digest} # bad build\n\n"
        ))
        .unwrap();
        assert!(is_held(&holds, "sonarr"));
        assert!(is_held(&holds, "radarr"));
        assert!(!is_held(&holds, "jellyfin"));
        assert_eq!(ignored_identities(&holds, "jellyfin"), vec![format!("digest:{digest}")]);
        assert_eq!(ignored_identities(&holds, "ferrofin"), vec![format!("digest:{digest}")]);
        // Identity forms normalize to one comparable string.
        assert_eq!(
            normalize_identity(&format!("digest {digest}")).unwrap(),
            format!("digest:{digest}")
        );
        assert_eq!(
            normalize_identity(&format!("image id {digest}")).unwrap(),
            format!("id:{digest}")
        );
        assert_eq!(normalize_identity("latest"), None);
        assert_eq!(normalize_identity("sha256:short"), None);
        // Malformed lines refuse: a typo must not silently un-hold.
        for bad in ["sonarr latest\n", "sonarr * extra\n", "bad service!\n", "sonarr sha256:xyz\n"] {
            assert!(parse_holds(bad).is_err(), "{bad:?}");
        }
        assert!(parse_holds("").unwrap().is_empty());
    }

    #[test]
    fn append_ignore_hold_is_idempotent() {
        let install = tmp_install("holds-append");
        let digest = format!("digest sha256:{}", "b".repeat(64));
        append_ignore_hold(&install, "sonarr", &digest).unwrap();
        append_ignore_hold(&install, "sonarr", &digest).unwrap();
        let holds = load_holds(&install).unwrap();
        assert_eq!(ignored_identities(&holds, "sonarr").len(), 1);
        let text = std::fs::read_to_string(install.join(HOLDS_FILE)).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn pre_update_snapshot_config_only_with_rollback_record() {
        let install = tmp_install("snapshot");
        for (rel, body) in [
            ("config/sonarr/config.xml", "<c/>"),
            ("config/sonarr/sonarr.db", "db"),
            ("config/sonarr/metadata/poster.jpg", "jpg"),
            ("config/sonarr/logs/app.log", "log"),
            ("config/sonarr/cache/x", "cache"),
            ("config/jellyfin/library.db", "db"),
            ("config/jellyfin/images/p.png", "png"),
        ] {
            let path = install.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
        }
        std::os::unix::fs::symlink(
            install.join("config/sonarr/config.xml"),
            install.join("config/sonarr/link.xml"),
        )
        .unwrap();
        let plans = vec![
            plan_service_snapshot(&install, "sonarr").unwrap(),
            plan_service_snapshot(&install, "jellyfin").unwrap(),
            plan_service_snapshot(&install, "flaresolverr").unwrap(),
        ];
        assert_eq!(plans[0].files.len(), 2, "{:?}", plans[0].files);
        assert!(plans[0].skipped.iter().any(|s| s.contains("link.xml")));
        let previous = format!("digest sha256:{}", "c".repeat(64));
        let identities = vec![
            ("sonarr".to_string(), Some("img/sonarr:latest".into()), Some(previous.clone())),
            ("jellyfin".to_string(), Some("img/jellyfin:latest".into()), None),
            ("flaresolverr".to_string(), None, None),
        ];
        let dir = create_update_snapshot(&install, 1_700_000_200, &plans, &identities).unwrap();
        assert!(dir.join("sonarr/config.xml").is_file());
        assert!(dir.join("sonarr/sonarr.db").is_file());
        assert!(!dir.join("sonarr/metadata").exists());
        assert!(!dir.join("jellyfin/images").exists());
        let record = std::fs::read_to_string(dir.join("TRANSACTION.txt")).unwrap();
        assert!(record.contains("state=STARTED"), "{record}");
        assert!(record.contains(&previous), "previous digest recorded: {record}");
        assert!(record.contains("roll back"), "{record}");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("sonarr/sonarr.db")), 0o600);
        transaction_note(&dir, "state=COMPLETE");
        assert!(std::fs::read_to_string(dir.join("TRANSACTION.txt"))
            .unwrap()
            .contains("state=COMPLETE"));
        // Keep-3 pruning never removes the protected newest.
        for epoch in [1u64, 2, 3] {
            std::fs::create_dir_all(
                install.join(format!("backups/pre-update-{epoch}")),
            )
            .unwrap();
        }
        let pruned = prune_pre_update(&install, &dir);
        assert_eq!(pruned.len(), 1, "{pruned:?}");
        assert!(dir.is_dir());
        assert!(!install.join("backups/pre-update-1").exists());
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn set_hold_preserves_ignore_rules_and_comments() {
        let install = tmp_install("set-hold");
        let digest = format!("sha256:{}", "a".repeat(64));
        std::fs::write(
            install.join(HOLDS_FILE),
            format!("# keep me\nsonarr digest:{digest} # auto-held\nradarr\n"),
        )
        .unwrap();
        set_hold(&install, "sonarr", true).unwrap();
        let snap = holds_snapshot(&install).unwrap();
        assert!(snap["sonarr"].0);
        assert_eq!(snap["sonarr"].1, vec![format!("digest:{digest}")]);
        assert!(snap["radarr"].0);
        set_hold(&install, "sonarr", false).unwrap();
        let snap = holds_snapshot(&install).unwrap();
        assert!(!snap["sonarr"].0, "hold released");
        assert_eq!(snap["sonarr"].1.len(), 1, "ignore rule kept");
        let text = std::fs::read_to_string(install.join(HOLDS_FILE)).unwrap();
        assert!(text.contains("# keep me"), "{text}");
        assert!(set_hold(&install, "../evil", true).is_err());
        let _ = std::fs::remove_dir_all(&install);
    }

    #[test]
    fn undo_snapshot_availability_and_pinned_image() {
        let install = tmp_install("undo-snap");
        let dir = install.join("backups/pre-update-1700000000");
        std::fs::create_dir_all(dir.join("sonarr")).unwrap();
        let digest = "b".repeat(64);
        // Identities in the two-token form update writes.
        std::fs::write(
            dir.join("TRANSACTION.txt"),
            format!(
                "service=sonarr image=lscr.io/linuxserver/sonarr:latest \
                 previous=digest sha256:{digest} files=1 bytes=1\n\
                 service=radarr image=lscr.io/linuxserver/radarr:latest \
                 previous=<none> files=0 bytes=0\n"
            ),
        )
        .unwrap();
        let undo = undo_snapshot(&install);
        let sonarr = undo.iter().find(|u| u.service == "sonarr").unwrap();
        assert!(sonarr.available, "{}", sonarr.detail);
        assert_eq!(
            pinned_image(sonarr.image.as_deref().unwrap(), &previous_digest(sonarr.previous.as_deref()).unwrap())
                .unwrap(),
            format!("lscr.io/linuxserver/sonarr@sha256:{digest}")
        );
        let radarr = undo.iter().find(|u| u.service == "radarr").unwrap();
        assert!(!radarr.available, "no previous digest = no undo offer");
        assert_eq!(
            pinned_image("localhost:5000/x/y:1.2", "sha256:abc").unwrap(),
            "localhost:5000/x/y@sha256:abc"
        );
        let _ = std::fs::remove_dir_all(&install);
    }
}
