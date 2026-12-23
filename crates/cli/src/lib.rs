//! NYAMS CLI layer: std-only, zero dependencies.
//!
//! Parity with Python/Typer `main.py` (16 commands + bare invocation),
//! with dumb bugs fixed: uniform cancel exit 0, `--yes`, `logs --tail/
//! --no-follow`, unknown-service did-you-mean, documented backup
//! precedence, password-only dashboard (server side), no rc-mutating
//! completion magic. New: `autostart`, `completions <shell>`,
//! hidden `__complete-services` for dynamic service completion.
//! Watchtower is removed, not opt-in (see help text): `update`
//! replaces it, and the legacy name stays validatable so dispatch
//! can migrate/remove/reject it instead of calling it unknown.

use std::fmt;
use std::path::PathBuf;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_DASHBOARD_PORT: u16 = 8765;

/// Process exit codes. Uniform across commands.
pub mod exit {
    pub const OK: i32 = 0;
    pub const FAILURE: i32 = 1; // runtime failure (doctor FAIL, sync not external, ...)
    pub const USAGE: i32 = 2; // unknown command/flag, bad value, unknown service
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Bare `nyams`: start stack if compose exists, then dashboard.
    Bare,
    Install,
    Dashboard { port: Option<u16>, open_browser: bool },
    SyncProwlarr,
    Start { services: Vec<String> },
    Stop { services: Vec<String> },
    Restart { services: Vec<String> },
    Remove { yes: bool },
    Destroy { yes: bool, media: bool },
    Status { services: Vec<String> },
    Recycle { services: Vec<String> },
    CheckVpn,
    Backup { destination: Option<PathBuf>, media: bool, list: bool, verify: Option<PathBuf> },
    Restore { file: PathBuf, yes: bool },
    Update { services: Vec<String> },
    Logs { service: String, follow: bool, tail: Option<u32> },
    Doctor { json: bool, fix: bool },
    Autostart { action: AutostartAction },
    Completions { shell: Shell },
    /// Hidden helper for shell completion: print service names.
    CompleteServices,
    Version,
    Help { topic: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartAction { Enable, Disable, Status }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell { Fish, Bash, Zsh }

impl Shell {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "fish" => Some(Self::Fish),
            "bash" => Some(Self::Bash),
            "zsh" => Some(Self::Zsh),
            _ => None,
        }
    }
}

/// Backup mode after applying documented precedence verify > list > create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupMode { Verify, List, Create }

impl Command {
    pub fn backup_mode(&self) -> Option<BackupMode> {
        match self {
            Command::Backup { verify: Some(_), .. } => Some(BackupMode::Verify),
            Command::Backup { list: true, .. } => Some(BackupMode::List),
            Command::Backup { .. } => Some(BackupMode::Create),
            _ => None,
        }
    }
    /// Services named by this command, if any (for validation).
    pub fn services(&self) -> &[String] {
        match self {
            Command::Start { services }
            | Command::Stop { services }
            | Command::Restart { services }
            | Command::Status { services }
            | Command::Recycle { services }
            | Command::Update { services } => services,
            _ => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error: {}\nTry 'nyams --help' for usage.", self.0)
    }
}
impl std::error::Error for UsageError {}

fn err<T>(msg: impl Into<String>) -> Result<T, UsageError> {
    Err(UsageError(msg.into()))
}

pub const COMMAND_NAMES: &[&str] = &[
    "install", "dashboard", "sync-prowlarr", "start", "stop", "restart",
    "remove", "destroy", "status", "recycle", "check-vpn", "backup",
    "restore", "update", "logs", "doctor", "autostart", "completions",
];

const SERVICE_COMMANDS: &[&str] = &["start", "stop", "restart", "status", "recycle", "update"];

/// Parse argv (without program name).
pub fn parse<I, S>(args: I) -> Result<Command, UsageError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    parse_slice(&args)
}

pub fn parse_slice(args: &[String]) -> Result<Command, UsageError> {
    let Some(first) = args.first() else { return Ok(Command::Bare) };
    match first.as_str() {
        "-v" | "--version" => {
            // Python bug: `-v start` silently ignored `start`. Reject extras.
            if args.len() > 1 {
                return err(format!("unexpected argument '{}' after {}", args[1], first));
            }
            Ok(Command::Version)
        }
        "-h" | "--help" => {
            if args.len() > 1 {
                return err(format!("unexpected argument '{}' after {}", args[1], first));
            }
            Ok(Command::Help { topic: None })
        }
        "help" => match args.get(1) {
            None => Ok(Command::Help { topic: None }),
            Some(t) if COMMAND_NAMES.contains(&t.as_str()) => {
                if args.len() > 2 {
                    return err(format!("unexpected argument '{}' after help {}", args[2], t));
                }
                Ok(Command::Help { topic: Some(t.clone()) })
            }
            Some(t) => err(unknown_command_msg(t)),
        },
        "__complete-services" => {
            if args.len() > 1 {
                return err(format!("unexpected argument '{}' after __complete-services", args[1]));
            }
            Ok(Command::CompleteServices)
        }
        _ if first.starts_with('-') => err(format!("unknown option '{}'", first)),
        name => parse_command(name, &args[1..]),
    }
}

fn unknown_command_msg(name: &str) -> String {
    match suggest(name, COMMAND_NAMES) {
        Some(s) => format!("unknown command '{}' — did you mean '{}'?", name, s),
        None => format!("unknown command '{}'", name),
    }
}

/// Levenshtein suggestion, distance <= 2 (or prefix).
pub fn suggest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let mut best: Option<(usize, &str)> = None;
    for &c in candidates {
        let d = levenshtein(input, c);
        if d <= 2 && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, c));
        }
    }
    best.map(|(_, c)| c)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push(std::cmp::min(
                std::cmp::min(prev[j + 1] + 1, cur[j] + 1),
                prev[j] + usize::from(ca != cb),
            ));
        }
        prev = cur;
    }
    prev[b.len()]
}

struct Cursor<'a> {
    args: &'a [String],
    i: usize,
    cmd: &'a str,
}
impl<'a> Cursor<'a> {
    fn next(&mut self) -> Option<&'a str> {
        let v = self.args.get(self.i).map(|s| s.as_str());
        if v.is_some() { self.i += 1; }
        v
    }
    fn value(&mut self, flag: &str) -> Result<&'a str, UsageError> {
        // supports --flag value and --flag=value (handled by caller split)
        self.next().ok_or_else(|| UsageError(format!("{} requires a value", flag)))
    }
    fn no_more(&self) -> Result<(), UsageError> {
        match self.args.get(self.i) {
            Some(extra) => err(format!("unexpected argument '{}' for '{}'", extra, self.cmd)),
            None => Ok(()),
        }
    }
}

/// Split `--flag=value` into (`--flag`, Some(value)); else (arg, None).
fn split_eq(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((k, v)) if k.starts_with("--") => (k, Some(v)),
        _ => (arg, None),
    }
}

/// Boolean flags take no value: `--media=x` is a usage error, never
/// silently accepted (and `--yes=true` behaves the same way).
fn reject_eq(flag: &str, inline: Option<&str>) -> Result<(), UsageError> {
    match inline {
        Some(v) => err(format!("option '{flag}' takes no value (got '={v}')")),
        None => Ok(()),
    }
}

pub const MAX_LOG_TAIL: u32 = 10_000;

fn parse_tail(s: &str) -> Result<u32, UsageError> {
    match s.parse::<u32>() {
        Ok(n) if (1..=MAX_LOG_TAIL).contains(&n) => Ok(n),
        _ => err(format!("invalid --tail '{s}': must be 1-{MAX_LOG_TAIL}")),
    }
}

fn parse_port(s: &str) -> Result<u16, UsageError> {
    match s.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
        _ => err(format!("invalid port '{}': must be 1-65535", s)),
    }
}

fn is_help(s: &str) -> bool { s == "-h" || s == "--help" }

fn parse_command(name: &str, rest: &[String]) -> Result<Command, UsageError> {
    if COMMAND_NAMES.contains(&name) {
        // `-h`/`--help` as the first argument is help, and extras
        // after it are a usage error (never silently ignored).
        if rest.first().is_some_and(|a| is_help(a)) {
            if rest.len() > 1 {
                return err(format!(
                    "unexpected argument '{}' after {name} {}",
                    rest[1], rest[0]
                ));
            }
            return Ok(Command::Help { topic: Some(name.to_owned()) });
        }
        // Help as the last argument is also help (`nyams dashboard
        // --port 8765 --help`, `nyams logs sonarr --help` used to be
        // "unknown option '--help'"). After a `--` separator it is a
        // positional (a service/file literally named `--help`), not
        // a flag, so it does not count there.
        if rest.len() > 1
            && rest.last().is_some_and(|a| is_help(a))
            && !rest[..rest.len() - 1].iter().any(|a| a == "--")
        {
            return Ok(Command::Help { topic: Some(name.to_owned()) });
        }
    }
    let mut c = Cursor { args: rest, i: 0, cmd: name };
    let cmd = match name {
        "install" => { c.no_more()?; Command::Install }
        "sync-prowlarr" => { c.no_more()?; Command::SyncProwlarr }
        "check-vpn" => { c.no_more()?; Command::CheckVpn }
        "dashboard" => {
            let (mut port, mut open) = (None, true);
            while let Some(a) = c.next() {
                let (flag, inline) = split_eq(a);
                match flag {
                    "--port" => {
                        if port.is_some() {
                            return err("duplicate option '--port' for 'dashboard'");
                        }
                        let v = match inline { Some(v) => v, None => c.value("--port")? };
                        port = Some(parse_port(v)?);
                    }
                    "--open-browser" => { reject_eq(flag, inline)?; open = true; }
                    "--no-browser" => { reject_eq(flag, inline)?; open = false; }
                    other => return err(format!("unknown option '{}' for 'dashboard'", other)),
                }
            }
            Command::Dashboard { port, open_browser: open }
        }
        _ if SERVICE_COMMANDS.contains(&name) => {
            let mut services = Vec::new();
            let mut positional_only = false;
            while let Some(a) = c.next() {
                if !positional_only && a == "--" {
                    positional_only = true;
                    continue;
                }
                if !positional_only && a.starts_with('-') {
                    return err(format!("unknown option '{}' for '{}'", a, name));
                }
                if a.is_empty() {
                    return err(format!("empty service name for '{}'", name));
                }
                // Naming a service twice acts on it once; passing the
                // duplicate to podman-compose only earns an error.
                if !services.iter().any(|s| s == a) {
                    services.push(a.to_owned());
                }
            }
            match name {
                "start" => Command::Start { services },
                "stop" => Command::Stop { services },
                "restart" => Command::Restart { services },
                "status" => Command::Status { services },
                "recycle" => Command::Recycle { services },
                _ => Command::Update { services },
            }
        }
        "remove" | "destroy" => {
            let (mut yes, mut media) = (false, false);
            while let Some(a) = c.next() {
                let (flag, inline) = split_eq(a);
                match flag {
                    "--yes" => { reject_eq(flag, inline)?; yes = true; }
                    "-y" => yes = true,
                    "--media" if name == "destroy" => { reject_eq(flag, inline)?; media = true; }
                    other => return err(format!("unknown option '{}' for '{}'", other, name)),
                }
            }
            if name == "remove" { Command::Remove { yes } } else { Command::Destroy { yes, media } }
        }
        "backup" => {
            let (mut dest, mut media, mut list, mut verify) = (None, false, false, None);
            let mut positional_only = false;
            while let Some(a) = c.next() {
                if !positional_only && a == "--" {
                    positional_only = true;
                    continue;
                }
                if positional_only {
                    if dest.is_some() {
                        return err(format!("unexpected argument '{}' for 'backup'", a));
                    }
                    dest = Some(PathBuf::from(a));
                    continue;
                }
                let (flag, inline) = split_eq(a);
                match flag {
                    "--media" => { reject_eq(flag, inline)?; media = true; }
                    "--list" => { reject_eq(flag, inline)?; list = true; }
                    "--verify" => {
                        if verify.is_some() {
                            return err("duplicate option '--verify' for 'backup'");
                        }
                        let v = match inline { Some(v) => v, None => c.value("--verify")? };
                        if v.is_empty() {
                            return err("option '--verify' requires a non-empty file");
                        }
                        verify = Some(PathBuf::from(v));
                    }
                    other if other.starts_with('-') => {
                        return err(format!("unknown option '{}' for 'backup'", other))
                    }
                    positional => {
                        if dest.is_some() {
                            return err(format!("unexpected argument '{}' for 'backup'", positional));
                        }
                        dest = Some(PathBuf::from(positional));
                    }
                }
            }
            if dest.as_ref().is_some_and(|d| d.as_os_str().is_empty()) {
                return err("backup destination must not be empty");
            }
            Command::Backup { destination: dest, media, list, verify }
        }
        "restore" => {
            let (mut file, mut yes) = (None, false);
            let mut positional_only = false;
            while let Some(a) = c.next() {
                if !positional_only && a == "--" {
                    positional_only = true;
                    continue;
                }
                if positional_only {
                    if file.is_some() {
                        return err(format!("unexpected argument '{}' for 'restore'", a));
                    }
                    file = Some(PathBuf::from(a));
                    continue;
                }
                let (flag, inline) = split_eq(a);
                match flag {
                    "--yes" => { reject_eq(flag, inline)?; yes = true; }
                    "-y" => yes = true,
                    other if other.starts_with('-') => {
                        return err(format!("unknown option '{}' for 'restore'", other))
                    }
                    positional => {
                        if file.is_some() {
                            return err(format!("unexpected argument '{}' for 'restore'", positional));
                        }
                        file = Some(PathBuf::from(positional));
                    }
                }
            }
            match file {
                Some(file) if file.as_os_str().is_empty() => {
                    return err("restore requires a non-empty backup file: nyams restore <file>")
                }
                Some(file) => Command::Restore { file, yes },
                None => return err("restore requires a backup file: nyams restore <file>"),
            }
        }
        "logs" => {
            let (mut service, mut follow, mut tail) = (None, true, None);
            let mut positional_only = false;
            while let Some(a) = c.next() {
                if !positional_only && a == "--" {
                    positional_only = true;
                    continue;
                }
                if positional_only {
                    if service.is_some() {
                        return err(format!("unexpected argument '{}' for 'logs'", a));
                    }
                    service = Some(a.to_owned());
                    continue;
                }
                let (flag, inline) = split_eq(a);
                match flag {
                    "--follow" => { reject_eq(flag, inline)?; follow = true; }
                    "-f" => follow = true,
                    "--no-follow" => { reject_eq(flag, inline)?; follow = false; }
                    "--tail" => {
                        if tail.is_some() {
                            return err("duplicate option '--tail' for 'logs'");
                        }
                        let v = match inline { Some(v) => v, None => c.value("--tail")? };
                        tail = Some(parse_tail(v)?);
                    }
                    other if other.starts_with('-') => {
                        return err(format!("unknown option '{}' for 'logs'", other))
                    }
                    positional => {
                        if service.is_some() {
                            return err(format!("unexpected argument '{}' for 'logs'", positional));
                        }
                        service = Some(positional.to_owned());
                    }
                }
            }
            match service {
                Some(service) if service.is_empty() => {
                    return err("logs requires a non-empty service: nyams logs <service>")
                }
                Some(service) => Command::Logs { service, follow, tail },
                None => return err("logs requires a service: nyams logs <service>"),
            }
        }
        "doctor" => {
            let (mut json, mut fix) = (false, false);
            while let Some(a) = c.next() {
                let (flag, inline) = split_eq(a);
                match flag {
                    "--json" => { reject_eq(flag, inline)?; json = true; }
                    "--fix" => { reject_eq(flag, inline)?; fix = true; }
                    other => return err(format!("unknown option '{}' for 'doctor'", other)),
                }
            }
            Command::Doctor { json, fix }
        }
        "autostart" => {
            let action = match c.next() {
                Some("enable") => AutostartAction::Enable,
                Some("disable") => AutostartAction::Disable,
                Some("status") | None => AutostartAction::Status,
                Some(other) => {
                    return err(format!(
                        "unknown autostart action '{}' (enable|disable|status)", other))
                }
            };
            c.no_more()?;
            Command::Autostart { action }
        }
        "completions" => {
            let shell = match c.next() {
                Some(s) => Shell::parse(s).ok_or_else(|| {
                    UsageError(format!("unknown shell '{}' (fish|bash|zsh)", s))
                })?,
                None => return err("completions requires a shell: nyams completions fish"),
            };
            c.no_more()?;
            Command::Completions { shell }
        }
        other => return err(unknown_command_msg(other)),
    };
    Ok(cmd)
}

/// Validate named services against compose service list.
/// Empty `known` (no compose yet) = accept all (Python pass-through).
///
/// `watchtower` is always a known name even though it is no longer
/// in the generated compose file: Watchtower is removed, and naming
/// it must reach the code that migrates/removes its legacy container
/// (start/stop/restart/recycle), rejects it as an update target, or
/// inspects the orphan (status/logs) — with a clear message and the
/// right exit code, not a usage error claiming it never existed.
pub fn validate_services(cmd: &Command, known: &[String]) -> Result<(), UsageError> {
    if known.is_empty() { return Ok(()); }
    let mut names: Vec<&str> = cmd.services().iter().map(|s| s.as_str()).collect();
    if let Command::Logs { service, .. } = cmd { names.push(service); }
    for n in names {
        if n == "watchtower" { continue; }
        if !known.iter().any(|k| k == n) {
            let refs: Vec<&str> = known.iter().map(|s| s.as_str()).collect();
            let hint = suggest(n, &refs)
                .map(|s| format!(" — did you mean '{}'?", s))
                .unwrap_or_default();
            return err(format!(
                "unknown service '{}'{} (valid: {})", n, hint, known.join(", ")));
        }
    }
    Ok(())
}

/// Extract service names from compose YAML without a YAML parser:
/// keys at 2-space indent under top-level `services:`.
/// Silent empty on any weirdness (completion must never error).
pub fn service_names_from_compose(yaml: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_services = false;
    for line in yaml.lines() {
        if line.starts_with(|ch: char| !ch.is_whitespace()) {
            in_services = line.trim_end() == "services:";
            continue;
        }
        if !in_services { continue; }
        // exactly two leading spaces then `name:`
        let Some(rest) = line.strip_prefix("  ") else { continue };
        if rest.starts_with(' ') || rest.starts_with('#') { continue; }
        if let Some((name, _)) = rest.split_once(':') {
            let name = name.trim().trim_matches(|ch| ch == '"' || ch == '\'');
            if !name.is_empty()
                && name.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch))
            {
                names.push(name.to_owned());
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

pub fn version_line() -> String { format!("NYAMS version: {}", VERSION) }

pub fn help_text(topic: Option<&str>) -> String {
    match topic {
        None => MAIN_HELP.to_owned(),
        Some(t) => command_help(t).unwrap_or_else(|| MAIN_HELP.to_owned()),
    }
}

const MAIN_HELP: &str = "\
NYAMS - Yet Another Media Server CLI

Running `nyams` with no command starts the stack (if configured)
and opens the dashboard, by default at http://127.0.0.1:8765/
(password-only login: NYAMS_ADMIN_PASSWORD in the install
directory's .env). If starting the stack fails, the dashboard
still opens, but the command exits 1 once it closes.

Install directory: $NYAMS_INSTALL_DIR if set (non-empty), else
~/.config/nyams. Every command — doctor and shell completion
included — uses that same directory; INSTALL_DIRECTORY in .env
mirrors it and never redirects to a different install.

Usage: nyams [OPTIONS] [COMMAND]

Stack:
  start          Start containers (all, or named services); auto-reconciles wiring
  stop           Stop containers (all, or named services)
  restart        Recreate containers with regenerated compose/env; auto-reconciles
  status         Show service status (exit 1 if any desired/named service is down)
  recycle        Destroy and recreate containers (all, or named services)
  update         Pull latest images; recreate only changed/running services
  logs           Show logs for a service (follows by default; Ctrl+C to exit)
  remove         Remove containers and networks. Data preserved.
  destroy        DATA LOSS: remove containers, networks and install data

Setup:
  install        Open the setup/management dashboard (installs nothing itself)
  dashboard      Open the browser dashboard (fixed port, password login)
  autostart      Dashboard autostart via systemd user service (enable|disable|status)
  sync-prowlarr  Register/update local apps in Prowlarr (fullSync)
  check-vpn      Verify the VPN tunnel is up (exit 0 only on PASS)
  doctor         Diagnose setup; exit 1 only on FAIL, WARN exits 0
  completions    Print a shell completion script (fish|bash|zsh)

Data:
  backup         Create/list/verify backups (precedence: verify > list > create)
  restore        Restore from a backup archive

Watchtower is removed, not opt-in: it is never generated or
started, WATCHTOWER_ENABLED/WATCHTOWER_OPT_IN do not bring it
back, and start/restart/doctor --fix disable it and remove its
legacy container. Use `nyams update` for image updates.

Options:
  -v, --version  Show version and exit
  -h, --help     Show help (`nyams help <command>` for one command)

Exit codes: 0 ok (including a cancelled confirmation), 1 runtime
failure, 2 usage error (unknown command/flag/service, bad value).

Examples:
  nyams                  # start stack + dashboard
  nyams restart sonarr   # restart one service, auto-reconcile clients
  nyams doctor           # what's broken + exact fix per row
  nyams completions fish > ~/.config/fish/completions/nyams.fish
";

fn command_help(topic: &str) -> Option<String> {
    let body = match topic {
        "dashboard" => "Usage: nyams dashboard [--port <1-65535>] [--open-browser|--no-browser]\n\nFixed http://127.0.0.1:8765/ by default. Port precedence: --port > NYAMS_DASHBOARD_PORT (process environment, else .env) > 8765. A busy port is an error, never randomized — unless this install's current dashboard is already answering there. Password-only login. The browser opens unless --no-browser is given.\n\nExamples:\n  nyams dashboard\n  nyams dashboard --no-browser --port 8765\n",
        "backup" => "Usage: nyams backup [destination] [--media] [--list] [--verify <file>]\n\nCreate a backup (in [destination], else the install directory's backups/), list backups, or verify one archive. --media includes the media directory. Precedence when combined: --verify > --list > create.\n\nExamples:\n  nyams backup\n  nyams backup --list\n  nyams backup --verify ~/backups/nyams-2026-12-23.tar.gz\n",
        "restore" => "Usage: nyams restore <file> [--yes|-y]\n\nValidates the archive (tar-slip/symlink-safe) before touching anything; no start on failure. --yes skips the confirmation. Cancel exits 0.\n",
        "destroy" => "Usage: nyams destroy [--yes|-y] [--media]\n\nDATA LOSS. Removes containers, networks, volumes, the dashboard autostart unit, and the install directory; the media directory is deleted only with --media. Prints resolved targets first; confirms, with a second typed confirmation for --media (--yes skips both). Refuses /, $HOME, ancestors, symlinks and unmarked directories. Cancel exits 0.\n",
        "remove" => "Usage: nyams remove [--yes|-y]\n\nRemove containers and networks. Install data and media are preserved. --yes skips the confirmation. Cancel exits 0.\n",
        "logs" => "Usage: nyams logs <service> [--follow|-f|--no-follow] [--tail <n>]\n\nFollows by default (Ctrl+C to exit). --no-follow for scripts. --tail is 1-10000 (default 200). Unknown service names are rejected (exit 2) when a compose file exists; `watchtower` names the legacy container if one still exists.\n\nExamples:\n  nyams logs sonarr\n  nyams logs sonarr --no-follow --tail 100\n",
        "doctor" => "Usage: nyams doctor [--json] [--fix]\n\nChecks the real stack in the resolved install directory ($NYAMS_INSTALL_DIR, else ~/.config/nyams): containers, Arr/qBit APIs, wiring, disks. Exit 1 only on FAIL (or a failed --fix repair); WARN exits 0. --json keeps stdout machine-readable (notes go to stderr). --fix applies only deterministic repairs — disable legacy Watchtower in .env (it is removed, not opt-in) and regenerate compose — then re-checks; it never restarts containers. With a corrupt .env, doctor still diagnoses that same install directory, skips --fix, and exits 1.\n",
        "autostart" => "Usage: nyams autostart [enable|disable|status]\n\nManages the systemd user service for the dashboard so it starts with your session and with `nyams start`. No action = status. `status` exits 0 only when autostart is actually enabled, 1 otherwise.\n",
        "completions" => "Usage: nyams completions <fish|bash|zsh>\n\nPrints a completion script to stdout. Never edits shell rc files. Service names complete dynamically from the resolved install directory's compose file.\n\nExamples:\n  nyams completions fish > ~/.config/fish/completions/nyams.fish\n",
        "install" => "Usage: nyams install\n\nOpens the setup/management dashboard. Installs nothing itself; saving in the dashboard writes config, regenerates compose, and starts the stack.\n",
        "sync-prowlarr" => "Usage: nyams sync-prowlarr\n\nRegisters/updates apps in Prowlarr with fullSync + categories. Exit 1 if Prowlarr is disabled/unreachable or no enabled app could be synced.\n",
        "check-vpn" => "Usage: nyams check-vpn\n\nAsks Gluetun itself whether its tunnel is up (no third-party IP-echo services). Exit 0 only on PASS; FAIL and UNKNOWN exit 1.\n",
        "start" | "restart" | "recycle" => {
            return Some(format!(
                "Usage: nyams {0} [services...]\n\nNo services = all. Unknown service names are rejected with a suggestion (exit 2); use `--` before a service name starting with `-`. Compose is regenerated first, legacy Watchtower is disabled and its container removed (naming `watchtower` does only that — it is removed, never started), and Arr clients/mappings/root folders auto-reconcile: exit 1 if containers came up but auto-reconcile failed for a core service. {1}\n\nExamples:\n  nyams {0}\n  nyams {0} sonarr radarr\n",
                topic,
                match topic {
                    "restart" => "Restart recreates containers so regenerated compose/env/images apply.",
                    "recycle" => "Recycle destroys and recreates containers (data kept); with no services the whole project is brought down and back up.",
                    _ => "Start also ensures the dashboard is running.",
                }
            ));
        }
        "stop" => "Usage: nyams stop [services...]\n\nNo services = all. Unknown service names are rejected with a suggestion (exit 2); use `--` before a service name starting with `-`. Compose is not regenerated, so teardown works even with a broken config. Naming `watchtower` removes its legacy container (it is removed, not a compose service any more).\n\nExamples:\n  nyams stop\n  nyams stop sonarr radarr\n",
        "status" => "Usage: nyams status [services...]\n\nNo services = every desired service plus any orphan containers. Unknown service names are rejected with a suggestion (exit 2) when a compose file exists. The table always goes to stdout; exit 1 if any desired or named service is not running (orphans alone do not fail it), 0 only when everything checked is up.\n\nExamples:\n  nyams status\n  nyams status sonarr radarr\n",
        "update" => "Usage: nyams update [services...]\n\nPulls the latest images and recreates only services whose image/config changed; with no services, services that were stopped stay stopped (named services are started). Unknown service names are rejected with a suggestion (exit 2). This replaces Watchtower, which is removed: naming `watchtower` is an error (exit 1), never an update target. Exit 1 if the pull, recreate, or post-update health gate fails.\n\nExamples:\n  nyams update\n  nyams update sonarr radarr\n",
        _ => return None,
    };
    Some(body.to_owned())
}

/// Completion script for a shell. Service names are dynamic via
/// the hidden `__complete-services` helper; everything else static.
pub fn completion_script(shell: Shell) -> String {
    match shell {
        Shell::Fish => FISH_COMPLETIONS.to_owned(),
        Shell::Bash => BASH_COMPLETIONS.to_owned(),
        Shell::Zsh => ZSH_COMPLETIONS.to_owned(),
    }
}

const FISH_COMPLETIONS: &str = "\
# nyams fish completions (generated by `nyams completions fish`)
complete -c nyams -f
complete -c nyams -s v -l version -d 'Show version and exit'
complete -c nyams -s h -l help -d 'Show help'
complete -c nyams -n __fish_use_subcommand -a install -d 'Open setup dashboard'
complete -c nyams -n __fish_use_subcommand -a dashboard -d 'Open browser dashboard'
complete -c nyams -n __fish_use_subcommand -a sync-prowlarr -d 'Register apps in Prowlarr'
complete -c nyams -n __fish_use_subcommand -a start -d 'Start containers'
complete -c nyams -n __fish_use_subcommand -a stop -d 'Stop containers'
complete -c nyams -n __fish_use_subcommand -a restart -d 'Restart containers'
complete -c nyams -n __fish_use_subcommand -a remove -d 'Remove containers (data preserved)'
complete -c nyams -n __fish_use_subcommand -a destroy -d 'DATA LOSS: destroy everything'
complete -c nyams -n __fish_use_subcommand -a status -d 'Show service status'
complete -c nyams -n __fish_use_subcommand -a recycle -d 'Recreate containers'
complete -c nyams -n __fish_use_subcommand -a check-vpn -d 'Verify VPN tunnel is up'
complete -c nyams -n __fish_use_subcommand -a backup -d 'Create/list/verify backups'
complete -c nyams -n __fish_use_subcommand -a restore -d 'Restore from backup'
complete -c nyams -n __fish_use_subcommand -a update -d 'Pull images, recreate changed'
complete -c nyams -n __fish_use_subcommand -a logs -d 'Show service logs'
complete -c nyams -n __fish_use_subcommand -a doctor -d 'Diagnose setup'
complete -c nyams -n __fish_use_subcommand -a autostart -d 'Dashboard autostart'
complete -c nyams -n __fish_use_subcommand -a completions -d 'Print completion script'
complete -c nyams -n '__fish_seen_subcommand_from start stop restart status recycle update logs' -f -a '(nyams __complete-services)' -d Service
complete -c nyams -n '__fish_seen_subcommand_from dashboard' -l port -r -d 'Dashboard port'
complete -c nyams -n '__fish_seen_subcommand_from dashboard' -l no-browser -d 'Do not open browser'
complete -c nyams -n '__fish_seen_subcommand_from dashboard' -l open-browser -d 'Open browser'
complete -c nyams -n '__fish_seen_subcommand_from backup' -l media -d 'Include media directory'
complete -c nyams -n '__fish_seen_subcommand_from backup' -l list -d 'List backups'
complete -c nyams -n '__fish_seen_subcommand_from backup' -l verify -r -F -d 'Verify a backup file'
complete -c nyams -n '__fish_seen_subcommand_from remove destroy restore' -s y -l yes -d 'Skip confirmation'
complete -c nyams -n '__fish_seen_subcommand_from destroy' -l media -d 'Also delete media directory'
complete -c nyams -n '__fish_seen_subcommand_from restore' -F -d 'Backup file'
complete -c nyams -n '__fish_seen_subcommand_from backup' -F -d 'Destination directory'
complete -c nyams -n '__fish_seen_subcommand_from logs' -s f -l follow -d 'Follow log output'
complete -c nyams -n '__fish_seen_subcommand_from logs' -l no-follow -d 'Do not follow'
complete -c nyams -n '__fish_seen_subcommand_from logs' -l tail -r -d 'Lines to show'
complete -c nyams -n '__fish_seen_subcommand_from doctor' -l json -d 'JSON output'
complete -c nyams -n '__fish_seen_subcommand_from doctor' -l fix -d 'Apply deterministic repairs'
complete -c nyams -n '__fish_seen_subcommand_from autostart' -f -a 'enable disable status'
complete -c nyams -n '__fish_seen_subcommand_from completions' -f -a 'fish bash zsh'
";

const BASH_COMPLETIONS: &str = "\
# nyams bash completions (generated by `nyams completions bash`)
_nyams() {
  local cur prev words cword
  _init_completion || return
  local commands='install dashboard sync-prowlarr start stop restart remove destroy status recycle check-vpn backup restore update logs doctor autostart completions'
  if [[ $cword -eq 1 ]]; then
    COMPREPLY=( $(compgen -W \"$commands -v --version -h --help\" -- \"$cur\") )
    return
  fi
  case ${words[1]} in
    logs)
      if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W '--follow --no-follow --tail -f' -- \"$cur\") )
      else
        COMPREPLY=( $(compgen -W \"$(nyams __complete-services 2>/dev/null)\" -- \"$cur\") )
      fi ;;
    start|stop|restart|status|recycle|update)
      COMPREPLY=( $(compgen -W \"$(nyams __complete-services 2>/dev/null)\" -- \"$cur\") ) ;;
    dashboard) COMPREPLY=( $(compgen -W '--port --open-browser --no-browser' -- \"$cur\") ) ;;
    backup) COMPREPLY=( $(compgen -W '--media --list --verify' -- \"$cur\") ) ;;
    destroy) COMPREPLY=( $(compgen -W '--yes --media -y' -- \"$cur\") ) ;;
    remove|restore) COMPREPLY=( $(compgen -W '--yes -y' -- \"$cur\") ) ;;
    doctor) COMPREPLY=( $(compgen -W '--json --fix' -- \"$cur\") ) ;;
    autostart) COMPREPLY=( $(compgen -W 'enable disable status' -- \"$cur\") ) ;;
    completions) COMPREPLY=( $(compgen -W 'fish bash zsh' -- \"$cur\") ) ;;
  esac
}
complete -F _nyams nyams
";

const ZSH_COMPLETIONS: &str = "\
#compdef nyams
# nyams zsh completions (generated by `nyams completions zsh`)
_nyams() {
  local -a commands services
  commands=(
    'install:Open setup dashboard' 'dashboard:Open browser dashboard'
    'sync-prowlarr:Register apps in Prowlarr' 'start:Start containers'
    'stop:Stop containers' 'restart:Restart containers'
    'remove:Remove containers (data preserved)' 'destroy:DATA LOSS'
    'status:Show service status' 'recycle:Recreate containers'
    'check-vpn:Verify VPN masking' 'backup:Create/list/verify backups'
    'restore:Restore from backup' 'update:Pull images and restart'
    'logs:Show service logs' 'doctor:Diagnose setup'
    'autostart:Dashboard autostart' 'completions:Print completion script'
  )
  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi
  case $words[2] in
    logs)
      if [[ $words[CURRENT] == -* ]]; then
        _values 'option' '--follow[follow]' '-f[follow]' '--no-follow[do not follow]' '--tail[lines to show]:n:'
      else
        services=(${(f)\"$(nyams __complete-services 2>/dev/null)\"})
        _describe 'service' services
      fi ;;
    start|stop|restart|status|recycle|update)
      services=(${(f)\"$(nyams __complete-services 2>/dev/null)\"})
      _describe 'service' services ;;
    dashboard) _values 'option' '--port[dashboard port]:port:' '--open-browser[open browser]' '--no-browser[do not open browser]' ;;
    backup) _values 'option' '--media[include media]' '--list[list backups]' '--verify[verify a backup file]:file:_files' '*:destination:_files -/' ;;
    destroy) _values 'option' '--yes[skip confirmation]' '-y[skip confirmation]' '--media[also delete media]' ;;
    remove) _values 'option' '--yes[skip confirmation]' '-y[skip confirmation]' ;;
    restore) _values 'option' '--yes[skip confirmation]' '-y[skip confirmation]' '*:backup file:_files' ;;
    doctor) _values 'option' '--json[JSON output]' '--fix[apply deterministic repairs]' ;;
    autostart) _values 'action' enable disable status ;;
    completions) _values 'shell' fish bash zsh ;;
  esac
}
_nyams \"$@\"
";

/// Confirmation outcome. Cancel is uniformly exit 0 (Python restore=1 fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm { Proceed, Cancelled }

/// Decide from a typed answer. Default No; EOF/empty = cancel, never traceback.
pub fn confirm_answer(answer: Option<&str>, yes_flag: bool) -> Confirm {
    if yes_flag { return Confirm::Proceed; }
    match answer.map(|a| a.trim().to_ascii_lowercase()).as_deref() {
        Some("y") | Some("yes") => Confirm::Proceed,
        _ => Confirm::Cancelled,
    }
}

/// Typed confirmation (destroy --media): exact word required.
pub fn typed_confirm(answer: Option<&str>, word: &str) -> Confirm {
    match answer.map(|a| a.trim()) {
        Some(a) if a == word => Confirm::Proceed,
        _ => Confirm::Cancelled,
    }
}
