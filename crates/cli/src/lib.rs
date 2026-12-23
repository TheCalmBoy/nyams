//! NYAMS CLI layer: std-only, zero dependencies. Python/Typer parity
//! with its dumb bugs fixed (uniform cancel exit 0, `--yes`, no
//! rc-mutating completion magic). Watchtower is removed, not opt-in:
//! the legacy name stays validatable so dispatch can
//! migrate/remove/reject it instead of calling it unknown.

use std::fmt;
use std::path::PathBuf;

mod completions;
mod help;

pub use completions::completion_script;
pub use help::{help_text, version_line};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_DASHBOARD_PORT: u16 = 8765;

pub mod exit {
    pub const OK: i32 = 0;
    pub const FAILURE: i32 = 1; // runtime failure (doctor FAIL, sync not external, ...)
    pub const USAGE: i32 = 2; // unknown command/flag, bad value, unknown service
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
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

/// Suggestion: a unique-ish prefix (input >= 3 chars, shortest
/// candidate wins — `dash` -> `dashboard`) or Levenshtein <= 2.
pub fn suggest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    if input.len() >= 3 {
        if let Some(c) = candidates
            .iter()
            .filter(|c| c.len() > input.len() && c.starts_with(input))
            .min_by_key(|c| c.len())
        {
            return Some(c);
        }
    }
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
        // A flag-like next token is a missing value, not the value
        // (`--verify --list` must not verify a file named `--list`).
        match self.args.get(self.i) {
            Some(v) if !(v.len() > 1 && v.starts_with('-')) => {
                self.i += 1;
                Ok(v.as_str())
            }
            _ => err(format!("{flag} requires a value")),
        }
    }
    fn no_more(&self) -> Result<(), UsageError> {
        match self.args.get(self.i) {
            Some(extra) => err(format!("unexpected argument '{}' for '{}'", extra, self.cmd)),
            None => Ok(()),
        }
    }
}

fn split_eq(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((k, v)) if k.starts_with("--") => (k, Some(v)),
        _ => (arg, None),
    }
}

/// Boolean flags take no value: `--media=x` is a usage error.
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
        // Trailing --help is help (used to be "unknown option");
        // after `--` it is a positional, not a flag.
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

/// Validate named services; empty `known` (no compose) = accept all.
/// `watchtower` is always known: naming it must reach the
/// migrate/remove/reject/inspect code with the right exit code, not
/// a usage error claiming it never existed.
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

/// Service names from compose YAML without a parser (2-space keys
/// under `services:`); silent empty on weirdness — completion must
/// never error.
pub fn service_names_from_compose(yaml: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_services = false;
    for line in yaml.lines() {
        if line.starts_with(|ch: char| !ch.is_whitespace()) {
            let line = line.trim_end();
            in_services = line == "services:"
                || line.strip_prefix("services:").is_some_and(|rest| {
                    rest.trim_start().starts_with('#')
                });
            continue;
        }
        if !in_services { continue; }
        let Some(rest) = line.strip_prefix("  ") else { continue };
        if rest.starts_with(' ') || rest.starts_with('#') { continue; }
        // Quoted key: the name ends at the closing quote, and a
        // colon must follow it (`"a:b":` is not service `a`).
        let name = if let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
            match rest[1..].find(q) {
                Some(end) if rest[1 + end + 1..].trim_start().starts_with(':') => {
                    &rest[1..1 + end]
                }
                _ => continue,
            }
        } else {
            match rest.split_once(':') {
                Some((name, _)) => name.trim(),
                None => continue,
            }
        };
        if !name.is_empty()
            && name.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch))
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names.dedup();
    names
}

/// Cancel is uniformly exit 0 (Python restore=1 fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm { Proceed, Cancelled }

pub fn confirm_answer(answer: Option<&str>, yes_flag: bool) -> Confirm {
    if yes_flag { return Confirm::Proceed; }
    match answer.map(|a| a.trim().to_ascii_lowercase()).as_deref() {
        Some("y") | Some("yes") => Confirm::Proceed,
        _ => Confirm::Cancelled,
    }
}

pub fn typed_confirm(answer: Option<&str>, word: &str) -> Confirm {
    match answer.map(|a| a.trim()) {
        Some(a) if a == word => Confirm::Proceed,
        _ => Confirm::Cancelled,
    }
}
