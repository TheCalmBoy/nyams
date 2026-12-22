//! CLI dispatch: parse argv, validate, route to the operation modules.
//!
//! Exit codes (nyams_cli::exit): 0 ok / cancelled-by-user, 1 runtime
//! failure, 2 usage error (parse failure, unknown service). Runtime
//! errors go to stderr as plain `error: <msg>`; warnings as
//! `warning: <msg>`; prompts and normal output to stdout.
//!
//! Module contract this file dispatches against (all take `&App` first,
//! all print their own progress/results, `Err(String)` = failure):
//!   stack::{start,stop,restart}(&App, &[String]) -> Result<(), String>
//!   stack::remove(&App, &[String]) -> Result<(), String>  // [] = all + networks
//!   stack::destroy_containers(&App, media: bool) -> Result<(), String>
//!   stack::status_text(&App, &[String]) -> Result<(String, bool), String>
//!       // bool = every checked service is up (drives exit 0 vs 1)
//!   stack::logs(&App, &str, follow: bool, tail: Option<u32>) -> Result<(), String>
//!   stack::regenerate(&App) -> Result<(), String>  // not CLI-dispatched:
//!       // owned by configure/dashboard save path, no command maps to it
//!   reconcile::{reconcile_all,sync_prowlarr}(&App) -> Result<(), String>
//!   dashboard_api::serve(&App, port: u16, open_browser: bool,
//!                        start_path: &str) -> Result<(), String>
//!   autostart::{enable,disable,status,ensure_dashboard}(&App)
//!       -> Result<(), String>
//!   backup_ops::backup(&App, Option<&Path>, media: bool, list: bool,
//!                      verify: Option<&Path>) -> Result<(), String>
//!       // precedence verify > list > create lives in backup_ops
//!   backup_ops::restore(&App, &Path) -> Result<(), String>
//!   doctor_ops::doctor(&App, json: bool, fix: bool) -> i32
//!   update::update(&App, &[String]) -> Result<(), String>
//!   vpn::check_vpn(&App) -> Result<(), String>
//!
//! Confirmations live here, not in the operation modules: those stay
//! non-interactive. Cancel is always exit 0.

use std::io::Write;
use std::path::PathBuf;

use nyams_cli::{exit, AutostartAction, Command, Confirm};

use crate::{
    autostart, backup_ops, dashboard_api, doctor_ops, reconcile, stack, update, vpn, App,
};

pub fn run() -> i32 {
    let mut args: Vec<String> = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("error: argument is not valid UTF-8");
                return exit::USAGE;
            }
        }
    }
    let cmd = match nyams_cli::parse_slice(&args) {
        Ok(cmd) => cmd,
        Err(e) => {
            eprintln!("{e}");
            return exit::USAGE;
        }
    };
    dispatch(cmd)
}

fn dispatch(cmd: Command) -> i32 {
    // No-config commands first: --version/--help/completions and the
    // completion helper must work with a missing or corrupt .env.
    match &cmd {
        Command::Version => {
            println!("{}", nyams_cli::version_line());
            return exit::OK;
        }
        Command::Help { topic } => {
            print_text(&nyams_cli::help_text(topic.as_deref()));
            return exit::OK;
        }
        Command::Completions { shell } => {
            print_text(&nyams_cli::completion_script(*shell));
            return exit::OK;
        }
        Command::CompleteServices => {
            for name in complete_service_names() {
                println!("{name}");
            }
            return exit::OK;
        }
        _ => {}
    }

    let app = match App::load() {
        Ok(app) => app,
        Err(e) => return fail(e),
    };

    // Validate named services against the compose file on disk.
    // No compose file (or unreadable) = empty list = accept all,
    // per nyams_cli::validate_services pass-through semantics.
    let known = compose_service_names(&app.compose_path());
    if let Err(e) = nyams_cli::validate_services(&cmd, &known) {
        eprintln!("{e}");
        return exit::USAGE;
    }

    match cmd {
        Command::Version | Command::Help { .. } | Command::Completions { .. }
        | Command::CompleteServices => unreachable!("handled above"),

        Command::Bare => {
            // Start the stack if configured, then serve the dashboard
            // in the foreground either way (first run = setup panel).
            if app.compose_path().exists() {
                match stack::start(&app, &[]) {
                    Ok(msg) => print_text(&msg),
                    Err(e) => { eprintln!("warning: containers failed to start: {e}"); eprintln!("warning: opening dashboard anyway"); }
                }
            } else if let Err(e) = ensure_install_dir(&app) {
                return fail(e);
            }
            finish_unit(dashboard_api::serve(app, None, true))
        }

        Command::Install => {
            // Configure wizard only; the dashboard writes config,
            // regenerates compose and starts the stack itself.
            if let Err(e) = ensure_install_dir(&app) {
                return fail(e);
            }
            println!(
                "Opening the NYAMS setup and management dashboard. Press Ctrl+C to close it."
            );
finish_unit(dashboard_api::serve(app, None, true))
        }

        Command::Dashboard { port, open_browser } => {
            // Port precedence: --port > NYAMS_DASHBOARD_PORT (.env) > 8765
            // (the config default). Busy port errors inside serve.
finish_unit(dashboard_api::serve(app, port, open_browser))
        }

        Command::Start { services } => finish(stack::start(&app, &services)),

        Command::Stop { services } => finish(stack::stop(&app, &services)),

        Command::Restart { services } => finish(stack::restart(&app, &services)),

        Command::Recycle { services } => {
            // Scoped recycle unsupported by compose down: full remove+start only when no services named; named = restart.
            if services.is_empty() {
                if let Err(e) = stack::remove(&app) { return fail(e); }
                finish(stack::start(&app, &services))
            } else { finish(stack::restart(&app, &services)) }
        }

        Command::Remove { yes } => {
            if !confirm_yes_no(
                "Remove all containers and networks? Data is preserved. [y/N] ",
                yes,
            ) {
                println!("Cancelled.");
                return exit::OK;
            }
            finish(stack::remove(&app))
        }

        Command::Destroy { yes, media } => {
            // Resolved targets first, always, even with --yes.
            // stack::destroy_containers re-validates and refuses
            // /, $HOME, ancestors, symlinks and unmarked dirs.
            println!("Destroy will permanently delete:");
            println!("  config/data: {}", app.install_dir.display());
            if media {
                println!("  media:       {}", app.cfg.media_directory.display());
            }
            if !confirm_yes_no("Are you sure? This cannot be undone. [y/N] ", yes) {
                println!("Cancelled.");
                return exit::OK;
            }
            // Media gets a second, typed confirmation. --yes skips both
            // (documented as "skip confirmation" in the completions).
            if media && !yes {
                let answer = prompt("Type \"destroy\" to permanently delete the media directory: ");
                if nyams_cli::typed_confirm(answer.as_deref(), "destroy") != Confirm::Proceed {
                    println!("Cancelled.");
                    return exit::OK;
                }
            }
            match stack::destroy_containers(&app) {
                Ok(msg) => { print_text(&msg); finish(destroy_files(&app, media)) }
                Err(e) => fail(e),
            }
        }

        Command::Status { services } => finish(stack::status_text(&app, &services)),

        Command::Logs { service, follow, tail } => {
            finish(stack::logs(&app, &service, follow, tail.unwrap_or(200)))
        }

        Command::Update { services } => finish(update::update(&app, &services)),

        Command::SyncProwlarr => finish(reconcile::sync_prowlarr(&app)),

        Command::CheckVpn => finish(vpn::check_vpn(&app)),

        Command::Backup { destination, media, list, verify } => finish(backup_ops::backup(&app, destination, media, list, verify)),

        Command::Restore { file, yes } => {
            if !confirm_yes_no(
                &format!(
                    "Restore from {}? This overwrites current configuration and data. [y/N] ",
                    file.display()
                ),
                yes,
            ) {
                println!("Cancelled.");
                return exit::OK;
            }
            finish(backup_ops::restore(&app, &file, true))
        }

        Command::Doctor { json, fix } => doctor_ops::doctor(&app, json, fix),

        Command::Autostart { action } => finish(match action {
            AutostartAction::Enable => autostart::enable(&app),
            AutostartAction::Disable => autostart::disable(&app),
            AutostartAction::Status => autostart::status(&app),
        }),
    }
}

/// Service names from a compose file; empty on missing/unreadable.
fn compose_service_names(compose_path: &std::path::Path) -> Vec<String> {
    match std::fs::read_to_string(compose_path) {
        Ok(yaml) => nyams_cli::service_names_from_compose(&yaml),
        Err(_) => Vec::new(),
    }
}

/// `__complete-services`: never load config, never error. Install dir
/// resolution mirrors App::load minus the .env INSTALL_DIRECTORY
/// override (reading that would mean loading config).
fn complete_service_names() -> Vec<String> {
    let install_dir = match std::env::var_os("NYAMS_INSTALL_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => match std::env::var_os("HOME") {
            Some(home) => PathBuf::from(home).join(".config/nyams"),
            None => return Vec::new(),
        },
    };
    compose_service_names(&install_dir.join("podman-compose.yml"))
}

fn ensure_install_dir(app: &App) -> Result<(), String> {
    std::fs::create_dir_all(&app.install_dir)
        .map_err(|e| format!("cannot create {}: {e}", app.install_dir.display()))
}

fn finish(result: Result<String, String>) -> i32 {
    match result {
        Ok(msg) => { if !msg.trim().is_empty() { print_text(&msg); } exit::OK }
        Err(e) => fail(e),
    }
}
fn finish_unit(result: Result<(), String>) -> i32 {
    match result { Ok(()) => exit::OK, Err(e) => fail(e) }
}
/// Delete install dir (+media if asked) after containers/volumes gone.
/// Refuses /, $HOME, ancestors of $HOME, and non-nyams-looking dirs.
fn destroy_files(app: &App, media: bool) -> Result<String, String> {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    let mut targets = vec![app.install_dir.clone()];
    if media { targets.push(app.cfg.media_directory.clone()); }
    let mut out = String::new();
    for dir in targets {
        let canon = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if canon == *"/" || canon == home || home.starts_with(&canon) {
            return Err(format!("refusing to delete {}", canon.display()));
        }
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| format!("delete {}: {e}", dir.display()))?;
            out.push_str(&format!("deleted {}\n", dir.display()));
        }
    }
    Ok(out)
}

fn fail(message: String) -> i32 {
    eprintln!("error: {message}");
    exit::FAILURE
}

/// Post-start side effects that must not fail the command.
#[allow(dead_code)]
fn best_effort(label: &str, result: Result<(), String>) {
    if let Err(e) = result {
        eprintln!("warning: {label}: {e}");
    }
}

fn print_text(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}

/// Read one line from stdin; None on EOF/error (treated as cancel).
fn prompt(message: &str) -> Option<String> {
    print!("{message}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line),
    }
}

/// Default-No y/N confirmation; `--yes` skips the prompt entirely.
fn confirm_yes_no(message: &str, yes_flag: bool) -> bool {
    if yes_flag {
        return true;
    }
    let answer = prompt(message);
    nyams_cli::confirm_answer(answer.as_deref(), false) == Confirm::Proceed
}
