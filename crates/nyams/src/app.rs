//! CLI dispatch: parse argv, validate, route to the operation modules.
//!
//! Exit codes (nyams_cli::exit): 0 ok / cancelled-by-user, 1 runtime
//! failure, 2 usage error (parse failure, unknown service). Runtime
//! errors go to stderr as plain `error: <msg>` (bundled reports
//! opening with `info:`/`warning:` notes print as-is, see
//! `format_error`); prompts and normal output to stdout.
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
        Err(e) => {
            // Doctor must diagnose a corrupt .env, not die on it:
            // run it against the on-disk files with a fallback
            // context, surface the load error, force exit 1, and
            // never --fix from default config.
            if let Command::Doctor { json, fix } = &cmd {
                let (json, fix) = (*json, *fix);
                eprintln!("error: config failed to load: {e}");
                if fix {
                    eprintln!("warning: doctor --fix skipped: config is corrupt, fix .env first");
                }
                let app = App::load_fallback();
                let code = doctor_ops::doctor(&app, json, false);
                return if code == exit::OK { exit::FAILURE } else { code };
            }
            return fail(e);
        }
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

        // Recycle = destroy + recreate containers (named ones are
        // removed and recreated, not merely restarted).
        Command::Recycle { services } => finish(stack::recycle(&app, &services)),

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
            // Validate every target BEFORE prompting or touching
            // containers/dashboard/files: a refusal (unmarked dir,
            // media == install/home/system, symlink) is never
            // partial destruction.
            let plan = match crate::destroy::validate(&app, media) {
                Ok(plan) => plan,
                Err(e) => return fail(e),
            };
            println!("Destroy will permanently delete:");
            for target in &plan.targets {
                println!("  {}: {}", target.label, target.path.display());
            }
            if plan.media_inside_install {
                println!("  media:       (inside the install directory, deleted with it)");
            }
            println!("  containers and volumes, and the dashboard autostart unit");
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
            finish(crate::destroy::execute(&app, &plan))
        }

        Command::Status { services } => match stack::status_text(&app, &services) {
            // Table always goes to stdout; exit 1 when any
            // desired/named service is down.
            Ok((text, all_up)) => {
                print_text(&text);
                if all_up { exit::OK } else { exit::FAILURE }
            }
            Err(e) => fail(e),
        },

        Command::Logs { service, follow, tail } => {
            finish(stack::logs(&app, &service, follow, tail.unwrap_or(200)))
        }

        Command::Update { services } => finish(update::update(&app, &services)),

        Command::SyncProwlarr => finish(reconcile::sync_prowlarr(&app)),

        Command::CheckVpn => match vpn::check_vpn(&app) {
            // Exit 0 only on PASS; FAIL and UNKNOWN exit 1.
            Ok(text) => {
                let ok = vpn::verdict_ok(&text);
                print_text(&text);
                if ok { exit::OK } else { exit::FAILURE }
            }
            Err(e) => fail(e),
        },

        Command::Backup { destination, media, list, verify } => finish(backup_ops::backup(&app, destination, media, list, verify)),

        Command::Restore { file, yes } => {
            // backup_ops owns the confirmation (it carries the
            // runnable-config warning); --yes still prints it.
            finish(backup_ops::restore(&app, &file, yes))
        }

        Command::Doctor { json, fix } => doctor_ops::doctor(&app, json, fix),

        Command::Autostart { action } => finish(match action {
            AutostartAction::Enable => autostart::enable(&app),
            AutostartAction::Disable => autostart::disable(&app),
            AutostartAction::Status => {
                // Exit 0 only when autostart is actually enabled.
                let (text, ok) = autostart::status_with_code(&app);
                print_text(&text);
                return if ok { exit::OK } else { exit::FAILURE };
            }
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
        .map_err(|e| format!("cannot create {}: {e}", app.install_dir.display()))?;
    // Ownership marker so `destroy` can tell a nyams install dir from
    // an arbitrary directory a stray NYAMS_INSTALL_DIR points at.
    let marker = app.install_dir.join(".nyams-install");
    if !marker.exists() {
        let _ = std::fs::write(&marker, "nyams install directory\n");
    }
    Ok(())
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
fn fail(message: String) -> i32 {
    eprintln!("{}", format_error(&message));
    exit::FAILURE
}

/// Render a failure for stderr. Operations bundle progress notes
/// ahead of the actual failure in one `Err` string (e.g. `nyams
/// start`: info-level Watchtower migration note, status lines, then
/// the reconcile failure, which states itself in the body).
/// Prefixing the whole blob would label the first — informational —
/// line `error:`, and prefixing the first non-note line would just
/// move the mislabel onto a status line. So a message opening with
/// `info:`/`warning:` lines is printed as-is; any other message
/// gets the plain `error:` prefix as before.
fn format_error(message: &str) -> String {
    let first = message.lines().next().unwrap_or("").trim_start();
    if first.starts_with("info:")
        || first.starts_with("warning:")
        // Multi-line reports state their failure in the body;
        // prefixing would mislabel the first status/info line
        // ("error: Containers started successfully.").
        || message.contains('\n')
    {
        message.to_string()
    } else {
        format!("error: {message}")
    }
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

#[cfg(test)]
mod tests {
    use super::format_error;

    #[test]
    fn format_error_keeps_info_notes_off_the_error_line() {
        // The reported start output: migration note bundled ahead of
        // a later failure must not be labelled `error:`.
        let msg = "info: Watchtower was enabled: disabled it \
                   (WATCHTOWER_ENABLED=false in .env).\n\
                   Containers started successfully.\n\
                   containers are up, but auto-reconcile failed";
        let out = format_error(msg);
        assert_eq!(out, msg);
        assert!(!out.contains("error:"), "{out}");
        // Leading warnings keep their level too.
        assert_eq!(
            format_error("warning: compose drift\npodman up failed"),
            "warning: compose drift\npodman up failed"
        );
        // Plain failures are prefixed exactly as before.
        assert_eq!(format_error("podman up failed"), "error: podman up failed");
        assert_eq!(
            format_error("Containers started successfully.\nreconcile failed"),
            "Containers started successfully.\nreconcile failed"
        );
    }
}
