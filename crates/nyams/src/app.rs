//! CLI dispatch: parse argv, validate, route to the operation modules.
//!
//! Exit codes (nyams_cli::exit): 0 ok / cancelled-by-user, 1 runtime
//! failure, 2 usage error (parse failure, unknown service). Runtime
//! errors go to stderr as plain `error: <msg>` (bundled reports
//! opening with `info:`/`warning:` notes print as-is, see
//! `format_error`); prompts and normal output to stdout.
//!
//! Module contract this file dispatches against (all take `&App`
//! first unless noted; `Ok(String)` is printed to stdout by `finish`,
//! `Err(String)` = failure exit 1):
//!   stack::{start,stop,restart,recycle}(&App, &[String])
//!       -> Result<String, String>
//!   stack::remove(&App) -> Result<String, String>  // all + networks
//!   stack::status_text(&App, &[String]) -> Result<(String, bool), String>
//!       // bool = every checked service is up (drives exit 0 vs 1)
//!   stack::logs(&App, &str, follow: bool, tail: u32)
//!       -> Result<String, String>
//!   stack::regenerate(&App)  // not CLI-dispatched: owned by the
//!       // configure/dashboard save path, no command maps to it
//!   reconcile::sync_prowlarr(&App) -> Result<String, String>
//!   dashboard_api::serve(App, port: Option<u16>, open_browser: bool)
//!       -> Result<(), String>
//!   autostart::{enable,disable}(&App) -> Result<String, String>
//!   autostart::status_with_code(&App) -> (String, bool)
//!       // bool = autostart actually enabled (drives exit 0 vs 1)
//!   backup_ops::backup(&App, Option<PathBuf>, media: bool, list: bool,
//!                      verify: Option<PathBuf>) -> Result<String, String>
//!       // precedence verify > list > create lives in backup_ops
//!   backup_ops::restore(&App, &Path, yes: bool) -> Result<String, String>
//!   doctor_ops::doctor(&App, json: bool, fix: bool) -> i32
//!   update::update(&App, &[String]) -> Result<String, String>
//!   vpn::check_vpn(&App) -> Result<String, String>
//!       // verdict is in the text; only PASS exits 0 (see dispatch)
//!
//! Confirmations live here, not in the operation modules: those stay
//! non-interactive. Cancel is always exit 0.

use std::io::Write;

use nyams_cli::{exit, AutostartAction, Command, Confirm};

use crate::install_lock::InstallLock;
use crate::{
    autostart, backup_ops, dashboard_api, doctor_ops, reconcile, stack, update, vpn, App,
};

/// Run a mutating CLI operation under the inter-process install
/// lock (see `install_lock`): a dashboard job or another CLI already
/// mutating this install makes this command fail fast naming the
/// holder, instead of interleaving on .env/compose/containers.
/// Read-only commands never come through here. Internal operation
/// functions must not re-acquire (flock conflicts with itself).
fn locked<T>(
    app: &App,
    label: &str,
    op: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let _guard =
        InstallLock::try_acquire(&app.install_dir, label).map_err(|e| e.to_string())?;
    op()
}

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
                // Same install-dir resolution as load: doctor must
                // diagnose the install that failed to load, never a
                // CWD-relative guess when NYAMS_INSTALL_DIR/HOME are
                // empty. Unresolvable = exit 1, no diagnosis of the
                // wrong directory dressed up as this install's.
                let app = match App::load_fallback() {
                    Ok(app) => app,
                    Err(fallback_err) => {
                        eprintln!("error: {fallback_err}");
                        return exit::FAILURE;
                    }
                };
                let code = doctor_ops::doctor(&app, json, false);
                return if code == exit::OK { exit::FAILURE } else { code };
            }
            return fail(e);
        }
    };

    // Validate named services against the compose file on disk.
    // No compose file (or unreadable) = empty list = accept all,
    // per nyams_cli::validate_services pass-through semantics. The
    // legacy name `watchtower` is always accepted there: it is no
    // longer in the generated compose, but naming it must still reach
    // the stack/update code that migrates/removes/rejects it with a
    // clear message instead of dying as an unknown service.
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
            // Opening the dashboard anyway must not launder a failed
            // start into exit 0: once the dashboard exits, the
            // command still reports the start failure.
            let mut start_failed = false;
            if app.compose_path().exists() {
                // Locked like `nyams start`; if another operation
                // holds the install, that is a start failure to
                // report, not a reason to withhold the dashboard.
                // The lock is released before serve(): the dashboard
                // locks per job/save, never for its whole lifetime.
                match locked(&app, "nyams start", || stack::start(&app, &[])) {
                    Ok(msg) => print_text(&msg),
                    Err(e) => {
                        start_failed = true;
                        eprintln!("warning: containers failed to start: {e}");
                        eprintln!("warning: opening dashboard anyway");
                    }
                }
            } else if let Err(e) = ensure_install_dir(&app) {
                return fail(e);
            }
            bare_exit(start_failed, dashboard_api::serve(app, None, true))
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
            // Port precedence: --port > NYAMS_DASHBOARD_PORT (process
            // env, else .env) > 8765 (the config default). Busy port
            // errors inside serve, unless our current dashboard is
            // already answering there.
            finish_unit(dashboard_api::serve(app, port, open_browser))
        }

        Command::Start { services } => {
            finish(locked(&app, "nyams start", || stack::start(&app, &services)))
        }

        Command::Stop { services } => {
            finish(locked(&app, "nyams stop", || stack::stop(&app, &services)))
        }

        Command::Restart { services } => finish(locked(&app, "nyams restart", || {
            stack::restart(&app, &services)
        })),

        // Recycle = destroy + recreate containers (named ones are
        // removed and recreated, not merely restarted).
        Command::Recycle { services } => finish(locked(&app, "nyams recycle", || {
            stack::recycle(&app, &services)
        })),

        Command::Remove { yes } => {
            if !confirm_yes_no(
                "Remove all containers and networks? Data is preserved. [y/N] ",
                yes,
            ) {
                println!("Cancelled.");
                return exit::OK;
            }
            // Prompt first (unlocked — deliberating must not block
            // the dashboard), lock only the mutation itself.
            finish(locked(&app, "nyams remove", || stack::remove(&app)))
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
            // As remove: validate + prompt unlocked (the plan's
            // dev/ino identity is re-verified at rename-aside, so a
            // swap during the prompt is refused, not deleted), lock
            // only the execution.
            finish(locked(&app, "nyams destroy", || {
                crate::destroy::execute(&app, &plan)
            }))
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

        Command::Update { services } => {
            finish(locked(&app, "nyams update", || update::update(&app, &services)))
        }

        Command::SyncProwlarr => finish(locked(&app, "nyams sync-prowlarr", || {
            reconcile::sync_prowlarr(&app)
        })),

        Command::CheckVpn => match vpn::check_vpn(&app) {
            // Exit 0 only on PASS; FAIL and UNKNOWN exit 1.
            Ok(text) => {
                let ok = vpn::verdict_ok(&text);
                print_text(&text);
                if ok { exit::OK } else { exit::FAILURE }
            }
            Err(e) => fail(e),
        },

        // Backup create mutates (archive under the install, live
        // snapshot); list/verify are pure reads and stay usable
        // while another operation runs. Precedence verify > list >
        // create lives in backup_ops, mirrored here for the lock.
        Command::Backup { destination, media, list, verify } => {
            if verify.is_none() && !list {
                finish(locked(&app, "nyams backup", || {
                    backup_ops::backup(&app, destination, media, list, verify)
                }))
            } else {
                finish(backup_ops::backup(&app, destination, media, list, verify))
            }
        }

        Command::Restore { file, yes } => {
            // backup_ops owns the confirmation (it carries the
            // runnable-config warning); --yes still prints it. The
            // lock covers staging + prompt + swap as one operation:
            // a second mutator must not start against the tree
            // being swapped, and the busy message names the restore
            // while the user is still deciding.
            finish(locked(&app, "nyams restore", || {
                backup_ops::restore(&app, &file, yes)
            }))
        }

        // Doctor is read-only except --fix (rewrites .env/compose):
        // only --fix locks, and a busy install fails the command
        // rather than diagnosing unfixed and possibly exiting 0.
        Command::Doctor { json, fix } => {
            if fix {
                match locked(&app, "nyams doctor --fix", || {
                    Ok::<i32, String>(doctor_ops::doctor(&app, json, fix))
                }) {
                    Ok(code) => code,
                    Err(e) => fail(e),
                }
            } else {
                doctor_ops::doctor(&app, json, fix)
            }
        }

        Command::Autostart { action } => finish(match action {
            AutostartAction::Enable => {
                locked(&app, "nyams autostart enable", || autostart::enable(&app))
            }
            AutostartAction::Disable => {
                locked(&app, "nyams autostart disable", || autostart::disable(&app))
            }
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

/// `__complete-services`: never load config, never error. Install
/// dir resolution is exactly `App::load`'s (NYAMS_INSTALL_DIR wins,
/// empty counts as unset, `INSTALL_DIRECTORY` in `.env` is not a
/// redirect) — completion must offer the services of the install
/// the command will actually act on. Unresolvable = no completions,
/// never a CWD-relative compose file.
fn complete_service_names() -> Vec<String> {
    complete_service_names_from(
        std::env::var_os("NYAMS_INSTALL_DIR"),
        std::env::var_os("HOME"),
    )
}

fn complete_service_names_from(
    nyams_install_dir: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Vec<String> {
    let Ok(install_dir) = App::resolve_install_dir(nyams_install_dir, home) else {
        return Vec::new();
    };
    compose_service_names(&install_dir.join("podman-compose.yml"))
}

/// Bare `nyams` exit: a failed stack start stays a failure (exit 1)
/// even though the dashboard opened anyway and later exited cleanly.
fn bare_exit(start_failed: bool, serve_result: Result<(), String>) -> i32 {
    match serve_result {
        Ok(()) if start_failed => exit::FAILURE,
        Ok(()) => exit::OK,
        Err(e) => fail(e),
    }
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
    use super::{bare_exit, complete_service_names_from, format_error};
    use nyams_cli::exit;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-app-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bare_exit_keeps_start_failure_a_failure() {
        assert_eq!(bare_exit(false, Ok(())), exit::OK);
        // Dashboard opened anyway and exited cleanly: still exit 1.
        assert_eq!(bare_exit(true, Ok(())), exit::FAILURE);
        assert_eq!(bare_exit(false, Err("bind failed".into())), exit::FAILURE);
        assert_eq!(bare_exit(true, Err("bind failed".into())), exit::FAILURE);
    }

    #[test]
    fn completion_resolves_install_dir_like_load() {
        let root = tmp("complete");
        let custom = root.join("custom");
        let default_install = root.join(".config/nyams");
        std::fs::create_dir_all(&custom).unwrap();
        std::fs::create_dir_all(&default_install).unwrap();
        std::fs::write(
            custom.join("podman-compose.yml"),
            "services:\n  sonarr:\n    image: x\n",
        )
        .unwrap();
        std::fs::write(
            default_install.join("podman-compose.yml"),
            "services:\n  radarr:\n    image: x\n",
        )
        .unwrap();
        let home = Some(root.clone().into_os_string());
        // NYAMS_INSTALL_DIR wins over the default install.
        assert_eq!(
            complete_service_names_from(
                Some(custom.clone().into_os_string()),
                home.clone()
            ),
            vec!["sonarr".to_string()]
        );
        // Empty NYAMS_INSTALL_DIR = unset (was: read ./podman-compose.yml).
        assert_eq!(
            complete_service_names_from(Some(OsString::new()), home),
            vec!["radarr".to_string()]
        );
        // Nothing names an install: silent empty, never an error
        // and never a CWD guess.
        assert!(complete_service_names_from(None, None).is_empty());
        assert!(
            complete_service_names_from(Some(OsString::new()), Some(OsString::new()))
                .is_empty()
        );
    }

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
