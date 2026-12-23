use nyams_cli::*;

fn p(args: &[&str]) -> Result<Command, UsageError> { parse(args.iter().copied()) }

#[test]
fn bare_is_not_help() { assert_eq!(p(&[]).unwrap(), Command::Bare); }

#[test]
fn version_forms_and_no_silent_ignore() {
    assert_eq!(p(&["-v"]).unwrap(), Command::Version);
    assert_eq!(p(&["--version"]).unwrap(), Command::Version);
    assert!(p(&["-v", "start"]).is_err()); // Python silently ignored start
    assert!(version_line().starts_with("NYAMS version: "));
}

#[test]
fn all_16_parity_commands_parse() {
    for name in ["install","sync-prowlarr","start","stop","restart","remove",
                 "destroy","status","recycle","check-vpn","backup","update","doctor"] {
        assert!(p(&[name]).is_ok(), "{name}");
    }
    assert!(p(&["dashboard"]).is_ok());
    assert!(p(&["restore", "x.tar.gz"]).is_ok());
    assert!(p(&["logs", "sonarr"]).is_ok());
}

#[test]
fn dashboard_port_range_and_browser_flags() {
    assert_eq!(p(&["dashboard", "--port", "8765"]).unwrap(),
        Command::Dashboard { port: Some(8765), open_browser: true });
    assert_eq!(p(&["dashboard", "--port=9000", "--no-browser"]).unwrap(),
        Command::Dashboard { port: Some(9000), open_browser: false });
    assert_eq!(p(&["dashboard", "--open-browser"]).unwrap(),
        Command::Dashboard { port: None, open_browser: true });
    for bad in ["0", "65536", "-1", "abc"] {
        assert!(p(&["dashboard", "--port", bad]).is_err(), "{bad}");
    }
    assert!(p(&["dashboard", "--port"]).is_err());
    assert!(p(&["dashboard", "--bogus"]).is_err());
}

#[test]
fn service_commands_variadic() {
    assert_eq!(p(&["restart", "sonarr", "radarr"]).unwrap(),
        Command::Restart { services: vec!["sonarr".into(), "radarr".into()] });
    assert_eq!(p(&["start"]).unwrap(), Command::Start { services: vec![] });
    assert!(p(&["start", "--force"]).is_err());
}

#[test]
fn backup_precedence_verify_list_create() {
    let c = p(&["backup", "--list", "--verify", "x.tgz", "--media", "/tmp"]).unwrap();
    assert_eq!(c.backup_mode(), Some(BackupMode::Verify));
    assert_eq!(p(&["backup", "--list"]).unwrap().backup_mode(), Some(BackupMode::List));
    assert_eq!(p(&["backup"]).unwrap().backup_mode(), Some(BackupMode::Create));
    assert!(p(&["backup", "a", "b"]).is_err());
}

#[test]
fn restore_and_logs_require_positional() {
    assert!(p(&["restore"]).is_err());
    assert!(p(&["logs"]).is_err());
    assert_eq!(p(&["restore", "x.tgz", "--yes"]).unwrap(),
        Command::Restore { file: "x.tgz".into(), yes: true });
    assert_eq!(p(&["logs", "sonarr"]).unwrap(),
        Command::Logs { service: "sonarr".into(), follow: true, tail: None });
    assert_eq!(p(&["logs", "sonarr", "--no-follow", "--tail", "50"]).unwrap(),
        Command::Logs { service: "sonarr".into(), follow: false, tail: Some(50) });
    assert!(p(&["logs", "sonarr", "--tail", "x"]).is_err());
}

#[test]
fn destructive_yes_flags() {
    assert_eq!(p(&["remove"]).unwrap(), Command::Remove { yes: false });
    assert_eq!(p(&["destroy", "--yes", "--media"]).unwrap(),
        Command::Destroy { yes: true, media: true });
    assert!(p(&["remove", "--media"]).is_err());
}

#[test]
fn unknown_command_suggests() {
    let e = p(&["sonar"]).unwrap_err().to_string();
    assert!(e.contains("unknown command 'sonar'"), "{e}");
    let e = p(&["restar"]).unwrap_err().to_string();
    assert!(e.contains("did you mean 'restart'"), "{e}");
    assert!(p(&["--bogus"]).is_err());
    assert!(p(&["install", "extra"]).is_err());
}

#[test]
fn help_topics() {
    assert_eq!(p(&["--help"]).unwrap(), Command::Help { topic: None });
    assert_eq!(p(&["dashboard", "--help"]).unwrap(),
        Command::Help { topic: Some("dashboard".into()) });
    assert_eq!(p(&["help", "backup"]).unwrap(),
        Command::Help { topic: Some("backup".into()) });
    assert!(p(&["help", "nope"]).is_err());
    let main = help_text(None);
    assert!(main.contains("Yet Another Media Server"));
    assert!(!main.contains("Python Yet"));
    assert!(main.contains("8765"));
    assert!(help_text(Some("destroy")).contains("DATA LOSS"));
    assert!(help_text(Some("backup")).contains("verify > --list > create")
        || help_text(Some("backup")).contains("verify"));
}

#[test]
fn autostart_and_completions() {
    assert_eq!(p(&["autostart"]).unwrap(),
        Command::Autostart { action: AutostartAction::Status });
    assert_eq!(p(&["autostart", "enable"]).unwrap(),
        Command::Autostart { action: AutostartAction::Enable });
    assert!(p(&["autostart", "bogus"]).is_err());
    assert_eq!(p(&["completions", "fish"]).unwrap(),
        Command::Completions { shell: Shell::Fish });
    assert!(p(&["completions"]).is_err());
    assert!(p(&["completions", "powershell"]).is_err());
    assert!(completion_script(Shell::Fish).contains("__complete-services"));
    assert!(completion_script(Shell::Fish).contains("complete -c nyams"));
    assert!(completion_script(Shell::Bash).contains("complete -F _nyams nyams"));
    assert!(completion_script(Shell::Zsh).contains("#compdef nyams"));
}

#[test]
fn doctor_flags() {
    assert_eq!(p(&["doctor"]).unwrap(), Command::Doctor { json: false, fix: false });
    assert_eq!(p(&["doctor", "--json", "--fix"]).unwrap(),
        Command::Doctor { json: true, fix: true });
}

#[test]
fn validate_services_did_you_mean() {
    let known = vec!["sonarr".to_string(), "radarr".to_string()];
    assert!(validate_services(&p(&["restart", "sonarr"]).unwrap(), &known).is_ok());
    let e = validate_services(&p(&["restart", "sonar"]).unwrap(), &known)
        .unwrap_err().to_string();
    assert!(e.contains("did you mean 'sonarr'"), "{e}");
    // no compose yet: pass-through, no false rejection
    assert!(validate_services(&p(&["restart", "anything"]).unwrap(), &[]).is_ok());
    assert!(validate_services(&p(&["logs", "nope"]).unwrap(), &known).is_err());
}

#[test]
fn compose_service_names() {
    let yaml = "services:\n  sonarr:\n    image: x\n    ports:\n      - \"8989:8989\"\n  radarr:\n    image: y\nvolumes:\n  data:\n";
    assert_eq!(service_names_from_compose(yaml), vec!["radarr", "sonarr"]);
    assert!(service_names_from_compose("").is_empty());
    assert!(service_names_from_compose("garbage\n  x:\n").is_empty());
    let quoted = "services:\n  \"my-svc\":\n    image: z\n";
    assert_eq!(service_names_from_compose(quoted), vec!["my-svc"]);
}

#[test]
fn confirm_semantics() {
    assert_eq!(confirm_answer(Some("y"), false), Confirm::Proceed);
    assert_eq!(confirm_answer(Some("YES"), false), Confirm::Proceed);
    assert_eq!(confirm_answer(Some(""), false), Confirm::Cancelled);
    assert_eq!(confirm_answer(None, false), Confirm::Cancelled); // EOF, no traceback
    assert_eq!(confirm_answer(None, true), Confirm::Proceed); // --yes
    assert_eq!(typed_confirm(Some("destroy"), "destroy"), Confirm::Proceed);
    assert_eq!(typed_confirm(Some("yes"), "destroy"), Confirm::Cancelled);
}

#[test]
fn exit_codes() {
    assert_eq!((exit::OK, exit::FAILURE, exit::USAGE), (0, 1, 2));
}

#[test]
fn extras_bool_eq_and_duplicates_rejected() {
    // Extras after help/version forms are never silently ignored.
    for args in [
        vec!["-h", "extra"],
        vec!["--help", "start"],
        vec!["help", "start", "extra"],
        vec!["start", "--help", "x"],
        vec!["__complete-services", "x"],
    ] {
        assert!(p(&args).is_err(), "{args:?}");
    }
    // Boolean flags take no =value, uniformly.
    for args in [
        vec!["dashboard", "--no-browser=x"],
        vec!["dashboard", "--open-browser=true"],
        vec!["backup", "--media=x"],
        vec!["backup", "--list=x"],
        vec!["destroy", "--yes=true"],
        vec!["destroy", "--media=1"],
        vec!["restore", "x.tgz", "--yes=true"],
        vec!["logs", "sonarr", "--no-follow=x"],
        vec!["doctor", "--json=x"],
        vec!["doctor", "--fix=x"],
    ] {
        assert!(p(&args).is_err(), "{args:?}");
    }
    // Duplicate value options are errors, not last-wins.
    assert!(p(&["dashboard", "--port", "1", "--port", "2"]).is_err());
    assert!(p(&["dashboard", "--port=1", "--port=2"]).is_err());
    assert!(p(&["logs", "sonarr", "--tail", "1", "--tail", "2"]).is_err());
    assert!(p(&["backup", "--verify", "a", "--verify", "b"]).is_err());
}

#[test]
fn double_dash_and_tail_bounds() {
    // `--` makes dash-named positionals possible.
    assert_eq!(
        p(&["restore", "--", "-backup.tgz"]).unwrap(),
        Command::Restore { file: "-backup.tgz".into(), yes: false }
    );
    assert_eq!(
        p(&["restore", "--yes", "--", "-backup.tgz"]).unwrap(),
        Command::Restore { file: "-backup.tgz".into(), yes: true }
    );
    assert_eq!(
        p(&["start", "--", "-weird-service"]).unwrap(),
        Command::Start { services: vec!["-weird-service".into()] }
    );
    assert_eq!(
        p(&["logs", "--", "-weird"]).unwrap(),
        Command::Logs { service: "-weird".into(), follow: true, tail: None }
    );
    assert!(p(&["restore", "--", "a", "b"]).is_err());
    // Tail bounds: 1..=10000.
    assert!(p(&["logs", "sonarr", "--tail", "0"]).is_err());
    assert!(p(&["logs", "sonarr", "--tail", "10001"]).is_err());
    assert!(p(&["logs", "sonarr", "--tail", "999999999"]).is_err());
    assert_eq!(
        p(&["logs", "sonarr", "--tail", "10000"]).unwrap(),
        Command::Logs { service: "sonarr".into(), follow: true, tail: Some(10000) }
    );
    assert_eq!(MAX_LOG_TAIL, 10_000);
}

#[test]
fn completions_cover_flags() {
    let bash = completion_script(Shell::Bash);
    // logs case must be reachable (not shadowed by the service case)
    // and offer its flags.
    assert!(bash.contains("--follow --no-follow --tail"), "{bash}");
    assert!(bash.contains("--yes --media"), "{bash}");
    let fish = completion_script(Shell::Fish);
    assert!(fish.contains("destroy' -l media"), "{fish}");
    let zsh = completion_script(Shell::Zsh);
    assert!(zsh.contains("--json"), "{zsh}");
    assert!(zsh.contains("--tail"), "{zsh}");
}
