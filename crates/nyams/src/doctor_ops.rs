//! Doctor wiring: build the shared `Ctx` once from on-disk state
//! (.env raw + parsed, compose raw, one `podman ps` snapshot), run the
//! registry, render. Doctor diagnoses what is on disk, so `outcomes`
//! reads the files fresh instead of trusting `app.cfg` (which may be
//! stale after `--fix` rewrites .env in the same process).

use std::time::Duration;

use nyams_config::atomic_write;
use nyams_doctor::doctor::{self, Ctx};
use nyams_podman::TIMEOUT_PS;

use crate::App;

/// One `podman ps -a` snapshot in the tab format
/// `doctor::containers::parse_ps` expects:
/// `{{.Names}}\t{{.State}}\t{{.Networks}}\t{{.Ports}}`
/// (podman expands the literal `\t` in the format string).
/// Podman unreachable/absent -> empty snapshot -> containers SKIP
/// (the podman.present check FAILs with the reason). Podman answering
/// with zero containers -> "\n": non-empty, zero rows, so the check
/// FAILs "no nyams containers exist" instead of skipping.
/// (snapshot, pause_error): pause_error is the ps stderr only when
/// it is the rootless pause-process/corrupt-state class, so doctor
/// can FAIL `podman.pause` with the migrate guidance instead of a
/// misleading podman.present PASS + containers SKIP. Other ps
/// failures keep the empty snapshot (containers SKIP; the
/// podman.present check FAILs with the reason).
fn ps_snapshot(app: &App) -> (String, String) {
    let mut argv: Vec<String> = vec![app.podman.binary().to_string_lossy().into_owned()];
    argv.extend(
        ["ps", "-a", "--format", "{{.Names}}\\t{{.State}}\\t{{.Networks}}\\t{{.Ports}}"]
            .iter()
            .map(|s| (*s).to_string()),
    );
    match app.podman.run(&argv, None, TIMEOUT_PS) {
        Ok(out) if out.stdout.trim().is_empty() => ("\n".to_string(), String::new()),
        Ok(out) => (out.stdout, String::new()),
        Err(e) if e.is_pause_process_failure() => {
            (String::new(), e.detail().trim().to_string())
        }
        Err(_) => (String::new(), String::new()),
    }
}

pub fn outcomes(app: &App) -> Vec<nyams_doctor::doctor::Outcome> {
    let env_raw = std::fs::read_to_string(&app.env_path).unwrap_or_default();
    // Doctor's own parser: last value wins, duplicates left for env lint
    // to report from env_raw. Unknown keys stay visible to env.unknown.
    let (env, _dups) = doctor::config::parse_env(&env_raw);
    let compose_raw = std::fs::read_to_string(app.compose_path()).unwrap_or_default();
    let (ps_snapshot, podman_pause_error) = ps_snapshot(app);
    let ctx = Ctx {
        install_dir: app.install_dir.clone(),
        env,
        env_raw,
        compose_raw,
        ps_snapshot,
        podman_pause_error,
        // Loopback probes run in parallel; 2s each bounds the total.
        probe_timeout: Duration::from_secs(2),
    };
    doctor::run_all(&ctx, &doctor::registry())
}

/// `nyams doctor [--json] [--fix]`. Exit 1 iff any FAIL (WARN passes)
/// or a `--fix` repair itself failed. `--fix` applies only the two
/// deterministic fixes — disable legacy Watchtower in `.env` + save,
/// regenerate compose from config — then re-runs every check against
/// the new on-disk state. Watchtower is removed, not opt-in:
/// `WATCHTOWER_ENABLED`/`WATCHTOWER_OPT_IN` in `.env` never bring it
/// back, and `--fix` clears both. It never restarts containers,
/// edits service config, or touches credentials; anything else stays
/// a reported fix for the user to run.
pub fn doctor(app: &App, json: bool, fix: bool) -> i32 {
    let mut fix_failed = false;
    if fix {
        let (notes, failed) = apply_fixes(app);
        fix_failed = failed;
        for note in notes {
            // Fix notes must not corrupt --json stdout.
            if json {
                eprintln!("doctor --fix: {note}");
            } else {
                println!("doctor --fix: {note}");
            }
        }
    }
    let out = outcomes(app);
    if json {
        println!("{}", doctor::render::render_json(&out));
    } else {
        print!("{}", doctor::render::render_text(&out, false));
    }
    doctor_exit(doctor::exit_code(&out), fix_failed)
}

/// A failed repair is a failed command even when the checks that
/// happen to run afterwards pass (e.g. compose could not be written
/// but the stale compose on disk still passes its checks).
fn doctor_exit(checks_code: i32, fix_failed: bool) -> i32 {
    if fix_failed && checks_code == 0 {
        1
    } else {
        checks_code
    }
}

/// Last-wins truthiness of `key` in raw `.env` text, mirroring the
/// config parser's bool cast and duplicate handling. Doctor --fix
/// must look at the file, not only in-memory config: config load
/// already migrates a legacy `WATCHTOWER_ENABLED=true` (no opt-in)
/// to false in memory, so checking `cfg.watchtower_enabled` alone
/// left the file saying `true` forever and doctor kept failing it.
fn env_flag_true(env_raw: &str, key: &str) -> bool {
    let mut value = false;
    for line in env_raw.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        // The config grammar allows a leading `export `.
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ => line,
        };
        if let Some(rest) = line.strip_prefix(key) {
            if let Some(raw) = rest.trim_start().strip_prefix('=') {
                let raw = raw.trim();
                // Quoted value, or first token (an unquoted inline
                // comment may follow: `true # legacy`).
                let raw = if let Some(quoted) = raw
                    .strip_prefix('"')
                    .and_then(|r| r.split('"').next())
                    .or_else(|| raw.strip_prefix('\'').and_then(|r| r.split('\'').next()))
                {
                    quoted
                } else {
                    raw.split_whitespace().next().unwrap_or("")
                };
                value = matches!(
                    raw.to_ascii_lowercase().as_str(),
                    "true" | "on" | "yes" | "1"
                );
            }
        }
    }
    value
}

/// Apply the deterministic fixes; returns (notes, any_fix_failed).
fn apply_fixes(app: &App) -> (Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut failed = false;
    if !app.env_path.exists() {
        notes.push(format!(
            "no .env at {}; run nyams install first, nothing fixed",
            app.env_path.display()
        ));
        return (notes, true);
    }

    // Fix 1: legacy Watchtower off in .env + save. Watchtower is
    // removed, so both the enable flag and the old opt-in marker are
    // cleared whenever either is true on disk (or in memory). Only
    // rewrite .env when one was actually on; an already-off config
    // is left byte-identical.
    let mut cfg = app.cfg.clone();
    let env_raw = std::fs::read_to_string(&app.env_path).unwrap_or_default();
    if cfg.watchtower_enabled
        || cfg.watchtower_opt_in
        || env_flag_true(&env_raw, "WATCHTOWER_ENABLED")
        || env_flag_true(&env_raw, "WATCHTOWER_OPT_IN")
    {
        cfg.watchtower_enabled = false;
        cfg.watchtower_opt_in = false;
        match cfg.save(&app.env_path) {
            Ok(_) => notes.push(
                "disabled legacy Watchtower (WATCHTOWER_ENABLED=false, \
                 WATCHTOWER_OPT_IN=false) in .env; it is removed, not \
                 opt-in — run nyams restart to remove its container, \
                 and nyams update for image updates"
                    .to_string(),
            ),
            Err(e) => {
                failed = true;
                notes.push(format!(
                    "could not save .env with Watchtower disabled: {e}"
                ));
            }
        }
    }

    // Fix 2: regenerate compose from the (fixed) config via the one
    // shared mapping (stack::compose_config_for): detected layout,
    // LAN opt-ins and custom-services.yml are wired exactly as on
    // start, so regeneration cannot drop custom services. An invalid
    // custom-services.yml is reported, not silently skipped.
    let rendered = crate::stack::compose_config_for(app, &cfg)
        .and_then(|c| nyams_compose::render(&c).map_err(|e| e.to_string()));
    match rendered {
        Ok(rendered) => {
            for w in &rendered.warnings {
                notes.push(format!("compose warning: {w}"));
            }
            match atomic_write(&app.compose_path(), &rendered.compose_yaml) {
                Ok(true) => notes.push(format!(
                    "regenerated {}; run nyams restart to apply (recreates \
                     containers with the new compose/env)",
                    app.compose_path().display()
                )),
                Ok(false) => notes.push("compose already up to date".to_string()),
                Err(e) => {
                    failed = true;
                    notes.push(format!(
                        "could not write {}: {e}",
                        app.compose_path().display()
                    ));
                }
            }
        }
        Err(e) => {
            failed = true;
            notes.push(format!("compose not regenerated: {e}"));
        }
    }
    (notes, failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp_app(tag: &str) -> (App, PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-doctor-ops-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "Asia/Tehran".into(),
        };
        let mut cfg = nyams_config::Config::defaults(&ctx);
        cfg.media_directory = dir.join("media");
        cfg.install_directory = dir.clone();
        let app = App {
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::for_install(dir.clone()),
            cfg,
            install_dir: dir.clone(),
        };
        (app, dir)
    }

    #[test]
    fn env_flag_true_last_wins_and_ignores_comments() {
        assert!(env_flag_true("WATCHTOWER_ENABLED=true\n", "WATCHTOWER_ENABLED"));
        assert!(env_flag_true(
            "WATCHTOWER_ENABLED=\"yes\"\n",
            "WATCHTOWER_ENABLED"
        ));
        assert!(!env_flag_true(
            "WATCHTOWER_ENABLED=true\nWATCHTOWER_ENABLED=false\n",
            "WATCHTOWER_ENABLED"
        ));
        assert!(!env_flag_true(
            "# WATCHTOWER_ENABLED=true\nWATCHTOWER_OPT_IN=true\n",
            "WATCHTOWER_ENABLED"
        ));
        assert!(env_flag_true(
            "export WATCHTOWER_ENABLED=true\n",
            "WATCHTOWER_ENABLED"
        ));
        assert!(env_flag_true(
            "WATCHTOWER_ENABLED=true # legacy\n",
            "WATCHTOWER_ENABLED"
        ));
        // A longer key sharing the prefix is not this key.
        assert!(!env_flag_true(
            "WATCHTOWER_ENABLED_EXTRA=true\n",
            "WATCHTOWER_ENABLED"
        ));
    }

    #[test]
    fn fix_clears_watchtower_flags_still_true_on_disk() {
        // Config load migrates legacy true -> false in memory; the
        // file still says true + opt-in. --fix must persist both
        // false (Watchtower is removed, not opt-in), not skip the
        // save because in-memory cfg already looks off.
        let (app, dir) = tmp_app("watchtower-disk");
        assert!(!app.cfg.watchtower_enabled && !app.cfg.watchtower_opt_in);
        std::fs::write(
            dir.join(".env"),
            "WATCHTOWER_ENABLED=true\nWATCHTOWER_OPT_IN=true\n",
        )
        .unwrap();
        let (notes, failed) = apply_fixes(&app);
        assert!(!failed, "{notes:?}");
        assert!(
            notes.iter().any(|n| n.contains("removed, not opt-in")),
            "{notes:?}"
        );
        let env = std::fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("WATCHTOWER_ENABLED=\"false\""), "{env}");
        assert!(env.contains("WATCHTOWER_OPT_IN=\"false\""), "{env}");
        assert!(!env_flag_true(&env, "WATCHTOWER_ENABLED"));
        assert!(!env_flag_true(&env, "WATCHTOWER_OPT_IN"));
        // Compose regenerated without Watchtower.
        let compose = std::fs::read_to_string(dir.join("podman-compose.yml")).unwrap();
        assert!(!compose.contains("watchtower"), "{compose}");
    }

    #[test]
    fn fix_failure_is_reported_and_forces_exit_1() {
        assert_eq!(doctor_exit(0, false), 0);
        assert_eq!(doctor_exit(0, true), 1);
        assert_eq!(doctor_exit(1, false), 1);
        assert_eq!(doctor_exit(1, true), 1);

        // No .env: nothing fixed is a failed fix, not a quiet pass.
        let (app, _dir) = tmp_app("no-env");
        let (notes, failed) = apply_fixes(&app);
        assert!(failed, "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("nothing fixed")), "{notes:?}");

        // Compose path is a directory: the write fails and --fix
        // must say so via the failure flag (exit 1), even if the
        // checks afterwards would pass on the stale state.
        let (app, dir) = tmp_app("compose-dir");
        std::fs::write(dir.join(".env"), "WATCHTOWER_ENABLED=false\n").unwrap();
        std::fs::create_dir_all(dir.join("podman-compose.yml")).unwrap();
        let (notes, failed) = apply_fixes(&app);
        assert!(failed, "{notes:?}");
        assert!(
            notes.iter().any(|n| n.contains("could not write")),
            "{notes:?}"
        );
    }

    #[test]
    fn pause_process_ps_failure_is_doctor_fail_and_fix_never_migrates() {
        use std::os::unix::fs::PermissionsExt;
        let (mut app, dir) = tmp_app("pause");
        std::fs::write(dir.join(".env"), "WATCHTOWER_ENABLED=false\n").unwrap();
        let script = dir.join("podman");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}/calls.log\"\n\
                 case \"$1\" in\n\
                 \x20 --version) echo 'podman version 5.3.1';;\n\
                 \x20 ps) echo '{}' >&2; exit 125;;\n\
                 \x20 *) echo \"direct ok: $@\";;\n\
                 esac\n",
                dir.display(),
                nyams_podman::PAUSE_PROCESS_FIXTURE
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);

        // Snapshot capture classifies the exact fixture.
        let (snapshot, pause_error) = ps_snapshot(&app);
        assert!(snapshot.is_empty());
        assert!(pause_error.contains("conmon.pid"), "{pause_error}");

        let out = outcomes(&app);
        let row = out.iter().find(|o| o.id == "podman.pause").unwrap_or_else(|| {
            panic!("no podman.pause row: {:?}", out.iter().map(|o| &o.id).collect::<Vec<_>>())
        });
        assert_eq!(row.status, doctor::Status::Fail);
        assert!(row.fix.as_deref().unwrap().contains("podman system migrate"));
        assert_eq!(doctor::exit_code(&out), 1);

        // --fix applies only its deterministic fixes; migrate stops
        // every rootless container, so it is never one of them.
        let (_notes, _failed) = apply_fixes(&app);
        let calls = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(!calls.contains("system migrate"), "{calls}");
        assert!(!calls.contains("reboot"), "{calls}");
    }
}

