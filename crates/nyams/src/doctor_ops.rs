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
fn ps_snapshot(app: &App) -> String {
    let argv: Vec<String> = [
        "podman",
        "ps",
        "-a",
        "--format",
        "{{.Names}}\\t{{.State}}\\t{{.Networks}}\\t{{.Ports}}",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    match app.podman.run(&argv, None, TIMEOUT_PS) {
        Ok(out) if out.stdout.trim().is_empty() => "\n".to_string(),
        Ok(out) => out.stdout,
        Err(_) => String::new(),
    }
}

pub fn outcomes(app: &App) -> Vec<nyams_doctor::doctor::Outcome> {
    let env_raw = std::fs::read_to_string(&app.env_path).unwrap_or_default();
    // Doctor's own parser: last value wins, duplicates left for env lint
    // to report from env_raw. Unknown keys stay visible to env.unknown.
    let (env, _dups) = doctor::config::parse_env(&env_raw);
    let compose_raw = std::fs::read_to_string(app.compose_path()).unwrap_or_default();
    let ctx = Ctx {
        install_dir: app.install_dir.clone(),
        env,
        env_raw,
        compose_raw,
        ps_snapshot: ps_snapshot(app),
        // Loopback probes run in parallel; 2s each bounds the total.
        probe_timeout: Duration::from_secs(2),
    };
    doctor::run_all(&ctx, &doctor::registry())
}

/// `nyams doctor [--json] [--fix]`. Exit 1 iff any FAIL (WARN passes).
/// `--fix` applies only the two deterministic fixes — disable
/// Watchtower in config + save, regenerate compose from config —
/// then re-runs every check against the new on-disk state. It never
/// restarts containers, edits service config, or touches credentials;
/// anything else stays a reported fix for the user to run.
pub fn doctor(app: &App, json: bool, fix: bool) -> i32 {
    if fix {
        for note in apply_fixes(app) {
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
    doctor::exit_code(&out)
}

fn apply_fixes(app: &App) -> Vec<String> {
    let mut notes = Vec::new();
    if !app.env_path.exists() {
        notes.push(format!(
            "no .env at {}; run nyams install first, nothing fixed",
            app.env_path.display()
        ));
        return notes;
    }

    // Fix 1: Watchtower off in config + save. Only rewrite .env when
    // it was actually on; an already-off config is left byte-identical.
    let mut cfg = app.cfg.clone();
    if cfg.watchtower_enabled {
        cfg.watchtower_enabled = false;
        match cfg.save(&app.env_path) {
            Ok(_) => notes.push(
                "disabled Watchtower (WATCHTOWER_ENABLED=false) in .env; \
                 run nyams restart to apply (recreates containers without it)"
                    .to_string(),
            ),
            Err(e) => notes.push(format!("could not save .env with Watchtower disabled: {e}")),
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
                Err(e) => notes.push(format!(
                    "could not write {}: {e}",
                    app.compose_path().display()
                )),
            }
        }
        Err(e) => notes.push(format!("compose not regenerated: {e}")),
    }
    notes
}

