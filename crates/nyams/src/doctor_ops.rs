//! Doctor wiring: build the shared `Ctx` once from on-disk state
//! (.env raw + parsed, compose raw, one `podman ps` snapshot), run the
//! registry, render. Doctor diagnoses what is on disk, so `outcomes`
//! reads the files fresh instead of trusting `app.cfg` (which may be
//! stale after `--fix` rewrites .env in the same process).

use std::collections::BTreeSet;
use std::time::Duration;

use nyams_compose::{Config as ComposeConfig, Layout, MediaService, Mode as ComposeMode};
use nyams_config::{atomic_write, Config, Mode};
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
                 takes effect on next nyams restart"
                    .to_string(),
            ),
            Err(e) => notes.push(format!("could not save .env with Watchtower disabled: {e}")),
        }
    }

    // Fix 2: regenerate compose from the (fixed) config. Custom
    // services live in custom-services.yml, which this path does not
    // parse; regenerating without them would silently drop them from
    // the stack, so refuse and point at the dashboard re-save instead.
    let custom = app.install_dir.join("custom-services.yml");
    if std::fs::read_to_string(&custom).is_ok_and(|s| !s.trim().is_empty()) {
        notes.push(
            "compose not regenerated: custom-services.yml present and doctor --fix \
             would drop custom services; re-save setup in dashboard instead"
                .to_string(),
        );
        return notes;
    }
    match nyams_compose::render(&compose_config(app, &cfg)) {
        Ok(rendered) => {
            for w in &rendered.warnings {
                notes.push(format!("compose warning: {w}"));
            }
            match atomic_write(&app.compose_path(), &rendered.compose_yaml) {
                Ok(true) => notes.push(format!(
                    "regenerated {}; run nyams restart to apply",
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

fn mode(enabled: bool, mode: Mode) -> ComposeMode {
    match (enabled, mode) {
        (false, _) => ComposeMode::Disabled,
        (true, Mode::Local) => ComposeMode::Local,
        (true, Mode::External) => ComposeMode::External,
    }
}

/// Preserve the install-id label already in the compose file so a
/// regeneration does not orphan the running containers' identity;
/// otherwise derive a stable one from the install dir (FNV-1a).
fn install_id(app: &App) -> String {
    if let Ok(raw) = std::fs::read_to_string(app.compose_path()) {
        for line in raw.lines() {
            if let Some(v) = line.trim().strip_prefix("nyams.install-id:") {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty()
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                {
                    return v.to_string();
                }
            }
        }
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in app.install_dir.to_string_lossy().bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("nyams-{hash:016x}")
}

/// Map typed config onto the compose generator's input. Fields with
/// no .env key (layout, LAN opt-ins, custom services) take the only
/// values config can express today; custom services are guarded in
/// `apply_fixes` rather than silently dropped here.
fn compose_config(app: &App, cfg: &Config) -> ComposeConfig {
    let media_service =
        if cfg.media_server_enabled && cfg.media_server_mode == Mode::Local {
            match cfg.media_service.as_str() {
                "silo" => MediaService::Silo,
                "plex" => MediaService::Plex,
                _ => MediaService::Jellyfin,
            }
        } else {
            MediaService::None
        };
    ComposeConfig {
        media_directory: cfg.media_directory.to_string_lossy().into_owned(),
        install_directory: app.install_dir.to_string_lossy().into_owned(),
        install_id: install_id(app),
        puid: cfg.puid,
        pgid: cfg.pgid,
        tz: cfg.tz.clone(),
        // Python semantics: podman not answering = not rootless.
        rootless: app.podman.is_rootless().unwrap_or(false),
        media_service,
        sonarr: mode(cfg.sonarr_enabled, cfg.sonarr_mode),
        radarr: mode(cfg.radarr_enabled, cfg.radarr_mode),
        lidarr: mode(cfg.lidarr_enabled, cfg.lidarr_mode),
        bazarr: mode(cfg.bazarr_enabled, cfg.bazarr_mode),
        prowlarr: mode(cfg.prowlarr_enabled, cfg.prowlarr_mode),
        qbittorrent: mode(cfg.qbittorrent_enabled, cfg.qbittorrent_mode),
        sabnzbd: mode(cfg.sabnzbd_enabled, cfg.sabnzbd_mode),
        flaresolverr: mode(cfg.flaresolverr_enabled, cfg.flaresolverr_mode),
        seerr: cfg.seerr_enabled,
        unpackerr: cfg.unpackerr_enabled,
        recyclarr: cfg.recyclarr_enabled,
        watchtower: cfg.watchtower_enabled,
        use_vpn: cfg.use_vpn,
        use_prowlarr_vpn: cfg.use_prowlarr_vpn,
        vpn_has_credentials: (!cfg.vpn_user.is_empty() && !cfg.vpn_password.is_empty())
            || !cfg.wireguard_private_key.is_empty(),
        layout: Layout::Trash,
        lan_services: BTreeSet::new(),
        dashboard_port: cfg.dashboard_port,
        image_overrides: cfg.image_overrides.clone(),
        custom_services: Vec::new(),
        disabled_custom_services: cfg
            .custom_services_disabled
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        external_qbit_save_path: if cfg.qbittorrent_mode == Mode::External
            && !cfg.qbittorrent_external_remote_path.is_empty()
        {
            Some(cfg.qbittorrent_external_remote_path.clone())
        } else {
            None
        },
    }
}
