//! Settings API: read/write the whole configuration as JSON, keyed by
//! `.env` key so the form round-trips.
//!
//! - `config_json`: every non-secret field, plus `<SECRET>_SET: bool` per
//!   secret. Secret values never leave this module, errors included.
//! - `save_json`: partial object of known keys (`{}` deliberately re-saves
//!   and regenerates compose, moving legacy host-network containers to
//!   loopback). Read-only output keys are accepted and ignored. Secrets:
//!   blank = keep, `null` = clear, non-empty = replace; `null` also unsets
//!   the session TTL.
//!
//! Validation is by round-trip through `Config::from_str`, so schema casts
//! are the single source of truth. On top: unknown keys, PUID/PGID 0,
//! port 0, junk timezones, clearing/"changeme"-ing the admin password, and
//! changing INSTALL_DIRECTORY are rejected before anything is written.
//! Then `Config::save` (atomic, 0600, symlink-refusing) and compose
//! regeneration from the new config.
//!
//! One canonical `QBITTORRENT_PASSWORD` in both modes; the legacy external
//! alias is never emitted, a submitted alias maps onto the canonical field
//! (explicit canonical replace/clear wins, blank canonical does not block
//! it), and every save drops the alias from `.env`. Legacy Watchtower is
//! force-migrated off on every save, even if the submission enables it.

use std::path::Path;

use nyams_config::{parse_env, Config, DefaultsCtx};
use serde_json::{json, Map, Value};

use crate::App;

/// Secret keys, mirrored from the config schema (its `entries()` is
/// private) — keep in sync with the schema's secret rows.
const SECRET_KEYS: &[&str] = &[
    "SILO_SECRET_KEY",
    "FERROFIN_ADMIN_PASSWORD",
    "EXTERNAL_PROWLARR_API_KEY",
    "SONARR_EXTERNAL_API_KEY",
    "RADARR_EXTERNAL_API_KEY",
    "LIDARR_EXTERNAL_API_KEY",
    "BAZARR_EXTERNAL_API_KEY",
    "QBITTORRENT_PASSWORD",
    "SABNZBD_API_KEY",
    "RECYCLARR_API_KEY",
    "VPN_PASSWORD",
    "WIREGUARD_PRIVATE_KEY",
    "SONARR_API_KEY",
    "RADARR_API_KEY",
    "PROWLARR_API_KEY",
    "BAZARR_API_KEY",
    "LIDARR_API_KEY",
    "NYAMS_ADMIN_PASSWORD",
    "PROXIES",
    "HOLYARRS_TMDB_TOKEN",
    "HOLYARRS_API_KEY",
    "HOLYARRS_OWNER_PASSWORD",
    "SCRYER_ADMIN_PASSWORD",
    "JELLYFIN_API_KEY",
    "HOLYARRS_OLDAPP_SONARR_KEY",
    "HOLYARRS_OLDAPP_RADARR_KEY",
    "SCRYER_API_KEY",
    // SERVICE_PROXIES is assignments only (service=proxy-name), no
    // credentials: it must round-trip visibly or per-service proxy
    // choices are invisible and clobbered on save (audit R1).
];

const BOOL_KEYS: &[&str] = &[
    "MEDIA_SERVER_ENABLED",
    "PROWLARR_ENABLED",
    "SONARR_ENABLED",
    "RADARR_ENABLED",
    "LIDARR_ENABLED",
    "BAZARR_ENABLED",
    "QBITTORRENT_ENABLED",
    "SABNZBD_ENABLED",
    "FLARESOLVERR_ENABLED",
    "WATCHTOWER_ENABLED",
    "SEERR_ENABLED",
    "UNPACKERR_ENABLED",
    "RECYCLARR_ENABLED",
    "VPN_PORT_FORWARDING",
    "PORT_FORWARDING",
    "USE_VPN",
    "USE_PROWLARR_VPN",
    "USE_SABNZBD_VPN",
    "HOLYARRS_ENABLED",
    "UNARR_ENABLED",
    "SCRYER_ENABLED",
    "SCRYER_SMG_ACK",
    "WATCHTOWER_OPT_IN",
];

/// Integer fields as JSON numbers; session TTL is the only nullable one.
const NUM_KEYS: &[&str] = &[
    "PUID",
    "PGID",
    "NYAMS_DASHBOARD_PORT",
    "NYAMS_DASHBOARD_SESSION_TTL_HOURS",
    "NYAMS_DASHBOARD_TOKEN_TTL_HOURS",
    "JELLYFIN_PORT",
    "FERROFIN_PORT",
    "EMBY_PORT",
    "PLEX_PORT",
    "SILO_PORT",
    "HOLYARRS_PORT",
    "SCRYER_PORT",
];

/// Optional numeric keys where JSON null clears the value.
const NULLABLE_NUM_KEYS: &[&str] = &[
    "NYAMS_DASHBOARD_SESSION_TTL_HOURS",
    "JELLYFIN_PORT",
    "FERROFIN_PORT",
    "EMBY_PORT",
    "PLEX_PORT",
    "SILO_PORT",
    "HOLYARRS_PORT",
    "SCRYER_PORT",
];

const MAX_BODY_BYTES: usize = 256 << 10;

/// Current configuration as JSON, never a secret value. Watchtower is
/// reported disabled even if a legacy `.env` says true — the form must
/// not offer to keep it on.
pub fn config_json(app: &App) -> String {
    let mut cfg = app.cfg.clone();
    cfg.watchtower_enabled = false;
    config_json_cfg(&cfg, None)
}

fn config_json_cfg(cfg: &Config, note: Option<&str>) -> String {
    // Derive from render()+parse_env (entries() is private); secrets are
    // redacted before serialization and exist only in this stack frame.
    let rendered = match cfg.render() {
        Ok(text) => text,
        Err(e) => {
            return json!({ "error": format!("configuration cannot be rendered: {}", e.to_string().trim()) })
                .to_string()
        }
    };
    let outcome = parse_env(&rendered, "config");
    if !outcome.errors.is_empty() {
        // Details could quote value fragments; count only.
        return json!({ "error": format!("configuration does not round-trip ({} parse errors)", outcome.errors.len()) })
            .to_string();
    }
    let value_of = |key: &str| {
        outcome
            .entries
            .iter()
            .find(|e| e.key == key)
            .map(|e| e.value.as_str())
    };

    let mut out = Map::new();
    for &key in Config::known_keys() {
        if SECRET_KEYS.contains(&key) {
            let set = match value_of(key) {
                // "changeme" is a placeholder, not a set password.
                Some(v) if key == "NYAMS_ADMIN_PASSWORD" => !v.is_empty() && v != "changeme",
                Some(v) => !v.is_empty(),
                None => false,
            };
            out.insert(format!("{key}_SET"), Value::Bool(set));
        } else if BOOL_KEYS.contains(&key) {
            out.insert(key.into(), Value::Bool(value_of(key) == Some("true")));
        } else if NUM_KEYS.contains(&key) {
            let v = match value_of(key) {
                Some(raw) => raw
                    .parse::<u64>()
                    .map(|n| json!(n))
                    .unwrap_or_else(|_| Value::String(raw.to_string())),
                None => Value::Null, // unset optional (session TTL)
            };
            out.insert(key.into(), v);
        } else {
            let v = match value_of(key) {
                Some(raw) => Value::String(raw.to_string()),
                None => Value::Null,
            };
            out.insert(key.into(), v);
        }
    }
    // Unknown keys: names only — values may be someone's secret.
    out.insert(
        "_unknown_keys".into(),
        json!(cfg.unknown.iter().map(|(k, _, _)| k).collect::<Vec<_>>()),
    );
    out.insert("_proxy_names".into(), json!(nyams_config::parse_proxies(&cfg.proxies).map(|m| m.keys().cloned().collect::<Vec<_>>()).unwrap_or_default()));
    out.insert("_warnings".into(), json!(cfg.warnings));
    if let Some(note) = note {
        out.insert("_note".into(), Value::String(note.to_string()));
    }
    Value::Object(out).to_string()
}

/// Apply a submission, persist `.env`, regenerate compose, return the new
/// `config_json`. On error nothing is written, except the documented
/// saved-but-regeneration-failed case, which says so.
pub fn save_json(app: &App, body: &[u8]) -> Result<String, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err(format!("settings body exceeds {MAX_BODY_BYTES} bytes"));
    }
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = parsed
        .as_object()
        .ok_or("expected a JSON object of KEY: value settings")?;

    let mut updates: Vec<(&str, String)> = Vec::new(); // (key, env value)
    // Legacy alias resolved after the loop so an explicit canonical update
    // wins regardless of JSON member order.
    let mut legacy_qbit_password: Option<String> = None;
    let mut legacy_qbit_submitted = false;
    let mut errors: Vec<String> = Vec::new();
    for (key, value) in obj {
        let key = key.as_str();
        if matches!(key, "_warnings" | "_unknown_keys" | "_note" | "_proxy_names") {
            continue; // read-only output, round-tripped by the form
        }
        if let Some(base) = key.strip_suffix("_SET") {
            // Legacy alias status: read-only, ignored.
            if SECRET_KEYS.contains(&base)
                || matches!(base, "QBITTORRENT_EXTERNAL_PASSWORD" | "SERVICE_PROXIES")
            {
                if !value.is_boolean() {
                    errors.push(format!("{key} is read-only status (true/false)"));
                }
                continue;
            }
        }
        if key == "QBITTORRENT_EXTERNAL_PASSWORD" {
            // Legacy alias: same secret semantics, applied only without an
            // explicit canonical update.
            legacy_qbit_submitted = true;
            match value {
                Value::Null => legacy_qbit_password = Some(String::new()),
                Value::String(s) if s.is_empty() => {}
                Value::String(s) => legacy_qbit_password = Some(s.clone()),
                _ => errors.push(
                    "QBITTORRENT_EXTERNAL_PASSWORD must be a string or null \
                     (legacy alias of QBITTORRENT_PASSWORD)"
                        .into(),
                ),
            }
            continue;
        }
        if key == "NYAMS_ADMIN_USERNAME" {
            errors.push(
                "NYAMS_ADMIN_USERNAME is not a setting; dashboard login is password-only".into(),
            );
            continue;
        }
        let Some(&known) = Config::known_keys().iter().find(|k| **k == key) else {
            errors.push(format!("unknown setting {key}"));
            continue;
        };
        let secret = SECRET_KEYS.contains(&known);
        match value {
            Value::Null if secret => {
                if known == "NYAMS_ADMIN_PASSWORD" {
                    errors.push(
                        "NYAMS_ADMIN_PASSWORD cannot be cleared; set a new password instead"
                            .into(),
                    );
                } else {
                    updates.push((known, String::new())); // explicit clear
                }
            }
            Value::Null if NULLABLE_NUM_KEYS.contains(&known) => {
                updates.push((known, String::new())); // cast_ttl("") = unset
            }
            Value::Null => errors.push(format!(
                "{known} cannot be null{}",
                if secret { "" } else { "; send a value (empty string clears text fields)" }
            )),
            Value::String(s) if secret && s.is_empty() => {
                // Blank secret = keep. Whitespace is a real password
                // character, not blank.
            }
            Value::String(s) if known == "NYAMS_ADMIN_PASSWORD" && s == "changeme" => {
                errors.push("NYAMS_ADMIN_PASSWORD may not be \"changeme\"".into());
            }
            Value::String(s) => updates.push((known, s.clone())),
            Value::Bool(b) if BOOL_KEYS.contains(&known) => {
                updates.push((known, if *b { "true" } else { "false" }.into()));
            }
            Value::Bool(_) => errors.push(format!("{known} does not take a boolean")),
            Value::Number(n) if NUM_KEYS.contains(&known) => match n.as_i64() {
                // Negatives/overflow are left for the schema cast to reject.
                Some(i) => updates.push((known, i.to_string())),
                None => match n.as_u64() {
                    Some(u) => updates.push((known, u.to_string())),
                    None => errors.push(format!("{known} must be a whole number")),
                },
            },
            Value::Number(_) => errors.push(format!("{known} does not take a number")),
            Value::Array(_) | Value::Object(_) => {
                errors.push(format!("{known} must be a single value, not a list/object"))
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    // Canonical wins over the alias; a blank canonical never landed in
    // `updates`, so it does not block an alias replace/clear.
    if let Some(legacy) = legacy_qbit_password {
        if !updates.iter().any(|(k, _)| *k == "QBITTORRENT_PASSWORD") {
            updates.push(("QBITTORRENT_PASSWORD", legacy));
        }
    }

    // Splice into the current render: preserves comments/unknown keys and
    // keeps untouched secrets byte-identical.
    let rendered = app
        .cfg
        .render()
        .map_err(|e| format!("current configuration cannot be rendered: {}", e.to_string().trim()))?;
    let mut lines: Vec<String> = rendered.lines().map(str::to_string).collect();
    for (key, value) in &updates {
        let quoted = quote(value).map_err(|msg| format!("{key}: {msg}"))?;
        let line = format!("{key}={quoted}");
        match lines
            .iter_mut()
            .find(|l| l.strip_prefix(key).is_some_and(|rest| rest.starts_with('=')))
        {
            Some(slot) => *slot = line,
            None => lines.push(line), // was unset optional
        }
    }
    let merged = lines.join("\n") + "\n";
    let mut new_cfg = Config::from_str(&merged, "settings", &DefaultsCtx::detect())
        .map_err(|e| e.to_string().trim().to_string())?;
    // Legacy Watchtower is removed, not a setting: force off on every
    // save; orphan container removed after regeneration.
    let watchtower_was_enabled = app.cfg.watchtower_enabled
        || new_cfg.watchtower_enabled
        // A submitted/legacy true that load already flipped is still a
        // migration worth noting.
        || updates.iter().any(|(k, v)| {
            *k == "WATCHTOWER_ENABLED"
                && matches!(v.to_ascii_lowercase().as_str(), "true" | "on" | "1" | "yes")
        })
        || app
            .cfg
            .warnings
            .iter()
            .chain(new_cfg.warnings.iter())
            .any(|w| w.contains("WATCHTOWER_ENABLED=true migrated"));
    new_cfg.watchtower_enabled = false;

    let mut errors: Vec<String> = Vec::new();
    if new_cfg.puid == 0 {
        errors.push("PUID=0 would run containers as root; set your user id".into());
    }
    if new_cfg.pgid == 0 {
        errors.push("PGID=0 would run containers as the root group; set your group id".into());
    }
    if new_cfg.dashboard_port == 0 {
        errors.push("NYAMS_DASHBOARD_PORT=0 would pick a random port; set an explicit port 1-65535".into());
    }
    if !valid_tz(&new_cfg.tz) {
        errors.push(format!(
            "TZ={:?} is not a recognised IANA timezone (e.g. Asia/Tehran, Europe/Berlin, UTC)",
            new_cfg.tz
        ));
    }
    if new_cfg.dashboard_host.trim().is_empty()
        || new_cfg.dashboard_host.chars().any(|c| c.is_whitespace() || c == '/')
    {
        errors.push("NYAMS_DASHBOARD_HOST must be a host/IP (e.g. 127.0.0.1)".into());
    }
    if let Err(e) = crate::stack::parse_lan_services(&new_cfg.lan_services) {
        errors.push(e);
    }
    if new_cfg.install_directory != app.cfg.install_directory {
        errors.push(
            "INSTALL_DIRECTORY cannot be changed here; move the install directory and update \
             NYAMS_INSTALL_DIR instead, so config and data move together"
                .into(),
        );
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    new_cfg
        .save(&app.env_path)
        .map_err(|e| format!("cannot save {}: {}", app.env_path.display(), e.to_string().trim()))?;

    let new_app = App {
        cfg: new_cfg.clone(),
        install_dir: app.install_dir.clone(),
        env_path: app.env_path.clone(),
        podman: app.podman.clone(),
    };
    // Provision on configure too: a fresh install saving setup before
    // first start gets keys/password generated and configs pre-seeded.
    let (new_app, provision_notes) = crate::provision::provision(&new_app).map_err(|e| {
        format!(
            "configuration saved to {} but first-run provisioning failed: {e}",
            app.env_path.display()
        )
    })?;
    let new_cfg = new_app.cfg.clone();
    crate::stack::regenerate(&new_app).map_err(|e| {
        format!(
            "configuration saved to {} but compose regeneration failed: {e}; \
             fix the error and re-save — running containers were not changed",
            app.env_path.display()
        )
    })?;

    // Remove the legacy Watchtower container now (label-checked) instead
    // of leaving a socket-holding updater running. Best-effort: config +
    // compose are persisted, so failure is a note, not a failed save.
    let orphan_notes = crate::stack::remove_orphan_watchtower(&new_app);

    let mut note = String::from(
        "Configuration saved and compose regenerated. Restart the stack to apply; \
         Sonarr/Radarr/Lidarr wiring (download clients, path mappings, indexers) \
         reconciles automatically on start — no manual edits in those apps.",
    );
    if watchtower_was_enabled {
        note.push_str(
            " Watchtower was enabled: it is removed, so WATCHTOWER_ENABLED was \
             forced to false and compose regenerated without it; use `nyams update` \
             for image updates.",
        );
    }
    for orphan_note in &orphan_notes {
        note.push(' ');
        note.push_str(orphan_note);
    }
    for provision_note in &provision_notes {
        // Provision's copy of the password note would duplicate it.
        if provision_note.starts_with("info: Unified the qBittorrent password") {
            continue;
        }
        note.push(' ');
        note.push_str(provision_note);
    }
    if app.cfg.legacy_qbittorrent_password_present || legacy_qbit_submitted {
        note.push_str(
            " qBittorrent password unified under QBITTORRENT_PASSWORD \
             (the one canonical field, both modes); the legacy \
             QBITTORRENT_EXTERNAL_PASSWORD duplicate was removed from .env.",
        );
    }
    if new_cfg.dashboard_port != app.cfg.dashboard_port
        || new_cfg.dashboard_host != app.cfg.dashboard_host
        || new_cfg.admin_password != app.cfg.admin_password
    {
        note.push_str(
            " Dashboard address or password changed: Save and apply (or the next \
             nyams start) restarts the dashboard on the new bind; open the new \
             address and sign in again (existing sessions are revoked).",
        );
    }
    Ok(config_json_cfg(&new_cfg, Some(&note)))
}

/// Same quoting as config's unexported `quote_value`: double-quoted, `$`
/// doubled; `${`/controls unrepresentable.
fn quote(value: &str) -> Result<String, String> {
    if value.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
        return Err("values may not contain control characters or newlines".into());
    }
    if value.contains("${") {
        return Err("values may not contain '${...}'".into());
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// IANA-ish timezone: sane shape, and a real zone file when tzdata is
/// present. Shape alone still rejects junk (`../../etc`, empty).
fn valid_tz(tz: &str) -> bool {
    if tz.is_empty()
        || tz.len() > 64
        || matches!(tz, "localtime" | "posixrules")
        || !tz
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_/+-".contains(c))
        || tz.starts_with('/')
        || tz.ends_with('/')
        || tz.contains("//")
        || tz.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    let zoneinfo = Path::new("/usr/share/zoneinfo");
    if zoneinfo.is_dir() {
        return zoneinfo.join(tz).is_file();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    /// App with the legacy duplicate on disk; everything else
    /// external/disabled so provision+regenerate stay in the tmp dir.
    fn tmp_app(tag: &str, env_text: &str) -> (App, PathBuf) {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-configure-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "UTC".into(),
        };
        let mut cfg = Config::from_str(env_text, ".env", &ctx).unwrap();
        cfg.media_directory = dir.join("media");
        cfg.install_directory = dir.clone();
        cfg.admin_password = "admin-password-123".into();
        cfg.sonarr_mode = nyams_config::Mode::External;
        cfg.radarr_mode = nyams_config::Mode::External;
        cfg.lidarr_mode = nyams_config::Mode::External;
        cfg.prowlarr_mode = nyams_config::Mode::External;
        let env_path = dir.join(".env");
        std::fs::write(&env_path, env_text).unwrap();
        (
            App {
                cfg,
                install_dir: dir.clone(),
                env_path,
                podman: nyams_podman::Podman::new(dir.clone())
                    .with_binary("/nonexistent/podman-nyams-test"),
            },
            dir,
        )
    }

    const DUP_ENV: &str = "QBITTORRENT_MODE=external\n\
        QBITTORRENT_EXTERNAL_URL=http://127.0.0.1:8080\n\
        QBITTORRENT_EXTERNAL_USERNAME=pedi\n\
        QBITTORRENT_EXTERNAL_PASSWORD=same-secret-1\n\
        QBITTORRENT_PASSWORD=same-secret-1\n";

    #[test]
    fn config_json_shows_one_qbit_password_field() {
        let (app, dir) = tmp_app("one-field", DUP_ENV);
        let json = config_json(&app);
        assert!(json.contains("\"QBITTORRENT_PASSWORD_SET\":true"), "{json}");
        assert!(
            !json.contains("\"QBITTORRENT_EXTERNAL_PASSWORD"),
            "legacy alias must not be a dashboard field (a migration \
             warning naming it is fine): {json}"
        );
        assert!(!json.contains("same-secret-1"), "secret value leaked: {json}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn media_vaapi_knob_round_trips_and_validates() {
        // MEDIA_VAAPI round-trips auto/on/off; junk rejected pre-write.
        let (app, dir) = tmp_app("vaapi", DUP_ENV);
        let json = config_json(&app);
        assert!(json.contains("\"MEDIA_VAAPI\":\"auto\""), "{json}");
        let out = save_json(&app, br#"{"MEDIA_VAAPI":"off"}"#).unwrap();
        assert!(out.contains("\"MEDIA_VAAPI\":\"off\""), "{out}");
        let env = std::fs::read_to_string(&app.env_path).unwrap();
        assert!(env.contains("MEDIA_VAAPI=\"off\""), "{env}");
        let _ = std::fs::remove_dir_all(&dir);

        let (app, dir) = tmp_app("vaapi-junk", DUP_ENV);
        let err = save_json(&app, br#"{"MEDIA_VAAPI":"banana"}"#).unwrap_err();
        assert!(err.contains("MEDIA_VAAPI"), "{err}");
        let env = std::fs::read_to_string(&app.env_path).unwrap();
        assert_eq!(env, DUP_ENV, "rejected save must not write .env");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_dedupes_legacy_alias_and_alias_submission_maps_to_canonical() {
        let (app, dir) = tmp_app("resave", DUP_ENV);
        let out = save_json(&app, b"{}").unwrap();
        assert!(out.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "note: {out}");
        // Said once, not duplicated.
        assert_eq!(
            out.matches("password unified under QBITTORRENT_PASSWORD").count()
                + out.matches("Unified the qBittorrent password").count(),
            1,
            "note: {out}"
        );
        assert!(!out.contains("same-secret-1"), "secret leaked: {out}");
        let env = std::fs::read_to_string(&app.env_path).unwrap();
        assert!(!env.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{env}");
        assert_eq!(env.matches("QBITTORRENT_PASSWORD=").count(), 1, "{env}");
        assert!(env.contains("same-secret-1"));
        let _ = std::fs::remove_dir_all(&dir);

        let (app, dir) = tmp_app("alias-only", DUP_ENV);
        save_json(&app, br#"{"QBITTORRENT_EXTERNAL_PASSWORD":"alias-new-secret"}"#).unwrap();
        let env = std::fs::read_to_string(&app.env_path).unwrap();
        assert!(!env.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{env}");
        assert!(env.contains("alias-new-secret"), "{env}");
        assert!(!env.contains("same-secret-1"), "{env}");
        let _ = std::fs::remove_dir_all(&dir);

        // Both submitted: canonical wins, either order.
        for body in [
            br#"{"QBITTORRENT_EXTERNAL_PASSWORD":"alias-secret","QBITTORRENT_PASSWORD":"canonical-secret"}"#.as_slice(),
            br#"{"QBITTORRENT_PASSWORD":"canonical-secret","QBITTORRENT_EXTERNAL_PASSWORD":"alias-secret"}"#.as_slice(),
        ] {
            let (app, dir) = tmp_app("both", DUP_ENV);
            save_json(&app, body).unwrap();
            let env = std::fs::read_to_string(&app.env_path).unwrap();
            assert!(env.contains("canonical-secret"), "{env}");
            assert!(!env.contains("alias-secret"), "{env}");
            assert!(!env.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{env}");
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Blank canonical does not block alias; legacy *_SET ignored.
        let (app, dir) = tmp_app("blank-canonical", DUP_ENV);
        save_json(
            &app,
            br#"{"QBITTORRENT_PASSWORD":"","QBITTORRENT_EXTERNAL_PASSWORD":"alias-new-secret","QBITTORRENT_EXTERNAL_PASSWORD_SET":true}"#,
        )
        .unwrap();
        let env = std::fs::read_to_string(&app.env_path).unwrap();
        assert!(env.contains("alias-new-secret"), "{env}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_proxies_round_trip_visibly_not_secret() {
        // Audit R1: SERVICE_PROXIES is assignments only; hiding it
        // made per-service proxy choices invisible and clobbered.
        let env = format!(
            "{DUP_ENV}PROXIES=\"main=http://127.0.0.1:7897\"\n\
             SERVICE_PROXIES=\"sonarr=main,radarr=main\"\n"
        );
        let (app, dir) = tmp_app("service-proxies", &env);
        let json = config_json(&app);
        assert!(
            json.contains(r#""SERVICE_PROXIES":"sonarr=main,radarr=main""#),
            "assignments must be visible: {json}"
        );
        assert!(!json.contains("SERVICE_PROXIES_SET"), "{json}");
        assert!(!json.contains("127.0.0.1:7897"), "proxy URL leaked: {json}");
        // Changing one assignment keeps the other (form round-trip).
        let out = save_json(&app, br#"{"SERVICE_PROXIES":"sonarr=main"}"#).unwrap();
        assert!(
            out.contains(r#""SERVICE_PROXIES":"sonarr=main""#),
            "{out}"
        );
        // Legacy _SET round-trip from an older UI is accepted/ignored
        // (app here is the pre-save copy, so only acceptance is asserted).
        let out = save_json(&app, br#"{"SERVICE_PROXIES_SET":true}"#).unwrap();
        assert!(out.contains(r#""SERVICE_PROXIES":"#), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
