//! Settings API: read/write the whole configuration as JSON.
//!
//! Contract (flat, keyed by `.env` key so the settings form round-trips):
//! - `config_json`: every non-secret field with its JSON type (bool /
//!   number / string / null for the unset optional session TTL), plus
//!   `<SECRET>_SET: bool` for each secret. Secret *values* never leave
//!   this module — not in output, not in error messages.
//! - `save_json`: accepts a JSON object of known keys (partial is fine;
//!   `{}` is a deliberate re-save that regenerates compose, which is how
//!   legacy host-network containers get moved to loopback). Read-only
//!   output keys (`*_SET`, `_warnings`, `_unknown_keys`, `_note`) are
//!   accepted and ignored so a form may post the whole object back.
//!   Secrets: blank string = keep current, `null` = clear explicitly,
//!   non-empty string = replace. `null` also unsets the session TTL.
//!
//! Validation is by round-trip: submitted values are spliced into the
//! current rendered `.env` and re-parsed with `Config::from_str`, so the
//! schema casts (port range, enums, URLs, booleans, TTL range, …) are the
//! single source of truth — no parallel validator to drift. On top of the
//! casts: unknown keys, PUID/PGID 0, port 0, junk timezones, clearing or
//! "changeme"-ing the admin password, and changing INSTALL_DIRECTORY
//! (that is a directory move, not a setting) are rejected before anything
//! is written. The `.env` write is `Config::save` (atomic, 0600,
//! symlink-refusing, one-time `.env.pre-rust` backup), then compose is
//! regenerated from the *new* config via `stack::regenerate`.
//! Legacy Watchtower is force-migrated off on every save
//! (`WATCHTOWER_ENABLED=false` persisted, compose without it, orphan
//! container removed) even if the submission asks to enable it.
//!
//! Assumed signature from the stack squad: `stack::regenerate(&App) ->
//! Result<_, String>`. It is handed a temporary `App` carrying the new
//! config, because `app.cfg` here is still the pre-save one.

use std::path::Path;

use nyams_config::{parse_env, Config, DefaultsCtx};
use serde_json::{json, Map, Value};

use crate::App;

/// Secret keys from the config schema (`entries()` is private to the
/// config crate, so the classification is mirrored here — keep in sync
/// with the `true` rows of the schema table in `crates/config`).
const SECRET_KEYS: &[&str] = &[
    "SILO_SECRET_KEY",
    "EXTERNAL_PROWLARR_API_KEY",
    "SONARR_EXTERNAL_API_KEY",
    "RADARR_EXTERNAL_API_KEY",
    "LIDARR_EXTERNAL_API_KEY",
    "BAZARR_EXTERNAL_API_KEY",
    "QBITTORRENT_EXTERNAL_PASSWORD",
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
];

/// Schema `bool` fields, emitted/accepted as JSON booleans.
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
];

/// Schema integer fields (`u32`/`u16`/`Option<u32>`), emitted as JSON
/// numbers. The session TTL is the only nullable one.
const NUM_KEYS: &[&str] = &[
    "PUID",
    "PGID",
    "NYAMS_DASHBOARD_PORT",
    "NYAMS_DASHBOARD_SESSION_TTL_HOURS",
    "NYAMS_DASHBOARD_TOKEN_TTL_HOURS",
];

const MAX_BODY_BYTES: usize = 256 << 10;

/// Current configuration as JSON. Never contains a secret value.
/// Watchtower is reported as disabled even if a legacy `.env` still
/// says true: it is removed, and the next start/save persists
/// `WATCHTOWER_ENABLED=false` — the form must not offer to keep it on.
pub fn config_json(app: &App) -> String {
    let mut cfg = app.cfg.clone();
    cfg.watchtower_enabled = false;
    config_json_cfg(&cfg, None)
}

fn config_json_cfg(cfg: &Config, note: Option<&str>) -> String {
    // Derive values from render()+parse_env: entries() is private, and
    // render is the schema-ordered truth. Secrets are redacted below
    // before anything is serialized; they exist only in this stack frame.
    let rendered = match cfg.render() {
        Ok(text) => text,
        Err(e) => {
            return json!({ "error": format!("configuration cannot be rendered: {}", e.to_string().trim()) })
                .to_string()
        }
    };
    let outcome = parse_env(&rendered, "config");
    if !outcome.errors.is_empty() {
        // Details could quote fragments of values; count only.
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
                // "changeme" is the placeholder ensure_admin_password
                // replaces; reporting it as set would be a lie.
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
    // Unknown keys: names only — their values may be someone's secret.
    out.insert(
        "_unknown_keys".into(),
        json!(cfg.unknown.iter().map(|(k, _, _)| k).collect::<Vec<_>>()),
    );
    out.insert("_warnings".into(), json!(cfg.warnings));
    if let Some(note) = note {
        out.insert("_note".into(), Value::String(note.to_string()));
    }
    Value::Object(out).to_string()
}

/// Apply a settings submission, persist `.env` atomically, regenerate
/// compose, and return the new `config_json` (with a `_note`).
/// On error nothing is written — except the documented case where the
/// `.env` saved but compose regeneration failed, which says so.
pub fn save_json(app: &App, body: &[u8]) -> Result<String, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err(format!("settings body exceeds {MAX_BODY_BYTES} bytes"));
    }
    let parsed: Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = parsed
        .as_object()
        .ok_or("expected a JSON object of KEY: value settings")?;

    // ---- classify + convert to env strings; collect every error ----
    let mut updates: Vec<(&str, String)> = Vec::new(); // (key, env value)
    let mut errors: Vec<String> = Vec::new();
    for (key, value) in obj {
        let key = key.as_str();
        if matches!(key, "_warnings" | "_unknown_keys" | "_note") {
            continue; // read-only output, round-tripped by the form
        }
        if let Some(base) = key.strip_suffix("_SET") {
            if SECRET_KEYS.contains(&base) {
                if !value.is_boolean() {
                    errors.push(format!("{key} is read-only status (true/false)"));
                }
                continue;
            }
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
            Value::Null if known == "NYAMS_DASHBOARD_SESSION_TTL_HOURS" => {
                updates.push((known, String::new())); // cast_ttl("") = unset
            }
            Value::Null => errors.push(format!(
                "{known} cannot be null{}",
                if secret { "" } else { "; send a value (empty string clears text fields)" }
            )),
            Value::String(s) if secret && s.is_empty() => {
                // Blank secret = keep current. (Whitespace is a real
                // password character and is *not* treated as blank.)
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
                // Negatives/overflow are left for the schema cast to
                // reject with its own message.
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

    // ---- splice into the current render, re-parse through the schema ----
    // Starting from render() preserves comments and unknown keys verbatim
    // and keeps untouched secrets byte-identical.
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
    // Legacy Watchtower is removed, not a setting: force-migrate off
    // on every save, even if the form (or a stale .env) says true.
    // The orphan container is removed after compose regeneration.
    let watchtower_was_enabled = app.cfg.watchtower_enabled
        || new_cfg.watchtower_enabled
        // Submitted true that load-migration already flipped off, or a
        // legacy .env true that load migrated in memory: still a
        // migration worth noting (the save persists false either way).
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

    // ---- checks the schema only warns about (or cannot express) ----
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

    // ---- persist, then regenerate compose from the new config ----
    new_cfg
        .save(&app.env_path)
        .map_err(|e| format!("cannot save {}: {}", app.env_path.display(), e.to_string().trim()))?;

    let new_app = App {
        cfg: new_cfg.clone(),
        install_dir: app.install_dir.clone(),
        env_path: app.env_path.clone(),
        podman: app.podman.clone(),
    };
    // First-run provisioning on configure too: a fresh install that
    // saves setup before ever starting gets its Arr API keys + the
    // distinct qBittorrent password generated into .env and service
    // config files pre-seeded, so the first start wires itself.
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

    // Compose no longer contains Watchtower; remove its legacy
    // container now (managed-label checked) instead of leaving a
    // socket-holding auto-updater running until the next start.
    // Best-effort: config + compose are already persisted, so a
    // removal failure is a loud note, not a failed save.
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
        note.push(' ');
        note.push_str(provision_note);
    }
    if new_cfg.dashboard_port != app.cfg.dashboard_port
        || new_cfg.dashboard_host != app.cfg.dashboard_host
        || new_cfg.admin_password != app.cfg.admin_password
    {
        note.push_str(
            " Dashboard address or password changed: after restarting Nyams, \
             open the new address and sign in again (existing sessions are revoked).",
        );
    }
    Ok(config_json_cfg(&new_cfg, Some(&note)))
}

/// Same quoting as the config crate's (unexported) `quote_value`:
/// double-quoted, `$` doubled for compose, `${`/controls unrepresentable.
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

/// IANA-ish timezone: sane shape, and — when the system tzdata is present —
/// a real zone file. Without tzdata the shape check still rejects junk
/// (`../../etc`, `not a zone`, empty) while letting `Asia/Tehran` through.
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
