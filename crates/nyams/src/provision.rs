//! First-run provisioning: make a fresh install wire itself.
//!
//! Before this module, a fresh stack could not reconcile: Arr
//! containers generated their own API keys, qBittorrent printed a
//! random temporary password, `.env` keys defaulted empty, and
//! reconcile assumed the qBit password was the dashboard password.
//!
//! What runs here (on `start`/`restart`, on configure save, and as a
//! safety net at the top of `reconcile_all` — all before containers
//! are (re)created where the caller controls that):
//!
//! - For every *local, enabled* Servarr app (Sonarr/Radarr/Lidarr/
//!   Prowlarr): if the `.env` API key is empty, adopt the key already
//!   in `config/<svc>/config.xml` when one exists (the container's
//!   file is authoritative), otherwise generate one. If `config.xml`
//!   does not exist yet, pre-seed it with that key + forms-auth
//!   settings so the container's first boot uses nyams' key. An
//!   existing `config.xml` is **never overwritten**; a mismatch
//!   between `.env` and `config.xml` is resolved by adopting the
//!   file's key into `.env` with a loud note (that is the key the
//!   container actually answers to).
//! - Bazarr / SABnzbd (local, enabled): same generate/adopt for
//!   `BAZARR_API_KEY` / `SABNZBD_API_KEY`; seed
//!   `config/bazarr/config/config.yaml` / `config/sabnzbd/sabnzbd.ini`
//!   only when absent (best-effort minimal config; both apps fill in
//!   defaults for missing fields).
//! - qBittorrent password unification (any mode, even disabled): the
//!   legacy `QBITTORRENT_EXTERNAL_PASSWORD` alias is migrated into the
//!   one canonical `QBITTORRENT_PASSWORD` at config load (canonical
//!   wins when both are set and differ; alias adopted only when the
//!   canonical field is empty). Provision persists that dedupe to
//!   `.env` on start/save even when nothing else changed, so the
//!   duplicate key does not linger in the file.
//! - qBittorrent (local, enabled): `QBITTORRENT_PASSWORD` is generated
//!   when empty — distinct from `NYAMS_ADMIN_PASSWORD`, never the
//!   dashboard credential. When `qBittorrent.conf` is absent it is
//!   pre-seeded with `WebUI\Password_PBKDF2` in qBittorrent's own
//!   format (`@ByteArray(<b64 salt>:<b64 PBKDF2-HMAC-SHA512>)`,
//!   100k iterations, as the legacy Python init script computed it),
//!   so first boot already has the permanent password and no
//!   temporary-password log scrape is needed. An existing conf with
//!   a stored hash is never touched; an existing conf *without* a
//!   hash (qBit started once with a temporary password) gets the
//!   hash inserted — no existing credential is overwritten — and
//!   takes effect on the next recreate (a still-running qBit may
//!   rewrite its conf on shutdown, so `nyams restart` after this
//!   note is the reliable path).
//! - Silo (selected, local): `SILO_SECRET_KEY` generated when empty
//!   (compose previously rendered an empty secret).
//!
//! Generated/adopted values are persisted to `.env` (0600 via
//! `Config::save`) and never printed. Idempotent: a second run
//! changes nothing and reports nothing (except persistent warnings
//! like a legacy qBit password equal to the dashboard password).
//!
//! Servarr `SONARR__AUTH__APIKEY`-style environment overrides are
//! deliberately NOT used: they would silently override a key the
//! user rotated in the app UI on every recreate. Pre-seed + adopt
//! keeps exactly one authoritative copy per side and syncs them.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use nyams_config::Mode;

use crate::App;

/// Provision `app`: returns a (possibly updated) `App` whose config
/// carries the generated/adopted secrets, plus human notes (names
/// only, never secret values). `.env` is saved iff something changed.
pub fn provision(app: &App) -> Result<(App, Vec<String>), String> {
    let mut cfg = app.cfg.clone();
    let mut notes: Vec<String> = Vec::new();
    let mut changed = false;

    // Legacy qBittorrent password alias still in `.env` on disk:
    // config load already resolved it into the canonical field
    // (canonical wins / alias adopted when canonical empty), so
    // saving here is what actually removes the duplicate key.
    // Unconditional — external/disabled installs carry it too.
    if cfg.legacy_qbittorrent_password_present {
        changed = true;
        // Info, not an error: unification succeeding is the expected
        // upgrade path. The `info:` prefix also keeps CLI error
        // rendering from labelling it `error:` when a later step in
        // the same command fails (see app::format_error).
        notes.push(
            "info: Unified the qBittorrent password under QBITTORRENT_PASSWORD \
             (the one canonical field, both modes) and removed the legacy \
             QBITTORRENT_EXTERNAL_PASSWORD duplicate from .env."
                .to_string(),
        );
    }

    // Servarr apps: (service, enabled, mode, key field accessor name)
    macro_rules! servarr {
        ($svc:literal, $enabled:expr, $mode:expr, $field:ident, $env:literal, $port:literal) => {
            if $enabled && $mode == Mode::Local {
                let (key, key_changed, mut svc_notes) =
                    provision_servarr(app, $svc, $env, $port, &cfg.$field)?;
                if key_changed {
                    cfg.$field = key;
                    changed = true;
                }
                notes.append(&mut svc_notes);
            }
        };
    }
    servarr!("sonarr", cfg.sonarr_enabled, cfg.sonarr_mode, sonarr_api_key, "SONARR_API_KEY", 8989);
    servarr!("radarr", cfg.radarr_enabled, cfg.radarr_mode, radarr_api_key, "RADARR_API_KEY", 7878);
    servarr!("lidarr", cfg.lidarr_enabled, cfg.lidarr_mode, lidarr_api_key, "LIDARR_API_KEY", 8686);
    servarr!("prowlarr", cfg.prowlarr_enabled, cfg.prowlarr_mode, prowlarr_api_key, "PROWLARR_API_KEY", 9696);

    if cfg.bazarr_enabled && cfg.bazarr_mode == Mode::Local {
        let (key, key_changed, mut n) = provision_bazarr(app, &cfg)?;
        if key_changed {
            cfg.bazarr_api_key = key;
            changed = true;
        }
        notes.append(&mut n);
    }
    if cfg.sabnzbd_enabled && cfg.sabnzbd_mode == Mode::Local {
        let (key, key_changed, mut n) = provision_sabnzbd(app, &cfg.sabnzbd_api_key)?;
        if key_changed {
            cfg.sabnzbd_api_key = key;
            changed = true;
        }
        notes.append(&mut n);
    }
    if cfg.qbittorrent_enabled && cfg.qbittorrent_mode == Mode::Local {
        // Persist-before-seed hook: a generated qBit password must
        // reach .env BEFORE its hash is seeded into qBittorrent.conf.
        // The hash is one-way; seeding first and failing the final
        // .env save loses the plaintext and locks the user out.
        let mut persist_cfg = cfg.clone();
        let mut persist = |password: &str| -> Result<(), String> {
            persist_cfg.qbittorrent_password = password.to_string();
            let _ = fs::create_dir_all(&app.install_dir);
            persist_cfg.save(&app.env_path).map(|_| ()).map_err(|e| {
                format!(
                    "cannot save QBITTORRENT_PASSWORD to {} before seeding \
                     qBittorrent.conf: {}; nothing was seeded",
                    app.env_path.display(),
                    e.to_string().trim()
                )
            })
        };
        let (pw, pw_changed, mut n) = provision_qbittorrent(app, &cfg, &mut persist)?;
        if pw_changed {
            cfg.qbittorrent_password = pw;
            changed = true;
        }
        notes.append(&mut n);
    }
    if cfg.media_server_enabled
        && cfg.media_server_mode == Mode::Local
        && cfg.media_service == "silo"
        && cfg.silo_secret_key.trim().is_empty()
    {
        cfg.silo_secret_key = nyams_config::generate_password()
            .map_err(|e| format!("cannot generate SILO_SECRET_KEY: {e}"))?;
        changed = true;
        notes.push("Generated SILO_SECRET_KEY in .env (was empty).".to_string());
    }

    if changed {
        let _ = fs::create_dir_all(&app.install_dir);
        cfg.save(&app.env_path).map_err(|e| {
            format!(
                "cannot save provisioned secrets to {}: {}",
                app.env_path.display(),
                e.to_string().trim()
            )
        })?;
        // Persisted: the file no longer carries the legacy alias,
        // so a second provision in this run stays silent.
        cfg.legacy_qbittorrent_password_present = false;
    }
    Ok((
        App {
            cfg,
            install_dir: app.install_dir.clone(),
            env_path: app.env_path.clone(),
            podman: app.podman.clone(),
        },
        notes,
    ))
}

/// Largest existing service config provision will read. These files
/// live in container-writable dirs; a multi-GB replacement (or a
/// FIFO, which would block a plain read forever) must not OOM/hang
/// every `nyams start`.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// Read an existing service config, distinguishing ABSENT from
/// BROKEN. `Ok(None)` means genuinely not there (first boot: seed
/// it). Anything else — unreadable/container-owned, invalid UTF-8,
/// a directory, a symlink, a FIFO, oversize — is a loud error:
/// treating it as absent mints a divergent secret into `.env` that
/// the container will never use, silently breaking every reconcile
/// (the legacy-ownership upgrade shape). Generate nothing, save
/// nothing, name the file and the fix.
fn read_existing_config(path: &Path, what: &str) -> Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot stat {what} {}: {e}; refusing to provision over it \
                 (fix its ownership/permissions, then re-run nyams start)",
                path.display()
            ))
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{what} {} exists but is not a regular file (symlink/directory/FIFO?); \
             refusing to provision over it — replace it with the real config file \
             or remove it, then re-run nyams start. Nothing was generated or saved.",
            path.display()
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "{what} {} is {} bytes (limit {MAX_CONFIG_BYTES}); refusing to read it. \
             Nothing was generated or saved.",
            path.display(),
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| {
            format!(
                "cannot read {what} {}: {e}; it exists, so generating a replacement \
                 secret would diverge from the container's. Fix its \
                 ownership/permissions (container-owned from a legacy/rootful \
                 install?), then re-run nyams start. Nothing was generated or saved.",
                path.display()
            )
        })?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "{what} {} exceeds {MAX_CONFIG_BYTES} bytes; refusing to read it",
            path.display()
        ));
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        format!(
            "{what} {} is not valid UTF-8; refusing to provision over it. \
             Nothing was generated or saved.",
            path.display()
        )
    })
}

/// An adopted key is container-written data entering `.env`: reject
/// values that would poison every later save (whitespace/control)
/// or bloat it, instead of adopting verbatim.
fn validate_adopted_key(key: &str, what: &str, path: &Path) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 512
        || key.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "{what} in {} contains an implausible API key (empty, oversize, or \
             whitespace/control characters); refusing to adopt it into .env. \
             Fix or rotate the key in the service, then re-run nyams start.",
            path.display()
        ));
    }
    Ok(())
}

/// Write `content` to `path` only if it does not exist (create_new:
/// an existing file — including one a container just created — is
/// never overwritten). Returns true when seeded. Refuses when any
/// component between `root` (the install dir) and `path` is a
/// symlink: a planted `config/sonarr -> ~/Documents` must not
/// receive seeded secrets.
fn seed_if_absent(root: &Path, path: &Path, content: &str) -> Result<bool, String> {
    if path.exists() || fs::symlink_metadata(path).is_ok() {
        return Ok(false);
    }
    if let Ok(rel) = path.strip_prefix(root) {
        let mut cur = root.to_path_buf();
        for component in rel.components() {
            cur.push(component);
            if cur == path {
                break;
            }
            if fs::symlink_metadata(&cur)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "refusing to seed {}: {} is a symlink",
                    path.display(),
                    cur.display()
                ));
            }
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(format!("cannot seed {}: {e}", path.display())),
    };
    file.write_all(content.as_bytes())
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o600)))
        .map_err(|e| format!("cannot seed {}: {e}", path.display()))?;
    Ok(true)
}

/// `<ApiKey>...</ApiKey>` from a Servarr config.xml, if present/non-empty.
fn servarr_key_from_xml(xml: &str) -> Option<String> {
    let start = xml.find("<ApiKey>")? + "<ApiKey>".len();
    let end = xml[start..].find("</ApiKey>")? + start;
    let key = xml[start..end].trim();
    (!key.is_empty()).then(|| key.to_string())
}

fn provision_servarr(
    app: &App,
    service: &str,
    env_name: &str,
    port: u16,
    current_key: &str,
) -> Result<(String, bool, Vec<String>), String> {
    let config_xml = app
        .install_dir
        .join("config")
        .join(service)
        .join("config.xml");
    let existing_xml = read_existing_config(&config_xml, &format!("{service} config.xml"))?;
    let file_key = existing_xml.as_deref().and_then(servarr_key_from_xml);
    if let Some(file_key) = &file_key {
        validate_adopted_key(file_key, &format!("{service} API key"), &config_xml)?;
    }
    let mut notes = Vec::new();
    let mut key = current_key.trim().to_string();
    let mut changed = false;

    match (&file_key, key.is_empty()) {
        (Some(file_key), true) => {
            key = file_key.clone();
            changed = true;
            notes.push(format!(
                "Adopted existing {service} API key from config.xml into .env ({env_name})."
            ));
        }
        (Some(file_key), false) if *file_key != key => {
            // The container answers to config.xml's key, not .env's.
            // Sync .env to reality instead of failing every reconcile;
            // never rewrite the container's file.
            key = file_key.clone();
            changed = true;
            notes.push(format!(
                "warning: {env_name} in .env did not match {service}'s config.xml; \
                 adopted the config.xml key into .env (the container's key wins; \
                 rotate it in {service} and re-run nyams start to re-adopt)"
            ));
        }
        _ => {}
    }
    if key.is_empty() {
        key = nyams_config::generate_api_key()
            .map_err(|e| format!("cannot generate {env_name}: {e}"))?;
        changed = true;
        notes.push(format!("Generated {env_name} in .env (was empty)."));
    }
    if existing_xml.is_some() && file_key.is_none() {
        notes.push(format!(
            "warning: {service} config.xml exists but has no <ApiKey>; the .env \
             key will not match until {service} writes one and a later nyams \
             start adopts it (existing config.xml is never overwritten)"
        ));
    }
    if existing_xml.is_none() {
        // First boot has not happened (or config was wiped): seed the
        // exact file Servarr would create, with our key, so the
        // container starts life already wired. Forms auth is enabled
        // with no user yet — Servarr prompts to create the admin user
        // on first web-UI visit; API access uses the key immediately.
        let xml = format!(
            "<Config>\n  <BindAddress>*</BindAddress>\n  <Port>{port}</Port>\n  \
             <SslPort>{}</SslPort>\n  <EnableSsl>False</EnableSsl>\n  \
             <LaunchBrowser>False</LaunchBrowser>\n  <ApiKey>{key}</ApiKey>\n  \
             <AuthenticationMethod>Forms</AuthenticationMethod>\n  \
             <AuthenticationRequired>Enabled</AuthenticationRequired>\n  \
             <Branch>master</Branch>\n  <LogLevel>info</LogLevel>\n  \
             <UrlBase></UrlBase>\n  <InstanceName>{}</InstanceName>\n  \
             <UpdateMechanism>Docker</UpdateMechanism>\n</Config>\n",
            port + 1000,
            capitalize(service),
        );
        if seed_if_absent(&app.install_dir, &config_xml, &xml)? {
            notes.push(format!(
                "Pre-seeded {service} config.xml with its API key (first install)."
            ));
        }
    }
    Ok((key, changed, notes))
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// `apikey:` under the top-level `auth:` section of Bazarr's config.yaml.
fn bazarr_key_from_yaml(yaml: &str) -> Option<String> {
    let mut in_auth = false;
    for line in yaml.lines() {
        if !line.starts_with([' ', '\t']) && line.contains(':') {
            in_auth = line.trim_end() == "auth:";
            continue;
        }
        if in_auth {
            if let Some(value) = line.trim().strip_prefix("apikey:") {
                let value = value.trim().trim_matches('"').trim_matches('\'');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

fn provision_bazarr(
    app: &App,
    cfg: &nyams_config::Config,
) -> Result<(String, bool, Vec<String>), String> {
    let config_yaml = app
        .install_dir
        .join("config/bazarr/config/config.yaml");
    let existing = read_existing_config(&config_yaml, "bazarr config.yaml")?;
    let file_key = existing.as_deref().and_then(bazarr_key_from_yaml);
    if let Some(file_key) = &file_key {
        validate_adopted_key(file_key, "bazarr API key", &config_yaml)?;
    }
    let mut notes = Vec::new();
    let mut key = cfg.bazarr_api_key.trim().to_string();
    let mut changed = false;
    if let Some(file_key) = file_key {
        if key.is_empty() {
            key = file_key;
            changed = true;
            notes.push(
                "Adopted existing bazarr API key from config.yaml into .env (BAZARR_API_KEY)."
                    .to_string(),
            );
        } else if file_key != key {
            key = file_key;
            changed = true;
            notes.push(
                "warning: BAZARR_API_KEY in .env did not match bazarr's config.yaml; \
                 adopted the config.yaml key into .env"
                    .to_string(),
            );
        }
    }
    if key.is_empty() {
        key = nyams_config::generate_api_key()
            .map_err(|e| format!("cannot generate BAZARR_API_KEY: {e}"))?;
        changed = true;
        notes.push("Generated BAZARR_API_KEY in .env (was empty).".to_string());
    }
    if existing.is_some() && !existing.as_deref().is_some_and(|y| bazarr_key_from_yaml(y).is_some()) {
        notes.push(
            "warning: bazarr config.yaml exists but has no auth apikey; the .env \
             key will not match until bazarr writes one and a later nyams start \
             adopts it (existing config.yaml is never overwritten)"
                .to_string(),
        );
    }
    if existing.is_none() {
        // Best-effort minimal seed (legacy init script sed-ed these
        // same fields into the generated file): auth key + Sonarr/
        // Radarr wiring by service DNS. Bazarr fills missing defaults.
        let yaml = format!(
            "auth:\n  apikey: {key}\n  type: null\ngeneral:\n  use_sonarr: true\n  \
             use_radarr: true\nsonarr:\n  ip: sonarr\n  port: 8989\n  \
             apikey: {}\n  base_url: ''\n  ssl: false\nradarr:\n  ip: radarr\n  \
             port: 7878\n  apikey: {}\n  base_url: ''\n  ssl: false\n",
            cfg.sonarr_api_key.trim(),
            cfg.radarr_api_key.trim(),
        );
        if seed_if_absent(&app.install_dir, &config_yaml, &yaml)? {
            notes.push(
                "Pre-seeded bazarr config.yaml with its API key (first install).".to_string(),
            );
        }
    }
    Ok((key, changed, notes))
}

/// `api_key = ...` from SABnzbd's sabnzbd.ini ([misc] section).
fn sabnzbd_key_from_ini(ini: &str) -> Option<String> {
    for line in ini.lines() {
        if let Some(value) = line.trim().strip_prefix("api_key") {
            if let Some(value) = value.trim().strip_prefix('=') {
                let value = value.trim().trim_matches('"');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

fn provision_sabnzbd(
    app: &App,
    current_key: &str,
) -> Result<(String, bool, Vec<String>), String> {
    let ini_path = app.install_dir.join("config/sabnzbd/sabnzbd.ini");
    let existing = read_existing_config(&ini_path, "sabnzbd.ini")?;
    let file_key = existing.as_deref().and_then(sabnzbd_key_from_ini);
    if let Some(file_key) = &file_key {
        validate_adopted_key(file_key, "sabnzbd API key", &ini_path)?;
    }
    let mut notes = Vec::new();
    let mut key = current_key.trim().to_string();
    let mut changed = false;
    if let Some(file_key) = file_key {
        if key.is_empty() {
            key = file_key;
            changed = true;
            notes.push(
                "Adopted existing sabnzbd API key from sabnzbd.ini into .env (SABNZBD_API_KEY)."
                    .to_string(),
            );
        } else if file_key != key {
            key = file_key;
            changed = true;
            notes.push(
                "warning: SABNZBD_API_KEY in .env did not match sabnzbd.ini; \
                 adopted the sabnzbd.ini key into .env"
                    .to_string(),
            );
        }
    }
    if key.is_empty() {
        key = nyams_config::generate_api_key()
            .map_err(|e| format!("cannot generate SABNZBD_API_KEY: {e}"))?;
        changed = true;
        notes.push("Generated SABNZBD_API_KEY in .env (was empty).".to_string());
    }
    if existing.is_some() && !existing.as_deref().is_some_and(|i| sabnzbd_key_from_ini(i).is_some()) {
        notes.push(
            "warning: sabnzbd.ini exists but has no api_key; the .env key will \
             not match until sabnzbd writes one and a later nyams start adopts \
             it (existing sabnzbd.ini is never overwritten)"
                .to_string(),
        );
    }
    if existing.is_none() {
        let ini = format!("[misc]\napi_key = {key}\nhost = 0.0.0.0\nport = 8080\n");
        if seed_if_absent(&app.install_dir, &ini_path, &ini)? {
            notes.push(
                "Pre-seeded sabnzbd.ini with its API key (first install).".to_string(),
            );
        }
    }
    Ok((key, changed, notes))
}

/// A stored WebUI password hash: an uncommented
/// `WebUI\Password_PBKDF2=<non-empty>` line. A commented-out line
/// is not a stored password (substring search got this wrong and
/// left the temporary-password state in place forever).
fn qbit_has_stored_hash(conf: &str) -> bool {
    conf.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#')
            && !line.starts_with(';')
            && line
                .strip_prefix("WebUI\\Password_PBKDF2=")
                .is_some_and(|v| !v.trim().trim_matches('"').is_empty())
    })
}

fn provision_qbittorrent(
    app: &App,
    cfg: &nyams_config::Config,
    persist: &mut dyn FnMut(&str) -> Result<(), String>,
) -> Result<(String, bool, Vec<String>), String> {
    let conf_path = app
        .install_dir
        .join("config/qbittorrent/qBittorrent/qBittorrent.conf");
    let existing = read_existing_config(&conf_path, "qBittorrent.conf")?;
    let has_hash = existing.as_deref().is_some_and(qbit_has_stored_hash);
    let mut notes = Vec::new();
    let mut password = cfg.qbittorrent_password.clone();
    let mut changed = false;

    if password.is_empty() {
        // Distinct from the dashboard password by construction: a
        // fresh random value, regenerated on the (astronomically
        // unlikely) collision with the admin password.
        loop {
            password = nyams_config::generate_password()
                .map_err(|e| format!("cannot generate QBITTORRENT_PASSWORD: {e}"))?;
            if password != cfg.admin_password {
                break;
            }
        }
        changed = true;
        notes.push(
            "Generated QBITTORRENT_PASSWORD in .env (distinct from the dashboard password)."
                .to_string(),
        );
    } else if !cfg.admin_password.is_empty() && password == cfg.admin_password {
        if existing.is_none() {
            // Nothing stored in qBit yet: break the credential reuse
            // before it is baked into qBittorrent.conf.
            loop {
                password = nyams_config::generate_password()
                    .map_err(|e| format!("cannot generate QBITTORRENT_PASSWORD: {e}"))?;
                if password != cfg.admin_password {
                    break;
                }
            }
            changed = true;
            notes.push(
                "QBITTORRENT_PASSWORD equalled the dashboard password; generated a \
                 distinct one before first qBittorrent start."
                    .to_string(),
            );
        } else {
            notes.push(
                "warning: QBITTORRENT_PASSWORD equals the dashboard password \
                 (credential reuse); change it in qBittorrent and .env"
                    .to_string(),
            );
        }
    }

    if changed {
        // .env first, hash second (see caller): if this save fails,
        // nothing is seeded and the next run retries cleanly.
        persist(&password)?;
    }
    let hash = qbit_password_hash(&password)?;
    match &existing {
        None => {
            let conf = format!(
                "[Preferences]\nWebUI\\Username=admin\n\
                 WebUI\\Password_PBKDF2=\"{hash}\"\n\
                 WebUI\\AuthSubnetWhitelistEnabled=false\n\
                 WebUI\\AuthSubnetWhitelist=\n"
            );
            if seed_if_absent(&app.install_dir, &conf_path, &conf)? {
                notes.push(
                    "Pre-seeded qBittorrent.conf with the WebUI password hash \
                     (first install; no temporary password)."
                        .to_string(),
                );
            }
        }
        Some(conf) if !has_hash => {
            // qBit ran once with a temporary password (nothing stored
            // to overwrite). Insert our hash; it applies on next
            // recreate. A running qBit rewrites its conf on shutdown
            // and may drop this line — the note says to restart.
            let mut updated = conf.clone();
            if let Some(pos) = updated.find("[Preferences]") {
                let insert_at = pos + "[Preferences]".len();
                updated.insert_str(
                    insert_at,
                    &format!("\nWebUI\\Password_PBKDF2=\"{hash}\""),
                );
            } else {
                updated.push_str(&format!(
                    "\n[Preferences]\nWebUI\\Password_PBKDF2=\"{hash}\"\n"
                ));
            }
            // Same-directory temp + rename; conf may be container-owned
            // on rootful installs, in which case this errors loudly
            // instead of silently leaving the temp password in place.
            // Temp is O_EXCL 0600 with an unpredictable-enough name:
            // a planted symlink at a predictable tmp path must not be
            // followed/truncated. Mode never widens past 0600 (the
            // file now holds a password hash).
            let mode = fs::metadata(&conf_path)
                .map(|m| m.mode() & 0o600)
                .unwrap_or(0o600);
            let mode = if mode == 0 { 0o600 } else { mode };
            let dir = conf_path.parent().unwrap_or(Path::new("."));
            let mut tmp = None;
            for attempt in 0..100u32 {
                let candidate = dir.join(format!(
                    ".qBittorrent.conf.nyams-tmp-{}-{attempt}",
                    std::process::id()
                ));
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&candidate)
                {
                    Ok(mut f) => {
                        let written = f
                            .write_all(updated.as_bytes())
                            .and_then(|()| f.set_permissions(fs::Permissions::from_mode(mode)))
                            .and_then(|()| f.sync_all());
                        match written {
                            Ok(()) => tmp = Some(candidate),
                            Err(e) => {
                                let _ = fs::remove_file(&candidate);
                                return Err(format!(
                                    "cannot insert WebUI password hash into {}: {e}; \
                                     set the qBittorrent password manually to \
                                     QBITTORRENT_PASSWORD from .env",
                                    conf_path.display()
                                ));
                            }
                        }
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(format!(
                            "cannot insert WebUI password hash into {}: {e}; set the \
                             qBittorrent password manually to QBITTORRENT_PASSWORD \
                             from .env",
                            conf_path.display()
                        ))
                    }
                }
            }
            let Some(tmp) = tmp else {
                return Err(format!(
                    "cannot insert WebUI password hash into {}: no free temp name",
                    conf_path.display()
                ));
            };
            if let Err(e) = fs::rename(&tmp, &conf_path) {
                let _ = fs::remove_file(&tmp);
                return Err(format!(
                    "cannot insert WebUI password hash into {}: {e}; set the \
                     qBittorrent password manually to QBITTORRENT_PASSWORD from .env",
                    conf_path.display()
                ));
            }
            notes.push(
                "qBittorrent.conf had no stored WebUI password (temporary-password \
                 state); inserted the QBITTORRENT_PASSWORD hash — run nyams restart \
                 to apply it"
                    .to_string(),
            );
        }
        Some(_) => {
            // Existing hash: never overwritten. If we just generated
            // the .env password, it does NOT match that hash.
            if changed {
                notes.push(
                    "warning: qBittorrent.conf already has a WebUI password hash, so \
                     the generated QBITTORRENT_PASSWORD does not match it; set \
                     QBITTORRENT_PASSWORD in .env to the existing qBittorrent \
                     password, or change the password in qBittorrent to match .env"
                        .to_string(),
                );
            }
        }
    }
    Ok((password, changed, notes))
}

// ------------------------------------------------- qBit PBKDF2 hash
//
// qBittorrent stores WebUI\Password_PBKDF2 as
// "@ByteArray(<base64 salt>:<base64 digest>)" where digest is
// PBKDF2-HMAC-SHA512(password, salt16, 100_000, 64) — verified
// against the legacy Python init script, which computed exactly
// this. SHA-512 is implemented here (std has no hash functions and
// the workspace deliberately carries no crypto dependency for one
// password hash); it is pinned by known-answer tests below.

/// Domain-separated SHA-512 fingerprint of secret-bearing parts
/// (login credentials, desired download-client fields), for the
/// persisted qBit state file: equality checks without storing the
/// secret itself. Parts are length-prefixed so boundaries can
/// never blur (`("ab", "c")` != `("a", "bc")`).
pub(crate) fn secret_fingerprint(domain: &str, parts: &[&str]) -> String {
    let mut data = Vec::new();
    data.extend_from_slice(domain.as_bytes());
    for part in parts {
        data.push(0);
        data.extend_from_slice(&(part.len() as u64).to_be_bytes());
        data.extend_from_slice(part.as_bytes());
    }
    sha512(&data).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn qbit_password_hash(password: &str) -> Result<String, String> {
    let salt: [u8; 16] = nyams_config::random_bytes()
        .map_err(|e| format!("cannot generate qBittorrent password salt: {e}"))?;
    Ok(qbit_password_hash_with_salt(password, &salt))
}

fn qbit_password_hash_with_salt(password: &str, salt: &[u8]) -> String {
    let digest = pbkdf2_hmac_sha512(password.as_bytes(), salt, 100_000, 64);
    format!(
        "@ByteArray({}:{})",
        base64_encode(salt),
        base64_encode(&digest)
    )
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut dk = Vec::with_capacity(dk_len);
    let mut block_index = 1u32;
    while dk.len() < dk_len {
        let mut msg = salt.to_vec();
        msg.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha512(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha512(password, &u);
            for (t_byte, u_byte) in t.iter_mut().zip(u.iter()) {
                *t_byte ^= u_byte;
            }
        }
        dk.extend_from_slice(&t);
        block_index += 1;
    }
    dk.truncate(dk_len);
    dk
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut key_block = [0u8; 128];
    if key.len() > 128 {
        key_block[..64].copy_from_slice(&sha512(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(128 + msg.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let inner_hash = sha512(&inner);
    let mut outer = Vec::with_capacity(128 + 64);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha512(&outer)
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let bit_len = (data.len() as u128) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 128 != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<128>().0.iter().copied() {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (h_i, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *h_i = h_i.wrapping_add(v);
        }
    }
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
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
            "nyams-provision-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ctx = nyams_config::DefaultsCtx {
            home: dir.clone(),
            uid: 1000,
            gid: 1000,
            tz: "UTC".into(),
        };
        let mut cfg = nyams_config::Config::defaults(&ctx);
        cfg.media_directory = dir.join("media");
        cfg.install_directory = dir.clone();
        cfg.admin_password = "dashboard-password-123".into();
        let app = App {
            env_path: dir.join(".env"),
            podman: nyams_podman::Podman::new(dir.clone())
                .with_binary("/nonexistent/podman-nyams-test"),
            cfg,
            install_dir: dir.clone(),
        };
        (app, dir)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha512_and_pbkdf2_known_answers() {
        // FIPS 180-4 example: SHA-512("abc").
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // hashlib.pbkdf2_hmac("sha512", b"password", b"salt", n, 64).
        assert_eq!(
            hex(&pbkdf2_hmac_sha512(b"password", b"salt", 1, 64)),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c\
             02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha512(b"password", b"salt", 100_000, 64)),
            "f5d17022c96af46c0a1dc49a58bbe654a28e98104883e4af4de974cda2c74122\
             dd082f4105a93fc80692ca4eb1a784cfeda81bfaa33f5192cc9143d818bd7581"
        );
        let hash = qbit_password_hash_with_salt("password", b"0123456789abcdef");
        assert!(hash.starts_with("@ByteArray(MDEyMzQ1Njc4OWFiY2RlZg==:"), "{hash}");
        assert!(hash.ends_with(')'));
    }

    #[test]
    fn fresh_install_generates_and_seeds_everything_idempotently() {
        let (app, dir) = tmp_app("fresh");
        let (app, notes) = provision(&app).unwrap();
        assert!(!notes.is_empty());
        let cfg = &app.cfg;
        for key in [
            &cfg.sonarr_api_key,
            &cfg.radarr_api_key,
            &cfg.prowlarr_api_key,
        ] {
            assert_eq!(key.len(), 32, "32-hex Servarr key: {key}");
            assert!(key.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert!(!cfg.qbittorrent_password.is_empty());
        assert_ne!(cfg.qbittorrent_password, cfg.admin_password);
        // Seeded files carry the same secrets .env now holds.
        let xml = fs::read_to_string(dir.join("config/sonarr/config.xml")).unwrap();
        assert!(xml.contains(&format!("<ApiKey>{}</ApiKey>", cfg.sonarr_api_key)));
        assert!(xml.contains("<AuthenticationMethod>Forms</AuthenticationMethod>"));
        let conf =
            fs::read_to_string(dir.join("config/qbittorrent/qBittorrent/qBittorrent.conf"))
                .unwrap();
        assert!(conf.contains("WebUI\\Password_PBKDF2=\"@ByteArray("), "{conf}");
        // .env persisted, secrets not in notes.
        let env = fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("SONARR_API_KEY="));
        assert!(env.contains("QBITTORRENT_PASSWORD="));
        for note in &notes {
            assert!(!note.contains(&cfg.sonarr_api_key));
            assert!(!note.contains(&cfg.qbittorrent_password));
        }
        // Idempotent: nothing changes, nothing reported, files untouched.
        let (app2, notes2) = provision(&app).unwrap();
        assert!(notes2.is_empty(), "{notes2:?}");
        assert_eq!(app2.cfg.sonarr_api_key, cfg.sonarr_api_key);
        assert_eq!(app2.cfg.qbittorrent_password, cfg.qbittorrent_password);
        assert_eq!(
            fs::read_to_string(dir.join("config/sonarr/config.xml")).unwrap(),
            xml
        );
    }

    #[test]
    fn existing_config_xml_key_adopted_never_overwritten() {
        let (app, dir) = tmp_app("adopt");
        let sonarr_dir = dir.join("config/sonarr");
        fs::create_dir_all(&sonarr_dir).unwrap();
        let xml = "<Config><ApiKey>existingkey123</ApiKey><Port>8989</Port></Config>\n";
        fs::write(sonarr_dir.join("config.xml"), xml).unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert_eq!(app.cfg.sonarr_api_key, "existingkey123");
        assert!(notes.iter().any(|n| n.contains("Adopted")), "{notes:?}");
        assert_eq!(
            fs::read_to_string(sonarr_dir.join("config.xml")).unwrap(),
            xml,
            "existing config.xml must not be overwritten"
        );
        // Mismatch: .env loses to config.xml, file still untouched.
        let mut app = app;
        app.cfg.sonarr_api_key = "stale-env-key".into();
        let (app, notes) = provision(&app).unwrap();
        assert_eq!(app.cfg.sonarr_api_key, "existingkey123");
        assert!(notes.iter().any(|n| n.contains("did not match")), "{notes:?}");
        assert_eq!(
            fs::read_to_string(sonarr_dir.join("config.xml")).unwrap(),
            xml
        );
    }

    #[test]
    fn existing_qbit_hash_never_overwritten_and_warns() {
        let (app, dir) = tmp_app("qbit-hash");
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(&conf_dir).unwrap();
        let conf = "[Preferences]\nWebUI\\Password_PBKDF2=\"@ByteArray(c2FsdA==:aGFzaA==)\"\n";
        fs::write(conf_dir.join("qBittorrent.conf"), conf).unwrap();
        let (app, notes) = provision(&app).unwrap();
        assert!(!app.cfg.qbittorrent_password.is_empty());
        assert!(
            notes.iter().any(|n| n.contains("does not match")),
            "{notes:?}"
        );
        assert_eq!(
            fs::read_to_string(conf_dir.join("qBittorrent.conf")).unwrap(),
            conf
        );
    }

    #[test]
    fn qbit_conf_without_hash_gets_hash_inserted() {
        let (mut app, dir) = tmp_app("qbit-nohash");
        app.cfg.qbittorrent_password = "known-qbit-password".into();
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::write(
            conf_dir.join("qBittorrent.conf"),
            "[Preferences]\nWebUI\\Port=8081\n",
        )
        .unwrap();
        let (_app, notes) = provision(&app).unwrap();
        let conf = fs::read_to_string(conf_dir.join("qBittorrent.conf")).unwrap();
        assert!(conf.contains("WebUI\\Password_PBKDF2=\"@ByteArray("), "{conf}");
        assert!(conf.contains("WebUI\\Port=8081"), "existing lines kept: {conf}");
        assert!(notes.iter().any(|n| n.contains("nyams restart")), "{notes:?}");
    }

    #[test]
    fn legacy_qbit_password_alias_deduped_on_start() {
        // Duplicate identical (real install) and differing: start
        // (provision) persists exactly one canonical key, canonical
        // wins, note carries no secret, second run is silent.
        for (tag, legacy, canonical, want) in [
            ("dup-same", "same-secret-1", "same-secret-1", "same-secret-1"),
            ("dup-diff", "legacy-secret", "canonical-secret", "canonical-secret"),
            ("legacy-only", "legacy-secret", "", "legacy-secret"),
        ] {
            let (mut app, dir) = tmp_app(tag);
            let text = format!(
                "QBITTORRENT_MODE=external\nQBITTORRENT_EXTERNAL_USERNAME=pedi\n\
                 QBITTORRENT_EXTERNAL_PASSWORD={legacy}\n\
                 QBITTORRENT_PASSWORD={canonical}\n"
            );
            let ctx = nyams_config::DefaultsCtx {
                home: dir.clone(),
                uid: 1000,
                gid: 1000,
                tz: "UTC".into(),
            };
            let mut cfg = nyams_config::Config::from_str(&text, ".env", &ctx).unwrap();
            cfg.media_directory = dir.join("media");
            cfg.install_directory = dir.clone();
            cfg.admin_password = "admin-password-123".into();
            // Isolate: nothing else for provision to generate/seed.
            cfg.sonarr_mode = Mode::External;
            cfg.radarr_mode = Mode::External;
            cfg.lidarr_mode = Mode::External;
            cfg.prowlarr_mode = Mode::External;
            app.cfg = cfg;
            fs::write(&app.env_path, &text).unwrap();

            let (app, notes) = provision(&app).unwrap();
            assert_eq!(app.cfg.qbittorrent_password, want, "{tag}");
            assert!(!app.cfg.legacy_qbittorrent_password_present, "{tag}");
            assert!(
                notes.iter().any(|n| n.contains("QBITTORRENT_EXTERNAL_PASSWORD")),
                "{tag}: {notes:?}"
            );
            // Info-level: a later failure in the same `nyams start`
            // must not relabel this note `error:` (app::format_error
            // keys off the leading `info:`).
            assert!(
                notes
                    .iter()
                    .any(|n| n.starts_with("info: Unified the qBittorrent password")),
                "{tag}: {notes:?}"
            );
            for note in &notes {
                assert!(!note.contains(legacy), "{tag}: note leaks legacy value");
                assert!(canonical.is_empty() || !note.contains(canonical), "{tag}");
            }
            let env = fs::read_to_string(&app.env_path).unwrap();
            assert!(!env.contains("QBITTORRENT_EXTERNAL_PASSWORD"), "{tag}: {env}");
            assert_eq!(env.matches("QBITTORRENT_PASSWORD=").count(), 1, "{tag}");
            assert!(env.contains(&format!("QBITTORRENT_PASSWORD=\"{want}\"")), "{tag}");
            if legacy != want {
                assert!(!env.contains(legacy), "{tag}: legacy value must be gone");
            }
            let (_app2, notes2) = provision(&app).unwrap();
            assert!(notes2.is_empty(), "{tag}: idempotent, {notes2:?}");
        }
    }

    #[test]
    fn broken_existing_config_is_error_not_absent() {
        // config.xml exists but is a directory / invalid UTF-8 /
        // symlink: provision must fail loudly and mint/save nothing,
        // never generate a divergent key.
        for tag in ["dir", "utf8", "symlink"] {
            let (app, dir) = tmp_app(&format!("broken-{tag}"));
            let sonarr_dir = dir.join("config/sonarr");
            fs::create_dir_all(&sonarr_dir).unwrap();
            match tag {
                "dir" => fs::create_dir_all(sonarr_dir.join("config.xml")).unwrap(),
                "utf8" => fs::write(sonarr_dir.join("config.xml"), [0xff, 0xfe, 0x00]).unwrap(),
                _ => {
                    let target = dir.join("elsewhere.xml");
                    fs::write(&target, "<Config><ApiKey>abc123</ApiKey></Config>").unwrap();
                    std::os::unix::fs::symlink(&target, sonarr_dir.join("config.xml")).unwrap();
                }
            }
            let err = provision(&app).err().unwrap();
            assert!(err.contains("config.xml"), "{tag}: {err}");
            assert!(
                !dir.join(".env").exists(),
                "{tag}: no .env with a divergent generated key may be saved"
            );
        }
        // Same for qBittorrent.conf: no generated password saved.
        let (app, dir) = tmp_app("broken-qbit");
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(conf_dir.join("qBittorrent.conf")).unwrap();
        let err = provision(&app).err().unwrap();
        assert!(err.contains("qBittorrent.conf"), "{err}");
        assert!(!dir.join(".env").exists());
    }

    #[test]
    fn poison_adopted_key_and_commented_qbit_hash() {
        // Whitespace-bearing adopted key would poison .env saves.
        let (app, dir) = tmp_app("poison-key");
        let sonarr_dir = dir.join("config/sonarr");
        fs::create_dir_all(&sonarr_dir).unwrap();
        fs::write(
            sonarr_dir.join("config.xml"),
            "<Config><ApiKey>bad key with spaces</ApiKey></Config>",
        )
        .unwrap();
        assert!(provision(&app).err().unwrap().contains("implausible"));

        // Commented-out hash is not a stored password: hash inserted.
        assert!(!qbit_has_stored_hash(
            "[Preferences]\n# WebUI\\Password_PBKDF2=\"@ByteArray(x:y)\"\n"
        ));
        assert!(qbit_has_stored_hash(
            "[Preferences]\nWebUI\\Password_PBKDF2=\"@ByteArray(x:y)\"\n"
        ));
        assert!(!qbit_has_stored_hash(
            "[Preferences]\nWebUI\\Password_PBKDF2=\n"
        ));
        let (mut app, dir) = tmp_app("qbit-commented");
        app.cfg.qbittorrent_password = "known-qbit-password".into();
        let conf_dir = dir.join("config/qbittorrent/qBittorrent");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::write(
            conf_dir.join("qBittorrent.conf"),
            "[Preferences]\n# WebUI\\Password_PBKDF2=\"@ByteArray(x:y)\"\n",
        )
        .unwrap();
        provision(&app).unwrap();
        let conf = fs::read_to_string(conf_dir.join("qBittorrent.conf")).unwrap();
        assert!(qbit_has_stored_hash(&conf), "{conf}");
    }

    #[test]
    fn seed_refuses_symlinked_parent_component() {
        let (app, dir) = tmp_app("seed-symlink");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("config/sonarr")).unwrap();
        let err = provision(&app).err().unwrap();
        assert!(err.contains("symlink"), "{err}");
        assert!(!outside.join("config.xml").exists());
    }

    #[test]
    fn external_and_disabled_services_not_provisioned() {
        let (mut app, dir) = tmp_app("external");
        app.cfg.sonarr_mode = Mode::External;
        app.cfg.qbittorrent_enabled = false;
        let (app, _notes) = provision(&app).unwrap();
        assert!(app.cfg.sonarr_api_key.is_empty(), "external key is user's");
        assert!(app.cfg.qbittorrent_password.is_empty());
        assert!(!dir.join("config/sonarr/config.xml").exists());
        assert!(!dir.join("config/qbittorrent").exists());
    }
}
