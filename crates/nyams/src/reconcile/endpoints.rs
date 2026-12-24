use crate::App;
use crate::stack::detect_layout;
use nyams_arr::{ArrClient, ArrKind, Secret, Transport};
use nyams_compose::DesiredState;
use nyams_config::Mode;
use std::sync::Arc;
use super::{service_enabled};

pub(super) struct Endpoint {
    pub(super) kind: ArrKind,
    pub(super) service: &'static str,
    pub(super) local: bool,
    pub(super) base: String,
    pub(super) api_key: String,
}

impl Endpoint {
    pub(super) fn client(&self, t: &Arc<dyn Transport>) -> ArrClient {
        ArrClient::new(t.clone(), &self.base, Secret::new(self.api_key.clone()), self.kind)
    }
}

/// True when an alt Arr stack is primary+enabled, making the
/// original Sonarr/Radarr/Lidarr a fallback. Fallback apps are not
/// reconcile-wired for grabbing: their download clients are
/// actively disabled and Prowlarr sync to them is switched off, so
/// they cannot keep grabbing alongside the primary; stored
/// wiring/data is kept for switch-back. Unarr counts too: its
/// personalities are wired, the original containers are fallback.
pub(super) fn fallback_arr(app: &App) -> bool {
    match app.cfg.primary_arr_stack.as_str() {
        "holyarrs" => service_enabled(app, "holyarrs"),
        "unarr" => service_enabled(app, "unarr"),
        "scryer" => service_enabled(app, "scryer"),
        _ => false,
    }
}

/// (kind, service, enabled, mode, external_url, external_key, local_key,
/// local key env name, external url env name, external key env name)
#[allow(clippy::type_complexity)]
pub(super) fn arr_specs(app: &App) -> Vec<(ArrKind, &'static str, bool, Mode, &str, &str, &str, &'static str, &'static str, &'static str)> {
    let c = &app.cfg;
    if fallback_arr(app) && c.primary_arr_stack != "unarr" {
        return vec![
            (ArrKind::Sonarr, "sonarr", false, c.sonarr_mode,
             &c.sonarr_external_url, &c.sonarr_external_api_key, &c.sonarr_api_key,
             "SONARR_API_KEY", "SONARR_EXTERNAL_URL", "SONARR_EXTERNAL_API_KEY"),
            (ArrKind::Radarr, "radarr", false, c.radarr_mode,
             &c.radarr_external_url, &c.radarr_external_api_key, &c.radarr_api_key,
             "RADARR_API_KEY", "RADARR_EXTERNAL_URL", "RADARR_EXTERNAL_API_KEY"),
            (ArrKind::Lidarr, "lidarr", false, c.lidarr_mode,
             &c.lidarr_external_url, &c.lidarr_external_api_key, &c.lidarr_api_key,
             "LIDARR_API_KEY", "LIDARR_EXTERNAL_URL", "LIDARR_EXTERNAL_API_KEY"),
        ];
    }
    if c.primary_arr_stack=="unarr" && service_enabled(app,"unarr") {
        return vec![
        (ArrKind::Sonarr, "sonarr", true, Mode::Local, "", "", &c.sonarr_api_key, "SONARR_API_KEY", "", ""),
        (ArrKind::Radarr, "radarr", true, Mode::Local, "", "", &c.radarr_api_key, "RADARR_API_KEY", "", ""),
        (ArrKind::Lidarr, "lidarr", true, Mode::Local, "", "", &c.lidarr_api_key, "LIDARR_API_KEY", "", ""),
        ];
    }
    vec![
        (ArrKind::Sonarr, "sonarr", service_enabled(app, "sonarr"), c.sonarr_mode,
         &c.sonarr_external_url, &c.sonarr_external_api_key, &c.sonarr_api_key,
         "SONARR_API_KEY", "SONARR_EXTERNAL_URL", "SONARR_EXTERNAL_API_KEY"),
        (ArrKind::Radarr, "radarr", service_enabled(app, "radarr"), c.radarr_mode,
         &c.radarr_external_url, &c.radarr_external_api_key, &c.radarr_api_key,
         "RADARR_API_KEY", "RADARR_EXTERNAL_URL", "RADARR_EXTERNAL_API_KEY"),
        (ArrKind::Lidarr, "lidarr", service_enabled(app, "lidarr"), c.lidarr_mode,
         &c.lidarr_external_url, &c.lidarr_external_api_key, &c.lidarr_api_key,
         "LIDARR_API_KEY", "LIDARR_EXTERNAL_URL", "LIDARR_EXTERNAL_API_KEY"),
    ]
}

/// Enabled Arr endpoint, or the exact reason it cannot be reconciled.
pub(super) fn arr_endpoint(
    kind: ArrKind,
    service: &'static str,
    mode: Mode,
    external_url: &str,
    external_key: &str,
    local_key: &str,
    local_key_name: &str,
    external_url_name: &str,
    external_key_name: &str,
) -> Result<Endpoint, String> {
    match mode {
        Mode::Local => {
            if local_key.trim().is_empty() {
                return Err(format!(
                    "{local_key_name} is not set; cannot talk to local {}",
                    kind.name()
                ));
            }
            Ok(Endpoint {
                kind,
                service,
                local: true,
                base: format!("http://127.0.0.1:{}", kind.default_port()),
                api_key: local_key.to_string(),
            })
        }
        Mode::External => {
            if external_url.trim().is_empty() {
                return Err(format!(
                    "{external_url_name} is not set; cannot talk to external {}",
                    kind.name()
                ));
            }
            if external_key.trim().is_empty() {
                return Err(format!(
                    "{external_key_name} is not set; cannot talk to external {}",
                    kind.name()
                ));
            }
            Ok(Endpoint {
                kind,
                service,
                local: false,
                base: external_url.trim().trim_end_matches('/').to_string(),
                api_key: external_key.to_string(),
            })
        }
    }
}

pub(super) fn prowlarr_endpoint(app: &App) -> Result<Endpoint, String> {
    let c = &app.cfg;
    if c.primary_arr_stack=="unarr" && service_enabled(app,"unarr") {
        return Ok(Endpoint{kind:ArrKind::Prowlarr,service:"unarr",local:true,base:"http://127.0.0.1:19696".into(),api_key:c.prowlarr_api_key.clone()});
    }
    if !service_enabled(app, "prowlarr") {
        return Err("Prowlarr is disabled (not in the enabled set)".to_string());
    }
    arr_endpoint(
        ArrKind::Prowlarr,
        "prowlarr",
        c.prowlarr_mode,
        &c.external_prowlarr_url,
        &c.external_prowlarr_api_key,
        &c.prowlarr_api_key,
        "PROWLARR_API_KEY",
        "EXTERNAL_PROWLARR_URL",
        "EXTERNAL_PROWLARR_API_KEY",
    )
}


/// Create missing layout dirs under MEDIA_DIRECTORY so root folders
/// / categories exist before Arr validation. Only creates inside the
/// mount, never moves/deletes, only if a local container uses them.
pub(super) fn ensure_layout_dirs(app: &App, desired: &DesiredState) -> Option<String> {
    let c = &app.cfg;
    let any_local = (service_enabled(app, "sonarr") && c.sonarr_mode == Mode::Local)
        || (service_enabled(app, "radarr") && c.radarr_mode == Mode::Local)
        || (service_enabled(app, "lidarr") && c.lidarr_mode == Mode::Local)
        || (service_enabled(app, "prowlarr") && c.prowlarr_mode == Mode::Local)
        || (service_enabled(app, "qbittorrent") && c.qbittorrent_mode == Mode::Local);
    if !any_local || !c.media_directory.is_dir() {
        return None;
    }
    let mut created: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    // Roots plus category save paths: a category pointing at a missing
    // /data/torrents/<cat> fails qBit's save on a fresh install.
    let mut roots = vec![
        &desired.tv_root,
        &desired.movies_root,
        &desired.music_root,
        &desired.torrent_save_root,
    ];
    roots.extend(desired.categories.values());
    for root in roots {
        let Some(rel) = root.strip_prefix("/data/") else {
            continue;
        };
        if rel.is_empty()
            || std::path::Path::new(rel)
                .components()
                .any(|comp| !matches!(comp, std::path::Component::Normal(_)))
        {
            continue;
        }
        let host_path = c.media_directory.join(rel);
        if host_path.is_dir() {
            continue;
        }
        match std::fs::create_dir_all(&host_path) {
            Ok(()) => created.push(root.clone()),
            Err(e) => failed.push(format!("{root}: {e}")),
        }
    }
    if created.is_empty() && failed.is_empty() {
        None
    } else {
        let mut line = String::new();
        if !created.is_empty() {
            line.push_str(&format!(
                "Layout: created missing directories {}",
                created.join(", ")
            ));
        }
        if !failed.is_empty() {
            if !line.is_empty() {
                line.push_str("; ");
            }
            line.push_str(&format!(
                "Layout: could not create {}",
                failed.join(", ")
            ));
        }
        Some(line)
    }
}

/// Root folders/categories from compose's DesiredState (shared with
/// the generated compose file) + detected layout. If rendering fails
/// for an unrelated reason, fall back to detected paths and say so.
pub(super) fn desired_state(app: &App) -> (DesiredState, Option<String>) {
    let rendered = crate::stack::compose_config(app)
        .and_then(|c| nyams_compose::render(&c).map_err(|e| e.to_string()));
    match rendered {
        Ok(rendered) => (rendered.desired, None),
        Err(e) => {
            let layout = detect_layout(&app.cfg.media_directory);
            let (tv_root, movies_root, music_root, torrent_save_root) = layout.paths();
            let mut categories = std::collections::BTreeMap::new();
            for cat in ["tv", "movies", "music", "books"] {
                categories.insert(cat.to_string(), format!("{torrent_save_root}/{cat}"));
            }
            (
                DesiredState {
                    tv_root,
                    movies_root,
                    music_root,
                    torrent_save_root,
                    categories,
                    services: Vec::new(),
                    lan_exposed: Vec::new(),
                    media_servers: Vec::new(),
                    primary_media_server: None,
                    media_server_ports: std::collections::BTreeMap::new(),
                },
                Some(format!(
                    "compose render failed ({e}); using detected layout paths for root folders"
                )),
            )
        }
    }
}

pub(super) fn root_for(kind: ArrKind, desired: &DesiredState) -> &str {
    match kind {
        ArrKind::Sonarr => &desired.tv_root,
        ArrKind::Radarr => &desired.movies_root,
        ArrKind::Lidarr => &desired.music_root,
        ArrKind::Prowlarr => &desired.torrent_save_root,
    }
}
