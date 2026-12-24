use crate::App;
use crate::stack::{ConfigRestart, restart_running_service};
use nyams_arr::{seerr_semantic_ready, Transport};
use std::sync::Arc;
use std::time::Duration;
use super::{service_enabled};

/// Seerr media-server type codes in settings.json
/// (`main.mediaServerType`): 1=Plex, 2=Jellyfin, 3=Emby.
/// Ferrofin is a Jellyfin fork and wires as Jellyfin; Silo has
/// no Seerr integration.
pub(super) fn seerr_media_type(service: &str) -> Option<(u64, &'static str)> {
    match service {
        "plex" => Some((1, "plex")),
        "jellyfin" | "ferrofin" => Some((2, "jellyfin")),
        "emby" => Some((3, "jellyfin")),
        _ => None,
    }
}

pub(super) const SEERR_PORT: u16 = 5055;
pub(super) const SEERR_API_WAIT: Duration = Duration::from_secs(30);

/// Semantic readiness, not any-200: poll
/// `/api/v1/settings/public` and require Seerr's public-settings
/// shape (`initialized` boolean). A proxy/wrong service answering
/// 200 on the port, or a half-booted Seerr, is not ready;
/// 502/503/504 retry to the deadline, an auth wall early-stops.
pub(super) fn seerr_api_ready(t: &Arc<dyn Transport>, deadline: Duration) -> Result<(), String> {
    seerr_semantic_ready(
        t.as_ref(),
        &format!("http://127.0.0.1:{SEERR_PORT}"),
        deadline,
    )
    .map(|_| ())
}

/// Repoint configured Seerr settings.json at the primary,
/// preserving other fields; `None` if already there. Type switch
/// clears target `libraries` (ids belong to old server, resync
/// needed, noted); same-type correction keeps them.
pub(super) fn seerr_settings_repoint(
    existing: &str,
    ep: &crate::stack::PrimaryMediaEndpoint,
) -> Result<Option<(String, Option<String>)>, String> {
    let (media_type, section) = seerr_media_type(&ep.service)
        .ok_or_else(|| format!("{} has no Seerr integration", ep.service))?;
    let mut root: serde_json::Value = serde_json::from_str(existing)
        .map_err(|e| format!("settings.json is not valid JSON: {e}"))?;
    let Some(root_obj) = root.as_object_mut() else {
        return Err("settings.json is not a JSON object".into());
    };
    let old_type = root_obj
        .get("main")
        .and_then(|main| main.get("mediaServerType"))
        .and_then(serde_json::Value::as_u64);
    let main = root_obj
        .entry("main")
        .or_insert_with(|| serde_json::json!({}));
    let Some(main_obj) = main.as_object_mut() else {
        return Err("settings.json main is not a JSON object".into());
    };
    main_obj.insert("mediaServerType".into(), serde_json::json!(media_type));
    let target = root_obj
        .entry(section)
        .or_insert_with(|| serde_json::json!({}));
    let Some(target_obj) = target.as_object_mut() else {
        return Err(format!("settings.json {section} is not a JSON object"));
    };
    let label = match ep.service.as_str() {
        "plex" => "Plex",
        "emby" => "Emby",
        "ferrofin" => "Ferrofin",
        _ => "Jellyfin",
    };
    if target_obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .is_none_or(|name| name.is_empty())
    {
        target_obj.insert("name".into(), serde_json::json!(label));
    }
    target_obj.insert("ip".into(), serde_json::json!(ep.host));
    target_obj.insert("port".into(), serde_json::json!(ep.port));
    target_obj.insert("useSsl".into(), serde_json::json!(ep.ssl));
    if section == "jellyfin" {
        target_obj.insert(
            "urlBase".into(),
            serde_json::json!(if ep.url_base.is_empty() {
                String::new()
            } else {
                format!("/{}", ep.url_base)
            }),
        );
    }
    let mut note = None;
    if old_type.is_some_and(|old| old != 0 && old != media_type) {
        if let Some(libraries) = target_obj.get_mut("libraries") {
            if libraries.as_array().is_some_and(|list| !list.is_empty()) {
                *libraries = serde_json::json!([]);
                note = Some(
                    "media server type changed, so Seerr libraries were \
                     cleared — sync libraries in Seerr settings"
                        .to_string(),
                );
            }
        }
    }
    let updated = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("cannot render settings.json: {e}"))?
        + "\n";
    // Compare semantically: a formatting-only difference is not a
    // wiring change and must not restart Seerr every run.
    let old_value: serde_json::Value = serde_json::from_str(existing)
        .map_err(|e| format!("settings.json is not valid JSON: {e}"))?;
    if old_value == root {
        Ok(None)
    } else {
        Ok(Some((updated, note)))
    }
}


pub(super) fn seerr_inject_arr(app:&App, existing:&str, host_network:bool)->Result<Option<String>,String>{
    let mut root:serde_json::Value=serde_json::from_str(existing).map_err(|e|e.to_string())?;
    let layout=crate::stack::detect_layout(&app.cfg.media_directory);
    let (tv,movies,_,_)=layout.paths();
    let primary=app.cfg.primary_arr_stack.as_str();
    let specs:Vec<(&str,&str,u16,&str,&str)>=match primary{
        "holyarrs"=>vec![("sonarr","holyarrs",6262,&app.cfg.holyarrs_oldapp_sonarr_key,&tv),("radarr","holyarrs",6262,&app.cfg.holyarrs_oldapp_radarr_key,&movies)],
        "unarr"=>vec![("sonarr","unarr",8989,&app.cfg.sonarr_api_key,&tv),("radarr","unarr",7878,&app.cfg.radarr_api_key,&movies)],
        "scryer"=>vec![],
        _=>vec![("sonarr","sonarr",8989,&app.cfg.sonarr_api_key,&tv),("radarr","radarr",7878,&app.cfg.radarr_api_key,&movies)],
    };
    if specs.is_empty(){
        // Scryer primary: Seerr has no Scryer integration. Returning
        // Ok(None) here let the caller claim "Arr servers wired".
        return Err(format!(
            "primary Arr stack {primary} cannot be wired into Seerr              (no integration exists); requests will not reach it —              switch primary back to Original Arr/HolyArrs/Unarr for              Seerr requests"
        ));
    }
    let obj=root.as_object_mut().ok_or("settings not object")?;
    for (kind,host,port,key,root_folder) in specs{
        if key.trim().is_empty(){
            // Empty key must never read as wired (first HolyArrs
            // switch minted keys after Seerr had already run).
            return Err(format!(
                "{kind} API key for primary Arr stack {primary} is                  not set yet; Seerr was NOT wired to {primary} —                  run `nyams start` again once the key exists"
            ));
        }
        let hostname=if host_network{"127.0.0.1"}else{host};
        let port=if host_network && primary=="unarr"{port+10000}else{port};
        let base=if primary=="holyarrs"{format!("/{kind}")}else{String::new()};
        let entry=serde_json::json!({"id":0,"name":format!("{} (NYAMS)",kind),"hostname":hostname,"port":port,"useSsl":false,"apiKey":key,"baseUrl":base,"activeProfileId":1,"activeProfileName":"HD-1080p","activeDirectory":root_folder,"is4k":false,"isDefault":true,"syncEnabled":true,"preventSearch":false,"enableSeasonFolders":true,"minimumAvailability":"released"});
        let arr=obj.entry(kind).or_insert_with(||serde_json::json!([]));
        if let Some(list)=arr.as_array_mut(){
            if let Some(existing)=list.iter_mut().find(|e|e.get("name").and_then(|v|v.as_str()).is_some_and(|n|n.contains("(NYAMS)"))){*existing=entry;}
            else{list.push(entry);}
        }
    }
    let updated=serde_json::to_string_pretty(&root).map_err(|e|e.to_string())?+"\n";
    let old:serde_json::Value=serde_json::from_str(existing).map_err(|e|e.to_string())?;
    if old==root{Ok(None)}else{Ok(Some(updated))}
}

/// Seerr follows exactly one primary; secondaries never wired in.
/// Disabled: untouched. No primary with Seerr on is a core failure.
/// Unconfigured Seerr is never fabricated (no invented admin/key/
/// libraries): line names primary + sign-in address, and reconcile
/// keeps it pointed there after setup. Changed file auto-restarts
/// running Seerr and verifies API, like Bazarr.
pub(super) fn reconcile_seerr_with(
    app: &App,
    t: &Arc<dyn Transport>,
    api_deadline: Duration,
) -> Option<String> {
    let set = match crate::stack::enabled_set(&app.cfg) {
        Ok(set) => set,
        Err(e) => {
            return service_enabled(app, "seerr").then(|| {
                format!("Seerr: wiring failed: enabled set is invalid: {e}")
            })
        }
    };
    if !set.contains("seerr") {
        return None;
    }
    let media = set.media_servers();
    let Some(primary) = set.primary_media.as_deref() else {
        return Some(if media.is_empty() {
            "Seerr: wiring failed: no media server is enabled for Seerr \
             to follow; enable one (MEDIA_SERVERS_ENABLED) and set \
             PRIMARY_MEDIA_SERVER, then run `nyams start` again"
                .to_string()
        } else {
            format!(
                "Seerr: wiring failed: media servers {} are enabled but \
                 dormant (MEDIA_SERVER_ENABLED=false); set it true so \
                 Seerr can follow the primary, then run `nyams start` again",
                media.join(", ")
            )
        });
    };
    if seerr_media_type(primary).is_none() {
        return Some(format!(
            "Seerr: wiring failed: primary media server {primary} has no \
             Seerr integration (Seerr supports plex/jellyfin/emby); make \
             one of those primary — secondary media servers are not \
             substituted"
        ));
    }
    let host_network = app.podman.is_host_network("seerr").unwrap_or(false);
    let ep = match crate::stack::primary_media_endpoint(&app.cfg, &set, host_network) {
        Ok(Some(ep)) => ep,
        Ok(None) => {
            return Some(
                "Seerr: wiring failed: no effective primary media server".into(),
            )
        }
        Err(e) => return Some(format!("Seerr: wiring failed: {e}")),
    };
    let secondary_note = if media.len() > 1 {
        let secondary: Vec<&str> =
            media.iter().copied().filter(|m| *m != primary).collect();
        format!(
            "; secondary media server(s) {} run alongside but are not \
             wired into Seerr",
            secondary.join(", ")
        )
    } else {
        String::new()
    };
    let path = app.install_dir.join("config/seerr/settings.json");
    let existing = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Some(format!(
                "Seerr: not configured yet; open Seerr and sign in with \
                 primary {primary} at {} — nyams will keep it pointed \
                 there after setup{secondary_note}",
                ep.url()
            ));
        }
        Err(e) => {
            return Some(format!(
                "Seerr: wiring failed: cannot read {}: {e}",
                path.display()
            ));
        }
    };
    let configured_type = serde_json::from_str::<serde_json::Value>(&existing)
        .ok()
        .and_then(|root| {
            root.get("main")
                .and_then(|main| main.get("mediaServerType"))
                .and_then(serde_json::Value::as_u64)
        });
    if configured_type.is_none_or(|media_type| media_type == 0) {
        return Some(format!(
            "Seerr: not configured yet; open Seerr and sign in with \
             primary {primary} at {} — nyams will keep it pointed \
             there after setup{secondary_note}",
            ep.url()
        ));
    }
    let (mut updated, note) = match seerr_settings_repoint(&existing, &ep) {
        Ok(Some(v)) => v,
        Ok(None) => (existing.clone(), None),
        Err(e) => return Some(format!("Seerr: wiring failed: {e}")),
    };
    match seerr_inject_arr(app,&updated,host_network){
        Ok(Some(v))=>updated=v,
        Ok(None)=>{
            if updated==existing {
                return Some(format!("Seerr: media server already points at primary {primary} ({}) and Arr servers wired{secondary_note}",ep.url()));
            }
        }
        Err(e)=>return Some(format!("Seerr: wiring failed: {e}")),
    }
    let note = note.map(|n| format!("; {n}")).unwrap_or_default();
    match nyams_config::atomic_write(&path, &updated) {
        Ok(false) => Some(format!(
            "Seerr: media server already points at primary {primary} \
             ({}){secondary_note}",
            ep.url()
        )),
        Err(e) => Some(format!(
            "Seerr: wiring failed: cannot write {}: {e}",
            path.display()
        )),
        Ok(true) => {
            let updated_line = format!(
                "Seerr: media server repointed to primary {primary} ({})\
                 {note}{secondary_note}",
                ep.url()
            );
            Some(match restart_running_service(app, "seerr") {
                Ok(ConfigRestart::Restarted) => match seerr_api_ready(t, api_deadline) {
                    Ok(()) => format!(
                        "{updated_line}; restarted Seerr to apply and its \
                         API is answering on 127.0.0.1:{SEERR_PORT}"
                    ),
                    Err(last) => format!(
                        "{updated_line}; restarted Seerr to apply, but API \
                         verification failed: not answering on \
                         127.0.0.1:{SEERR_PORT} within {}s ({last}); fix: \
                         check `nyams logs seerr`, then run \
                         `nyams restart seerr`",
                        api_deadline.as_secs()
                    ),
                },
                Ok(ConfigRestart::NotRunning(None)) => format!(
                    "{updated_line}; Seerr container is not created, so no \
                     restart was needed — the new wiring applies when it \
                     next starts"
                ),
                Ok(ConfigRestart::NotRunning(Some(
                    nyams_podman::ContainerState::Paused,
                ))) => format!(
                    "{updated_line}; Seerr container is paused, so it was \
                     not auto-restarted — restart it to apply: \
                     nyams restart seerr"
                ),
                Ok(ConfigRestart::NotRunning(Some(state))) => format!(
                    "{updated_line}; Seerr container is {state} (not \
                     running), so no restart was needed — the new wiring \
                     applies when it next starts"
                ),
                Err(e) => format!(
                    "{updated_line}, but auto-restart failed: {e}; fix: \
                     run `nyams restart seerr` to apply the new wiring"
                ),
            })
        }
    }
}
