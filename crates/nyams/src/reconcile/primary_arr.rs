//! Primary Arr stack automation: HolyArrs REST, Unarr personalities,
//! Scryer GraphQL. Idempotent GET-before-POST, never delete user items.
use crate::App;
use nyams_arr::Transport;
use nyams_compose::DesiredState;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use super::service_enabled;

fn req(t:&Arc<dyn Transport>,svc:&'static str,method:&str,url:&str,key:&str,body:Option<Value>)->Result<Value,String>{
    let bytes=body.as_ref().map(|b|serde_json::to_vec(b).unwrap());
    let resp=t.request(svc,method,url,&[("X-Api-Key",key),("Content-Type","application/json")],bytes.as_deref(),Duration::from_secs(10)).map_err(|e|e.to_string())?;
    if !(200..300).contains(&resp.status){return Err(format!("HTTP {} {}",resp.status,String::from_utf8_lossy(&resp.body).chars().take(200).collect::<String>()));}
    if resp.body.is_empty(){return Ok(json!({}));}
    serde_json::from_slice(&resp.body).map_err(|e|format!("invalid JSON: {e}"))
}
fn arr_list(v:&Value,key:&str)->Vec<Value>{v.get(key).and_then(Value::as_array).cloned().unwrap_or_default()}

pub(super) fn reconcile_primary_arr(app:&App,desired:&DesiredState,t:&Arc<dyn Transport>)->Option<String>{
    let primary=app.cfg.primary_arr_stack.as_str();
    let mut lines=Vec::new();
    match primary{
        "holyarrs" if service_enabled(app,"holyarrs")=>lines.push(reconcile_holyarrs(app,desired,t)),
        "unarr" if service_enabled(app,"unarr")=>lines.push("Unarr: primary; personalities wired via Arr reconcile endpoints (sonarr/radarr/lidarr/prowlarr ports +10000), Bazarr/Seerr follow Unarr".into()),
        "scryer" if service_enabled(app,"scryer")=>lines.push(reconcile_scryer(app,desired,t)),
        "arr"=>{},
        other=>lines.push(format!("warning: Primary Arr stack {other} is not enabled; original Arr keeps running. Enable {other} (Try side-by-side) or set PRIMARY_ARR_STACK=arr")),
    }
    // Trial stacks get wired too (libraries/downloaders), but their
    // failures are warnings: they must never fail Apply/start while
    // the primary stack is healthy.
    if primary!="holyarrs" && service_enabled(app,"holyarrs"){
        lines.push(format!("warning: trial — {}",reconcile_holyarrs(app,desired,t)));
    }
    if primary!="scryer" && service_enabled(app,"scryer"){
        lines.push(format!("warning: trial — {}",reconcile_scryer(app,desired,t)));
    }
    if primary!="unarr" && service_enabled(app,"unarr"){
        lines.push("info: Unarr trial enabled; personalities on Arr ports +10000, primary stack untouched".into());
    }
    if lines.is_empty(){None}else{Some(lines.join("\n"))}
}

fn reconcile_holyarrs(app:&App,desired:&DesiredState,t:&Arc<dyn Transport>)->String{
    let port=app.cfg.holyarrs_port.unwrap_or(6262);
    let base=format!("http://127.0.0.1:{port}/api/v1");
    let key=&app.cfg.holyarrs_api_key;
    if key.trim().is_empty(){return "HolyArrs: wiring failed: HOLYARRS_API_KEY not set".into();}
    // health wait short
    let mut last=String::new();
    for _ in 0..20{
        match req(t,"HolyArrs","GET",&format!("{base}/health"),key,None){Ok(_)=>{last.clear();break;}Err(e)=>{last=e;std::thread::sleep(Duration::from_millis(500));}}
    }
    if !last.is_empty(){return format!("HolyArrs: not ready ({last}); wiring skipped");}
    let mut notes=Vec::new(); let mut errors=Vec::new();
    // library folders
    let folders=match req(t,"HolyArrs","GET",&format!("{base}/library-folders"),key,None){Ok(v)=>arr_list(&v,"library_folders"),Err(e)=>{errors.push(format!("folders {e}"));Vec::new()}};
    for (path,kind) in [(&desired.movies_root,"movie"),(&desired.tv_root,"show"),(&desired.music_root,"music")]{
        if folders.iter().any(|f|f.get("path").and_then(Value::as_str)==Some(path.as_str())){continue;}
        match req(t,"HolyArrs","POST",&format!("{base}/library-folders"),key,Some(json!({"path":path,"kind":kind,"label":kind}))){
            Ok(_)=>notes.push(format!("folder {path}")),Err(e) if e.contains("409")=>{},Err(e)=>errors.push(format!("folder {path}: {e}"))}
    }
    // downloaders qBit + SAB
    let dls=req(t,"HolyArrs","GET",&format!("{base}/downloaders"),key,None).map(|v|arr_list(&v,"downloaders")).unwrap_or_default();
    let mut dl_specs=Vec::new();
    if service_enabled(app,"qbittorrent"){
        dl_specs.push(json!({"name":"qBittorrent (NYAMS)","kind":"qbittorrent","url":"http://qbittorrent:8081","username":"admin","secret":app.cfg.qbittorrent_password,"allow_local_network":true,"category":"holyarrs","priority":1,"path_map":[{"theirs":desired.torrent_save_root,"ours":desired.torrent_save_root}],"tags":[]}));
    }
    if service_enabled(app,"sabnzbd") && !app.cfg.sabnzbd_api_key.trim().is_empty(){
        dl_specs.push(json!({"name":"SABnzbd (NYAMS)","kind":"sabnzbd","url":"http://sabnzbd:8080","secret":app.cfg.sabnzbd_api_key,"allow_local_network":true,"category":"holyarrs","priority":2,"path_map":[{"theirs":desired.torrent_save_root,"ours":desired.torrent_save_root}],"tags":[]}));
    }
    for spec in dl_specs{
        let name=spec["name"].as_str().unwrap_or("").to_string();
        if let Some(existing)=dls.iter().find(|d|d.get("name").and_then(Value::as_str)==Some(name.as_str())){
            if let Some(id)=existing.get("id").and_then(Value::as_i64){
                let mut merged=existing.clone();
                if let (Some(o),Some(s))=(merged.as_object_mut(),spec.as_object()){for(k,v)in s{o.insert(k.clone(),v.clone());}}
                match req(t,"HolyArrs","PUT",&format!("{base}/downloaders/{id}"),key,Some(merged)){Ok(_)=>notes.push(format!("downloader {name}")),Err(e)=>errors.push(format!("downloader {name}: {e}"))}
                let _=req(t,"HolyArrs","POST",&format!("{base}/downloaders/{id}/test"),key,None);
            }
        }else{
            match req(t,"HolyArrs","POST",&format!("{base}/downloaders"),key,Some(spec)){Ok(v)=>{notes.push(format!("downloader {name}"));if let Some(id)=v.get("id").and_then(Value::as_i64){let _=req(t,"HolyArrs","POST",&format!("{base}/downloaders/{id}/test"),key,None);}},Err(e)=>errors.push(format!("downloader {name}: {e}"))}
        }
    }
    // Prowlarr bridge for indexers
    if service_enabled(app,"prowlarr") && !app.cfg.prowlarr_api_key.trim().is_empty(){
        let bridges=req(t,"HolyArrs","GET",&format!("{base}/bridges"),key,None).unwrap_or(json!({}));
        let has=serde_json::to_string(&bridges).unwrap_or_default().contains("prowlarr");
        if !has{
            let payload=json!({"kind":"prowlarr","url":"http://prowlarr:9696","key":app.cfg.prowlarr_api_key,"callback_url":"http://holyarrs:6262"});
            match req(t,"HolyArrs","POST",&format!("{base}/bridges"),key,Some(payload)){Ok(_)=>notes.push("Prowlarr bridge".into()),Err(e)=>errors.push(format!("Prowlarr bridge: {e}"))}
        } else {notes.push("Prowlarr bridge present".into());}
    }
    // old-app API on for Seerr/Bazarr compat
    match req(t,"HolyArrs","PUT",&format!("{base}/settings/old-app-api"),key,Some(json!({"enabled":true,"delete_files":false}))){Ok(_)=>notes.push("old-app API on".into()),Err(e)=>errors.push(format!("old-app API: {e}"))}
    // Mint old-app side keys once, persist for Seerr/Prowlarr.
    {
        let mut cfg=app.cfg.clone(); let mut changed=false;
        for side in ["sonarr","radarr"]{
            let empty=if side=="sonarr"{cfg.holyarrs_oldapp_sonarr_key.trim().is_empty()}else{cfg.holyarrs_oldapp_radarr_key.trim().is_empty()};
            if empty{
                if let Ok(v)=req(t,"HolyArrs","POST",&format!("{base}/settings/old-app-api/keys/{side}"),key,Some(json!({}))){
                    if let Some(k)=v.get("key").and_then(Value::as_str){
                        if side=="sonarr"{cfg.holyarrs_oldapp_sonarr_key=k.to_string();}else{cfg.holyarrs_oldapp_radarr_key=k.to_string();}
                        changed=true;
                    }
                }
            }
        }
        if changed{
            match cfg.save(&app.env_path){
                Ok(_)=>notes.push("old-app keys minted".into()),
                Err(e)=>errors.push(format!("old-app keys minted but saving them to .env failed: {e}; Seerr/Prowlarr cannot use them until this is fixed")),
            }
        }
    }
    // subtitle languages + no-account providers
    let langs:Vec<Value>=app.cfg.subtitle_languages.split(',').map(str::trim).filter(|s|!s.is_empty()).map(|l|json!({"language":l,"forced":false,"hearing_impaired":"either"})).collect();
    if !langs.is_empty(){
        match req(t,"HolyArrs","PUT",&format!("{base}/settings/subtitles"),key,Some(json!({"languages":langs,"search_movies":true,"search_shows":true}))){Ok(_)=>notes.push("subtitle languages".into()),Err(e)=>errors.push(format!("subtitles: {e}"))}
        let sites=req(t,"HolyArrs","GET",&format!("{base}/subtitle-sites"),key,None).map(|v|arr_list(&v,"subtitle_sites")).unwrap_or_default();
        for kind in ["podnapisi","gestdown","yifysubtitles","tvsubtitles","bsplayer","napiprojekt"]{
            if sites.iter().any(|s|s.get("kind").and_then(Value::as_str)==Some(kind)){continue;}
            let _=req(t,"HolyArrs","POST",&format!("{base}/subtitle-sites"),key,Some(json!({"kind":kind,"name":kind,"enabled":true,"priority":25,"allow_local_network":false})));
        }
        notes.push("subtitle providers".into());
    }
    // media server primary
    if let Ok(set)=crate::stack::enabled_set(&app.cfg){
        if let Some(primary)=&set.primary_media{
            if ["jellyfin","ferrofin","emby","plex"].contains(&primary.as_str()){
                let servers=req(t,"HolyArrs","GET",&format!("{base}/media-servers"),key,None).map(|v|arr_list(&v,"media_servers")).unwrap_or_default();
                let kind=if primary=="plex"{"plex"}else if primary=="emby"{"emby"}else{"jellyfin"};
                let port=crate::stack::media_host_port(&app.cfg,&set,primary).unwrap_or(8096);
                let container_port=if primary=="plex"{32400}else{8096};
                let _=port;
                if !servers.iter().any(|s|s.get("name").and_then(Value::as_str)==Some(primary.as_str())){
                    let payload=json!({"kind":kind,"name":primary,"url":format!("http://{primary}:{container_port}"),"token":app.cfg.jellyfin_api_key,"allow_local_network":true,"enabled":true,"on_import":true,"on_rename":true,"on_delete":true,"path_from":"/data","path_to":"/data"});
                    match req(t,"HolyArrs","POST",&format!("{base}/media-servers"),key,Some(payload)){Ok(_)=>notes.push(format!("media server {primary}")),Err(e)=>errors.push(format!("media server {primary}: {e}"))}
                }
            }
        }
    }
    // proxy app-wide from SERVICE_PROXIES holyarrs assignment
    if let Ok(proxies)=nyams_config::parse_proxies(&app.cfg.proxies){
        if let Ok(assign)=nyams_config::parse_service_proxies(&app.cfg.service_proxies){
            if let Some(name)=assign.get("holyarrs"){
                if let Some(url)=proxies.get(name){
                    let _=req(t,"HolyArrs","PUT",&format!("{base}/settings/proxy"),key,Some(json!({"proxy":url.container_url()})));
                    notes.push("proxy".into());
                }
            }
        }
    }
    if errors.is_empty(){format!("HolyArrs: primary wiring correct ({})",notes.join(", "))}
    else{format!("HolyArrs: wiring failed: {}; done: {}",errors.join("; "),notes.join(", "))}
}

fn reconcile_scryer(app:&App,desired:&DesiredState,t:&Arc<dyn Transport>)->String{
    let port=app.cfg.scryer_port.unwrap_or(8082);
    let url=format!("http://127.0.0.1:{port}/graphql");
    let gql=|query:&str,vars:Value,token:&str|->Result<Value,String>{
        let body=json!({"query":query,"variables":vars});
        let bytes=serde_json::to_vec(&body).unwrap();
        let auth=format!("Bearer {token}");
        let headers:Vec<(&str,&str)>=if token.is_empty(){vec![("Content-Type","application/json")]}else{vec![("Content-Type","application/json"),("Authorization",&auth)]};
        let resp=t.request("Scryer","POST",&url,&headers,Some(&bytes),Duration::from_secs(10)).map_err(|e|e.to_string())?;
        if !(200..300).contains(&resp.status){return Err(format!("HTTP {}",resp.status));}
        let v:Value=serde_json::from_slice(&resp.body).map_err(|e|e.to_string())?;
        if let Some(errs)=v.get("errors"){return Err(errs.to_string());}
        Ok(v.get("data").cloned().unwrap_or(json!({})))
    };
    // login admin, mint/reuse api key in config
    let mut token=app.cfg.scryer_api_key.clone();
    if token.trim().is_empty(){
        match gql("mutation($i:LoginInput!){login(input:$i){token}}",json!({"i":{"username":"admin","password":app.cfg.scryer_admin_password}}),""){
            Ok(v)=>{token=v.pointer("/login/token").and_then(Value::as_str).unwrap_or("").to_string();}
            Err(e)=>return format!("Scryer: not ready/login failed ({e}); wiring skipped"),
        }
        if let Ok(v)=gql("mutation($i:CreateMyApiKeyInput!){createMyApiKey(input:$i){apiKey}}",json!({"i":{"label":"nyams","expiry":"NEVER"}}),&token){
            if let Some(k)=v.pointer("/createMyApiKey/apiKey").and_then(Value::as_str){
                let mut cfg=app.cfg.clone();cfg.scryer_api_key=k.to_string();if let Err(e)=cfg.save(&app.env_path){return format!("Scryer: API key minted but saving it to .env failed: {e}; wiring skipped");}token=k.to_string();
            }
        }
    }
    let mut notes=Vec::new();let mut errors=Vec::new();
    // libraries
    let libs=gql("{ libraries { id name facet roots { path } } }",json!({}),&token).unwrap_or(json!({}));
    let existing=serde_json::to_string(&libs).unwrap_or_default();
    for (facet,name,root) in [("MOVIE","Movies",&desired.movies_root),("SHOW","Shows",&desired.tv_root),("MUSIC","Music",&desired.music_root)]{
        if existing.contains(root.as_str()){continue;}
        match gql("mutation($i:CreateLibraryInput!){createLibrary(input:$i){id name}}",json!({"i":{"facet":facet,"name":name,"roots":[{"path":root,"isDefault":true}]}}),&token){
            Ok(_)=>notes.push(format!("library {name}")),Err(e)=>errors.push(format!("library {name}: {e}"))}
    }
    // Prowlarr indexer
    if service_enabled(app,"prowlarr") && !app.cfg.prowlarr_api_key.trim().is_empty(){
        let q="mutation($i:CreateIndexerConfigInput!){createIndexerConfig(input:$i){id name}}";
        let vars=json!({"i":{"name":"Prowlarr (NYAMS)","providerType":"prowlarr","isEnabled":true,"enableInteractiveSearch":true,"enableAutoSearch":true,"config":[{"key":"base_url","stringValue":"http://prowlarr:9696"},{"key":"api_key","secretValue":app.cfg.prowlarr_api_key}]}});
        match gql(q,vars,&token){Ok(_)=>notes.push("Prowlarr indexer".into()),Err(e) if e.contains("exist")||e.contains("duplicate")=>notes.push("Prowlarr indexer present".into()),Err(e)=>errors.push(format!("indexer: {e}"))}
    }
    // download client qBit via plugin type qbittorrent, fallback Weaver note
    if service_enabled(app,"qbittorrent"){
        let q="mutation($i:CreateDownloadClientConfigInput!){createDownloadClientConfig(input:$i){id name}}";
        let vars=json!({"i":{"name":"qBittorrent (NYAMS)","clientType":"qbittorrent","isEnabled":true,"config":[{"key":"base_url","stringValue":"http://qbittorrent:8081"},{"key":"username","stringValue":"admin"},{"key":"password","secretValue":app.cfg.qbittorrent_password}]}});
        match gql(q,vars,&token){Ok(_)=>notes.push("qBit download client".into()),Err(e)=>errors.push(format!("qBit client (install qBit WASM plugin in Scryer if missing): {e}"))}
    }
    // subtitles settings read-merge-write simplified: update with required fields
    let langs:Vec<Value>=app.cfg.subtitle_languages.split(',').map(str::trim).filter(|s|!s.is_empty()).map(|l|json!({"code":l,"hearingImpaired":false,"forced":false})).collect();
    if !langs.is_empty(){
        let q="mutation($i:UpdateSubtitleSettingsInput!){updateSubtitleSettings(input:$i){enabled}}";
        let vars=json!({"i":{"enabled":true,"languages":langs,"autoDownloadOnImport":true,"minimumScoreSeries":90,"minimumScoreMovie":70,"searchIntervalHours":6,"includeAiTranslated":false,"includeMachineTranslated":false,"syncEnabled":false,"syncThresholdSeries":0,"syncThresholdMovie":0,"syncMaxOffsetSeconds":0}});
        match gql(q,vars,&token){Ok(_)=>notes.push("subtitle languages".into()),Err(e)=>errors.push(format!("subtitles: {e}"))}
    }
    // media server
    if let Ok(set)=crate::stack::enabled_set(&app.cfg){
        if let Some(primary)=&set.primary_media{
            if ["jellyfin","ferrofin"].contains(&primary.as_str()){
                let q="mutation($i:CreateMediaServerConnectionInput!){createMediaServerConnection(input:$i){id}}";
                let vars=json!({"i":{"provider":"JELLYFIN","displayName":format!("{primary} (NYAMS)"),"baseUrl":format!("http://{primary}:8096"),"enabled":true,"loginEnabled":false,"linkingEnabled":false,"autoAddEnabled":false,"apiKey":app.cfg.jellyfin_api_key}});
                match gql(q,vars,&token){Ok(_)=>notes.push(format!("media server {primary}")),Err(e) if e.contains("exist")=>{},Err(e)=>errors.push(format!("media server: {e}"))}
            }
        }
    }
    if errors.is_empty(){format!("Scryer: primary wiring correct ({})",notes.join(", "))}
    else{format!("Scryer: wiring failed: {}; done: {}",errors.join("; "),notes.join(", "))}
}

pub(super) fn recyclarr_config(app:&App)->Option<String>{
    if !service_enabled(app,"recyclarr"){return None;}
    let dir=app.install_dir.join("config/recyclarr");let _=std::fs::create_dir_all(&dir);
    let yml=format!("sonarr:\n  main:\n    base_url: http://sonarr:8989\n    api_key: {}\n    quality_definition:\n      type: series\n    quality_profiles:\n      - name: HD-1080p\n        reset_unmatched_scores:\n          enabled: true\nradarr:\n  main:\n    base_url: http://radarr:7878\n    api_key: {}\n    quality_definition:\n      type: movie\n    quality_profiles:\n      - name: HD-1080p\n        reset_unmatched_scores:\n          enabled: true\n",app.cfg.sonarr_api_key,app.cfg.radarr_api_key);
    match nyams_config::atomic_write(&dir.join("recyclarr.yml"),&yml){
        Ok(true)=>Some("Recyclarr: TRaSH quality config generated (sync runs in container)".into()),
        Ok(false)=>Some("Recyclarr: TRaSH quality config correct".into()),
        Err(e)=>Some(format!("Recyclarr: config failed: {e}")),
    }
}
