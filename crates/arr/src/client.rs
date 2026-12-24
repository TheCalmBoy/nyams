use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Duration;

use super::error::{check_status, ApiError, ApiResult, Secret};
use super::retry::{classify_retry, RetryClass, RetryContext};
use super::transport::{Response, Transport};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArrKind {
    Sonarr,
    Radarr,
    Lidarr,
    Prowlarr,
}

impl ArrKind {
    pub fn name(self) -> &'static str {
        match self {
            ArrKind::Sonarr => "Sonarr",
            ArrKind::Radarr => "Radarr",
            ArrKind::Lidarr => "Lidarr",
            ArrKind::Prowlarr => "Prowlarr",
        }
    }
    pub fn api_version(self) -> &'static str {
        match self {
            ArrKind::Sonarr | ArrKind::Radarr => "v3",
            ArrKind::Lidarr | ArrKind::Prowlarr => "v1",
        }
    }
    pub fn default_port(self) -> u16 {
        match self {
            ArrKind::Sonarr => 8989,
            ArrKind::Radarr => 7878,
            ArrKind::Lidarr => 8686,
            ArrKind::Prowlarr => 9696,
        }
    }
    pub fn category_field(self) -> (&'static str, &'static str) {
        match self {
            ArrKind::Sonarr => ("tvCategory", "tv"),
            ArrKind::Radarr => ("movieCategory", "movies"),
            ArrKind::Lidarr => ("musicCategory", "music"),
            ArrKind::Prowlarr => ("category", "prowlarr"),
        }
    }
    /// Categories Prowlarr syncs to this Arr, in mapping order:
    /// anime 5070 before base TV 5000 (5070 is a subset of 5000
    /// and first match wins when Prowlarr maps an indexer's
    /// categories — nixflix ordering). The order is desired
    /// state, not a set: planners/diffs compare it exactly, so an
    /// application stored in the old 5000-first order updates once.
    pub fn sync_categories(self) -> &'static [i64] {
        match self {
            ArrKind::Sonarr => &[5070, 5000, 5010, 5020, 5030, 5040, 5045, 5050, 5060, 5080],
            ArrKind::Radarr => &[2000, 2010, 2020, 2030, 2040, 2045, 2050, 2060, 2070, 2080],
            ArrKind::Lidarr => &[3000, 3010, 3020, 3030, 3040],
            ArrKind::Prowlarr => &[],
        }
    }
    pub fn managed_app_name(self) -> String {
        format!("{} (NYAMS)", self.name())
    }
}

/// Order a mapped-category list so a subcategory precedes its
/// base category (anime 5070 before TV 5000): Prowlarr mapping
/// is first-match, so base-first would swallow anime releases
/// into the plain TV category. Stable for everything else;
/// duplicates are dropped keeping first occurrence. Any future
/// indexer/application category list nyams writes goes through
/// this (or `sync_categories`, already ordered) — never raw.
pub fn order_mapped_categories(categories: &[i64]) -> Vec<i64> {
    let mut ordered: Vec<i64> = Vec::with_capacity(categories.len());
    for &cat in categories {
        if !ordered.contains(&cat) {
            ordered.push(cat);
        }
    }
    if let (Some(anime), Some(base)) = (
        ordered.iter().position(|c| *c == 5070),
        ordered.iter().position(|c| *c == 5000),
    ) {
        if anime > base {
            let cat = ordered.remove(anime);
            ordered.insert(base, cat);
        }
    }
    ordered
}


/// Arr `fields` access; merge preserves unknown keys (PUT replaces all).
pub fn field_value<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.get("fields")?
        .as_array()?
        .iter()
        .find(|f| f.get("name").and_then(Value::as_str) == Some(name))?
        .get("value")
}

pub fn merge_fields(existing: Option<&Value>, updates: &[(&str, Value)]) -> Value {
    let mut fields: Vec<Value> = existing
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|f| f.is_object()).cloned().collect())
        .unwrap_or_default();
    for (name, value) in updates {
        if let Some(f) = fields
            .iter_mut()
            .find(|f| f.get("name").and_then(Value::as_str) == Some(name))
        {
            if let Some(obj) = f.as_object_mut() {
                obj.insert("value".into(), value.clone());
            }
        } else {
            fields.push(json!({"name": name, "value": value}));
        }
    }
    Value::Array(fields)
}

pub(super) fn valid_id(obj: &Map<String, Value>) -> Option<i64> {
    obj.get("id").and_then(Value::as_i64).filter(|id| *id > 0)
}

/// Lidarr root-folder payload: unlike Sonarr/Radarr it requires a
/// name + existing default metadata/quality profile ids (caller
/// fetches profiles; first valid id each). Name = path basename
/// (root-only -> `Music`). No profile = typed error, never guessed id.
pub fn lidarr_root_folder_payload(
    path: &str,
    metadata_profiles: &[Map<String, Value>],
    quality_profiles: &[Map<String, Value>],
    existing_names: &[String],
) -> ApiResult<Value> {
    let first_id = |profiles: &[Map<String, Value>], what: &str| {
        profiles.iter().find_map(valid_id).ok_or_else(|| ApiError::Malformed {
            service: "Lidarr",
            what: "root folder profiles",
            detail: format!(
                "no {what} profile exists; create one in Lidarr Settings > Profiles, then retry"
            ),
        })
    };
    let base_name = path
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("Music");
    // Names unique: suffix -2, -3, ... until free (case-insensitive).
    let mut name = base_name.to_string();
    let mut suffix = 2u32;
    while existing_names
        .iter()
        .any(|n| n.trim().eq_ignore_ascii_case(&name))
    {
        name = format!("{base_name}-{suffix}");
        suffix += 1;
    }
    Ok(json!({
        "name": name,
        "path": path,
        "defaultMetadataProfileId": first_id(metadata_profiles, "metadata")?,
        "defaultQualityProfileId": first_id(quality_profiles, "quality")?,
        "defaultTags": [],
    }))
}

fn json_list(service: &'static str, body: &[u8], what: &'static str) -> ApiResult<Vec<Map<String, Value>>> {
    let v: Value = serde_json::from_slice(body).map_err(|e| ApiError::Malformed {
        service,
        what,
        detail: format!("invalid JSON: {e}"),
    })?;
    let arr = v.as_array().ok_or_else(|| ApiError::Malformed {
        service,
        what,
        detail: "expected a JSON list".into(),
    })?;
    Ok(arr.iter().filter_map(|i| i.as_object().cloned()).collect())
}

fn json_object(service: &'static str, body: &[u8], what: &'static str) -> ApiResult<Map<String, Value>> {
    let v: Value = serde_json::from_slice(body).map_err(|e| ApiError::Malformed {
        service,
        what,
        detail: format!("invalid JSON: {e}"),
    })?;
    v.as_object().cloned().ok_or_else(|| ApiError::Malformed {
        service,
        what,
        detail: "expected a JSON object".into(),
    })
}


pub struct ArrClient {
    transport: Arc<dyn Transport>,
    base: String, // no trailing slash, may include urlBase path
    api_key: Secret,
    pub kind: ArrKind,
}

impl ArrClient {
    pub fn new(
        transport: Arc<dyn Transport>,
        base: &str,
        api_key: Secret,
        kind: ArrKind,
    ) -> Self {
        ArrClient {
            transport,
            base: base.trim_end_matches('/').to_string(),
            api_key,
            kind,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/{}{}", self.base, self.kind.api_version(), path)
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> ApiResult<Response> {
        let payload = body.map(|b| serde_json::to_vec(b).expect("Value serializes"));
        let mut headers = vec![
            ("X-Api-Key", self.api_key.expose()),
            ("Accept", "application/json"),
        ];
        if payload.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
        // GETs retry once on connect error; writes never (duplicates).
        let attempts = if method == "GET" { 2 } else { 1 };
        let mut last = None;
        for attempt in 0..attempts {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(250));
            }
            match self.transport.request(
                self.kind.name(),
                method,
                &self.url(path),
                &headers,
                payload.as_deref(),
                Duration::from_secs(15),
            ) {
                Ok(resp) => {
                    check_status(self.kind.name(), resp.status, &resp.body)?;
                    return Ok(resp);
                }
                Err(e @ ApiError::Unreachable { .. }) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.expect("attempts >= 1"))
    }

    pub fn system_status(&self) -> ApiResult<Map<String, Value>> {
        let resp = self.call("GET", "/system/status", None)?;
        json_object(self.kind.name(), &resp.body, "system status")
    }

    /// Poll until ready/deadline, classified by
    /// [`classify_retry`] in readiness context: unreachable and
    /// 429/502/503/504 (still booting/migrating) retry to
    /// deadline, early 500 retries briefly, 401/auth early-stops
    /// (waiting cannot fix a wrong key), other 4xx/redirects
    /// abort. Sleep capped at remaining deadline.
    pub fn wait_ready(&self, deadline: Duration) -> ApiResult<Map<String, Value>> {
        let start = std::time::Instant::now();
        let mut attempt: u32 = 0;
        loop {
            match self.system_status() {
                Ok(s) => return Ok(s),
                Err(e)
                    if classify_retry(&e, attempt, RetryContext::Readiness)
                        == RetryClass::Retry =>
                {
                    let elapsed = start.elapsed();
                    if elapsed >= deadline {
                        return Err(e);
                    }
                    attempt += 1;
                    std::thread::sleep(
                        Duration::from_millis(500).min(deadline - elapsed),
                    );
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn health(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/health", None)?;
        json_list(self.kind.name(), &resp.body, "health")
    }

    pub fn download_clients(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/downloadclient", None)?;
        json_list(self.kind.name(), &resp.body, "download clients")
    }

    pub fn download_client_schema(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/downloadclient/schema", None)?;
        json_list(self.kind.name(), &resp.body, "download client schema")
    }

    pub fn create_download_client(&self, payload: &Value) -> ApiResult<Map<String, Value>> {
        let resp = self.call("POST", "/downloadclient", Some(payload))?;
        json_object(self.kind.name(), &resp.body, "created download client")
    }

    pub fn update_download_client(&self, id: i64, payload: &Value) -> ApiResult<()> {
        self.call("PUT", &format!("/downloadclient/{id}"), Some(payload))?;
        Ok(())
    }

    /// Servarr's download-client connection test, without saving:
    /// distinguishes "Servarr cannot reach qBittorrent" from a save
    /// that never landed.
    pub fn test_download_client(&self, payload: &Value) -> ApiResult<()> {
        self.call("POST", "/downloadclient/test", Some(payload))?;
        Ok(())
    }

    /// Create with `?forceSave=true` (skips Servarr's test). Only when
    /// caller proved login/routing ([`super::qbit_client::qbit_verify_gate`]) and reports
    /// test failure separately — never mask "Unable to connect".
    pub fn create_download_client_force_save(
        &self,
        payload: &Value,
    ) -> ApiResult<Map<String, Value>> {
        let resp = self.call("POST", "/downloadclient?forceSave=true", Some(payload))?;
        json_object(self.kind.name(), &resp.body, "created download client")
    }

    /// Update with `?forceSave=true`; same gating as create. Lands a
    /// corrected host when Servarr's own test is the broken part.
    pub fn update_download_client_force_save(
        &self,
        id: i64,
        payload: &Value,
    ) -> ApiResult<()> {
        self.call(
            "PUT",
            &format!("/downloadclient/{id}?forceSave=true"),
            Some(payload),
        )?;
        Ok(())
    }

    pub fn remote_path_mappings(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/remotepathmapping", None)?;
        json_list(self.kind.name(), &resp.body, "remote path mappings")
    }

    pub fn create_remote_path_mapping(&self, payload: &Value) -> ApiResult<()> {
        self.call("POST", "/remotepathmapping", Some(payload))?;
        Ok(())
    }

    pub fn update_remote_path_mapping(&self, id: i64, payload: &Value) -> ApiResult<()> {
        self.call("PUT", &format!("/remotepathmapping/{id}"), Some(payload))?;
        Ok(())
    }

    pub fn root_folders(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/rootfolder", None)?;
        json_list(self.kind.name(), &resp.body, "root folders")
    }

    pub fn metadata_profiles(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/metadataprofile", None)?;
        json_list(self.kind.name(), &resp.body, "metadata profiles")
    }

    pub fn quality_profiles(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/qualityprofile", None)?;
        json_list(self.kind.name(), &resp.body, "quality profiles")
    }

    pub fn create_root_folder(&self, path: &str) -> ApiResult<()> {
        if self.kind != ArrKind::Lidarr {
            self.call("POST", "/rootfolder", Some(&json!({"path": path})))?;
            return Ok(());
        }
        // Lidarr needs Name+profile ids (bare {path} 400s). Existing
        // root for this path = success, no profile fetch/POST.
        let norm = |p: &str| {
            let p = p.trim_end_matches('/');
            if p.is_empty() { "/".to_string() } else { p.to_string() }
        };
        let existing = self.root_folders()?;
        if existing.iter().any(|f| {
            f.get("path")
                .and_then(Value::as_str)
                .is_some_and(|p| norm(p) == norm(path))
        }) {
            return Ok(());
        }
        let existing_names: Vec<String> = existing
            .iter()
            .filter_map(|f| f.get("name").and_then(Value::as_str).map(str::to_string))
            .collect();
        let payload = lidarr_root_folder_payload(
            path,
            &self.metadata_profiles()?,
            &self.quality_profiles()?,
            &existing_names,
        )?;
        self.call("POST", "/rootfolder", Some(&payload))?;
        Ok(())
    }

    pub fn host_config(&self) -> ApiResult<Map<String, Value>> {
        let resp = self.call("GET", "/config/host", None)?;
        json_object(self.kind.name(), &resp.body, "host config")
    }

    pub fn update_host_config(&self, payload: &Value) -> ApiResult<()> {
        // Use the id GET returned, not assumed singleton id 1.
        let id = payload
            .get("id")
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
            .unwrap_or(1);
        self.call("PUT", &format!("/config/host/{id}"), Some(payload))?;
        Ok(())
    }


    pub fn media_management_config(&self) -> ApiResult<Map<String, Value>> {
        let resp = self.call("GET", "/config/mediamanagement", None)?;
        json_object(self.kind.name(), &resp.body, "media management config")
    }

    pub fn update_media_management_config(&self, payload: &Value) -> ApiResult<()> {
        let id = payload.get("id").and_then(Value::as_i64).filter(|id| *id > 0).unwrap_or(1);
        self.call("PUT", &format!("/config/mediamanagement/{id}"), Some(payload))?;
        Ok(())
    }

    pub fn applications(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/applications", None)?;
        json_list(self.kind.name(), &resp.body, "applications")
    }

    pub fn application_schema(&self) -> ApiResult<Vec<Map<String, Value>>> {
        let resp = self.call("GET", "/applications/schema", None)?;
        json_list(self.kind.name(), &resp.body, "application schema")
    }

    pub fn create_application(&self, payload: &Value) -> ApiResult<()> {
        self.call("POST", "/applications", Some(payload))?;
        Ok(())
    }

    pub fn update_application(&self, id: i64, payload: &Value) -> ApiResult<()> {
        self.call("PUT", &format!("/applications/{id}"), Some(payload))?;
        Ok(())
    }

    pub fn get_json(&self,path:&str)->ApiResult<Value>{let r=self.call("GET",path,None)?;serde_json::from_slice(&r.body).map_err(|e|ApiError::Malformed{service:self.kind.name(),what:"json",detail:e.to_string()})}
    pub fn send_json(&self,method:&str,path:&str,payload:&Value)->ApiResult<Value>{let r=self.call(method,path,Some(payload))?;Ok(serde_json::from_slice(&r.body).unwrap_or(Value::Null))}
    pub fn trigger_indexer_sync(&self) -> ApiResult<()> {
        self.call(
            "POST",
            "/command",
            Some(&json!({"name": "ApplicationIndexerSync"})),
        )?;
        Ok(())
    }
}
