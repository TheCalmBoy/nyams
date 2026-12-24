use serde_json::{json, Map, Value};
use std::fmt;

use super::client::{field_value, merge_fields, valid_id, ArrKind};
use super::error::{Secret, MANAGED_CLIENT_NAME};
use super::host::{
    client_port, host_is_private_candidate, host_is_this_machine,
};

// Planner: pure diff, desired vs actual. Idempotent — applying a
// plan then re-planning yields all Noop. `--dry-run` prints it.

#[derive(Clone, Debug)]
pub struct DesiredClient {
    /// Resolved for network mode: host-net 127.0.0.1, bridge gateway,
    /// other machine as entered.
    pub host: String,
    pub port: u16,
    pub use_ssl: bool,
    pub url_base: String,
    pub username: String,
    pub password: Secret,
    pub category: String,
    pub this_machine: bool,
}

#[derive(Clone, Debug)]
pub struct DesiredMapping {
    pub host: String,
    pub remote_path: String,
    pub local_path: String,
    pub this_machine: bool,
}

/// Planner output. Payloads carry plaintext secrets (sent as-is), so
/// `Debug` is manual and redacts secret-named values at any depth.
#[derive(PartialEq)]
pub enum Action {
    CreateClient { fields: Vec<(String, Value)> },
    UpdateClient { id: i64, payload: Value, adopted: bool },
    CreateMapping { payload: Value },
    UpdateMapping { id: i64, payload: Value },
    CreateApplication { fields: Vec<(String, Value)> },
    UpdateApplication { id: i64, payload: Value },
    Noop { what: &'static str },
    Skip { reason: String },
}

/// Credential field/key names, matched substring on alphanumeric-
/// lowercased name (future `refreshToken` redacted automatically;
/// over-redacting `tokenCount` in debug is fine).
fn is_secret_field(name: &str) -> bool {
    let norm: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    [
        "password",
        "passwd",
        "apikey",
        "secret",
        "token",
        "privatekey",
        "authorization",
        "cookie",
        "credential",
    ]
    .iter()
    .any(|k| norm.contains(k))
}

/// Clone with secret-named values redacted at any depth, covering
/// direct keys and Arr `{name: password, value}` field objects.
pub(super) fn redact_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let field_is_secret = map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(is_secret_field);
            Value::Object(
                map.iter()
                    .map(|(k, v)| {
                        let v = if is_secret_field(k) || (field_is_secret && k == "value") {
                            Value::String("<redacted>".into())
                        } else {
                            redact_value(v)
                        };
                        (k.clone(), v)
                    })
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        other => other.clone(),
    }
}

fn redact_fields(fields: &[(String, Value)]) -> Vec<(String, Value)> {
    fields
        .iter()
        .map(|(name, value)| {
            let value = if is_secret_field(name) {
                Value::String("<redacted>".into())
            } else {
                redact_value(value)
            };
            (name.clone(), value)
        })
        .collect()
}

impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::CreateClient { fields } => f
                .debug_struct("CreateClient")
                .field("fields", &redact_fields(fields))
                .finish(),
            Action::UpdateClient { id, payload, adopted } => f
                .debug_struct("UpdateClient")
                .field("id", id)
                .field("payload", &redact_value(payload))
                .field("adopted", adopted)
                .finish(),
            Action::CreateMapping { payload } => f
                .debug_struct("CreateMapping")
                .field("payload", &redact_value(payload))
                .finish(),
            Action::UpdateMapping { id, payload } => f
                .debug_struct("UpdateMapping")
                .field("id", id)
                .field("payload", &redact_value(payload))
                .finish(),
            Action::CreateApplication { fields } => f
                .debug_struct("CreateApplication")
                .field("fields", &redact_fields(fields))
                .finish(),
            Action::UpdateApplication { id, payload } => f
                .debug_struct("UpdateApplication")
                .field("id", id)
                .field("payload", &redact_value(payload))
                .finish(),
            Action::Noop { what } => f.debug_struct("Noop").field("what", what).finish(),
            Action::Skip { reason } => {
                f.debug_struct("Skip").field("reason", reason).finish()
            }
        }
    }
}

/// Servarr masks secrets on GET as `********`: never adopt/log/compare
/// literally — that made the client "drift" and re-PUT (re-running
/// Servarr's qBittorrent test) on every start.
pub fn is_masked_secret(value: &str) -> bool {
    value.len() >= 4 && value.chars().all(|c| c == '*')
}

/// Bare host for Servarr `host` field (hostname/IP only, not URL):
/// URL/port/userinfo spellings fail its save-time test. IPv6 loses
/// brackets (field takes `::1`).
pub fn normalize_qbit_host_field(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix("http://")
        .or_else(|| host.strip_prefix("https://"))
        .unwrap_or(host);
    let host = host.split('/').next().unwrap_or(host);
    let host = host.rsplit('@').next().unwrap_or(host).trim();
    if let Some(stripped) = host.strip_prefix('[') {
        if let Some((inside, _)) = stripped.split_once(']') {
            return inside.trim().to_string();
        }
    }
    // Single-colon host:port: port is a separate field. Bare IPv6 left alone.
    if host.matches(':').count() == 1 {
        if let Some((name, port)) = host.rsplit_once(':') {
            if !name.is_empty() && port.parse::<u16>().is_ok() {
                return name.trim().to_string();
            }
        }
    }
    host.to_string()
}

/// `urlBase` shape: empty or `/name` (no trailing slash); Servarr
/// concatenates host:port+urlBase, so a missing slash breaks its test.
fn normalize_url_base(url_base: &str) -> String {
    let trimmed = url_base.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

fn client_fields(kind: ArrKind, d: &DesiredClient, include_credentials: bool) -> Vec<(String, Value)> {
    let (cat_field, default_category) = kind.category_field();
    let category = if d.category.trim().is_empty() {
        default_category.to_string()
    } else {
        d.category.trim().to_string()
    };
    let mut fields = vec![
        ("host".into(), json!(normalize_qbit_host_field(&d.host))),
        ("port".into(), json!(d.port)),
        ("useSsl".into(), json!(d.use_ssl)),
        ("urlBase".into(), json!(normalize_url_base(&d.url_base))),
        (cat_field.into(), json!(category)),
    ];
    if include_credentials {
        fields.push(("username".into(), json!(d.username)));
        fields.push(("password".into(), json!(d.password.expose())));
    }
    fields
}

/// Field comparison tolerant of Servarr round-trips (string port,
/// `"false"` useSsl, urlBase `/` vs empty, host spelling) and masked
/// secrets: masked stored secret matches non-empty desired (else PUT
/// and save-time login test every start). Real drift still updates and
/// carries the real secret.
fn field_values_match(name: &str, got: &Value, want: &Value) -> bool {
    if got == want {
        return true;
    }
    if is_secret_field(name) {
        if let (Some(got), Some(want)) = (got.as_str(), want.as_str()) {
            return is_masked_secret(got) && !want.is_empty();
        }
    }
    match name {
        "host" => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => normalize_qbit_host_field(g)
                .eq_ignore_ascii_case(&normalize_qbit_host_field(w)),
            _ => false,
        },
        "urlBase" => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => normalize_url_base(g) == normalize_url_base(w),
            _ => false,
        },
        "port" => {
            let num = |v: &Value| match v {
                Value::Number(n) => n.as_u64(),
                Value::String(s) => s.trim().parse().ok(),
                _ => None,
            };
            num(got).is_some() && num(got) == num(want)
        }
        "useSsl" => {
            let boolean = |v: &Value| match v {
                Value::Bool(b) => Some(*b),
                Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                },
                _ => None,
            };
            boolean(got).is_some() && boolean(got) == boolean(want)
        }
        "baseUrl" | "prowlarrUrl" => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => {
                g.trim().trim_end_matches('/') == w.trim().trim_end_matches('/')
            }
            _ => false,
        },
        _ => match (got.as_str(), want.as_str()) {
            (Some(g), Some(w)) => g.trim() == w.trim(),
            _ => false,
        },
    }
}

fn fields_match(obj: &Map<String, Value>, fields: &[(String, Value)]) -> bool {
    fields.iter().all(|(name, want)| match field_value(obj, name) {
        Some(got) => field_values_match(name, got, want),
        // Absent field + default desired = correct; Servarr omits defaults.
        None => matches!(want, Value::Bool(false))
            || want.as_str().is_some_and(|s| s.is_empty()),
    })
}

/// One field that would change. `before`/`after` are display-safe:
/// secret-named values and URL userinfo are redacted at diff time,
/// so a `Change` can be logged/Debug-printed/shown in a plan
/// preview without leaking the credentials it carries.
#[derive(Clone, PartialEq, Debug)]
pub struct FieldChange {
    pub field: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChangeKind {
    Create,
    Update,
    Noop,
}

/// Desired-vs-actual diff for one managed resource: what apply
/// would do, field by field. This is the anti-skip-by-name record
/// (LavX flaw): an existing object whose host/category/secret
/// drifted is an `Update` naming those fields, never "already
/// there". Foreign/unmanaged objects are never diffed into an
/// update by callers — planners decide ownership, this only diffs.
#[derive(Clone, PartialEq, Debug)]
pub struct Change {
    pub kind: ChangeKind,
    pub resource: String,
    pub id: Option<i64>,
    pub fields: Vec<FieldChange>,
}

impl Change {
    pub fn is_noop(&self) -> bool {
        self.kind == ChangeKind::Noop
    }
    pub fn field_names(&self) -> Vec<&str> {
        self.fields.iter().map(|f| f.field.as_str()).collect()
    }
    /// `update download client #7: host 127.0.0.1 -> qbittorrent,
    /// password <redacted> -> <redacted>`; noop names the resource.
    pub fn summary(&self) -> String {
        let verb = match self.kind {
            ChangeKind::Create => "create",
            ChangeKind::Update => "update",
            ChangeKind::Noop => "already correct",
        };
        let id = self.id.map(|id| format!(" #{id}")).unwrap_or_default();
        if self.fields.is_empty() {
            return format!("{verb} {}{id}", self.resource);
        }
        let show = |v: &Option<Value>| match v {
            None => "(absent)".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        };
        let parts: Vec<String> = self
            .fields
            .iter()
            .map(|f| format!("{} {} -> {}", f.field, show(&f.before), show(&f.after)))
            .collect();
        format!("{verb} {}{id}: {}", self.resource, parts.join(", "))
    }
}

/// Counts line for a reconcile pass, LavX-style: how much was
/// fixed vs already correct, so a no-op run reads as verified,
/// not as skipped.
pub fn summarize_changes(changes: &[Change]) -> String {
    let count = |kind: ChangeKind| changes.iter().filter(|c| c.kind == kind).count();
    format!(
        "{} to create, {} to update, {} already correct",
        count(ChangeKind::Create),
        count(ChangeKind::Update),
        count(ChangeKind::Noop)
    )
}

fn display_value(field: &str, value: &Value) -> Value {
    if is_secret_field(field) {
        return Value::String("<redacted>".into());
    }
    match redact_value(value) {
        Value::String(s) => {
            Value::String(super::error::redact_url_userinfo(&s))
        }
        other => other,
    }
}

/// Diff desired `fields` against one actual object (`None` =
/// absent, a create). Actual values are read from the Servarr
/// `fields` array first, then top-level keys (enable, syncLevel,
/// mapping paths). Comparison reuses planner tolerance (masked
/// secrets, string ports, urlBase/host spellings, absent-default),
/// so the diff never disagrees with the planner's noop decision
/// for the same fields. Desired field order is preserved — for
/// `syncCategories` that order is itself desired state (anime
/// 5070 before base 5000), so a reordered actual is an update.
pub fn diff_desired_fields(
    resource: &str,
    actual: Option<&Map<String, Value>>,
    desired: &[(String, Value)],
) -> Change {
    let Some(actual) = actual else {
        return Change {
            kind: ChangeKind::Create,
            resource: resource.to_string(),
            id: None,
            fields: desired
                .iter()
                .map(|(name, want)| FieldChange {
                    field: name.clone(),
                    before: None,
                    after: Some(display_value(name, want)),
                })
                .collect(),
        };
    };
    let mut fields = Vec::new();
    for (name, want) in desired {
        let got = field_value(actual, name).or_else(|| actual.get(name));
        let matches = match got {
            Some(got) => field_values_match(name, got, want),
            None => matches!(want, Value::Bool(false))
                || want.as_str().is_some_and(|s| s.is_empty()),
        };
        if !matches {
            fields.push(FieldChange {
                field: name.clone(),
                before: got.map(|v| display_value(name, v)),
                after: Some(display_value(name, want)),
            });
        }
    }
    Change {
        kind: if fields.is_empty() {
            ChangeKind::Noop
        } else {
            ChangeKind::Update
        },
        resource: resource.to_string(),
        id: valid_id(actual),
        fields,
    }
}

/// Diff the managed/adopted download client. `include_credentials`
/// false for adoption (name/category/credentials stay the user's;
/// only routing + enable are desired).
pub fn diff_download_client(
    kind: ArrKind,
    desired: &DesiredClient,
    actual: Option<&Map<String, Value>>,
    include_credentials: bool,
) -> Change {
    let mut fields = client_fields(kind, desired, include_credentials);
    if !include_credentials {
        let (cat_field, _) = kind.category_field();
        fields.retain(|(n, _)| n != cat_field);
    }
    fields.push(("enable".into(), json!(true)));
    diff_desired_fields("download client", actual, &fields)
}

/// Diff a remote path mapping (top-level host/remote/local).
pub fn diff_remote_path_mapping(
    desired: &DesiredMapping,
    actual: Option<&Map<String, Value>>,
) -> Change {
    let fields = vec![
        ("host".into(), json!(desired.host)),
        ("remotePath".into(), json!(desired.remote_path)),
        ("localPath".into(), json!(desired.local_path)),
    ];
    // Path spelling (trailing slash) is not drift; normalize the
    // actual side the same way the planner compares it.
    let normalized = actual.map(|m| {
        let mut m = m.clone();
        for key in ["remotePath", "localPath"] {
            if let Some(v) = m.get(key).and_then(Value::as_str) {
                let v = norm_path(v);
                m.insert(key.into(), json!(v));
            }
        }
        m
    });
    let desired_norm: Vec<(String, Value)> = fields
        .into_iter()
        .map(|(n, v)| {
            let v = match v.as_str() {
                Some(s) if n != "host" => json!(norm_path(s)),
                _ => v,
            };
            (n, v)
        })
        .collect();
    diff_desired_fields("remote path mapping", normalized.as_ref(), &desired_norm)
}

fn apply_fields(obj: &Map<String, Value>, fields: &[(String, Value)]) -> Value {
    let mut payload = obj.clone();
    let updates: Vec<(&str, Value)> =
        fields.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
    let merged = merge_fields(payload.get("fields"), &updates);
    payload.insert("fields".into(), merged);
    Value::Object(payload)
}

pub fn plan_download_client(
    kind: ArrKind,
    desired: &DesiredClient,
    actual: &[Map<String, Value>],
) -> Action {
    plan_download_client_with_hosts(kind, desired, actual, &[])
}

/// As [`plan_download_client`], own interface IPs also counting as
/// this-machine (stale LAN-IP client is not foreign).
pub fn plan_download_client_with_hosts(
    kind: ArrKind,
    desired: &DesiredClient,
    actual: &[Map<String, Value>],
    this_machine_hosts: &[String],
) -> Action {
    let qbit: Vec<&Map<String, Value>> = actual
        .iter()
        .filter(|c| {
            c.get("implementation").and_then(Value::as_str) == Some("QBittorrent")
        })
        .collect();

    if let Some(managed) = qbit
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some(MANAGED_CLIENT_NAME))
    {
        let fields = client_fields(kind, desired, true);
        let enable_ok = managed.get("enable").and_then(Value::as_bool) == Some(true);
        if enable_ok && fields_match(managed, &fields) {
            return Action::Noop { what: "download client" };
        }
        let Some(id) = valid_id(managed) else {
            return Action::Skip {
                reason: format!("{} has no valid id; fix it in {} manually", MANAGED_CLIENT_NAME, kind.name()),
            };
        };
        let mut payload = apply_fields(managed, &fields);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("enable".into(), json!(true));
        }
        return Action::UpdateClient { id, payload, adopted: false };
    }

    // Adoption (this-machine qBit only): keep name/category/credentials,
    // correct routing, re-enable disabled.
    if desired.this_machine {
        fn host_of(c: &Map<String, Value>) -> &str {
            field_value(c, "host").and_then(Value::as_str).unwrap_or("")
        }
        // Rank by identity evidence (port+ssl+urlBase, then port, then
        // neither), proven-host before private-IP, enabled before
        // disabled — never list order, so a foreign second instance
        // cannot be hijacked ahead of the exact match. Private-IP
        // eligible only with matching port.
        let identity_rank = |c: &Map<String, Value>| -> u8 {
            if client_port(c) != Some(desired.port) {
                return 2;
            }
            let routing = vec![
                ("useSsl".to_string(), json!(desired.use_ssl)),
                (
                    "urlBase".to_string(),
                    json!(normalize_url_base(&desired.url_base)),
                ),
            ];
            if fields_match(c, &routing) {
                0
            } else {
                1
            }
        };
        type Ranked<'a> = (u8, u8, u8, usize, &'a Map<String, Value>);
        let mut ranked: Vec<Ranked<'_>> = qbit
            .iter()
            .enumerate()
            .filter_map(|(index, c)| {
                let host = host_of(c);
                let host_class = if host_is_this_machine(host, this_machine_hosts) {
                    0
                } else if host_is_private_candidate(host, this_machine_hosts)
                    && client_port(c) == Some(desired.port)
                {
                    1
                } else {
                    return None;
                };
                let disabled =
                    u8::from(c.get("enable").and_then(Value::as_bool) != Some(true));
                Some((identity_rank(c), host_class, disabled, index, *c))
            })
            .collect();
        ranked.sort_by_key(|r| (r.0, r.1, r.2, r.3));
        // Imperfect evidence adopted only as the *only* client (legacy
        // correction); with several, it may be a deliberate second
        // instance — create managed instead of hijacking.
        let adoptable = ranked
            .first()
            .filter(|r| (r.0 == 0 && r.1 == 0) || qbit.len() == 1)
            .map(|r| r.4);
        if let Some(existing) = adoptable {
            let (cat_field, _) = kind.category_field();
            let mut fields = client_fields(kind, desired, false);
            fields.retain(|(n, _)| n != cat_field); // keep user's category
            let enable_ok =
                existing.get("enable").and_then(Value::as_bool) == Some(true);
            if enable_ok && fields_match(existing, &fields) {
                return Action::Noop { what: "download client (adopted)" };
            }
            let Some(id) = valid_id(existing) else {
                return Action::Skip {
                    reason: "existing qBittorrent client has no valid id".into(),
                };
            };
            // Disabled adopted client downloads nothing: flip enable on.
            let mut payload = apply_fields(existing, &fields);
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("enable".into(), json!(true));
            }
            return Action::UpdateClient {
                id,
                payload,
                adopted: true,
            };
        }
    }

    Action::CreateClient { fields: client_fields(kind, desired, true) }
}

pub fn build_create_client(
    schema: &[Map<String, Value>],
    fields: &[(String, Value)],
) -> Option<Value> {
    let template = schema
        .iter()
        .find(|c| c.get("implementation").and_then(Value::as_str) == Some("QBittorrent"))?;
    let mut payload = apply_fields(template, fields);
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("id");
        obj.insert("name".into(), json!(MANAGED_CLIENT_NAME));
        obj.insert("enable".into(), json!(true));
    }
    Some(payload)
}

fn norm_path(p: &str) -> String {
    let t = p.trim();
    if t.len() > 1 {
        t.trim_end_matches('/').to_string()
    } else {
        t.to_string()
    }
}

pub fn plan_remote_path_mapping(
    desired: &DesiredMapping,
    actual: &[Map<String, Value>],
) -> Action {
    plan_remote_path_mapping_with_hosts(desired, actual, &[])
}

/// As [`plan_remote_path_mapping`], own IPs counting as this-machine.
pub fn plan_remote_path_mapping_with_hosts(
    desired: &DesiredMapping,
    actual: &[Map<String, Value>],
    this_machine_hosts: &[String],
) -> Action {
    let get = |m: &Map<String, Value>, k: &str| {
        m.get(k).and_then(Value::as_str).unwrap_or("").to_string()
    };
    // Exact host+remote: fix drifted localPath.
    if let Some(m) = actual.iter().find(|m| {
        get(m, "host") == desired.host
            && norm_path(&get(m, "remotePath")) == norm_path(&desired.remote_path)
    }) {
        if norm_path(&get(m, "localPath")) == norm_path(&desired.local_path) {
            return Action::Noop { what: "remote path mapping" };
        }
        let Some(id) = valid_id(m) else {
            return Action::Skip { reason: "remote path mapping has no valid id".into() };
        };
        let mut payload = m.clone();
        payload.insert("localPath".into(), json!(desired.local_path));
        return Action::UpdateMapping { id, payload: Value::Object(payload) };
    }
    // Stale this-machine mapping: adopt/correct, don't pile up.
    if desired.this_machine {
        // Rank by path evidence (remote, then local, then neither),
        // proven before private-IP; private-IP needs remotePath match.
        // Neither-match adopted only as the *only* mapping, else it may
        // be another client's — create instead of hijacking.
        let mut ranked: Vec<(u8, u8, usize, &Map<String, Value>)> = actual
            .iter()
            .enumerate()
            .filter_map(|(index, m)| {
                let host = get(m, "host");
                let remote_match =
                    norm_path(&get(m, "remotePath")) == norm_path(&desired.remote_path);
                let host_class = if host_is_this_machine(&host, this_machine_hosts) {
                    0
                } else if host_is_private_candidate(&host, this_machine_hosts)
                    && remote_match
                {
                    1
                } else {
                    return None;
                };
                let rank = if remote_match {
                    0
                } else if norm_path(&get(m, "localPath"))
                    == norm_path(&desired.local_path)
                {
                    1
                } else {
                    2
                };
                Some((rank, host_class, index, m))
            })
            .collect();
        ranked.sort_by_key(|r| (r.0, r.1, r.2));
        let adoptable = ranked
            .first()
            .filter(|r| (r.0 < 2 && r.1 == 0) || actual.len() == 1)
            .map(|r| r.3);
        if let Some(m) = adoptable {
            let Some(id) = valid_id(m) else {
                return Action::Skip { reason: "remote path mapping has no valid id".into() };
            };
            let mut payload = m.clone();
            payload.insert("host".into(), json!(desired.host));
            payload.insert("remotePath".into(), json!(desired.remote_path));
            payload.insert("localPath".into(), json!(desired.local_path));
            return Action::UpdateMapping { id, payload: Value::Object(payload) };
        }
    }
    Action::CreateMapping {
        payload: json!({
            "host": desired.host,
            "remotePath": desired.remote_path,
            "localPath": desired.local_path,
        }),
    }
}

#[derive(Clone, Debug)]
pub struct DesiredApplication {
    pub kind: ArrKind, // Sonarr/Radarr/Lidarr as seen from Prowlarr
    pub app_url: String,
    pub prowlarr_url: String,
    pub api_key: Secret,
}

fn application_fields(desired: &DesiredApplication) -> Vec<(String, Value)> {
    vec![
        ("prowlarrUrl".into(), json!(desired.prowlarr_url)),
        ("baseUrl".into(), json!(desired.app_url)),
        ("apiKey".into(), json!(desired.api_key.expose())),
        ("syncCategories".into(), json!(desired.kind.sync_categories())),
    ]
}

/// Diff the managed Prowlarr application, syncLevel included.
/// Category order is desired state (5070 before 5000 for Sonarr),
/// so an actual list in the old order diffs as an update.
pub fn diff_application(
    desired: &DesiredApplication,
    actual: Option<&Map<String, Value>>,
) -> Change {
    let mut fields = application_fields(desired);
    fields.push(("syncLevel".into(), json!("fullSync")));
    diff_desired_fields("prowlarr application", actual, &fields)
}

/// Plan Prowlarr registration: fullSync + categories, never addOnly.
pub fn plan_application(
    desired: &DesiredApplication,
    actual: &[Map<String, Value>],
) -> Action {
    let managed_name = desired.kind.managed_app_name();
    let fields = application_fields(desired);
    if let Some(app) = actual
        .iter()
        .find(|a| a.get("name").and_then(Value::as_str) == Some(managed_name.as_str()))
    {
        let sync_ok =
            app.get("syncLevel").and_then(Value::as_str) == Some("fullSync");
        if sync_ok && fields_match(app, &fields) {
            return Action::Noop { what: "prowlarr application" };
        }
        let Some(id) = valid_id(app) else {
            return Action::Skip {
                reason: format!("{managed_name} has no valid id"),
            };
        };
        let mut payload = apply_fields(app, &fields);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("syncLevel".into(), json!("fullSync"));
        }
        return Action::UpdateApplication { id, payload };
    }
    Action::CreateApplication { fields }
}

pub fn build_create_application(
    schema: &[Map<String, Value>],
    desired: &DesiredApplication,
    fields: &[(String, Value)],
) -> Option<Value> {
    let impl_name = desired.kind.name();
    let template = schema
        .iter()
        .find(|a| a.get("implementation").and_then(Value::as_str) == Some(impl_name))?;
    let mut payload = apply_fields(template, fields);
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("id");
        obj.insert("name".into(), json!(desired.kind.managed_app_name()));
        obj.insert("syncLevel".into(), json!("fullSync"));
    }
    Some(payload)
}

#[cfg(test)]
mod tests;
