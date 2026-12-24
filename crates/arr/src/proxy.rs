use serde_json::{json, Map, Value};
use std::fmt;

use super::host::is_this_machine_alias;
use super::plan::redact_value;

/// Proxy in process env? Service calls bypass it; diagnosis only.
pub fn proxy_env_present() -> bool {
    [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ]
    .iter()
    .any(|k| std::env::var(k).map(|v| !v.trim().is_empty()).unwrap_or(false))
}

/// Does `no_proxy` bypass `host`? Exact, `.suffix`, `*`, CIDR, wildcard.
pub fn proxy_bypasses_host(no_proxy: &str, host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    no_proxy.split(',').any(|raw| {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            return false;
        }
        if entry == "*" || entry == host {
            return true;
        }
        if let Some(suffix) = entry.strip_prefix('.') {
            return host == suffix || host.ends_with(&entry);
        }
        if let Some(prefix) = entry.strip_suffix(".*") {
            return host.starts_with(&format!("{prefix}."));
        }
        if let Some((net, bits)) = entry.split_once('/') {
            if let (Ok(net), Ok(bits), Ok(ip)) = (
                net.parse::<std::net::Ipv4Addr>(),
                bits.parse::<u32>(),
                host.parse::<std::net::Ipv4Addr>(),
            ) {
                if bits <= 32 {
                    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                    return (u32::from(net) & mask) == (u32::from(ip) & mask);
                }
            }
        }
        false
    })
}

// Host proxy: a persisted Servarr proxy at a loopback/gateway alias
// is dead inside bridge (its loopback is the container). Repair only
// that spelling to the host-reaching address; private-IP/hostname
// proxies are the user's choice, preserved verbatim, as are type/
// port/credentials/own ignored addresses. Local addresses bypass via
// both `proxyBypassLocalAddresses` and `proxyBypassFilter` — the
// latter is a comma-separated wildcard list, NOT a regex; an old
// regex entry matches nothing and must be healed wherever persisted.

/// Patterns that must bypass a persisted proxy (wildcard syntax):
/// own services are never proxied; bare service names are not
/// recognised by the local-address check.
pub const PROXY_BYPASS_HOSTS: [&str; 21] = [
    "host.containers.internal",
    "host.docker.internal",
    "192.168.*",
    "10.*",
    "localhost",
    "127.0.0.1",
    "127.*",
    "::1",
    "sonarr",
    "radarr",
    "lidarr",
    "prowlarr",
    "qbittorrent",
    "bazarr",
    "jellyfin",
    "ferrofin",
    "seerr",
    "flaresolverr",
    "holyarrs",
    "unarr",
    "scryer",
];

/// Core bypass hosts as one value; full list enumerates 172.16/12 +
/// CGNAT ranges (wildcards cannot express ranges; `172.*` would
/// bypass public addresses).
pub const PROXY_BYPASS_FILTER: &str = "host.containers.internal,host.docker.internal,192.168.*,10.*,localhost,127.0.0.1,127.*,::1,sonarr,radarr,lidarr,prowlarr,qbittorrent,bazarr,jellyfin,ferrofin,seerr,flaresolverr,holyarrs,unarr,scryer";

/// Old persisted regex: recognise/replace only, never written again.
const OLD_PROXY_BYPASS_REGEX: &str = r"^(host\.containers\.internal|192\.168\..*|10\..*|172\.(1[6-9]|2[0-9]|3[01])\..*|localhost|127\.0\.0\.1|::1|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\..*|sonarr|radarr|lidarr|prowlarr|qbittorrent|bazarr|jellyfin|seerr|flaresolverr)$";

fn proxy_bypass_entries() -> Vec<String> {
    let mut entries: Vec<String> =
        PROXY_BYPASS_HOSTS.iter().map(|h| h.to_string()).collect();
    entries.extend((16..=31).map(|n| format!("172.{n}.*")));
    entries.extend((64..=127).map(|n| format!("100.{n}.*")));
    entries
}

/// Regex-shaped entries match nothing in Servarr: remove, not preserve.
fn is_regex_shaped_entry(entry: &str) -> bool {
    entry.contains(['\\', '^', '$', '|', '(', ')', '[', ']', '{', '}', '+', '?'])
}

/// User's entries with old regex (bare or merged) and regex-shaped
/// entries stripped; plain entries preserved verbatim, in order.
fn preserved_bypass_entries(existing: &str) -> Vec<String> {
    let mut text = existing.trim().to_string();
    if text.contains(OLD_PROXY_BYPASS_REGEX) {
        // Strip bare/(merged) regex scaffolding, keep plain user terms.
        text = text.replace(&format!(")|({OLD_PROXY_BYPASS_REGEX})"), "");
        text = text.replace(&format!("({OLD_PROXY_BYPASS_REGEX})"), "");
        text = text.replace(OLD_PROXY_BYPASS_REGEX, "");
        text = text.replace(")|()", "").replace("|()", "").replace("()", "");
        text = text.trim().trim_matches('|').trim().to_string();
        if let Some(stripped) = text.strip_prefix('(') {
            text = stripped.trim().to_string();
        }
        if text.ends_with(')') && !text.contains('(') {
            text = text.trim_end_matches(')').trim().to_string();
        }
    }
    text.split(',')
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty() && !is_regex_shaped_entry(e))
        .collect()
}

/// Strict coverage: every required entry as its own entry, no
/// regex-shaped entry left (old regex alone forces healing update).
fn proxy_bypass_filter_covers(filter: &str) -> bool {
    let entries: Vec<&str> = filter.split(',').map(str::trim).collect();
    if entries.iter().any(|e| is_regex_shaped_entry(e)) {
        return false;
    }
    if entries.contains(&"*") {
        return true;
    }
    proxy_bypass_entries()
        .iter()
        .all(|want| entries.iter().any(|e| e.eq_ignore_ascii_case(want)))
}

/// Merge required entries, preserving plain, dropping regex-shaped.
fn merged_proxy_bypass_filter(existing: &str) -> String {
    let mut entries = preserved_bypass_entries(existing);
    for want in proxy_bypass_entries() {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(&want)) {
            entries.push(want);
        }
    }
    entries.join(",")
}

/// Merge under whichever field name the build exposes.
fn merged_ignored_addresses(existing: &str) -> String {
    merged_proxy_bypass_filter(existing)
}

#[derive(PartialEq)]
pub enum HostProxyPlan {
    Noop { reason: String },
    Update { payload: Value, description: String },
    Skip { reason: String },
}

impl fmt::Debug for HostProxyPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostProxyPlan::Noop { reason } => {
                f.debug_struct("Noop").field("reason", reason).finish()
            }
            HostProxyPlan::Update { payload, description } => f
                .debug_struct("Update")
                .field("payload", &redact_value(payload))
                .field("description", description)
                .finish(),
            HostProxyPlan::Skip { reason } => {
                f.debug_struct("Skip").field("reason", reason).finish()
            }
        }
    }
}

fn config_bool(map: &Map<String, Value>, keys: &[&str]) -> Option<bool> {
    for key in keys {
        match map.get(*key) {
            Some(Value::Bool(b)) => return Some(*b),
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" => return Some(true),
                "false" => return Some(false),
                _ => {}
            },
            _ => {}
        }
    }
    None
}

/// Plan proxy repair for a *local* Servarr only: an external Arr's
/// loopback proxy is that machine's own, never rewrite to our gateway.
pub fn plan_host_proxy_fix(
    actual: &Map<String, Value>,
    arr_host_network: bool,
) -> HostProxyPlan {
    // Canonical field names, with spelling-variant fallbacks.
    const ENABLED_KEYS: [&str; 2] = ["proxyEnabled", "proxyEnable"];
    const HOST_KEYS: [&str; 3] = ["proxyHostname", "proxyHost", "proxyAddress"];
    const BYPASS_KEYS: [&str; 2] = ["proxyBypassLocalAddresses", "proxyBypassLocalAddress"];

    if config_bool(actual, &ENABLED_KEYS) != Some(true) {
        return HostProxyPlan::Noop {
            reason: "proxy disabled".to_string(),
        };
    }
    let host_key = HOST_KEYS.iter().find(|k| actual.contains_key(**k));
    let Some(host_key) = host_key else {
        return HostProxyPlan::Skip {
            reason: "proxy is enabled but host config has no proxyHostname field; \
                     fix the proxy in Settings > General manually"
                .to_string(),
        };
    };
    let host = actual
        .get(*host_key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if host.is_empty() {
        return HostProxyPlan::Skip {
            reason: "proxy is enabled but proxyHostname is empty; \
                     fix the proxy in Settings > General manually"
                .to_string(),
        };
    }

    // Normalize only loopback/gateway spellings to this mode's
    // host-reaching address. Private-IP/hostname proxy preserved:
    // may be a deliberate LAN proxy, no evidence it is stale.
    let this_machine_proxy = is_this_machine_alias(&host);
    let wanted_host = if this_machine_proxy {
        if arr_host_network {
            "127.0.0.1"
        } else {
            "host.containers.internal"
        }
    } else {
        host.as_str()
    };
    let bypass_key = BYPASS_KEYS
        .iter()
        .find(|k| actual.contains_key(**k))
        .copied()
        .unwrap_or("proxyBypassLocalAddresses");
    let bypass_on = config_bool(actual, &BYPASS_KEYS) == Some(true);
    // Merge into whichever bypass fields exist; create
    // `proxyBypassFilter` when neither does.
    const FILTER_KEYS: [&str; 2] = ["proxyBypassFilter", "proxyBypassFilters"];
    const IGNORED_KEYS: [&str; 3] = [
        "proxyIgnoredAddresses",
        "ignoredAddresses",
        "proxyBypassList",
    ];
    let filter_key = FILTER_KEYS
        .iter()
        .find(|k| actual.contains_key(**k))
        .copied();
    let existing_filter = filter_key
        .and_then(|k| actual.get(k))
        .and_then(Value::as_str)
        .unwrap_or("");
    let filter_ok = proxy_bypass_filter_covers(existing_filter);
    let ignored_key = IGNORED_KEYS
        .iter()
        .find(|k| actual.contains_key(**k))
        .copied();
    let existing_ignored = ignored_key
        .and_then(|k| actual.get(k))
        .and_then(Value::as_str)
        .unwrap_or("");
    let ignored_ok =
        ignored_key.is_none() || proxy_bypass_filter_covers(existing_ignored);

    if wanted_host == host && bypass_on && filter_ok && ignored_ok {
        return HostProxyPlan::Noop {
            reason: format!("proxy {host} already reachable with local bypass on"),
        };
    }

    let mut payload = actual.clone();
    let mut changes: Vec<String> = Vec::new();
    if wanted_host != host {
        payload.insert(host_key.to_string(), json!(wanted_host));
        changes.push(format!("proxy host {host} -> {wanted_host}"));
    }
    if !bypass_on {
        payload.insert(bypass_key.to_string(), json!(true));
        changes.push("bypass proxy for local addresses".to_string());
    }
    if !filter_ok {
        payload.insert(
            filter_key.unwrap_or("proxyBypassFilter").to_string(),
            json!(merged_proxy_bypass_filter(existing_filter)),
        );
        changes.push(
            if existing_filter.contains(OLD_PROXY_BYPASS_REGEX) {
                "proxy ignored addresses replaced the old regex-shaped                  bypass filter (Servarr treats proxyBypassFilter as a                  comma-separated wildcard list, so the regex never                  matched and local hosts went through the proxy) with                  entries covering host.containers.internal,                  private/CGNAT ranges, localhost/loopback, and service                  DNS names"
                    .to_string()
            } else {
                "proxy ignored addresses cover host.containers.internal,                  private/CGNAT ranges, localhost/loopback, and service                  DNS names"
                    .to_string()
            },
        );
    }
    if !ignored_ok {
        if let Some(key) = ignored_key {
            payload.insert(key.to_string(), json!(merged_ignored_addresses(existing_ignored)));
            changes.push("proxy ignored addresses cover local/LAN hosts".to_string());
        }
    }
    // Full-object clone preserves port/type/credentials/filter.
    let port_note = actual
        .get("proxyPort")
        .and_then(Value::as_i64)
        .map(|p| format!("; proxy port {p} and credentials preserved"))
        .unwrap_or_else(|| "; proxy settings preserved".to_string());
    HostProxyPlan::Update {
        payload: Value::Object(payload),
        description: format!("{}{}", changes.join(", "), port_note),
    }
}


/// Desired per-service proxy (nyams SERVICE_PROXIES assignment).
/// Host is container-view (loopback already rewritten by caller).
#[derive(Clone, PartialEq)]
pub struct DesiredProxy {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}
impl fmt::Debug for DesiredProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesiredProxy").field("scheme",&self.scheme).field("host",&self.host)
            .field("port",&self.port).field("username",&self.username).field("password",&"***").finish()
    }
}

/// Plan Servarr proxy settings to the assigned proxy. Full-object
/// clone preserves unrelated host config. Masked password in GET:
/// if every other field already matches, no-op (never churn).
pub fn plan_desired_proxy(obj: &serde_json::Map<String, Value>, desired: &DesiredProxy) -> HostProxyPlan {
    let get_s = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or("");
    let proxy_type = if desired.scheme.starts_with("socks") { "socks5" } else { "http" };
    let matches = obj.get("proxyEnabled").and_then(Value::as_bool) == Some(true)
        && get_s("proxyType").eq_ignore_ascii_case(proxy_type)
        && get_s("proxyHostname").eq_ignore_ascii_case(&desired.host)
        && obj.get("proxyPort").and_then(Value::as_i64) == Some(desired.port as i64)
        && get_s("proxyUsername") == desired.username
        && obj.get("proxyBypassLocalAddresses").and_then(Value::as_bool) == Some(true)
        && proxy_bypass_filter_covers(get_s("proxyBypassFilter"));
    if matches {
        return HostProxyPlan::Noop { reason: "assigned proxy already set".into() };
    }
    let mut payload = obj.clone();
    payload.insert("proxyEnabled".into(), json!(true));
    payload.insert("proxyType".into(), json!(proxy_type));
    payload.insert("proxyHostname".into(), json!(desired.host));
    payload.insert("proxyPort".into(), json!(desired.port));
    payload.insert("proxyUsername".into(), json!(desired.username));
    payload.insert("proxyPassword".into(), json!(desired.password));
    payload.insert("proxyBypassLocalAddresses".into(), json!(true));
    payload.insert("proxyBypassFilter".into(), json!(merged_proxy_bypass_filter(get_s("proxyBypassFilter"))));
    HostProxyPlan::Update {
        payload: Value::Object(payload),
        description: format!("assigned proxy {}://{}:{} with local/LAN bypass", desired.scheme, desired.host, desired.port),
    }
}
