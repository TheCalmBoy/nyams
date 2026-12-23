use std::collections::BTreeMap;
use std::fmt;

use super::error::Result;
use super::json::{json_objects, Json};

pub fn parse_version(stdout: &str) -> Option<String> {
    stdout
        .split_whitespace()
        .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains('.'))
        .map(|w| w.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-').to_owned())
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Exited,
    Dead,
    Removing,
    Stopped,
    /// Synthesised, never from podman.
    NotCreated,
    Unknown(String),
}

impl ContainerState {
    pub fn parse(state: &str, status: &str) -> Self {
        match state.trim().to_ascii_lowercase().as_str() {
            "created" | "configured" => Self::Created,
            "running" => Self::Running,
            "paused" => Self::Paused,
            "exited" => Self::Exited,
            "dead" => Self::Dead,
            "removing" => Self::Removing,
            "stopped" => Self::Stopped,
            "" => Self::from_status(status),
            other => Self::Unknown(other.to_owned()),
        }
    }
    /// Derive from human Status when State is absent.
    fn from_status(status: &str) -> Self {
        let s = status.trim().to_ascii_lowercase();
        if s.contains("(paused)") || s.starts_with("paused") {
            Self::Paused
        } else if s == "up" || s.starts_with("up ") || s.starts_with("running") {
            Self::Running
        } else if s.starts_with("exited") {
            Self::Exited
        } else if s.starts_with("created") {
            Self::Created
        } else if s.starts_with("dead") {
            Self::Dead
        } else if s.starts_with("removing") {
            Self::Removing
        } else if s.is_empty() {
            Self::Unknown(String::new())
        } else {
            Self::Unknown(s)
        }
    }
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }
    pub fn as_str(&self) -> &str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Exited => "exited",
            Self::Dead => "dead",
            Self::Removing => "removing",
            Self::Stopped => "stopped",
            Self::NotCreated => "not created",
            Self::Unknown(s) => s,
        }
    }
}
impl fmt::Display for ContainerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMapping {
    pub host_ip: Option<String>,
    pub host_port: Option<u16>,
    pub container_port: Option<u16>,
    pub protocol: Option<String>,
}
impl PortMapping {
    /// Published ports only, e.g. "8096->8096/tcp".
    pub fn display(&self) -> Option<String> {
        let host = self.host_port.filter(|p| *p != 0)?;
        let container = self.container_port.filter(|p| *p != 0)?;
        Some(match self.protocol.as_deref().filter(|p| !p.is_empty()) {
            Some(proto) => format!("{host}->{container}/{proto}"),
            None => format!("{host}->{container}"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ContainerStatus {
    pub id: String,
    pub name: String,
    pub names: Vec<String>,
    pub service: Option<String>,
    pub state: ContainerState,
    pub status: String,
    pub image: String,
    pub ports: Vec<PortMapping>,
    pub labels: BTreeMap<String, String>,
    pub created_at: Option<String>,
}

impl ContainerStatus {
    pub fn service_or_name(&self) -> &str {
        self.service.as_deref().unwrap_or(&self.name)
    }
    pub fn port_displays(&self) -> Vec<String> {
        self.ports.iter().filter_map(PortMapping::display).collect()
    }
}

#[derive(Debug, Clone)]
pub struct ServiceStatus {
    pub service: String,
    pub state: ContainerState,
    pub container: Option<ContainerStatus>,
}

/// Merge expected services with `ps`; missing get `NotCreated`.
pub fn merge_service_status(
    expected: &[&str],
    containers: &[ContainerStatus],
) -> Vec<ServiceStatus> {
    let mut names: Vec<&str> = expected.to_vec();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .map(|svc| {
            // A running replica means the service is up, any ps order.
            let container = containers
                .iter()
                .find(|c| c.service_or_name() == svc && c.state.is_running())
                .or_else(|| containers.iter().find(|c| c.service_or_name() == svc))
                .cloned();
            let state = container
                .as_ref()
                .map(|c| c.state.clone())
                .unwrap_or(ContainerState::NotCreated);
            ServiceStatus { service: svc.to_owned(), state, container }
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct ContainerStats {
    pub id: String,
    pub name: String,
    /// Raw CPU % per ONE core; divide by host CPUs for host capacity.
    pub cpu_percent: Option<f64>,
    pub mem_used_bytes: Option<u64>,
    pub mem_limit_bytes: Option<u64>,
    pub mem_percent: Option<f64>,
    pub net_io: String,
    pub block_io: String,
    pub pids: Option<u64>,
}


/// Parse `ps --format json`: array, single object, or NDJSON (versions
/// differ; bad NDJSON lines skipped). Empty -> empty; garbage -> Parse
/// only when nothing could be read from non-empty input.
pub fn parse_ps_json(raw: &str) -> Result<Vec<ContainerStatus>> {
    Ok(json_objects(raw)?
        .iter()
        .map(container_from_json)
        .collect())
}

pub fn parse_stats_json(raw: &str) -> Result<Vec<ContainerStats>> {
    Ok(json_objects(raw)?.iter().map(stats_from_json).collect())
}

fn container_from_json(v: &Json) -> ContainerStatus {
    let labels: BTreeMap<String, String> = match v.get_any(&["Labels", "labels"]) {
        Some(Json::Obj(map)) => map
            .iter()
            .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_owned())))
            .collect(),
        _ => BTreeMap::new(),
    };
    let mut names: Vec<String> = Vec::new();
    match v.get_any(&["Names", "names"]) {
        Some(Json::Arr(items)) => names.extend(
            items.iter().filter_map(Json::as_str).map(|s| s.trim_start_matches('/').to_owned()),
        ),
        Some(Json::Str(s)) => names.push(s.trim_start_matches('/').to_owned()),
        _ => {}
    }
    if names.is_empty() {
        if let Some(s) = v.str_any(&["NamesStr", "Name", "name"]) {
            names.push(s.trim_start_matches('/').to_owned());
        }
    }
    let status = v.str_any(&["Status", "status"]).unwrap_or_default().to_owned();
    let state_raw = v.str_any(&["State", "state"]).unwrap_or_default();
    let ports = match v.get_any(&["Ports", "ports"]) {
        Some(Json::Arr(items)) => items.iter().filter_map(port_from_json).collect(),
        _ => Vec::new(),
    };
    ContainerStatus {
        id: v.str_any(&["Id", "ID", "id"]).unwrap_or_default().to_owned(),
        name: names.first().cloned().unwrap_or_else(|| "unknown".into()),
        names,
        service: labels
            .get("io.podman.compose.service")
            .or_else(|| labels.get("com.docker.compose.service"))
            .cloned(),
        state: ContainerState::parse(state_raw, &status),
        status,
        image: v.str_any(&["Image", "image"]).unwrap_or_default().to_owned(),
        ports,
        labels,
        created_at: v
            .str_any(&["CreatedAt", "Created", "created_at"])
            .map(str::to_owned),
    }
}

fn port_from_json(v: &Json) -> Option<PortMapping> {
    if let Some(s) = v.as_str() {
        let (host, rest) = s.split_once("->")?;
        let host_port = host.rsplit(':').next()?.parse().ok();
        let (cport, proto) = rest.split_once('/').unwrap_or((rest, ""));
        return Some(PortMapping {
            host_ip: host.rsplit_once(':').map(|(ip, _)| ip.to_owned()),
            host_port,
            container_port: cport.parse().ok(),
            protocol: (!proto.is_empty()).then(|| proto.to_owned()),
        });
    }
    Some(PortMapping {
        host_ip: v.str_any(&["host_ip", "HostIp", "HostIP"]).map(str::to_owned),
        host_port: v.u16_any(&["host_port", "HostPort", "PublishedPort"]),
        container_port: v.u16_any(&["container_port", "ContainerPort", "PrivatePort"]),
        protocol: v.str_any(&["protocol", "Protocol", "Type"]).map(str::to_owned),
    })
}

fn stats_from_json(v: &Json) -> ContainerStats {
    let mem = v.str_any(&["MemUsage", "MemUsageStr", "mem_usage"]).unwrap_or_default();
    let (used, limit) = parse_bytes_pair(mem);
    ContainerStats {
        id: v.str_any(&["Id", "ID", "id", "ContainerID"]).unwrap_or_default().to_owned(),
        name: v
            .str_any(&["Name", "name"])
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_owned(),
        cpu_percent: parse_percent_value(v.get_any(&["CPUPerc", "CPU %", "cpu_percent", "CpuPerc"])),
        mem_used_bytes: used,
        mem_limit_bytes: limit,
        mem_percent: parse_percent_value(v.get_any(&["MemPerc", "MEM %", "mem_percent"])),
        net_io: v.str_any(&["NetIO", "net_io"]).unwrap_or_default().to_owned(),
        block_io: v.str_any(&["BlockIO", "block_io"]).unwrap_or_default().to_owned(),
        pids: v.get_any(&["PIDs", "pids"]).and_then(Json::as_u64),
    }
}


/// "12.34%" -> 12.34, strict full-match.
pub fn parse_percent(value: &str) -> Option<f64> {
    let s = value.trim().strip_suffix('%')?.trim();
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    s.parse().ok()
}

fn parse_percent_value(v: Option<&Json>) -> Option<f64> {
    // Finite only: inf/NaN/1e999 must not reach the dashboard.
    match v {
        Some(Json::Num(n)) if n.is_finite() => Some(*n),
        Some(Json::Str(s)) => parse_percent(s)
            .or_else(|| s.trim().parse::<f64>().ok().filter(|n| n.is_finite())),
        _ => None,
    }
}

/// "10.5MiB" -> bytes; GB decimal, GiB binary, bare "512B".
pub fn parse_bytes(value: &str) -> Option<u64> {
    let s = value.trim();
    let split = s.find(|c: char| c.is_ascii_alphabetic())?;
    let (num, unit) = s.split_at(split);
    let amount: f64 = num.trim().parse().ok()?;
    if !amount.is_finite() || amount < 0.0 {
        return None;
    }
    let unit = unit.trim().to_ascii_uppercase();
    if unit == "B" {
        return Some(amount as u64);
    }
    let first = unit.chars().next()?;
    let exponent = "KMGTPE".find(first)? as u32 + 1;
    if !matches!(unit.len(), 1..=3) || !unit.ends_with('B') && unit.len() != 1 {
        return None;
    }
    let base: f64 = if unit.contains('I') { 1024.0 } else { 1000.0 };
    let bytes = amount * base.powi(exponent as i32);
    if bytes.is_finite() && bytes <= u64::MAX as f64 {
        Some(bytes as u64)
    } else {
        None
    }
}

pub fn parse_bytes_pair(value: &str) -> (Option<u64>, Option<u64>) {
    match value.split_once('/') {
        Some((used, limit)) => (parse_bytes(used), parse_bytes(limit)),
        None => (parse_bytes(value), None),
    }
}

pub fn parse_used_bytes(value: &str) -> Option<u64> {
    parse_bytes_pair(value).0
}

#[cfg(test)]
mod tests;
