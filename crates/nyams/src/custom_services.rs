//! `custom-services.yml` loading: the user's extra compose services.
//!
//! Legacy installs carry this file next to `.env`; the Rust rewrite
//! previously regenerated compose without it, silently orphaning
//! those containers. It is now parsed on every compose regeneration
//! (shared `stack::compose_config`) and merged into the generated
//! compose file, so custom services survive start/restart/save.
//!
//! This is a deliberately small YAML subset — the shape the Python
//! wizard wrote and users hand-edit:
//!
//! ```yaml
//! services:
//!   mine:
//!     image: docker.io/library/nginx:latest
//!     ports:
//!       - "127.0.0.1:18080:80"
//!     volumes:
//!       - "${MEDIA_DIRECTORY}/mine:/config"
//!     environment:
//!       KEY: value
//!       # or list form:  - KEY=value
//! ```
//!
//! Allowlist, not denylist (mirrors Python `custom_services.py`):
//! only `image`, `container_name` (= service name), `ports`,
//! `volumes`, `environment` keys are accepted. `privileged`,
//! `devices`, `cap_add`, `network_mode`, `env_file`, `command`,
//! `entrypoint`, `user`, … are rejected by name. Anchors, tags,
//! block scalars and flow mappings are rejected with a clear error
//! instead of being mis-parsed. Safety validation of the parsed
//! services (loopback-only ports, volume roots, no secret
//! interpolation) lives in the compose crate's `render`, so direct
//! API callers get the same guarantees.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use nyams_compose::{CustomService, PortSpec};

const MAX_BYTES: u64 = 256 << 10;
const ALLOWED_KEYS: &[&str] = &["image", "container_name", "ports", "volumes", "environment"];

/// Load `<install_dir>/custom-services.yml`. Missing/empty file = no
/// custom services. A present-but-invalid file is an error: starting
/// without the user's services (orphaning their containers) must
/// never happen silently.
pub fn load_custom_services(install_dir: &Path) -> Result<Vec<CustomService>, String> {
    let path = install_dir.join("custom-services.yml");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read symlinked custom-services file: {}",
            path.display()
        ));
    }
    if meta.len() > MAX_BYTES {
        return Err(format!(
            "{} is {} bytes (limit {MAX_BYTES}); refusing to parse",
            path.display(),
            meta.len()
        ));
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    parse_custom_services(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn strip_comment(line: &str) -> &str {
    // A ' #' outside quotes starts a comment in the subset we accept.
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1] == b' ') => {
                return line[..i].trim_end();
            }
            _ => {}
        }
    }
    line.trim_end()
}

fn scalar(raw: &str, ctx: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(format!("{ctx}: empty value"));
    }
    if raw.starts_with(['&', '*', '!', '|', '>', '{']) {
        return Err(format!(
            "{ctx}: YAML anchors/tags/block scalars/flow mappings are not supported \
             in custom-services.yml; write the value literally"
        ));
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err(format!("{ctx}: unterminated double-quoted value"));
        };
        // Minimal double-quote escapes: \" and \\ (compose ${} stays literal).
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err(format!("{ctx}: unterminated single-quoted value"));
        };
        return Ok(inner.replace("''", "'"));
    }
    Ok(raw.to_string())
}

/// Flow list `[a, b]` or a single scalar, as list items.
fn flow_or_scalar(raw: &str, ctx: &str) -> Result<Vec<String>, String> {
    let raw = raw.trim();
    if let Some(inner) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        if inner.trim().is_empty() {
            return Ok(Vec::new());
        }
        return inner
            .split(',')
            .map(|item| scalar(item, ctx))
            .collect();
    }
    Ok(vec![scalar(raw, ctx)?])
}

fn parse_port(raw: &str, service: &str) -> Result<PortSpec, String> {
    let ctx = format!("custom service {service:?} port {raw:?}");
    let (spec, udp) = match raw.strip_suffix("/udp") {
        Some(s) => (s, true),
        None => (raw.strip_suffix("/tcp").unwrap_or(raw), false),
    };
    // [::1]:host:container | host_ip:host:container | host:container | container
    let (host_ip, rest) = if let Some(rest) = spec.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return Err(format!("{ctx}: malformed IPv6 host_ip"));
        };
        let Some(tail) = tail.strip_prefix(':') else {
            return Err(format!("{ctx}: expected [host_ip]:host:container"));
        };
        (Some(ip.to_string()), tail.to_string())
    } else {
        let parts: Vec<&str> = spec.split(':').collect();
        match parts.len() {
            3 => (Some(parts[0].to_string()), format!("{}:{}", parts[1], parts[2])),
            1 | 2 => (None, spec.to_string()),
            _ => return Err(format!("{ctx}: expected [host_ip:]host:container")),
        }
    };
    let mut numbers = rest.split(':');
    let first: u16 = numbers
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| format!("{ctx}: invalid port number"))?;
    let (host, container) = match numbers.next() {
        Some(second) => (
            first,
            second
                .parse::<u16>()
                .map_err(|_| format!("{ctx}: invalid container port"))?,
        ),
        // Bare container port: host_ip stays None and compose render
        // rejects it (would bind 0.0.0.0) with the loopback message.
        None => (first, first),
    };
    if numbers.next().is_some() {
        return Err(format!("{ctx}: expected [host_ip:]host:container"));
    }
    Ok(PortSpec {
        host_ip,
        host,
        container,
        udp,
    })
}

#[derive(Default)]
struct RawService {
    image: Option<String>,
    container_name: Option<String>,
    ports: Vec<String>,
    volumes: Vec<String>,
    environment: BTreeMap<String, String>,
}

/// Parse the subset described in the module docs.
pub fn parse_custom_services(text: &str) -> Result<Vec<CustomService>, String> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut services: Vec<(String, RawService)> = Vec::new();
    let mut in_services = false;
    // Current list/map key collecting indented entries, per service.
    let mut collecting: Option<&'static str> = None;

    for (lineno, raw_line) in text.lines().enumerate() {
        let line_no = lineno + 1;
        if raw_line.contains('\t') {
            return Err(format!(
                "line {line_no}: tabs are not supported; indent with spaces"
            ));
        }
        let line = strip_comment(raw_line);
        if line.trim().is_empty() || line.trim() == "---" {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let content = line.trim_start();

        if indent == 0 {
            match content {
                "services:" => in_services = true,
                "services: {}" | "services: []" => in_services = true,
                other => {
                    return Err(format!(
                        "line {line_no}: unsupported top-level key {other:?}; \
                         custom-services.yml may only contain a `services:` mapping"
                    ))
                }
            }
            collecting = None;
            continue;
        }
        if !in_services {
            return Err(format!(
                "line {line_no}: content before `services:` mapping"
            ));
        }

        if indent == 2 {
            // Service name.
            let Some(name) = content.strip_suffix(':') else {
                return Err(format!(
                    "line {line_no}: expected a service name ending in ':'"
                ));
            };
            let name = scalar(name, &format!("line {line_no} service name"))?;
            if services.iter().any(|(n, _)| *n == name) {
                return Err(format!("line {line_no}: duplicate custom service {name:?}"));
            }
            services.push((name, RawService::default()));
            collecting = None;
            continue;
        }

        let Some((service_name, service)) = services.last_mut() else {
            return Err(format!("line {line_no}: entry outside any service"));
        };

        if indent == 4 {
            collecting = None;
            let Some((key, value)) = content.split_once(':') else {
                return Err(format!(
                    "line {line_no}: expected `key: value` in service {service_name:?}"
                ));
            };
            let key = key.trim();
            let value = value.trim();
            if !ALLOWED_KEYS.contains(&key) {
                return Err(format!(
                    "line {line_no}: custom service {service_name:?} uses unsupported \
                     setting {key:?}; only {} are allowed (no privileged/devices/\
                     cap_add/network_mode/env_file/command/entrypoint/user)",
                    ALLOWED_KEYS.join(", ")
                ));
            }
            match key {
                "image" => {
                    service.image =
                        Some(scalar(value, &format!("line {line_no} image"))?);
                }
                "container_name" => {
                    service.container_name =
                        Some(scalar(value, &format!("line {line_no} container_name"))?);
                }
                "ports" | "volumes" => {
                    let items = if value.is_empty() {
                        Vec::new()
                    } else {
                        flow_or_scalar(value, &format!("line {line_no} {key}"))?
                    };
                    if key == "ports" {
                        service.ports.extend(items);
                    } else {
                        service.volumes.extend(items);
                    }
                    collecting = Some(if key == "ports" { "ports" } else { "volumes" });
                }
                "environment" => {
                    if !value.is_empty() {
                        return Err(format!(
                            "line {line_no}: environment must be a mapping or list, \
                             not an inline value"
                        ));
                    }
                    collecting = Some("environment");
                }
                _ => unreachable!("allowlist checked above"),
            }
            continue;
        }

        if indent >= 6 {
            let Some(kind) = collecting else {
                return Err(format!(
                    "line {line_no}: indented entry without a preceding \
                     ports:/volumes:/environment: key"
                ));
            };
            match kind {
                "ports" | "volumes" => {
                    let Some(item) = content.strip_prefix("- ") else {
                        return Err(format!(
                            "line {line_no}: expected `- value` list item under {kind}:"
                        ));
                    };
                    let item = scalar(item, &format!("line {line_no} {kind} item"))?;
                    if kind == "ports" {
                        service.ports.push(item);
                    } else {
                        service.volumes.push(item);
                    }
                }
                "environment" => {
                    if let Some(item) = content.strip_prefix("- ") {
                        let item = scalar(item, &format!("line {line_no} environment item"))?;
                        let Some((k, v)) = item.split_once('=') else {
                            return Err(format!(
                                "line {line_no}: environment list item {item:?} \
                                 must be KEY=value"
                            ));
                        };
                        service
                            .environment
                            .insert(k.trim().to_string(), v.to_string());
                    } else {
                        let Some((k, v)) = content.split_once(':') else {
                            return Err(format!(
                                "line {line_no}: expected `KEY: value` under environment:"
                            ));
                        };
                        let value = if v.trim().is_empty() {
                            String::new()
                        } else {
                            scalar(v, &format!("line {line_no} environment value"))?
                        };
                        service.environment.insert(k.trim().to_string(), value);
                    }
                }
                _ => unreachable!(),
            }
            continue;
        }

        return Err(format!(
            "line {line_no}: unexpected indentation ({indent} spaces); expected \
             2 for service names, 4 for settings, 6 for list/environment entries"
        ));
    }

    let mut out = Vec::new();
    for (name, raw) in services {
        let Some(image) = raw.image.filter(|i| !i.trim().is_empty()) else {
            return Err(format!(
                "custom service {name:?} needs an `image:` (builds are not allowed)"
            ));
        };
        if let Some(container_name) = &raw.container_name {
            if container_name != &name {
                return Err(format!(
                    "custom service {name:?}: container_name {container_name:?} must \
                     equal the service name (nyams manages containers by service name)"
                ));
            }
        }
        let ports = raw
            .ports
            .iter()
            .map(|p| parse_port(p, &name))
            .collect::<Result<Vec<_>, _>>()?;
        out.push(CustomService {
            name,
            image,
            ports,
            volumes: raw.volumes,
            environment: raw.environment,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_shape() {
        let text = "\
services:
  mine:
    image: docker.io/library/nginx:latest
    container_name: mine
    ports:
      - \"127.0.0.1:18080:80\"
      - '[::1]:18081:81/udp'
    volumes:
      - \"${MEDIA_DIRECTORY}/mine:/config:ro\"
      - mine-data:/data
    environment:
      TZ: \"${TZ}\"
      MODE: fast
  other:
    image: ghcr.io/example/other:1
    environment:
      - KEY=value
      - EMPTY=
";
        let services = parse_custom_services(text).unwrap();
        assert_eq!(services.len(), 2);
        let mine = &services[0];
        assert_eq!(mine.name, "mine");
        assert_eq!(mine.ports.len(), 2);
        assert_eq!(mine.ports[0].host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(mine.ports[1].host_ip.as_deref(), Some("::1"));
        assert!(mine.ports[1].udp);
        assert_eq!(mine.volumes.len(), 2);
        assert_eq!(mine.environment["MODE"], "fast");
        assert_eq!(services[1].environment["KEY"], "value");
        assert_eq!(services[1].environment["EMPTY"], "");
    }

    #[test]
    fn rejects_dangerous_and_unsupported_keys() {
        for key in [
            "privileged: true",
            "devices:\n      - /dev/sda:/dev/sda",
            "cap_add: [NET_ADMIN]",
            "network_mode: host",
            "env_file: .env",
            "command: sleep 1",
            "user: root",
        ] {
            let text = format!(
                "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    {key}\n"
            );
            let err = parse_custom_services(&text).unwrap_err();
            assert!(err.contains("unsupported setting"), "{key}: {err}");
        }
    }

    #[test]
    fn rejects_malformed() {
        assert!(parse_custom_services("volumes:\n  x:\n").is_err());
        assert!(parse_custom_services("services:\n  mine:\n    ports: []\n")
            .unwrap_err()
            .contains("image"));
        assert!(parse_custom_services(
            "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    container_name: other\n"
        )
        .unwrap_err()
        .contains("container_name"));
        assert_eq!(parse_custom_services("").unwrap().len(), 0);
        assert_eq!(parse_custom_services("services: {}\n").unwrap().len(), 0);
    }
}
