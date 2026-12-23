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
//!
//! Volume secret-mount defence is layered here because this module
//! knows the on-disk layout: parsing rejects install-relative
//! mounts of `config/` (except the service's own `config/<name>`),
//! `data/` (except `data/<name>`), `backups/`, `.env*` and other
//! secret-bearing files, plus any interpolation other than the
//! `${MEDIA_DIRECTORY}`/`${INSTALL_DIRECTORY}` source root (target
//! and suffix included — compose interpolates the whole string).
//! Loading additionally canonicalizes existing volume sources, so a
//! symlink inside the install/media tree cannot escape to `$HOME`,
//! `/etc`, the podman socket dir, or back into the install's secret
//! areas. This file can arrive via backup restore, i.e. it is not
//! necessarily authored by the person running it.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use nyams_compose::{CustomService, PortSpec};

const MAX_BYTES: u64 = 256 << 10;
const ALLOWED_KEYS: &[&str] = &["image", "container_name", "ports", "volumes", "environment"];

/// Load `<install_dir>/custom-services.yml`. Missing/empty file = no
/// custom services. A present-but-invalid file is an error: starting
/// without the user's services (orphaning their containers) must
/// never happen silently.
pub fn load_custom_services(install_dir: &Path) -> Result<Vec<CustomService>, String> {
    load_custom_services_with_media(install_dir, None)
}

/// As `load_custom_services`, plus the configured media directory so
/// `${MEDIA_DIRECTORY}` volume sources can be canonicalized and
/// checked for symlink escape. Callers that know the media dir
/// (stack regeneration) should prefer this: without it, media-root
/// symlink escapes can only be caught lexically.
pub fn load_custom_services_with_media(
    install_dir: &Path,
    media_dir: Option<&Path>,
) -> Result<Vec<CustomService>, String> {
    let path = install_dir.join("custom-services.yml");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing to read custom-services file that is not a regular file: {}",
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
    // Bounded read from the opened handle: a swap to a FIFO/huge
    // file between the metadata check and the read cannot block or
    // OOM the loader.
    let mut text = String::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_string(&mut text))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_BYTES {
        return Err(format!(
            "{} exceeds {MAX_BYTES} bytes; refusing to parse",
            path.display()
        ));
    }
    let services =
        parse_custom_services(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    for service in &services {
        for volume in &service.volumes {
            validate_volume_on_disk(service, volume, install_dir, media_dir)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(services)
}

/// Every `$VAR`/`${VAR...}` reference with its byte position (`$$`
/// is compose's escaped literal dollar and is skipped).
fn interpolation_refs(value: &str) -> Vec<(usize, String)> {
    let bytes = value.as_bytes();
    let mut refs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'$') {
            i += 2;
            continue;
        }
        let start = if bytes.get(i + 1) == Some(&b'{') {
            i + 2
        } else {
            i + 1
        };
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end > start {
            refs.push((i, value[start..end].to_string()));
            i = end;
        } else {
            i += 1;
        }
    }
    refs
}

/// Split `source:target[:mode]` the way compose validation does.
/// `None` = malformed; compose render reports that precisely, this
/// module only needs the source for secret-mount checks.
fn volume_source(volume: &str) -> Option<&str> {
    let mut parts: Vec<&str> = volume.split(':').collect();
    if matches!(
        parts.last(),
        Some(
            &"ro" | &"rw" | &"z" | &"Z" | &"U" | &"shared" | &"slave" | &"private"
                | &"rshared" | &"rslave" | &"rprivate" | &"nocopy"
        )
    ) {
        parts.pop();
    }
    if parts.len() != 2 {
        return None;
    }
    Some(parts[0])
}

/// If `source` is rooted at `${VAR}`/`$VAR`, return (var, rest).
fn rooted_source(source: &str) -> Option<(&'static str, &str)> {
    for var in ["MEDIA_DIRECTORY", "INSTALL_DIRECTORY"] {
        for prefix in [format!("${{{var}}}"), format!("${var}")] {
            if let Some(rest) = source.strip_prefix(&prefix) {
                if rest.is_empty() || rest.starts_with('/') {
                    return Some((var, rest.trim_start_matches('/')));
                }
            }
        }
    }
    None
}

/// Path components with empty/`.` dropped (`..` is rejected by the
/// caller before this is trusted).
fn components(rest: &str) -> Vec<&str> {
    rest.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect()
}

/// Install-relative volume source must not reach nyams' secrets:
/// other services' config/data, backups (archives contain `.env`),
/// `.env*`, or nyams' own state/compose files. A service may mount
/// its own `config/<name>` / `data/<name>` subtree.
fn check_install_rest(service: &str, rest: &[&str], volume: &str) -> Result<(), String> {
    let reject = |why: &str| {
        Err(format!(
            "custom service {service:?}: volume {volume:?} {why}; secrets never \
             enter custom containers (mount a named volume, a media subdir, or \
             config/{service} / data/{service} instead)"
        ))
    };
    let Some(first) = rest.first() else {
        return reject("mounts the whole install directory (contains .env secrets)");
    };
    match *first {
        "config" | "data" => {
            // A custom service named like a built-in (sonarr with
            // Sonarr disabled/external) must not claim that
            // built-in's config/data as its "own" directory.
            const BUILTIN_DIRS: &[&str] = &[
                "jellyfin", "emby", "plex", "silo", "qbittorrent", "sabnzbd", "sonarr",
                "radarr", "lidarr", "prowlarr", "bazarr", "flaresolverr", "seerr",
                "unpackerr", "recyclarr", "watchtower", "gluetun",
            ];
            if rest.get(1).is_some_and(|d| BUILTIN_DIRS.contains(d)) {
                return reject(&format!(
                    "mounts {first}/{} (a built-in service's config/data holds API \
                     keys and databases)",
                    rest[1]
                ));
            }
            if rest.get(1) != Some(&service) {
                return reject(&format!(
                    "mounts {first}/ outside its own {first}/{service} directory \
                     (other services' config/data holds API keys and databases)"
                ));
            }
        }
        "backups" | "tmp_backup" => {
            return reject("mounts the backups directory (archives contain .env secrets)");
        }
        "jobs.json" | "qbit-state.json" | "podman-compose.yml" | "custom-services.yml"
        | ".nyams-install" => {
            return reject("mounts a nyams state/config file");
        }
        f if f.starts_with(".env") || f.starts_with(".jobs") => {
            return reject("mounts a secrets file (.env*)");
        }
        // dashboard.log and its rotations (dashboard.log.1, …).
        f if f.starts_with("dashboard.log") => {
            return reject("mounts a nyams state/config file");
        }
        _ => {}
    }
    Ok(())
}

/// Lexical volume checks, applied at parse time to every service
/// (disabled ones too: a dangerous mount must fail loudly when the
/// file is read, not when someone toggles the service on).
fn validate_volume_lexical(service: &str, volume: &str) -> Result<(), String> {
    // Compose interpolates the WHOLE volume string: the only legal
    // reference is the media/install root at position 0. A secret
    // in the target (`/x:/${SONARR_API_KEY}`) or suffix
    // (`${MEDIA_DIRECTORY}/${SONARR_API_KEY}:/x`) would land in the
    // mount path, visible in /proc/mounts and podman inspect.
    for (pos, var) in interpolation_refs(volume) {
        let root_ok = pos == 0
            && matches!(var.as_str(), "MEDIA_DIRECTORY" | "INSTALL_DIRECTORY")
            && volume_source(volume)
                .and_then(rooted_source)
                .is_some_and(|(root_var, _)| root_var == var);
        if !root_ok {
            return Err(format!(
                "custom service {service:?}: volume {volume:?} interpolates \
                 ${{{var}}}; only a ${{MEDIA_DIRECTORY}}/${{INSTALL_DIRECTORY}} \
                 source root may be interpolated (secrets never enter custom \
                 containers)"
            ));
        }
    }
    let Some(source) = volume_source(volume) else {
        return Ok(()); // malformed shape: compose render reports it
    };
    if source.split('/').any(|c| c == "..") {
        return Err(format!(
            "custom service {service:?}: volume {volume:?} escapes its allowed \
             folder with '..'"
        ));
    }
    if let Some((var, rest)) = rooted_source(source) {
        if var == "INSTALL_DIRECTORY" {
            check_install_rest(service, &components(rest), volume)?;
        }
    }
    Ok(())
}

/// Canonical form of `path`, resolving symlinks in the nearest
/// existing ancestor when the tail does not exist yet (a volume
/// source dir is often created by the container on first start).
/// A dangling symlink ancestor is resolved through its target too:
/// canonicalize fails on it, but a bind mount would still follow
/// it (and create the target), so treating it as a plain in-tree
/// name would let `install/mine -> /etc/…` escape. Depth-capped
/// so a symlink loop fails closed, not a hang. Mirrors
/// `canonical_nearest` in the compose crate's volume validation.
fn canonical_nearest(path: &Path) -> PathBuf {
    fn inner(path: &Path, depth: u32) -> PathBuf {
        if depth > 40 {
            return path.to_path_buf();
        }
        let mut anc = path.to_path_buf();
        let mut suffix: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if let Ok(meta) = fs::symlink_metadata(&anc) {
                if meta.file_type().is_symlink() {
                    if let Ok(target) = fs::read_link(&anc) {
                        let mut resolved = if target.is_absolute() {
                            target
                        } else {
                            anc.parent()
                                .map(|p| p.join(&target))
                                .unwrap_or(target)
                        };
                        for part in suffix.iter().rev() {
                            resolved.push(part);
                        }
                        return inner(&resolved, depth + 1);
                    }
                }
            }
            if let Ok(canon) = anc.canonicalize() {
                let mut out = canon;
                for part in suffix.iter().rev() {
                    out.push(part);
                }
                return out;
            }
            match anc.file_name() {
                Some(name) => {
                    suffix.push(name.to_os_string());
                    anc.pop();
                }
                None => return path.to_path_buf(),
            }
        }
    }
    inner(path, 0)
}

/// On-disk volume checks at load time: literal install paths get
/// the same secret-mount rules as `${INSTALL_DIRECTORY}` ones, and
/// existing sources are canonicalized so symlinks cannot escape
/// their root or sneak back into the install's secret areas.
fn validate_volume_on_disk(
    service: &CustomService,
    volume: &str,
    install_dir: &Path,
    media_dir: Option<&Path>,
) -> Result<(), String> {
    let Some(source) = volume_source(volume) else {
        return Ok(());
    };
    // Named volume: no separators, no interpolation.
    if !source.contains('/') && !source.contains('$') {
        return Ok(());
    }
    let install_canon = canonical_nearest(install_dir);
    let (resolved, root_canon, root_name) = match rooted_source(source) {
        Some(("INSTALL_DIRECTORY", rest)) => (
            canonical_nearest(&install_dir.join(rest)),
            Some(install_canon.clone()),
            "install",
        ),
        Some(("MEDIA_DIRECTORY", rest)) => match media_dir {
            Some(media) => (
                canonical_nearest(&media.join(rest)),
                Some(canonical_nearest(media)),
                "media",
            ),
            // Media root unknown to this caller: lexical checks
            // already ran; symlink containment needs the root.
            None => return Ok(()),
        },
        Some(_) => unreachable!("rooted_source only yields the two roots"),
        None => {
            if !source.starts_with('/') {
                return Ok(()); // relative: compose render rejects
            }
            let literal = Path::new(source);
            // Literal path under the install (lexically, before any
            // symlink resolution) gets the secret-mount rules.
            for base in [install_dir, install_canon.as_path()] {
                if let Ok(rest) = literal.strip_prefix(base) {
                    let rest: Vec<&str> = rest
                        .components()
                        .map(|c| c.as_os_str().to_str().unwrap_or(""))
                        .collect();
                    check_install_rest(&service.name, &rest, volume)?;
                }
            }
            let root = media_dir.and_then(|media| {
                let media_canon = canonical_nearest(media);
                (literal.starts_with(media) || literal.starts_with(&media_canon))
                    .then_some(media_canon)
            });
            (canonical_nearest(literal), root, "media")
        }
    };
    // Symlink escape: the resolved source must stay under its root.
    if let Some(root) = &root_canon {
        if resolved != *root && !resolved.starts_with(root) {
            return Err(format!(
                "custom service {:?}: volume {volume:?} resolves to {}, outside \
                 the {root_name} directory {} (symlink escape); refusing",
                service.name,
                resolved.display(),
                root.display()
            ));
        }
    }
    // Wherever it came from, a source resolving into the install
    // must pass the secret-mount rules on its resolved rest
    // (e.g. config/<own> symlinked to ../backups or config/sonarr).
    // Equal to, or an ancestor of, the install dir (media root
    // above the install) exposes the whole tree, .env included.
    if install_canon.starts_with(&resolved) {
        return check_install_rest(&service.name, &[], volume);
    }
    if let Ok(rest) = resolved.strip_prefix(&install_canon) {
        let rest: Vec<&str> = rest
            .components()
            .map(|c| c.as_os_str().to_str().unwrap_or(""))
            .collect();
        // Media legitimately inside the install (install/media/…)
        // is not a secret area; check_install_rest allows it.
        check_install_rest(&service.name, &rest, volume)?;
    }
    Ok(())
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
        for volume in &raw.volumes {
            validate_volume_lexical(&name, volume)?;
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

    fn with_volume(volume: &str) -> String {
        format!(
            "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
             volumes:\n      - \"{volume}\"\n"
        )
    }

    #[test]
    fn rejects_secret_volume_mounts() {
        for volume in [
            "${INSTALL_DIRECTORY}/config:/config",
            "${INSTALL_DIRECTORY}/config/sonarr:/config",
            "${INSTALL_DIRECTORY}/data/sonarr:/data",
            "${INSTALL_DIRECTORY}/backups:/backups:ro",
            "${INSTALL_DIRECTORY}/.env:/x:ro",
            "${INSTALL_DIRECTORY}/.env.pre-rust:/x:ro",
            "${INSTALL_DIRECTORY}/jobs.json:/x:ro",
            "${INSTALL_DIRECTORY}/dashboard.log.1:/x:ro",
            "${INSTALL_DIRECTORY}/podman-compose.yml:/x:ro",
            "${INSTALL_DIRECTORY}:/x",
            "${INSTALL_DIRECTORY}/./config:/x",
            "${MEDIA_DIRECTORY}/../config:/x",
            // Interpolation outside the source root: target + suffix.
            "${MEDIA_DIRECTORY}/x:/${SONARR_API_KEY}",
            "${MEDIA_DIRECTORY}/${SONARR_API_KEY}:/x",
            "${MEDIA_DIRECTORY}/x:/x:${SONARR_API_KEY}",
            "$HOME/.config/nyams:/x",
        ] {
            assert!(
                parse_custom_services(&with_volume(volume)).is_err(),
                "must reject {volume}"
            );
        }
        // Impersonation: a custom service named like a built-in
        // must not claim that built-in's config as its own.
        assert!(parse_custom_services(
            "services:\n  sonarr:\n    image: docker.io/library/nginx:latest\n    \
             volumes:\n      - \"${INSTALL_DIRECTORY}/config/sonarr:/config\"\n"
        )
        .is_err());
        for volume in [
            "${INSTALL_DIRECTORY}/config/mine:/config",
            "${INSTALL_DIRECTORY}/config/mine/sub:/config",
            "${INSTALL_DIRECTORY}/data/mine:/data",
            "${INSTALL_DIRECTORY}/mine:/config",
            "${MEDIA_DIRECTORY}/mine:/media:ro",
            "${MEDIA_DIRECTORY}:/media:ro",
            "mine-data:/data",
            "/home/user/media/mine:/media",
        ] {
            assert!(
                parse_custom_services(&with_volume(volume)).is_ok(),
                "must allow {volume}: {:?}",
                parse_custom_services(&with_volume(volume)).err()
            );
        }
    }

    #[test]
    fn load_rejects_symlink_escapes_and_literal_secret_mounts() {
        let root = std::env::temp_dir().join(format!(
            "nyams-custom-vol-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let install = root.join("nyams");
        let media = root.join("media");
        let outside = root.join("outside");
        for d in [&install, &media, &outside] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(install.join("backups")).unwrap();
        fs::create_dir_all(media.join("mine")).unwrap();
        // Symlinks: install/mine -> outside, media/link -> outside,
        // config/mine -> ../backups (secret area via own-name path),
        // install/dangle -> outside/not-created (dangling: a bind
        // mount would follow it and create the target).
        std::os::unix::fs::symlink(&outside, install.join("mine")).unwrap();
        std::os::unix::fs::symlink(&outside, media.join("link")).unwrap();
        fs::create_dir_all(install.join("config")).unwrap();
        std::os::unix::fs::symlink(install.join("backups"), install.join("config/mine"))
            .unwrap();
        std::os::unix::fs::symlink(outside.join("not-created"), install.join("dangle"))
            .unwrap();

        let write = |volume: &str| {
            fs::write(install.join("custom-services.yml"), with_volume(volume)).unwrap();
        };
        for volume in [
            "${INSTALL_DIRECTORY}/mine:/config",
            "${INSTALL_DIRECTORY}/config/mine:/config",
            "${MEDIA_DIRECTORY}/link:/media",
            "${INSTALL_DIRECTORY}/dangle:/config",
            "${INSTALL_DIRECTORY}/dangle/sub:/config",
        ] {
            write(volume);
            let err = load_custom_services_with_media(&install, Some(&media)).unwrap_err();
            assert!(
                err.contains("symlink escape") || err.contains("backups"),
                "{volume}: {err}"
            );
        }
        // Literal path into the install's backups: parse alone
        // cannot know the install root, load must catch it.
        write(&format!("{}/backups:/x:ro", install.display()));
        assert!(load_custom_services_with_media(&install, Some(&media)).is_err());
        // Legit media subdir loads fine.
        write("${MEDIA_DIRECTORY}/mine:/media:ro");
        assert_eq!(
            load_custom_services_with_media(&install, Some(&media))
                .unwrap()
                .len(),
            1
        );
        // Media root above the install: mounting it exposes the
        // whole install tree.
        write("${MEDIA_DIRECTORY}:/x:ro");
        assert!(load_custom_services_with_media(&install, Some(&root)).is_err());
        let _ = fs::remove_dir_all(&root);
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
