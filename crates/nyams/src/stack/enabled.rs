use std::collections::BTreeSet;

use nyams_config::Mode as CfgMode;

// ------------------------------------------------- enabled-set + primary
//
// Shared resolver (stack/provision/reconcile/dashboard/state must
// never disagree). Canonical spelling, written everywhere:
// `MEDIA_SERVERS_ENABLED` (media set, `none`/empty = none),
// `PRIMARY_MEDIA_SERVER` (Seerr/Bazarr follow it), `<SVC>_ENABLED`
// booleans for non-media. `MEDIA_SERVICE`/`MEDIA_SERVER_ENABLED`
// are derived mirrors, never a second membership set.
//
// Legacy `ENABLED_SERVICES` (untyped, in `Config::unknown`) is
// migrated once by `migrate_legacy_enabled_services` (provision,
// before any save) and never written again. Both spellings present:
// canonical wins whole, legacy warned + dropped on save; canonical
// absent: legacy set is membership until migration. Untyped legacy
// primary adopted only when typed field unset.
//
// Semantics:
// - Several media servers concurrently; one effective primary. A
//   declared-but-disabled primary does not brick the stack: choice
//   kept for re-enable, effective primary falls back with warning.
//   (Config load is stricter for hand-edited typed primary; this
//   fallback covers in-memory/dashboard states.)
// - External mode describes the PRIMARY only: no local container
//   for it, Seerr/Bazarr point at the external URL, secondaries
//   still run locally.
// - `MEDIA_SERVER_ENABLED=false` is dormant: set + choice kept,
//   nothing media runs, no effective primary until re-enabled.
// - Unknown names are hard errors (typo must not silently disable);
//   `watchtower`/`gluetun` error with reason. Custom services are
//   governed by `custom-services.yml`, not this set.
// - External-mode non-media service is enabled (reconcile wires it)
//   but runs no local container.

/// Media servers that may run concurrently; canonical (registry)
/// order is the deterministic fallback order for the primary.
pub(crate) const MEDIA_SERVERS: &[&str] = &["jellyfin", "ferrofin", "emby", "plex", "silo"];

/// Every built-in service the enabled set may name. Watchtower is
/// deliberately absent (removed, never started) and gluetun is
/// derived from the VPN flags, never toggled directly.
pub(crate) const BUILTIN_SERVICES: &[&str] = &[
    "jellyfin", "ferrofin", "emby", "plex", "silo", "sonarr", "radarr", "lidarr", "bazarr",
    "prowlarr", "qbittorrent", "sabnzbd", "flaresolverr", "seerr", "unpackerr", "recyclarr", "holyarrs", "unarr", "scryer",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnabledSet {
    pub services: BTreeSet<String>,
    /// Effective primary media server (Seerr/Bazarr follow this
    /// one); `None` when no media server is enabled or the media
    /// set is dormant (`MEDIA_SERVER_ENABLED=false`).
    pub primary_media: Option<String>,
    /// Declared primary even when disabled (kept for re-enable).
    pub declared_primary: Option<String>,
    /// True when an explicit set key was present and authoritative
    /// (canonical `MEDIA_SERVERS_ENABLED`, or the legacy full set
    /// awaiting migration).
    pub explicit: bool,
    /// Substitution warnings (disabled primary, legacy ignored, ...).
    /// Callers surface these; never silently swallowed.
    pub warnings: Vec<String>,
    /// Legacy key still in `Config::unknown`, migration unpersisted.
    /// Membership does not key off this: spellings resolve identically.
    pub legacy_enabled_services_present: bool,
}

impl EnabledSet {
    pub fn contains(&self, service: &str) -> bool {
        self.services.contains(service)
    }

    pub fn media_servers(&self) -> Vec<&'static str> {
        MEDIA_SERVERS
            .iter()
            .copied()
            .filter(|s| self.services.contains(*s))
            .collect()
    }

    /// The media server the external URL describes, when external
    /// mode is on: the declared primary when enabled, else the
    /// effective primary. `None` in local mode / dormant / no media.
    pub fn external_primary(&self, cfg: &nyams_config::Config) -> Option<&str> {
        if cfg.media_server_mode != CfgMode::External || !cfg.media_server_enabled {
            return None;
        }
        self.declared_primary
            .as_deref()
            .filter(|p| self.services.contains(*p))
            .or(self.primary_media.as_deref())
    }

    /// Local-container media servers: none while dormant; external
    /// mode externalises only the primary, secondaries run locally.
    pub fn local_media_servers(&self, cfg: &nyams_config::Config) -> Vec<&'static str> {
        if !cfg.media_server_enabled {
            return Vec::new();
        }
        let external = self.external_primary(cfg);
        self.media_servers()
            .into_iter()
            .filter(|s| Some(*s) != external)
            .collect()
    }
}

/// Effective primary Arr stack: the declared alt stack only while
/// it is enabled; a declared-but-disabled alt stack leaves the
/// original Arr effective (reconcile warns), never a dead primary.
pub(crate) fn effective_primary_arr<'a>(
    cfg: &'a nyams_config::Config,
    set: &EnabledSet,
) -> &'a str {
    match cfg.primary_arr_stack.as_str() {
        alt @ ("holyarrs" | "unarr" | "scryer") if set.contains(alt) => alt,
        _ => "arr",
    }
}

/// Grabbing services of the non-primary Arr stack(s). Exactly one
/// stack may grab: when an alt stack is primary the original
/// Sonarr/Radarr/Lidarr are fallback; when the original is primary
/// every enabled alt stack is fallback/trial. Fallback stays
/// enabled (data kept, explicit named start still works for
/// browsing/trial), but whole-stack start/restart/recycle must not
/// (re)start it and reconcile disables its download clients, so it
/// can never grab alongside the primary. Shared services
/// (Prowlarr/Bazarr/Seerr/qBittorrent) are never fallback.
pub(crate) fn fallback_grabbing_services(
    cfg: &nyams_config::Config,
    set: &EnabledSet,
) -> Vec<&'static str> {
    let primary = effective_primary_arr(cfg, set);
    // Every grabbing service that is not the primary stack: the
    // original trio when an alt stack is primary, every alt stack
    // when the original (or another alt) is primary.
    let candidates: &[&str] = match primary {
        "arr" => &["holyarrs", "unarr", "scryer"],
        "holyarrs" => &["sonarr", "radarr", "lidarr", "unarr", "scryer"],
        "unarr" => &["sonarr", "radarr", "lidarr", "holyarrs", "scryer"],
        _ => &["sonarr", "radarr", "lidarr", "holyarrs", "unarr"],
    };
    candidates
        .iter()
        .copied()
        .filter(|svc| set.contains(svc))
        .collect()
}

/// Last value of an untyped `.env` key preserved in `Config::unknown`
/// (duplicate keys: last wins, matching config load).
fn unknown_key<'a>(cfg: &'a nyams_config::Config, key: &str) -> Option<&'a str> {
    cfg.unknown
        .iter()
        .rev()
        .find(|(k, _, _)| k == key)
        .map(|(_, v, _)| v.as_str())
}

fn non_media_booleans(cfg: &nyams_config::Config, set: &mut BTreeSet<String>) {
    for (name, on) in [
        ("sonarr", cfg.sonarr_enabled),
        ("radarr", cfg.radarr_enabled),
        ("lidarr", cfg.lidarr_enabled),
        ("bazarr", cfg.bazarr_enabled),
        ("prowlarr", cfg.prowlarr_enabled),
        ("qbittorrent", cfg.qbittorrent_enabled),
        ("sabnzbd", cfg.sabnzbd_enabled),
        ("flaresolverr", cfg.flaresolverr_enabled),
        ("seerr", cfg.seerr_enabled),
        ("unpackerr", cfg.unpackerr_enabled),
        ("recyclarr", cfg.recyclarr_enabled),
        ("holyarrs", cfg.holyarrs_enabled),
        ("unarr", cfg.unarr_enabled),
        ("scryer", cfg.scryer_enabled),
    ] {
        if on {
            set.insert(name.to_string());
        }
    }
}

/// Parse a legacy `ENABLED_SERVICES` full-set value strictly:
/// unknown names are errors naming the entry, never a silently
/// smaller set than the user picked.
pub(crate) fn parse_legacy_enabled_services(
    raw: &str,
) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for entry in raw.split(',') {
        let name = entry.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        match name.as_str() {
            "watchtower" => {
                return Err(
                    "ENABLED_SERVICES names watchtower, which is \
                     removed and never started; remove it from \
                     ENABLED_SERVICES (use `nyams update` for \
                     image updates)"
                        .into(),
                )
            }
            "gluetun" => {
                return Err(
                    "ENABLED_SERVICES names gluetun, which is \
                     derived from the VPN settings (USE_VPN), \
                     not toggled directly; remove it from \
                     ENABLED_SERVICES"
                        .into(),
                )
            }
            _ if BUILTIN_SERVICES.contains(&name.as_str()) => {
                set.insert(name);
            }
            _ => {
                return Err(format!(
                    "ENABLED_SERVICES entry {entry:?} is not a \
                     known built-in service; allowed: {} \
                     (custom services are governed by \
                     custom-services.yml + \
                     CUSTOM_SERVICES_DISABLED)",
                    BUILTIN_SERVICES.join(", ")
                ))
            }
        }
    }
    Ok(set)
}

/// Resolve enabled set + primary. Pure; every gate goes through
/// this so callers never disagree.
pub(crate) fn enabled_set(cfg: &nyams_config::Config) -> Result<EnabledSet, String> {
    let mut warnings = Vec::new();
    let legacy_raw = unknown_key(cfg, "ENABLED_SERVICES");
    let legacy_primary_raw = unknown_key(cfg, "PRIMARY_MEDIA_SERVER");
    let legacy_present = legacy_raw.is_some() || legacy_primary_raw.is_some();
    let canonical_present = cfg.media_servers_enabled.is_some();

    // Declared primary: the typed canonical field wins; an untyped
    // legacy copy is adopted only when the typed field is unset.
    let declared_primary = match cfg.primary_media_server {
        Some(primary) => Some(primary.as_str().to_string()),
        None => match legacy_primary_raw {
            Some(raw) => {
                let name = raw.trim().to_ascii_lowercase();
                if name.is_empty() || name == "none" {
                    None
                } else if MEDIA_SERVERS.contains(&name.as_str()) {
                    Some(name)
                } else {
                    return Err(format!(
                        "PRIMARY_MEDIA_SERVER={raw:?} is not a media server; \
                         expected one of: {}",
                        MEDIA_SERVERS.join(", ")
                    ));
                }
            }
            None => None,
        },
    };

    let (services, explicit) = if canonical_present {
        // Canonical present: it + booleans are whole truth. Legacy beside
        // it is validated (typos still error), then ignored with warning
        // when it disagrees; migration drops it.
        let mut set = BTreeSet::new();
        for server in cfg.effective_enabled_media_servers() {
            set.insert(server.as_str().to_string());
        }
        non_media_booleans(cfg, &mut set);
        if let Some(raw) = legacy_raw {
            let legacy = parse_legacy_enabled_services(raw)?;
            if legacy != set {
                warnings.push(
                    "ENABLED_SERVICES is legacy and disagrees with \
                     MEDIA_SERVERS_ENABLED / *_ENABLED; the canonical \
                     keys win and ENABLED_SERVICES will be removed \
                     on the next save/start"
                        .to_string(),
                );
            }
        }
        (set, true)
    } else if let Some(raw) = legacy_raw {
        // Legacy-only file: the full set is membership until the
        // one-time migration persists it canonically.
        (parse_legacy_enabled_services(raw)?, true)
    } else {
        // No explicit set key: legacy MEDIA_SERVICE selection (via
        // the config accessors) + *_ENABLED booleans, exactly the
        // pre-set behaviour.
        let mut set = BTreeSet::new();
        for server in cfg.effective_enabled_media_servers() {
            set.insert(server.as_str().to_string());
        }
        non_media_booleans(cfg, &mut set);
        (set, false)
    };

    let media: Vec<&str> = MEDIA_SERVERS
        .iter()
        .copied()
        .filter(|s| services.contains(*s))
        .collect();
    let primary_media = if !cfg.media_server_enabled {
        // Dormant toggle: set + primary choice are kept for
        // re-enable, but nothing is primary right now (Seerr has
        // nothing local/external to follow).
        None
    } else {
        match &declared_primary {
            Some(declared) if services.contains(declared) => Some(declared.clone()),
            _ if media.is_empty() => {
                if declared_primary.is_some()
                    && (services.contains("seerr") || services.contains("bazarr"))
                {
                    warnings.push(format!(
                        "PRIMARY_MEDIA_SERVER={} is not enabled and no media \
                         server is enabled; Seerr/Bazarr have no media \
                         server to follow until one is enabled",
                        declared_primary.as_deref().unwrap_or_default()
                    ));
                }
                None
            }
            _ => {
                // Deterministic fallback: the legacy MEDIA_SERVICE
                // selection when enabled, else first enabled media
                // server in canonical order.
                let fallback = if canonical_present {
                    // First listed in MEDIA_SERVERS_ENABLED, as
                    // config's effective_primary_media_server does.
                    cfg.effective_enabled_media_servers()
                        .iter()
                        .map(|s| s.as_str())
                        .find(|name| services.contains(*name))
                        .unwrap_or(media[0])
                        .to_string()
                } else if media.contains(&cfg.media_service.as_str()) {
                    cfg.media_service.clone()
                } else {
                    media[0].to_string()
                };
                match &declared_primary {
                    Some(declared) => warnings.push(format!(
                        "PRIMARY_MEDIA_SERVER={declared} is not enabled; \
                         Seerr/Bazarr will follow {fallback} until \
                         {declared} is re-enabled or PRIMARY_MEDIA_SERVER \
                         is changed (its data is kept)"
                    )),
                    None if media.len() > 1 => warnings.push(format!(
                        "multiple media servers enabled ({}) with no \
                         PRIMARY_MEDIA_SERVER; Seerr/Bazarr will follow \
                         {fallback} — set PRIMARY_MEDIA_SERVER to choose",
                        media.join(", ")
                    )),
                    None => {}
                }
                Some(fallback)
            }
        }
    };

    Ok(EnabledSet {
        services,
        primary_media,
        declared_primary,
        explicit,
        warnings,
        legacy_enabled_services_present: legacy_present,
    })
}

/// Migrate legacy `ENABLED_SERVICES`/untyped primary into canonical
/// keys and drop legacy from `unknown`, so next save writes one
/// spelling. True if changed; idempotent.
///
/// Canonical already present wins whole; migration then only adopts
/// an untyped primary the typed field lacks (if enabled) and drops
/// legacy. A primary outside the set cannot persist typed (load
/// rejects it), so the effective primary migrates.
pub(crate) fn migrate_legacy_enabled_services(
    cfg: &mut nyams_config::Config,
) -> Result<bool, String> {
    if unknown_key(cfg, "ENABLED_SERVICES").is_none()
        && unknown_key(cfg, "PRIMARY_MEDIA_SERVER").is_none()
    {
        return Ok(false);
    }
    let set = enabled_set(cfg)?;
    if cfg.media_servers_enabled.is_none() {
        let media: Vec<nyams_config::MediaServer> = set
            .media_servers()
            .iter()
            .filter_map(|name| nyams_config::MediaServer::from_name(name))
            .collect();
        let primary = set
            .primary_media
            .as_deref()
            .and_then(nyams_config::MediaServer::from_name);
        // Dormant with a remembered set: set_media_servers forces
        // the toggle off only for an empty set; restore dormancy
        // afterwards so migration never wakes a dormant stack.
        let dormant = !cfg.media_server_enabled;
        cfg.set_media_servers(media, primary)?;
        if dormant {
            cfg.media_server_enabled = false;
        }
        for (name, field) in [
            ("sonarr", &mut cfg.sonarr_enabled),
            ("radarr", &mut cfg.radarr_enabled),
            ("lidarr", &mut cfg.lidarr_enabled),
            ("bazarr", &mut cfg.bazarr_enabled),
            ("prowlarr", &mut cfg.prowlarr_enabled),
            ("qbittorrent", &mut cfg.qbittorrent_enabled),
            ("sabnzbd", &mut cfg.sabnzbd_enabled),
            ("flaresolverr", &mut cfg.flaresolverr_enabled),
            ("seerr", &mut cfg.seerr_enabled),
            ("unpackerr", &mut cfg.unpackerr_enabled),
            ("recyclarr", &mut cfg.recyclarr_enabled),
            // Alt Arr stacks: omitting these silently disabled a
            // legacy-enabled HolyArrs/Unarr/Scryer on migration (P3).
            ("holyarrs", &mut cfg.holyarrs_enabled),
            ("unarr", &mut cfg.unarr_enabled),
            ("scryer", &mut cfg.scryer_enabled),
        ] {
            *field = set.contains(name);
        }
    } else if cfg.primary_media_server.is_none() {
        if let Some(declared) = set
            .declared_primary
            .as_deref()
            .filter(|p| set.contains(p))
            .and_then(nyams_config::MediaServer::from_name)
        {
            cfg.primary_media_server = Some(declared);
        }
    }
    cfg.unknown
        .retain(|(key, _, _)| key != "ENABLED_SERVICES" && key != "PRIMARY_MEDIA_SERVER");
    Ok(true)
}

#[cfg(test)]
mod tests;
