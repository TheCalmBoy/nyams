//! Typed configuration. Zero dependencies, std only. Strict `.env` parser:
//! every malformed line and failed cast is reported with `path:line:key`,
//! all at once — never a silent fall-back to defaults.

mod backup_policy;
mod config;
mod envfile;
mod registry;
mod qbittorrent;
mod proxy;

pub use config::{
    detect_layout, detect_timezone, generate_api_key, generate_password, is_known_key,
    random_bytes, Config, ConfigError, DefaultsCtx,
    DetectedLayout, Mode, EXTRA_KNOWN_KEYS,
};
pub use envfile::{atomic_write, parse_env, Entry, ParseOutcome};
pub use registry::{
    allocate_media_ports, lan_opt_in_services, media_server_spec, parse_lan_services,
    service_spec, MediaServer, MediaServerSpec, ServiceSpec, MEDIA_PORT_CLUSTER_BASE,
    MEDIA_SERVER_REGISTRY, SERVICE_REGISTRY,
};
pub use qbittorrent::{
    detect_qbittorrent_local_config, detect_qbittorrent_local_config_in,
    load_qbittorrent_local_config, parse_qbittorrent_conf, qbittorrent_conf_candidates,
    QbittorrentLocalConfig, QBITTORRENT_DEFAULT_WEBUI_ADDRESS,
    QBITTORRENT_DEFAULT_WEBUI_PORT, QBITTORRENT_DEFAULT_WEBUI_USERNAME,
};

pub use backup_policy::{
    backup_excluded_config_file, backup_excluded_dir, BACKUP_EXCLUDE_CONFIG_SUFFIXES,
    BACKUP_EXCLUDE_DIR_NAMES, BACKUP_SIZE_WARN_BYTES,
};
pub use proxy::{cast_proxies, cast_service_proxies, container_host, parse_proxies, parse_service_proxies, resolve_service_proxies, Proxy, NO_PROXY, PROXY_SERVICES};
