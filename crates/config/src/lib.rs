//! Typed configuration. Zero dependencies, std only. Strict `.env` parser:
//! every malformed line and failed cast is reported with `path:line:key`,
//! all at once — never a silent fall-back to defaults.

mod backup_policy;
mod config;
mod envfile;
mod manifest;
mod registry;
mod qbittorrent;
mod proxy;

pub use config::{
    detect_layout, detect_timezone, generate_api_key, generate_holyarrs_api_key, generate_password, is_known_key,
    random_bytes, Config, ConfigError, DefaultsCtx,
    DetectedLayout, Mode, EXTRA_KNOWN_KEYS,
};
pub use envfile::{atomic_write, parse_env, Entry, ParseOutcome};
pub use manifest::{
    service_manifest, FormField, FormFieldType, Grade, Migration, MigrationKind, Resources,
    ServiceManifest, SERVICE_MANIFESTS,
};
pub use registry::{
    allocate_media_ports, lan_opt_in_services, media_server_spec, parse_connections,
    parse_lan_services, providers_for, render_connections, resolve_connections, role_provider,
    resolved_host_port, service_roles, service_spec, ConnectionChoice, ConnectionOverride,
    ConnectionSource,
    Dependency, MediaServer, MediaServerSpec, Role, RoleProvider, ServiceSpec,
    CATALOG_SERVICES, HOLYARRS_CANONICAL_HOST_PORT, MEDIA_PORT_CLUSTER_BASE,
    MEDIA_SERVER_REGISTRY, ROLE_PROVIDERS, SCRYER_CANONICAL_HOST_PORT,
    SERVICE_REGISTRY,
};
pub use qbittorrent::{
    detect_qbittorrent_local_config, detect_qbittorrent_local_config_in,
    load_qbittorrent_local_config, parse_qbittorrent_conf, qbittorrent_conf_candidates,
    QbittorrentLocalConfig, QBITTORRENT_DEFAULT_WEBUI_ADDRESS,
    QBITTORRENT_DEFAULT_WEBUI_PORT, QBITTORRENT_DEFAULT_WEBUI_USERNAME,
};

pub use backup_policy::{
    backup_excluded_config_file, backup_excluded_config_path, backup_excluded_dir,
    backup_matrix_for, classify_backup_path,
    BackupClass, ServiceBackupMatrix, BACKUP_EXCLUDE_CONFIG_SUFFIXES, BACKUP_EXCLUDE_DIR_NAMES,
    BACKUP_EXCLUDE_PLUGIN_SUFFIXES,
    BACKUP_SIZE_WARN_BYTES, MATRIX_NEVER_COMMON, MATRIX_OPT_IN_COMMON, SERVICE_BACKUP_MATRIX,
};
pub use proxy::{cast_proxies, cast_service_proxies, container_host, parse_proxies, parse_service_proxies, resolve_service_proxies, Proxy, NO_PROXY, PROXY_SERVICES};
