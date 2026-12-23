//! Typed configuration for the nyams Rust rewrite.
//!
//! Zero dependencies, std only. Strict `.env` parser: every malformed line
//! and every failed cast is reported with `path:line:key`, all at once —
//! never the Python version's silent fall-back-to-defaults.

mod config;
mod envfile;
mod qbittorrent;

pub use config::{
    detect_layout, detect_timezone, generate_api_key, generate_password, is_known_key,
    random_bytes, Config, ConfigError, DefaultsCtx,
    DetectedLayout, Mode, EXTRA_KNOWN_KEYS,
};
pub use envfile::{atomic_write, parse_env, Entry, ParseOutcome};
pub use qbittorrent::{
    detect_qbittorrent_local_config, detect_qbittorrent_local_config_in,
    load_qbittorrent_local_config, parse_qbittorrent_conf, qbittorrent_conf_candidates,
    QbittorrentLocalConfig, QBITTORRENT_DEFAULT_WEBUI_ADDRESS,
    QBITTORRENT_DEFAULT_WEBUI_PORT, QBITTORRENT_DEFAULT_WEBUI_USERNAME,
};
