#![allow(clippy::too_many_arguments)]
//! Nyams integration crate: wires config/compose/podman/arr/dashboard/
//! backup/doctor/cli into one binary. See CODEMAP.md.
pub mod app;
pub mod autostart;
pub mod backup_ops;
pub mod configure;
pub mod custom_services;
pub mod dashboard_api;
pub mod destroy;
pub mod doctor_ops;
pub mod jobs;
pub mod provision;
pub mod qbit_state;
pub mod reconcile;
pub mod stack;
pub mod state;
pub mod update;
pub mod vpn;

use std::path::PathBuf;
use nyams_config::{Config, DefaultsCtx};
use nyams_podman::Podman;

/// Shared context for every command / API handler.
pub struct App {
    pub cfg: Config,
    pub install_dir: PathBuf,
    pub env_path: PathBuf,
    pub podman: Podman,
}

impl App {
    /// Install dir: $NYAMS_INSTALL_DIR, else ~/.config/nyams.
    /// Loads .env (missing = defaults, corrupt = error, never silent).
    pub fn load() -> Result<App, String> {
        // Empty NYAMS_INSTALL_DIR / unset HOME must not silently
        // become a relative `.config/nyams` under the CWD.
        let install_dir = match std::env::var_os("NYAMS_INSTALL_DIR") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => match std::env::var_os("HOME") {
                Some(home) if !home.is_empty() => {
                    PathBuf::from(home).join(".config/nyams")
                }
                _ => {
                    return Err(
                        "HOME is not set and NYAMS_INSTALL_DIR is empty; \
                         set NYAMS_INSTALL_DIR to your install directory"
                            .into(),
                    )
                }
            },
        };
        let env_path = install_dir.join(".env");
        let cfg = Config::load(&env_path).map_err(|e| e.to_string())?;
        // INSTALL_DIRECTORY in .env wins when set and different.
        let install_dir = if cfg.install_directory.as_os_str().is_empty() {
            install_dir
        } else {
            cfg.install_directory.clone()
        };
        let env_path = install_dir.join(".env");
        Ok(App { podman: Podman::for_install(install_dir.clone()), cfg, install_dir, env_path })
    }
    pub fn compose_path(&self) -> PathBuf { self.install_dir.join("podman-compose.yml") }

    /// Fallback context when `.env` is corrupt: default config, real
    /// install dir. Only for diagnostics (`nyams doctor`) that read
    /// the on-disk files themselves — never for commands that would
    /// act on the default config as if it were the user's.
    pub fn load_fallback() -> App {
        let install_dir = std::env::var_os("NYAMS_INSTALL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
                home.join(".config/nyams")
            });
        let env_path = install_dir.join(".env");
        App {
            cfg: Config::defaults(&DefaultsCtx::detect()),
            podman: Podman::for_install(install_dir.clone()),
            install_dir,
            env_path,
        }
    }
}

pub fn run() -> i32 { app::run() }
