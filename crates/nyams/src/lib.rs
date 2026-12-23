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
pub mod install_lock;
pub mod jobs;
pub mod provision;
pub mod qbit_state;
pub mod reconcile;
pub mod stack;
pub mod state;
pub mod update;
pub mod vpn;

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use nyams_config::{Config, DefaultsCtx};
use nyams_podman::Podman;

/// Shared context for every command / API handler.
///
/// Invariant: `install_dir`, `env_path`'s parent, and
/// `cfg.install_directory` are always the same directory — the one
/// resolved by [`App::resolve_install_dir`] and the one `.env` was
/// actually loaded from. Nothing downstream may re-derive a different
/// install dir from `INSTALL_DIRECTORY` in `.env`.
pub struct App {
    pub cfg: Config,
    pub install_dir: PathBuf,
    pub env_path: PathBuf,
    pub podman: Podman,
}

impl App {
    /// Resolve the install directory, once, for every entry point
    /// (`load`, doctor's corrupt-config fallback, shell completion):
    /// a non-empty `$NYAMS_INSTALL_DIR` wins, else `~/.config/nyams`.
    ///
    /// Empty values count as unset — an empty `NYAMS_INSTALL_DIR` or
    /// `HOME` must never silently become a relative `.config/nyams`
    /// (or a bare `.env` / `podman-compose.yml`) under the CWD, which
    /// is how doctor/completion used to diagnose a different install
    /// than every other command. Relative values are absolutized
    /// against the CWD so the systemd unit pin, detached dashboard
    /// spawn, and later invocations from another directory all keep
    /// pointing at the same install.
    pub fn resolve_install_dir(
        nyams_install_dir: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<PathBuf, String> {
        Self::resolve_install_dir_from(
            nyams_install_dir,
            home,
            std::env::current_dir().ok(),
        )
    }

    fn resolve_install_dir_from(
        nyams_install_dir: Option<OsString>,
        home: Option<OsString>,
        cwd: Option<PathBuf>,
    ) -> Result<PathBuf, String> {
        let dir = match nyams_install_dir {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => match home {
                Some(home) if !home.is_empty() => {
                    PathBuf::from(home).join(".config/nyams")
                }
                _ => {
                    return Err(
                        "HOME is not set (or empty) and NYAMS_INSTALL_DIR is \
                         not set (or empty); set NYAMS_INSTALL_DIR to your \
                         install directory"
                            .into(),
                    )
                }
            },
        };
        Ok(absolutize(&dir, cwd.as_deref()))
    }

    /// Install dir: $NYAMS_INSTALL_DIR, else ~/.config/nyams.
    /// Loads .env (missing = defaults, corrupt = error, never silent).
    pub fn load() -> Result<App, String> {
        Self::load_from(
            std::env::var_os("NYAMS_INSTALL_DIR"),
            std::env::var_os("HOME"),
        )
    }

    fn load_from(
        nyams_install_dir: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<App, String> {
        let install_dir = Self::resolve_install_dir(nyams_install_dir, home)?;
        let env_path = install_dir.join(".env");
        let mut cfg = Config::load(&env_path).map_err(|e| e.to_string())?;
        // `INSTALL_DIRECTORY` in .env is a mirror of where the install
        // lives, never a redirect: the config default is always
        // ~/.config/nyams, so honouring it here silently discarded a
        // NYAMS_INSTALL_DIR whose .env lacked the key (or carried the
        // old default), loaded config from one directory, and then
        // saved/composed/ran from another. The resolved directory —
        // the one .env was just loaded from — wins, and the in-memory
        // value is normalized so the next save writes it back.
        if cfg.install_directory != install_dir
            && env_file_sets_key(&env_path, "INSTALL_DIRECTORY")
        {
            let warning = format!(
                "INSTALL_DIRECTORY={} in {} is ignored: the install directory \
                 is {} (set NYAMS_INSTALL_DIR={} if your stack data lives \
                 there instead); the next save rewrites INSTALL_DIRECTORY \
                 to match",
                cfg.install_directory.display(),
                env_path.display(),
                install_dir.display(),
                cfg.install_directory.display(),
            );
            eprintln!("warning: {warning}");
            cfg.warnings.push(warning);
        }
        cfg.install_directory = install_dir.clone();
        Ok(App {
            podman: Podman::for_install(install_dir.clone()),
            cfg,
            install_dir,
            env_path,
        })
    }

    pub fn compose_path(&self) -> PathBuf {
        self.install_dir.join("podman-compose.yml")
    }

    /// Fallback context when `.env` is corrupt: default config, real
    /// install dir. Only for diagnostics (`nyams doctor`) that read
    /// the on-disk files themselves — never for commands that would
    /// act on the default config as if it were the user's.
    ///
    /// Uses the exact same resolution as [`App::load`]: doctor must
    /// diagnose the install every other command would have used,
    /// including a non-empty `NYAMS_INSTALL_DIR`, and must refuse
    /// (not guess a CWD-relative directory) when neither it nor
    /// `HOME` names one.
    pub fn load_fallback() -> Result<App, String> {
        Self::load_fallback_from(
            std::env::var_os("NYAMS_INSTALL_DIR"),
            std::env::var_os("HOME"),
        )
    }

    fn load_fallback_from(
        nyams_install_dir: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<App, String> {
        let install_dir = Self::resolve_install_dir(nyams_install_dir, home)?;
        let env_path = install_dir.join(".env");
        let mut cfg = Config::defaults(&DefaultsCtx::detect());
        // Defaults carry ~/.config/nyams; mirror the resolved dir so
        // cfg/install_dir/env_path agree even in the fallback.
        cfg.install_directory = install_dir.clone();
        Ok(App {
            cfg,
            podman: Podman::for_install(install_dir.clone()),
            install_dir,
            env_path,
        })
    }
}

/// Make `dir` absolute against `cwd` (when known) and drop `.`
/// components. `..` is left alone: resolving it lexically would be
/// wrong across symlinks, and the OS handles it identically for
/// every consumer of the same path.
fn absolutize(dir: &Path, cwd: Option<&Path>) -> PathBuf {
    let joined = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        match cwd {
            Some(cwd) => cwd.join(dir),
            None => dir.to_path_buf(),
        }
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        if component != Component::CurDir {
            out.push(component.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Does the `.env` at `path` actually set `key` (vs. the value coming
/// from config defaults)? Only used to decide whether a mismatched
/// `INSTALL_DIRECTORY` is worth warning about.
fn env_file_sets_key(path: &Path, key: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.lines().any(|line| {
        let line = line.trim();
        // The config grammar allows a leading `export `.
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ => line,
        };
        !line.starts_with('#')
            && line
                .strip_prefix(key)
                .is_some_and(|rest| rest.trim_start().starts_with('='))
    })
}

pub fn run() -> i32 {
    app::run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nyams-app-load-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn resolve(
        env: Option<&str>,
        home: Option<&str>,
        cwd: Option<&Path>,
    ) -> Result<PathBuf, String> {
        App::resolve_install_dir_from(
            env.map(OsString::from),
            home.map(OsString::from),
            cwd.map(Path::to_path_buf),
        )
    }

    #[test]
    fn resolve_install_dir_env_wins_and_empties_are_unset() {
        let cwd = Path::new("/work");
        // NYAMS_INSTALL_DIR beats HOME, always.
        assert_eq!(
            resolve(Some("/srv/nyams"), Some("/home/tester"), Some(cwd)).unwrap(),
            PathBuf::from("/srv/nyams")
        );
        // Empty env var = unset, not "" (which used to make doctor /
        // completion read ./.env and ./podman-compose.yml).
        assert_eq!(
            resolve(Some(""), Some("/home/tester"), Some(cwd)).unwrap(),
            PathBuf::from("/home/tester/.config/nyams")
        );
        assert_eq!(
            resolve(None, Some("/home/tester"), Some(cwd)).unwrap(),
            PathBuf::from("/home/tester/.config/nyams")
        );
        // Neither set (or both empty): refuse, never guess CWD-relative.
        assert!(resolve(None, None, Some(cwd)).is_err());
        assert!(resolve(Some(""), Some(""), Some(cwd)).is_err());
        assert!(resolve(None, Some(""), Some(cwd)).is_err());
        // Relative values absolutize against the CWD once, so the
        // systemd pin / detached spawn cannot drift to another dir.
        assert_eq!(
            resolve(Some("my-nyams"), None, Some(cwd)).unwrap(),
            PathBuf::from("/work/my-nyams")
        );
        assert_eq!(
            resolve(Some("./my-nyams/"), None, Some(cwd)).unwrap(),
            PathBuf::from("/work/my-nyams")
        );
        assert_eq!(
            resolve(None, Some("relative-home"), Some(cwd)).unwrap(),
            PathBuf::from("/work/relative-home/.config/nyams")
        );
    }

    #[test]
    fn load_honours_nyams_install_dir_over_env_install_directory() {
        let root = tmp("honours");
        let custom = root.join("custom");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&custom).unwrap();
        // The split-brain fixture: config lives in `custom`, but its
        // .env still names the old default/elsewhere. Load, env_path,
        // install_dir and cfg must all stay in `custom`.
        std::fs::write(
            custom.join(".env"),
            format!("INSTALL_DIRECTORY={}\n", elsewhere.display()),
        )
        .unwrap();
        let app = App::load_from(
            Some(custom.clone().into_os_string()),
            Some(root.clone().into_os_string()),
        )
        .unwrap();
        assert_eq!(app.install_dir, custom);
        assert_eq!(app.env_path, custom.join(".env"));
        assert_eq!(app.cfg.install_directory, custom);
        assert_eq!(app.compose_path(), custom.join("podman-compose.yml"));
        assert!(
            app.cfg
                .warnings
                .iter()
                .any(|w| w.contains("INSTALL_DIRECTORY") && w.contains("ignored")),
            "warnings: {:?}",
            app.cfg.warnings
        );
    }

    #[test]
    fn load_custom_dir_without_env_file_stays_custom() {
        // Regression: a fresh NYAMS_INSTALL_DIR with no .env used to
        // load defaults (install_directory = ~/.config/nyams) and
        // then switch install_dir/env_path to the default, discarding
        // the env var entirely.
        let root = tmp("fresh-custom");
        let custom = root.join("custom");
        let app = App::load_from(
            Some(custom.clone().into_os_string()),
            Some(root.clone().into_os_string()),
        )
        .unwrap();
        assert_eq!(app.install_dir, custom);
        assert_eq!(app.env_path, custom.join(".env"));
        assert_eq!(app.cfg.install_directory, custom);
        assert!(
            !app.cfg
                .warnings
                .iter()
                .any(|w| w.contains("INSTALL_DIRECTORY")),
            "no .env said anything; no warning: {:?}",
            app.cfg.warnings
        );
    }

    #[test]
    fn load_default_dir_ignores_install_directory_redirect() {
        // No NYAMS_INSTALL_DIR: ~/.config/nyams is the install, even
        // if its .env points INSTALL_DIRECTORY elsewhere. The way to
        // use the other directory is NYAMS_INSTALL_DIR, named in the
        // warning.
        let root = tmp("default-redirect");
        let install = root.join(".config/nyams");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::write(
            install.join(".env"),
            "INSTALL_DIRECTORY=/mnt/elsewhere\n",
        )
        .unwrap();
        let app = App::load_from(None, Some(root.clone().into_os_string())).unwrap();
        assert_eq!(app.install_dir, install);
        assert_eq!(app.env_path, install.join(".env"));
        assert_eq!(app.cfg.install_directory, install);
        assert!(
            app.cfg
                .warnings
                .iter()
                .any(|w| w.contains("NYAMS_INSTALL_DIR=/mnt/elsewhere")),
            "warnings: {:?}",
            app.cfg.warnings
        );
    }

    #[test]
    fn load_fallback_resolves_exactly_like_load() {
        let root = tmp("fallback");
        let custom = root.join("custom");
        // Custom dir honoured (doctor diagnoses the corrupt .env that
        // load actually failed on, not the default install).
        let app = App::load_fallback_from(
            Some(custom.clone().into_os_string()),
            Some(root.clone().into_os_string()),
        )
        .unwrap();
        assert_eq!(app.install_dir, custom);
        assert_eq!(app.env_path, custom.join(".env"));
        assert_eq!(app.cfg.install_directory, custom);
        // Empty env var falls back to HOME, not to the CWD.
        let app = App::load_fallback_from(
            Some(OsString::new()),
            Some(root.clone().into_os_string()),
        )
        .unwrap();
        assert_eq!(app.install_dir, root.join(".config/nyams"));
        assert_eq!(app.env_path, root.join(".config/nyams/.env"));
        // Nothing names an install: error, not a guessed directory.
        assert!(App::load_fallback_from(None, None).is_err());
        assert!(App::load_fallback_from(
            Some(OsString::new()),
            Some(OsString::new())
        )
        .is_err());
    }
}
