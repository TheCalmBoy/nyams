//! `nyams destroy` file-deletion guards.
//!
//! Destroy is the one irreversible operation, so every target is
//! validated *before* containers, dashboard or files are touched:
//!
//! - the install dir must look like a nyams install (`.env`,
//!   `podman-compose.yml`, or the `.nyams-install` marker) — pointing
//!   `NYAMS_INSTALL_DIR` at `~/Documents` must not delete it;
//! - media must not be the install dir, an ancestor of it, `$HOME`,
//!   an ancestor of `$HOME`, or a system directory;
//! - symlinked targets are refused outright;
//! - deletion is rename-then-delete: the validated canonical dir is
//!   renamed to a sibling trash name, re-verified (not a symlink,
//!   same canonical path), and only then removed. A symlink swapped
//!   in after validation moves the link, not its target, and the
//!   re-verification refuses to delete through it.
//!
//! Ordering in `execute`: validate → stop dashboard/disable autostart
//! (so it cannot resurrect the install) → destroy containers (the
//! compose file must still be in place for `compose down` to find
//! the project — renaming first made teardown a swallowed
//! ComposeMissing no-op and deleted data under running containers)
//! → verify no project containers remain → rename targets aside →
//! delete renamed trees. If container destroy or verification
//! fails, nothing has been renamed or deleted yet.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::App;

/// Marker file written into fresh install dirs (see app::ensure_install_dir
/// callers / stack regeneration); any one of these proves ownership.
pub const MARKER_FILES: &[&str] = &[".env", "podman-compose.yml", ".nyams-install"];

const SYSTEM_DIRS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/run",
    "/sbin", "/srv", "/sys", "/usr", "/var",
];

#[derive(Debug, Clone)]
pub struct DestroyTarget {
    /// Path as configured (what the user sees).
    pub path: PathBuf,
    /// Canonical path validated at plan time.
    pub canonical: PathBuf,
    /// Device+inode validated at plan time; the rename-aside check
    /// compares these (the canonical path itself changes on rename).
    pub dev: u64,
    pub ino: u64,
    pub label: &'static str,
}

#[derive(Debug, Clone)]
pub struct DestroyPlan {
    pub targets: Vec<DestroyTarget>,
    /// Media lives inside the install dir: deleting the install
    /// deletes it too; no separate target. Computed whether or not
    /// `--media` was passed, so the prompt always shows it and
    /// `execute` can refuse a plain destroy that would silently
    /// take the media with it.
    pub media_inside_install: bool,
    /// The caller explicitly asked to delete media too (`--media`).
    pub media_requested: bool,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Refuse roots, system dirs, $HOME and its ancestors. `what` names
/// the target in the error. Canonical input expected.
fn refuse_dangerous(canon: &Path, what: &str) -> Result<(), String> {
    if canon.parent().is_none() {
        return Err(format!("refusing to delete {what} {}: filesystem root", canon.display()));
    }
    if SYSTEM_DIRS.iter().any(|d| Path::new(d) == canon) {
        return Err(format!(
            "refusing to delete {what} {}: system directory",
            canon.display()
        ));
    }
    if let Some(home) = home_dir() {
        if let Ok(home_canon) = home.canonicalize() {
            if canon == home_canon {
                return Err(format!(
                    "refusing to delete {what} {}: that is your home directory",
                    canon.display()
                ));
            }
            if home_canon.starts_with(canon) {
                return Err(format!(
                    "refusing to delete {what} {}: ancestor of your home directory",
                    canon.display()
                ));
            }
        }
    }
    Ok(())
}

/// Canonicalize a target that must exist as a real directory (not a
/// symlink, not a file). Missing install dir is `Ok(None)`: nothing
/// to delete, containers may still exist.
fn canonical_dir(path: &Path, what: &str) -> Result<Option<PathBuf>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot stat {what} {}: {e}", path.display())),
        Ok(md) if md.file_type().is_symlink() => Err(format!(
            "refusing to delete {what} {}: it is a symlink; remove the link or point \
             nyams at the real directory first",
            path.display()
        )),
        Ok(md) if !md.is_dir() => Err(format!(
            "refusing to delete {what} {}: not a directory",
            path.display()
        )),
        Ok(_) => path
            .canonicalize()
            .map(Some)
            .map_err(|e| format!("cannot resolve {what} {}: {e}", path.display())),
    }
}

/// Validate every destroy target. Pure filesystem reads; call before
/// prompting and before touching containers/dashboard/files, so a
/// refusal is never partial destruction.
pub fn validate(app: &App, media: bool) -> Result<DestroyPlan, String> {
    let mut targets = Vec::new();
    let install_canon = canonical_dir(&app.install_dir, "install directory")?;
    if let Some(canon) = &install_canon {
        refuse_dangerous(canon, "install directory")?;
        let marked = MARKER_FILES.iter().any(|m| {
            fs::symlink_metadata(app.install_dir.join(m))
                .map(|md| md.is_file())
                .unwrap_or(false)
        });
        if !marked {
            return Err(format!(
                "refusing to delete {}: no {} found there, so it does not look like a \
                 nyams install directory. If it really is one, create an empty \
                 .nyams-install file in it and re-run; nothing was deleted",
                app.install_dir.display(),
                MARKER_FILES.join(" / ")
            ));
        }
        let md = fs::metadata(canon).map_err(|e| format!("cannot stat {}: {e}", canon.display()))?;
        targets.push(DestroyTarget {
            path: app.install_dir.clone(),
            canonical: canon.clone(),
            dev: md.dev(),
            ino: md.ino(),
            label: "config/data",
        });
    }

    // Media-inside-install is computed unconditionally (best effort
    // when --media was not passed: a missing/symlinked media dir must
    // not block a config-only destroy, but an existing media tree
    // inside the install must always show up in the plan/prompt).
    let mut media_inside_install = false;
    if let Some(install) = &install_canon {
        if let Ok(Some(media_canon)) = canonical_dir(&app.cfg.media_directory, "media directory")
        {
            media_inside_install = media_canon.starts_with(install);
        }
    }
    if media {
        let media_dir = &app.cfg.media_directory;
        let Some(media_canon) = canonical_dir(media_dir, "media directory")? else {
            // Missing media dir: nothing to delete, say so in the plan
            // output rather than failing the whole destroy.
            return Ok(DestroyPlan {
                targets,
                media_inside_install,
                media_requested: media,
            });
        };
        refuse_dangerous(&media_canon, "media directory")?;
        if let Some(install) = &install_canon {
            if media_canon != *install && install.starts_with(&media_canon) {
                return Err(format!(
                    "refusing to delete media directory {}: the install directory {} is \
                     inside it; move the install out or delete the media manually",
                    media_dir.display(),
                    app.install_dir.display()
                ));
            }
            // media == install or media inside install: --media was
            // the explicit acknowledgement; deleting the install
            // target deletes the media with it, no separate target.
            media_inside_install = media_canon.starts_with(install);
        }
        if !media_inside_install {
            let md = fs::metadata(&media_canon)
                .map_err(|e| format!("cannot stat {}: {e}", media_canon.display()))?;
            targets.push(DestroyTarget {
                path: media_dir.clone(),
                canonical: media_canon,
                dev: md.dev(),
                ino: md.ino(),
                label: "media",
            });
        }
    }
    Ok(DestroyPlan {
        targets,
        media_inside_install,
        media_requested: media,
    })
}

/// Sibling trash path for the rename-then-delete step.
fn trash_path(path: &Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} has no name", path.display()))?
        .to_string_lossy();
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{name}.nyams-destroying-{}-{attempt}",
            std::process::id()
        ));
        if fs::symlink_metadata(&candidate).is_err() {
            return Ok(candidate);
        }
    }
    Err(format!("cannot find a free trash name next to {}", path.display()))
}

/// Rename a validated target aside and re-verify it is still the same
/// real directory. On any mismatch the rename is undone (or the link
/// itself removed) and an error returned — never delete through a
/// swapped symlink.
fn rename_aside(target: &DestroyTarget) -> Result<PathBuf, String> {
    let trash = trash_path(&target.path)?;
    fs::rename(&target.path, &trash).map_err(|e| {
        format!(
            "cannot move {} aside for deletion: {e}; nothing was deleted",
            target.path.display()
        )
    })?;
    let verified = fs::symlink_metadata(&trash)
        .map(|md| {
            md.is_dir()
                && !md.file_type().is_symlink()
                && md.dev() == target.dev
                && md.ino() == target.ino
        })
        .unwrap_or(false);
    if !verified {
        // Whatever we moved is not the validated directory (symlink
        // swap race). Put it back if the original name is free;
        // otherwise remove only the link itself, never its target.
        if fs::symlink_metadata(&target.path).is_err() {
            let _ = fs::rename(&trash, &target.path);
        } else if fs::symlink_metadata(&trash)
            .map(|md| md.file_type().is_symlink())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&trash);
        }
        return Err(format!(
            "{} changed during destroy (symlink swap?); refusing to delete, nothing was deleted",
            target.path.display()
        ));
    }
    Ok(trash)
}

/// Plain `destroy` must never silently delete media that happens to
/// live inside the install tree: `--media` (with its typed
/// confirmation) is the explicit acknowledgement. Checked in
/// `execute`, not `validate`, because the dashboard reuses
/// `validate` purely as an ownership guard for an operation that
/// keeps media.
fn ensure_media_acknowledged(plan: &DestroyPlan) -> Result<(), String> {
    if plan.media_inside_install && !plan.media_requested {
        return Err(
            "refusing plain destroy: the media directory is inside the install \
             directory, so deleting the install would delete the media too. \
             Re-run with --media to delete both, or move the media out first. \
             Nothing was deleted."
                .to_string(),
        );
    }
    Ok(())
}

/// `stack::destroy_containers` reclassifies a missing compose file
/// as success. That is only acceptable when no compose file existed
/// before teardown; if one existed and teardown still claims it was
/// missing, the project containers were NOT removed and deleting
/// files would strand them on deleted mounts.
fn teardown_missed_compose(compose_existed: bool, summary: &str) -> bool {
    compose_existed && summary.contains("No compose file")
}

/// Execute a validated plan. The caller has already confirmed with
/// the user. Order: media guard → dashboard/autostart teardown →
/// container destroy (compose file still in place) → verify no
/// project containers remain → rename aside → delete. Any failure
/// before the rename step leaves every file untouched.
pub fn execute(app: &App, plan: &DestroyPlan) -> Result<String, String> {
    ensure_media_acknowledged(plan)?;
    let mut out = String::new();
    let note = crate::autostart::disable_for_destroy(app)?;
    if !note.trim().is_empty() {
        out.push_str(&note);
        out.push('\n');
    }

    // Containers FIRST, while podman-compose.yml is still where
    // `compose down` looks for it. (Renaming the install aside
    // first — the old order — made down() fail ComposeMissing,
    // which was swallowed as success: containers/volumes survived
    // and their bind-mounted data was deleted underneath them.)
    let compose_existed = app.compose_path().is_file();
    let summary = crate::stack::destroy_containers(app).map_err(|e| {
        format!(
            "{e}\ndestroy aborted; nothing was deleted \
             (dashboard autostart stays disabled)"
        )
    })?;
    if teardown_missed_compose(compose_existed, &summary) {
        return Err(
            "container teardown reported no compose file, but one existed before \
             teardown, so project containers may still be running; destroy aborted, \
             nothing was deleted (dashboard autostart stays disabled). \
             Remove the containers with podman, then re-run destroy."
                .to_string(),
        );
    }
    // Verify, don't trust: no managed container of this install may
    // survive into the file-deletion step. Podman unreachable is
    // only tolerable when there was no compose file either (a
    // config-only install on a machine without podman); with a
    // compose file, teardown claimed success and must be checkable.
    match app.podman.list_containers() {
        Ok(remaining) if !remaining.is_empty() => {
            let names: Vec<&str> = remaining.iter().map(|c| c.service_or_name()).collect();
            return Err(format!(
                "container(s) still present after teardown: {}; destroy aborted, \
                 nothing was deleted (dashboard autostart stays disabled). \
                 Remove them with podman, then re-run destroy.",
                names.join(", ")
            ));
        }
        Ok(_) => {}
        Err(e) if compose_existed => {
            return Err(format!(
                "cannot verify containers are gone after teardown: {e}; destroy \
                 aborted, nothing was deleted (dashboard autostart stays disabled)"
            ));
        }
        Err(_) => {
            out.push_str(
                "warning: no compose file and podman unreachable; could not verify \
                 that no containers remain\n",
            );
        }
    }
    if !summary.trim().is_empty() {
        out.push_str(summary.trim());
        out.push('\n');
    }

    // Rename everything aside, then delete: the validated trees are
    // unreachable by their original names during deletion, and the
    // dev/ino re-verification in rename_aside defeats symlink swaps.
    // Containers are already gone, so nothing can recreate/write
    // into the trees mid-destroy.
    let mut renamed: Vec<(&DestroyTarget, PathBuf)> = Vec::new();
    for target in &plan.targets {
        match rename_aside(target) {
            Ok(trash) => renamed.push((target, trash)),
            Err(e) => {
                for (done, trash) in renamed.iter().rev() {
                    let _ = fs::rename(trash, &done.path);
                }
                return Err(format!(
                    "{e} (containers and volumes were already removed; \
                     install/media files remain)"
                ));
            }
        }
    }

    for (target, trash) in &renamed {
        fs::remove_dir_all(trash).map_err(|e| {
            format!(
                "containers destroyed, but deleting {} (moved to {}) failed: {e}; \
                 delete it manually",
                target.path.display(),
                trash.display()
            )
        })?;
        out.push_str(&format!("deleted {} ({})\n", target.path.display(), target.label));
    }
    if plan.media_inside_install {
        out.push_str("media was inside the install directory and was deleted with it\n");
    }
    if renamed.is_empty() {
        out.push_str("no install/media directories existed to delete\n");
    }
    out.push_str("dashboard autostart disabled");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyams_config::{Config, DefaultsCtx};

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nyams-destroy-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn app(install: PathBuf, media: PathBuf) -> App {
        let mut cfg = Config::defaults(&DefaultsCtx::detect());
        cfg.media_directory = media;
        cfg.install_directory = install.clone();
        App {
            env_path: install.join(".env"),
            podman: nyams_podman::Podman::for_install(install.clone()),
            cfg,
            install_dir: install,
        }
    }

    #[test]
    fn unmarked_install_dir_refused() {
        let root = tmp("unmarked");
        let docs = root.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("taxes.txt"), "important").unwrap();
        let a = app(docs.clone(), root.join("media"));
        let err = validate(&a, false).unwrap_err();
        assert!(err.contains("does not look like a nyams install"), "{err}");
        assert!(docs.join("taxes.txt").exists());
    }

    #[test]
    fn marked_install_and_media_validated() {
        let root = tmp("marked");
        let install = root.join("nyams");
        let media = root.join("media");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&media).unwrap();
        fs::write(install.join(".env"), "PUID=1000\n").unwrap();
        let a = app(install, media);
        let plan = validate(&a, true).unwrap();
        assert_eq!(plan.targets.len(), 2);
        assert!(!plan.media_inside_install);
    }

    #[test]
    fn media_equal_install_and_system_refused() {
        let root = tmp("mediaeq");
        let install = root.join("nyams");
        fs::create_dir_all(&install).unwrap();
        fs::write(install.join("podman-compose.yml"), "services: {}\n").unwrap();
        // media == install: plain destroy must refuse (media would
        // go with it unacknowledged); --media is the explicit
        // acknowledgement and folds into the single install target.
        let a = app(install.clone(), install);
        let plan = validate(&a, false).unwrap();
        assert!(plan.media_inside_install, "computed even without --media");
        assert!(ensure_media_acknowledged(&plan)
            .unwrap_err()
            .contains("--media"));
        let plan = validate(&a, true).unwrap();
        assert!(plan.media_inside_install);
        assert_eq!(plan.targets.len(), 1);
        assert!(ensure_media_acknowledged(&plan).is_ok());
        let a = app(root.join("nyams"), PathBuf::from("/etc"));
        assert!(validate(&a, true).unwrap_err().contains("system directory"));
        let a = app(root.join("nyams"), PathBuf::from("/"));
        assert!(validate(&a, true).is_err());
    }

    #[test]
    fn media_ancestor_of_install_refused_inside_install_folded() {
        let root = tmp("mediaanc");
        let install = root.join("media").join("nyams");
        fs::create_dir_all(&install).unwrap();
        fs::write(install.join(".nyams-install"), "").unwrap();
        let a = app(install.clone(), root.join("media"));
        assert!(validate(&a, true).unwrap_err().contains("inside it"));
        // Media inside install: one target, deleted together.
        let media = install.join("media");
        fs::create_dir_all(&media).unwrap();
        let a = app(install, media);
        let plan = validate(&a, true).unwrap();
        assert_eq!(plan.targets.len(), 1);
        assert!(plan.media_inside_install);
        // Plain destroy: plan still flags it (prompt shows it) and
        // execute's guard refuses before anything is touched.
        let plan = validate(&a, false).unwrap();
        assert!(plan.media_inside_install);
        assert!(!plan.media_requested);
        assert!(ensure_media_acknowledged(&plan).is_err());
    }

    #[test]
    fn teardown_missing_compose_only_ok_when_none_existed() {
        let missing = "No compose file; no project containers to remove.";
        assert!(teardown_missed_compose(true, missing));
        assert!(!teardown_missed_compose(false, missing));
        assert!(!teardown_missed_compose(
            true,
            "Containers and volumes removed successfully."
        ));
    }

    #[test]
    fn symlinked_install_refused_and_rename_aside_verifies() {
        let root = tmp("symlink");
        let real = root.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join(".env"), "x").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let a = app(link, root.join("media"));
        assert!(validate(&a, false).unwrap_err().contains("symlink"));
        assert!(real.join(".env").exists(), "target untouched");

        // rename_aside on a validated dir, then a swapped symlink at
        // the original path must not be followed by a second rename.
        let a = app(real.clone(), root.join("media"));
        let plan = validate(&a, false).unwrap();
        let trash = rename_aside(&plan.targets[0]).unwrap();
        assert!(trash.join(".env").exists());
        assert!(!real.exists());
        fs::remove_dir_all(&trash).unwrap();
    }
}
