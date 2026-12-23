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


/// Resolve `path` for overlap checks: canonical when it exists
/// (symlinks followed — a media symlink into `config/` is still
/// media inside `config/`), otherwise the nearest existing
/// ancestor canonicalized plus the remaining components, so a
/// not-yet-created media dir under a symlinked parent still
/// compares against the real deletion target.
fn resolved_for_overlap(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut ancestor = absolute.as_path();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = ancestor.canonicalize() {
            let mut out = canon;
            for part in rest.iter().rev() {
                if part == ".." {
                    out.pop();
                } else if part != "." {
                    out.push(part);
                }
            }
            return out;
        }
        match (ancestor.parent(), ancestor.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                ancestor = parent;
            }
            _ => return absolute,
        }
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Dashboard destroy promises media is never deleted. That promise
/// is false when the media tree overlaps a directory about to be
/// deleted (`install/config`, `install/data`, or one service's
/// slice of them) in either direction: media inside the deletion
/// target is deleted with it, and a deletion target inside the
/// media tree deletes part of the media tree. Refuse before
/// anything is touched; the CLI `--media` destroy (typed
/// confirmation) or moving the media directory are the ways out.
pub(crate) fn ensure_media_outside_deletion(
    app: &App,
    deletion_dirs: &[PathBuf],
) -> Result<(), String> {
    let media = resolved_for_overlap(&app.cfg.media_directory);
    for dir in deletion_dirs {
        if paths_overlap(&media, &resolved_for_overlap(dir)) {
            return Err(format!(
                "refusing dashboard destroy: the media directory {} overlaps {} \
                 which would be deleted, so media files would be deleted too. \
                 Move the media directory out of the install config/data tree, \
                 or use `nyams destroy --media` in a terminal if deleting the \
                 media is really intended. Nothing was deleted.",
                app.cfg.media_directory.display(),
                dir.display()
            ));
        }
    }
    Ok(())
}

/// Pre-flight for a directory dashboard destroy will delete:
/// missing is fine (nothing stored), a real directory is fine, a
/// symlink or non-directory is a refusal BEFORE containers are
/// touched — never a silent skip dressed up as "deleted".
pub(crate) fn ensure_deletable_dir(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat {label} {}: {e}", path.display())),
        Ok(md) if md.file_type().is_symlink() => Err(format!(
            "refusing to delete {label} {}: it is a symlink; remove the link or \
             its target manually first. Nothing was deleted.",
            path.display()
        )),
        Ok(md) if !md.is_dir() => Err(format!(
            "refusing to delete {label} {}: not a directory. Nothing was deleted.",
            path.display()
        )),
        Ok(_) => Ok(()),
    }
}

/// Delete one validated directory with the same rename-aside +
/// dev/ino re-verification as CLI destroy targets. `Ok(false)` =
/// it did not exist. Symlink/file targets are errors, never
/// followed and never reported as deleted.
pub(crate) fn delete_dir_validated(path: &Path, label: &'static str) -> Result<bool, String> {
    let Some(canon) = canonical_dir(path, label)? else {
        return Ok(false);
    };
    let md = fs::metadata(&canon)
        .map_err(|e| format!("cannot stat {}: {e}", canon.display()))?;
    let target = DestroyTarget {
        path: path.to_path_buf(),
        canonical: canon,
        dev: md.dev(),
        ino: md.ino(),
        label,
    };
    let trash = rename_aside(&target)?;
    fs::remove_dir_all(&trash).map_err(|e| {
        format!(
            "deleting {label} {} (moved to {}) failed: {e}; delete it manually",
            path.display(),
            trash.display()
        )
    })?;
    Ok(true)
}

/// Verified container teardown shared by CLI destroy and dashboard
/// destroy: `compose down --volumes`, then proof no managed
/// container of this install remains. A missing compose file is
/// NOT proof — containers outlive a deleted/renamed compose file,
/// and `destroy_containers` alone reclassifies that as success,
/// which is how dashboard destroy deleted bind-mounted config/data
/// under running containers. The label query (`list_containers`)
/// does not need the compose file, so remaining containers refuse
/// the destroy. Podman unreachable also refuses, except a missing
/// podman binary with no compose file (config-only install: no
/// podman, no containers it could be hiding behind a broken
/// runtime). Callers delete files only on `Ok`.
pub(crate) fn verified_destroy_containers(app: &App) -> Result<String, String> {
    let compose_existed = app.compose_path().is_file();
    let mut summary = crate::stack::destroy_containers(app)?;
    if teardown_missed_compose(compose_existed, &summary) {
        return Err(
            "container teardown reported no compose file, but one existed before \
             teardown, so project containers may still be running. Remove the \
             containers with podman, then re-run destroy."
                .to_string(),
        );
    }
    match app.podman.list_containers() {
        Ok(remaining) if !remaining.is_empty() => {
            let names: Vec<&str> = remaining.iter().map(|c| c.service_or_name()).collect();
            Err(format!(
                "container(s) still present after teardown: {}; they may still \
                 have the install config/data bind-mounted. Remove them with \
                 podman, then re-run destroy.",
                names.join(", ")
            ))
        }
        Ok(_) => Ok(summary),
        Err(e) if e.is_not_found() && !compose_existed => {
            if !summary.trim().is_empty() {
                summary.push('\n');
            }
            summary.push_str(
                "warning: no compose file and no podman binary found; could not \
                 verify that no containers remain",
            );
            Ok(summary)
        }
        Err(e) => Err(format!(
            "cannot verify containers are gone after teardown: {e}"
        )),
    }
}

/// Per-service destroy guard: after disabling, prove no managed
/// container for `service` remains before its config/data dirs are
/// deleted — removing a survivor by verified ID first (the
/// compose file no longer names a just-disabled service, so
/// `compose rm` cannot be the proof, and its discarded error was
/// how data was deleted under a running container). A missing
/// podman binary is the only tolerated unverifiable case, and it
/// is reported, not silent.
pub(crate) fn ensure_service_container_gone(
    app: &App,
    service: &str,
) -> Result<String, String> {
    let containers = match app.podman.managed_containers(service) {
        Ok(c) => c,
        Err(e) if e.is_not_found() => {
            return Ok(format!(
                "warning: no podman binary found; could not verify the {service} \
                 container is gone"
            ));
        }
        Err(e) => {
            return Err(format!(
                "cannot verify the {service} container is gone: {e}; \
                 its stored data was not deleted"
            ));
        }
    };
    let mut errors: Vec<String> = Vec::new();
    for container in &containers {
        let target = if container.id.is_empty() {
            container.name.as_str()
        } else {
            container.id.as_str()
        };
        if let Err(e) = app.podman.rm_force(target) {
            errors.push(format!("removing {service} container {}: {e}", container.name));
        }
    }
    match app.podman.managed_containers(service) {
        Ok(remaining) if remaining.is_empty() && errors.is_empty() => Ok(String::new()),
        Ok(remaining) => {
            let names: Vec<&str> =
                remaining.iter().map(|c| c.service_or_name()).collect();
            Err(format!(
                "{service} container(s) still present{}; its stored data was not \
                 deleted. Remove the container with podman, then retry destroy.{}",
                if names.is_empty() {
                    String::new()
                } else {
                    format!(": {}", names.join(", "))
                },
                if errors.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", errors.join("; "))
                }
            ))
        }
        Err(e) => Err(format!(
            "cannot verify the {service} container is gone: {e}; \
             its stored data was not deleted{}",
            if errors.is_empty() {
                String::new()
            } else {
                format!(" ({})", errors.join("; "))
            }
        )),
    }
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
    // `compose down` looks for it, and verified gone before any
    // file is renamed or deleted (see verified_destroy_containers:
    // a missing compose file with containers still running is a
    // refusal, not success).
    let summary = verified_destroy_containers(app).map_err(|e| {
        format!(
            "{e}\ndestroy aborted; nothing was deleted \
             (dashboard autostart stays disabled)"
        )
    })?;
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

    /// Fake podman: legacy-project ps (project=nyams) is always
    /// empty; other ps/rm behaviour is the caller's shell snippet.
    fn fake_podman(a: &mut App, dir: &Path, ps_body: &str, rm_body: &str) {
        let script = dir.join("podman");
        let body = format!(
            "#!/bin/sh\ncase \"$*\" in\n*'project=nyams '*) echo '[]' ;;\nps*) {ps_body} ;;\nrm*) {rm_body} ;;\nesac\n"
        );
        fs::write(&script, body).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        a.podman =
            nyams_podman::Podman::for_install(a.install_dir.clone()).with_binary(script);
    }

    fn managed_json(a: &App, service: &str) -> String {
        format!(
            r#"[{{"Id":"c1","Names":["/{service}"],"State":"running","Status":"Up","Labels":{{"io.podman.compose.project":"{}","io.podman.compose.service":"{service}","nyams.install-id":"{}"}}}}]"#,
            a.podman.project_name(),
            nyams_podman::install_id_for(&a.install_dir)
        )
    }

    #[test]
    fn dashboard_media_overlap_refused_both_directions() {
        // S1-2: "media files are never deleted" must hold when the
        // media tree lives under install/config or install/data.
        let root = tmp("media-overlap");
        let install = root.join("nyams");
        for d in ["config/sonarr", "data", "media"] {
            fs::create_dir_all(install.join(d)).unwrap();
        }
        let whole = vec![install.join("config"), install.join("data")];
        for media in [
            install.join("config"),
            install.join("config/media"),
            install.join("data/media"),
            install.clone(),
            root.clone(),
        ] {
            let a = app(install.clone(), media.clone());
            assert!(
                ensure_media_outside_deletion(&a, &whole).is_err(),
                "media {} must refuse whole-stack dashboard destroy",
                media.display()
            );
        }
        // Media elsewhere in the install, or outside it: kept, allowed.
        for media in [install.join("media"), root.join("elsewhere")] {
            let a = app(install.clone(), media);
            assert!(ensure_media_outside_deletion(&a, &whole).is_ok());
        }
        // Symlinked media into config/ is still media in config/.
        let link = root.join("media-link");
        std::os::unix::fs::symlink(install.join("config"), &link).unwrap();
        let a = app(install.clone(), link);
        assert!(ensure_media_outside_deletion(&a, &whole).is_err());
        // Per-service slice: media under config/sonarr refuses that
        // service's destroy; install/media does not.
        let slice = vec![install.join("config/sonarr"), install.join("data/sonarr")];
        let a = app(install.clone(), install.join("config/sonarr/media"));
        assert!(ensure_media_outside_deletion(&a, &slice).is_err());
        let a = app(install, root.join("media"));
        assert!(ensure_media_outside_deletion(&a, &slice).is_ok());
    }

    #[test]
    fn delete_dir_validated_never_follows_or_fakes() {
        let root = tmp("delete-validated");
        let real = root.join("config");
        fs::create_dir_all(real.join("sonarr")).unwrap();
        fs::write(real.join("sonarr/keep"), "x").unwrap();
        assert!(delete_dir_validated(&real, "stack data directory").unwrap());
        assert!(!real.exists());
        assert!(!delete_dir_validated(&real, "stack data directory").unwrap());
        // Symlink: refused, target untouched (never a silent skip).
        let target = root.join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep"), "x").unwrap();
        let link = root.join("data");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_deletable_dir(&link, "stack data directory").is_err());
        assert!(delete_dir_validated(&link, "stack data directory").is_err());
        assert!(target.join("keep").exists());
        // Plain file where a data dir is expected: refused.
        let file = root.join("afile");
        fs::write(&file, "x").unwrap();
        assert!(ensure_deletable_dir(&file, "stack data directory").is_err());
        assert!(file.exists());
    }

    #[test]
    fn verified_teardown_missing_compose_running_container_refuses() {
        // S1-2 repro: compose file deleted, container still running.
        // Missing compose must not read as "no containers to remove".
        let root = tmp("verified-teardown");
        let install = root.join("nyams");
        fs::create_dir_all(install.join("config/sonarr")).unwrap();
        fs::write(install.join(".env"), "x").unwrap();
        let mut a = app(install.clone(), root.join("media"));
        let json = managed_json(&a, "sonarr");
        fs::write(root.join("ps.json"), &json).unwrap();
        fake_podman(
            &mut a,
            &root,
            &format!("cat '{}'", root.join("ps.json").display()),
            "exit 0",
        );
        let err = verified_destroy_containers(&a).unwrap_err();
        assert!(err.contains("still present"), "{err}");
        assert!(install.join("config/sonarr").exists(), "nothing deleted");

        // No containers remain: teardown verifies clean.
        fs::write(root.join("ps.json"), "[]").unwrap();
        assert!(verified_destroy_containers(&a).is_ok());

        // Podman unreachable (not merely absent): unverifiable = refuse.
        fake_podman(&mut a, &root, "echo boom >&2; exit 125", "exit 125");
        assert!(verified_destroy_containers(&a).is_err());

        // No podman binary + no compose: config-only install, allowed
        // with the unverifiable case named in the summary.
        a.podman = nyams_podman::Podman::for_install(install)
            .with_binary("/nonexistent/podman-nyams-test");
        let summary = verified_destroy_containers(&a).unwrap();
        assert!(summary.contains("no podman binary"), "{summary}");
    }

    #[test]
    fn service_container_gone_is_proven_not_assumed() {
        // S1-2 per-service: a surviving container is removed by
        // verified ID and re-checked; removal failure or an
        // unverifiable runtime refuses the data deletion.
        let root = tmp("service-gone");
        let install = root.join("nyams");
        fs::create_dir_all(&install).unwrap();
        let mut a = app(install.clone(), root.join("media"));
        fs::write(root.join("ps.json"), managed_json(&a, "sonarr")).unwrap();
        let flag = root.join("removed");
        fake_podman(
            &mut a,
            &root,
            &format!(
                "if [ -f '{}' ]; then echo '[]'; else cat '{}'; fi",
                flag.display(),
                root.join("ps.json").display()
            ),
            &format!("touch '{}'", flag.display()),
        );
        assert_eq!(ensure_service_container_gone(&a, "sonarr").unwrap(), "");
        assert!(flag.exists(), "survivor removed by verified ID");

        // rm fails and the container is still there: refuse.
        let _ = fs::remove_file(&flag);
        fake_podman(
            &mut a,
            &root,
            &format!("cat '{}'", root.join("ps.json").display()),
            "echo cannot >&2; exit 1",
        );
        let err = ensure_service_container_gone(&a, "sonarr").unwrap_err();
        assert!(err.contains("still present"), "{err}");
        assert!(err.contains("not"), "{err}");

        // Runtime unreachable: cannot verify = refuse, never assume.
        fake_podman(&mut a, &root, "echo boom >&2; exit 125", "exit 125");
        let err = ensure_service_container_gone(&a, "sonarr").unwrap_err();
        assert!(err.contains("cannot verify"), "{err}");

        // No podman binary: tolerated only with a loud warning note.
        a.podman = nyams_podman::Podman::for_install(install)
            .with_binary("/nonexistent/podman-nyams-test");
        let note = ensure_service_container_gone(&a, "sonarr").unwrap();
        assert!(note.contains("no podman binary"), "{note}");
    }
}
