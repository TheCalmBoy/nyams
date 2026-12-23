//! `nyams destroy` guards: irreversible, so validate every target before
//! touching containers/dashboard/files. Install must look like nyams
//! (`.env`/`podman-compose.yml`/`.nyams-install`); media must not be
//! install/ancestor/`$HOME`/ancestor/system dir; symlinked targets refused.
//! Rename-then-delete with re-verification defeats symlink swap.
//! Order: validate → stop dashboard/autostart (no resurrection) → destroy
//! containers (compose still in place; renaming first made teardown a
//! swallowed no-op deleting data under running containers) → verify none
//! remain → rename aside → delete. Failure before rename deletes nothing.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::App;

/// Any one proves install ownership.
pub const MARKER_FILES: &[&str] = &[".env", "podman-compose.yml", ".nyams-install"];

const SYSTEM_DIRS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/run",
    "/sbin", "/srv", "/sys", "/usr", "/var",
];

#[derive(Debug, Clone)]
pub struct DestroyTarget {
    pub path: PathBuf,
    pub canonical: PathBuf,
    /// Dev+inode at plan time; rename check compares these (path changes).
    pub dev: u64,
    pub ino: u64,
    pub label: &'static str,
}

#[derive(Debug, Clone)]
pub struct DestroyPlan {
    pub targets: Vec<DestroyTarget>,
    /// Media inside install: computed regardless of `--media`, so prompt
    /// shows it and plain destroy can refuse silently taking it.
    pub media_inside_install: bool,
    pub media_requested: bool,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Refuse roots/system/$HOME/ancestors. Canonical input expected.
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

/// Real dir only; missing = `Ok(None)` (containers may still exist).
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

/// Validate all targets before prompting/touching anything: refusal is
/// never partial destruction.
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

    // Unconditional: missing/symlinked media must not block config-only
    // destroy, existing in-install media must show in plan/prompt.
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
            // Missing media: note in plan, don't fail destroy.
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
            // --media acknowledged; install target deletes media with it.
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

/// Rename aside + re-verify same real dir; mismatch undoes rename.
/// Never delete through swapped symlink.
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
        // Swap race: put back if name free, else remove link only.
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

/// Plain destroy must not silently delete in-install media; `--media`
/// is acknowledgement. In `execute`, not `validate`: dashboard reuses
/// validate as ownership guard for media-keeping operation.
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

/// Missing-compose-as-success only acceptable if none existed before;
/// else containers not removed, deleting strands them on deleted mounts.
fn teardown_missed_compose(compose_existed: bool, summary: &str) -> bool {
    compose_existed && summary.contains("No compose file")
}


/// Overlap resolution: canonical if exists (symlink into config/ is
/// still inside), else canonical nearest ancestor + tail.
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

/// Dashboard destroy promises media never deleted: refuse any overlap
/// either direction with deletion dirs. Ways out: CLI `--media`, move media.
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

/// Missing/real dir fine; symlink/non-dir refused before containers
/// touched — never silent skip as "deleted".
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

/// Rename-aside + dev/ino verified delete. `Ok(false)`=absent;
/// symlink/file is error, never followed/reported deleted.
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

/// `compose down --volumes` + proof no managed container remains.
/// Missing compose is NOT proof (containers outlive it; label query
/// needs no compose). Podman unreachable refuses, except missing binary
/// + no compose (config-only). Delete files only on `Ok`.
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

/// Prove service container gone before deleting its dirs, removing
/// survivor by verified ID (compose no longer names disabled service).
/// Missing podman binary only tolerated unverifiable case, reported.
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

/// Execute confirmed plan (order in module docs); failure before
/// rename leaves files untouched.
pub fn execute(app: &App, plan: &DestroyPlan) -> Result<String, String> {
    ensure_media_acknowledged(plan)?;
    let mut out = String::new();
    let note = crate::autostart::disable_for_destroy(app)?;
    if !note.trim().is_empty() {
        out.push_str(&note);
        out.push('\n');
    }

    // Containers first, verified gone before rename/delete.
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

    // Rename all aside, then delete: unreachable by original names,
    // dev/ino check defeats swaps, containers gone so no recreation.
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
        // media==install: plain refuses; --media folds into one target.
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
        let media = install.join("media");
        fs::create_dir_all(&media).unwrap();
        let a = app(install, media);
        let plan = validate(&a, true).unwrap();
        assert_eq!(plan.targets.len(), 1);
        assert!(plan.media_inside_install);
        // Plan flags it; execute guard refuses untouched.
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

        // Swapped symlink at original path must not be followed.
        let a = app(real.clone(), root.join("media"));
        let plan = validate(&a, false).unwrap();
        let trash = rename_aside(&plan.targets[0]).unwrap();
        assert!(trash.join(".env").exists());
        assert!(!real.exists());
        fs::remove_dir_all(&trash).unwrap();
    }

    /// Fake podman; legacy ps empty, rest caller's snippet.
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
        // Media-never-deleted holds under config/data too.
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
        for media in [install.join("media"), root.join("elsewhere")] {
            let a = app(install.clone(), media);
            assert!(ensure_media_outside_deletion(&a, &whole).is_ok());
        }
        let link = root.join("media-link");
        std::os::unix::fs::symlink(install.join("config"), &link).unwrap();
        let a = app(install.clone(), link);
        assert!(ensure_media_outside_deletion(&a, &whole).is_err());
        // Media under config/sonarr refuses that service only.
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
        let target = root.join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep"), "x").unwrap();
        let link = root.join("data");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_deletable_dir(&link, "stack data directory").is_err());
        assert!(delete_dir_validated(&link, "stack data directory").is_err());
        assert!(target.join("keep").exists());
        let file = root.join("afile");
        fs::write(&file, "x").unwrap();
        assert!(ensure_deletable_dir(&file, "stack data directory").is_err());
        assert!(file.exists());
    }

    #[test]
    fn verified_teardown_missing_compose_running_container_refuses() {
        // Compose deleted, container running: not "nothing to remove".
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

        fs::write(root.join("ps.json"), "[]").unwrap();
        assert!(verified_destroy_containers(&a).is_ok());

        fake_podman(&mut a, &root, "echo boom >&2; exit 125", "exit 125");
        assert!(verified_destroy_containers(&a).is_err());

        // No podman+no compose: allowed, unverifiable named.
        a.podman = nyams_podman::Podman::for_install(install)
            .with_binary("/nonexistent/podman-nyams-test");
        let summary = verified_destroy_containers(&a).unwrap();
        assert!(summary.contains("no podman binary"), "{summary}");
    }

    #[test]
    fn service_container_gone_is_proven_not_assumed() {
        // Survivor removed by verified ID; failure/unverifiable refuses.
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

        fake_podman(&mut a, &root, "echo boom >&2; exit 125", "exit 125");
        let err = ensure_service_container_gone(&a, "sonarr").unwrap_err();
        assert!(err.contains("cannot verify"), "{err}");

        a.podman = nyams_podman::Podman::for_install(install)
            .with_binary("/nonexistent/podman-nyams-test");
        let note = ensure_service_container_gone(&a, "sonarr").unwrap();
        assert!(note.contains("no podman binary"), "{note}");
    }
}
