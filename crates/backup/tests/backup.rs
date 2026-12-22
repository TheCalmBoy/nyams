use nyams_backup::*;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nyams-bk-{}-{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn seed(root: &Path) -> (PathBuf, PathBuf) {
    let install = root.join("install");
    let dest = root.join("backups");
    fs::create_dir_all(install.join("config/sonarr")).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::write(install.join(".env"), "NYAMS_ADMIN_PASSWORD=hunter2\n").unwrap();
    fs::write(install.join("podman-compose.yml"), "services:\n  sonarr: {}\n").unwrap();
    fs::write(install.join("config/sonarr/config.xml"), "<Config/>".repeat(500)).unwrap();
    (install, dest)
}
fn opts(install: &Path, dest: &Path) -> BackupOptions {
    BackupOptions { install_dir: install.into(), dest_dir: dest.into(),
        media_dir: "/media".into(), includes_media: false,
        running_services: vec!["sonarr".into()], nyams_version: "0.2.0".into(),
        epoch: 1_700_000_000, exclude: vec!["backups".into()] }
}

#[test]
fn roundtrip_verify_extract() {
    let root = tmp("rt"); let (install, dest) = seed(&root);
    let created = create_backup(&opts(&install, &dest)).unwrap();
    assert_eq!(fs::metadata(&created.archive).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(sidecar_status(&created.archive).unwrap(), Some(true));
    let m = verify_backup(&created.archive).unwrap();
    assert_eq!(m.files.len(), 3);
    assert_eq!(m.running_services, vec!["sonarr"]);
    let staging = root.join("staging"); fs::create_dir_all(&staging).unwrap();
    verify_or_extract(&created.archive, Some(&staging)).unwrap();
    assert_eq!(fs::read_to_string(staging.join(".env")).unwrap(), "NYAMS_ADMIN_PASSWORD=hunter2\n");
    assert_eq!(fs::metadata(staging.join(".env")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read(staging.join("config/sonarr/config.xml")).unwrap(),
               fs::read(install.join("config/sonarr/config.xml")).unwrap());
}

#[test]
fn deterministic_bytes() {
    let root = tmp("det"); let (install, dest) = seed(&root);
    let a = create_backup(&opts(&install, &dest)).unwrap();
    let bytes_a = fs::read(&a.archive).unwrap();
    fs::remove_file(&a.archive).unwrap(); fs::remove_file(&a.sidecar).unwrap();
    let b = create_backup(&opts(&install, &dest)).unwrap();
    assert_eq!(bytes_a, fs::read(&b.archive).unwrap());
}

#[test]
fn corrupt_and_truncated_rejected() {
    let root = tmp("corrupt"); let (install, dest) = seed(&root);
    let c = create_backup(&opts(&install, &dest)).unwrap();
    let mut bytes = fs::read(&c.archive).unwrap();
    let mid = bytes.len() / 2; bytes[mid] ^= 0xff;
    let bad = root.join("bad.tar.gz"); fs::write(&bad, &bytes).unwrap();
    assert!(verify_backup(&bad).is_err(), "flipped byte must fail");
    let trunc = root.join("trunc.tar.gz");
    fs::write(&trunc, &bytes[..bytes.len() - 20]).unwrap();
    assert!(verify_backup(&trunc).is_err(), "truncated must fail");
    let mut trail = fs::read(&c.archive).unwrap(); trail.extend_from_slice(b"garbage");
    let t = root.join("trail.tar.gz"); fs::write(&t, &trail).unwrap();
    assert!(verify_backup(&t).is_err(), "trailing garbage must fail");
}

#[test]
fn escaping_symlink_skipped_inside_followed() {
    let root = tmp("link"); let (install, dest) = seed(&root);
    fs::write(root.join("outside.txt"), "secret").unwrap();
    symlink(root.join("outside.txt"), install.join("escape.txt")).unwrap();
    symlink(install.join(".env"), install.join("env-link")).unwrap();
    let c = create_backup(&opts(&install, &dest)).unwrap();
    assert_eq!(c.skipped_symlinks, vec!["escape.txt"]);
    let m = verify_backup(&c.archive).unwrap();
    assert!(m.files.iter().any(|f| f.path == "env-link"));
    assert!(!m.files.iter().any(|f| f.path == "escape.txt"));
}

#[test]
fn unreadable_aborts_before_writing() {
    let root = tmp("unread"); let (install, dest) = seed(&root);
    let f = install.join("config/sonarr/locked.db");
    fs::write(&f, "x").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
    // root can still read; only assert when actually unreadable
    if fs::File::open(&f).is_err() {
        let r = create_backup(&opts(&install, &dest));
        assert!(r.is_err());
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    }
    fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn list_checks_sidecar() {
    let root = tmp("list"); let (install, dest) = seed(&root);
    create_backup(&opts(&install, &dest)).unwrap();
    let listed = list_backups(&dest, true).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].sidecar, Some(true));
}

#[test]
fn planted_sidecar_symlink_refused_target_untouched() {
    let root = tmp("sidecarlink"); let (install, dest) = seed(&root);
    let important = root.join("important.txt");
    fs::write(&important, "do not truncate").unwrap();
    // Predictable epoch-based sidecar name, pre-planted as a symlink.
    symlink(&important, dest.join("nyams-backup-1700000000.tar.gz.sha256")).unwrap();
    assert!(create_backup(&opts(&install, &dest)).is_err());
    assert_eq!(fs::read_to_string(&important).unwrap(), "do not truncate");
    // Nothing published: no archive next to the planted link.
    assert!(!dest.join("nyams-backup-1700000000.tar.gz").exists());
}

#[test]
fn planted_archive_symlink_and_same_epoch_rerun_refused() {
    let root = tmp("archlink"); let (install, dest) = seed(&root);
    let important = root.join("important.txt");
    fs::write(&important, "do not truncate").unwrap();
    symlink(&important, dest.join("nyams-backup-1700000000.tar.gz")).unwrap();
    assert!(create_backup(&opts(&install, &dest)).is_err());
    assert_eq!(fs::read_to_string(&important).unwrap(), "do not truncate");
    fs::remove_file(dest.join("nyams-backup-1700000000.tar.gz")).unwrap();
    // Same-second rerun must not silently overwrite the first backup.
    let first = create_backup(&opts(&install, &dest)).unwrap();
    let bytes = fs::read(&first.archive).unwrap();
    fs::write(install.join(".env"), "NYAMS_ADMIN_PASSWORD=changed\n").unwrap();
    assert!(create_backup(&opts(&install, &dest)).is_err());
    assert_eq!(fs::read(&first.archive).unwrap(), bytes);
    assert_eq!(sidecar_status(&first.archive).unwrap(), Some(true));
}
