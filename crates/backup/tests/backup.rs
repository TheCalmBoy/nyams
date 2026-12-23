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
        epoch: 1_700_000_000, exclude: vec!["backups".into()], config_only: false, media_root: None }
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
fn unreadable_skipped_and_reported() {
    let root = tmp("unread"); let (install, dest) = seed(&root);
    let f = install.join("config/sonarr/locked.db");
    fs::write(&f, "x").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
    // root can still read; only assert when actually unreadable
    if fs::File::open(&f).is_err() {
        let c = create_backup(&opts(&install, &dest)).unwrap();
        assert!(c.skipped_symlinks.iter().any(|s| s.contains("unreadable")), "{:?}", c.skipped_symlinks);
        verify_backup(&c.archive).unwrap();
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

#[test]
fn preflight_sparse_over_8gib_no_panic() {
    // Sparse >8GiB: preflight sizes it without reading it.
    let root = tmp("sparse");
    let (install, dest) = seed(&root);
    let big = install.join("big.mkv");
    let f = fs::File::create(&big).unwrap();
    f.set_len(9 * 1024 * 1024 * 1024 + 7).unwrap();
    drop(f);
    let pre = preflight_backup(&opts(&install, &dest)).unwrap();
    assert!(pre.total_bytes > 9 * 1024 * 1024 * 1024, "{}", pre.total_bytes);
    assert_eq!(pre.file_count, 4);
}

#[test]
fn external_media_tree_included_under_media_prefix() {
    let root = tmp("extmedia");
    let (install, dest) = seed(&root);
    let media = root.join("media");
    fs::create_dir_all(media.join("movies")).unwrap();
    fs::write(media.join("movies/film.mkv"), "film-bytes").unwrap();
    // Install-local media/ is a different tree and must not collide.
    fs::create_dir_all(install.join("media")).unwrap();
    fs::write(install.join("media/stale.txt"), "stale").unwrap();
    let mut o = opts(&install, &dest);
    o.includes_media = true;
    o.media_dir = media.to_string_lossy().into_owned();
    o.media_root = Some(media.clone());
    o.exclude.push("media".into());
    let created = create_backup(&o).unwrap();
    let m = verify_backup(&created.archive).unwrap();
    assert!(m.includes_media);
    assert!(m.files.iter().any(|f| f.path == "media/movies/film.mkv"));
    assert!(!m.files.iter().any(|f| f.path == "media/stale.txt"));
    let staging = root.join("staging");
    fs::create_dir_all(&staging).unwrap();
    verify_or_extract(&created.archive, Some(&staging)).unwrap();
    assert_eq!(
        fs::read_to_string(staging.join("media/movies/film.mkv")).unwrap(),
        "film-bytes"
    );
}

fn write_zip(path: &Path, members: &[(&str, &[u8], bool)]) {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & (0u32).wrapping_sub(crc & 1));
            }
        }
        crc ^ 0xffff_ffff
    }
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data, deflate) in members {
        let compressed: Vec<u8> = if *deflate {
            use std::io::Write;
            let mut enc = flate2::write::DeflateEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            );
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        } else {
            data.to_vec()
        };
        let method: u16 = if *deflate { 8 } else { 0 };
        let crc = crc32(data);
        let offset = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&compressed);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        central.extend_from_slice(&((0o100644u32) << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    fs::write(path, out).unwrap();
}

#[test]
fn legacy_zip_verify_and_extract() {
    let root = tmp("legacyzip");
    let zip = root.join("nyams_backup_full_20260101.zip");
    write_zip(
        &zip,
        &[
            (".env", b"PUID=1000\nNYAMS_ADMIN_PASSWORD=legacy-secret\n", false),
            ("podman-compose.yml", b"services:\n  sonarr: {}\n", true),
            ("media/movies/film.mkv", b"film-bytes", true),
        ],
    );
    let m = verify_backup(&zip).unwrap();
    assert_eq!(m.format, 1);
    assert!(m.includes_media);
    assert_eq!(m.files.len(), 3);
    let staging = root.join("staging");
    fs::create_dir_all(&staging).unwrap();
    verify_or_extract(&zip, Some(&staging)).unwrap();
    assert_eq!(
        fs::read_to_string(staging.join("media/movies/film.mkv")).unwrap(),
        "film-bytes"
    );
    assert_eq!(
        fs::metadata(staging.join(".env")).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut bytes = fs::read(&zip).unwrap();
    let pos = bytes.windows(4).position(|w| w == b"PUID").unwrap();
    bytes[pos] ^= 0xff;
    let bad = root.join("bad.zip");
    fs::write(&bad, &bytes).unwrap();
    assert!(verify_backup(&bad).is_err());
    let evil = root.join("evil.zip");
    write_zip(&evil, &[(".env", b"x", false), ("../escape", b"x", false)]);
    assert!(verify_backup(&evil).is_err());
}

#[test]
fn backslash_filename_roundtrips_as_one_file() {
    // `a\b` is a single Unix filename; it used to be rewritten to
    // `a/b` in the archive, corrupting the restore layout.
    let root = tmp("backslash"); let (install, dest) = seed(&root);
    fs::write(install.join("a\\b.txt"), "backslash").unwrap();
    fs::create_dir_all(install.join("a")).unwrap();
    fs::write(install.join("a/b.txt"), "real path").unwrap();
    let created = create_backup(&opts(&install, &dest)).unwrap();
    let staging = root.join("staging"); fs::create_dir_all(&staging).unwrap();
    verify_or_extract(&created.archive, Some(&staging)).unwrap();
    assert_eq!(fs::read_to_string(staging.join("a\\b.txt")).unwrap(), "backslash");
    assert_eq!(fs::read_to_string(staging.join("a/b.txt")).unwrap(), "real path");
}

#[test]
fn sidecar_ignores_planted_wrong_candidate_and_preflight_catches_collision() {
    let root = tmp("sidecar"); let (install, dest) = seed(&root);
    let created = create_backup(&opts(&install, &dest)).unwrap();
    // Plant at the old buggy candidate name `x.tar.tar.gz.sha256`:
    // it must not shadow the real sidecar.
    let planted = dest.join("nyams-backup-1700000000.tar.tar.gz.sha256");
    fs::write(&planted, format!("{}  nyams-backup-1700000000.tar.gz\n", "0".repeat(64))).unwrap();
    assert_eq!(sidecar_status(&created.archive).unwrap(), Some(true));
    // Preflight (before containers stop) must surface the
    // same-epoch collision create would hit.
    let e = preflight_backup(&opts(&install, &dest)).unwrap_err();
    assert!(e.to_string().contains("already exists"), "{e}");
    fs::create_dir_all(dest.join("fake.tar.gz")).unwrap();
    let listed = list_backups(&dest, false).unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
}

#[test]
fn long_path_roundtrips_via_pax_and_media_flag_lie_rejected() {
    let root = tmp("preflight"); let (install, dest) = seed(&root);
    // One component >100 bytes with no usable ustar split: pax header
    // carries it instead of aborting the whole backup. Regression:
    // user's real tree had a sidecar-archive restore-conflict thumb
    // path that killed every backup at preflight.
    let long_name = "x".repeat(120);
    fs::write(install.join(&long_name), "data").unwrap();
    let nested = install.join("config/jellyfin/sidecar-archive/20261201-195013/Anime/Neon genesis");
    fs::create_dir_all(&nested).unwrap();
    let thumb = "Neon.Genesis.Evangelion.S01E02.10bit.x265.1080p.BluRay.SoftSub.DigiMoviez-thumb.jpg.20261201-201222-493056.restore-conflict";
    fs::write(nested.join(thumb), "thumb").unwrap();
    assert!(preflight_backup(&opts(&install, &dest)).is_ok());
    let created = create_backup(&opts(&install, &dest)).unwrap();
    verify_backup(&created.archive).unwrap();
    let staging = root.join("staging"); fs::create_dir_all(&staging).unwrap();
    verify_or_extract(&created.archive, Some(&staging)).unwrap();
    assert_eq!(fs::read_to_string(staging.join(&long_name)).unwrap(), "data");
    assert_eq!(fs::read_to_string(staging.join(
        "config/jellyfin/sidecar-archive/20261201-195013/Anime/Neon genesis").join(thumb)).unwrap(), "thumb");
    fs::remove_file(install.join(&long_name)).unwrap();
    let mut o = opts(&install, &dest);
    o.media_root = Some(install.clone());
    o.includes_media = false;
    assert!(preflight_backup(&o).is_err());
}

#[test]
fn preflight_catches_manifest_collision_overlap_and_unwritable_dest() {
    let root = tmp("preflight2"); let (install, dest) = seed(&root);
    // Top-level file named like the manifest: create would produce
    // an archive that fails its own verify. Preflight refuses.
    fs::write(install.join(MANIFEST_NAME), "user file").unwrap();
    let e = preflight_backup(&opts(&install, &dest)).unwrap_err();
    assert!(e.to_string().contains("collide"), "{e}");
    assert!(create_backup(&opts(&install, &dest)).is_err());
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0, "nothing written");
    fs::remove_file(install.join(MANIFEST_NAME)).unwrap();

    // Non-excluded dest inside install: backups would archive themselves.
    let inside = install.join("elsewhere");
    fs::create_dir_all(&inside).unwrap();
    let e = preflight_backup(&opts(&install, &inside)).unwrap_err();
    assert!(e.to_string().contains("inside the install dir"), "{e}");
    let excluded = install.join("backups");
    fs::create_dir_all(&excluded).unwrap();
    assert!(preflight_backup(&opts(&install, &excluded)).is_ok());

    // Media root overlapping the install dir double-collects.
    let mut o = opts(&install, &dest);
    o.includes_media = true;
    o.media_root = Some(install.clone());
    let e = preflight_backup(&o).unwrap_err();
    assert!(e.to_string().contains("overlaps"), "{e}");
    let media = root.join("media");
    fs::create_dir_all(media.join("backups")).unwrap();
    let mut o = opts(&install, &media.join("backups"));
    o.includes_media = true;
    o.media_root = Some(media.clone());
    assert!(preflight_backup(&o).is_err());

    // Unwritable destination surfaces at preflight, not after the
    // caller stops containers. (Root ignores mode bits; skip then.)
    let ro = root.join("ro-backups");
    fs::create_dir_all(&ro).unwrap();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::File::create(ro.join("probe")).is_err() {
        let e = preflight_backup(&opts(&install, &ro)).unwrap_err();
        assert!(e.to_string().contains("not writable"), "{e}");
    } else {
        let _ = fs::remove_file(ro.join("probe"));
    }
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn legacy_zip_backslash_member_refused() {
    // Backslash paths aren't zip separators (Python writes '/'):
    // crafted/foreign — refuse, don't restore flat backslash files.
    let root = tmp("zipbackslash");
    let zip = root.join("evil.zip");
    write_zip(&zip, &[(".env", b"x", false), ("..\\escape", b"x", false)]);
    assert!(verify_backup(&zip).is_err());
    let zip2 = root.join("win.zip");
    write_zip(&zip2, &[(".env", b"x", false), ("config\\sonarr\\config.xml", b"x", false)]);
    assert!(verify_backup(&zip2).is_err());
}

#[test]
fn config_only_excludes_bloat_but_media_keeps_sidecars() {
    let root = tmp("cfgonly"); let (install, dest) = seed(&root);
    for junk in ["config/jellyfin/metadata/people/a.jpg",
        "config/jellyfin/data/trickplay/ep.bif",
        "config/plex/Library/Application Support/Plex Media Server/Metadata/x.jpg",
        "config/sonarr/MediaCover/1/poster.jpg",
        "config/sonarr/logs/sonarr.log",
        "transcode/plex/session/chunk.ts"] {
        let path = install.join(junk);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "bloat").unwrap();
    }
    fs::write(install.join("config/jellyfin/data.db"), "db").unwrap();
    let media = root.join("media");
    fs::create_dir_all(media.join("Movie (2026)")).unwrap();
    fs::write(media.join("Movie (2026)/poster.jpg"), "art").unwrap();
    fs::write(media.join("Movie (2026)/movie.nfo"), "<movie/>").unwrap();
    let mut o = opts(&install, &dest);
    o.config_only = true;
    o.includes_media = true;
    o.media_root = Some(media);
    let c = create_backup(&o).unwrap();
    let paths: Vec<&str> = c.manifest.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"config/jellyfin/data.db"), "{paths:?}");
    assert!(paths.contains(&"media/Movie (2026)/poster.jpg"), "{paths:?}");
    assert!(paths.contains(&"media/Movie (2026)/movie.nfo"), "{paths:?}");
    for junk in ["metadata/", "trickplay/", "Metadata/", "MediaCover/", "logs/", "transcode/"] {
        assert!(!paths.iter().any(|p| p.starts_with("config/") && p.contains(junk)), "{junk} in {paths:?}");
        assert!(!paths.iter().any(|p| p.starts_with("transcode/")), "{paths:?}");
    }
}
