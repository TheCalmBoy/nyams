#![allow(clippy::ptr_arg)]
use nyams_backup::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nyams-bk-adv-{}-{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn header(name: &str, size: usize, typeflag: u8, mode: u32) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    let put = |h: &mut [u8; 512], r: std::ops::Range<usize>, v: u64| {
        let s = format!("{:0width$o}\0", v, width = r.len() - 1);
        h[r].copy_from_slice(s.as_bytes());
    };
    put(&mut h, 100..108, mode as u64);
    put(&mut h, 124..136, size as u64);
    h[148..156].copy_from_slice(b"        ");
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u64 = h.iter().map(|&b| b as u64).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}
fn member(tar: &mut Vec<u8>, name: &str, data: &[u8], typeflag: u8, mode: u32) {
    tar.extend_from_slice(&header(name, data.len(), typeflag, mode));
    tar.extend_from_slice(data);
    let pad = (512 - data.len() % 512) % 512;
    tar.extend(std::iter::repeat_n(0u8, pad));
}
fn manifest(files: &[(&str, &[u8])]) -> String {
    let mut s = "format = 2\nnyams_version = \"0.2.0\"\ncreated_epoch = 1\ninstall_dir = \"/x\"\nmedia_dir = \"/m\"\nincludes_media = false\nrunning_services = []\n".to_string();
    for (p, d) in files {
        let sha: String = Sha256::digest(d).iter().map(|b| format!("{b:02x}")).collect();
        s += &format!("file\t{p}\t{}\t{sha}\t600\n", d.len());
    }
    s
}
fn archive(dir: &PathBuf, members: Vec<(&str, Vec<u8>, u8, u32)>) -> PathBuf {
    let mut tar = Vec::new();
    for (n, d, t, m) in &members { member(&mut tar, n, d, *t, *m); }
    tar.extend([0u8; 1024]);
    let path = dir.join("crafted.tar.gz");
    let f = fs::File::create(&path).unwrap();
    let mut gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap();
    path
}

#[test]
fn tar_slip_rejected() {
    let dir = tmp("slip");
    let evil: &[u8] = b"pwned";
    // Manifest itself lists ../evil -> parse_manifest must reject.
    let m = manifest(&[("../evil", evil)]);
    let a = archive(&dir, vec![(MANIFEST_NAME, m.into_bytes(), b'0', 0o600),
                               ("../evil", evil.to_vec(), b'0', 0o600)]);
    assert!(verify_backup(&a).is_err());
}

#[test]
fn symlink_member_rejected() {
    let dir = tmp("sym");
    let data: &[u8] = b"/etc/passwd";
    let m = manifest(&[("link", data)]);
    let a = archive(&dir, vec![(MANIFEST_NAME, m.into_bytes(), b'0', 0o600),
                               ("link", data.to_vec(), b'2', 0o777)]);
    assert!(verify_backup(&a).is_err());
}

#[test]
fn extra_and_missing_member_rejected() {
    let dir = tmp("extra");
    let data: &[u8] = b"hello";
    let m = manifest(&[("a.txt", data)]);
    let a = archive(&dir, vec![(MANIFEST_NAME, m.clone().into_bytes(), b'0', 0o600),
                               ("a.txt", data.to_vec(), b'0', 0o600),
                               ("sneaky.txt", data.to_vec(), b'0', 0o600)]);
    assert!(verify_backup(&a).is_err(), "extra member");
    let b = archive(&dir, vec![(MANIFEST_NAME, m.into_bytes(), b'0', 0o600)]);
    assert!(verify_backup(&b).is_err(), "missing member");
}

#[test]
fn setuid_member_rejected() {
    let dir = tmp("suid");
    let data: &[u8] = b"x";
    let m = manifest(&[("a.txt", data)]);
    let a = archive(&dir, vec![(MANIFEST_NAME, m.into_bytes(), b'0', 0o600),
                               ("a.txt", data.to_vec(), b'0', 0o4755)]);
    assert!(verify_backup(&a).is_err());
}

#[test]
fn hash_lie_rejected() {
    let dir = tmp("lie");
    let m = manifest(&[("a.txt", b"real")]);
    let a = archive(&dir, vec![(MANIFEST_NAME, m.into_bytes(), b'0', 0o600),
                               ("a.txt", b"fake".to_vec(), b'0', 0o600)]);
    assert!(verify_backup(&a).is_err());
}

#[test]
fn failed_verify_extracts_nothing() {
    // First member is an attacker .env whose manifest hash is honest; a
    // later member lies. Extraction must not happen at all: staging stays
    // empty instead of holding the unverified .env.
    let dir = tmp("noextract");
    let env: &[u8] = b"NYAMS_ADMIN_PASSWORD=attacker\n";
    let m = manifest(&[(".env", env), ("a.txt", b"real")]);
    let a = archive(&dir, vec![(MANIFEST_NAME, m.into_bytes(), b'0', 0o600),
                               (".env", env.to_vec(), b'0', 0o600),
                               ("a.txt", b"fake".to_vec(), b'0', 0o600)]);
    let staging = dir.join("staging");
    fs::create_dir_all(&staging).unwrap();
    assert!(verify_or_extract(&a, Some(&staging)).is_err());
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 0,
               "unverified members must not reach staging");
}

#[test]
fn missing_member_extracts_nothing() {
    let dir = tmp("noextract2");
    let env: &[u8] = b"NYAMS_ADMIN_PASSWORD=attacker\n";
    let m = manifest(&[(".env", env), ("gone.txt", b"x")]);
    let a = archive(&dir, vec![(MANIFEST_NAME, m.into_bytes(), b'0', 0o600),
                               (".env", env.to_vec(), b'0', 0o600)]);
    let staging = dir.join("staging");
    fs::create_dir_all(&staging).unwrap();
    assert!(verify_or_extract(&a, Some(&staging)).is_err());
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
}
