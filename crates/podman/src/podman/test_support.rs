use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{Podman, COMPOSE_FILE};

pub(super) const PS_JSON: &str = r#"[
      {"Id":"abc123","Names":["/nyams-jellyfin"],"Image":"docker.io/jellyfin/jellyfin:latest",
       "State":"running","Status":"Up 2 hours",
       "Labels":{"io.podman.compose.project":"nyams","com.docker.compose.service":"jellyfin"},
       "Ports":[{"host_ip":"0.0.0.0","host_port":8096,"container_port":8096,"protocol":"tcp"},
                {"host_ip":"","host_port":0,"container_port":7359,"protocol":"udp"}],
       "CreatedAt":"2026-12-22 10:00:00 +0330 +0330"},
      {"Id":"def456","Names":["nyams-sonarr"],"Image":"lscr.io/linuxserver/sonarr",
       "State":"exited","Status":"Exited (1) 5 minutes ago",
       "Labels":{"io.podman.compose.project":"nyams","io.podman.compose.service":"sonarr"},
       "Ports":[]},
      {"Id":"ghi789","NamesStr":"/orphan","State":"","Status":"Created","Labels":null,"Ports":null}
    ]"#;

/// Fake podman: logs argv/env/cwd, canned ps/stats, can fail/sleep.
fn fake_podman(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(COMPOSE_FILE), "services: {}\n").unwrap();
    let script = dir.join("podman");
    let script_body = r#"#!/bin/sh
echo "$@" >> "LOGPATH"
echo "provider=$PODMAN_COMPOSE_PROVIDER cwd=$(pwd)" >> "LOGPATH"
case "$1" in
  --version) echo "podman version 5.3.1";;
  info) case "$*" in *Rootless*) echo true;; *) echo 5.3.1;; esac;;
  inspect) case "$*" in *ghost*) echo "Error: no such object: ghost" >&2; exit 125;; *) echo host;; esac;;
  exec) echo "exec ok: $*";;
  ps) case "$*" in *"{{.State}}"*) echo running;; *) cat "PSPATH";; esac;;
  stats) echo '[{"Name":"nyams-jellyfin","CPUPerc":"1.00%","MemUsage":"10MiB / 1GiB"}]';;
  compose)
    case "$*" in
      *failme*) echo "boom on stderr" >&2; exit 3;;
      *orphanrun*) (sleep 1; echo orphan > "DIRPATH/orphan-run.txt") & echo started; sleep 30;;
      *orphanstream*) (sleep 1; echo orphan > "DIRPATH/orphan-stream.txt") & echo started; sleep 30;;
      *sleepme*) echo started; sleep 30;;
      *floodme*) head -c 3000000 /dev/zero | tr '\000' 'x'; echo; echo flood-done >&2;;
      *"ps --quiet"*) echo abc123;;
      *version*) echo "podman-compose version 1.5.0";;
      *) echo "compose ok: $*";;
    esac;;
  *) echo "direct ok: $*";;
esac
"#;
    std::fs::write(&script, script_body.replace("DIRPATH", &dir.to_string_lossy()).replace("LOGPATH", &dir.join("argv.log").to_string_lossy()).replace("PSPATH", &dir.join("ps.json").to_string_lossy())).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(dir.join("ps.json"), PS_JSON).unwrap();
    script
}

pub(super) fn client(tag: &str) -> (Podman, PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("nyams-podman-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let bin = fake_podman(&dir);
    let log = dir.join("argv.log");
    (Podman::new(&dir).with_binary(bin), dir, log)
}
