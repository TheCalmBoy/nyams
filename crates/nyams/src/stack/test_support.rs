use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use nyams_podman::ContainerState;

use crate::App;

pub(super) static SEQ: AtomicUsize = AtomicUsize::new(0);

pub(super) fn tmp_app(tag: &str, watchtower: bool) -> (App, PathBuf) {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "nyams-stack-test-{}-{tag}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ctx = nyams_config::DefaultsCtx {
        home: dir.clone(),
        uid: 1000,
        gid: 1000,
        tz: "Asia/Tehran".into(),
    };
    let mut cfg = nyams_config::Config::defaults(&ctx);
    cfg.media_directory = dir.join("media");
    cfg.install_directory = dir.clone();
    cfg.watchtower_enabled = watchtower;
    let app = App {
        env_path: dir.join(".env"),
        // Nonexistent binary: is_rootless/managed checks fail fast
        // and deterministically, no host podman involved.
        podman: nyams_podman::Podman::new(dir.clone())
            .with_binary("/nonexistent/podman-nyams-test"),
        cfg,
        install_dir: dir.clone(),
    };
    (app, dir)
}

/// Fake podman serving canned `ps` JSON and logging `rm` argv:
/// only a container carrying this project's compose labels may be
/// removed; a foreign namesake must be left untouched.
pub(super) fn fake_podman_app(tag: &str, ps_json: &str) -> (App, PathBuf) {
    let (mut app, dir) = tmp_app(tag, false);
    fs::write(dir.join("ps.json"), ps_json).unwrap();
    let log = dir.join("rm.log");
    let script = dir.join("podman");
    let body = format!(
        "#!/bin/sh\n\
         case \"$1\" in\n\
         \x20 ps) cat \"{}\";;\n\
         \x20 rm) echo \"$@\" >> \"{}\";;\n\
         esac\n",
        dir.join("ps.json").display(),
        log.display()
    );
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
    (app, dir)
}

/// Stateful fake podman reproducing the 2026-12-23 user failure:
/// `up -d --remove-orphans` exits 125 after deleting
/// jellyfin/flaresolverr/seerr and leaving Arr running portless.
/// Scenario file selects how recovery attempts behave.
pub(super) fn fake_recovery_app(tag: &str, scenario: &str) -> (App, PathBuf) {
    let (mut app, dir) = tmp_app(tag, false);
    let project = app.podman.project_name().to_string();
    fs::write(dir.join("scenario"), scenario).unwrap();
    fs::write(dir.join("stage"), "initial").unwrap();
    let script = dir.join("podman");
    let body = format!(r##"#!/usr/bin/env python3
import json, os, sys
DIR = {dir:?}
PROJECT = {project:?}
PORTS = {{"sonarr":8989,"radarr":7878,"lidarr":8686,"prowlarr":9696,"bazarr":6767,"jellyfin":8096,"flaresolverr":8191,"seerr":5055}}
def read(name):
    try: return open(os.path.join(DIR,name)).read().strip()
    except OSError: return ""
def write(name, val): open(os.path.join(DIR,name),"w").write(val)
args = sys.argv[1:]
with open(os.path.join(DIR,"calls.log"),"a") as f: f.write(" ".join(args)+"\n")
scenario = read("scenario"); stage = read("stage")
if args and args[0] == "ps":
    if scenario == "ps-fail":
        print("Error: ps exploded", file=sys.stderr); sys.exit(1)
    svc_filter = None
    for a in args:
        if a.startswith("label=io.podman.compose.service="): svc_filter = a.split("=",2)[-1]
    out = []
    for svc, port in PORTS.items():
        if svc_filter and svc != svc_filter: continue
        fixed = read("fixed-"+svc) == "1"
        if stage == "half" and not fixed:
            if svc in ("jellyfin","flaresolverr","seerr"): continue
            ports = [{{"host_ip":"127.0.0.1","host_port":port,"container_port":port,"protocol":"tcp"}}] if svc == "bazarr" else []
        else:
            ip = "0.0.0.0" if svc in ("jellyfin","seerr") else "127.0.0.1"
            ports = [{{"host_ip":ip,"host_port":port,"container_port":port,"protocol":"tcp"}}]
        out.append({{"Id":svc+"id","Names":["/"+svc],"State":"running","Status":"Up",
          "Labels":{{"io.podman.compose.project":PROJECT,"io.podman.compose.service":svc}},
          "Ports":ports}})
    print(json.dumps(out)); sys.exit(0)
if args and args[0] == "rm":
    sys.exit(0)
if "compose" in args and "up" in args:
    rest = args[args.index("up")+1:]
    services = [a for a in rest if not a.startswith("-")]
    if "--remove-orphans" in rest:
        if scenario == "ps-fail":
            write("stage","recovered"); sys.exit(0)
        write("stage","half")
        if scenario == "silent-half":
            sys.exit(0)
        for svc in ("flaresolverr","jellyfin","seerr"):
            print(f'Error: no container with name or ID "{{svc}}" found: no such container', file=sys.stderr)
        sys.exit(125)
    if scenario == "unrecoverable":
        print("Error: boom", file=sys.stderr); sys.exit(125)
    if scenario == "per-service" and len(services) != 1:
        print("Error: explicit multi up failed", file=sys.stderr); sys.exit(125)
    for svc in services: write("fixed-"+svc,"1")
    if scenario == "retry-works": write("stage","recovered")
    sys.exit(0)
sys.exit(0)
"##, dir=dir.to_string_lossy(), project=project);
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
    app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
    (app, dir)
}

pub(super) fn recovery_desired() -> Vec<String> {
    ["sonarr","radarr","lidarr","prowlarr","bazarr","jellyfin","flaresolverr","seerr"]
        .iter().map(|s| s.to_string()).collect()
}

/// Fake podman in the pause-process failure class (exact user
/// fixture on every ps), logging argv. `migrate_fails` makes
/// `system migrate` fail the same way; otherwise migrate
/// "fixes" it (marker file) and ps answers empty.
pub(super) fn fake_pause_app(tag: &str, migrate_fails: bool) -> (App, PathBuf) {
    let (mut app, dir) = tmp_app(tag, false);
    let script = dir.join("podman");
    let body = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{dir}/calls.log\"\n\
         case \"$1\" in\n\
         \x20 system) {migrate};;\n\
         \x20 ps) if [ -f \"{dir}/migrated\" ]; then echo '[]'; else echo '{fixture}' >&2; exit 125; fi;;\n\
         \x20 *) echo \"direct ok: $@\";;\n\
         esac\n",
        dir = dir.display(),
        fixture = nyams_podman::PAUSE_PROCESS_FIXTURE,
        migrate = if migrate_fails {
            format!(
                "echo '{}' >&2; exit 125",
                nyams_podman::PAUSE_PROCESS_FIXTURE
            )
        } else {
            format!("touch \"{}/migrated\"", dir.display())
        },
    );
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
    app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
    (app, dir)
}

pub(super) fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

pub(super) fn pm(ip: &str, host: u16, container: u16, proto: &str) -> nyams_podman::PortMapping {
    nyams_podman::PortMapping {
        host_ip: Some(ip.to_string()),
        host_port: Some(host),
        container_port: Some(container),
        protocol: Some(proto.to_string()),
    }
}

pub(super) fn running(
    service: &str,
    ports: Vec<nyams_podman::PortMapping>,
) -> nyams_podman::ContainerStatus {
    nyams_podman::ContainerStatus {
        id: format!("{service}-id"),
        name: service.to_string(),
        names: vec![service.to_string()],
        service: Some(service.to_string()),
        state: ContainerState::Running,
        status: "Up".into(),
        image: "img".into(),
        ports,
        labels: std::collections::BTreeMap::new(),
        created_at: None,
    }
}

pub(super) fn fake_restart_app(tag: &str, state: Option<&str>) -> (App, PathBuf) {
    let (mut app, dir) = tmp_app(tag, false);
    fs::write(dir.join("podman-compose.yml"), "services: {}\n").unwrap();
    let ps = match state {
        Some(state) => format!(
            r#"[{{"Id":"bz1","Names":["/bazarr"],"State":"{state}","Status":"x","Labels":{{"io.podman.compose.project":"nyams","io.podman.compose.service":"bazarr"}}}}]"#
        ),
        None => "[]".to_string(),
    };
    fs::write(dir.join("ps.json"), ps).unwrap();
    let script = dir.join("podman");
    let body = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{}\"\n\
         case \"$1\" in ps) cat \"{}\";; esac\n",
        dir.join("calls.log").display(),
        dir.join("ps.json").display()
    );
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    app.podman = nyams_podman::Podman::new(dir.clone()).with_binary(script);
    (app, dir)
}

pub(super) fn set_unknown(cfg: &mut nyams_config::Config, key: &str, value: &str) {
    cfg.unknown.retain(|(k, _, _)| k != key);
    cfg.unknown.push((key.to_string(), value.to_string(), 0));
}

/// A legacy-only `.env` as config load presents it: canonical
/// media keys unset (defaults would carry the migrated shape).
pub(super) fn legacy_only(cfg: &mut nyams_config::Config) {
    cfg.media_servers_enabled = None;
    cfg.primary_media_server = None;
}
