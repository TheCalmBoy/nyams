use super::super::test_support::*;
use super::*;
use std::fs;

#[test]
fn human_output_filters_hash_banner_and_echo() {
    let hash = "a".repeat(64);
    let hash2 = "0123456789ABCDEF".repeat(4);
    let raw = format!(
        ">>>> Executing external compose provider \"/usr/bin/podman-compose\". \
         Please see podman-compose(1) for how to disable this message. <<<<\n\
         podman volume inspect nyams_data || podman volume create nyams_data\n\
         {hash}\n\
         sonarr\n\
         {hash2}\n\
         sonarr\n\
         radarr\n\
         Error: something real broke\n"
    );
    // Bare name/hash spam dropped; only real error survives.
    assert_eq!(human_compose_output(&raw), "Error: something real broke");
    let spam = format!(
        "sonarr\nradarr\nqbittorrent\njellyfin\n{hash}\nnyams\n\
         sonarr\nradarr\nqbittorrent\njellyfin\nnyams_sonarr_1\n\
         nyams-radarr-1\nabc123def456\n"
    );
    assert_eq!(human_compose_output(&spam), "");
    // A name/ID inside a sentence is information, not spam.
    let embedded = format!("container {hash} started");
    assert_eq!(human_compose_output(&embedded), embedded);
    assert_eq!(
        human_compose_output("WARNING: sonarr port already in use"),
        "WARNING: sonarr port already in use"
    );
    assert_eq!(human_compose_output(""), "");
    assert_eq!(human_compose_output(&hash), "");
    assert_eq!(
        human_compose_output("podman: command not found"),
        "podman: command not found"
    );
}

#[test]
fn vaapi_resolution_and_group_gids() {
    // auto follows /dev/dri, on forces, off never; boolean
    // spellings honoured, junk is startable-off.
    assert!(vaapi_passthrough("auto", true));
    assert!(!vaapi_passthrough("auto", false));
    assert!(vaapi_passthrough("on", false));
    assert!(vaapi_passthrough(" ON ", false));
    assert!(!vaapi_passthrough("off", true));
    assert!(vaapi_passthrough("true", false));
    assert!(!vaapi_passthrough("banana", true));
    assert_eq!(
        vaapi_group_add("video:x:44:pedi\n# comment\nrender:x:109:\nusers:x:100:\n"),
        vec!["109".to_string(), "44".to_string()]
    );
    // Missing/malformed group falls back to the name (NSS
    // groups), never drops the supplementary group.
    assert_eq!(
        vaapi_group_add("render:x:109:\n"),
        vec!["109".to_string(), "video".to_string()]
    );
    assert_eq!(
        vaapi_group_add("render:x:notanumber:\nvideo:x:44:\n"),
        vec!["render".to_string(), "44".to_string()]
    );
    assert_eq!(
        vaapi_group_add(""),
        vec!["render".to_string(), "video".to_string()]
    );
    assert_eq!(
        vaapi_group_add("render:x:44:\nvideo:x:44:\nrender:x:109:\n"),
        vec!["44".to_string()]
    );

    // compose_config_from wiring (the old false placeholder):
    // on renders /dev/dri + group_add for Jellyfin, off and
    // auto-without-dri render neither.
    let (mut app, _dir) = tmp_app("vaapi-on", false);
    app.cfg.media_vaapi = "on".into();
    let cfg = compose_config(&app).unwrap();
    assert!(cfg.vaapi_passthrough);
    assert!(
        (1..=2).contains(&cfg.vaapi_group_add.len()),
        "{:?}",
        cfg.vaapi_group_add
    );
    assert!(
        cfg.vaapi_group_add
            .iter()
            .all(|g| g.parse::<u32>().is_ok() || g == "render" || g == "video"),
        "numeric GIDs or name fallback only: {:?}",
        cfg.vaapi_group_add
    );
    let rendered = nyams_compose::render(&cfg).unwrap();
    assert!(
        rendered.compose_yaml.contains("- /dev/dri:/dev/dri"),
        "{}",
        rendered.compose_yaml
    );
    assert!(rendered.compose_yaml.contains("group_add:"), "{}", rendered.compose_yaml);

    app.cfg.media_vaapi = "off".into();
    let cfg = compose_config(&app).unwrap();
    assert!(!cfg.vaapi_passthrough);
    let rendered = nyams_compose::render(&cfg).unwrap();
    assert!(!rendered.compose_yaml.contains("/dev/dri"), "{}", rendered.compose_yaml);

    app.cfg.media_vaapi = "auto".into();
    let cfg = compose_config(&app).unwrap();
    assert_eq!(
        cfg.vaapi_passthrough,
        std::path::Path::new("/dev/dri").exists(),
        "auto resolves against the host /dev/dri"
    );
}

#[test]
fn regenerate_into_staging_keeps_live_install_identity() {
    // S1-1 regression: restore renders compose into staging,
    // which is then renamed onto the live install. The render
    // must carry the LIVE install-id/mount paths (and the
    // staging tree's custom services), never the staging path —
    // otherwise restored containers are foreign to is_managed.
    let (app, dir) = tmp_app("staging-id", false);
    let staging = dir.with_file_name(format!(
        "{}-staging",
        dir.file_name().unwrap().to_string_lossy()
    ));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).unwrap();
    fs::write(
        staging.join("custom-services.yml"),
        "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
         volumes:\n      - \"${INSTALL_DIRECTORY}/mine:/config\"\n",
    )
    .unwrap();
    let rendered =
        regenerate_into(&app, &staging.join("podman-compose.yml")).unwrap();
    let yaml = fs::read_to_string(staging.join("podman-compose.yml")).unwrap();
    assert_eq!(yaml, rendered.compose_yaml);
    assert!(
        yaml.contains(&nyams_podman::install_id_for(&dir)),
        "live install-id label missing:\n{yaml}"
    );
    assert!(
        !yaml.contains(&nyams_podman::install_id_for(&staging)),
        "staging install-id leaked into compose:\n{yaml}"
    );
    assert!(
        !yaml.contains(&staging.display().to_string()),
        "staging path leaked into compose:\n{yaml}"
    );
    assert!(rendered.desired.services.contains(&"mine".to_string()));
    // Custom volume keeps `${INSTALL_DIRECTORY}` placeholder verbatim
    // (podman-compose resolves it from staged `.env`, remapped to LIVE
    // install dir). Literal staging path here is the S1-1 bug.
    assert!(
        yaml.contains("\"${INSTALL_DIRECTORY}/mine:/config\""),
        "custom volume must mount via the live INSTALL_DIRECTORY:\n{yaml}"
    );
    assert!(
        !dir.join("podman-compose.yml").exists(),
        "staging render must not touch the live compose file"
    );
    let _ = fs::remove_dir_all(&staging);
}

#[test]
fn compose_config_wires_layout_lan_and_custom_services() {
    let (mut app, dir) = tmp_app("mapping", false);
    for name in ["Series", "Movies", "downloads"] {
        fs::create_dir_all(dir.join("media").join(name)).unwrap();
    }
    app.cfg.lan_services = "jellyfin, seerr".into();
    app.cfg.seerr_enabled = true;
    fs::write(
        dir.join("custom-services.yml"),
        "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
         ports:\n      - \"127.0.0.1:18080:80\"\n",
    )
    .unwrap();
    let cfg = compose_config(&app).unwrap();
    assert_eq!(cfg.layout.paths().0, "/data/Series");
    assert_eq!(cfg.layout.paths().1, "/data/Movies");
    assert!(cfg.lan_services.contains("jellyfin"));
    assert!(cfg.lan_services.contains("seerr"));
    assert_eq!(cfg.custom_services.len(), 1);
    assert_eq!(cfg.custom_services[0].name, "mine");
    let rendered = nyams_compose::render(&cfg).unwrap();
    assert!(rendered.compose_yaml.contains("\"0.0.0.0:8096:8096\""));
    assert!(rendered.compose_yaml.contains("\"0.0.0.0:5055:5055\""));
    assert!(rendered.desired.services.contains(&"mine".to_string()));
    // LAN opt-in for an admin UI is explicit and allowed;
    // unknown names are refused by name.
    app.cfg.lan_services = "sonarr".into();
    assert!(compose_config(&app).unwrap().lan_services.contains("sonarr"));
    app.cfg.lan_services = "nope".into();
    assert!(compose_config(&app).unwrap_err().contains("nope"));
    // Empty = media/seerr LAN default; none = loopback-only.
    app.cfg.lan_services = String::new();
    let d = compose_config(&app).unwrap().lan_services;
    assert!(d.contains("jellyfin") && d.contains("seerr") && !d.contains("sonarr"));
    app.cfg.lan_services = "none".into();
    assert!(compose_config(&app).unwrap().lan_services.is_empty());
    // Invalid custom-services.yml is an error, never silently dropped.
    app.cfg.lan_services = String::new();
    fs::write(
        dir.join("custom-services.yml"),
        "services:\n  mine:\n    image: docker.io/library/nginx:latest\n    \
         privileged: true\n",
    )
    .unwrap();
    assert!(compose_config(&app).unwrap_err().contains("privileged"));
}
