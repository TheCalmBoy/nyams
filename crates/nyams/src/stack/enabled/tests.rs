use super::super::recovery::expected_ports;
use super::super::test_support::*;
use super::super::*;
use super::*;
use nyams_compose::Mode as ComposeMode;
use std::fs;

#[test]
fn enabled_set_typed_media_set_primary_and_concurrent_render() {
    let (mut app, _dir) = tmp_app("set-typed", false);
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Plex,
            ],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    app.cfg.seerr_enabled = true;
    app.cfg.bazarr_enabled = true;
    let set = enabled_set(&app.cfg).unwrap();
    assert!(set.explicit && !set.legacy_enabled_services_present);
    assert_eq!(set.media_servers(), vec!["jellyfin", "plex"]);
    assert_eq!(set.primary_media.as_deref(), Some("plex"));
    assert_eq!(set.local_media_servers(&app.cfg), vec!["jellyfin", "plex"]);
    assert!(set.contains("seerr") && set.contains("bazarr") && set.contains("sonarr"));
    assert!(set.warnings.is_empty(), "{:?}", set.warnings);
    // Concurrent render: both containers, primary named, ports
    // allocated (plex canonical 32400, jellyfin cluster 8096).
    let rendered = nyams_compose::render(&compose_config(&app).unwrap()).unwrap();
    assert!(rendered.desired.services.contains(&"jellyfin".to_string()));
    assert!(rendered.desired.services.contains(&"plex".to_string()));
    assert_eq!(rendered.desired.primary_media_server.as_deref(), Some("plex"));
    assert_eq!(rendered.desired.media_server_ports.get("plex"), Some(&32400));
    assert_eq!(rendered.desired.media_server_ports.get("jellyfin"), Some(&8096));
    let desired = rendered.desired.services.clone();
    assert_eq!(expected_ports(&app, "plex", &desired)[0].host, 32400);
    assert_eq!(expected_ports(&app, "jellyfin", &desired)[0].host, 8096);
}

#[test]
fn enabled_services_key_wins_over_legacy_booleans() {
    let (mut app, _dir) = tmp_app("set-key", false);
    // Legacy-only file: booleans say sonarr on / seerr off;
    // the legacy set says the opposite and is authoritative
    // until migration folds it into the canonical keys.
    legacy_only(&mut app.cfg);
    app.cfg.sonarr_enabled = true;
    app.cfg.seerr_enabled = false;
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "jellyfin, emby, seerr");
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "emby");
    let set = enabled_set(&app.cfg).unwrap();
    assert!(set.explicit && set.legacy_enabled_services_present);
    assert!(!set.contains("sonarr") && set.contains("seerr"));
    assert_eq!(set.primary_media.as_deref(), Some("emby"));
    assert_eq!(set.local_media_servers(&app.cfg), vec!["jellyfin", "emby"]);
    // 8096 family concurrently: jellyfin's persisted port
    // (defaults seed 8096) wins and never moves, so primary
    // emby clusters to 8097. With no persisted port, the
    // primary keeps canonical 8096 and jellyfin clusters.
    assert_eq!(media_host_port(&app.cfg, &set, "jellyfin"), Some(8096));
    assert_eq!(media_host_port(&app.cfg, &set, "emby"), Some(8097));
    app.cfg.jellyfin_port = None;
    assert_eq!(media_host_port(&app.cfg, &set, "emby"), Some(8096));
    assert_eq!(media_host_port(&app.cfg, &set, "jellyfin"), Some(8097));
    let cfg = compose_config(&app).unwrap();
    assert_eq!(cfg.sonarr, ComposeMode::Disabled);
    assert!(cfg.seerr);
    let rendered = nyams_compose::render(&cfg).unwrap();
    assert_eq!(rendered.desired.media_server_ports.get("emby"), Some(&8096));
    assert_eq!(rendered.desired.media_server_ports.get("jellyfin"), Some(&8097));
    let desired = rendered.desired.services.clone();
    let jf = expected_ports(&app, "jellyfin", &desired);
    assert_eq!((jf[0].host, jf[0].container), (8097, 8096));
    assert_eq!(jf[0].host_ip, "0.0.0.0", "media LAN by default");
}

#[test]
fn enabled_set_invalid_names_are_errors() {
    let (mut app, _dir) = tmp_app("set-invalid", false);
    for (value, needle) in [
        ("jellyfin,watchtower", "watchtower"),
        ("jellyfin,gluetun", "gluetun"),
        ("jellyfn", "jellyfn"),
    ] {
        set_unknown(&mut app.cfg, "ENABLED_SERVICES", value);
        let err = enabled_set(&app.cfg).unwrap_err();
        assert!(err.contains(needle), "{err}");
        // Compose mapping refuses too: nothing renders from a
        // set with a typo silently dropping a service.
        assert!(compose_config(&app).is_err());
    }
    legacy_only(&mut app.cfg);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "jellyfin");
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "sonarr");
    assert!(enabled_set(&app.cfg).unwrap_err().contains("sonarr"));
}

#[test]
fn disabled_primary_falls_back_with_warning_data_kept() {
    let (mut app, _dir) = tmp_app("set-primary-off", false);
    legacy_only(&mut app.cfg);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "plex,sonarr,seerr");
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "jellyfin");
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(set.declared_primary.as_deref(), Some("jellyfin"));
    assert_eq!(set.primary_media.as_deref(), Some("plex"));
    assert!(
        set.warnings.iter().any(|w| w.contains("jellyfin")
            && w.contains("plex") && w.contains("data is kept")),
        "{:?}",
        set.warnings
    );
    let (mut app, _dir) = tmp_app("set-primary-off-typed", false);
    app.cfg
        .set_media_servers(
            vec![nyams_config::MediaServer::Plex],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    app.cfg.primary_media_server = Some(nyams_config::MediaServer::Jellyfin);
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(set.primary_media.as_deref(), Some("plex"));
    assert!(!set.warnings.is_empty());
}

#[test]
fn enabled_set_legacy_defaults_and_global_toggle() {
    let (mut app, _dir) = tmp_app("set-legacy", false);
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(set.media_servers(), vec!["jellyfin"]);
    assert_eq!(set.primary_media.as_deref(), Some("jellyfin"));
    for on in ["sonarr", "radarr", "prowlarr", "qbittorrent"] {
        assert!(set.contains(on), "{on}");
    }
    for off in ["lidarr", "bazarr", "seerr", "plex"] {
        assert!(!set.contains(off), "{off}");
    }
    // Global toggle off: set + choice remembered, nothing local
    // and no effective primary until re-enabled.
    app.cfg.media_server_enabled = false;
    let set = enabled_set(&app.cfg).unwrap();
    assert!(set.contains("jellyfin"), "set is remembered");
    assert_eq!(set.primary_media, None);
    assert!(set.local_media_servers(&app.cfg).is_empty());
    let rendered = nyams_compose::render(&compose_config(&app).unwrap()).unwrap();
    assert!(!rendered.desired.services.contains(&"jellyfin".to_string()));
}

#[test]
fn disable_keeps_data_port_and_status_says_so() {
    let (mut app, dir) = tmp_app("set-disable", false);
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Plex,
            ],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    let marker = dir.join("config/jellyfin/data/jellyfin.db");
    fs::create_dir_all(marker.parent().unwrap()).unwrap();
    fs::write(&marker, b"library-db").unwrap();
    let jellyfin_port = app.cfg.jellyfin_port;
    assert!(jellyfin_port.is_some(), "allocator persisted a port");
    // Disable jellyfin: render drops it, data + port stay.
    app.cfg
        .set_media_servers(
            vec![nyams_config::MediaServer::Plex],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    let rendered = nyams_compose::render(&compose_config(&app).unwrap()).unwrap();
    assert!(!rendered.desired.services.contains(&"jellyfin".to_string()));
    assert!(rendered.desired.services.contains(&"plex".to_string()));
    assert_eq!(fs::read(&marker).unwrap(), b"library-db");
    assert_eq!(app.cfg.jellyfin_port, jellyfin_port, "port reservation kept");
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(
        media_host_port(&app.cfg, &set, "jellyfin"),
        jellyfin_port,
        "re-enable gets its port back"
    );
    // A still-running disabled container is an orphan in
    // status, labelled disabled/data-kept, not a failure.
    let ps = r#"[{"Id":"jf1","Names":["/jellyfin"],"State":"running","Status":"Up","Labels":{"io.podman.compose.project":"nyams","io.podman.compose.service":"jellyfin"}}]"#;
    let (mut app2, _dir2) = fake_podman_app("set-disable-status", ps);
    app2.cfg = app.cfg.clone();
    let (text, _all_up) = status_text(&app2, &[]).unwrap();
    assert!(text.contains("disabled; its data is kept"), "{text}");
}

#[test]
fn legacy_enabled_services_migrates_once_to_canonical_keys() {
    let (mut app, dir) = tmp_app("set-migrate", false);
    legacy_only(&mut app.cfg);
    app.cfg.sonarr_enabled = true; // stale mirror, set wins
    app.cfg.seerr_enabled = false;
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "jellyfin,plex,seerr,bazarr");
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "plex");
    let before = enabled_set(&app.cfg).unwrap();
    assert!(migrate_legacy_enabled_services(&mut app.cfg).unwrap());
    assert_eq!(
        app.cfg.media_servers_enabled,
        Some(vec![
            nyams_config::MediaServer::Jellyfin,
            nyams_config::MediaServer::Plex
        ])
    );
    assert_eq!(
        app.cfg.primary_media_server,
        Some(nyams_config::MediaServer::Plex)
    );
    assert!(!app.cfg.sonarr_enabled && app.cfg.seerr_enabled && app.cfg.bazarr_enabled);
    assert!(app
        .cfg
        .unknown
        .iter()
        .all(|(k, _, _)| k != "ENABLED_SERVICES" && k != "PRIMARY_MEDIA_SERVER"));
    // Same resolved set after migration, and a second run is a
    // no-op (migrate once, never written again).
    let after = enabled_set(&app.cfg).unwrap();
    assert_eq!(after.services, before.services);
    assert_eq!(after.primary_media, before.primary_media);
    assert!(!after.legacy_enabled_services_present);
    assert!(!migrate_legacy_enabled_services(&mut app.cfg).unwrap());
    app.cfg.save(&app.env_path).unwrap();
    let text = fs::read_to_string(&app.env_path).unwrap();
    assert!(text.contains("MEDIA_SERVERS_ENABLED="), "{text}");
    assert!(text.contains("PRIMARY_MEDIA_SERVER="), "{text}");
    assert!(!text.contains("ENABLED_SERVICES"), "{text}");
    let loaded = nyams_config::Config::load(&app.env_path).unwrap();
    assert_eq!(enabled_set(&loaded).unwrap().services, before.services);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn canonical_keys_win_over_conflicting_legacy_set() {
    // Both spellings in one file, disagreeing: canonical
    // MEDIA_SERVERS_ENABLED + booleans win as a whole, the
    // legacy key is warned about and dropped by migration —
    // never a dual-write merge of the two.
    let (mut app, _dir) = tmp_app("set-conflict", false);
    app.cfg
        .set_media_servers(
            vec![nyams_config::MediaServer::Plex],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    app.cfg.sonarr_enabled = true;
    app.cfg.seerr_enabled = false;
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "jellyfin,seerr");
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "jellyfin");
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(set.media_servers(), vec!["plex"]);
    assert!(set.contains("sonarr") && !set.contains("seerr"));
    assert_eq!(set.primary_media.as_deref(), Some("plex"));
    assert!(
        set.warnings.iter().any(|w| w.contains("canonical")),
        "{:?}",
        set.warnings
    );
    assert!(migrate_legacy_enabled_services(&mut app.cfg).unwrap());
    assert!(app.cfg.unknown.is_empty(), "{:?}", app.cfg.unknown);
    assert_eq!(enabled_set(&app.cfg).unwrap().services, set.services);
}

#[test]
fn external_primary_secondaries_local_on_both_spellings() {
    let (mut app, _dir) = tmp_app("set-ext-typed", false);
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Plex,
            ],
            Some(nyams_config::MediaServer::Plex),
        )
        .unwrap();
    app.cfg.media_server_mode = CfgMode::External;
    app.cfg.media_server_external_url = "http://127.0.0.1:32400".into();
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(set.external_primary(&app.cfg), Some("plex"));
    assert_eq!(set.local_media_servers(&app.cfg), vec!["jellyfin"]);
    let rendered = nyams_compose::render(&compose_config(&app).unwrap()).unwrap();
    assert!(rendered.desired.services.contains(&"jellyfin".to_string()));
    assert!(!rendered.desired.services.contains(&"plex".to_string()));
    // Endpoint: external URL, this-machine http translated to
    // the bridge gateway for a bridge consumer, loopback for
    // a host-net consumer.
    let ep = primary_media_endpoint(&app.cfg, &set, false).unwrap().unwrap();
    assert_eq!(ep.service, "plex");
    assert_eq!(ep.url(), "http://host.containers.internal:32400");
    assert!(ep.external);
    let ep = primary_media_endpoint(&app.cfg, &set, true).unwrap().unwrap();
    assert_eq!(ep.url(), "http://127.0.0.1:32400");

    let (mut app, _dir) = tmp_app("set-ext-legacy", false);
    legacy_only(&mut app.cfg);
    set_unknown(&mut app.cfg, "ENABLED_SERVICES", "jellyfin,plex,seerr");
    set_unknown(&mut app.cfg, "PRIMARY_MEDIA_SERVER", "plex");
    app.cfg.media_server_mode = CfgMode::External;
    app.cfg.media_server_external_url = "https://plex.example.com:32400/plex".into();
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(set.local_media_servers(&app.cfg), vec!["jellyfin"]);
    let ep = primary_media_endpoint(&app.cfg, &set, false).unwrap().unwrap();
    // https keeps the entered host + path prefix.
    assert_eq!(ep.url(), "https://plex.example.com:32400/plex");

    // External with no URL is an endpoint error naming the key,
    // and dormant means no primary/endpoint/local media at all
    // on the legacy spelling too.
    app.cfg.media_server_external_url = String::new();
    let err = primary_media_endpoint(&app.cfg, &set, false).unwrap_err();
    assert!(err.contains("MEDIA_SERVER_EXTERNAL_URL"), "{err}");
    app.cfg.media_server_enabled = false;
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(set.primary_media, None);
    assert!(set.local_media_servers(&app.cfg).is_empty());
    assert_eq!(primary_media_endpoint(&app.cfg, &set, false).unwrap(), None);
    // Migration preserves dormancy instead of waking the set.
    assert!(migrate_legacy_enabled_services(&mut app.cfg).unwrap());
    assert!(!app.cfg.media_server_enabled);
    assert_eq!(enabled_set(&app.cfg).unwrap().primary_media, None);
}

#[test]
fn legacy_migration_keeps_alt_arr_stacks() {
    // Audit P3: legacy ENABLED_SERVICES naming holyarrs/unarr/scryer
    // must migrate to their *_ENABLED booleans, never silently drop.
    let (mut app, dir) = tmp_app("set-migrate-alt", false);
    legacy_only(&mut app.cfg);
    set_unknown(
        &mut app.cfg,
        "ENABLED_SERVICES",
        "jellyfin,holyarrs,unarr,scryer,seerr",
    );
    let before = enabled_set(&app.cfg).unwrap();
    assert!(migrate_legacy_enabled_services(&mut app.cfg).unwrap());
    assert!(app.cfg.holyarrs_enabled, "holyarrs dropped by migration");
    assert!(app.cfg.unarr_enabled, "unarr dropped by migration");
    assert!(app.cfg.scryer_enabled, "scryer dropped by migration");
    assert_eq!(enabled_set(&app.cfg).unwrap().services, before.services);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fallback_grabbing_is_the_non_primary_stack_both_ways() {
    let (mut app, dir) = tmp_app("set-fallback", false);
    app.cfg.sonarr_enabled = true;
    app.cfg.radarr_enabled = true;
    app.cfg.lidarr_enabled = true;
    app.cfg.holyarrs_enabled = true;
    app.cfg.unarr_enabled = true;
    app.cfg.scryer_enabled = true;
    // Alt primary: original Arr grabbing services are fallback.
    for primary in ["holyarrs", "unarr", "scryer"] {
        app.cfg.primary_arr_stack = primary.into();
        let set = enabled_set(&app.cfg).unwrap();
        assert_eq!(effective_primary_arr(&app.cfg, &set), primary);
        let fallback = fallback_grabbing_services(&app.cfg, &set);
        assert!(
            fallback.contains(&"sonarr")
                && fallback.contains(&"radarr")
                && fallback.contains(&"lidarr")
                && !fallback.contains(&primary),
            "{primary} primary: {fallback:?}"
        );
    }
    // Original primary: every enabled alt stack is fallback/trial.
    app.cfg.primary_arr_stack = "arr".into();
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(
        fallback_grabbing_services(&app.cfg, &set),
        vec!["holyarrs", "unarr", "scryer"]
    );
    // Declared-but-disabled alt primary: original stays effective,
    // enabled alt stacks are the fallback, original is not.
    app.cfg.primary_arr_stack = "holyarrs".into();
    app.cfg.holyarrs_enabled = false;
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(effective_primary_arr(&app.cfg, &set), "arr");
    assert_eq!(
        fallback_grabbing_services(&app.cfg, &set),
        vec!["unarr", "scryer"]
    );
    // Original Arr switched off entirely under a HolyArrs primary:
    // HolyArrs stays effective, no original service is fallback
    // (whole-stack start has nothing of it to skip or restart).
    app.cfg.holyarrs_enabled = true;
    app.cfg.unarr_enabled = false;
    app.cfg.scryer_enabled = false;
    app.cfg.sonarr_enabled = false;
    app.cfg.radarr_enabled = false;
    app.cfg.lidarr_enabled = false;
    app.cfg.prowlarr_enabled = false;
    app.cfg.bazarr_enabled = false;
    app.cfg.seerr_enabled = false;
    let set = enabled_set(&app.cfg).unwrap();
    assert_eq!(effective_primary_arr(&app.cfg, &set), "holyarrs");
    assert!(fallback_grabbing_services(&app.cfg, &set).is_empty());
    let _ = fs::remove_dir_all(&dir);
}
