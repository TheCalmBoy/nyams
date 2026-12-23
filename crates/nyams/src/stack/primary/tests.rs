use super::super::test_support::*;
use super::super::*;
use super::*;

#[test]
fn primary_endpoint_local_bridge_and_host_net() {
    let (mut app, _dir) = tmp_app("set-endpoint-local", false);
    app.cfg
        .set_media_servers(
            vec![
                nyams_config::MediaServer::Jellyfin,
                nyams_config::MediaServer::Plex,
            ],
            Some(nyams_config::MediaServer::Jellyfin),
        )
        .unwrap();
    let set = enabled_set(&app.cfg).unwrap();
    let ep = primary_media_endpoint(&app.cfg, &set, false).unwrap().unwrap();
    assert_eq!(ep.url(), "http://jellyfin:8096");
    assert!(!ep.external);
    let ep = primary_media_endpoint(&app.cfg, &set, true).unwrap().unwrap();
    assert_eq!(ep.host, "127.0.0.1");
    assert_eq!(ep.port, media_host_port(&app.cfg, &set, "jellyfin").unwrap());
}
