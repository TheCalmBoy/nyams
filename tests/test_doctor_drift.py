"""Doctor drift detection for legacy installs (user diag 2026-12-22)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from nyams.doctor import compose_drift, stale_mapping_warnings

LEGACY = {"services": {
    "sonarr": {"network_mode": "host", "ports": ["8989:8989"]},
    "radarr": {"network_mode": "host", "ports": ["0.0.0.0:7878:7878"]},
    "flaresolverr": {"ports": ["8191:8191"], "volumes": ["/config"]},
    "watchtower": {"image": "containrrr/watchtower"},
    "seerr": {"network_mode": "host", "ports": ["5055:5055"]},
}}
GENERATED = {"services": {
    "sonarr": {"ports": ["127.0.0.1:8989:8989"],
               "volumes": ["/home/u/.config/nyams/config/sonarr:/config"]},
    "seerr": {"network_mode": "host", "ports": ["127.0.0.1:5055:5055"]},
}}


def checks(warnings):
    return {name for name, _ in warnings}


def test_legacy_host_net_lan_watchtower_anon_detected():
    found = checks(compose_drift(LEGACY, {"WATCHTOWER_ENABLED": True}))
    assert {"Host Networking", "LAN-Exposed Ports", "Anonymous Volumes",
            "Watchtower"} <= found


def test_host_net_detail_names_services_and_fix():
    detail = dict(compose_drift(LEGACY, {}))["Host Networking"]
    assert "sonarr" in detail and "radarr" in detail
    assert "127.0.0.1" in detail and "re-save" in detail


def test_generated_compose_no_drift():
    assert compose_drift(GENERATED, {"WATCHTOWER_ENABLED": False}) == []


def test_watchtower_setting_alone_warns():
    assert "Watchtower" in checks(compose_drift(GENERATED, {"WATCHTOWER_ENABLED": True}))


def test_stale_mapping_guidance():
    found = checks(stale_mapping_warnings({
        "PROWLARR_MODE": "external",
        "QBITTORRENT_EXTERNAL_REMOTE_PATH": "/downloads",
    }))
    assert found == {"External Prowlarr", "Remote Path Mapping"}
    assert stale_mapping_warnings({}) == []


def test_alias_client_and_stale_mapping_auto_reconciled():
    """User case: Sonarr host-net, client+mapping stuck on
    host.containers.internal with old remote path -> fixed automatically."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from test_integrations_templates import QbitRouter, field, qbit_config, run_qbit
    router = QbitRouter(
        clients=[{"id": 5, "name": "qBittorrent", "implementation": "QBittorrent",
                  "fields": [{"name": "host", "value": "host.containers.internal"},
                             {"name": "port", "value": 8080}]}],
        mappings=[{"id": 9, "host": "host.containers.internal",
                   "remotePath": "/old/downloads", "localPath": "/external-downloads"}],
    )
    run_qbit(router, qbit_config("host"))
    put = router.writes("/downloadclient")[0]
    assert put[0] == "PUT" and field(put[2]["json"], "host") == "127.0.0.1"
    assert put[2]["json"]["name"] == "qBittorrent"  # name preserved
    mapping = router.writes("/remotepathmapping")[0][2]["json"]
    assert mapping["host"] == "127.0.0.1"
    assert mapping["remotePath"] == "/downloads"  # corrected from .env


def test_malformed_compose_shapes_do_not_crash():
    for data in (None, [], "services: [", 42,
                 {"services": []}, {"services": "sonarr"},
                 {"services": {"sonarr": "host", "radarr": None}},
                 {"services": {"sonarr": {"ports": [None, ["x"], True],
                                           "volumes": [None, 42, ["/config"]]}}}):
        assert compose_drift(data, {}) == []
    assert compose_drift(None, None) == []
    # Malformed services must not suppress the config-only warning.
    assert "Watchtower" in checks(
        compose_drift({"services": []}, {"WATCHTOWER_ENABLED": True}))


def test_string_ports_and_volumes_are_single_entries():
    loopback = {"services": {"sonarr": {
        "ports": "127.0.0.1:8989:8989",
        "volumes": "/home/u/config/sonarr:/config"}}}
    assert compose_drift(loopback, {}) == []
    exposed = {"services": {"sonarr": {
        "ports": "8989:8989", "volumes": "/config"}}}
    found = checks(compose_drift(exposed, {}))
    assert found == {"LAN-Exposed Ports", "Anonymous Volumes"}


def test_loopback_variants_not_lan_exposed():
    data = {"services": {
        "a": {"ports": ["[::1]:8989:8989"]},
        "b": {"ports": ["127.0.0.2:7878:7878"]},
        "c": {"ports": [{"host_ip": "::1", "published": 5055, "target": 5055}]},
        "d": {"ports": [{"host_ip": "127.0.0.2", "published": 8191,
                         "target": 8191}]},
        "e": {"ports": ["localhost:6767:6767"]},
    }}
    assert compose_drift(data, {}) == []


def test_non_loopback_variants_still_lan_exposed():
    data = {"services": {
        "a": {"ports": ["[::]:8989:8989"]},
        "b": {"ports": ["192.168.1.5:7878:7878"]},
        "c": {"ports": [{"host_ip": "0.0.0.0", "published": 5055,
                         "target": 5055}]},
        "d": {"ports": ["8191:8191"]},
    }}
    detail = dict(compose_drift(data, {}))["LAN-Exposed Ports"]
    for name in ("a:", "b:", "c:", "d:"):
        assert name in detail
