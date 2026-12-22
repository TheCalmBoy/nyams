"""Regression tests for integrations.py and the shipped templates.

Run with either pytest or plain unittest:
    python -m unittest tests.test_integrations_templates
No network, containers, or real credentials: requests/subprocess are mocked.
"""

import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import requests  # noqa: E402
import yaml  # noqa: E402

from nyams import integrations  # noqa: E402

TEMPLATES = ROOT / "src" / "nyams" / "templates"


class FakeResponse:
    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self._data = data

    @property
    def ok(self):
        return self.status_code < 400

    def json(self):
        if isinstance(self._data, Exception):
            raise self._data
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


def qbit_config(network_mode=None):
    config = {
        "QBITTORRENT_ENABLED": True,
        "QBITTORRENT_MODE": "external",
        "QBITTORRENT_EXTERNAL_URL": "http://127.0.0.1:8080",
        "QBITTORRENT_EXTERNAL_USERNAME": "admin",
        "QBITTORRENT_EXTERNAL_PASSWORD": "secret",
        "QBITTORRENT_EXTERNAL_REMOTE_PATH": "/downloads",
        "QBITTORRENT_EXTERNAL_LOCAL_PATH": "/downloads",
        "SONARR_ENABLED": True,
        "SONARR_MODE": "local",
        "SONARR_API_KEY": "sonarr-key",
    }
    if network_mode:
        config["SONARR_NETWORK_MODE"] = network_mode
    return config


SCHEMA = [
    {
        "implementation": "QBittorrent",
        "fields": [
            {"name": "host", "value": ""},
            {"name": "port", "value": 8080},
            {"name": "tvCategory", "value": ""},
        ],
    }
]


class QbitRouter:
    """Fake Arr API; records calls."""

    def __init__(self, clients=None, mappings=None, schema=None, schema_status=200):
        self.clients = [] if clients is None else clients
        self.mappings = [] if mappings is None else mappings
        self.schema = SCHEMA if schema is None else schema
        self.schema_status = schema_status
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        if url.endswith("/system/status"):
            return FakeResponse(200, {})
        if url.endswith("/downloadclient/schema"):
            return FakeResponse(self.schema_status, self.schema)
        if url.endswith("/downloadclient"):
            return FakeResponse(200, self.clients)
        if url.endswith("/remotepathmapping"):
            return FakeResponse(200, self.mappings)
        raise AssertionError(url)

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return FakeResponse(201, {})

    def put(self, url, **kwargs):
        self.calls.append(("PUT", url, kwargs))
        return FakeResponse(200, {})

    def writes(self, fragment):
        return [
            call
            for call in self.calls
            if call[0] in ("POST", "PUT") and fragment in call[1]
        ]


def run_qbit(router, config, entered_is_local=False):
    with (
        mock.patch.object(integrations.requests, "get", router.get),
        mock.patch.object(integrations.requests, "post", router.post),
        mock.patch.object(integrations.requests, "put", router.put),
        mock.patch.object(integrations.time, "sleep", lambda *_: None),
        # Deterministic, no DNS/interface probing in tests.
        mock.patch.object(
            integrations, "_is_local_host", return_value=entered_is_local
        ),
    ):
        integrations.configure_external_qbittorrent(config)


def field(payload, name):
    return next(f["value"] for f in payload["fields"] if f["name"] == name)


class ResolveQbitHostTests(unittest.TestCase):
    def test_host_network_uses_loopback(self):
        # The confirmed user bug: host-net Sonarr + host.containers.internal.
        self.assertEqual(
            integrations._resolve_qbit_host("host.containers.internal", "host"),
            "127.0.0.1",
        )
        self.assertEqual(
            integrations._resolve_qbit_host("127.0.0.1", "host"), "127.0.0.1"
        )
        self.assertEqual(
            integrations._resolve_qbit_host("localhost", "host"), "127.0.0.1"
        )

    def test_bridge_network_uses_container_host_alias(self):
        for mode in ("bridge", "nyams_default", None, ""):
            self.assertEqual(
                integrations._resolve_qbit_host("127.0.0.1", mode),
                "host.containers.internal",
            )
            self.assertEqual(
                integrations._resolve_qbit_host("localhost", mode),
                "host.containers.internal",
            )

    def test_remote_host_left_alone(self):
        with mock.patch.object(integrations, "_is_local_host", return_value=False):
            self.assertEqual(
                integrations._resolve_qbit_host("qbit.example.com", "host"),
                "qbit.example.com",
            )
            self.assertEqual(
                integrations._resolve_qbit_host("192.168.1.50", "bridge"),
                "192.168.1.50",
            )

    def test_local_lan_ip_translated_by_mode(self):
        with mock.patch.object(integrations, "_is_local_host", return_value=True):
            self.assertEqual(
                integrations._resolve_qbit_host("192.168.1.10", "host"), "127.0.0.1"
            )
            self.assertEqual(
                integrations._resolve_qbit_host("192.168.1.10", "bridge"),
                "host.containers.internal",
            )

    def test_network_mode_from_podman_inspect(self):
        completed = subprocess.CompletedProcess([], 0, stdout="host\n", stderr="")
        with mock.patch.object(
            integrations.subprocess, "run", return_value=completed
        ) as run:
            self.assertEqual(integrations._container_network_mode("sonarr"), "host")
        argv = run.call_args[0][0]
        self.assertEqual(argv[:2], ["podman", "inspect"])
        self.assertIn("{{.HostConfig.NetworkMode}}", argv)

    def test_network_mode_unknown_when_podman_missing(self):
        with mock.patch.object(
            integrations.subprocess, "run", side_effect=FileNotFoundError
        ):
            self.assertIsNone(integrations._container_network_mode("sonarr"))


class ConfigureQbitTests(unittest.TestCase):
    def test_host_net_sonarr_gets_loopback_client(self):
        router = QbitRouter()
        run_qbit(router, qbit_config("host"))
        posts = router.writes("/downloadclient")
        self.assertEqual(len(posts), 1)
        payload = posts[0][2]["json"]
        self.assertEqual(field(payload, "host"), "127.0.0.1")
        self.assertEqual(field(payload, "port"), 8080)
        mapping = router.writes("/remotepathmapping")[0][2]["json"]
        self.assertEqual(mapping["host"], "127.0.0.1")

    def test_bridge_sonarr_gets_container_host_alias(self):
        router = QbitRouter()
        run_qbit(router, qbit_config("bridge"))
        payload = router.writes("/downloadclient")[0][2]["json"]
        self.assertEqual(field(payload, "host"), "host.containers.internal")

    def test_no_redirects_followed_anywhere(self):
        router = QbitRouter()
        run_qbit(router, qbit_config("host"))
        for _method, _url, kwargs in router.calls:
            self.assertIs(kwargs.get("allow_redirects"), False)

    def test_foreign_qbit_client_not_hijacked(self):
        router = QbitRouter(
            clients=[{"id": 7, "name": "My qBit", "implementation": "QBittorrent"}]
        )
        run_qbit(router, qbit_config("host"))
        self.assertEqual(router.writes("/downloadclient"), [])
        self.assertEqual(router.writes("/remotepathmapping"), [])

    def test_nyams_client_updated_preserving_other_fields(self):
        router = QbitRouter(
            clients=[
                {
                    "id": 3,
                    "name": "qBittorrent (NYAMS)",
                    "implementation": "QBittorrent",
                    "fields": [
                        {"name": "host", "value": "host.containers.internal"},
                        {"name": "initialState", "value": 1},
                    ],
                }
            ]
        )
        run_qbit(router, qbit_config("host"))
        puts = router.writes("/downloadclient")
        self.assertEqual(len(puts), 1)
        self.assertEqual(puts[0][0], "PUT")
        payload = puts[0][2]["json"]
        self.assertEqual(field(payload, "host"), "127.0.0.1")
        self.assertEqual(field(payload, "initialState"), 1)

    def test_remote_entered_host_never_adopts_alias_client_or_mapping(self):
        # Entered qBittorrent is another machine; the alias client/mapping
        # belong to a local qBittorrent and must not be rewritten to it.
        config = qbit_config("host")
        config["QBITTORRENT_EXTERNAL_URL"] = "http://192.168.1.50:8080"
        router = QbitRouter(
            clients=[{"id": 5, "name": "qBittorrent", "implementation": "QBittorrent",
                      "fields": [{"name": "host", "value": "127.0.0.1"},
                                 {"name": "port", "value": 8080}]}],
            mappings=[{"id": 9, "host": "127.0.0.1", "remotePath": "/old",
                       "localPath": "/external-downloads"}],
        )
        run_qbit(router, config)
        self.assertEqual(router.writes("/downloadclient"), [])
        self.assertEqual(router.writes("/remotepathmapping"), [])

    def test_remote_entered_host_creates_mapping_not_adopt_alias(self):
        config = qbit_config("host")
        config["QBITTORRENT_EXTERNAL_URL"] = "http://192.168.1.50:8080"
        router = QbitRouter(
            clients=[{"id": 3, "name": "qBittorrent (NYAMS)",
                      "implementation": "QBittorrent", "fields": []}],
            mappings=[{"id": 9, "host": "127.0.0.1", "remotePath": "/old",
                       "localPath": "/external-downloads"}],
        )
        run_qbit(router, config)
        writes = router.writes("/remotepathmapping")
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][0], "POST")  # alias mapping id 9 untouched
        self.assertEqual(writes[0][2]["json"]["host"], "192.168.1.50")

    def test_adopted_client_only_host_fields_updated(self):
        config = qbit_config("host")
        config["QBITTORRENT_EXTERNAL_URL"] = "https://127.0.0.1:8080/qbit"
        router = QbitRouter(
            clients=[{
                "id": 5, "name": "My qBit", "implementation": "QBittorrent",
                "enable": False,
                "fields": [
                    {"name": "host", "value": "host.containers.internal"},
                    {"name": "port", "value": 8080},
                    {"name": "useSsl", "value": False},
                    {"name": "urlBase", "value": ""},
                    {"name": "username", "value": "alice"},
                    {"name": "password", "value": "hunter2"},
                    {"name": "tvCategory", "value": "my-tv"},
                ],
            }],
        )
        run_qbit(router, config)
        payload = router.writes("/downloadclient")[0][2]["json"]
        self.assertEqual(payload["name"], "My qBit")
        self.assertIs(payload["enable"], False)
        self.assertEqual(field(payload, "host"), "127.0.0.1")
        self.assertEqual(field(payload, "port"), 8080)
        self.assertIs(field(payload, "useSsl"), True)
        self.assertEqual(field(payload, "urlBase"), "qbit")
        self.assertEqual(field(payload, "username"), "alice")
        self.assertEqual(field(payload, "password"), "hunter2")
        self.assertEqual(field(payload, "tvCategory"), "my-tv")

    def test_mapping_adopted_wrong_alias_remote_match_stale_local_fixed(self):
        router = QbitRouter(mappings=[{
            "id": 9, "host": "host.containers.internal",
            "remotePath": "/downloads", "localPath": "/old/stale",
        }])
        run_qbit(router, qbit_config("host"))
        writes = router.writes("/remotepathmapping")
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][0], "PUT")
        self.assertEqual(writes[0][2]["json"]["host"], "127.0.0.1")
        self.assertEqual(writes[0][2]["json"]["localPath"], "/external-downloads")

    def test_mapping_adopted_keeps_configured_local_path(self):
        router = QbitRouter(mappings=[{
            "id": 9, "host": "host.containers.internal",
            "remotePath": "/downloads", "localPath": "/downloads",
        }])
        run_qbit(router, qbit_config("host"))  # configured local is /downloads
        payload = router.writes("/remotepathmapping")[0][2]["json"]
        self.assertEqual(payload["localPath"], "/downloads")

    def test_mapping_not_adopted_without_marker_or_remote_match(self):
        for mapping in (
            # Wrong-for-mode alias but remote path differs, no marker.
            {"id": 9, "host": "host.containers.internal",
             "remotePath": "/other", "localPath": "/mnt/user/downloads"},
            # Correct host, stale remote, no marker.
            {"id": 9, "host": "127.0.0.1",
             "remotePath": "/other", "localPath": "/mnt/user/downloads"},
        ):
            router = QbitRouter(mappings=[mapping])
            run_qbit(router, qbit_config("host"))
            writes = router.writes("/remotepathmapping")
            self.assertEqual(len(writes), 1, mapping)
            self.assertEqual(writes[0][0], "POST", mapping)  # id 9 untouched
            self.assertEqual(writes[0][2]["json"]["localPath"],
                             "/external-downloads")

    def test_mapping_adopted_on_nyams_marker_alone(self):
        router = QbitRouter(mappings=[{
            "id": 9, "host": "127.0.0.1", "remotePath": "/old/downloads",
            "localPath": "/external-downloads",
        }])
        run_qbit(router, qbit_config("host"))
        writes = router.writes("/remotepathmapping")
        self.assertEqual(writes[0][0], "PUT")
        self.assertEqual(writes[0][2]["json"]["remotePath"], "/downloads")

    def test_exact_mapping_local_path_preserved_no_write(self):
        for local in ("/external-downloads", "/downloads", "/mnt/user/downloads"):
            router = QbitRouter(mappings=[{
                "id": 9, "host": "127.0.0.1", "remotePath": "/downloads",
                "localPath": local,
            }])
            run_qbit(router, qbit_config("host"))
            self.assertEqual(router.writes("/remotepathmapping"), [], local)

    def test_exact_mapping_empty_local_path_repaired(self):
        router = QbitRouter(mappings=[{
            "id": 9, "host": "127.0.0.1", "remotePath": "/downloads",
            "localPath": "",
        }])
        run_qbit(router, qbit_config("host"))
        writes = router.writes("/remotepathmapping")
        self.assertEqual(writes[0][0], "PUT")
        self.assertEqual(writes[0][2]["json"]["localPath"], "/external-downloads")

    def test_foreign_remote_path_mapping_not_rewritten(self):
        router = QbitRouter(
            mappings=[
                {
                    "id": 1,
                    "host": "127.0.0.1",
                    "remotePath": "/downloads",
                    "localPath": "/mnt/user/downloads",
                }
            ]
        )
        run_qbit(router, qbit_config("host"))
        self.assertEqual(router.writes("/remotepathmapping"), [])

    def test_malformed_json_does_not_crash(self):
        for schema, clients in [
            ({"not": "a list"}, []),
            (SCHEMA, {"not": "a list"}),
            (SCHEMA, ["junk", 42, None]),
            ([{"implementation": "QBittorrent", "fields": "junk"}], []),
            (ValueError("no json"), []),
        ]:
            router = QbitRouter(clients=clients, schema=schema)
            run_qbit(router, qbit_config("host"))  # must not raise

    def test_redirect_response_treated_as_failure(self):
        router = QbitRouter(schema_status=302)
        run_qbit(router, qbit_config("host"))
        self.assertEqual(router.writes("/downloadclient"), [])

    def test_invalid_port_rejected(self):
        config = qbit_config("host")
        config["QBITTORRENT_EXTERNAL_URL"] = "http://127.0.0.1:notaport"
        router = QbitRouter()
        run_qbit(router, config)
        self.assertEqual(router.calls, [])


class ProwlarrTests(unittest.TestCase):
    def config(self):
        return {
            "EXTERNAL_PROWLARR_URL": "https://prowlarr.example.com",
            "EXTERNAL_PROWLARR_API_KEY": "key",
            "SONARR_ENABLED": True,
            "SONARR_MODE": "local",
            "SONARR_PROWLARR_URL": "http://sonarr:8989",
            "SONARR_API_KEY": "sonarr-key",
            "RADARR_ENABLED": False,
            "LIDARR_ENABLED": False,
        }

    def run_prowlarr(self, applications):
        calls = []

        def get(url, **kwargs):
            calls.append(("GET", url, kwargs))
            return FakeResponse(200, applications)

        def post(url, **kwargs):
            calls.append(("POST", url, kwargs))
            return FakeResponse(201, {})

        def put(url, **kwargs):
            calls.append(("PUT", url, kwargs))
            return FakeResponse(200, {})

        with (
            mock.patch.object(integrations.requests, "get", get),
            mock.patch.object(integrations.requests, "post", post),
            mock.patch.object(integrations.requests, "put", put),
        ):
            integrations.register_external_prowlarr(self.config())
        return calls

    def test_foreign_app_not_hijacked(self):
        calls = self.run_prowlarr(
            [
                {
                    "id": 5,
                    "name": "My Sonarr",
                    "implementation": "Sonarr",
                    "syncLevel": "fullSync",
                    "fields": [{"name": "baseUrl", "value": "http://sonarr:8989"}],
                }
            ]
        )
        self.assertEqual([c for c in calls if c[0] in ("POST", "PUT")], [])

    def test_nyams_app_updated_preserving_sync_level(self):
        calls = self.run_prowlarr(
            [
                {
                    "id": 5,
                    "name": "Sonarr (NYAMS)",
                    "implementation": "Sonarr",
                    "syncLevel": "fullSync",
                    "fields": [{"name": "baseUrl", "value": "http://old:8989"}],
                }
            ]
        )
        puts = [c for c in calls if c[0] == "PUT"]
        self.assertEqual(len(puts), 1)
        self.assertEqual(puts[0][2]["json"]["syncLevel"], "fullSync")
        self.assertIs(puts[0][2].get("allow_redirects"), False)

    def test_malformed_applications_do_not_crash(self):
        for applications in [{"x": 1}, ["junk", None], ValueError("bad")]:
            self.run_prowlarr(applications)


class ComposeTemplateTests(unittest.TestCase):
    def load(self, name):
        return yaml.safe_load((TEMPLATES / name).read_text())["services"]

    def test_both_compose_files(self):
        for name in ("linux-podman-compose.yml", "windows-podman-compose.yml"):
            with self.subTest(name=name):
                services = self.load(name)
                for svc_name, svc in services.items():
                    for port in svc.get("ports") or []:
                        self.assertTrue(
                            str(port).startswith("127.0.0.1:"),
                            f"{svc_name} port {port} not loopback-bound",
                        )
                # Gluetun proxy/shadowsocks/control must not be published.
                self.assertNotIn("ports", services["gluetun"])
                # Watchtower label-scoped to NYAMS services only.
                env = services["watchtower"]["environment"]
                self.assertIn("WATCHTOWER_LABEL_ENABLE=true", env)
                for svc_name, svc in services.items():
                    labels = svc.get("labels") or []
                    if svc_name in ("gluetun", "watchtower"):
                        self.assertNotIn(
                            "com.centurylinklabs.watchtower.enable=true", labels
                        )
                    else:
                        self.assertIn(
                            "com.centurylinklabs.watchtower.enable=true", labels
                        )
                # Admin password env reaches every init-script service.
                for svc_name in (
                    "jellyfin",
                    "qbittorrent",
                    "sonarr",
                    "radarr",
                    "lidarr",
                    "prowlarr",
                ):
                    env = services[svc_name]["environment"]
                    self.assertTrue(
                        any(
                            isinstance(e, str)
                            and e.startswith("NYAMS_ADMIN_PASSWORD=")
                            for e in env
                        ),
                        svc_name,
                    )
                # Healthchecks on core services.
                for svc_name in (
                    "jellyfin",
                    "qbittorrent",
                    "sonarr",
                    "radarr",
                    "lidarr",
                    "prowlarr",
                    "bazarr",
                    "sabnzbd",
                ):
                    self.assertIn("healthcheck", services[svc_name], svc_name)


class InitScriptTests(unittest.TestCase):
    def scripts(self):
        return {
            path.name: path.read_text()
            for path in sorted((TEMPLATES / "scripts").glob("*.sh"))
        }

    def test_no_known_credentials_or_auth_bypass(self):
        for name, text in self.scripts().items():
            with self.subTest(name=name):
                self.assertNotIn("changeme", text)
                self.assertNotIn("disabledForLocalAddresses", text)
                self.assertNotIn("nyams-secret-key-123", text)
                self.assertNotIn("nyams-bazarr-secret-123", text)
                self.assertNotIn("10.0.0.0/8", text)

    def test_configure_once_marker_everywhere(self):
        for name, text in self.scripts().items():
            with self.subTest(name=name):
                self.assertIn(".nyams-init-done", text)
                self.assertIn('touch "$MARKER_FILE"', text)

    def test_arr_auth_required_and_env_password(self):
        for name in (
            "sonarr-init.sh",
            "radarr-init.sh",
            "lidarr-init.sh",
            "prowlarr-init.sh",
        ):
            text = self.scripts()[name]
            self.assertIn('"authenticationRequired":"enabled"', text)
            self.assertIn("NYAMS_ADMIN_PASSWORD", text)

    def test_qbittorrent_whitelist_disabled(self):
        text = self.scripts()["qbittorrent-init.sh"]
        self.assertIn("AuthSubnetWhitelistEnabled' 'false'", text)
        self.assertIn("pbkdf2_hmac", text)

    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    def test_scripts_are_valid_bash(self):
        for path in sorted((TEMPLATES / "scripts").glob("*.sh")):
            result = subprocess.run(
                ["bash", "-n", str(path)], capture_output=True, text=True
            )
            self.assertEqual(result.returncode, 0, f"{path.name}: {result.stderr}")


class HtmlTemplateTests(unittest.TestCase):
    def test_dashboard(self):
        text = (TEMPLATES / "dashboard.html").read_text()
        self.assertIn("if (!dialog.open) dialog.showModal();", text)
        self.assertIn('aria-current="page"', text)
        self.assertIn("prefers-color-scheme: dark", text)
        self.assertIn("prefers-reduced-motion", text)
        self.assertIn("<noscript>", text)
        self.assertIn("'assertive'", text)
        self.assertIn("not health-checked by NYAMS", text)
        # Switch target at least 24px tall; no text below 11px.
        self.assertRegex(text, r"\.service-switch \{ width: 42px; height: 26px;")
        sizes = [int(s) for s in re.findall(r"font-size: (\d+)px", text)]
        self.assertGreaterEqual(min(sizes), 11)

    def test_setup(self):
        text = (TEMPLATES / "setup.html").read_text()
        self.assertIn('placeholder="e.g. http://127.0.0.1:8080…"', text)
        self.assertNotIn('placeholder="e.g. http://host.containers.internal', text)
        self.assertIn("host networking", text)
        self.assertIn('id="hint-PUID"', text)
        self.assertIn('aria-describedby="hint-PUID"', text)
        self.assertIn('id="hint-TZ"', text)
        self.assertIn("password-toggle", text)
        self.assertIn('id="review-details"', text)
        self.assertIn("NYAMS_ADMIN_PASSWORD", text)
        self.assertIn("<noscript>", text)
        self.assertIn('aria-live="assertive"', text)
        self.assertIn("prefers-color-scheme: dark", text)

    def test_readme_documents_admin_password(self):
        text = (ROOT / "README.md").read_text()
        self.assertIn("NYAMS_ADMIN_PASSWORD", text)
        self.assertIn("127.0.0.1", text)
        self.assertIn("WATCHTOWER_LABEL_ENABLE=true", text)


if __name__ == "__main__":
    unittest.main()
