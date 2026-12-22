"""Regression tests for install/config/management/wizard hardening.

Fake data only: temp dirs, stubbed podman subprocess, no containers.
"""

from __future__ import annotations

import inspect
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from dotenv import dotenv_values

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nyams import config as config_mod  # noqa: E402
from nyams import install as install_mod  # noqa: E402
from nyams import management as mgmt  # noqa: E402
from nyams import wizard as wizard_mod  # noqa: E402
from nyams.install import Installer  # noqa: E402


# ---------------------------------------------------------------- helpers

def make_installer(tmp_path, monkeypatch, *, rootless=True, ps_names=""):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        if argv[:2] == ["podman", "info"]:
            return subprocess.CompletedProcess(argv, 0, "true\n" if rootless else "false\n", "")
        if argv[:2] == ["podman", "ps"]:
            return subprocess.CompletedProcess(argv, 0, ps_names, "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(install_mod.subprocess, "run", fake_run)
    inst = Installer.__new__(Installer)
    inst.os = "linux"
    inst.is_linux = True
    inst.is_windows = False
    inst.install_path = tmp_path / "nyams"
    inst.install_path.mkdir(parents=True, exist_ok=True)
    inst.config = dict(config_mod.DEFAULTS)
    inst.config.update(
        MEDIA_DIRECTORY=tmp_path / "media",
        INSTALL_DIRECTORY=inst.install_path,
        PUID=1000,
        PGID=1000,
        TZ="Europe/London",
        QBITTORRENT_LOCAL_ENABLED=True,
    )
    inst.custom_services_yaml = ""
    inst.custom_services = {}
    return inst, calls


def read_env(path):
    return {k: v for k, v in dotenv_values(path).items() if v is not None}


# ---------------------------------------------------------------- config

def test_watchtower_default_off_everywhere():
    assert config_mod.DEFAULTS["WATCHTOWER_ENABLED"] is False
    assert wizard_mod._FORM_DEFAULTS["WATCHTOWER_ENABLED"] is False
    page = wizard_mod._render_page("{{WATCHTOWER_ENABLED_CHECKED}}", {}, {}, "c", "n")
    assert page == ""  # unchecked by default


def test_timezone_detection(monkeypatch, tmp_path):
    monkeypatch.setenv("TZ", "Asia/Tehran")
    assert config_mod.detect_timezone() == "Asia/Tehran"
    monkeypatch.delenv("TZ")
    link = tmp_path / "localtime"
    zone = tmp_path / "zoneinfo" / "Europe" / "Paris"
    zone.parent.mkdir(parents=True)
    zone.touch()
    link.symlink_to(zone)
    assert config_mod.detect_timezone(localtime_path=link) == "Europe/Paris"
    assert config_mod.detect_timezone(localtime_path=tmp_path / "missing") == "UTC"


def test_load_config_admin_password_and_dollar_unescape(tmp_path):
    env = tmp_path / ".env"
    env.write_text('NYAMS_ADMIN_PASSWORD="pa$$word #1"\nWATCHTOWER_ENABLED=true\n')
    cfg = config_mod.load_config(env_file=env)
    assert cfg["NYAMS_ADMIN_PASSWORD"] == "pa$word #1"
    assert cfg["WATCHTOWER_ENABLED"] is True  # explicit opt-in preserved


# ---------------------------------------------------------------- save_files

def test_admin_password_generated_persisted_and_stable(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.save_files()
    first = read_env(inst.install_path / ".env")["NYAMS_ADMIN_PASSWORD"]
    assert len(first) >= 24 and first != "changeme"
    assert inst.config["NYAMS_ADMIN_PASSWORD"] == first
    # Second save (e.g. toggle) with the loaded value keeps it.
    inst2, _ = make_installer(tmp_path, monkeypatch)
    inst2.config["NYAMS_ADMIN_PASSWORD"] = first
    inst2.save_files()
    assert read_env(inst.install_path / ".env")["NYAMS_ADMIN_PASSWORD"] == first


def test_admin_password_changeme_replaced_user_value_kept(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.config["NYAMS_ADMIN_PASSWORD"] = "changeme"
    inst.save_files()
    assert read_env(inst.install_path / ".env")["NYAMS_ADMIN_PASSWORD"] != "changeme"
    inst.config["NYAMS_ADMIN_PASSWORD"] = "my-own-secret"
    inst.save_files()
    assert read_env(inst.install_path / ".env")["NYAMS_ADMIN_PASSWORD"] == "my-own-secret"


def test_env_quoting_preserves_unknown_and_mode_0600(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    (inst.install_path / ".env").write_text(
        "# my notes\nPROWLARR_HOST=example\nMY_SECRET=keep-me\nTZ=UTC\n"
    )
    inst.config["VPN_PASSWORD"] = 'pa$$ #hash "quoted" \\back'
    inst.save_files()
    env_path = inst.install_path / ".env"
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
    text = env_path.read_text()
    assert "PROWLARR_HOST=example" in text
    assert "MY_SECRET=keep-me" in text
    assert "# my notes" in text
    loaded = config_mod.load_config(env_file=env_path)
    assert loaded["VPN_PASSWORD"] == 'pa$$ #hash "quoted" \\back'
    assert loaded["TZ"] == "Europe/London"


def test_env_newline_injection_rejected_before_any_write(tmp_path, monkeypatch):
    inst, calls = make_installer(tmp_path, monkeypatch)
    (inst.install_path / ".env").write_text("ORIGINAL=1\n")
    inst.config["TZ"] = "UTC\nEVIL=1"
    with pytest.raises(ValueError):
        inst.save_files()
    assert (inst.install_path / ".env").read_text() == "ORIGINAL=1\n"
    assert not (inst.install_path / "podman-compose.yml").exists()
    assert not any(c[:2] == ["podman", "rm"] for c in calls)


def test_symlinked_env_refused_victim_untouched(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    (inst.install_path / ".env").symlink_to(victim)
    with pytest.raises((ValueError, OSError)):
        inst.save_files()
    assert victim.read_text() == "precious"


def test_custom_collision_validates_before_removing_containers(tmp_path, monkeypatch):
    inst, calls = make_installer(tmp_path, monkeypatch, ps_names="sonarr\n")
    (inst.install_path / "podman-compose.yml").write_text(
        yaml.dump({"services": {"sonarr": {"container_name": "sonarr"}}})
    )
    inst.config["SONARR_ENABLED"] = False  # sonarr would be removed...
    inst.custom_services = {"radarr": {"image": "example/app"}}  # ...but collision
    with pytest.raises(ValueError):
        inst.save_files()
    assert not any(c[:2] == ["podman", "rm"] for c in calls)


def test_save_failure_propagates(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.custom_services = {"evil": {"image": "x", "privileged": True}}
    with pytest.raises(ValueError):
        inst.save_files()


@pytest.mark.parametrize("service", [
    {"image": "x", "privileged": True},
    {"image": "x", "cap_add": ["SYS_ADMIN"]},
    {"image": "x", "devices": ["/dev/kvm"]},
    {"image": "x", "network_mode": "host"},
    {"image": "x", "network_mode": "service:gluetun"},
    {"image": "x", "pid": "host"},
    {"image": "x", "env_file": [".env"]},
    {"image": "x", "user": "0:0"},
    {"image": "x", "command": "sh -c id"},
    {"image": "x", "security_opt": ["label=disable"]},
    {"image": "x", "volumes_from": ["watchtower"]},
    {"image": "x", "extends": {"file": "/etc/passwd"}},
    {"image": "x", "cgroup": "host"},
    {"image": "x", "volumes": ["/:/host"]},
    {"image": "x", "volumes": ["~/.ssh:/ssh"]},
    {"image": "x", "volumes": ["/run/user/1000/podman/podman.sock:/sock"]},
    {"image": "x", "volumes": ["../escape:/data"]},
    {"image": "x", "volumes": [{"type": "bind", "source": "/etc", "target": "/etc"}]},
    {"image": "x", "environment": ["LEAK=${VPN_PASSWORD}"]},
    {"image": "x", "container_name": "--all"},
    {"image": "x", "container_name": "-rf"},
    {"build": "."},
    {"image": "x", "unknown_key": 1},
])
def test_custom_service_allowlist_rejects(tmp_path, monkeypatch, service):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.custom_services = {"evil": service}
    with pytest.raises(ValueError):
        inst.save_files()


def test_custom_service_legit_accepted(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    media = str(inst.config["MEDIA_DIRECTORY"])
    inst.custom_services = {"myapp": {
        "image": "docker.io/example/myapp:1.2.3",
        "container_name": "myapp",
        "restart": "unless-stopped",
        "ports": ["127.0.0.1:9999:8080"],
        "environment": ["TZ=${TZ}", "MODE=fast"],
        "volumes": [f"{media}/movies:/movies:ro", "myapp-data:/data",
                    "./config/myapp:/config"],
    }}
    inst.save_files()
    compose = yaml.safe_load((inst.install_path / "podman-compose.yml").read_text())
    assert "myapp" in compose["services"]
    assert stat.S_IMODE((inst.install_path / "podman-compose.yml").stat().st_mode) == 0o600


def test_wizard_custom_validation_matches(tmp_path):
    payload = _wizard_payload(tmp_path)
    payload["CUSTOM_SERVICES_YAML"] = (
        "services:\n  evil:\n    image: x\n    volumes: ['/:/host']\n"
    )
    result, errors = wizard_mod._validate_submission(payload, {}, {})
    assert result is None and "CUSTOM_SERVICES_YAML" in errors


def test_puid_rewrite_all_or_none_rootless(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch, rootless=True)
    inst.config.update(SEERR_ENABLED=True, UNPACKERR_ENABLED=True,
                       RECYCLARR_ENABLED=True, WATCHTOWER_ENABLED=True)
    inst.save_files()
    compose = yaml.safe_load((inst.install_path / "podman-compose.yml").read_text())
    for name, svc in compose["services"].items():
        env = svc.get("environment") or []
        items = env.items() if isinstance(env, dict) else (
            e.split("=", 1) for e in env if "=" in e)
        for key, value in items:
            if key in ("PUID", "PGID"):
                assert value == "0", f"{name} {key}={value}"
        if "user" in svc:
            assert svc["user"] == "0:0", name
    # Watchtower scoped to NYAMS-labelled services, gluetun/watchtower excluded.
    wt_env = compose["services"]["watchtower"]["environment"]
    wt_items = wt_env if isinstance(wt_env, dict) else dict(
        e.split("=", 1) for e in wt_env if "=" in e)
    assert str(wt_items.get("WATCHTOWER_LABEL_ENABLE")).lower() == "true"
    for name, svc in compose["services"].items():
        labels = svc.get("labels") or {}
        if isinstance(labels, list):
            labels = dict(x.split("=", 1) for x in labels if "=" in x)
        enabled = labels.get("com.centurylinklabs.watchtower.enable")
        if name in ("watchtower", "gluetun"):
            assert str(enabled).lower() != "true", name
        else:
            assert str(enabled).lower() == "true", name


def test_no_puid_rewrite_when_rootful(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch, rootless=False)
    inst.save_files()
    compose = yaml.safe_load((inst.install_path / "podman-compose.yml").read_text())
    assert "PUID=${PUID}" in compose["services"]["sonarr"]["environment"]


def test_no_duplicate_env_keys(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.config["USE_VPN"] = True
    inst.config["VPN_SERVICE"] = "example"
    inst.save_files()
    compose = yaml.safe_load((inst.install_path / "podman-compose.yml").read_text())
    for name, svc in compose["services"].items():
        env = svc.get("environment") or []
        if isinstance(env, list):
            keys = [e.split("=", 1)[0] for e in env if "=" in e]
            assert len(keys) == len(set(keys)), f"{name}: {keys}"


def test_create_directories_permissions(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.save_files()
    preexisting = inst.config["MEDIA_DIRECTORY"] / "movies"
    preexisting.mkdir(parents=True)
    preexisting.chmod(0o750)
    inst.create_directories()
    assert stat.S_IMODE(preexisting.stat().st_mode) == 0o750  # not stomped
    downloads = inst.config["MEDIA_DIRECTORY"] / "downloads"
    assert stat.S_IMODE(downloads.stat().st_mode) == 0o755
    assert stat.S_IMODE(inst.install_path.stat().st_mode) == 0o700
    svc_cfg = inst.install_path / "config" / "sonarr"
    assert stat.S_IMODE(svc_cfg.stat().st_mode) == 0o700


def test_remove_managed_containers_name_regex_and_label(tmp_path, monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        if argv[:2] == ["podman", "ps"]:
            return subprocess.CompletedProcess(argv, 0, "sonarr\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(install_mod.subprocess, "run", fake_run)
    Installer.remove_managed_containers(["--all", "sonarr", "not-managed"])
    rms = [c for c in calls if c[:2] == ["podman", "rm"]]
    assert rms == [["podman", "rm", "--force", "--", "sonarr"]]


# ---------------------------------------------------------------- wizard

def _wizard_payload(tmp_path):
    payload = {
        "PUID": "1000", "PGID": "1000", "TZ": "Europe/London",
        "MEDIA_DIRECTORY": str(tmp_path / "media"),
        "MEDIA_SERVICE": "jellyfin",
        "PROWLARR_ENABLED": True, "PROWLARR_MODE": "local",
        "WATCHTOWER_ENABLED": False, "SEERR_ENABLED": False,
        "UNPACKERR_ENABLED": False, "RECYCLARR_ENABLED": False,
        "USE_VPN": False, "CUSTOM_SERVICES_YAML": "",
    }
    for name in wizard_mod.SERVICE_MODES:
        payload[f"{name}_ENABLED"] = name in ("MEDIA_SERVER", "SONARR", "RADARR", "QBITTORRENT")
        payload[f"{name}_MODE"] = "local"
        payload[f"{name}_EXTERNAL_URL"] = ""
    return payload


def test_wizard_puid_validation_and_help(tmp_path):
    payload = _wizard_payload(tmp_path)
    payload["PUID"] = "-1"
    result, errors = wizard_mod._validate_submission(payload, {}, {})
    assert result is None and "PUID" in errors
    payload["PUID"] = "99999999999"
    result, errors = wizard_mod._validate_submission(payload, {}, {})
    assert result is None and "PUID" in errors
    page = wizard_mod._render_page("{{PUID_HELP}}|{{TZ_HELP}}", {}, {}, "c", "n")
    assert "id -u" in page and "timezone" in page.lower()


def test_wizard_rejects_control_chars(tmp_path):
    payload = _wizard_payload(tmp_path)
    payload["TZ"] = "UTC\nEVIL=1"
    result, errors = wizard_mod._validate_submission(payload, {}, {})
    assert result is None and "TZ" in errors


def test_apply_wizard_watchtower_default_and_socket_from_real_uid(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    submitted = {
        "PUID": 4242, "PGID": 4242, "TZ": "UTC",
        "MEDIA_SERVICE": "jellyfin",
        "MEDIA_DIRECTORY": str(tmp_path / "media"),
    }
    inst.apply_wizard_config(submitted)
    assert inst.config["WATCHTOWER_ENABLED"] is False
    if hasattr(os, "getuid"):
        assert inst.config["PODMAN_SOCK"] == (
            "/run/podman/podman.sock" if os.getuid() == 0
            else f"/run/user/{os.getuid()}/podman/podman.sock"
        )
    assert len(inst.config["NYAMS_ADMIN_PASSWORD"]) >= 24


# ---------------------------------------------------------------- management

def test_dashboard_binds_loopback_by_default():
    sig = inspect.signature(mgmt.serve_dashboard)
    assert sig.parameters["host"].default == "127.0.0.1"


def test_token_expiry_helper():
    assert mgmt._token_expired(expires_at=100.0, now=50.0) is False
    assert mgmt._token_expired(expires_at=100.0, now=150.0) is True
    assert mgmt._token_expired(expires_at=None, now=150.0) is False


def _snapshot_fixture(monkeypatch, tmp_path, containers, settings_extra=None):
    compose = {"services": {"sonarr": {"container_name": "sonarr"},
                            "radarr": {"container_name": "radarr"}}}
    monkeypatch.setattr(mgmt, "_load_compose", lambda: compose)
    monkeypatch.setattr(mgmt, "get_install_path", lambda: tmp_path)
    (tmp_path / "podman-compose.yml").write_text("services: {}\n")

    def fake_run(argv, timeout=25):
        if argv[:2] == ["podman", "ps"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(containers), "")
        return subprocess.CompletedProcess(argv, 0, "[]", "")

    monkeypatch.setattr(mgmt, "_run", fake_run)
    settings = dict(config_mod.DEFAULTS)
    settings.update(MEDIA_DIRECTORY=tmp_path / "media")
    if settings_extra:
        settings.update(settings_extra)
    monkeypatch.setattr(mgmt, "settings", settings)
    return mgmt._snapshot()


def test_health_math_zero_local_running_not_healthy(tmp_path, monkeypatch):
    snap = _snapshot_fixture(monkeypatch, tmp_path, [])
    summary = snap["summary"]
    assert summary["running"] == 0
    assert summary["local"] >= 2
    assert summary["stopped"] == summary["local"]
    assert summary["healthy"] is False
    assert summary["needsAttention"] == summary["stopped"]


def test_health_math_counts_only_enabled_local_running(tmp_path, monkeypatch):
    containers = [
        {"Names": ["sonarr"], "State": "running",
         "Labels": {"io.podman.compose.service": "sonarr"}},
        {"Names": ["radarr"], "State": "exited",
         "Labels": {"io.podman.compose.service": "radarr"}},
        # Disabled service still running must not inflate the count.
        {"Names": ["lidarr"], "State": "running",
         "Labels": {"io.podman.compose.service": "lidarr"}},
    ]
    snap = _snapshot_fixture(monkeypatch, tmp_path, containers,
                             {"LIDARR_ENABLED": False})
    assert snap["summary"]["running"] == 1
    assert snap["summary"]["healthy"] is False


def test_service_command_rejects_flag_container_name(monkeypatch):
    monkeypatch.setattr(mgmt, "_load_compose",
                        lambda: {"services": {"evil": {"container_name": "--all"}}})
    calls = []
    monkeypatch.setattr(mgmt, "_run",
                        lambda argv, timeout=25: calls.append(argv) or
                        subprocess.CompletedProcess(argv, 0, "", ""))
    with pytest.raises(ValueError):
        mgmt._service_command("evil", "pause")
    assert calls == []


def test_service_command_pause_label_checked(monkeypatch):
    monkeypatch.setattr(mgmt, "_load_compose",
                        lambda: {"services": {"sonarr": {"container_name": "sonarr"}}})
    calls = []

    def fake_run(argv, timeout=25):
        calls.append(list(argv))
        if argv[:2] == ["podman", "ps"]:
            # Container exists but is NOT in the nyams project.
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(mgmt, "_run", fake_run)
    with pytest.raises((ValueError, RuntimeError)):
        mgmt._service_command("sonarr", "pause")
    assert not any(c[:2] == ["podman", "pause"] for c in calls)


def test_setup_page_rendered_per_request(tmp_path, monkeypatch):
    monkeypatch.setattr(mgmt, "get_install_path", lambda: tmp_path)
    settings = dict(config_mod.DEFAULTS)
    settings.update(MEDIA_DIRECTORY=tmp_path / "media", TZ="Europe/London")
    monkeypatch.setattr(mgmt, "settings", settings)
    first = mgmt._setup_page("csrf", "nonce", "/route")
    settings["TZ"] = "Asia/Tehran"
    second = mgmt._setup_page("csrf", "nonce", "/route")
    assert "Europe/London" in first and "Asia/Tehran" in second
    assert "NYAMS_ADMIN_PASSWORD" not in second or "changeme" not in second


def test_pyproject_no_fake_app_target_and_bounds():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    assert "targets.app" not in text
    assert "pytest" in text
    for dep in ("python-dotenv", "pyyaml", "requests", "rich", "typer", "hatchling"):
        line = next(x for x in text.splitlines() if dep in x)
        assert "<" in line, line


def test_toggle_revalidates_tampered_custom_file_and_restores_settings(tmp_path, monkeypatch):
    (tmp_path / "custom-services.yml").write_text(
        "services:\n  evil:\n    image: x\n    privileged: true\n"
    )
    monkeypatch.setattr(mgmt, "get_install_path", lambda: tmp_path)
    settings = dict(config_mod.DEFAULTS)
    settings.update(MEDIA_DIRECTORY=tmp_path / "media", SONARR_ENABLED=True)
    monkeypatch.setattr(mgmt, "settings", settings)
    with pytest.raises(ValueError):
        mgmt._toggle_service("sonarr", False)
    assert settings["SONARR_ENABLED"] is True  # rolled back


def test_no_dead_cli_installer():
    """Setup lives in the dashboard; the old CLI installer chain is gone.

    Regression guard: Installer.run() had no caller, and it was the only
    path to the Podman/WSL/machine auto-install prompts the README used
    to claim. Do not re-add them without wiring a real entry point.
    """
    for name in (
        "run",
        "install_podman",
        "check_windows_virtualization",
        "ensure_podman_machine",
        "check_dependencies",
        "get_user_info",
    ):
        assert not hasattr(Installer, name), name
    # The live surface management.py actually uses stays.
    for name in ("apply_wizard_config", "save_files", "create_directories",
                 "enable_podman_socket", "remove_managed_containers"):
        assert hasattr(Installer, name), name
