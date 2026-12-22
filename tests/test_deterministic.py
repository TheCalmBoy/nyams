"""Deterministic generation: same config -> same bytes; image pins."""

import hashlib
import os
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from test_install_management import make_installer  # noqa: E402

from nyams import config as config_mod  # noqa: E402
from nyams import envfile, images, utils  # noqa: E402

DIGEST = "sha256:" + "a" * 64


def test_env_rendering_is_insertion_order_independent():
    a = {"B_KEY": "2", "A_KEY": "1", "USE_VPN": True}
    b = {"USE_VPN": True, "A_KEY": "1", "B_KEY": "2"}
    assert envfile._env_content(a, "") == envfile._env_content(b, "")
    assert envfile._env_content(a, "").splitlines()[0].startswith("A_KEY=")
    # Unknown keys/comments preserved after the sorted known keys.
    out = envfile._env_content(a, "# keep me\nUNKNOWN_KEY=zzz\n")
    assert out.endswith('# keep me\nUNKNOWN_KEY=zzz\n')


def test_compose_rendering_is_byte_stable_and_sorted(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.custom_services = {
        "zeta": {"restart": "unless-stopped", "image": "example/zeta:1"},
        "alpha": {"image": "example/alpha:1", "restart": "unless-stopped"},
    }
    inst.save_files()
    first = (inst.install_path / "podman-compose.yml").read_bytes()
    # Same services, opposite key/service insertion order.
    inst.custom_services = {
        "alpha": {"restart": "unless-stopped", "image": "example/alpha:1"},
        "zeta": {"image": "example/zeta:1", "restart": "unless-stopped"},
    }
    inst.save_files()
    second = (inst.install_path / "podman-compose.yml").read_bytes()
    assert first == second
    services = list(yaml.safe_load(first)["services"])
    assert services == sorted(services)


def test_image_override_applied_on_save(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.config["NYAMS_IMAGE_OVERRIDES"] = (
        f"sonarr=lscr.io/linuxserver/sonarr@{DIGEST},"
        "jellyfin=lscr.io/linuxserver/jellyfin:10.10.7"
    )
    inst.save_files()
    compose = yaml.safe_load((inst.install_path / "podman-compose.yml").read_text())
    assert compose["services"]["sonarr"]["image"].endswith("@" + DIGEST)
    assert compose["services"]["jellyfin"]["image"].endswith(":10.10.7")
    # Persisted in .env so the pin survives re-saves/restarts.
    assert "NYAMS_IMAGE_OVERRIDES" in (inst.install_path / ".env").read_text()


def test_image_override_validation():
    assert images.parse_image_overrides("") == {}
    assert list(images.parse_image_overrides(
        "sonarr=example/sonarr:1,jellyfin=example/jellyfin:2")) == ["jellyfin", "sonarr"]
    for bad in (
        "sonarr",                       # no =
        "sonarr=",                      # empty image
        "sonarr=-evil",                 # flag injection / bad repo
        "sonarr=Example/Sonarr:1",      # uppercase repository
        "sonarr=example/sonarr@sha256:xyz",  # bad digest
        "sonarr=example/sonarr:${TAG}",  # interpolation
        "sonarr=example/a:1,sonarr=example/b:2",  # duplicate
    ):
        with pytest.raises(ValueError):
            images.parse_image_overrides(bad)


def test_image_override_unknown_service_fails_save(tmp_path, monkeypatch):
    inst, _ = make_installer(tmp_path, monkeypatch)
    inst.config["NYAMS_IMAGE_OVERRIDES"] = "sonarrr=example/sonarr:1"
    with pytest.raises(ValueError, match="unknown service"):
        inst.save_files()
    assert not (inst.install_path / "podman-compose.yml").exists()


def test_image_override_disabled_service_warns_not_fails():
    compose = {"services": {"sonarr": {"image": "example/sonarr:latest"}}}
    warnings = images.apply_image_overrides(
        compose, "lidarr=example/lidarr:1", {"sonarr", "lidarr"})
    assert warnings and "lidarr" in warnings[0]
    assert compose["services"]["sonarr"]["image"].endswith(":latest")


def test_image_overrides_process_env_wins(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text('NYAMS_IMAGE_OVERRIDES="sonarr=example/sonarr:1"\n')
    monkeypatch.setenv("NYAMS_IMAGE_OVERRIDES", "sonarr=example/sonarr:2")
    cfg = config_mod.load_config(env_file=env)
    assert cfg["NYAMS_IMAGE_OVERRIDES"] == "sonarr=example/sonarr:2"
    monkeypatch.delenv("NYAMS_IMAGE_OVERRIDES")
    cfg = config_mod.load_config(env_file=env)
    assert cfg["NYAMS_IMAGE_OVERRIDES"] == "sonarr=example/sonarr:1"


def test_backup_reproducible_under_source_date_epoch(tmp_path, monkeypatch):
    # Reuse the backup fixtures' shape without importing pytest fixtures:
    # build an install tree and stub container stop/start.
    install = tmp_path / "nyams"
    (install / "config" / "sonarr").mkdir(parents=True)
    (install / "podman-compose.yml").write_text("services: {}\n")
    (install / ".env").write_text("A=1\n")
    data = install / "config" / "sonarr" / "db"
    data.write_text("same content")
    monkeypatch.setattr(utils, "get_install_path", lambda: install)
    monkeypatch.setattr(utils, "stop_containers", lambda: True)
    monkeypatch.setattr(utils, "start_containers", lambda: True)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")

    digests = []
    for mtime in (1_600_000_000, 1_700_000_000):
        os.utime(data, (mtime, mtime))
        os.utime(install / ".env", (mtime, mtime))
        dest = tmp_path / f"out{mtime}"
        assert utils.backup_data(str(dest)) is True
        archive = next(dest.glob("nyams_backup_*.tar.gz"))
        digests.append(hashlib.sha256(archive.read_bytes()).hexdigest())
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                assert member.mtime == 1700000000
                assert (member.uid, member.gid, member.uname, member.gname) == (0, 0, "", "")
    assert digests[0] == digests[1]


def test_backup_rejects_invalid_source_date_epoch(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-a-number")
    assert utils.backup_data(str(tmp_path)) is False
    assert not list(tmp_path.glob("nyams_backup_*"))
