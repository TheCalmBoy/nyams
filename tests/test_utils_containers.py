"""Regression tests for containers/utils/doctor/vpn/main exit codes.

Fake podman on PATH + temp dirs only; no real containers or network
(requests/podman exec are monkeypatched where needed).
"""

import io
import json
import os
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
from rich.console import Console

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nyams import containers, doctor, utils, vpn  # noqa: E402
from nyams.config import settings  # noqa: E402


@pytest.fixture
def out(monkeypatch):
    """Capture Rich output from every module under test."""
    buf = io.StringIO()
    console = Console(file=buf, width=200)
    for mod in (containers, utils, doctor, vpn):
        monkeypatch.setattr(mod, "console", console)
    return buf


@pytest.fixture
def install(tmp_path, monkeypatch):
    """A marked NYAMS install dir + media dir in a temp tree."""
    root = tmp_path / "home"
    install = root / ".config" / "nyams"
    media = root / "media" / "nyams"
    (install / "config" / "sonarr").mkdir(parents=True)
    media.mkdir(parents=True)
    (install / "podman-compose.yml").write_text(
        "services:\n  sonarr:\n    image: x\n    ports:\n      - '127.0.0.1:18989:8989'\n"
    )
    (install / ".env").write_text("SONARR_API_KEY=secret\n")
    os.chmod(install / ".env", 0o600)
    (install / "config" / "sonarr" / "media-database.db").write_text("db")
    (media / "movie.mkv").write_text("film")
    monkeypatch.setattr(containers, "INSTALL_PATH", install)
    monkeypatch.setattr(doctor, "INSTALL_PATH", install)
    monkeypatch.setitem(settings, "MEDIA_DIRECTORY", media)
    monkeypatch.setitem(settings, "INSTALL_DIRECTORY", install)
    monkeypatch.setitem(settings, "PODMAN_SOCK", "")
    return install


@pytest.fixture
def fake_podman(tmp_path, monkeypatch):
    """Fake podman/podman-compose logging argv; exit code via env var file."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "podman.log"
    script = (
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"open({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "code = int(os.environ.get('FAKE_PODMAN_EXIT', '0'))\n"
        "if code:\n"
        "    sys.stderr.write(os.environ.get('FAKE_PODMAN_STDERR', 'boom [red]markup[/red]'))\n"
        "if 'ps' in sys.argv and '--format' in sys.argv and 'json' in sys.argv:\n"
        "    print(os.environ.get('FAKE_PODMAN_PS_JSON', '[]'))\n"
        "elif sys.argv[1:3] == ['info', '--format']:\n"
        "    print('5.0.0')\n"
        "elif '--version' in sys.argv or sys.argv[1:] == ['compose', 'version']:\n"
        "    print('podman-compose 1.0')\n"
        "sys.exit(code)\n"
    )
    for name in ("podman", "podman-compose"):
        exe = bindir / name
        exe.write_text(script)
        exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    monkeypatch.delenv("FAKE_PODMAN_EXIT", raising=False)
    return log


def confirm_yes(monkeypatch, mod):
    monkeypatch.setattr(mod.Confirm, "ask", staticmethod(lambda *a, **k: True))


# --- CLI/container failure honesty -------------------------------------


def test_start_failure_returns_false_and_escapes_markup(
    install, fake_podman, out, monkeypatch
):
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")
    assert containers.start_containers() is False
    assert "boom" in out.getvalue()  # markup in stderr did not crash


def test_reconcile_only_full_or_arr_qbit_start_restart(monkeypatch):
    from nyams import integrations

    calls = []
    monkeypatch.setattr(
        integrations, "reconcile_qbittorrent", lambda cfg: calls.append(cfg)
    )
    monkeypatch.setattr(containers, "_compose_action", lambda *a, **k: True)

    assert containers.start_containers(["jellyfin"]) is True
    assert containers.restart_containers(["prowlarr", "bazarr"]) is True
    assert calls == []  # unrelated partial start/restart: no reconcile

    assert containers.start_containers() is True
    assert containers.restart_containers([]) is True
    assert containers.start_containers(["jellyfin", "sonarr"]) is True
    assert containers.restart_containers(["qbittorrent"]) is True
    assert containers.start_containers(["radarr"]) is True
    assert containers.restart_containers(["lidarr"]) is True
    assert len(calls) == 6

    monkeypatch.setattr(containers, "_compose_action", lambda *a, **k: False)
    assert containers.start_containers() is False
    assert len(calls) == 6  # failed start never reconciles


def test_podman_absent_no_traceback(install, out, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))  # empty dir: no podman
    assert containers.stop_containers() is False
    assert containers.restart_containers() is False
    assert containers.update_containers() is False
    assert containers.show_logs("sonarr") is False
    assert "not found" in out.getvalue()


def test_missing_compose_is_failure(tmp_path, monkeypatch, out):
    monkeypatch.setattr(containers, "INSTALL_PATH", tmp_path / "nope")
    assert containers.start_containers() is False
    assert containers.stop_containers() is False


def test_invalid_service_name_rejected(install, fake_podman, out):
    assert containers.start_containers(["--all"]) is False
    assert containers.show_logs("--all") is False
    assert not fake_podman.exists()  # never reached podman


def test_status_labels_null_and_failure(install, fake_podman, out, monkeypatch):
    monkeypatch.setenv(
        "FAKE_PODMAN_PS_JSON",
        json.dumps(
            [{"Labels": None, "Names": ["sonarr"], "Status": "Up", "State": "running", "Ports": None}]
        ),
    )
    assert containers.show_status() is True
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")
    assert containers.show_status() is False


def test_recycle_scoped_does_not_down_project(install, fake_podman, out):
    assert containers.recycle_containers(["sonarr"]) is True
    log = fake_podman.read_text()
    assert "down" not in log
    assert "rm -f sonarr" in log
    assert "up -d sonarr" in log


def test_recycle_full_downs_with_remove_orphans(install, fake_podman, out):
    assert containers.recycle_containers() is True
    log = fake_podman.read_text()
    assert "down --remove-orphans" in log
    assert "up -d --remove-orphans" in log


def test_recycle_stop_failure_aborts(install, fake_podman, out, monkeypatch):
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")
    assert containers.recycle_containers(["sonarr"]) is False
    assert "rm -f" not in fake_podman.read_text()


# --- destroy ------------------------------------------------------------


def test_destroy_refuses_home_and_root(install, fake_podman, out, monkeypatch):
    confirm_yes(monkeypatch, containers)
    monkeypatch.setitem(settings, "MEDIA_DIRECTORY", Path.home())
    assert containers.destroy_containers() is False
    assert install.exists()
    monkeypatch.setitem(settings, "MEDIA_DIRECTORY", Path("/"))
    assert containers.destroy_containers() is False
    assert install.exists()


def test_destroy_refuses_unmarked_dir(tmp_path, monkeypatch, out, fake_podman):
    install = tmp_path / "a" / "b" / "nyams"
    media = tmp_path / "a" / "b" / "media"
    install.mkdir(parents=True)
    media.mkdir(parents=True)
    (media / "precious.txt").write_text("x")
    monkeypatch.setattr(containers, "INSTALL_PATH", install)
    monkeypatch.setitem(settings, "MEDIA_DIRECTORY", media)
    monkeypatch.setitem(settings, "INSTALL_DIRECTORY", install)
    confirm_yes(monkeypatch, containers)
    assert containers.destroy_containers() is False
    assert (media / "precious.txt").exists()


def test_destroy_prints_paths_and_deletes(install, fake_podman, out, monkeypatch):
    confirm_yes(monkeypatch, containers)
    media = settings["MEDIA_DIRECTORY"]
    assert containers.destroy_containers() is True
    text = out.getvalue()
    assert str(install.resolve()) in text
    assert str(media.resolve()) in text
    assert not install.exists()
    assert not media.exists()


def test_destroy_compose_failure_keeps_files(
    install, fake_podman, out, monkeypatch
):
    confirm_yes(monkeypatch, containers)
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")
    assert containers.destroy_containers() is False
    assert install.exists()


# --- backup -------------------------------------------------------------


def test_backup_aborts_if_stop_fails(install, fake_podman, out, monkeypatch):
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")
    assert utils.backup_data() is False
    assert not list(install.rglob("nyams_backup_*"))


def test_backup_0600_checksum_exact_ignores_and_secrets_warning(
    install, fake_podman, out
):
    (install / "backups").mkdir()
    (install / "backups" / "old.tar.gz").write_text("old")
    link = install / "config" / "link-to-env"
    link.symlink_to(install / ".env")
    assert utils.backup_data() is True
    archives = list((install / "backups").glob("nyams_backup_*.tar.gz"))
    assert len(archives) == 1
    archive = archives[0]
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert "plaintext" in out.getvalue()
    with tarfile.open(archive) as tar:
        names = tar.getnames()
    # exact ignores: media-database.db kept, backups/ and media/ excluded
    assert "config/sonarr/media-database.db" in names
    assert ".env" in names
    assert not any(n.startswith("backups/") for n in names)
    assert not any(n.startswith("media/") for n in names)
    assert "config/link-to-env" not in names  # symlink not followed
    assert utils.verify_backup(str(archive)) is True
    assert utils.list_backups() is True


def test_backup_include_external_media(install, fake_podman, out):
    assert utils.backup_data(include_media=True) is True
    archive = next((install / "backups").glob("nyams_backup_full_*.tar.gz"))
    with tarfile.open(archive) as tar:
        assert "media/movie.mkv" in tar.getnames()


def test_verify_detects_tampering(install, fake_podman, out):
    assert utils.backup_data() is True
    archive = next((install / "backups").glob("nyams_backup_*.tar.gz"))
    with open(archive, "ab") as f:
        f.write(b"tamper")
    assert utils.verify_backup(str(archive)) is False


# --- restore ------------------------------------------------------------


def _make_tar(path: Path, members: dict[str, bytes], extra=None):
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if extra:
            extra(tar)


def test_restore_rejects_tar_slip_and_does_not_start(
    install, fake_podman, out, monkeypatch, tmp_path
):
    confirm_yes(monkeypatch, utils)
    evil = tmp_path / "evil.tar.gz"
    _make_tar(
        evil,
        {"podman-compose.yml": b"services: {}\n", "../escape.txt": b"x"},
    )
    assert utils.restore_data(str(evil)) is False
    assert not (tmp_path / "escape.txt").exists()
    assert (install / ".env").exists()  # untouched
    log = fake_podman.read_text() if fake_podman.exists() else ""
    assert "up" not in log  # never started


def test_restore_rejects_symlink_member(
    install, fake_podman, out, monkeypatch, tmp_path
):
    confirm_yes(monkeypatch, utils)
    evil = tmp_path / "evil2.tar.gz"

    def add_link(tar):
        info = tarfile.TarInfo("config/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc"
        tar.addfile(info)

    _make_tar(evil, {"podman-compose.yml": b"services: {}\n"}, add_link)
    assert utils.restore_data(str(evil)) is False
    assert (install / ".env").exists()


def test_restore_rejects_zip_slip(install, fake_podman, out, monkeypatch, tmp_path):
    confirm_yes(monkeypatch, utils)
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("podman-compose.yml", "services: {}\n")
        zf.writestr("../../escape.txt", "x")
    assert utils.restore_data(str(evil)) is False
    assert (install / ".env").exists()


def test_restore_success_swaps_chmods_and_snapshots(
    install, fake_podman, out, monkeypatch, tmp_path
):
    confirm_yes(monkeypatch, utils)
    good = tmp_path / "good.tar.gz"
    _make_tar(
        good,
        {
            "podman-compose.yml": b"services:\n  sonarr:\n    image: x\n",
            ".env": b"NEW=1\n",
            "config/sonarr/x.db": b"db",
        },
    )
    assert utils.restore_data(str(good)) is True
    assert (install / ".env").read_text() == "NEW=1\n"
    assert stat.S_IMODE((install / ".env").stat().st_mode) == 0o600
    snapshots = list(install.parent.glob(".nyams-pre-restore-*"))
    assert len(snapshots) == 1
    assert (snapshots[0] / ".env").read_text() == "SONARR_API_KEY=secret\n"
    assert "up -d" in fake_podman.read_text()  # started only after success


def test_restore_bad_compose_yaml_refused(
    install, fake_podman, out, monkeypatch, tmp_path
):
    confirm_yes(monkeypatch, utils)
    bad = tmp_path / "bad.tar.gz"
    _make_tar(bad, {"podman-compose.yml": b"services: [unclosed\n", ".env": b"X=1\n"})
    assert utils.restore_data(str(bad)) is False
    assert (install / ".env").read_text() == "SONARR_API_KEY=secret\n"


def test_restore_missing_file(install, out):
    assert utils.restore_data("/nonexistent/backup.tar.gz") is False


# --- doctor -------------------------------------------------------------


def test_doctor_healthy(install, fake_podman, out, monkeypatch, tmp_path):
    sock = tmp_path / "podman.sock"
    import socket as socket_mod

    srv = socket_mod.socket(socket_mod.AF_UNIX)
    srv.bind(str(sock))
    try:
        monkeypatch.setitem(settings, "PODMAN_SOCK", str(sock))
        monkeypatch.setitem(settings, "PUID", os.getuid())
        assert doctor.run_doctor() is True
    finally:
        srv.close()
    assert "PASS" in out.getvalue()


def test_doctor_regular_file_socket_fails(
    install, fake_podman, out, monkeypatch, tmp_path
):
    fake_sock = tmp_path / "podman.sock"
    fake_sock.write_text("not a socket")
    monkeypatch.setitem(settings, "PODMAN_SOCK", str(fake_sock))
    assert doctor.run_doctor() is False
    assert "not a socket" in out.getvalue()


def test_doctor_broken_compose_provider_fails(
    install, fake_podman, out, monkeypatch
):
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")
    assert doctor.run_doctor() is False


def test_doctor_podman_absent_fails(install, out, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert doctor.run_doctor() is False


def test_doctor_env_perms_and_ports_reported(install, fake_podman, out):
    os.chmod(install / ".env", 0o644)
    doctor.run_doctor()
    text = out.getvalue()
    assert "chmod 600" in text
    assert "18989" in text  # published port from compose


# --- vpn ----------------------------------------------------------------


def test_vpn_rejects_invalid_ip():
    assert vpn._valid_ipv4("999.999.999.999") is None
    assert vpn._valid_ipv4("1.2.3.4") == "1.2.3.4"
    assert vpn._valid_ipv4("::1") is None


def test_vpn_same_ip_is_failure(out, monkeypatch):
    monkeypatch.setattr(vpn, "get_ip_with_retries", lambda ctx="local": "1.2.3.4")
    monkeypatch.setattr(vpn, "get_country", lambda ip, ctx="local": "XX")
    monkeypatch.setattr(vpn, "_container_state", lambda name: "running")
    assert vpn.check_vpn() is False


def test_vpn_different_ip_honest_wording(out, monkeypatch):
    ips = {"local": "1.2.3.4", "qbittorrent": "5.6.7.8"}
    monkeypatch.setattr(vpn, "get_ip_with_retries", lambda ctx="local": ips[ctx])
    monkeypatch.setattr(vpn, "get_country", lambda ip, ctx="local": "XX")
    monkeypatch.setattr(vpn, "_container_state", lambda name: "running")
    assert vpn.check_vpn() is True
    text = out.getvalue()
    assert "not proof" in text
    assert "IPv6" in text


def test_vpn_container_down_is_failure(out, monkeypatch):
    monkeypatch.setattr(vpn, "get_ip_with_retries", lambda ctx="local": "1.2.3.4")
    monkeypatch.setattr(vpn, "get_country", lambda ip, ctx="local": "XX")
    monkeypatch.setattr(
        vpn, "_container_state", lambda name: "exited" if name == "qbittorrent" else "running"
    )
    assert vpn.check_vpn() is False
    assert "killswitch" in out.getvalue()


# --- CLI exit codes -----------------------------------------------------


def test_cli_exit_codes(install, fake_podman, monkeypatch):
    from typer.testing import CliRunner

    from nyams import main

    monkeypatch.setattr(main, "INSTALL_PATH", install)
    runner = CliRunner()
    assert runner.invoke(main.app, ["start"]).exit_code == 0
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")
    result = runner.invoke(main.app, ["start"])
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert runner.invoke(main.app, ["doctor"]).exit_code == 1
    assert runner.invoke(main.app, ["backup", "--list"]).exit_code == 1  # none yet
    assert runner.invoke(main.app, ["restore", "/nope.tar.gz"]).exit_code == 1
