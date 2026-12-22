"""0.1.3 regression tests: login origin, autostart, lazy console, errors."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nyams.autostart import render_unit, unit_path
from nyams.integrations import _check_response, _scrub
from nyams.management import _origin_ok


class H(dict):
    def get(self, k, d=None):
        return super().get(k, d)


def test_origin_loopback_spellings():
    assert _origin_ok(H(Host="127.0.0.1:8765", Origin="http://localhost:8765",
                        **{"Sec-Fetch-Site": "cross-site"}), 8765)
    assert _origin_ok(H(Host="localhost:8765", Origin="http://127.0.0.1:8765"), 8765)
    assert _origin_ok(H(Host="127.0.0.1:8765"), 8765)
    assert _origin_ok(H(Host="127.0.0.1:8765", **{"Sec-Fetch-Site": "none"}), 8765)


def test_origin_rejects():
    for origin in ("http://evil.example:8765", "http://127.0.0.1:9999",
                   "https://127.0.0.1:8765", "null",
                   "http://localhost@evil.example:8765",
                   "http://127.0.0.1:8765/path"):
        assert not _origin_ok(H(Host="127.0.0.1:8765", Origin=origin), 8765), origin
    assert not _origin_ok(H(Host="192.168.1.5:8765",
                            Origin="http://127.0.0.1:8765"), 8765)
    assert _origin_ok(H(Host="192.168.1.5:8765",
                        Origin="http://192.168.1.5:8765"), 8765)
    assert not _origin_ok(H(Host="127.0.0.1:8765",
                            **{"Sec-Fetch-Site": "cross-site"}), 8765)


def test_unit_render():
    unit = render_unit("/usr/bin/nyams")
    assert "ExecStart=/usr/bin/nyams dashboard --no-browser" in unit
    assert "WantedBy=default.target" in unit and "--port" not in unit
    assert '"/home/a b/nyams"' in render_unit("/home/a b/nyams")
    assert "%%" in render_unit("/home/100%/nyams")
    assert unit_path().name == "nyams-dashboard.service"


def test_console_emoji_disabled():
    from nyams._console import console
    assert console._get()._emoji is False
    console.print("[green]ok :warning:[/green]")


def test_http_error_detail_scrubbed():
    class Resp:
        status_code = 400
        text = '[{"errorMessage":"Unable to connect apikey=SECRETKEY123"}]'
    try:
        _check_response(Resp(), "PUT", "/api/v3/downloadclient", ("SECRETKEY123",))
        raise AssertionError("expected HTTPError")
    except Exception as exc:
        msg = str(exc)
        assert "PUT /api/v3/downloadclient -> HTTP 400" in msg
        assert "SECRETKEY123" not in msg


def test_scrub():
    assert "hunter2" not in _scrub("pw hunter2 apikey=abc123", ("hunter2",))


def test_dashboard_import_is_light():
    # management must not pull rich/typer/requests at import time.
    import subprocess
    code = ("import sys; sys.path.insert(0, 'src'); import nyams.management; "
            "bad=[m for m in ('rich','typer','requests') if m in sys.modules]; "
            "print(bad); raise SystemExit(1 if bad else 0)")
    result = subprocess.run([sys.executable, "-c", code],
                            cwd=Path(__file__).resolve().parents[1],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
