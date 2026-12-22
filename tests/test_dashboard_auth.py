"""Dashboard: fixed port, password login, no token URL, layout regression."""
import http.client
import json
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nyams import management as mgmt


@pytest.fixture()
def server(monkeypatch, tmp_path):
    (tmp_path / ".env").write_text(
        'NYAMS_ADMIN_USERNAME="admin"\nNYAMS_ADMIN_PASSWORD="correct horse"\n')
    monkeypatch.setattr(mgmt, "get_install_path", lambda: tmp_path)
    monkeypatch.setitem(mgmt.settings, "NYAMS_DASHBOARD_HOST", "127.0.0.1")
    monkeypatch.setattr(mgmt, "_snapshot", lambda: {"ok": True})
    srv = mgmt.create_dashboard_server(port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def req(srv, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), data


def login(srv, password="correct horse", username="admin"):
    body = urllib.parse.urlencode({"username": username, "password": password})
    return req(srv, "POST", "/login", body,
               {"Content-Type": "application/x-www-form-urlencoded",
                "Origin": f"http://127.0.0.1:{srv.server_address[1]}"})


def cookie_from(headers):
    return headers["Set-Cookie"].split(";")[0]


def test_root_redirects_to_login_and_old_token_bookmark_too(server):
    for path in ("/", "/someOldRandomTokenHash123", "/configure"):
        status, headers, _ = req(server, "GET", path)
        assert status == 303 and headers["Location"] == "/login"


def test_api_requires_auth(server):
    status, _, body = req(server, "GET", "/api/state")
    assert status == 401 and b"Sign in" in body


def test_login_page_has_labelled_password_field(server):
    status, _, body = req(server, "GET", "/login")
    assert status == 200
    assert b'<label for="password">' in body
    assert b'autocomplete="current-password"' in body


def test_wrong_password_rejected_no_cookie(server):
    status, headers, body = login(server, password="nope")
    assert status == 401 and "Set-Cookie" not in headers
    assert b"Wrong username or password" in body


def test_login_sets_httponly_samesite_cookie_and_dashboard_at_root(server):
    status, headers, _ = login(server)
    assert status == 303 and headers["Location"] == "/"
    cookie = headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie
    status, _, body = req(server, "GET", "/", headers={"Cookie": cookie_from(headers)})
    assert status == 200 and b"NYAMS" in body
    assert b"{{CSRF}}" not in body and b"{{TOKEN}}" not in body
    status, _, body = req(server, "GET", "/api/state", headers={"Cookie": cookie_from(headers)})
    assert status == 200 and json.loads(body) == {"ok": True}


def test_login_rate_limited(server):
    for _ in range(mgmt.LOGIN_MAX_FAILURES):
        assert login(server, password="bad")[0] == 401
    status, headers, _ = login(server)  # even correct password is throttled
    assert status == 429 and "Retry-After" in headers


def test_logout_invalidates_session(server):
    _, headers, _ = login(server)
    cookie = cookie_from(headers)
    _, _, body = req(server, "GET", "/", headers={"Cookie": cookie})
    csrf = body.decode().split("const CSRF = '")[1].split("'")[0]
    status, _, _ = req(server, "POST", "/logout", json.dumps({"csrf": csrf}),
                       {"Content-Type": "application/json", "Cookie": cookie,
                        "Origin": f"http://127.0.0.1:{server.server_address[1]}"})
    assert status == 200
    assert req(server, "GET", "/api/state", headers={"Cookie": cookie})[0] == 401


def test_post_without_csrf_rejected(server):
    _, headers, _ = login(server)
    status, _, _ = req(server, "POST", "/logout", json.dumps({"csrf": "x"}),
                       {"Content-Type": "application/json",
                        "Cookie": cookie_from(headers),
                        "Origin": f"http://127.0.0.1:{server.server_address[1]}"})
    assert status == 403


def test_missing_password_generated_and_persisted(monkeypatch, tmp_path):
    monkeypatch.setattr(mgmt, "get_install_path", lambda: tmp_path)
    monkeypatch.setitem(mgmt.settings, "NYAMS_ADMIN_PASSWORD", "")
    user, password, generated = mgmt._dashboard_credentials()
    assert user == "admin" and generated and len(password) >= 24
    assert password in (tmp_path / ".env").read_text()
    # second call keeps it (existing installs migrate smoothly)
    assert mgmt._dashboard_credentials()[1] == password


def test_busy_fixed_port_errors_instead_of_random_fallback(monkeypatch, tmp_path):
    (tmp_path / ".env").write_text('NYAMS_ADMIN_PASSWORD="pw"\n')
    monkeypatch.setattr(mgmt, "get_install_path", lambda: tmp_path)
    first = mgmt.create_dashboard_server(port=0)
    try:
        with pytest.raises(OSError):
            mgmt.create_dashboard_server(port=first.server_address[1])
    finally:
        first.server_close()


def test_default_port_is_8765_from_config():
    from nyams.config import DEFAULTS
    assert DEFAULTS["NYAMS_DASHBOARD_PORT"] == 8765


def test_service_readings_wrap_instead_of_overlapping_status():
    html = (Path(mgmt.__file__).parent / "templates" / "dashboard.html").read_text()
    assert ".service-readings span { white-space: nowrap; }" not in html
    assert "overflow-wrap: anywhere" in html
    # two-column stacking kicks in before the 5-column row can squeeze
    assert "@media (max-width: 1240px)" in html
    assert 'grid-template-areas: "top state" "meta actions" "readings actions"' in html
