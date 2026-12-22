"""The god-file extractions are verbatim moves with re-exports.

These tests pin the new homes and the old import paths so the split
cannot silently break callers (management, install, existing tests).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nyams import custom_services, envfile, install, management, parse, wizard  # noqa: E402


def test_envfile_is_the_write_path():
    assert install._atomic_write is envfile._atomic_write
    assert install._env_content is envfile._env_content
    assert install.ensure_admin_password is envfile.ensure_admin_password
    cfg = {"NYAMS_ADMIN_PASSWORD": "", "NYAMS_ADMIN_USERNAME": ""}
    generated = envfile.ensure_admin_password(cfg)
    assert generated and generated != "changeme"
    assert cfg["NYAMS_ADMIN_USERNAME"] == "admin"
    assert envfile.ensure_admin_password(cfg) == generated  # stable


def test_parse_helpers_moved_and_reexported():
    for name in ("_token_expired", "_json_lines", "_parse_percent",
                 "_parse_used_bytes", "_host_memory_bytes", "_published_host_port"):
        assert getattr(management, name) is getattr(parse, name)
    assert parse._parse_percent(" 12.5% ") == 12.5
    assert parse._parse_used_bytes("1.5GiB") == int(1.5 * 1024**3)
    assert parse._json_lines('{"a": 1}\nnot json\n{"b": 2}') == [{"a": 1}, {"b": 2}]
    assert parse._published_host_port({"ports": ["127.0.0.1:8096:8096"]}) == 8096
    assert parse._token_expired(100.0, now=100.0) is True
    assert parse._token_expired(None, now=10**12) is False


def test_custom_service_validator_moved_and_reexported():
    assert wizard.validate_custom_services is custom_services.validate_custom_services
    assert wizard.CONTAINER_NAME_RE is custom_services.CONTAINER_NAME_RE
    assert wizard.MANAGED_SERVICES is custom_services.MANAGED_SERVICES
    ok = {"mine": {"image": "example/mine:1", "ports": ["127.0.0.1:8080:80"]}}
    assert custom_services.validate_custom_services(ok) == ok
