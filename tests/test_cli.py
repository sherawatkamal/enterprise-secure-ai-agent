import pytest

import corvane.cli
from conftest import PASSWORD
from corvane.cli import main


def test_setup_is_idempotent_and_checks_passwords(database, monkeypatch, capsys):
    from corvane.config import Settings

    good = Settings(
        _env_file=None,
        admin_database_url=database["admin"],
        api_db_password="api-password-for-tests",
        mcp_db_password="mcp-password-for-tests",
        demo_password=PASSWORD,
    )
    monkeypatch.setattr(corvane.cli, "Settings", lambda: good)
    assert main(["setup"]) == 0
    assert "demo users" in capsys.readouterr().out
    weak = good.model_copy(update={"api_db_password": good.api_db_password.__class__("short")})
    monkeypatch.setattr(corvane.cli, "Settings", lambda: weak)
    assert main(["setup"]) == 1


def test_servers_start_through_uvicorn(monkeypatch, settings):
    started = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: started.append((app, kw["port"])))
    monkeypatch.setattr(corvane.cli, "Settings", lambda: settings)
    assert main(["mcp", "--port", "9100"]) == main(["api"]) == 0
    assert started[0][1] == 9100
    assert started[1] == ("corvane.api:create_app", 8000)


def test_short_secrets_are_refused():
    from corvane.identity import AuthError, verify_user_token

    with pytest.raises(ValueError, match="32 characters"):
        verify_user_token("short", "x")
    with pytest.raises(AuthError):
        verify_user_token("s" * 40, "x")


def test_tool_server_refuses_unexpected_host_headers(settings):
    """DNS rebinding protection: even a valid token is refused through an unknown host name."""
    import httpx

    from conftest import SAM
    from corvane.identity import delegate

    token = delegate(settings.delegation_secret.get_secret_value(), SAM, 60)
    headers = {"Host": "evil.example", "Authorization": f"Bearer {token}"}
    assert httpx.post(settings.mcp_url, headers=headers, json={}).status_code == 421
