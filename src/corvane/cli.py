"""``corvane setup``, ``corvane mcp`` and ``corvane api``."""

from __future__ import annotations

import argparse
import sys

from corvane.config import Settings

# Fictional demo accounts from db/seed.sql.
DEMO_USERS = {"sam": "support", "riya": "support", "fern": "finance", "ada": "admin"}


def mcp_app(settings: Settings, url: str) -> object:
    """DNS rebinding protection stays on; only the configured address and loopback are valid."""
    from urllib.parse import urlsplit

    from mcp.server.transport_security import TransportSecuritySettings

    from corvane.database import Gateway
    from corvane.tools import build_server

    gateway = Gateway(settings.mcp_database_url.get_secret_value())
    server = build_server(settings, gateway, url)
    port = urlsplit(url).port
    hosts = {urlsplit(settings.mcp_url).netloc, f"127.0.0.1:{port}", f"localhost:{port}"}
    security = TransportSecuritySettings(allowed_hosts=sorted(hosts))
    return server.streamable_http_app(
        stateless_http=True, json_response=True, transport_security=security
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="corvane")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("setup", help="create schema, data, login roles and demo passwords")
    for name, port in (("mcp", 8001), ("api", 8000)):
        command = commands.add_parser(name)
        command.add_argument("--host", default="127.0.0.1")
        command.add_argument("--port", type=int, default=port)
    args = parser.parse_args(argv)
    settings = Settings()

    if args.command == "setup":
        import secrets

        from corvane.database import setup
        from corvane.identity import hash_password

        passwords = {user: secrets.token_urlsafe(12) for user in DEMO_USERS}
        try:
            created = setup(
                settings.admin_database_url.get_secret_value(),
                settings.api_db_password.get_secret_value(),
                settings.mcp_db_password.get_secret_value(),
                {user: hash_password(password) for user, password in passwords.items()},
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print("database ready")
        # Shown once, on the run that sets them. Later runs keep existing passwords.
        for user in created:
            print(f"demo password for {user} ({DEMO_USERS[user]}): {passwords[user]}")
        return 0

    import uvicorn

    from corvane.logs import configure_logging

    configure_logging()
    if args.command == "mcp":
        url = f"http://{args.host}:{args.port}/mcp"
        uvicorn.run(mcp_app(settings, url), host=args.host, port=args.port)  # type: ignore[arg-type]
    else:
        uvicorn.run("corvane.api:create_app", factory=True, host=args.host, port=args.port)
    return 0
