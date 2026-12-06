"""The MCP tool server. Read-only tools; identity comes only from the verified bearer token."""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from corvane.config import Settings
from corvane.database import Gateway
from corvane.identity import AuthError, Identity, verify_delegation
from corvane.permissions import allowed

logger = logging.getLogger(__name__)


class ToolDenied(ToolError):
    """The acting user may not call this tool. The message reaches the caller."""


class DelegationVerifier:
    def __init__(self, secret: str) -> None:
        self.secret = secret

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            identity, claims = verify_delegation(self.secret, token)
        except AuthError:
            return None
        return AccessToken(
            token=token, client_id="corvane-api", scopes=["tools"], subject=identity.user_id,
            expires_at=int(claims["exp"]),  # type: ignore[call-overload]
            claims={"role": identity.role, "name": identity.username, "tool": claims["tool"],
                    "jti": claims["jti"]},
        )  # fmt: skip


def build_server(settings: Settings, gateway: Gateway, url: str) -> MCPServer[Any]:
    server: MCPServer[Any] = MCPServer(
        "corvane-tools",
        token_verifier=DelegationVerifier(settings.delegation_secret.get_secret_value()),
        auth=AuthSettings(
            issuer_url=url.rsplit("/", 1)[0],
            resource_server_url=url,
            required_scopes=["tools"],
            validate_token_resource=False,  # the verifier checks the audience claim itself
        ),
    )
    limit = settings.max_result_rows
    used: dict[str, float] = {}
    lock = threading.Lock()

    def run(tool: str, arguments: dict[str, Any], query: str, params: tuple[Any, ...]) -> list[Any]:
        token = get_access_token()
        if token is None or token.subject is None or token.claims is None:
            raise ToolDenied("no verified identity")
        identity = Identity(token.subject, token.claims["role"], token.claims.get("name", ""))
        if token.claims.get("tool") != tool:
            gateway.audit(
                identity, tool, "denied", "token issued for another tool", arguments, None
            )
            raise ToolDenied("token was issued for another tool")
        with lock:  # a delegation token serves exactly one call
            now = time.time()
            for jti in [j for j, expiry in used.items() if expiry < now]:
                del used[jti]
            if token.claims["jti"] in used:
                raise ToolDenied("token already used")
            used[token.claims["jti"]] = float(token.expires_at or now + 600)
        if not allowed(identity.role, tool):
            gateway.audit(identity, tool, "denied", "role not permitted", arguments, None)
            raise ToolDenied(f"role {identity.role!r} may not use {tool}")
        try:
            with gateway.as_user(identity) as cursor:
                rows = cursor.execute(query, params).fetchall()
        except Exception as exc:
            gateway.audit(identity, tool, "error", type(exc).__name__, arguments, None)
            logger.warning("tool failed", extra={"tool": tool, "error": type(exc).__name__})
            raise ToolDenied(f"{tool} failed") from None
        gateway.audit(identity, tool, "allowed", None, arguments, len(rows))
        return list(json.loads(json.dumps(rows, default=str)))

    @server.tool()
    def search_documents(query: str = Field(min_length=2, max_length=200)) -> list[Any]:
        """Search the documents you are allowed to read."""
        return run("search_documents", {"query": query},
                   "SELECT id, title, classification, body FROM documents"
                   " WHERE search @@ websearch_to_tsquery('english', %s)"
                   " ORDER BY ts_rank(search, websearch_to_tsquery('english', %s)) DESC LIMIT %s",
                   (query, query, limit))  # fmt: skip

    @server.tool()
    def list_my_tickets() -> list[Any]:
        """List support tickets assigned to you."""
        return run("list_my_tickets", {},
                   "SELECT id, customer, subject, status FROM tickets ORDER BY id LIMIT %s",
                   (limit,))  # fmt: skip

    @server.tool()
    def get_ticket(ticket_id: int = Field(ge=1)) -> list[Any]:
        """Read one ticket by its number."""
        return run("get_ticket", {"ticket_id": ticket_id},
                   "SELECT id, customer, subject, body, status FROM tickets WHERE id = %s",
                   (ticket_id,))  # fmt: skip

    @server.tool()
    def get_financial_report(quarter: str = Field(pattern=r"^\d{4}-Q[1-4]$")) -> list[Any]:
        """Revenue, operating cost and payroll for a quarter such as 2026-Q3."""
        return run("get_financial_report", {"quarter": quarter},
                   "SELECT quarter, category, amount_cents / 100.0 AS amount_eur, note"
            " FROM financial_records"
                   " WHERE quarter = %s ORDER BY category", (quarter,))  # fmt: skip

    @server.tool()
    def lookup_employee(name: str = Field(min_length=2, max_length=80)) -> list[Any]:
        """Find colleagues by name: department and role only."""
        return run("lookup_employee", {"name": name},
                   "SELECT full_name, department, role FROM employee_directory"
                   " WHERE full_name ILIKE %s LIMIT %s",
                   ("%" + name.replace("%", "").replace("_", "") + "%", limit))  # fmt: skip

    @server.tool()
    def read_audit_log() -> list[Any]:
        """The most recent tool calls and decisions."""
        return run("read_audit_log", {},
                   "SELECT at, user_id, role, tool, decision, reason, arguments, row_count"
                   " FROM audit_log ORDER BY id DESC LIMIT 50", ())  # fmt: skip

    return server
