"""The agent host's HTTP API. The caller's identity comes only from a verified user token."""

from __future__ import annotations

import logging
import threading
import time
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from corvane.agent import Agent, Result
from corvane.config import Settings
from corvane.database import Gateway
from corvane.identity import (
    AuthError,
    Identity,
    check_password,
    delegate,
    issue_user_token,
    verify_user_token,
)
from corvane.llm import build_llm
from corvane.logs import configure_logging
from corvane.mcp_client import ToolError, call_tool
from corvane.permissions import allowed, matrix, tools_for

logger = logging.getLogger(__name__)
_bearer = HTTPBearer(auto_error=False)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class Question(Strict):
    question: str = Field(min_length=2, max_length=1000)


def current_identity(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Identity:
    if credentials is None:
        raise HTTPException(401, "missing token", {"WWW-Authenticate": "Bearer"})
    try:
        identity = verify_user_token(request.app.state.user_secret, credentials.credentials)
    except AuthError as exc:
        raise HTTPException(401, str(exc), {"WWW-Authenticate": "Bearer"}) from exc
    # A valid signature is not enough: the account must still be active with the same role.
    if request.app.state.gateway.current_role(identity.user_id) != identity.role:
        raise HTTPException(401, "invalid or expired token", {"WWW-Authenticate": "Bearer"})
    return identity


Caller = Annotated[Identity, Depends(current_identity)]


class LoginThrottle:
    """At most five failed logins per username in five minutes. Argon2 is memory-hungry, so
    unlimited attempts would also be a cheap way to exhaust the server."""

    def __init__(self, limit: int = 5, window_s: float = 300) -> None:
        self.limit, self.window_s = limit, window_s
        self.failures: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def blocked(self, username: str) -> bool:
        with self.lock:
            recent = [t for t in self.failures.get(username, []) if time.time() - t < self.window_s]
            self.failures[username] = recent
            return len(recent) >= self.limit

    def record(self, username: str) -> None:
        with self.lock:
            self.failures.setdefault(username, []).append(time.time())


def create_app(
    settings: Settings | None = None, agent: Agent | None = None, gateway: Gateway | None = None
) -> FastAPI:
    configure_logging()
    config = settings or Settings()
    logins = gateway or Gateway(config.api_database_url.get_secret_value())
    host = agent or Agent(build_llm(config), config, call_tool, logins.audit)
    failures = LoginThrottle()
    app = FastAPI(title="Corvane secure assistant")
    app.state.user_secret = config.user_token_secret.get_secret_value()
    app.state.gateway = logins
    app.state.settings = config
    issue_user_token(app.state.user_secret, Identity("check", "support", ""), 60)  # fails fast

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "model": host.llm.model}

    @app.post("/auth/token")
    def login(body: Login) -> dict[str, Any]:
        if failures.blocked(body.username):
            raise HTTPException(429, "too many failed attempts; try again later")
        account = logins.login_account(body.username)
        if not check_password(account["password_hash"] if account else None, body.password):
            failures.record(body.username)
            raise HTTPException(401, "invalid username or password")
        assert account is not None  # noqa: S101 - check_password is False without one
        identity = Identity(account["id"], account["role"], account["username"])
        token = issue_user_token(app.state.user_secret, identity, config.user_token_ttl_s)
        return {"access_token": token, "token_type": "bearer", "role": identity.role,
                "expires_in": config.user_token_ttl_s}  # fmt: skip

    @app.get("/me")
    def me(caller: Caller) -> dict[str, Any]:
        return {"user_id": caller.user_id, "username": caller.username, "role": caller.role,
                "tools": tools_for(caller.role)}  # fmt: skip

    @app.get("/permissions")
    def permissions(caller: Caller) -> list[dict[str, object]]:
        return matrix()

    @app.post("/chat")
    def chat(body: Question, caller: Caller) -> Result:
        result = host.ask(caller, body.question)
        if result.error:
            raise HTTPException(503, result.error)
        return result

    @app.get("/audit")
    def audit(caller: Caller) -> Any:
        """A direct tool call: the tool server and the database still check the identity."""
        if not allowed(caller.role, "read_audit_log"):
            raise HTTPException(403, "administrators only")
        token = delegate(config.delegation_secret.get_secret_value(), caller,
                         config.delegation_ttl_s, "read_audit_log")  # fmt: skip
        try:
            return host.call_tool(config.mcp_url, token, "read_audit_log", {})
        except ToolError as exc:
            raise HTTPException(403, str(exc)) from exc

    return app
