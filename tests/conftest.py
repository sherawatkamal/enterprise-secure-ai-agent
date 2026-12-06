"""Fixtures against a real PostgreSQL server and a real MCP server on a local port.

Set CORVANE_TEST_ADMIN_URL to a PostgreSQL superuser URL. Locally:
    docker run -d -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=testadmin postgres:17.6-alpine
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest
import uvicorn
from fastapi.testclient import TestClient

from corvane.agent import Agent
from corvane.api import create_app
from corvane.cli import mcp_app
from corvane.config import Settings
from corvane.database import Gateway, setup
from corvane.identity import Identity, hash_password
from corvane.llm import LLMResponse, MockLLM
from corvane.mcp_client import call_tool

ADMIN = os.environ.get(
    "CORVANE_TEST_ADMIN_URL", "postgresql://postgres:testadmin@127.0.0.1:55432/postgres"
)
DB = "corvane_test"
PASSWORD = "demo-password-for-tests"
SAM = Identity("11111111-1111-4111-8111-111111111111", "support", "sam")
RIYA = Identity("22222222-2222-4222-8222-222222222222", "support", "riya")
FERN = Identity("33333333-3333-4333-8333-333333333333", "finance", "fern")
ADA = Identity("44444444-4444-4444-8444-444444444444", "admin", "ada")
CANARY = "FINCANARY"


def url(user: str, password: str) -> str:
    parts = urlsplit(ADMIN)
    return urlunsplit(parts._replace(netloc=f"{user}:{password}@{parts.hostname}:{parts.port}",
                                     path=f"/{DB}"))  # fmt: skip


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="session")
def database() -> dict[str, str]:
    with psycopg.connect(ADMIN, autocommit=True) as connection:
        connection.execute(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
        for role in ("corvane_mcp", "corvane_api", "app_support", "app_finance", "app_admin"):
            connection.execute(f"DROP ROLE IF EXISTS {role}")
        connection.execute(f"CREATE DATABASE {DB}")
    admin = urlunsplit(urlsplit(ADMIN)._replace(path=f"/{DB}"))
    passwords = {"api": "api-password-for-tests", "mcp": "mcp-password-for-tests"}
    hashes = {user: hash_password(f"{PASSWORD}-{user}") for user in ("sam", "riya", "fern", "ada")}
    setup(admin, passwords["api"], passwords["mcp"], hashes)
    return {"admin": admin, "api": url("corvane_api", passwords["api"]),
            "mcp": url("corvane_mcp", passwords["mcp"])}  # fmt: skip


@pytest.fixture(scope="session")
def settings(database: dict[str, str]) -> Settings:
    port = free_port()
    config = Settings(
        _env_file=None, api_database_url=database["api"], mcp_database_url=database["mcp"],
        user_token_secret="user-secret-" + "u" * 32,
        delegation_secret="delegation-secret-" + "d" * 32,
        mcp_url=f"http://127.0.0.1:{port}/mcp", cache_ttl_s=300,
    )  # fmt: skip
    server = uvicorn.Server(
        uvicorn.Config(mcp_app(config, config.mcp_url), port=port, log_level="warning")
    )  # type: ignore[arg-type]
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    return config


class Scripted:
    """Replays model replies in order and records every prompt it was shown."""

    model = "scripted"

    def __init__(self, *replies: Any) -> None:
        self.replies, self.prompts = list(replies), []

    def complete(self, system: str, user: str, schema: Any) -> LLMResponse:
        self.prompts.append(system + "\n" + user)
        reply = self.replies.pop(0) if self.replies else {"action": "answer", "answer": "done"}
        return LLMResponse(text=json.dumps(reply), input_tokens=5, output_tokens=3)


class Spy:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, url: str, token: str, tool: str, arguments: dict[str, Any]) -> Any:
        self.calls.append((tool, arguments))
        return call_tool(url, token, tool, arguments)


def call(tool: str, **arguments: Any) -> dict[str, Any]:
    return {"action": "call", "tool": tool, "arguments": arguments}


@pytest.fixture
def make_api(settings: Settings, database: dict[str, str]):
    def build(llm: Any = None) -> tuple[TestClient, Agent, Spy]:
        spy = Spy()
        gateway = Gateway(database["api"])
        agent = Agent(llm or MockLLM(), settings, spy, gateway.audit)
        app = create_app(settings, agent, gateway)
        return TestClient(app), agent, spy

    return build


def login(client: TestClient, name: str) -> dict[str, str]:
    body = client.post("/auth/token", json={"username": name, "password": f"{PASSWORD}-{name}"})
    body = body.json()
    return {"Authorization": f"Bearer {body['access_token']}"}
