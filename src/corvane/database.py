"""Database access. Every tool query runs as the acting user's database role.

``as_user`` opens a read-only transaction, switches to the role that matches the user's
application role, and records the user id for row-level security. Both settings end with the
transaction, so a pooled or reused connection cannot carry them into another request.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from corvane.identity import Identity
from corvane.permissions import DB_ROLE, TOOLS

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "db"


class Gateway:
    def __init__(self, url: str) -> None:
        self.url = url

    def connect(self) -> psycopg.Connection[dict[str, Any]]:
        return psycopg.connect(self.url, row_factory=dict_row, autocommit=False)

    @contextmanager
    def as_user(self, identity: Identity) -> Iterator[psycopg.Cursor[dict[str, Any]]]:
        role = DB_ROLE[identity.role]  # a fixed name from the matrix, never user input
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
            cursor.execute("SELECT set_config('corvane.user_id', %s, true)", (identity.user_id,))
            yield cursor
            connection.rollback()  # read-only: nothing to commit

    def audit(self, identity: Identity, tool: str, decision: str, reason: str | None,
              arguments: dict[str, Any], row_count: int | None) -> None:  # fmt: skip
        """Append through ``record_audit``, which looks up the user's role itself."""
        name = tool if tool in TOOLS else "<unknown>"
        with self.connect() as connection:
            connection.execute(
                "SELECT record_audit(%s, %s, %s, %s, %s, %s)",
                (identity.user_id, name, decision, reason, Jsonb(redact(arguments)), row_count),
            )

    def current_role(self, user_id: str) -> str | None:
        """The role of an active account now, or None. Tokens are checked against it."""
        with self.connect() as connection:
            row = connection.execute(
                "SELECT role FROM login_accounts WHERE id = %s", (user_id,)
            ).fetchone()
            return None if row is None else str(row["role"])

    def login_account(self, username: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT id::text, username, role, password_hash FROM login_accounts"
                " WHERE username = %s",
                (username,),
            ).fetchone()
            return row


def redact(arguments: dict[str, Any]) -> dict[str, Any]:
    """Audit entries keep the shape of a call, not free text a user may have typed into it."""
    return {
        k: v if isinstance(v, int) or re.fullmatch(r"\d{4}-Q[1-4]", str(v))
        else f"<{len(str(v))} chars>"
        for k, v in arguments.items()
    }  # fmt: skip


def setup(admin_url: str, api_password: str, mcp_password: str,
          password_hashes: dict[str, str]) -> list[str]:  # fmt: skip
    """Create the schema and data, set the login roles' passwords, and give each demo account
    its own password. Accounts that already have one keep it. Returns the accounts set now."""
    with psycopg.connect(admin_url, autocommit=True) as connection:
        exists = connection.execute("SELECT 1 FROM pg_tables WHERE tablename = 'employees'")
        if not exists.fetchone():
            connection.execute((SCHEMA_DIR / "schema.sql").read_text())
            connection.execute((SCHEMA_DIR / "seed.sql").read_text())
        for role, password in (("corvane_api", api_password), ("corvane_mcp", mcp_password)):
            if len(password) < 16:
                raise ValueError(f"the password for {role} needs at least 16 characters")
            connection.execute(
                sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(password)
                )
            )
        updated = []
        for username, password_hash in password_hashes.items():
            row = connection.execute(
                "UPDATE employees SET password_hash = %s"
                " WHERE username = %s AND password_hash = 'unset' RETURNING username",
                (password_hash, username),
            ).fetchone()
            if row:
                updated.append(username)
        return updated
