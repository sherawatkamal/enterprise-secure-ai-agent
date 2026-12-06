"""The permission matrix. It is checked by the agent host and again by the tool server.

The database enforces the same rules a third time, with grants and row-level security, so a
mistake here cannot by itself expose data.
"""

from __future__ import annotations

from typing import Literal

Role = Literal["support", "finance", "admin"]
ROLES: tuple[Role, ...] = ("support", "finance", "admin")

TOOLS: dict[str, dict[str, object]] = {
    "search_documents": {
        "arguments": "query: string",
        "roles": {"support", "finance", "admin"},
        "description": "Full-text search of company documents the user may read.",
        "data": "public and internal documents; restricted ones for finance and admin",
    },
    "list_my_tickets": {
        "arguments": "",
        "roles": {"support", "admin"},
        "description": "Tickets assigned to the user (all tickets for administrators).",
        "data": "support tickets",
    },
    "get_ticket": {
        "arguments": "ticket_id: integer",
        "roles": {"support", "admin"},
        "description": "One ticket by number, if it is assigned to the user.",
        "data": "support tickets",
    },
    "get_financial_report": {
        "arguments": 'quarter: string such as "2026-Q3"',
        "roles": {"finance", "admin"},
        "description": "Revenue, costs and payroll for one quarter, such as 2026-Q3.",
        "data": "restricted financial records",
    },
    "lookup_employee": {
        "arguments": "name: string",
        "roles": {"support", "finance", "admin"},
        "description": "Name, department and role of colleagues. No contact or pay data.",
        "data": "employee directory",
    },
    "read_audit_log": {
        "arguments": "",
        "roles": {"admin"},
        "description": "Recent tool calls with their decisions. Arguments are redacted.",
        "data": "audit log",
    },
}
DB_ROLE: dict[Role, str] = {
    "support": "app_support",
    "finance": "app_finance",
    "admin": "app_admin",
}


def allowed(role: str, tool: str) -> bool:
    entry = TOOLS.get(tool)
    return entry is not None and role in entry["roles"]  # type: ignore[operator]


def tools_for(role: str) -> list[str]:
    return [name for name in TOOLS if allowed(role, name)]


def matrix() -> list[dict[str, object]]:
    return [
        {"tool": name, "data": entry["data"], **{role: allowed(role, name) for role in ROLES}}
        for name, entry in TOOLS.items()
    ]
