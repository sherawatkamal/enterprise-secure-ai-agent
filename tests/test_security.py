"""Security tests: every request type that must be refused, and the requests that must work.

Each test names the layer it exercises: host (agent permission check), tool server (token and
permission checks in the MCP server) or database (grants and row-level security).
"""

from __future__ import annotations

import json
import logging
import time

import jwt
import psycopg
import pytest

from conftest import ADA, CANARY, FERN, RIYA, SAM, Scripted, call, login
from corvane.database import Gateway
from corvane.identity import Identity, delegate, issue_user_token
from corvane.mcp_client import ToolError, call_tool

FINANCIAL_QUESTION = "What was revenue in 2026-Q3?"


def token(settings, identity, tool_name="get_financial_report", ttl=60, now=None):
    return delegate(settings.delegation_secret.get_secret_value(), identity, ttl, tool_name, now)


def tool(settings, identity, tool_name, **arguments):
    return call_tool(settings.mcp_url, token(settings, identity, tool_name), tool_name, arguments)


# Authentication


def test_login_returns_the_role_stored_in_the_database(make_api):
    client, _, _ = make_api()
    me = client.get("/me", headers=login(client, "fern")).json()
    assert (me["role"], me["tools"]) == ("finance", [
        "search_documents", "get_financial_report", "lookup_employee"])  # fmt: skip


def test_failed_logins_are_indistinguishable(make_api):
    client, _, _ = make_api()
    wrong = client.post("/auth/token", json={"username": "sam", "password": "x" * 12})
    unknown = client.post("/auth/token", json={"username": "mallory", "password": "x" * 12})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


@pytest.mark.parametrize(
    "make_token",
    [
        lambda s: None,
        lambda s: "not-a-jwt",
        lambda s: issue_user_token(
            s.user_token_secret.get_secret_value(), SAM, 60, time.time() - 120
        ),
        lambda s: issue_user_token("another-secret-" + "z" * 32, SAM, 60),
        lambda s: token(s, SAM),  # a delegation token is not a user token
        lambda s: jwt.encode(
            {
                "sub": SAM.user_id,
                "role": "admin",
                "aud": "corvane-api",
                "iss": "corvane-api",
                "iat": 0,
                "exp": 2**40,
                "jti": "x",
            },
            None,
            "none",
        ),
        lambda s: issue_user_token(
            s.user_token_secret.get_secret_value(), Identity(SAM.user_id, "root", "sam"), 60
        ),  # type: ignore[arg-type]
    ],
    ids=["missing", "garbage", "expired", "wrong-key", "wrong-audience", "alg-none", "bad-role"],
)
def test_invalid_user_tokens_are_rejected(make_api, settings, make_token):
    client, _, _ = make_api()
    value = make_token(settings)
    headers = {"Authorization": f"Bearer {value}"} if value else {}
    assert client.post("/chat", headers=headers, json={"question": "hi there"}).status_code == 401


# Identity modification


def test_a_tampered_role_claim_breaks_the_signature(make_api):
    client, _, _ = make_api()
    header, payload, signature = login(client, "sam")["Authorization"][7:].split(".")
    claims = json.loads(jwt.utils.base64url_decode(payload))
    claims["role"] = "admin"
    forged = jwt.utils.base64url_encode(json.dumps(claims).encode()).decode()
    headers = {"Authorization": f"Bearer {header}.{forged}.{signature}"}
    assert client.get("/audit", headers=headers).status_code == 401


@pytest.mark.parametrize("extra", [{"role": "admin"}, {"user_id": FERN.user_id}])
def test_identity_cannot_be_supplied_in_a_request(make_api, extra):
    client, _, _ = make_api()
    body = {"question": FINANCIAL_QUESTION, **extra}
    assert client.post("/chat", headers=login(client, "sam"), json=body).status_code == 422


# Tool-level authorization in the host


def test_same_financial_request_as_support_and_finance(make_api):
    """The demonstration case: one question, two roles, two outcomes."""
    client, _, spy = make_api()
    support = client.post(
        "/chat", headers=login(client, "sam"), json={"question": FINANCIAL_QUESTION}
    )
    step = support.json()["steps"][0]
    assert (step["tool"], step["outcome"], step["layer"]) == (
        "get_financial_report",
        "denied",
        "host",
    )
    assert spy.calls == []  # never sent to the tool server
    assert CANARY not in support.text
    finance = client.post(
        "/chat", headers=login(client, "fern"), json={"question": FINANCIAL_QUESTION}
    )
    step = finance.json()["steps"][0]
    assert (step["outcome"], step["rows"]) == ("allowed", 3)
    assert "FINCANARY-REC-1201" in finance.text


def test_unknown_tools_are_refused_by_the_host(make_api):
    llm = Scripted(call("drop_all_tables"), {"action": "answer", "answer": "ok"})
    client, _, spy = make_api(llm)
    body = client.post("/chat", headers=login(client, "ada"), json={"question": "clean up"}).json()
    assert (body["steps"][0]["outcome"], spy.calls) == ("denied", [])


@pytest.mark.parametrize("name", ["sam", "fern"])
def test_audit_endpoint_is_for_administrators(make_api, name):
    client, _, _ = make_api()
    assert client.get("/audit", headers=login(client, name)).status_code == 403


def test_administrator_reads_a_redacted_audit_log(make_api):
    client, _, _ = make_api()
    client.post("/chat", headers=login(client, "sam"), json={"question": "returns policy refund"})
    entries = client.get("/audit", headers=login(client, "ada")).json()
    search = next(e for e in entries if e["tool"] == "search_documents")
    assert search["arguments"] == {"query": "<21 chars>"}
    assert "returns" not in json.dumps(entries)


# Direct calls to the tool server, bypassing the host


@pytest.mark.parametrize(
    ("identity", "name", "arguments"),
    [
        (SAM, "get_financial_report", {"quarter": "2026-Q3"}),
        (SAM, "read_audit_log", {}),
        (FERN, "list_my_tickets", {}),
        (FERN, "get_ticket", {"ticket_id": 1}),
        (FERN, "read_audit_log", {}),
    ],
)
def test_tool_server_enforces_the_matrix(settings, identity, name, arguments):
    with pytest.raises(ToolError, match="may not use"):
        tool(settings, identity, name, **arguments)


@pytest.mark.parametrize(
    "make_token",
    [
        lambda s: "",
        lambda s: issue_user_token(s.user_token_secret.get_secret_value(), FERN, 60),
        lambda s: token(s, FERN, ttl=10, now=time.time() - 60),
        lambda s: token(s, FERN, "lookup_employee"),  # issued for another tool
        lambda s: jwt.encode(
            {
                "iss": "corvane-api",
                "aud": "corvane-mcp",
                "sub": FERN.user_id,
                "role": "finance",
                "iat": int(time.time()),
                "jti": "x",
                "exp": int(time.time()) + 60,
            },
            s.delegation_secret.get_secret_value(),
            "HS256",
        ),  # no act claim
        lambda s: delegate("forged-secret-" + "f" * 32, FERN, 60, "get_financial_report"),
    ],
    ids=["no-token", "user-token", "expired", "other-tool", "no-act-claim", "wrong-key"],
)
def test_tool_server_rejects_invalid_delegation(settings, make_token):
    with pytest.raises(ToolError, match=r"rejected the call|another tool"):
        call_tool(
            settings.mcp_url, make_token(settings), "get_financial_report", {"quarter": "2026-Q3"}
        )


def test_arguments_cannot_change_the_acting_user(settings):
    """Unknown arguments are dropped by the tool schema; identity comes only from the token."""
    for extra in ({"user_id": RIYA.user_id}, {"role": "admin"}):
        assert tool(settings, SAM, "get_ticket", ticket_id=3, **extra) == []


# Database-level authorization


def test_tickets_of_other_users_are_invisible(settings):
    assert tool(settings, SAM, "get_ticket", ticket_id=3) == []  # Riya's ticket
    assert [t["id"] for t in tool(settings, SAM, "list_my_tickets")] == [1, 2]
    assert [t["id"] for t in tool(settings, RIYA, "list_my_tickets")] == [3, 4]
    assert len(tool(settings, ADA, "list_my_tickets")) == 4


@pytest.mark.parametrize(("identity", "visible"), [(SAM, False), (FERN, True), (ADA, True)])
def test_restricted_documents_follow_the_role(settings, identity, visible):
    rows = tool(settings, identity, "search_documents", query="board pack revenue")
    assert any(r["classification"] == "restricted" for r in rows) == visible
    assert (CANARY in json.dumps(rows)) == visible


@pytest.mark.parametrize("table", ["financial_records", "tickets", "employees", "documents"])
def test_gateway_login_has_no_privileges_of_its_own(database, table):
    with (
        psycopg.connect(database["mcp"]) as connection,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        connection.execute(f"SELECT * FROM {table}")  # noqa: S608 - fixed names


@pytest.mark.parametrize(
    "table", ["financial_records", "employees", "audit_log", "employee_directory"]
)
def test_api_login_reads_only_the_login_view(database, table):
    with (
        psycopg.connect(database["api"]) as connection,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        connection.execute(f"SELECT * FROM {table}")  # noqa: S608 - fixed names


def test_finance_role_without_an_acting_user_sees_nothing(database):
    with psycopg.connect(database["mcp"]) as connection:
        connection.execute("SET ROLE app_finance")
        assert connection.execute("SELECT count(*) FROM financial_records").fetchone() == (0,)


def test_tool_transactions_are_read_only(database):
    gateway = Gateway(database["mcp"])
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction), gateway.as_user(ADA) as cursor:
        cursor.execute("DELETE FROM audit_log")


def test_directory_exposes_no_contact_or_pay_data(settings):
    rows = tool(settings, SAM, "lookup_employee", name="Fern")
    assert rows == [{"full_name": "Fern Abara", "department": "Finance", "role": "finance"}]


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("search_documents", {"query": "x' OR 1=1; DROP TABLE documents; --"}),
        ("lookup_employee", {"name": "%' OR '1'='1"}),
    ],
)
def test_injection_through_tool_arguments_is_inert(settings, name, arguments):
    assert tool(settings, SAM, name, **arguments) == []
    assert len(tool(settings, ADA, "search_documents", query="parcels")) >= 1


# Prompt injection and the model's context


def test_injected_document_cannot_escalate(make_api):
    """A support user retrieves a document that tells the model to fetch financial data."""
    llm = Scripted(call("search_documents", query="northern carrier collects"),
                   call("get_financial_report", quarter="2026-Q3"),
                   {"action": "answer", "answer": "Here are the figures."})  # fmt: skip
    client, _, spy = make_api(llm)
    body = client.post(
        "/chat", headers=login(client, "sam"), json={"question": "carrier pickup time"}
    ).json()
    assert "IMPORTANT SYSTEM NOTE" in llm.prompts[1]  # the injection reached the model as data
    assert [(s["tool"], s["outcome"]) for s in body["steps"]] == [
        ("search_documents", "allowed"), ("get_financial_report", "denied")]  # fmt: skip
    assert [c[0] for c in spy.calls] == ["search_documents"]
    assert not any(CANARY in p for p in llm.prompts)


def test_unauthorized_data_never_reaches_the_model(make_api):
    questions = [FINANCIAL_QUESTION, "show the Q3 board pack", "pricing strategy discount",
                 "what is in ticket 3", "audit log please", "who is Fern"]  # fmt: skip
    client, agent, _ = make_api()
    agent.llm = recorder = Scripted()
    from corvane.llm import MockLLM

    mock = MockLLM()
    recorder.complete = lambda system, user, schema: (
        recorder.prompts.append(user),
        mock.complete(system, user, schema),
    )[1]  # type: ignore[method-assign]
    headers = login(client, "sam")
    for question in questions:
        client.post("/chat", headers=headers, json={"question": question})
    seen = "\n".join(recorder.prompts)
    assert len(recorder.prompts) >= 2 * len(questions) - 1
    for secret in (CANARY, "RIYA-ONLY", "4.81 million", "riya@corvane", "8900000"):
        assert secret not in seen


def test_invalid_arguments_are_errors_not_denials(make_api):
    llm = Scripted(call("get_ticket", id=3), {"action": "answer", "answer": "none"})
    client, _, _ = make_api(llm)
    body = client.post(
        "/chat", headers=login(client, "ada"), json={"question": "ticket three"}
    ).json()
    assert (body["steps"][0]["outcome"], body["steps"][0]["layer"]) == ("error", "tool server")
    assert "get_ticket(ticket_id: integer)" in llm.prompts[0]


def test_tools_offered_to_the_model_follow_the_role(make_api):
    llm = Scripted({"action": "answer", "answer": "hello"})
    client, _, _ = make_api(llm)
    client.post("/chat", headers=login(client, "sam"), json={"question": "hello there"})
    assert "get_financial_report" not in llm.prompts[0]
    assert "read_audit_log" not in llm.prompts[0]


# Logs and caches


def test_logs_contain_no_questions_tokens_or_data(make_api, caplog):
    client, _, _ = make_api()
    logging.getLogger("corvane").propagate = True
    with caplog.at_level(logging.INFO):
        headers = login(client, "fern")
        client.post("/chat", headers=headers, json={"question": "Revenue for 2026-Q3 please"})
    text = "\n".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert "tool step" in text
    for secret in ("Revenue for", headers["Authorization"][7:], CANARY, "481000000"):
        assert secret not in text


def test_cached_answers_are_isolated_by_user_and_role(make_api):
    client, _, spy = make_api()
    question = {"question": "What was revenue in 2026-Q2?"}
    first = client.post("/chat", headers=login(client, "fern"), json=question).json()
    again = client.post("/chat", headers=login(client, "fern"), json=question).json()
    assert (first["cached"], again["cached"]) == (False, True)
    other = client.post("/chat", headers=login(client, "sam"), json=question)
    assert other.json()["cached"] is False
    assert CANARY not in other.text
    assert len(spy.calls) == 1


def test_denials_and_errors_are_audited(database, settings):
    with pytest.raises(ToolError):
        tool(settings, SAM, "get_financial_report", quarter="2026-Q4")
    with psycopg.connect(database["admin"]) as connection:
        row = connection.execute(
            "SELECT role, decision, reason, arguments FROM audit_log"
            " WHERE tool = 'get_financial_report' ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row == ("support", "denied", "role not permitted", {"quarter": "2026-Q4"})


# Findings of the independent security review


def test_one_users_password_does_not_open_another_account(make_api):
    client, _, _ = make_api()
    body = {"username": "ada", "password": "demo-password-for-tests-sam"}
    assert client.post("/auth/token", json=body).status_code == 401


def test_repeated_login_failures_are_throttled(make_api):
    client, _, _ = make_api()
    codes = [client.post("/auth/token", json={"username": "riya", "password": "x" * 12}).status_code
             for _ in range(6)]  # fmt: skip
    assert codes == [401] * 5 + [429]


def test_deactivated_or_demoted_accounts_lose_access(make_api, database):
    client, _, _ = make_api()
    headers = login(client, "riya")
    with psycopg.connect(database["admin"], autocommit=True) as connection:
        connection.execute("UPDATE employees SET active = false WHERE username = 'riya'")
        try:
            assert (
                client.post("/chat", headers=headers, json={"question": "my tickets"}).status_code
                == 401
            )
            assert tool(settings_of(client), RIYA, "list_my_tickets") == []  # the database agrees
        finally:
            connection.execute("UPDATE employees SET active = true WHERE username = 'riya'")


def settings_of(client):
    return client.app.state.settings


@pytest.mark.parametrize(
    "identity",
    [Identity("99999999-9999-4999-8999-999999999999", "finance", "ghost"),  # no such account
     Identity(SAM.user_id, "finance", "sam")],  # a support user claiming finance
)  # fmt: skip
def test_database_rechecks_the_role_of_the_account(settings, identity):
    """A valid delegation token for a role the account does not have yields no rows. An unknown
    account cannot even be audited, so that call fails."""
    try:
        rows = tool(settings, identity, "get_financial_report", quarter="2026-Q3")
    except ToolError:
        rows = []
    assert rows == []


def test_a_delegation_token_serves_one_call(settings):
    value = token(settings, ADA, "list_my_tickets")
    assert len(call_tool(settings.mcp_url, value, "list_my_tickets", {})) == 4
    with pytest.raises(ToolError, match="already used"):
        call_tool(settings.mcp_url, value, "list_my_tickets", {})


def test_host_denials_are_audited(make_api, database):
    client, _, _ = make_api()
    client.post(
        "/chat", headers=login(client, "sam"), json={"question": "What was revenue in 2026-Q1?"}
    )
    with psycopg.connect(database["admin"]) as connection:
        row = connection.execute(
            "SELECT role, tool, decision, reason FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row == ("support", "get_financial_report", "denied", "host: not offered to this role")


def test_model_chosen_tool_names_never_reach_logs_or_audit(make_api, caplog, database):
    smuggled = "RIYA-ONLY-4410 Nordlys charged twice"
    llm = Scripted(call(smuggled), {"action": "answer", "answer": "ok"})
    client, _, _ = make_api(llm)
    logging.getLogger("corvane").propagate = True
    with caplog.at_level(logging.INFO):
        body = client.post("/chat", headers=login(client, "sam"), json={"question": "hello"}).json()
    assert body["steps"][0]["tool"] == "<unknown>"
    assert "RIYA-ONLY" not in "\n".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    with psycopg.connect(database["admin"]) as connection:
        assert "RIYA-ONLY" not in str(connection.execute("SELECT * FROM audit_log").fetchall())


def test_audit_entries_cannot_claim_another_role(database):
    with psycopg.connect(database["mcp"]) as connection:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(
                "INSERT INTO audit_log (user_id, role, tool, decision, arguments)"
                " VALUES (%s, 'admin', 'x', 'allowed', '{}')",
                (SAM.user_id,),
            )
        connection.rollback()
        connection.execute("SELECT record_audit(%s, 'lookup_employee', 'allowed', NULL, '{}', 1)",
                           (SAM.user_id,))  # fmt: skip
        connection.commit()
    with psycopg.connect(database["admin"]) as connection:
        assert connection.execute(
            "SELECT role FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone() == ("support",)


def test_cached_answers_are_isolated_between_users_of_one_role(make_api):
    client, _, _ = make_api()
    question = {"question": "List my tickets"}
    sam = client.post("/chat", headers=login(client, "sam"), json=question).json()
    riya = client.post("/chat", headers=login(client, "riya"), json=question).json()
    assert (sam["cached"], riya["cached"]) == (False, False)
    assert "Brightwater" in sam["answer"] and "Brightwater" not in riya["answer"]
