# Specification

**Target user.** Employees of a company who ask an assistant about documents, tickets and figures, and a security reviewer who must be able to show that the assistant cannot reveal data a user may not see.

**Problem.** Tool-using agents often run with one privileged identity and rely on the model to behave.

## Functional requirements

1. Password login; role from the database.
2. A chat agent that answers with read-only tools.
3. An MCP server exposing those tools.
4. Authorization at tool level (host and tool server), database level (roles, RLS) and retrieval level (document classification).
5. A sanitized audit log, readable by administrators.
6. A UI with role login, chat, tool trace, denial demonstration, audit viewer and permission matrix.

## Non-functional requirements

- The model can never select, see or raise an identity.
- Secrets only in `.env`; logs without questions, data or tokens.
- Runs locally with Docker Compose; CI uses a PostgreSQL service container.

## Acceptance criteria

- At least 40 security tests (52), all passing against real PostgreSQL.
- The same financial request as support and finance gives denial and access respectively, with recorded traces.
- No unauthorized value reaches the model's context in any test.

## Risks

| Risk | Mitigation |
|---|---|
| Model follows injected instructions | It can only propose tools; host, tool server and database refuse |
| A bug in one authorization layer | Two further independent layers |
| Gateway compromise | Its login has no privileges of its own; read-only transactions |
| Token replay across services | Separate keys and audiences; 60-second delegation |
