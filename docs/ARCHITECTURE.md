# Architecture

## Components

| Path | Responsibility |
|---|---|
| `src/corvane/identity.py` | Argon2 passwords; user and delegation tokens (separate keys, audiences, `act` claim) |
| `src/corvane/permissions.py` | The permission matrix and the role → database role mapping |
| `src/corvane/agent.py` | LangGraph plan → act loop; offers only permitted tools; refuses others; caches answers per user and role |
| `src/corvane/mcp_client.py` | Calls the tool server with a delegation token; maps failures to refusals or errors |
| `src/corvane/tools.py` | MCP server: token verifier, matrix check, queries under the user's database role, audit entries |
| `src/corvane/database.py` | `as_user`: read-only transaction, `SET LOCAL ROLE`, `set_config('corvane.user_id', ..., true)`; setup |
| `src/corvane/api.py` | Login, chat, permissions, audit |
| `db/schema.sql`, `db/seed.sql` | Roles, grants, views, RLS policies; synthetic data |
| `app/streamlit_app.py` | UI; an API client holding only a user token |

## A request, step by step

1. `POST /auth/token`: the API reads `login_accounts` as `corvane_api`, verifies the Argon2 hash and issues a user token with the role stored in the database.
2. `POST /chat`: the API verifies the user token. The agent builds a system prompt listing only the role's tools.
3. The model proposes a tool call. If the tool is not allowed for the role, the host records a denial and tells the model it is not permitted. Nothing is sent.
4. Otherwise the host mints a delegation token (60 s) and calls the tool server.
5. The tool server's bearer middleware verifies the token. The tool reads the identity from the verified token, checks the matrix, and runs its query in a read-only transaction under the matching database role with the user id set. It then writes an audit entry with redacted arguments.
6. PostgreSQL applies grants and RLS. Rows outside the user's rights are simply absent.
7. Tool results go back to the model as escaped data inside `<tool_result>` tags. The loop stops at an answer or after `CORVANE_MAX_TOOL_CALLS` calls.

## Database roles

`corvane_mcp` is granted `app_support`, `app_finance` and `app_admin` `WITH INHERIT FALSE, SET TRUE`: it can switch to them but inherits nothing. `SET LOCAL` limits both the role and the user id to one transaction. Policies use `acting_user()`, which is null when no user is set, so a role switch without a user sees no financial rows and no tickets.
