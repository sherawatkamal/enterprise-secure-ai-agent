# Design decisions

**Three layers, not one.** Each layer alone would stop the attacks in the tests. They are kept because each covers a different failure: a prompt bug (host), a compromised or buggy host (tool server), a buggy tool query (database).

**The model proposes, code disposes.** The model selects tools from a list built for the role, and the host enforces the same list. The model receives no identity, so there is nothing for an injection to change.

**Delegation instead of forwarding the user token.** Forwarding would let any holder of a user token call tools directly, and the tool server would have to accept long-lived tokens. A separate key, audience and short lifetime limit the damage of a leaked token in either direction.

**`SET LOCAL ROLE` instead of one database login per user.** Per-user logins do not scale and need password management. Switching roles inside a transaction keeps one pooled login with no privileges of its own, and the setting cannot leak into the next request.

**Read-only transactions.** Every tool is read-only, and the database enforces it, not just the code.

**Audit arguments redacted.** Quarters and integers are kept; free text is replaced by its length. The log shows what was attempted without copying what users typed.

**HS256 with two keys.** Both services belong to one deployment. With an external identity provider, the delegation token would come from a token exchange and use asymmetric keys.

**Cache keyed by user and role.** An answer is a function of the question and of what the user may see. Keying by question alone would leak.
