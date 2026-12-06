"""User login, user tokens and delegation tokens.

The API issues a user token after a password login. For each tool call the API exchanges it for a
delegation token: a separate key, a different audience, a lifetime of about a minute, and an
``act`` claim naming the API as the party acting for the user. The tool server accepts only
delegation tokens, and the role inside them comes from the database at login, never from a model
or a request body.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

from corvane.permissions import ROLES, Role

USER_AUDIENCE = "corvane-api"
TOOL_AUDIENCE = "corvane-mcp"
ISSUER = "corvane-api"
_hasher = PasswordHasher()
_DUMMY = _hasher.hash("timing equaliser")


class AuthError(Exception):
    """Rejected credentials or token. The message never says which check failed."""


@dataclass(frozen=True)
class Identity:
    user_id: str
    role: Role
    username: str


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("passwords need at least 12 characters")
    return _hasher.hash(password)


def check_password(stored_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash or _DUMMY, password) and stored_hash is not None
    except VerificationError:
        return False


def _secret(value: str) -> str:
    if len(value) < 32:
        raise ValueError("token secrets must be at least 32 characters")
    return value


def _issue(secret: str, audience: str, identity: Identity, ttl: int, now: float | None,
           extra: dict[str, object]) -> str:  # fmt: skip
    issued = int(time.time() if now is None else now)
    claims = {
        "iss": ISSUER, "aud": audience, "sub": identity.user_id, "role": identity.role,
        "name": identity.username, "iat": issued, "exp": issued + ttl, "jti": uuid.uuid4().hex,
        **extra,
    }  # fmt: skip
    return jwt.encode(claims, _secret(secret), algorithm="HS256")


def _verify(secret: str, audience: str, token: str) -> dict[str, object]:
    try:
        claims: dict[str, object] = jwt.decode(
            token, _secret(secret), algorithms=["HS256"], audience=audience, issuer=ISSUER,
            options={"require": ["sub", "role", "exp", "iat", "aud", "iss", "jti"]},
        )  # fmt: skip
    except jwt.PyJWTError as exc:
        raise AuthError("invalid or expired token") from exc
    if claims["role"] not in ROLES:
        raise AuthError("invalid or expired token")
    return claims


def issue_user_token(secret: str, identity: Identity, ttl: int, now: float | None = None) -> str:
    return _issue(secret, USER_AUDIENCE, identity, ttl, now, {})


def verify_user_token(secret: str, token: str) -> Identity:
    c = _verify(secret, USER_AUDIENCE, token)
    return Identity(str(c["sub"]), c["role"], str(c.get("name", "")))  # type: ignore[arg-type]


def delegate(secret: str, identity: Identity, ttl: int, tool: str, now: float | None = None) -> str:
    """A token for one call of one tool. The tool server also refuses a second use."""
    return _issue(secret, TOOL_AUDIENCE, identity, ttl, now, {"act": {"sub": ISSUER}, "tool": tool})


def verify_delegation(secret: str, token: str) -> tuple[Identity, dict[str, object]]:
    c = _verify(secret, TOOL_AUDIENCE, token)
    if c.get("act") != {"sub": ISSUER} or not isinstance(c.get("tool"), str):
        raise AuthError("invalid or expired token")
    identity = Identity(str(c["sub"]), c["role"], str(c.get("name", "")))  # type: ignore[arg-type]
    return identity, c
