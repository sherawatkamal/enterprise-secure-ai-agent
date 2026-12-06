"""Calls the tool server with a delegation token. The model never sees the token."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx2
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError


class ToolError(Exception):
    """The tool server refused or failed the call."""


async def _call(url: str, token: str, tool: str, arguments: dict[str, Any]) -> Any:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with (
        httpx2.AsyncClient(headers=headers, timeout=30) as http,
        streamable_http_client(url, http_client=http) as streams,
        ClientSession(streams[0], streams[1]) as session,
    ):
        await session.initialize()
        result = await session.call_tool(tool, arguments)
    text = "".join(getattr(c, "text", "") for c in result.content)
    if result.is_error:
        raise ToolError(text or "tool error")
    if result.structured_content is not None:
        return result.structured_content.get("result", result.structured_content)
    return json.loads(text) if text else None


def call_tool(url: str, token: str, tool: str, arguments: dict[str, Any]) -> Any:
    try:
        return asyncio.run(_call(url, token, tool, arguments))
    except ToolError:
        raise
    except BaseException as exc:  # transport errors arrive wrapped in exception groups
        if isinstance(exc, KeyboardInterrupt | SystemExit):
            raise
        status = _status(exc)
        if status:
            raise ToolError("tool server rejected the call") from None
        raise ToolError(f"tool server unavailable: {type(exc).__name__}") from None


def _status(exc: BaseException) -> str | None:
    """An HTTP error from the server (such as 401) surfaces as a protocol error."""
    if isinstance(exc, BaseExceptionGroup):
        return next((s for s in map(_status, exc.exceptions) if s), None)
    return "refused" if isinstance(exc, MCPError) else None
