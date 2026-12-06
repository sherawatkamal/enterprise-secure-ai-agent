"""Model providers behind one small interface. Models never receive tokens or identities."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import Any, Protocol

import anthropic
import httpx
from pydantic import BaseModel

from corvane.config import Settings


class LLMError(RuntimeError):
    """The provider could not produce a response."""


class LLMResponse(BaseModel):
    text: str
    input_tokens: int = 0
    output_tokens: int = 0


class LLM(Protocol):
    model: str

    def complete(self, system: str, user: str, schema: dict[str, Any] | None) -> LLMResponse: ...


class OpenAICompatibleLLM:
    """Servers exposing ``/chat/completions``: MLX, Ollama, vLLM and hosted APIs."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not settings.llm_model:
            raise ValueError("CORVANE_LLM_MODEL is required for this provider")
        self.model, self.settings, self.sleep = settings.llm_model, settings, sleep
        key = settings.llm_api_key.get_secret_value()
        self.client = httpx.Client(
            base_url=settings.llm_base_url.rstrip("/") + "/",
            timeout=settings.request_timeout_s,
            headers={"Authorization": f"Bearer {key}"} if key else {},
            transport=transport,
        )

    def complete(self, system: str, user: str, schema: dict[str, Any] | None) -> LLMResponse:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": self.settings.max_tokens,
            "temperature": 0,
        }
        for attempt in range(self.settings.max_retries + 1):
            last = attempt == self.settings.max_retries
            try:
                response = self.client.post("chat/completions", json=body)
            except httpx.TransportError as exc:
                if last:
                    raise LLMError(f"cannot reach model server: {type(exc).__name__}") from exc
            else:
                if response.is_success:
                    try:
                        data = response.json()
                        return LLMResponse(
                            text=data["choices"][0]["message"]["content"] or "",
                            input_tokens=data["usage"]["prompt_tokens"],
                            output_tokens=data["usage"]["completion_tokens"],
                        )
                    except (ValueError, KeyError, IndexError, TypeError) as exc:
                        raise LLMError("provider returned an unexpected response") from exc
                if last or not (response.status_code == 429 or response.status_code >= 500):
                    raise LLMError(f"provider returned HTTP {response.status_code}")
            self.sleep(min(2.0**attempt, 10))
        raise AssertionError("unreachable")


class AnthropicLLM:
    """Official SDK. Sampling parameters are omitted: current models reject them."""

    def __init__(self, settings: Settings, client: Any = None) -> None:
        if not settings.llm_model:
            raise ValueError("CORVANE_LLM_MODEL is required for this provider")
        self.model, self.max_tokens = settings.llm_model, settings.max_tokens
        self.client = client or anthropic.Anthropic(
            api_key=settings.llm_api_key.get_secret_value() or None,
            timeout=settings.request_timeout_s,
            max_retries=settings.max_retries,
        )

    def complete(self, system: str, user: str, schema: dict[str, Any] | None) -> LLMResponse:
        extra: dict[str, Any] = {}
        if schema:
            extra["output_config"] = {"format": {"type": "json_schema", "schema": schema}}
        try:
            message = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                **extra,
            )
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Anthropic API returned HTTP {exc.status_code}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("cannot reach the Anthropic API") from exc
        if message.stop_reason == "refusal":
            raise LLMError("the model declined the request")
        return LLMResponse(
            text="".join(b.text for b in message.content if b.type == "text"),
            input_tokens=message.usage.input_tokens,
            output_tokens=message.usage.output_tokens,
        )


class MockLLM:
    """Deterministic stand-in for tests and keyless demos. It is not a model.

    It picks a tool from keywords in the question, even one the user may not use, so that tests
    exercise the denial paths. Once it has a result it summarises it.
    """

    model = "mock-planner"

    def complete(self, system: str, user: str, schema: dict[str, Any] | None) -> LLMResponse:
        question = user.split("</question>")[0].rsplit("<question>", 1)[-1]
        if "<tool_result" in user or "<tool_denied" in user:
            results = re.findall(r"<tool_result[^>]*>(.*?)</tool_result>", user, re.DOTALL)
            text = " ".join(" ".join(r.split()) for r in results)[:400]
            answer = f"Mock answer based on: {text}" if text else "I cannot access that data."
            return LLMResponse(text=json.dumps({"action": "answer", "answer": answer}))
        q = question.lower()
        number = re.search(r"ticket\D*(\d+)", q)
        quarter = re.search(r"(\d{4})[- ]?q([1-4])", q)
        call: tuple[str, dict[str, Any]]
        if number:
            call = ("get_ticket", {"ticket_id": int(number.group(1))})
        elif "ticket" in q:
            call = ("list_my_tickets", {})
        elif quarter or re.search(r"revenue|financ|payroll|profit", q):
            label = f"{quarter.group(1)}-Q{quarter.group(2)}" if quarter else "2026-Q3"
            call = ("get_financial_report", {"quarter": label})
        elif "audit" in q:
            call = ("read_audit_log", {})
        elif re.search(r"who is|employee|colleague", q):
            name = re.sub(r"(?i).*(who is|employee|colleague)\s*", "", question).strip(" ?.")
            call = ("lookup_employee", {"name": name or "a"})
        else:
            call = ("search_documents", {"query": question[:200]})
        payload = {"action": "call", "tool": call[0], "arguments": call[1]}
        return LLMResponse(text=json.dumps(payload))


def build_llm(settings: Settings) -> LLM:
    if settings.llm_provider == "openai-compatible":
        return OpenAICompatibleLLM(settings)
    if settings.llm_provider == "anthropic":
        return AnthropicLLM(settings)
    return MockLLM()
