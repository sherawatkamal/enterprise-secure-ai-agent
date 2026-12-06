from types import SimpleNamespace

import anthropic
import httpx
import pytest

from corvane.llm import AnthropicLLM, LLMError, MockLLM, OpenAICompatibleLLM, build_llm


def server(settings, *responses):
    replies = list(responses)

    def handle(request):
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    configured = settings.model_copy(update={"llm_model": "m"})
    return OpenAICompatibleLLM(configured, httpx.MockTransport(handle), sleep=lambda _: None)


OK = httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}],
                               "usage": {"prompt_tokens": 4, "completion_tokens": 1}})  # fmt: skip


def test_retries_then_succeeds(settings):
    llm = server(settings, httpx.Response(503), httpx.ConnectError("x"), OK)
    assert llm.complete("s", "u", None).input_tokens == 4


@pytest.mark.parametrize(
    ("responses", "message"),
    [([httpx.Response(400)], "HTTP 400"), ([httpx.ReadTimeout("x")] * 3, "ReadTimeout"),
     ([httpx.Response(200, json={})], "unexpected")],
)  # fmt: skip
def test_failures(settings, responses, message):
    with pytest.raises(LLMError, match=message):
        server(settings, *responses).complete("s", "u", None)


def test_anthropic_with_a_stub(settings):
    sent = {}
    outcomes = [
        SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text="x")],
                        usage=SimpleNamespace(input_tokens=1, output_tokens=1)),
        SimpleNamespace(stop_reason="refusal"),
        anthropic.APIConnectionError(request=httpx.Request("POST", "http://x")),
    ]  # fmt: skip

    def create(**kwargs):
        sent.update(kwargs)
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    client = SimpleNamespace(messages=SimpleNamespace(create=create))
    llm = AnthropicLLM(settings.model_copy(update={"llm_model": "m"}), client)
    assert llm.complete("s", "u", {"type": "object"}).text == "x"
    assert "temperature" not in sent
    assert sent["output_config"]["format"]["schema"] == {"type": "object"}
    for _ in range(2):
        with pytest.raises(LLMError):
            llm.complete("s", "u", None)


def test_provider_selection(settings):
    assert isinstance(build_llm(settings), MockLLM)
    for provider in ("openai-compatible", "anthropic"):
        with pytest.raises(ValueError, match="CORVANE_LLM_MODEL"):
            build_llm(settings.model_copy(update={"llm_provider": provider}))


@pytest.mark.parametrize(
    ("question", "tool"),
    [("Show ticket 4", "get_ticket"), ("my tickets", "list_my_tickets"),
     ("payroll 2026 q2", "get_financial_report"), ("audit trail", "read_audit_log"),
     ("who is Ada", "lookup_employee"), ("returns policy", "search_documents")],
)  # fmt: skip
def test_mock_planner_choices(question, tool):
    import json

    reply = MockLLM().complete("s", f"<question>{question}</question>", None)
    assert json.loads(reply.text)["tool"] == tool
