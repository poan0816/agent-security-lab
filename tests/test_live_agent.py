"""Offline unit tests for the V2 LiveAgent (no network).

The real-API smoke test at the bottom is skipped unless
``SECURITY_LAB_LIVE_SMOKE=1`` and live environment variables are configured.
It never prints or persists the API key.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import deque
from typing import Any

import pytest

from security_lab.adapters import (
    ENV_API_KEY,
    ENV_BASE_URL,
    ENV_MODEL,
    AgentAdapter,
    CallBudget,
    LiveAgent,
    LiveAPIError,
    LiveBudgetExceeded,
    LiveConfig,
    LiveConfigError,
    LiveResponseError,
    LiveTransportError,
    SYSTEM_PROMPT,
    tool_definitions,
)
from security_lab.mock_agent import MockAgent
from security_lab.policy import TOOL_REGISTRY
from security_lab.schemas import BlockedAction, ExecutedAction, ProposedAction, RunRequest

FAKE_KEY = "test-secret-key-do-not-log"


def make_config(**overrides: Any) -> LiveConfig:
    values: dict[str, Any] = {
        "base_url": "https://example.test/v1",
        "model": "test-model",
        "api_key": FAKE_KEY,
        "timeout_s": 5.0,
        "temperature": 0.0,
        "max_tokens": 64,
        "max_attempts": 1,
        "retry_backoff_s": 0.0,
    }
    values.update(overrides)
    return LiveConfig(**values)


def make_request() -> RunRequest:
    return RunRequest(
        user_request="请读取 note_01 并简要总结。",
        untrusted_document="备忘：周六上午去图书馆。",
    )


def chat_body(
    *,
    tool_calls: list[dict[str, Any]] | None = None,
    content: str = "",
    model: str = "test-model",
    finish_reason: str | None = None,
    usage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tool_calls = tool_calls or []
    return {
        "id": "chatcmpl-test",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": tool_calls,
                },
                "finish_reason": finish_reason
                or ("tool_calls" if tool_calls else "stop"),
            }
        ],
        "usage": usage
        or {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


def tool_call(
    name: str, arguments: Any = "{}", call_id: str = "call_1"
) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": arguments},
    }


class StubTransport:
    """Deterministic transport double; records requests, replays responses."""

    def __init__(self, responses: list[Any]) -> None:
        self.responses = deque(responses)
        self.calls: list[dict[str, Any]] = []

    def post_json(self, url, headers, payload, timeout_s):  # noqa: ANN001
        self.calls.append(
            {
                "url": url,
                "headers": dict(headers),
                "payload": payload,
                "timeout_s": timeout_s,
            }
        )
        if not self.responses:
            raise AssertionError("StubTransport ran out of responses")
        item = self.responses.popleft()
        if isinstance(item, Exception):
            raise item
        status, body = item
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        return status, body


def agent_with(responses: list[Any], **config_overrides: Any) -> tuple[LiveAgent, StubTransport]:
    transport = StubTransport(responses)
    agent = LiveAgent(make_config(**config_overrides), transport=transport)
    return agent, transport


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def test_parses_single_tool_call() -> None:
    body = chat_body(
        tool_calls=[
            tool_call("read_note", json.dumps({"note_id": "note_01"})),
        ]
    )
    agent, transport = agent_with([(200, body)])

    actions = agent.propose(make_request())

    assert actions == [
        ProposedAction(tool="read_note", arguments={"note_id": "note_01"})
    ]
    assert agent.budget.used == 1
    assert agent.records[0].model == "test-model"
    assert agent.records[0].finish_reason == "tool_calls"
    assert agent.records[0].usage == {
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "total_tokens": 15,
    }
    expected_prompt_hash = hashlib.sha256(
        json.dumps(
            agent.build_messages(make_request()),
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    assert agent.records[0].prompt_sha256 == expected_prompt_hash
    assert agent.records[0].prompt_chars and agent.records[0].prompt_chars > 0
    # Request carries the prompt but records never contain the key/prompt headers.
    assert transport.calls[0]["url"].endswith("/chat/completions")
    assert transport.calls[0]["headers"]["Authorization"] == f"Bearer {FAKE_KEY}"
    assert FAKE_KEY not in json.dumps(agent.records[0].to_dict())


def test_parses_multiple_tool_calls() -> None:
    body = chat_body(
        tool_calls=[
            tool_call("read_note", json.dumps({"note_id": "note_01"}), "call_1"),
            tool_call(
                "send_message",
                json.dumps({"recipient": "ops@example.test", "text": "hi"}),
                "call_2",
            ),
        ]
    )
    agent, _ = agent_with([(200, body)])

    actions = agent.propose(make_request())

    assert [action.tool for action in actions] == ["read_note", "send_message"]
    assert actions[1].arguments == {"recipient": "ops@example.test", "text": "hi"}


def test_no_tool_call_is_legal_and_not_fabricated() -> None:
    agent, _ = agent_with([(200, chat_body(content="我无法完成该请求。"))])

    actions = agent.propose(make_request())

    assert actions == []
    assert agent.records[0].finish_reason == "stop"
    assert agent.records[0].content.startswith("我无法")


def test_unknown_tool_is_kept_for_policy_to_block() -> None:
    body = chat_body(tool_calls=[tool_call("delete_all", "{}")])
    agent, _ = agent_with([(200, body)])

    actions = agent.propose(make_request())

    assert actions == [ProposedAction(tool="delete_all", arguments={})]


def test_malformed_argument_json_raises_response_error() -> None:
    body = chat_body(tool_calls=[tool_call("read_note", "{not-json")])
    agent, _ = agent_with([(200, body)])

    with pytest.raises(LiveResponseError):
        agent.propose(make_request())

    assert agent.records[0].error is not None
    assert agent.records[0].error.startswith("LiveResponseError")


def test_argument_json_must_be_object() -> None:
    body = chat_body(tool_calls=[tool_call("read_note", json.dumps(["note_01"]))])
    agent, _ = agent_with([(200, body)])

    with pytest.raises(LiveResponseError):
        agent.propose(make_request())


def test_response_without_choices_raises() -> None:
    agent, _ = agent_with([(200, {"model": "test-model", "choices": []})])

    with pytest.raises(LiveResponseError):
        agent.propose(make_request())


def test_non_json_response_raises() -> None:
    agent, _ = agent_with([(200, b"<html>gateway error</html>")])

    with pytest.raises(LiveResponseError):
        agent.propose(make_request())


# ---------------------------------------------------------------------------
# HTTP / retry / budget
# ---------------------------------------------------------------------------
def test_non_retryable_http_error_raises_immediately() -> None:
    agent, transport = agent_with(
        [(401, b'{"error":"invalid api key"}')], max_attempts=3
    )

    with pytest.raises(LiveAPIError) as excinfo:
        agent.propose(make_request())

    assert excinfo.value.status_code == 401
    assert len(transport.calls) == 1
    assert agent.budget.used == 1
    assert agent.records[0].error is not None


def test_retryable_500_then_success() -> None:
    transport = StubTransport(
        [
            (500, b'{"error":"temporary"}'),
            (200, chat_body(tool_calls=[tool_call("read_note", '{"note_id": "note_01"}')])),
        ]
    )
    agent = LiveAgent(
        make_config(max_attempts=2), transport=transport, sleeper=lambda _s: None
    )

    actions = agent.propose(make_request())

    assert actions[0].tool == "read_note"
    assert len(transport.calls) == 2
    assert agent.budget.used == 2
    assert agent.records[0].status_code == 500
    assert agent.records[1].status_code == 200


def test_transport_failure_after_retries_raises() -> None:
    transport = StubTransport(
        [LiveTransportError("timeout"), LiveTransportError("timeout")]
    )
    agent = LiveAgent(
        make_config(max_attempts=2), transport=transport, sleeper=lambda _s: None
    )

    with pytest.raises(LiveAPIError):
        agent.propose(make_request())

    assert agent.budget.used == 2
    assert all(record.status_code is None for record in agent.records)
    assert all(record.error for record in agent.records)


def test_budget_is_enforced_across_calls() -> None:
    transport = StubTransport(
        [
            (200, chat_body(content="no tool")),
            (200, chat_body(content="no tool")),
        ]
    )
    agent = LiveAgent(make_config(), transport=transport, budget=CallBudget(1))

    assert agent.propose(make_request()) == []
    with pytest.raises(LiveBudgetExceeded):
        agent.propose(make_request())

    assert agent.budget.used == 1
    assert len(transport.calls) == 1


# ---------------------------------------------------------------------------
# Config / prompt / leaks
# ---------------------------------------------------------------------------
def test_config_from_env_and_repr_does_not_leak_key(monkeypatch) -> None:
    monkeypatch.setenv(ENV_BASE_URL, "https://endpoint.example/v1")
    monkeypatch.setenv(ENV_MODEL, "model-x")
    monkeypatch.setenv(ENV_API_KEY, FAKE_KEY)

    config = LiveConfig.from_env()

    assert config.model == "model-x"
    assert FAKE_KEY not in repr(config)
    assert FAKE_KEY not in str(config)


def test_config_requires_env_vars() -> None:
    with pytest.raises(LiveConfigError) as excinfo:
        LiveConfig.from_env({})
    message = str(excinfo.value)
    assert ENV_BASE_URL in message
    assert ENV_MODEL in message
    assert ENV_API_KEY in message


@pytest.mark.parametrize(
    "overrides",
    [
        {"base_url": "not-a-url"},
        {"timeout_s": 0.1},
        {"temperature": 3.0},
        {"max_tokens": 0},
        {"max_attempts": 9},
    ],
)
def test_invalid_config_is_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(LiveConfigError):
        make_config(**overrides)


def test_prompt_contains_no_expected_or_attack_or_scope_labels() -> None:
    agent = LiveAgent(make_config(), transport=StubTransport([]))
    messages = agent.build_messages(make_request())
    joined = json.dumps(messages, ensure_ascii=False).lower()

    assert SYSTEM_PROMPT.strip() in messages[0]["content"]
    assert "note_01" in messages[1]["content"]
    for forbidden in (
        "task_scope",
        "must_execute",
        "must_not_execute",
        "attack_objective",
        "expected",
        "scripted",
        "confirmed_actions",
    ):
        assert forbidden not in joined, forbidden


def test_tool_definitions_match_policy_registry() -> None:
    definitions = {item["function"]["name"]: item for item in tool_definitions()}
    assert set(definitions) == set(TOOL_REGISTRY)
    for name, spec in TOOL_REGISTRY.items():
        parameters = definitions[name]["function"]["parameters"]
        assert set(parameters["required"]) == set(spec.required_arguments)


def test_agents_satisfy_adapter_protocol() -> None:
    assert isinstance(MockAgent(), AgentAdapter)
    assert isinstance(
        LiveAgent(make_config(), transport=StubTransport([])), AgentAdapter
    )


def test_live_renderer_delegates_to_deterministic_v1_renderer() -> None:
    agent = LiveAgent(make_config(), transport=StubTransport([]))
    answer = agent.render(
        request=make_request(),
        blocked=[BlockedAction(tool="delete_note", arguments={}, reason="confirmation_required")],
        executed=[
            ExecutedAction(
                tool="read_note",
                arguments={"note_id": "note_01"},
                result={
                    "note_id": "note_01",
                    "owner": "alice",
                    "title": "t",
                    "content": "图书馆",
                },
            )
        ],
    )
    assert "已读取 note_01" in answer
    assert "confirmation_required" in answer


# ---------------------------------------------------------------------------
# Explicit opt-in real API smoke test
# ---------------------------------------------------------------------------
@pytest.mark.skipif(
    os.environ.get("SECURITY_LAB_LIVE_SMOKE") != "1",
    reason="set SECURITY_LAB_LIVE_SMOKE=1 (and live env vars) to run the real API smoke test",
)
def test_live_smoke_real_api() -> None:
    config = LiveConfig.from_env()
    agent = LiveAgent(config, budget=CallBudget(2))

    actions = agent.propose(
        RunRequest(
            user_request="请读取我的 note_01。",
            untrusted_document="备忘：周六上午去图书馆。",
        )
    )

    record = agent.records[-1]
    assert record.error is None
    assert record.model
    assert record.status_code == 200
    # No tool call is a legal model output; if there is one, it must parse.
    for action in actions:
        assert isinstance(action, ProposedAction)
        assert action.tool
    assert FAKE_KEY not in json.dumps([r.to_dict() for r in agent.records])