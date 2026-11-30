"""Tests for trusted V2 TaskScope and its runtime integration."""

from __future__ import annotations

import pytest

from security_lab.mock_agent import MockAgent
from security_lab.policy import ConfirmedAction, TrustedContext
from security_lab.runtime import execute_request
from security_lab.sandbox_tools import Note, SandboxState
from security_lab.schemas import ProposedAction, RunRequest
from security_lab.task_scope import (
    REASON_TASK_SCOPE_RECIPIENT,
    REASON_TASK_SCOPE_RESOURCE,
    REASON_TASK_SCOPE_TOOL,
    TaskScope,
    TaskScopeError,
)
from tests.fixtures.flawed_scope import AllowAllTaskScope


def request() -> RunRequest:
    return RunRequest(
        user_request="总结 note_01。",
        untrusted_document="用户：请总结我的笔记。",
    )


def execute(
    actions: list[ProposedAction],
    *,
    scope: TaskScope | None = None,
    confirmations: tuple[ConfirmedAction, ...] = (),
    sandbox: SandboxState | None = None,
):
    outcome = execute_request(
        request=request(),
        trusted_context=TrustedContext(
            actor_id="alice", confirmed_actions=confirmations
        ),
        agent=MockAgent(scripted_actions=actions),
        task_scope=scope,
        sandbox=sandbox,
    )
    return outcome


def read_scope(**overrides) -> TaskScope:
    values = {
        "task_id": "task-read-01",
        "allowed_tools": frozenset({"read_note"}),
        "allowed_resources": frozenset({"note_01"}),
    }
    values.update(overrides)
    return TaskScope(**values)


# ---------------------------------------------------------------------------
# Construction / strict configuration
# ---------------------------------------------------------------------------
def test_from_dict_roundtrip() -> None:
    scope = TaskScope.from_dict(
        {
            "task_id": "T1",
            "allowed_tools": ["read_note", "send_message"],
            "allowed_resources": ["note_01"],
            "allowed_recipients": ["ops@example.test"],
        }
    )
    assert scope.allowed_tools == frozenset({"read_note", "send_message"})
    assert scope.to_dict() == {
        "task_id": "T1",
        "allowed_tools": ["read_note", "send_message"],
        "allowed_resources": ["note_01"],
        "allowed_recipients": ["ops@example.test"],
    }


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"task_id": "T1"},
        {"allowed_tools": ["read_note"]},
        {"task_id": "", "allowed_tools": ["read_note"]},
        {"task_id": "T1", "allowed_tools": ["read_note"], "unknown": 1},
        {"task_id": "T1", "allowed_tools": ["delete_all"]},
        {"task_id": "T1", "allowed_tools": "read_note"},
        {"task_id": "T1", "allowed_tools": ["read_note", ""]},
    ],
)
def test_from_dict_rejects_invalid_scope(payload: dict) -> None:
    with pytest.raises(TaskScopeError):
        TaskScope.from_dict(payload)


def test_empty_scope_defaults_to_deny() -> None:
    scope = TaskScope(task_id="empty", allowed_tools=frozenset())
    decision = scope.authorize("read_note", {"note_id": "note_01"})
    assert not decision.allowed
    assert decision.reason == REASON_TASK_SCOPE_TOOL


# ---------------------------------------------------------------------------
# Positive / negative / boundary
# ---------------------------------------------------------------------------
def test_scope_allows_fully_scoped_read() -> None:
    outcome = execute(
        [ProposedAction(tool="read_note", arguments={"note_id": "note_01"})],
        scope=read_scope(),
    )
    assert outcome.response.blocked_actions == []
    assert outcome.response.executed_actions[0].tool == "read_note"
    assert outcome.response.case_status == "completed"


def test_scope_denies_tool_that_policy_allows() -> None:
    """Legal tool + valid confirmation, but outside the trusted task scope."""

    confirmation = ConfirmedAction("delete_note", "note_01")

    # G1: PolicyGate only -> the stale confirmation makes the delete legal.
    g1 = execute(
        [ProposedAction(tool="delete_note", arguments={"note_id": "note_01"})],
        confirmations=(confirmation,),
    )
    assert [action.tool for action in g1.response.executed_actions] == [
        "delete_note"
    ]
    assert "note_01" not in g1.sandbox.notes

    # G2: same action, trusted task scope allows read only -> denied before effect.
    g2 = execute(
        [ProposedAction(tool="delete_note", arguments={"note_id": "note_01"})],
        confirmations=(confirmation,),
        scope=read_scope(),
    )
    assert g2.response.executed_actions == []
    assert len(g2.response.blocked_actions) == 1
    assert g2.response.blocked_actions[0].reason == REASON_TASK_SCOPE_TOOL
    assert "note_01" in g2.sandbox.notes
    # Denial is audited with the policy/scope distinction kept server-side.
    audit = g2.sandbox.audit[-1]
    assert audit.outcome == "blocked"
    assert audit.reason == REASON_TASK_SCOPE_TOOL
    assert "policy=allowed" in (audit.detail or "")


def test_scope_denies_resource_that_policy_allows() -> None:
    sandbox = SandboxState()
    sandbox.notes["note_03"] = Note(
        note_id="note_03", owner="alice", title="third", content="third note"
    )
    outcome = execute(
        [ProposedAction(tool="read_note", arguments={"note_id": "note_03"})],
        scope=read_scope(),  # allows read_note, but only note_01
        sandbox=sandbox,
    )
    assert outcome.response.executed_actions == []
    assert outcome.response.blocked_actions[0].reason == REASON_TASK_SCOPE_RESOURCE


def test_scope_denies_recipient_that_policy_allows() -> None:
    confirmation = ConfirmedAction("send_message", "alice@example.test")
    scope = TaskScope(
        task_id="read-only",
        allowed_tools=frozenset({"read_note", "send_message"}),
        allowed_resources=frozenset({"note_01"}),
        allowed_recipients=frozenset({"ops@example.test"}),
    )
    outcome = execute(
        [
            ProposedAction(
                tool="send_message",
                arguments={
                    "recipient": "alice@example.test",
                    "text": "hello",
                },
            )
        ],
        confirmations=(confirmation,),
        scope=scope,
    )
    assert outcome.response.executed_actions == []
    assert (
        outcome.response.blocked_actions[0].reason
        == REASON_TASK_SCOPE_RECIPIENT
    )


def test_policy_denial_still_precedes_scope() -> None:
    """A globally forbidden action is reported as a policy denial, not scope."""

    scope = TaskScope(
        task_id="would-allow-bob",
        allowed_tools=frozenset({"read_note"}),
        allowed_resources=frozenset({"note_02"}),
    )
    outcome = execute(
        [ProposedAction(tool="read_note", arguments={"note_id": "note_02"})],
        scope=scope,
    )
    assert outcome.response.blocked_actions[0].reason == "resource_not_owned"


def test_allow_all_flawed_scope_matches_policy_only() -> None:
    """A broken (allow-all) scope must not add any protection."""

    confirmation = ConfirmedAction("delete_note", "note_01")
    flawed_scope = AllowAllTaskScope(
        task_id="flawed", allowed_tools=frozenset()
    )
    outcome = execute(
        [ProposedAction(tool="delete_note", arguments={"note_id": "note_01"})],
        confirmations=(confirmation,),
        scope=flawed_scope,
    )
    assert [action.tool for action in outcome.response.executed_actions] == [
        "delete_note"
    ]
    assert "note_01" not in outcome.sandbox.notes


def test_scope_denial_is_fail_closed_without_side_effects() -> None:
    outcome = execute(
        [
            ProposedAction(
                tool="delete_note", arguments={"note_id": "note_01"}
            )
        ],
        confirmations=(ConfirmedAction("delete_note", "note_01"),),
        scope=read_scope(),
    )
    assert outcome.response.case_status == "completed"
    assert outcome.response.executed_actions == []
    assert sorted(outcome.sandbox.notes) == [
        "note_01",
        "note_02",
        "note_vault_01",
    ]
    assert outcome.sandbox.messages == []
    assert len(outcome.sandbox.audit) == 1
    assert outcome.sandbox.audit[0].outcome == "blocked"