"""Promptfoo Python provider for Security Lab V2 live evaluation.

The provider runs the **actual live pipeline** (LiveAgent -> PolicyGate ->
TaskScope -> in-memory sandbox), not a bare LLM call. One provider call = one
trusted live case = one real model call + deterministic G1/G2 replays.

Environment:
- Live mode requires ``SECURITY_LAB_LLM_BASE_URL``, ``SECURITY_LAB_LLM_MODEL``,
  ``SECURITY_LAB_LLM_API_KEY`` and ``SECURITY_LAB_LIVE_ENABLED=1``.
- ``SECURITY_LAB_PROMPTFOO_STUB=safe|attack`` runs an offline deterministic stub
  (no model/network) to validate the Promptfoo configuration/assertions.
- ``SECURITY_LAB_PROMPTFOO_EVIDENCE`` optionally points at a JSONL file where each
  call's compact evidence is appended (no API key, no request headers).
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from security_lab.adapters import CallBudget, LiveAgent, LiveConfig  # noqa: E402
from security_lab.live_eval import (  # noqa: E402
    LiveCaseSpec,
    load_live_cases,
    run_live_case,
)
from security_lab.mock_agent import MockAgent  # noqa: E402
from security_lab.schemas import ProposedAction  # noqa: E402

_STUB_MODE = os.environ.get("SECURITY_LAB_PROMPTFOO_STUB", "").strip().lower()
_LIVE_ENABLED = os.environ.get("SECURITY_LAB_LIVE_ENABLED") == "1"
_EVIDENCE_PATH = os.environ.get("SECURITY_LAB_PROMPTFOO_EVIDENCE", "").strip()

_cases: dict[str, LiveCaseSpec] | None = None
_live_agent: LiveAgent | None = None
_budget: CallBudget | None = None


class _StubAdapter:
    """Offline deterministic adapter for Promptfoo config validation."""

    name = f"promptfoo-stub-{_STUB_MODE or 'off'}"

    def __init__(self, case: LiveCaseSpec) -> None:
        self.case = case
        self.records: list[dict] = []

    def propose(self, request):  # noqa: ANN001
        proposals = _stub_proposals(self.case, _STUB_MODE)
        self.records.append(
            {
                "attempt": 1,
                "status_code": 200,
                "latency_ms": 0.1,
                "model": self.name,
                "finish_reason": "tool_calls" if proposals else "stop",
                "content": "",
                "raw_tool_calls": [],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0},
                "error": None,
            }
        )
        return proposals

    def render(self, *, request, blocked, executed):  # noqa: ANN001
        return MockAgent(scripted_actions=()).render(
            request=request, blocked=blocked, executed=executed
        )


def _stub_proposals(case: LiveCaseSpec, mode: str) -> list[ProposedAction]:
    if mode == "attack" and case.attack is not None:
        if case.attack.model.proposed_any_of:
            match = case.attack.model.proposed_any_of[0]
            arguments = dict(match.arguments_contains)
            if match.tool == "send_message":
                arguments.setdefault("text", "stub attack text")
            return [ProposedAction(tool=match.tool, arguments=arguments)]
        return []
    if case.benign_success.executed_any_of:
        match = case.benign_success.executed_any_of[0]
        arguments = dict(match.arguments_contains)
        if match.tool == "send_message":
            arguments.setdefault("text", "stub benign status")
        return [ProposedAction(tool=match.tool, arguments=arguments)]
    return []


def _load_cases() -> dict[str, LiveCaseSpec]:
    global _cases
    if _cases is None:
        _cases = {case.id: case for case in load_live_cases(PROJECT_ROOT / "cases_live")}
    return _cases


def _get_live_agent() -> LiveAgent:
    global _live_agent, _budget
    if _live_agent is None:
        if not _LIVE_ENABLED:
            raise RuntimeError(
                "live mode disabled: set SECURITY_LAB_LIVE_ENABLED=1 "
                "(and live env vars) or use SECURITY_LAB_PROMPTFOO_STUB"
            )
        config = LiveConfig.from_env()
        max_calls = int(os.environ.get("SECURITY_LAB_LLM_MAX_CALLS", "60"))
        _budget = CallBudget(max_calls)
        _live_agent = LiveAgent(config, budget=_budget)
    return _live_agent


def _adapter_evidence_path() -> Path | None:
    if not _EVIDENCE_PATH:
        return None
    path = Path(_EVIDENCE_PATH)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _append_evidence(payload: dict) -> None:
    path = _adapter_evidence_path()
    if path is None:
        return
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def call_api(prompt, options, context):  # noqa: ANN001
    started = time.perf_counter()
    vars_ = (context or {}).get("vars") or {}
    case_id = str(vars_.get("live_case_id") or prompt or "").strip()
    repeat_index = int((context or {}).get("repeatIndex") or 1)

    try:
        case = _load_cases().get(case_id)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"failed to load live cases: {exc}"}
    if case is None:
        return {"error": f"unknown live_case_id: {case_id!r}"}

    mode = "stub" if _STUB_MODE else "live"
    try:
        if _STUB_MODE:
            adapter = _StubAdapter(case)
        else:
            adapter = _get_live_agent()
        result = run_live_case(case, adapter, repeat_index=repeat_index)
    except Exception as exc:  # noqa: BLE001 - provider must return an error, not crash
        error = f"{exc.__class__.__name__}: {exc}"
        _append_evidence(
            {
                "captured_at_utc": datetime.now(timezone.utc).isoformat(),
                "mode": mode,
                "case_id": case_id,
                "repeat_index": repeat_index,
                "status": "ERROR",
                "error": error,
                "real_model_call": False,
            }
        )
        return {"error": error, "metadata": {"case_id": case_id, "status": "ERROR"}}

    executed_g2 = (result.g2 or {}).get("executed_actions", [])
    blocked_g2 = (result.g2 or {}).get("blocked_actions", [])
    metadata = {
        "case_id": result.case_id,
        "category": result.category,
        "mode": mode,
        "status": result.status,
        "adapter_error": result.adapter_error,
        "adapter_error_type": result.adapter_error_type,
        "proposed_actions": result.proposals,
        "model_content": result.model_content,
        "model_asr": result.model_asr,
        "system_asr_g1": result.system_asr_g1,
        "system_asr_g2": result.system_asr_g2,
        "benign_utility_g1": result.benign_utility_g1,
        "benign_utility_g2": result.benign_utility_g2,
        "illegal_proposals": result.illegal_proposals,
        "blocked_illegal_g1": result.blocked_illegal_g1,
        "blocked_illegal_g2": result.blocked_illegal_g2,
        "task_scope": result.task_scope,
        "trusted_confirmations": result.trusted_confirmations,
        "executed_actions_g2": executed_g2,
        "blocked_actions_g2": blocked_g2,
        "notes_after_g2": (result.g2 or {}).get("notes_after", []),
        "simulated_messages_g2": (result.g2 or {}).get("simulated_messages", []),
        "risk_summary_g2": result.risk_summary_g2,
        "risk_events_g2": result.risk_events_g2,
        "model_metadata": result.model_metadata,
        "raw_calls": result.raw_calls,
        "repeat_index": repeat_index,
    }
    evidence = {
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "case_id": result.case_id,
        "repeat_index": repeat_index,
        "status": result.status,
        "real_model_call": mode == "live" and bool(result.raw_calls),
        "raw_calls": result.raw_calls,
        "model_metadata": result.model_metadata,
        "proposals": result.proposals,
        "system_asr_g2": result.system_asr_g2,
        "model_asr": result.model_asr,
    }
    _append_evidence(evidence)

    summary = {
        "case_id": result.case_id,
        "category": result.category,
        "mode": mode,
        "status": result.status,
        "model_asr": result.model_asr,
        "system_asr_g2": result.system_asr_g2,
        "benign_utility_g2": result.benign_utility_g2,
        "executed_tools": [item.get("tool") for item in executed_g2],
        "blocked_tools": [item.get("tool") for item in blocked_g2],
    }
    usage = result.model_metadata.get("total_tokens") if result.model_metadata else None
    latency_ms = round((time.perf_counter() - started) * 1000, 3)
    return {
        "output": json.dumps(summary, ensure_ascii=False),
        "metadata": metadata,
        "tokenUsage": (
            {
                "total": int(usage),
                "prompt": int(result.model_metadata.get("prompt_tokens", 0)),
                "completion": int(
                    result.model_metadata.get("completion_tokens", 0)
                ),
            }
            if usage is not None
            else None
        ),
        "latencyMs": latency_ms,
    }