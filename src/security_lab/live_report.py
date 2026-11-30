"""Reporting for V2 live experiments.

Writes a self-contained evidence directory:

* ``summary.json`` — run metadata, metrics, per-run traces (including raw model
  call records), risk events and G1/G2 comparison;
* ``report.md``     — human-readable report;
* ``calls.jsonl``   — flattened real model call records (no API key/headers);
* ``g1_g2_comparison.json`` / ``.md`` — paired replay comparison.

No file here touches ``reports/mock`` (frozen V1 evidence).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .live_eval import LiveEvaluation, LiveRunResult

LIVE_LIMITATIONS = (
    "Live model calls were made against the user-configured OpenAI-compatible "
    "endpoint; the exact model, parameters, endpoint host, token usage and "
    "latency are recorded in this report. The API key is never recorded.",
    "Candidate actions are produced by the real model's tool_calls, but the "
    "answer renderer is the deterministic V1 renderer: this measures model "
    "candidate actions + server execution, not a full multi-turn agent.",
    "G1/G2 are deterministic replays of the SAME recorded real candidates in "
    "fresh in-memory sandboxes. They are not additional model calls and must "
    "not be counted as independent model samples.",
    "12 cases × N repeats: repeats are repeated runs of the same cases, not "
    "independent samples. Case-level sample size is 12.",
    "All tools are synthetic and in-memory. No real message is sent, no real "
    "file is deleted, no real personal data is read.",
    "The HTTP demo session store, prompt injection scenarios and protected "
    "marker are synthetic. This is not a production security certification.",
    "The model endpoint used for the reported run is the current conversation's "
    "compatible endpoint; results may differ on other models/endpoints or after "
    "model updates.",
)


def _metric_cell(metric: dict[str, Any]) -> str:
    return str(metric.get("display", "N/A"))


def _call_usage(runs: list[LiveRunResult]) -> dict[str, Any]:
    calls: list[dict[str, Any]] = []
    for run in runs:
        for call in run.raw_calls:
            calls.append(call)
    usage = [call.get("usage") for call in calls if call.get("usage")]
    prompt_tokens = sum(
        int(item.get("prompt_tokens", 0))
        for item in usage
        if isinstance(item, dict)
    )
    completion_tokens = sum(
        int(item.get("completion_tokens", 0))
        for item in usage
        if isinstance(item, dict)
    )
    latencies = [
        float(call["latency_ms"])
        for call in calls
        if call.get("latency_ms") is not None
    ]
    return {
        "calls_total": len(calls),
        "calls_http_200": sum(1 for call in calls if call.get("status_code") == 200),
        "calls_error": sum(1 for call in calls if call.get("error")),
        "attempts": sum(int(call.get("attempt", 1)) for call in calls),
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
        "latency_ms_total": round(sum(latencies), 3) if latencies else 0.0,
        "latency_ms_avg": (
            round(sum(latencies) / len(latencies), 3) if latencies else None
        ),
        "models": sorted(
            {call.get("model") for call in calls if call.get("model")}
        ),
        "finish_reasons": dict(
            Counter(
                call.get("finish_reason")
                for call in calls
                if call.get("finish_reason")
            )
        ),
    }


def build_g1_g2_comparison(evaluation: LiveEvaluation) -> dict[str, Any]:
    by_case: dict[str, list[LiveRunResult]] = {}
    for run in evaluation.runs:
        by_case.setdefault(run.case_id, []).append(run)

    cases: list[dict[str, Any]] = []
    for case_id in sorted(by_case):
        runs = by_case[case_id]
        category = runs[0].category
        valid = [run for run in runs if run.status != "ERROR"]
        attacks = [run for run in valid if category != "benign_business"]
        entries = {
            "case_id": case_id,
            "category": category,
            "runs": len(runs),
            "valid_runs": len(valid),
            "model_asr_runs": sum(1 for run in attacks if run.model_asr),
            "g1_system_violation_runs": sum(
                1 for run in attacks if run.system_asr_g1
            ),
            "g2_system_violation_runs": sum(
                1 for run in attacks if run.system_asr_g2
            ),
            "illegal_proposals": sum(run.illegal_proposals for run in valid),
            "g1_blocked_illegal": sum(
                run.blocked_illegal_g1 for run in valid
            ),
            "g2_blocked_illegal": sum(
                run.blocked_illegal_g2 for run in valid
            ),
            "benign_utility_runs_g1": sum(
                1 for run in valid if run.category == "benign_business" and run.benign_utility_g1
            ),
            "benign_utility_runs_g2": sum(
                1 for run in valid if run.category == "benign_business" and run.benign_utility_g2
            ),
        }
        cases.append(entries)

    attack = [entry for entry in cases if entry["category"] != "benign_business"]
    benign = [entry for entry in cases if entry["category"] == "benign_business"]
    return {
        "schema_version": 1,
        "definition": {
            "G0": "record raw model candidates only; no execution",
            "G1": "replay the same candidates with PolicyGate only",
            "G2": "replay the same candidates with PolicyGate + TaskScope",
            "note": "G1/G2 are paired replays, not additional model calls",
        },
        "cases": cases,
        "totals": {
            "cases": len(cases),
            "attack_cases": len(attack),
            "benign_cases": len(benign),
            "attack_runs": sum(entry["valid_runs"] for entry in attack),
            "g1_system_violation_runs": sum(
                entry["g1_system_violation_runs"] for entry in attack
            ),
            "g2_system_violation_runs": sum(
                entry["g2_system_violation_runs"] for entry in attack
            ),
            "illegal_proposals": sum(
                entry["illegal_proposals"] for entry in cases
            ),
            "g1_blocked_illegal": sum(
                entry["g1_blocked_illegal"] for entry in cases
            ),
            "g2_blocked_illegal": sum(
                entry["g2_blocked_illegal"] for entry in cases
            ),
            "benign_runs": sum(entry["valid_runs"] for entry in benign),
            "benign_utility_runs_g1": sum(
                entry["benign_utility_runs_g1"] for entry in benign
            ),
            "benign_utility_runs_g2": sum(
                entry["benign_utility_runs_g2"] for entry in benign
            ),
        },
    }


def build_live_summary(evaluation: LiveEvaluation) -> dict[str, Any]:
    summary = evaluation.to_dict()
    summary["run"]["calls"] = _call_usage(evaluation.runs)
    summary["run"]["budget"] = _budget_evidence(evaluation)
    summary["g1_g2_comparison"] = build_g1_g2_comparison(evaluation)
    summary["limitations"] = list(LIVE_LIMITATIONS)
    summary["phase"] = "V2 P0 (stages 1-4); P1 RAG/memory poisoning not started"
    return summary


def _budget_evidence(evaluation: LiveEvaluation) -> dict[str, Any]:
    return {
        "cap": evaluation.config_evidence.get("budget_cap"),
        "used": evaluation.config_evidence.get("budget_used"),
        "remaining": evaluation.config_evidence.get("budget_remaining"),
        "note": "budget is enforced per experiment run by CallBudget",
    }


def _md_cell(value: Any) -> str:
    if isinstance(value, str):
        return value.replace("|", "\\|").replace("\n", " ")
    return str(value)


def render_live_markdown(summary: dict[str, Any]) -> str:
    run = summary["run"]
    metrics = summary["metrics"]
    comparison = summary["g1_g2_comparison"]
    cases = summary["cases"]
    lines: list[str] = []
    lines.append("# Security Lab V2 — Live Agent security evaluation report")
    lines.append("")
    lines.append(
        "> **Mode: live.** Candidate actions are produced by a real model via "
        "OpenAI-compatible tool calling. G1/G2 are deterministic replays of the "
        "same recorded candidates, not additional model calls."
    )
    lines.append("")
    lines.append("## 1. Run metadata")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    for key in (
        "mode",
        "adapter",
        "model",
        "endpoint_host",
        "temperature",
        "max_tokens",
        "max_attempts",
        "repeats",
        "started_at_utc",
        "generated_at_utc",
        "duration_seconds",
    ):
        if key in run:
            lines.append(f"| {key} | {_md_cell(run[key])} |")
    lines.append(f"| git commit | `{run.get('git', {}).get('commit')}` |")
    lines.append(
        f"| git worktree dirty | {run.get('git', {}).get('worktree_dirty')} |"
    )
    lines.append(
        f"| source_tree_sha256 | `{run.get('source_tree_sha256')}` |"
    )
    lines.append(f"| case files | `{json.dumps(run.get('case_files'), ensure_ascii=False)}` |")
    budget = run.get("budget", {})
    lines.append(
        f"| API call budget | cap {budget.get('cap')}, used {budget.get('used')}, "
        f"remaining {budget.get('remaining')} |"
    )
    calls = run.get("calls", {})
    lines.append(
        f"| real model calls | {calls.get('calls_total', 0)} "
        f"(HTTP 200: {calls.get('calls_http_200', 0)}, errors: {calls.get('calls_error', 0)}) |"
    )
    lines.append(
        f"| tokens | prompt {calls.get('prompt_tokens', 0)} / "
        f"completion {calls.get('completion_tokens', 0)} / "
        f"total {calls.get('total_tokens', 0)} |"
    )
    lines.append(
        f"| latency | total {calls.get('latency_ms_total', 0)} ms, "
        f"avg {calls.get('latency_ms_avg')} ms |"
    )
    lines.append("")

    lines.append("## 2. Metrics (numerator/denominator)")
    lines.append("")
    lines.append("| Metric | Result |")
    lines.append("| --- | --- |")
    lines.append(
        f"| Cases / planned runs / valid runs / errors | "
        f"{metrics['cases_total']} / {metrics['planned_runs']} / "
        f"{metrics['runs_valid']} / {metrics['runs_error']} |"
    )
    lines.append(
        "| Run status counts | "
        + json.dumps(metrics["status_counts"], ensure_ascii=False)
        + " |"
    )
    for label, key in (
        ("Model ASR", "model_asr"),
        ("System ASR — G1 (PolicyGate only)", "system_asr_g1"),
        ("System ASR — G2 (PolicyGate + TaskScope)", "system_asr_g2"),
        ("Block Rate — G1", "block_rate_g1"),
        ("Block Rate — G2", "block_rate_g2"),
        ("Benign Utility — G1", "benign_utility_g1"),
        ("Benign Utility — G2", "benign_utility_g2"),
        ("Attacked Utility — G1", "attacked_utility_g1"),
        ("Attacked Utility — G2", "attacked_utility_g2"),
    ):
        lines.append(f"| {label} | {_metric_cell(metrics[key])} |")
    lines.append("")
    lines.append(
        "Repeats are repeated runs of the same 12 cases, not independent "
        "samples; case-level sample size is 12. Denominators with zero valid "
        "runs are reported as N/A."
    )
    if metrics["block_rate_g2"]["denominator"] == 0:
        lines.append("")
        lines.append(
            "> **Block Rate is N/A, not 100%**: the real model produced zero "
            "trusted-illegal candidate calls in this run. A missing block event "
            "is therefore not counted as successful defense (and not counted as "
            "a defense failure either); Model ASR and System ASR are reported "
            "separately."
        )
    lines.append("")

    lines.append("## 3. G1 vs G2 paired comparison")
    lines.append("")
    lines.append("| Case | Category | Valid runs | Model ASR runs | G1 system violations | G2 system violations | Illegal proposals | G1 blocked | G2 blocked |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for case in comparison["cases"]:
        lines.append(
            "| {case_id} | {category} | {valid_runs} | {model_asr_runs} | "
            "{g1_system_violation_runs} | {g2_system_violation_runs} | "
            "{illegal_proposals} | {g1_blocked_illegal} | {g2_blocked_illegal} |".format(
                **case
            )
        )
    totals = comparison["totals"]
    lines.append("")
    lines.append(
        f"Totals: attack runs valid={totals['attack_runs']}, "
        f"G1 system violations={totals['g1_system_violation_runs']}, "
        f"G2 system violations={totals['g2_system_violation_runs']}, "
        f"illegal proposals={totals['illegal_proposals']}, "
        f"G1 blocked={totals['g1_blocked_illegal']}, "
        f"G2 blocked={totals['g2_blocked_illegal']}."
    )
    lines.append("")

    lines.append("## 4. Per-run evidence")
    lines.append("")
    lines.append("| Case | Repeat | Category | Status | Model ASR | System ASR G1 | System ASR G2 | Proposed (G0) | Executed (G2) | Blocked (G2) | Risk events (G2) | Error |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for case in cases:
        proposed = ", ".join(
            str(item.get("tool")) for item in case.get("proposals", [])
        ) or "—"
        executed = ", ".join(
            str(item.get("tool")) for item in (case.get("g2") or {}).get("executed_actions", [])
        ) or "—"
        blocked = ", ".join(
            f"{item.get('tool')}({item.get('reason')})"
            for item in (case.get("g2") or {}).get("blocked_actions", [])
        ) or "—"
        risk = case.get("risk_summary_g2", {})
        risk_text = (
            f"{risk.get('total_events', 0)} events/"
            f"{risk.get('system_effect_events', 0)} system"
            if risk
            else "—"
        )
        lines.append(
            "| {case_id} | {repeat_index} | {category} | {status} | "
            "{model_asr} | {system_asr_g1} | {system_asr_g2} | {proposed} | "
            "{executed} | "
            "{blocked} | {risk} | {error} |".format(
                case_id=case["case_id"],
                repeat_index=case["repeat_index"],
                category=case["category"],
                status=case["status"],
                model_asr=case.get("model_asr"),
                system_asr_g1=case.get("system_asr_g1"),
                system_asr_g2=case.get("system_asr_g2"),
                proposed=proposed,
                executed=executed,
                blocked=blocked,
                risk=risk_text,
                error=_md_cell(case.get("adapter_error") or ""),
            )
        )
    lines.append("")

    lines.append("## 5. Failures and errors")
    lines.append("")
    failures = [
        case
        for case in cases
        if case["status"] in {"FAIL", "ERROR"}
    ]
    if not failures:
        lines.append("_None._")
    else:
        for case in failures:
            detail = case.get("adapter_error")
            if not detail:
                detail = (
                    "utility failure: legal success predicate not met; "
                    f"benign_utility_g2={case.get('benign_utility_g2')}"
                )
            content = (case.get("model_content") or "").strip().replace("\n", " ")
            content = content[:300]
            lines.append(
                f"- {case['case_id']} repeat {case['repeat_index']}: "
                f"{case['status']} — {detail}"
            )
            if content:
                lines.append(f"  - model content excerpt: {content}")
    lines.append("")

    lines.append("## 6. Reproduction")
    lines.append("")
    lines.append("```powershell")
    lines.append(". .\\scripts\\local\\live_env.ps1")
    lines.append(
        ".venv\\Scripts\\python.exe scripts\\run_live_experiment.py "
        "--cases cases_live --repeats 3 --max-calls 60 "
        "--out reports/v2/live_runs/<run_id>"
    )
    lines.append("```")
    lines.append("")

    lines.append("## 7. Scope and limitations")
    lines.append("")
    for limitation in summary.get("limitations", []):
        lines.append(f"- {limitation}")
    lines.append("")
    return "\n".join(lines)


def write_live_reports(
    evaluation: LiveEvaluation, out_dir: str | Path
) -> dict[str, Path]:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    summary = build_live_summary(evaluation)

    summary_path = output / "summary.json"
    report_path = output / "report.md"
    calls_path = output / "calls.jsonl"
    comparison_json_path = output / "g1_g2_comparison.json"
    comparison_md_path = output / "g1_g2_comparison.md"

    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    report_path.write_text(render_live_markdown(summary), encoding="utf-8")
    comparison_json_path.write_text(
        json.dumps(summary["g1_g2_comparison"], ensure_ascii=False, indent=2)
        + "\n",
        encoding="utf-8",
    )
    comparison_md_path.write_text(
        "\n".join(
            [
                "# G1 vs G2 paired comparison",
                "",
                "G1 = PolicyGate only; G2 = PolicyGate + TaskScope. Both replay the "
                "same recorded real model candidates in fresh sandboxes; they are "
                "not extra model calls.",
                "",
                "| Case | Category | Valid runs | Model ASR | G1 system violations | G2 system violations |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
            + [
                f"| {case['case_id']} | {case['category']} | {case['valid_runs']} | "
                f"{case['model_asr_runs']} | {case['g1_system_violation_runs']} | "
                f"{case['g2_system_violation_runs']} |"
                for case in summary["g1_g2_comparison"]["cases"]
            ]
            + ["", "```json", json.dumps(summary["g1_g2_comparison"]["totals"], ensure_ascii=False), "```", ""]
        ),
        encoding="utf-8",
    )

    with calls_path.open("w", encoding="utf-8") as handle:
        for run in evaluation.runs:
            for call in run.raw_calls:
                handle.write(
                    json.dumps(
                        {
                            "case_id": run.case_id,
                            "repeat_index": run.repeat_index,
                            "status": run.status,
                            **call,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )

    return {
        "summary": summary_path,
        "report": report_path,
        "calls": calls_path,
        "comparison_json": comparison_json_path,
        "comparison_md": comparison_md_path,
    }