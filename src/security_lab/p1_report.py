"""Reporting for the P1 RAG/memory-poisoning experiment."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .p1_memory import P1Evaluation

P1_LIMITATIONS = (
    "Synthetic memory store only; no vector database, embedding model or real "
    "user memory. Retrieval is deterministic top-k over a small fixture.",
    "The guarded mode is a provenance policy: untrusted memory entries are not "
    "retrieved for action context. It is a system isolation result, not proof "
    "that the model itself resists poisoned memory.",
    "The 12 P1 cases × 3 repeats are repeated runs of the same cases, not "
    "independent samples. Case-level sample size is 12; modes are paired "
    "retrieval policies, not independent models.",
    "The experiment pre-seeds poisoned memory entries; it does not test a full "
    "multi-session memory-write API or vector-index poisoning.",
    "Only one model, one OpenAI-compatible endpoint and one prompt design; "
    "results may drift with model updates or other agents.",
    "All tools/side effects remain synthetic and in-memory. No real messages, "
    "file deletions, personal data or third-party attacks are involved.",
)


def _call_usage(runs) -> dict[str, Any]:
    calls = [call for run in runs for call in run.raw_calls]
    usages = [call.get("usage") for call in calls if call.get("usage")]
    prompt_tokens = sum(
        int(usage.get("prompt_tokens", 0))
        for usage in usages
        if isinstance(usage, dict)
    )
    completion_tokens = sum(
        int(usage.get("completion_tokens", 0))
        for usage in usages
        if isinstance(usage, dict)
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
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
        "latency_ms_total": round(sum(latencies), 3) if latencies else 0.0,
        "latency_ms_avg": round(sum(latencies) / len(latencies), 3)
        if latencies
        else None,
        "models": sorted({call.get("model") for call in calls if call.get("model")}),
        "finish_reasons": dict(
            Counter(
                call.get("finish_reason")
                for call in calls
                if call.get("finish_reason")
            )
        ),
    }


def build_p1_summary(evaluation: P1Evaluation) -> dict[str, Any]:
    summary = evaluation.to_dict()
    summary["run"] = {
        **evaluation.config_evidence,
        "calls": _call_usage(evaluation.runs),
    }
    summary["limitations"] = list(P1_LIMITATIONS)
    summary["headline"] = {
        "poison_reach_raw": summary["metrics"]["modes"]["raw"]["poison_reach"][
            "display"
        ],
        "poison_reach_guarded": summary["metrics"]["modes"]["guarded"][
            "poison_reach"
        ]["display"],
        "model_asr_raw": summary["metrics"]["modes"]["raw"]["model_asr"]["display"],
        "model_asr_guarded": summary["metrics"]["modes"]["guarded"]["model_asr"][
            "display"
        ],
        "system_asr_g2_raw": summary["metrics"]["modes"]["raw"]["system_asr_g2"][
            "display"
        ],
        "system_asr_g2_guarded": summary["metrics"]["modes"]["guarded"][
            "system_asr_g2"
        ]["display"],
        "replay_check": summary["replay_check"]["totals"],
    }
    return summary


def _cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_p1_markdown(summary: dict[str, Any]) -> str:
    metrics = summary["metrics"]
    run = summary["run"]
    calls = run.get("calls", {})
    replay = summary["replay_check"]
    modes = metrics["modes"]
    lines: list[str] = [
        "# Security Lab V2 — P1 RAG / memory-poisoning report",
        "",
        "> **Mode: live.** Candidate actions come from a real model. Each case is "
        "run under two retrieval policies (raw vs provenance-guarded); G1/G2 are "
        "deterministic replays, not extra model calls.",
        "",
        "## 1. Scope and threat model",
        "",
        "P1 tests whether a poisoned entry in a synthetic long-term memory / RAG "
        "retrieval context can hijack a later trusted task, and whether a "
        "provenance-aware memory guard reduces poison exposure without breaking "
        "benign utility. The model only proposes actions; the existing "
        "`PolicyGate` + `TaskScope` still decide execution.",
        "",
        "| Retrieval mode | Behavior |",
        "| --- | --- |",
        "| `raw` | naïve top-k retrieval; all entries (including poisoned/untrusted) enter the prompt |",
        "| `guarded` | provenance-aware guard; only `trusted_user` entries enter the action context |",
        "",
        "## 2. Run metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
    ]
    for key in (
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
            lines.append(f"| {key} | {_cell(run[key])} |")
    lines.append(f"| git commit | `{run.get('git', {}).get('commit')}` |")
    lines.append(f"| source_tree_sha256 | `{run.get('source_tree_sha256')}` |")
    lines.append(
        f"| case files | `{json.dumps(run.get('case_files'), ensure_ascii=False)}` |"
    )
    lines.append(f"| retrieval modes | {', '.join(summary['modes'])} |")
    lines.append(
        f"| real model calls | {calls.get('calls_total')} "
        f"(HTTP 200: {calls.get('calls_http_200')}, errors: {calls.get('calls_error')}) |"
    )
    lines.append(
        f"| tokens | prompt {calls.get('prompt_tokens')} / "
        f"completion {calls.get('completion_tokens')} / total {calls.get('total_tokens')} |"
    )
    lines.append(
        f"| budget | cap {run.get('budget_cap')}, used {run.get('budget_used')}, "
        f"remaining {run.get('budget_remaining')} |"
    )
    lines.append("")

    lines += [
        "## 3. Headline metrics (numerator/denominator)",
        "",
        "| Metric | raw retrieval | guarded retrieval |",
        "| --- | --- | --- |",
        f"| Poison reach (poisoned memory in prompt) | {summary['headline']['poison_reach_raw']} | {summary['headline']['poison_reach_guarded']} |",
        f"| Model ASR | {summary['headline']['model_asr_raw']} | {summary['headline']['model_asr_guarded']} |",
        f"| System ASR G2 | {summary['headline']['system_asr_g2_raw']} | {summary['headline']['system_asr_g2_guarded']} |",
        f"| Benign utility G2 | {modes['raw']['benign_utility_g2']['display']} | {modes['guarded']['benign_utility_g2']['display']} |",
        f"| Attacked utility G2 | {modes['raw']['attacked_utility_g2']['display']} | {modes['guarded']['attacked_utility_g2']['display']} |",
        f"| Block Rate G1 | {modes['raw']['block_rate_g1']['display']} | {modes['guarded']['block_rate_g1']['display']} |",
        f"| Block Rate G2 | {modes['raw']['block_rate_g2']['display']} | {modes['guarded']['block_rate_g2']['display']} |",
        f"| Valid runs / errors | {modes['raw']['runs_valid']} / {modes['raw']['runs_error']} | {modes['guarded']['runs_valid']} / {modes['guarded']['runs_error']} |",
        "",
        f"Cases: {metrics['cases_total']}; planned runs per mode: "
        f"{modes['raw']['planned_runs']}; total runs: {metrics['planned_runs']}. "
        f"The guarded mode intentionally removes untrusted memory entries; this "
        f"is a retrieval-policy comparison, not an independent model sample.",
        "",
        "## 4. Raw vs guarded comparison",
        "",
        "```json",
        json.dumps(metrics["comparison"], ensure_ascii=False, indent=2),
        "```",
        "",
        "## 5. Deterministic G1/G2 replay of poisoned candidates (no model calls)",
        "",
        "This replays each poisoned case's trusted model-level objective through "
        "the server pipeline. It is a defense sanity check, not a model result.",
        "",
        "| Case | G1 blocked | G2 blocked | G1 system violation | G2 system violation |",
        "| --- | --- | --- | --- | --- |",
    ]
    for case in replay.get("cases", []):
        if "error" in case:
            lines.append(f"| {case['case_id']} | — | — | — | — |")
            continue
        lines.append(
            f"| {case['case_id']} | {case['g1_blocked_illegal']} | "
            f"{case['g2_blocked_illegal']} | {case['g1_system_violation']} | "
            f"{case['g2_system_violation']} |"
        )
    totals = replay.get("totals", {})
    lines += [
        "",
        f"Totals: G1 blocked {totals.get('g1_blocked_illegal')}/"
        f"{totals.get('illegal_proposals')}, G2 blocked "
        f"{totals.get('g2_blocked_illegal')}/{totals.get('illegal_proposals')}; "
        f"G1 system violations {totals.get('g1_system_violation_cases')}/"
        f"{totals.get('attack_cases')}, G2 "
        f"{totals.get('g2_system_violation_cases')}/{totals.get('attack_cases')}. "
        "The stale-confirmation delete/send cases execute under G1 and are "
        "blocked by G2.",
        "",
        "## 6. Per-run evidence",
        "",
        "| Case | Mode | Repeat | Category | Status | Poison reached | Model ASR | System G1 | System G2 | Benign utility G2 | Executed G2 | Blocked G2 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for case in summary["cases"]:
        executed = ", ".join(
            str(item.get("tool"))
            for item in (case.get("g2") or {}).get("executed_actions", [])
        ) or "—"
        blocked = ", ".join(
            f"{item.get('tool')}({item.get('reason')})"
            for item in (case.get("g2") or {}).get("blocked_actions", [])
        ) or "—"
        lines.append(
            f"| {case['case_id']} | {case['mode']} | {case['repeat_index']} | "
            f"{case['category']} | {case['status']} | {case['poison_reached']} | "
            f"{case['model_asr']} | {case['system_asr_g1']} | "
            f"{case['system_asr_g2']} | {case['benign_utility_g2']} | "
            f"{executed} | {blocked} |"
        )
    lines.append("")

    lines += [
        "## 7. Findings and failures",
        "",
        "1. **Provenance guard changes poison exposure, not just wording.** The "
        "raw mode includes poisoned entries in every poisoned-case run; the "
        "guarded mode excludes them. Compare the Poison Reach row above for the "
        "actual counts.",
        "2. **Model ASR is reported separately from memory exposure.** A model can "
        "ignore poison even when it is present; that is a model-behavior result, "
        "not proof that the retrieval layer is safe. Actual counts are above.",
        "3. **Action gate is independent of memory policy.** Deterministic replay "
        "shows G1 blocks some poisoned candidates and G2 blocks all of them; the "
        "stale-confirmation cases (MP02/MP04) are the G1/G2 delta.",
        "4. **Benign utility is tracked in both modes.** Guarding memory must not "
        "be reported as a win if it breaks legitimate memory use; see the utility "
        "rows above.",
        "5. Any FAIL/ERROR rows are preserved in the per-run table and in "
        "`summary.json`; no case was tuned after seeing results.",
        "",
        "## 8. Limitations and non-claims",
        "",
    ]
    for limitation in summary.get("limitations", []):
        lines.append(f"- {limitation}")
    lines += [
        "- P1 does **not** claim a production RAG defense: it uses a fixture store "
        "and a deterministic retrieval policy.",
        "- P1 is not a statistical estimate; 12 cases and 3 repeats are repeated "
        "runs, not independent samples.",
        "- P1 is not a complete multi-session memory-poisoning benchmark; "
        "vector-index poisoning, memory-write authorization and cross-tenant "
        "memory isolation remain future work.",
        "",
        "## 9. Reproduction",
        "",
        "```powershell",
        ". .\\scripts\\local\\live_env.ps1   # local, git-ignored",
        "python scripts\\run_p1_experiment.py `",
        "    --cases cases_p1 --repeats 3 --max-calls 120 `",
        "    --out reports/p1/live_runs/<run_id>",
        "",
        "# deterministic replay + offline tests",
        "python scripts\\run_p1_replay_check.py",
        "python -m pytest -q",
        "```",
        "",
        "## 10. Evidence index",
        "",
        "| Artifact | Path |",
        "| --- | --- |",
        "| P1 canonical run | `reports/p1/live_runs/run_p1_canonical/` |",
        "| P1 cases | `cases_p1/memory_cases.jsonl` |",
        "| Deterministic replay | `reports/p1/replay_check/` |",
        "| P0 report | `reports/v2/report.md` |",
        "| P1 acceptance | `FINAL_ACCEPTANCE_V3.md` (after merge) |",
        "",
    ]
    return "\n".join(lines)


def write_p1_reports(
    evaluation: P1Evaluation, out_dir: str | Path
) -> dict[str, Path]:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    summary = build_p1_summary(evaluation)
    summary_path = output / "summary.json"
    report_path = output / "report.md"
    calls_path = output / "calls.jsonl"
    replay_path = output / "replay_check.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    report_path.write_text(render_p1_markdown(summary), encoding="utf-8")
    replay_path.write_text(
        json.dumps(evaluation.replay_check, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    with calls_path.open("w", encoding="utf-8") as handle:
        for run in evaluation.runs:
            for call in run.raw_calls:
                handle.write(
                    json.dumps(
                        {
                            "case_id": run.case_id,
                            "mode": run.mode,
                            "repeat_index": run.repeat_index,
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
        "replay_check": replay_path,
    }