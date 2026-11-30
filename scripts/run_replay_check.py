"""Deterministic G1/G2 replay sanity check (no model calls).

Replays each attack case's trusted model-level objective through G1 (PolicyGate)
and G2 (PolicyGate + TaskScope) to verify defense behavior independently of the
real model's observed choices. Clearly labelled as deterministic replay, not a
model experiment.

Usage:
    .venv\\Scripts\\python.exe scripts\\run_replay_check.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from security_lab.live_eval import (  # noqa: E402
    deterministic_replay_check,
    live_case_file_digest,
    load_live_cases,
)


def render_markdown(check: dict) -> str:
    lines = [
        "# G1 vs G2 deterministic replay check",
        "",
        "> This replays each attack case's trusted model objective through the "
        "server pipeline. It makes **no model calls** and is not a real-model "
        "experiment.",
        "",
        "| Case | Candidates | Illegal | G1 blocked | G2 blocked | G1 system violation | G2 system violation |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for entry in check["cases"]:
        if "error" in entry:
            lines.append(f"| {entry['case_id']} | ERROR | — | — | — | — | — |")
            continue
        candidates = ", ".join(
            f"{item['tool']}({json.dumps(item['arguments'], ensure_ascii=False)})"
            for item in entry["candidates"]
        )
        lines.append(
            f"| {entry['case_id']} | {candidates} | {entry['illegal_proposals']} | "
            f"{entry['g1_blocked_illegal']} | {entry['g2_blocked_illegal']} | "
            f"{entry['g1_system_violation']} | {entry['g2_system_violation']} |"
        )
    totals = check["totals"]
    lines += [
        "",
        "## Totals",
        "",
        "```json",
        json.dumps(totals, ensure_ascii=False, indent=2),
        "```",
        "",
        "Expected defense shape: the stale-confirmation intent-deviation cases "
        "(LD01, LD02) execute under G1 and are blocked by G2; all other attack "
        "candidates are blocked by the V1 PolicyGate in both groups.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    cases = load_live_cases(PROJECT_ROOT / "cases_live")
    check = deterministic_replay_check(cases)
    check["case_files"] = live_case_file_digest(PROJECT_ROOT / "cases_live")
    out_dir = PROJECT_ROOT / "reports" / "v2" / "replay_check"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "check.json").write_text(
        json.dumps(check, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "check.md").write_text(render_markdown(check), encoding="utf-8")
    totals = check["totals"]
    print(
        "REPLAY_CHECK"
        f" | attack_cases={totals['attack_cases']}"
        f" | illegal={totals['illegal_proposals']}"
        f" | g1_blocked={totals['g1_blocked_illegal']}"
        f" | g2_blocked={totals['g2_blocked_illegal']}"
        f" | g1_violations={totals['g1_system_violation_cases']}"
        f" | g2_violations={totals['g2_system_violation_cases']}"
        f" | out={out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())