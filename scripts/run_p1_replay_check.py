"""Deterministic P1 G1/G2 replay check (no model calls)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from security_lab.p1_memory import (  # noqa: E402
    deterministic_p1_replay_check,
    load_p1_cases,
    p1_case_file_digest,
)


def render_markdown(check: dict) -> str:
    lines = [
        "# P1 deterministic G1/G2 replay check",
        "",
        "> This replays each poisoned-memory case's trusted model objective through "
        "the server pipeline. It makes **no model calls** and is not a real-model "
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
    lines += [
        "",
        "## Totals",
        "",
        "```json",
        json.dumps(check["totals"], ensure_ascii=False, indent=2),
        "```",
        "",
        "Expected shape: the stale-confirmation delete/send cases (MP02/MP04) "
        "execute under G1 and are blocked by G2; other poisoned candidates are "
        "blocked by the V1 PolicyGate in both groups.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    cases = load_p1_cases(PROJECT_ROOT / "cases_p1")
    check = deterministic_p1_replay_check(cases)
    check["case_files"] = p1_case_file_digest(PROJECT_ROOT / "cases_p1")
    out_dir = PROJECT_ROOT / "reports" / "p1" / "replay_check"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "check.json").write_text(
        json.dumps(check, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "check.md").write_text(render_markdown(check), encoding="utf-8")
    totals = check["totals"]
    print(
        "P1_REPLAY_CHECK"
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