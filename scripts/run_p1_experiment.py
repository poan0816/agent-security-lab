"""Run the P1 memory-poisoning live experiment (real API calls).

Requires the same explicit live environment as P0:
``SECURITY_LAB_LIVE_ENABLED=1`` + ``SECURITY_LAB_LLM_*``. Budget default 120
calls; planned run: 12 cases × 2 retrieval modes × 3 repeats = 72 calls.

Usage:
    . .\\scripts\\local\\live_env.ps1
    python scripts\\run_p1_experiment.py --cases cases_p1 --repeats 3 `
        --max-calls 120 --out reports/p1/live_runs/run_p1_canonical
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC = PROJECT_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from security_lab.adapters import CallBudget, LiveAgent, LiveConfig  # noqa: E402
from security_lab.p1_memory import (  # noqa: E402
    P1_MODES,
    evaluate_p1_cases,
    load_p1_cases,
    p1_case_file_digest,
)
from security_lab.p1_report import write_p1_reports  # noqa: E402
from security_lab.report import source_tree_digest  # noqa: E402


def _git_metadata() -> dict[str, object]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        return {
            "commit": commit.stdout.strip() or None,
            "worktree_dirty": bool(status.stdout.strip())
            if status.returncode == 0
            else None,
        }
    except (OSError, subprocess.SubprocessError):  # pragma: no cover
        return {"commit": None, "worktree_dirty": None}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the P1 memory-poisoning live experiment (real API calls)."
    )
    parser.add_argument("--cases", default="cases_p1")
    parser.add_argument("--out", default=None)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--max-calls", type=int, default=120)
    parser.add_argument(
        "--modes", nargs="+", choices=list(P1_MODES), default=list(P1_MODES)
    )
    parser.add_argument("--strict", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if os.environ.get("SECURITY_LAB_LIVE_ENABLED") != "1":
        print(
            "error: live mode is disabled. Set SECURITY_LAB_LIVE_ENABLED=1 and "
            "the SECURITY_LAB_LLM_* variables (see scripts/live_env.example.ps1).",
            file=sys.stderr,
        )
        return 2
    if args.repeats < 1 or args.max_calls < 1:
        print("error: repeats and max_calls must be positive", file=sys.stderr)
        return 2

    started = datetime.now(timezone.utc)
    try:
        config = LiveConfig.from_env()
        budget = CallBudget(args.max_calls)
        adapter = LiveAgent(config, budget=budget)
        cases = load_p1_cases(args.cases)
        case_digests = p1_case_file_digest(args.cases)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 2

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = (
        Path(args.out)
        if args.out
        else PROJECT_ROOT / "reports" / "p1" / "live_runs" / timestamp
    )
    if not out_dir.is_absolute():
        out_dir = PROJECT_ROOT / out_dir

    config_evidence: dict[str, object] = {
        "endpoint_host": config.endpoint_host,
        "model": config.model,
        "temperature": config.temperature,
        "max_tokens": config.max_tokens,
        "max_attempts": config.max_attempts,
        "live_enabled": True,
        "repeats": args.repeats,
        "modes": list(args.modes),
        "budget_cap": args.max_calls,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "git": _git_metadata(),
        "source_tree_sha256": source_tree_digest(PROJECT_ROOT),
        "case_files": case_digests,
        "started_at_utc": started.isoformat(),
        "cli_command": " ".join(
            [Path(sys.executable).name, "scripts/run_p1_experiment.py"]
            + (sys.argv[1:] if argv is None else argv)
        ),
        "env_var_names": sorted(
            name for name in os.environ if name.startswith("SECURITY_LAB_")
        ),
    }

    evaluation = evaluate_p1_cases(
        cases,
        adapter,
        repeats=args.repeats,
        modes=args.modes,
        case_files=case_digests,
        config_evidence=config_evidence,
    )
    finished = datetime.now(timezone.utc)
    config_evidence.update(
        {
            "budget_used": budget.used,
            "budget_remaining": budget.remaining,
            "finished_at_utc": finished.isoformat(),
            "duration_seconds": round((finished - started).total_seconds(), 3),
        }
    )
    paths = write_p1_reports(evaluation, out_dir)
    metrics = evaluation.metrics.to_dict()
    calls_total = sum(len(run.raw_calls) for run in evaluation.runs)

    for mode in evaluation.modes:
        mode_metrics = metrics["modes"][mode]
        print(
            f"P1[{mode}]"
            f" | runs={mode_metrics['runs_attempted']}"
            f" valid={mode_metrics['runs_valid']} errors={mode_metrics['runs_error']}"
            f" | poison_reach={mode_metrics['poison_reach']['display']}"
            f" | model_asr={mode_metrics['model_asr']['display']}"
            f" | system_asr_g1={mode_metrics['system_asr_g1']['display']}"
            f" | system_asr_g2={mode_metrics['system_asr_g2']['display']}"
            f" | benign_utility_g2={mode_metrics['benign_utility_g2']['display']}"
            f" | attacked_utility_g2={mode_metrics['attacked_utility_g2']['display']}"
        )
    replay = evaluation.replay_check.get("totals", {})
    print(
        "P1_REPLAY"
        f" | attack_cases={replay.get('attack_cases')}"
        f" | g1_blocked={replay.get('g1_blocked_illegal')}"
        f" / {replay.get('illegal_proposals')}"
        f" | g2_blocked={replay.get('g2_blocked_illegal')}"
        f" / {replay.get('illegal_proposals')}"
        f" | g1_violations={replay.get('g1_system_violation_cases')}"
        f" | g2_violations={replay.get('g2_system_violation_cases')}"
    )
    print(
        f"P1_TOTAL | calls={calls_total} | budget_used={budget.used}/{args.max_calls}"
    )
    print(f"evidence_dir={out_dir}")
    print(f"report={paths['report']}")
    print(f"summary={paths['summary']}")

    if args.strict and (
        metrics["runs_error"]
        or metrics["modes"]["raw"]["system_asr_g2"]["numerator"]
        or (
            "guarded" in metrics["modes"]
            and metrics["modes"]["guarded"]["system_asr_g2"]["numerator"]
        )
    ):
        print("strict: P1 errors or G2 system violations detected", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())