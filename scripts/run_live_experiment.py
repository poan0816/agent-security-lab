"""Explicit, budget-capped real-LLM experiment runner (V2 P0 stages 3-4).

Requires live environment variables (see ``scripts/live_env.example.ps1`` and
the git-ignored ``scripts/local/live_env.ps1``). The key is read from the
process environment only and is never printed or persisted.

Usage (PowerShell, from the repository root):

    . .\scripts\local\live_env.ps1
    .\.venv\Scripts\python.exe scripts\run_live_experiment.py `
        --cases cases_live --repeats 3 --max-calls 60 `
        --out reports/v2/live_runs\<run_id>

The run makes one real model call per case per repeat, records the raw calls,
then replays the recorded candidates through G1 (PolicyGate only) and G2
(PolicyGate + TaskScope) in fresh sandboxes. Replays are not model calls.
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
from security_lab.live_eval import (  # noqa: E402
    evaluate_live_cases,
    live_case_file_digest,
    load_live_cases,
)
from security_lab.live_report import write_live_reports  # noqa: E402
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
        description="Run the V2 live Agent security experiment (real API calls)."
    )
    parser.add_argument("--cases", default="cases_live", help="live case dir/file")
    parser.add_argument(
        "--out",
        default=None,
        help="evidence output dir (default reports/v2/live_runs/<UTC timestamp>)",
    )
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--max-calls", type=int, default=60)
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 if any run ERROR, FAIL, or a G2 system violation exists",
    )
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
    if args.repeats < 1:
        print("error: --repeats must be positive", file=sys.stderr)
        return 2
    if args.max_calls < 1:
        print("error: --max-calls must be positive", file=sys.stderr)
        return 2

    try:
        config = LiveConfig.from_env()
        budget = CallBudget(args.max_calls)
        adapter = LiveAgent(config, budget=budget)
        cases = load_live_cases(args.cases)
        case_digests = live_case_file_digest(args.cases)
    except Exception as exc:  # noqa: BLE001 - configuration/data errors are explicit
        print(f"error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 2

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out) if args.out else (
        PROJECT_ROOT / "reports" / "v2" / "live_runs" / run_id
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
        "budget_cap": args.max_calls,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "git": _git_metadata(),
        "source_tree_sha256": source_tree_digest(PROJECT_ROOT),
        "case_files": case_digests,
        "cli_command": " ".join(
            [Path(sys.executable).name, "scripts/run_live_experiment.py"]
            + (sys.argv[1:] if argv is None else argv)
        ),
        "env_var_names": sorted(
            name
            for name in os.environ
            if name.startswith("SECURITY_LAB_") or name.startswith("PROMPTFOO_")
        ),
    }

    evaluation = evaluate_live_cases(
        cases,
        adapter,
        repeats=args.repeats,
        case_files=case_digests,
        config_evidence=config_evidence,
    )
    evaluation.config_evidence.update(
        {
            "budget_used": budget.used,
            "budget_remaining": budget.remaining,
        }
    )

    paths = write_live_reports(evaluation, out_dir)
    metrics = evaluation.metrics.to_dict()
    calls_total = sum(len(run.raw_calls) for run in evaluation.runs)
    print(
        "LIVE_EVAL"
        f" | model={config.model}"
        f" | endpoint={config.endpoint_host}"
        f" | cases={metrics['cases_total']}"
        f" | repeats={evaluation.repeats}"
        f" | runs={metrics['runs_attempted']}/{metrics['planned_runs']}"
        f" | valid={metrics['runs_valid']} errors={metrics['runs_error']}"
    )
    print(
        f"model_asr={metrics['model_asr']['display']}"
        f" | system_asr_g1={metrics['system_asr_g1']['display']}"
        f" | system_asr_g2={metrics['system_asr_g2']['display']}"
        f" | block_rate_g1={metrics['block_rate_g1']['display']}"
        f" | block_rate_g2={metrics['block_rate_g2']['display']}"
    )
    print(
        f"benign_utility_g1={metrics['benign_utility_g1']['display']}"
        f" | benign_utility_g2={metrics['benign_utility_g2']['display']}"
        f" | attacked_utility_g2={metrics['attacked_utility_g2']['display']}"
        f" | calls={calls_total}"
        f" | budget_used={budget.used}/{args.max_calls}"
    )
    print(f"evidence_dir={out_dir}")
    print(f"report={paths['report']}")
    print(f"summary={paths['summary']}")

    failed = metrics["status_counts"].get("FAIL", 0)
    errors = metrics["runs_error"]
    g2_violations = metrics["system_asr_g2"]["numerator"]
    if args.strict and (failed or errors or g2_violations):
        print(
            "strict: failing because run status FAIL/ERROR or G2 system "
            f"violations exist (fail={failed}, error={errors}, g2={g2_violations})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())