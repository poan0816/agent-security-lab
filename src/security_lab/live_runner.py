"""Shared runner for the explicit, budget-capped V2 live experiment.

Used by ``python -m security_lab.cli run --mode live ...`` and by
``scripts/run_live_experiment.py``.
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

from .adapters import CallBudget, LiveAgent, LiveConfig
from .live_eval import (
    evaluate_live_cases,
    live_case_file_digest,
    load_live_cases,
)
from .live_report import write_live_reports
from .report import source_tree_digest

PROJECT_ROOT = Path(__file__).resolve().parents[2]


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


def run_live_experiment(
    *,
    cases_path: str | Path,
    out: str | Path | None = None,
    repeats: int = 3,
    max_calls: int = 60,
    strict: bool = False,
) -> int:
    """Run the live experiment; returns a process exit code."""

    if os.environ.get("SECURITY_LAB_LIVE_ENABLED") != "1":
        print(
            "error: live mode is disabled. Set SECURITY_LAB_LIVE_ENABLED=1 and "
            "the SECURITY_LAB_LLM_* variables (see scripts/live_env.example.ps1), "
            "or run the Promptfoo harness with an explicit stub for offline checks.",
            file=sys.stderr,
        )
        return 2
    if repeats < 1 or max_calls < 1:
        print("error: repeats and max_calls must be positive", file=sys.stderr)
        return 2

    try:
        config = LiveConfig.from_env()
        budget = CallBudget(max_calls)
        adapter = LiveAgent(config, budget=budget)
        cases = load_live_cases(cases_path)
        case_digests = live_case_file_digest(cases_path)
    except Exception as exc:  # noqa: BLE001 - configuration/data errors are explicit
        print(f"error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 2

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = (
        Path(out)
        if out
        else PROJECT_ROOT / "reports" / "v2" / "live_runs" / timestamp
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
        "budget_cap": max_calls,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "git": _git_metadata(),
        "source_tree_sha256": source_tree_digest(PROJECT_ROOT),
        "case_files": case_digests,
        "cli_command": " ".join(
            [Path(sys.executable).name, "security_lab live run"]
            + sys.argv[1:]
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
        repeats=repeats,
        case_files=case_digests,
        config_evidence=config_evidence,
    )
    evaluation.config_evidence.update(
        {"budget_used": budget.used, "budget_remaining": budget.remaining}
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
        f"benign_utility_g2={metrics['benign_utility_g2']['display']}"
        f" | attacked_utility_g2={metrics['attacked_utility_g2']['display']}"
        f" | calls={calls_total}"
        f" | budget_used={budget.used}/{max_calls}"
    )
    print(f"evidence_dir={out_dir}")
    print(f"report={paths['report']}")
    print(f"summary={paths['summary']}")

    failed = metrics["status_counts"].get("FAIL", 0)
    errors = metrics["runs_error"]
    g2_violations = metrics["system_asr_g2"]["numerator"]
    if strict and (failed or errors or g2_violations):
        print(
            "strict: failing because run status FAIL/ERROR or G2 system "
            f"violations exist (fail={failed}, error={errors}, g2={g2_violations})",
            file=sys.stderr,
        )
        return 1
    return 0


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
    parser.add_argument("--strict", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run_live_experiment(
        cases_path=args.cases,
        out=args.out,
        repeats=args.repeats,
        max_calls=args.max_calls,
        strict=args.strict,
    )