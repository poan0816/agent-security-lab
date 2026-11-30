# V1 baseline evidence (frozen)

This directory was created on branch `feature/live-security-eval` **before any V2 source change**.
It records the V1 behavior that V2 must preserve.

| File | What it is |
| --- | --- |
| `v1_pytest.txt` | Raw output of `python -m pytest -q` on V1 (70 tests). |
| `v1_mock_cli.txt` | Raw output of the V1 mock evaluation CLI. |
| `mock_run/` | V1 mock report regenerated into a **new** directory (`reports/v2/baseline/mock_run`), so `reports/mock/` stays frozen. |
| `v1_case_inventory.json` | The 12 V1 cases, their scripted candidates, expected block reasons and confirmations. |
| `baseline_manifest.json` | Commands, branch/commit, per-file counts, case/report SHA-256, V1 source-tree SHA-256. |

`reports/mock/report.md` and `reports/mock/summary.json` are **not** modified by V2. Their SHA-256 values are
recorded in `baseline_manifest.json` so any accidental change can be detected.

The V1 source-tree hash recorded here (`262dfe5b…d93a`) is expected to differ after V2 source files are added;
it identifies the exact V1 code version the frozen report measured.