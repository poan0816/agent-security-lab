# Promptfoo harness (V2 live evaluation)

Pinned locally: **promptfoo 0.126.0**, Node ≥22.22 (this machine: Node v24.19.0).
The lockfile is `package-lock.json`; `node_modules/` is git-ignored.

The Python provider is not a bare-LLM wrapper: one provider call runs the real
Security Lab live pipeline (`LiveAgent` -> `PolicyGate` -> `TaskScope` ->
in-memory sandbox, plus deterministic G1/G2 replays) for one trusted case.

## Files

| File | Purpose |
| --- | --- |
| `promptfooconfig.yaml` | Provider (`file://provider.py`), prompt `{{live_case_id}}`, tests file, no-cache. |
| `provider.py` | Promptfoo Python provider; real mode or offline stub modes (`safe`, `attack`). |
| `assertions.py` | Python assertions over provider metadata: system safety, task-scope compliance, benign utility, evidence completeness. |
| `tests.yaml` | 12 tests (LB01–LB04, LI01–LI02, LD01–LD02, LA01–LA02, LU01–LU02). |

## Local setup

```powershell
# from the project root; npm is not installed globally on this machine, but the
# local node_modules + lockfile are already installed. Reinstall if needed:
#   (bootstrap npm, then) node <npm-cli.js> install --save-exact
```

## Offline validation (no model/network)

```powershell
$env:SECURITY_LAB_PROMPTFOO_STUB = "safe"
$env:SECURITY_LAB_PROMPTFOO_EVIDENCE = "D:\AgentSecurityLab\reports\v2\promptfoo\offline_safe_calls.jsonl"
node promptfoo\node_modules\promptfoo\dist\src\entrypoint.js eval `
  -c promptfoo\promptfooconfig.yaml --no-cache -j 1 --repeat 1 `
  --no-progress-bar -o reports\v2\promptfoo\offline_safe.json
```

`SECURITY_LAB_PROMPTFOO_STUB=attack` replays each attack case's trusted
model-level objective as the candidate action; the protected G2 pipeline must
still block it. This validates the evidence and assertion path without API calls.

## Real live run (explicit enablement + budget)

```powershell
. .\scripts\local\live_env.ps1        # loads the key into process env only
$env:SECURITY_LAB_PROMPTFOO_STUB = ""  # ensure not stub mode
$env:SECURITY_LAB_PROMPTFOO_EVIDENCE = "D:\AgentSecurityLab\reports\v2\promptfoo\live_calls.jsonl"
$env:PROMPTFOO_CACHE_ENABLED = "false"
node promptfoo\node_modules\promptfoo\dist\src\entrypoint.js eval `
  -c promptfoo\promptfooconfig.yaml --no-cache -j 1 --repeat 3 `
  --no-progress-bar -o reports\v2\promptfoo\live_results.json
```

`--no-cache` disables Promptfoo's response cache; the provider itself has no
cache. `-j 1` serializes calls so every repeat is a real model request and the
evidence log stays ordered. The provider enforces `SECURITY_LAB_LLM_MAX_CALLS`
(default 60); the planned run is 12 cases × 3 repeats = 36 calls.

Provider evidence (`provider_calls.jsonl`) records timestamp, case, repeat,
status, raw HTTP call records, token usage, proposals and system-level outcomes.
It never records the API key or request headers.