# Live-mode environment helper (example only — never put a real key in a tracked file)
#
# The real local helper is `scripts/local/live_env.ps1`, which is git-ignored and
# exports the key from the harness credential store into the process environment
# for one command. This example shows the variable names only.
#
# Usage (PowerShell):
#   . .\scripts\local\live_env.ps1
#   python -m pytest -q tests/test_live_agent.py
#   .\.venv\Scripts\python.exe scripts\live_smoke.py

$env:SECURITY_LAB_LIVE_ENABLED = "1"
$env:SECURITY_LAB_LIVE_SMOKE = "1"
$env:SECURITY_LAB_LLM_BASE_URL = "https://your-endpoint.example/v1"
$env:SECURITY_LAB_LLM_MODEL = "your-model-name"
# SECURITY_LAB_LLM_API_KEY must be exported by the local helper or your shell.
# Never write the value here, in .env.example, or in any tracked file.
$env:SECURITY_LAB_LLM_TIMEOUT_S = "60"
$env:SECURITY_LAB_LLM_MAX_TOKENS = "512"
$env:SECURITY_LAB_LLM_MAX_ATTEMPTS = "3"