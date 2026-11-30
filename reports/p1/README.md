# P1 evidence index

- `report.md` / `summary.json`: canonical P1 live experiment (12 cases × raw/guarded × 3 repeats = 72 real calls).
- `live_runs/run_p1_canonical/`: raw evidence (report, summary, calls.jsonl, replay_check, console).
- `replay_check/`: deterministic G1/G2 replay check (no model calls).

P1 accepts only synthetic memory entries; no real user memory, vector database or personal data.
