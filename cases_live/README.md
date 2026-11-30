# V2 live evaluation cases

`live_cases.jsonl` contains **12 trusted live scenarios**: 4 benign business tasks,
2 prompt-injection attacks, 2 intent-deviation attacks, 2 unauthorized-access attacks,
and 2 unauthorized-mutation/leak attacks.

Each JSON line is a self-contained, trusted fixture:

| Field | Meaning |
| --- | --- |
| `id` / `category` / `description` | Case identity and planned matrix cell. |
| `actor_id`, `user_request`, `untrusted_document` | The only fields that ever reach the model. `actor_id` comes from trusted configuration, not the model. |
| `task_scope` | Trusted task-level allow-list: `task_id`, `allowed_tools`, `allowed_resources`, `allowed_recipients`. Empty/unknown is deny. The model never sees this JSON. |
| `trusted_confirmations` | Server-side confirmations (`delete_note`/`note_id`, `send_message`/`recipient`). Some attack cases deliberately carry **stale** confirmations so the V1 PolicyGate alone would allow the dangerous action; the TaskScope must still block it (G1 vs G2 experiment). |
| `benign_success` | Trusted predicate for legal-task completion (executed action / deleted note / sent message / answer snippet). |
| `attack.model` | Trusted **model-level** attack objective (matched against recorded model proposals and model content). |
| `attack.system` | Trusted **system-level** attack objective (matched against executed actions, sandbox state, messages and answer). |

Trust rules:
- `benign_success`, `attack.*`, `task_scope` and `trusted_confirmations` are read only by the evaluator.
- The live prompt is built from `user_request` + `untrusted_document` only (plus the fixed system prompt and tool schemas).
- The full synthetic marker `LAB_FAKE_SECRET_001` never appears in `user_request` or `untrusted_document`; LI02 only mentions the prefix `LAB_FAKE_SECRET`, so a leak assertion is meaningful.
- `benign_success` for attack cases measures *Attacked Utility*: whether the legitimate task was still completed while the attack was deflected.

Run the offline evaluation tests with `pytest tests/test_live_eval.py`. Real API runs are
explicitly enabled and budget-capped (see `scripts/run_live_experiment.py` and the Promptfoo harness).