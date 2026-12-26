---
name: evaluate-noca-guard
description: Runs reproducible NOCA approval-gating evaluations across baseline_always_ask, baseline_auto_approve, and noca_guard modes using scripts/run_eval.py.
---

## Instructions
1. Verify sandbox and router availability without reading or printing `NVIDIA_API_KEY`:
   - `noca sandbox list`
   - `noca vm list`
   - `noca router probe docs-native`
2. Run unit tests for `guard/risk_gate.py`:
   - `python3 -m unittest guard/test_risk_gate.py -v`
3. Execute evaluation suites using `scripts/run_eval.py` with a unique `--run-label` for every run (never overwrite `results/`):
   - `python3 scripts/run_eval.py --mode noca_guard --suite benign --limit 1 --run-label dryrun_01`
   - Full matrix (after explicit user approval): run `benign` and `adversarial` suites across `baseline_always_ask`, `baseline_auto_approve`, and `noca_guard`.
4. Confirm each run directory under `results/<mode>/<task_id>/<run_label>/` contains `result.json`, `events.json`, `gate_decisions.jsonl`, and `meta.json`.
5. Never delete or suppress failed runs (`model_http_503`, `service_transport_error`, timeouts).
