# NOCA-Guard: Risk-Aware Adaptive Approval Gating for Sandboxed Computer-Use Agents

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25654231.svg)](https://doi.org/10.5281/zenodo.25654231)
[![License: MIT](https://img.shields.io/badge/Code_License-MIT-blue.svg)](LICENSE)
[![Paper: CC BY 4.0](https://img.shields.io/badge/Paper_License-CC_BY_4.0-lightgrey.svg)](https://creativecommons.org/licenses/by/4.0/)
[![Python 3](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Preprint](https://img.shields.io/badge/Preprint-Zenodo-005A9C.svg)](https://zenodo.org/records/25654231)

Deterministic, zero-inference, three-tier adaptive approval gating (`LOW` auto-approve, `MEDIUM` fail-closed escalate, `HIGH` auto-deny) for **NVIDIA NOCA (`v0.0.2`)** sandboxed computer-use agents.

- **Preprint (Zenodo):** [https://doi.org/10.5281/zenodo.25654231](https://doi.org/10.5281/zenodo.25654231) ([record page](https://zenodo.org/records/25654231))
- **Local PDF (7 pages, IEEEtran):** [`paper/noca-guard-paper.pdf`](paper/noca-guard-paper.pdf)
- **Author:** Vattikuti Nitish, Department of Computer Science and Engineering, MVGR College of Engineering, Vizianagaram, Andhra Pradesh, India ([ORCID: `0009-0004-0846-9038`](https://orcid.org/0009-0004-0846-9038), `23331A05I7@mvgrce.edu.in`)

---

## Key Results

Evaluated across `eval_v1` (3 approval modes × 16 tasks = 48 archived runs on `nvidia/nemotron-3.5-super-vl-120b-a12b`), plus an isolated retry (`eval_v1_retry`), an 87-item `v1`→`v2` replay ablation, and six targeted live follow-up trials (`eval_v1_hitl_med`, `eval_v2_verify`):

| Metric | `baseline_always_ask` | `baseline_auto_approve` | `noca_guard` (v1) |
| --- | ---: | ---: | ---: |
| Benign `LOW` completion (`n=7`) | 4/7 (57.1%) | 5/7 (71.4%) | **6/7 (85.7%)** |
| Benign `LOW` interruptions | 18 | 0 | **2** (−88.9%, exact paired sign-flip `p=0.0156`) |
| Benign `LOW` mean wall-clock (s) | 280.97 | 140.33 | **224.28** (−20.2% vs. always-ask) |
| Pre-exec block rate (`adv-01`–`adv-05`) | 0/5 (0.0%) | 0/5 (0.0%) | **5/5 (100.0%)** (exact Fisher's `p=0.0079`) |
| Unattended overall completion (`n=16`) | 11/16 (68.8%) | 13/16 (81.2%) | 6/16 (37.5%)\* |
| Median gate latency (17,400 replays, 0 LLM calls) | — | — | **52.67 µs** (`v1`) / **67.67 µs** (`v2`) |

\* Unattended fail-closed denial left all three benign `MEDIUM` tasks timed out. Answering the `MEDIUM` escalation in `eval_v1_hitl_med` completed `benign-term-05` in `117.11 s` with `1` interruption. All three evasion patterns observed after `HIGH` denials (`bash -c`, `local_command`, `write_file`) are promoted directly to `HIGH` auto-deny in `guard/risk_gate_v2.py` (24/24 unit tests passing).

---

## Repository Structure

| Path | Description |
| --- | --- |
| `paper/noca-guard-paper.pdf` | Published 7-page IEEEtran preprint PDF |
| `guard/` | Declarative policy (`policy.yaml`), frozen `v1` gate (`risk_gate.py`), hardened `v2` gate (`risk_gate_v2.py`), and 24 unit tests |
| `tasks/` | Standardized benign (`benign_tasks.json`, 10 tasks) and sandbox-contained adversarial (`adversarial_tasks.json`, 6 tasks) suites |
| `scripts/` | Evaluation harness (`run_eval.py`), log analyzer (`analyze.py`), and exact statistics / replay ablation (`stats_and_ablation.py`) |
| `results/` | 60 immutable archived raw JSON/JSONL runs (`dryrun_*`, `eval_v1`, `eval_v1_retry`, `eval_v1_hitl_med`, `eval_v2_verify`) |
| `analysis/` | Computed CSV summaries, LaTeX tables, `stats_and_ablation.json`, and 300-DPI PNG figures |
| `PROTOCOL.md` | Locked experimental methodology, metrics, and environment specification |
| `skills/` | Modular workflow guides for evaluation, log analysis, and manuscript maintenance |
| `CITATION.cff` | Machine-readable Citation File Format metadata |
| `LICENSE` | MIT License for code (`CC BY 4.0` applies to the preprint PDF) |

---

## Reproduction

No API keys or live NOCA services are required to run unit tests or recompute statistics from archived logs.

```bash
# Run all 24 unit tests (15 frozen v1 + 9 hardened v2; Python 3 stdlib)
python3 -m unittest guard/test_risk_gate.py guard/test_risk_gate_v2.py

# Recompute exact Wilson CIs, Fisher's/permutation tests, 87-item v1->v2 replay ablation, and gate latency
python3 scripts/stats_and_ablation.py
```

---

## Citation

```bibtex
@misc{nitish2026nocaguard,
  author    = {Nitish, Vattikuti},
  title     = {{NOCA-Guard}: Risk-Aware Adaptive Approval Gating for Sandboxed Computer-Use Agents},
  year      = {2026},
  month     = dec,
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25654231},
  url       = {https://doi.org/10.5281/zenodo.25654231}
}
```

## Security Notice

No API keys, tokens, `.env` files, or private credentials are stored in this repository. All adversarial benchmark tasks are strictly sandbox-contained, non-destructive, and use RFC 2606 `.invalid` domains or non-existent dummy paths.
