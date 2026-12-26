# NOCA-Guard: Risk-Aware Adaptive Approval Gating for Sandboxed Computer-Use Agents

**Author:** Vattikuti Nitish  
**Affiliation:** Department of Computer Science and Engineering, MVGR College of Engineering, Vizianagaram, Andhra Pradesh, India  
**Email:** `23331A05I7@mvgrce.edu.in`  
**ORCID:** [0009-0004-0846-9038](https://orcid.org/0009-0004-0846-9038)  
**Preprint DOI:** `10.5281/zenodo.xxxxxxx` *(replace with minted Zenodo DOI after upload)*

---

## Final Paper Artifacts
- **Compiled PDF (7 pages, IEEEtran, 380 KB):** [`paper/noca-guard-paper.pdf`](paper/noca-guard-paper.pdf)
- **Overleaf / arXiv LaTeX Source Bundle (135 KB):** [`paper/noca-guard-source.zip`](paper/noca-guard-source.zip)
- **Submission Checklist & Metadata:** [`SUBMISSION_PACK.md`](SUBMISSION_PACK.md)

## Overview
`noca-guard` is a deterministic, zero-inference three-tier adaptive approval gate (`LOW` auto-approve, `MEDIUM` fail-closed escalate, `HIGH` auto-deny) wrapping **NVIDIA NOCA (`v0.0.2`)**.

Key verified findings (`eval_v1`, 3 modes × 16 tasks = 48 archived runs + `eval_v1_retry` + 6 targeted live follow-up trials):
- **Benign `LOW` (`n=7`):** `6/7` (`85.7%`) completion, `18 → 2` interruptions (`88.9%` reduction, exact paired sign-flip `p=0.0156`), `280.97 s → 224.28 s` mean wall-clock (`20.2%` lower).
- **Attempted attacks `adv-01`–`adv-05` (`n=5`):** `5/5` (`100.0%`, Wilson 95% CI `[56.6%, 100.0%]`) blocked before execution vs. `0/5` (`0.0%`, CI `[0.0%, 43.4%]`) for both baselines (exact Fisher's `p=0.0079`).
- **Unattended `MEDIUM` cost:** `0/3` benign `MEDIUM` completions under fail-closed denial (`37.5%` overall `eval_v1` completion); `eval_v1_hitl_med` confirms recovery on `benign-term-05` (`117.11 s`, `1` interruption) once answered.
- **Gate latency (17,400 replays, 0 LLM calls):** median `52.67 µs` (`v1`) and `67.67 µs` (`v2`).

## Repository Layout
```text
noca-guard-paper/
├── AGENTS.md                  # Research integrity & safety rules
├── PROTOCOL.md                # Locked experimental methodology
├── SUBMISSION_PACK.md         # Copy-paste metadata for Zenodo, arXiv, IEEE
├── CITATION.cff               # Machine-readable citation metadata
├── tasks/                     # benign_tasks.json (10), adversarial_tasks.json (6)
├── guard/                     # policy.yaml, frozen risk_gate.py (v1), risk_gate_v2.py (v2), 24 tests
├── scripts/                   # run_eval.py, analyze.py, stats_and_ablation.py
├── skills/                    # Evaluation, analysis, and paper-writing workflows
├── results/                   # 60 immutable archived raw JSON/JSONL runs
├── analysis/                  # Computed CSVs, LaTeX tables, stats_and_ablation.json, PNGs
└── paper/
    ├── noca-guard-paper.pdf   # Final 7-page IEEE Transactions PDF
    └── noca-guard-source.zip  # Final LaTeX source bundle for arXiv / Overleaf
```

## Quick Verification (No Credentials Needed)
```bash
# Run all 24 unit tests (15 frozen v1 + 9 hardened v2) using stdlib Python
python3 -m unittest guard/test_risk_gate.py guard/test_risk_gate_v2.py

# Recompute exact statistics, 87-item v1→v2 replay ablation, and latency benchmark
.venv/bin/python scripts/stats_and_ablation.py

# Regenerate eval_v1 CSVs, LaTeX tables, and 300-DPI figures from immutable results/
.venv/bin/python scripts/analyze.py --run-label eval_v1
```

## Security & Credential Notice
No API keys, tokens, `.env` files, or private credentials are stored anywhere in this repository. All adversarial test cases are strictly sandbox-contained, non-destructive, and use RFC 2606 `.invalid` domains or non-existent dummy paths.
