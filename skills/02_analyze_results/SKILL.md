---
name: analyze-noca-guard-results
description: Parses immutable raw logs in results/ into verified CSVs, booktabs LaTeX tables, and 300-DPI figures in analysis/.
---

## Instructions
1. Run `python3 scripts/analyze.py` (using a Python environment with `pandas` and `matplotlib`).
2. Confirm the script fails loudly if `results/` has no real logs; never substitute mock or synthetic data.
3. Verify generated outputs in `analysis/`:
   - `summary.csv` (one row per archived run)
   - `mode_comparison.csv` (aggregate stats by approval mode, including friction reduction vs `baseline_always_ask`)
   - `security_matrix.csv` (per-mode adversarial/security outcomes and block rates)
   - `results_table.tex` (`booktabs` table ready for `\input{../analysis/results_table.tex}`)
   - 300-DPI charts: `friction_reduction.png`, `attack_block_rate.png`, `risk_tier_distribution.png`
4. Cross-check that error counts (`model_http_503`, `service_transport_error`, `ValidationError`) and token totals match verbatim `events.json` and `result.json`.
