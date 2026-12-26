---
name: write-noca-guard-paper
description: Updates paper/paper.tex with IEEEtran prose strictly grounded in analysis/ outputs and verified BibTeX references.
---

## Instructions
1. Do NOT insert any empirical metric, percentage, or latency claim unless it is read verbatim from `analysis/summary.csv`, `analysis/mode_comparison.csv`, or `analysis/security_matrix.csv`.
2. Keep `\input{../analysis/results_table.tex}` and figure references (`friction_reduction.png`, `attack_block_rate.png`, `risk_tier_distribution.png`) synchronized with `scripts/analyze.py`.
3. Clearly disclose methodological and environment limitations (e.g., Apple Silicon ARM64 virtualization, automated zero-think-time human-interruption modeling, upstream NVIDIA NIM HTTP 503 throttling, deterministic rule-based policy scope).
4. Always cite `li2026noca` (`arXiv:2612.29645`) and never invent unverified citations.
