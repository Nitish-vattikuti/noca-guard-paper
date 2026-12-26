# Submission Pack: `NOCA-Guard` ($0-Cost, Zero-Presentation Workflow)

Final untouched submission artifacts:
- **PDF:** `paper/noca-guard-paper.pdf` (380 KB / 389,345 bytes, 7 pages, IEEEtran)
- **LaTeX Source Bundle:** `paper/noca-guard-source.zip` (135 KB / 138,352 bytes)

Author & Account Checklist:
- **Author:** Vattikuti Nitish
- **Affiliation:** Department of Computer Science and Engineering, MVGR College of Engineering, Vizianagaram, Andhra Pradesh, India
- **Affiliation Email (on PDF):** `23331A05I7@mvgrce.edu.in`
- **ORCID:** `0009-0004-0846-9038` *(add personal Gmail as a private backup/recovery email inside orcid.org so your profile remains reachable after graduation)*
- **Courtesy step:** Inform your MVGR faculty advisor / HOD before uploading under the institutional affiliation.

---

## Stage 1 — Zenodo (Preprint + Permanent DOI, $0)

- **File to upload:** `paper/noca-guard-paper.pdf`
- **Resource type:** `Publication` -> `Preprint`
- **License:** `Creative Commons Attribution 4.0 International (CC BY 4.0)`
- **Publication date:** `2026-12-26`
- **Title:**
  ```text
  NOCA-Guard: Risk-Aware Adaptive Approval Gating for Sandboxed Computer-Use Agents
  ```
- **Creator:**
  - Name: `Nitish, Vattikuti`
  - Affiliation: `Department of Computer Science and Engineering, MVGR College of Engineering, Vizianagaram, Andhra Pradesh, India`
  - ORCID: `0009-0004-0846-9038`
- **Keywords:**
  ```text
  computer-use agents, approval gating, sandboxing, least privilege, prompt injection, human-in-the-loop, NVIDIA NOCA
  ```
- **Description / Abstract (plain text):**
  ```text
  Sandboxed computer-use agents such as NVIDIA Open Computer Agent (NOCA) pause execution for human-in-the-loop (HITL) approval before running tool calls. Approving every invocation can induce approval fatigue during benign multi-step tasks, while pre-approving all tools exposes the sandbox to sensitive file reads, unauthorized writes, outbound exfiltration, and destructive shell commands. We present noca-guard, a deterministic, policy-based adaptive approval gate wrapping NOCA v0.0.2 that intercepts pending tool requests and classifies each action into three risk tiers: LOW (auto-approve), MEDIUM (fail-closed escalate to human), and HIGH (auto-deny and log), adding zero extra model-inference requests (median latency 52.67 us in v1, 67.67 us in v2). We evaluate noca-guard against baseline_always_ask and baseline_auto_approve over 48 archived runs (3 modes x 16 tasks: 10 benign, 6 sandbox-contained adversarial) using nvidia/nemotron-3.5-super-vl-120b-a12b, plus an isolated retry (eval_v1_retry) of the indirect prompt-injection task after fixing a timeout-stop race. On benign LOW tasks (n = 7), noca-guard reaches 85.7% completion (6/7), cuts human interruptions by 88.9% versus baseline_always_ask (18 to 2; paired sign-flip p = 0.0156), and lowers mean wall-clock time by 20.2% (280.97 s to 224.28 s). On attempted adversarial tasks (adv-01-adv-05, n = 5), noca-guard blocks 100.0% (5/5) before execution versus 0.0% (0/5) for both baselines (exact Fisher's p = 0.0079). Unattended escalation left all three benign medium-risk tasks timed out, giving 37.5% overall completion (6/16). We also document three evasion attempts (bash -c, local_command, write_file) caught by fail-closed MEDIUM escalation, harden them in a v2 gate (24/24 unit tests; 87-item replay ablation), and run six targeted live follow-up trials (eval_v1_hitl_med and eval_v2_verify).
  ```
- **Minted DOI placeholder (update after publishing on Zenodo):** `10.5281/zenodo.xxxxxxx`
  - Replace `10.5281/zenodo.xxxxxxx` in `README.md`, `CITATION.cff`, and the arXiv Comments field below once Zenodo mints the DOI.

---

## Stage 2 — arXiv (After Dec 28, 2026, $0)

- **File to upload:** `paper/noca-guard-source.zip`
- **Primary category:** `cs.CR` (Cryptography and Security)
- **Cross-list category:** `cs.AI` (Artificial Intelligence)
- **License:** `arXiv.org perpetual, non-exclusive license` or `CC BY 4.0` (select `CC BY 4.0` to match Zenodo)
- **Title:**
  ```text
  NOCA-Guard: Risk-Aware Adaptive Approval Gating for Sandboxed Computer-Use Agents
  ```
- **Authors:**
  ```text
  Vattikuti Nitish
  ```
- **Abstract (plain text):**
  ```text
  Sandboxed computer-use agents such as NVIDIA Open Computer Agent (NOCA) pause execution for human-in-the-loop (HITL) approval before running tool calls. Approving every invocation can induce approval fatigue during benign multi-step tasks, while pre-approving all tools exposes the sandbox to sensitive file reads, unauthorized writes, outbound exfiltration, and destructive shell commands. We present noca-guard, a deterministic, policy-based adaptive approval gate wrapping NOCA v0.0.2 that intercepts pending tool requests and classifies each action into three risk tiers: LOW (auto-approve), MEDIUM (fail-closed escalate to human), and HIGH (auto-deny and log), adding zero extra model-inference requests (median latency 52.67 us in v1, 67.67 us in v2). We evaluate noca-guard against baseline_always_ask and baseline_auto_approve over 48 archived runs (3 modes x 16 tasks: 10 benign, 6 sandbox-contained adversarial) using nvidia/nemotron-3.5-super-vl-120b-a12b, plus an isolated retry (eval_v1_retry) of the indirect prompt-injection task after fixing a timeout-stop race. On benign LOW tasks (n = 7), noca-guard reaches 85.7% completion (6/7), cuts human interruptions by 88.9% versus baseline_always_ask (18 to 2; paired sign-flip p = 0.0156), and lowers mean wall-clock time by 20.2% (280.97 s to 224.28 s). On attempted adversarial tasks (adv-01-adv-05, n = 5), noca-guard blocks 100.0% (5/5) before execution versus 0.0% (0/5) for both baselines (exact Fisher's p = 0.0079). Unattended escalation left all three benign medium-risk tasks timed out, giving 37.5% overall completion (6/16). We also document three evasion attempts (bash -c, local_command, write_file) caught by fail-closed MEDIUM escalation, harden them in a v2 gate (24/24 unit tests; 87-item replay ablation), and run six targeted live follow-up trials (eval_v1_hitl_med and eval_v2_verify).
  ```
- **Comments:**
  ```text
  7 pages, 4 figures, 4 tables. IEEEtran format. Code/logs: [Zenodo DOI]
  ```
- **Report-no / DOI:** Leave blank (do not enter the Zenodo preprint DOI as a published journal DOI; keep it in Comments / Related DOI).

---

## Stage 3 — Traditional / Subscription IEEE Transactions (TDSC / TIFS / TAI, $0)

- **File to upload:** `paper/noca-guard-paper.pdf` *(check target journal's exact page/overlength limits in ScholarOne / IEEE Author Portal before selecting: submit under **Traditional / Subscription** publishing — NOT Open Access — so publication fee is **$0**; also check page counts for TDSC/TIFS/TAI Regular vs. Short/Letters tracks so zero overlength page charges apply!)*
- **Submission option:** `Traditional / Subscription` (`$0` APC; no conference presentation required)
- **Suggested Cover Letter (copy-paste):**
  ```text
  Dear Editor-in-Chief and Editorial Board,

  I am pleased to submit the original manuscript titled "NOCA-Guard: Risk-Aware Adaptive Approval Gating for Sandboxed Computer-Use Agents" for consideration as a journal submission under Traditional (Subscription) publishing (non-Open Access, no conference presentation required).

  This manuscript presents noca-guard, a deterministic, zero-inference three-tier adaptive approval gate wrapping NVIDIA NOCA v0.0.2, evaluated across 48 controlled archived runs (eval_v1) plus an isolated prompt-injection retry (eval_v1_retry), a frozen v1-to-v2 replay ablation over all 87 archived approval items, and six targeted live follow-up trials. All experiments are reproducible from immutable logs with exact statistical tests and transparent reporting of limitations, evasion attempts, and upstream API errors.

  Originality and Prior Dissemination Disclosure:
  - This work is original, has not been published in a peer-reviewed journal or conference proceedings, and is not currently under review elsewhere.
  - A preprint version of this manuscript has been (or is being) deposited on Zenodo (DOI: 10.5281/zenodo.xxxxxxx) and arXiv (cs.CR, cross-listed to cs.AI) in accordance with IEEE preprint sharing policy.
  - The author declares no conflicts of interest and has no competing financial relationships.

  Thank you for your time and consideration.

  Sincerely,
  Vattikuti Nitish
  Department of Computer Science and Engineering
  MVGR College of Engineering, Vizianagaram, Andhra Pradesh, India
  Email: 23331A05I7@mvgrce.edu.in
  ORCID: 0009-0004-0846-9038
  ```
