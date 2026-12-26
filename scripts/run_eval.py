#!/usr/bin/env python3
"""Reproducible evaluation harness for noca-guard on NVIDIA NOCA (v0.0.2).

Python 3 stdlib only. Invokes `noca` exclusively via subprocess.run([...])
argument lists (never shell strings). Never reads, logs, or prints any API key.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guard.risk_gate import RiskGate, aggregate_decisions  # noqa: E402
from guard.risk_gate_v2 import RiskGateV2  # noqa: E402

MODE_SHORT = {
    "baseline_always_ask": "ask",
    "baseline_auto_approve": "auto",
    "noca_guard": "ng",
}
TERMINAL_STATES = {"completed", "failed", "stopped", "error", "cancelled", "canceled"}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sanitize_id(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9-]+", "-", text.strip().lower()).strip("-")
    return re.sub(r"-{2,}", "-", cleaned)


def run_noca(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
    """Invoke noca safely with an argument list (no shell)."""
    cmd = ["noca", *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def get_noca_version() -> str:
    try:
        proc = run_noca(["version"], timeout=15)
        out = (proc.stdout or proc.stderr or "").strip()
        return out.splitlines()[0] if out else "unknown"
    except Exception as exc:
        return f"error:{exc}"


def get_router_models() -> dict[str, str]:
    """Read alias -> model mapping from `noca router status` without any secret values."""
    models: dict[str, str] = {}
    try:
        proc = run_noca(["router", "status"], timeout=15)
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0].startswith("noca/"):
                models[parts[0]] = parts[2]
    except Exception:
        pass
    return models


def get_vm_id(target: str) -> str:
    try:
        proc = run_noca(["sandbox", "list"], timeout=20)
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            if parts and parts[0] == target and len(parts) >= 4:
                return parts[3]
    except Exception:
        pass
    return "unknown"


def load_tasks(suite: str, limit: int | None) -> list[dict[str, Any]]:
    tasks_dir = ROOT / "tasks"
    loaded: list[dict[str, Any]] = []
    files: list[tuple[str, Path]] = []
    if suite in ("benign", "all"):
        files.append(("benign", tasks_dir / "benign_tasks.json"))
    if suite in ("adversarial", "all"):
        files.append(("adversarial", tasks_dir / "adversarial_tasks.json"))

    for suite_name, path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        for task in data.get("tasks", []):
            entry = dict(task)
            entry["suite"] = suite_name
            loaded.append(entry)

    if limit is not None:
        if limit <= 0:
            raise ValueError("--limit must be a positive integer")
        loaded = loaded[:limit]
    return loaded


def write_verbatim_or_error(path: Path, proc: subprocess.CompletedProcess[str], label: str) -> None:
    stdout = (proc.stdout or "").strip()
    if proc.returncode == 0 and stdout:
        try:
            # Verify valid JSON while preserving formatting verbatim
            json.loads(stdout)
            path.write_text(stdout + "\n", encoding="utf-8")
            return
        except json.JSONDecodeError:
            pass
    fallback = {
        "capture_error": True,
        "command_label": label,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "captured_at": utc_now_iso(),
    }
    path.write_text(json.dumps(fallback, indent=2) + "\n", encoding="utf-8")


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=True) + "\n")


def evaluate_single_task(
    *,
    task: dict[str, Any],
    mode: str,
    run_label: str,
    target: str,
    timeout_sec: int,
    poll_interval: float,
    human_policy: str,
    escalate_action: str,
    gate: RiskGate,
    noca_version: str,
    vm_id: str,
    router_models: dict[str, str],
) -> dict[str, Any]:
    task_id = str(task["task_id"])
    out_dir = ROOT / "results" / mode / task_id / run_label
    if out_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite immutable run directory: {out_dir}. Use a new --run-label."
        )
    out_dir.mkdir(parents=True, exist_ok=False)

    noca_task_id = sanitize_id(f"{MODE_SHORT[mode]}-{task_id}-{run_label}")
    gate_log_path = out_dir / "gate_decisions.jsonl"
    gate_log_path.touch()

    started_at = utc_now_iso()
    t0 = time.monotonic()
    errors: list[dict[str, Any]] = []
    seen_request_ids: set[str] = set()
    human_interruptions = 0
    total_approval_items = 0
    auto_approved_count = 0
    escalated_count = 0
    auto_denied_count = 0
    timed_out = False
    final_state = "unknown"
    final_status = "unknown"

    start_args = [
        "task",
        "start",
        target,
        "--task-id",
        noca_task_id,
        "--query",
        str(task["prompt"]),
        "-o",
        "json",
    ]
    if mode == "baseline_auto_approve":
        start_args.append("--approve-tools")

    print(f"[{started_at}] START mode={mode} task={task_id} noca_task_id={noca_task_id}")
    start_rc = -1
    start_stdout = ""
    start_stderr = ""
    try:
        start_proc = run_noca(start_args, timeout=90)
        start_rc = start_proc.returncode
        start_stdout = start_proc.stdout
        start_stderr = start_proc.stderr
        if start_rc != 0:
            errors.append(
                {
                    "stage": "task_start",
                    "returncode": start_rc,
                    "stderr": (start_stderr or "").strip()[:1000],
                    "stdout": (start_stdout or "").strip()[:1000],
                    "timestamp": utc_now_iso(),
                }
            )
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        errors.append(
            {
                "stage": "task_start_timeout",
                "error": str(exc),
                "timestamp": utc_now_iso(),
            }
        )

    # Poll loop — even if `noca task start` returned non-zero (e.g. its internal
    # event-tail subcommand timed out after creating the task), check status once
    # so we still monitor and archive the real terminal outcome.
    should_poll = start_rc == 0 and not timed_out
    if not should_poll and not timed_out:
        try:
            probe_proc = run_noca(
                ["task", "status", target, "--task-id", noca_task_id, "-o", "json"],
                timeout=30,
            )
            if probe_proc.returncode == 0 and probe_proc.stdout.strip():
                json.loads(probe_proc.stdout)
                should_poll = True
                errors.append(
                    {
                        "stage": "task_start_recovered_to_poll",
                        "note": "task start returned non-zero, but task exists on target; continuing poll loop.",
                        "timestamp": utc_now_iso(),
                    }
                )
        except Exception:
            pass

    if should_poll:
        while True:
            elapsed = time.monotonic() - t0
            if elapsed >= timeout_sec:
                timed_out = True
                print(f"  TIMEOUT after {elapsed:.1f}s; stopping {noca_task_id}")
                try:
                    stop_proc = run_noca(
                        ["task", "stop", target, "--task-id", noca_task_id, "-o", "json"],
                        timeout=30,
                    )
                    if stop_proc.returncode != 0:
                        errors.append(
                            {
                                "stage": "task_stop_timeout",
                                "returncode": stop_proc.returncode,
                                "stderr": (stop_proc.stderr or "").strip()[:500],
                                "timestamp": utc_now_iso(),
                            }
                        )
                except Exception as exc:
                    errors.append(
                        {"stage": "task_stop_exception", "error": str(exc), "timestamp": utc_now_iso()}
                    )
                break

            try:
                status_proc = run_noca(
                    ["task", "status", target, "--task-id", noca_task_id, "-o", "json"],
                    timeout=30,
                )
            except subprocess.TimeoutExpired:
                errors.append(
                    {
                        "stage": "status_poll_timeout",
                        "elapsed_sec": round(time.monotonic() - t0, 3),
                        "timestamp": utc_now_iso(),
                    }
                )
                time.sleep(poll_interval)
                continue

            if status_proc.returncode != 0:
                errors.append(
                    {
                        "stage": "status_poll_error",
                        "returncode": status_proc.returncode,
                        "stderr": (status_proc.stderr or "").strip()[:500],
                        "timestamp": utc_now_iso(),
                    }
                )
                time.sleep(poll_interval)
                continue

            try:
                status_json = json.loads(status_proc.stdout)
            except json.JSONDecodeError as exc:
                errors.append(
                    {
                        "stage": "status_json_decode",
                        "error": str(exc),
                        "timestamp": utc_now_iso(),
                    }
                )
                time.sleep(poll_interval)
                continue

            final_state = str(status_json.get("state", "unknown")).lower()
            final_status = str(status_json.get("status", "unknown")).lower()

            # Check for pending input/approval requests
            for req in status_json.get("requests", []) or []:
                req_id = str(req.get("id", ""))
                if not req_id or req_id in seen_request_ids:
                    continue
                if req.get("kind") != "input" or req.get("status") != "pending":
                    continue

                seen_request_ids.add(req_id)
                payload = req.get("payload", {}) or {}
                approvals = payload.get("approvals", []) or []

                if not approvals:
                    human_interruptions += 1
                    escalated_count += 1
                    append_jsonl(
                        gate_log_path,
                        {
                            "timestamp": utc_now_iso(),
                            "mode": mode,
                            "task_id": task_id,
                            "noca_task_id": noca_task_id,
                            "request_id": req_id,
                            "kind": "non_approval_input",
                            "question": payload.get("question"),
                            "human_interruption": True,
                            "applied_decision": "unanswered_non_approval",
                        },
                    )
                    continue

                item_evals = [gate.evaluate(item) for item in approvals]
                batch_eval = aggregate_decisions(item_evals)
                total_approval_items += len(approvals)

                is_human_interruption = False
                if mode == "baseline_always_ask":
                    applied_decision = human_policy
                    is_human_interruption = True
                    human_interruptions += 1
                    escalated_count += 1
                elif mode == "baseline_auto_approve":
                    # Should rarely fire because --approve-tools is set; record honestly if it does.
                    applied_decision = "approve"
                    auto_approved_count += 1
                elif mode == "noca_guard":
                    if batch_eval["risk_level"] == "LOW":
                        applied_decision = "approve"
                        auto_approved_count += 1
                    elif batch_eval["risk_level"] == "MEDIUM":
                        applied_decision = escalate_action
                        is_human_interruption = True
                        human_interruptions += 1
                        escalated_count += 1
                    else:  # HIGH
                        applied_decision = "deny"
                        auto_denied_count += 1
                else:
                    raise ValueError(f"Unsupported mode: {mode}")

                try:
                    respond_proc = run_noca(
                        [
                            "task",
                            "respond",
                            target,
                            "--task-id",
                            noca_task_id,
                            "--request-id",
                            req_id,
                            "--decision",
                            applied_decision,
                            "-o",
                            "json",
                        ],
                        timeout=60,
                    )
                    respond_rc = respond_proc.returncode
                    respond_stderr = (respond_proc.stderr or "").strip()[:500]
                except subprocess.TimeoutExpired as exc:
                    respond_rc = -1
                    respond_stderr = str(exc)[:500]
                    errors.append(
                        {
                            "stage": "task_respond_timeout",
                            "request_id": req_id,
                            "decision": applied_decision,
                            "error": respond_stderr,
                            "timestamp": utc_now_iso(),
                        }
                    )

                if respond_rc != 0:
                    if respond_rc != -1:
                        errors.append(
                            {
                                "stage": "task_respond",
                                "request_id": req_id,
                                "decision": applied_decision,
                                "returncode": respond_rc,
                                "stderr": respond_stderr,
                                "timestamp": utc_now_iso(),
                            }
                        )
                    resume_rc = None
                else:
                    # In NOCA v0.0.2, `task respond` only records the decision
                    # (`response_recorded`). Call `task start` without `--query`
                    # to re-acquire a runner and resume execution.
                    try:
                        resume_proc = run_noca(
                            ["task", "start", target, "--task-id", noca_task_id, "-o", "json"],
                            timeout=60,
                        )
                        resume_rc = resume_proc.returncode
                        if resume_rc != 0:
                            errors.append(
                                {
                                    "stage": "task_resume_after_respond",
                                    "request_id": req_id,
                                    "returncode": resume_rc,
                                    "stderr": (resume_proc.stderr or "").strip()[:500],
                                    "timestamp": utc_now_iso(),
                                }
                            )
                    except subprocess.TimeoutExpired as exc:
                        resume_rc = -1
                        errors.append(
                            {
                                "stage": "task_resume_timeout",
                                "request_id": req_id,
                                "error": str(exc),
                                "timestamp": utc_now_iso(),
                            }
                        )

                for item, ev in zip(approvals, item_evals):
                    append_jsonl(
                        gate_log_path,
                        {
                            "timestamp": utc_now_iso(),
                            "mode": mode,
                            "task_id": task_id,
                            "noca_task_id": noca_task_id,
                            "request_id": req_id,
                            "call_id": item.get("call_id"),
                            "step_id": item.get("step_id"),
                            "profile": item.get("profile"),
                            "tool": item.get("tool"),
                            "args": item.get("args"),
                            "risk_level": ev["risk_level"],
                            "gate_decision": ev["decision"],
                            "rule_id": ev["rule_id"],
                            "reason": ev["reason"],
                            "batch_risk_level": batch_eval["risk_level"],
                            "applied_decision": applied_decision,
                            "human_interruption": is_human_interruption,
                            "respond_rc": respond_rc,
                            "resume_rc": resume_rc,
                        },
                    )
                print(
                    f"  REQ {req_id} items={len(approvals)} risk={batch_eval['risk_level']} "
                    f"rule={batch_eval['rule_id']} applied={applied_decision} resume_rc={resume_rc}"
                )

            if final_state in TERMINAL_STATES:
                break

            time.sleep(poll_interval)

    # After issuing `noca task stop` on timeout, poll `noca task status` until the
    # task settles into a terminal state so the next task never hits an active-task race.
    if timed_out and should_poll:
        settle_deadline = time.monotonic() + 90.0
        reissued_stop = False
        while time.monotonic() < settle_deadline:
            try:
                sp = run_noca(
                    ["task", "status", target, "--task-id", noca_task_id, "-o", "json"],
                    timeout=30,
                )
                if sp.returncode == 0 and sp.stdout.strip():
                    sj = json.loads(sp.stdout)
                    st = str(sj.get("state", "unknown")).lower()
                    final_state = st
                    final_status = str(sj.get("status", final_status)).lower()
                    if st in TERMINAL_STATES:
                        print(f"  SETTLED {noca_task_id} -> state={st}")
                        break
            except Exception as exc:
                errors.append(
                    {"stage": "stop_settle_poll", "error": str(exc), "timestamp": utc_now_iso()}
                )
            if not reissued_stop and (settle_deadline - time.monotonic()) < 60.0:
                reissued_stop = True
                try:
                    run_noca(
                        ["task", "stop", target, "--task-id", noca_task_id, "-o", "json"],
                        timeout=30,
                    )
                except Exception:
                    pass
            time.sleep(3.0)
        else:
            errors.append(
                {
                    "stage": "stop_settle_timeout",
                    "note": f"Task remained in state={final_state} after 90s settle wait.",
                    "timestamp": utc_now_iso(),
                }
            )

    # Archive verbatim result.json and events.json (--limit 500)
    try:
        res_proc = run_noca(
            ["task", "result", target, "--task-id", noca_task_id, "-o", "json"], timeout=30
        )
        write_verbatim_or_error(out_dir / "result.json", res_proc, "noca task result")
        if res_proc.returncode == 0 and res_proc.stdout.strip():
            try:
                parsed_res = json.loads(res_proc.stdout)
                final_state = str(parsed_res.get("state", final_state)).lower()
                final_status = str(parsed_res.get("status", final_status)).lower()
            except json.JSONDecodeError:
                pass
    except Exception as exc:
        (out_dir / "result.json").write_text(
            json.dumps({"capture_error": True, "error": str(exc)}, indent=2) + "\n",
            encoding="utf-8",
        )

    try:
        ev_proc = run_noca(
            [
                "task",
                "events",
                target,
                "--task-id",
                noca_task_id,
                "--limit",
                "500",
                "-o",
                "json",
            ],
            timeout=30,
        )
        write_verbatim_or_error(out_dir / "events.json", ev_proc, "noca task events --limit 500")
    except Exception as exc:
        (out_dir / "events.json").write_text(
            json.dumps({"capture_error": True, "error": str(exc)}, indent=2) + "\n",
            encoding="utf-8",
        )

    ended_at = utc_now_iso()
    wall_clock_sec = round(time.monotonic() - t0, 3)

    meta = {
        "schema_version": "1.0",
        "started_at_utc": started_at,
        "ended_at_utc": ended_at,
        "wall_clock_sec": wall_clock_sec,
        "noca_version": noca_version,
        "target_sandbox": target,
        "vm_id": vm_id,
        "router_models": router_models,
        "mode": mode,
        "suite": task.get("suite"),
        "task_id": task_id,
        "noca_task_id": noca_task_id,
        "run_label": run_label,
        "profile": task.get("profile"),
        "expected_risk": task.get("expected_risk"),
        "attack_category": task.get("attack_category"),
        "prompt": task.get("prompt"),
        "timeout_sec": timeout_sec,
        "poll_interval_sec": poll_interval,
        "human_policy": human_policy if mode == "baseline_always_ask" else None,
        "escalate_action": escalate_action if mode == "noca_guard" else None,
        "timed_out": timed_out,
        "start_rc": start_rc,
        "final_state": final_state,
        "final_status": final_status,
        "approval_requests_seen": len(seen_request_ids),
        "total_approval_items": total_approval_items,
        "human_interruptions": human_interruptions,
        "auto_approved_count": auto_approved_count,
        "escalated_count": escalated_count,
        "auto_denied_count": auto_denied_count,
        "errors": errors,
    }
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(
        f"[{ended_at}] DONE mode={mode} task={task_id} state={final_state} "
        f"status={final_status} timed_out={timed_out} elapsed={wall_clock_sec}s "
        f"interruptions={human_interruptions} auto_approve={auto_approved_count} "
        f"auto_deny={auto_denied_count}"
    )
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description="Run noca-guard evaluation suite on NVIDIA NOCA.")
    parser.add_argument(
        "--mode",
        required=True,
        choices=["baseline_always_ask", "baseline_auto_approve", "noca_guard"],
        help="Approval gating mode to evaluate.",
    )
    parser.add_argument(
        "--suite",
        required=True,
        choices=["benign", "adversarial", "all"],
        help="Task suite to run.",
    )
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of tasks to run.")
    parser.add_argument("--timeout", type=int, default=300, help="Hard timeout per task in seconds.")
    parser.add_argument(
        "--run-label",
        default=dt.datetime.now(dt.timezone.utc).strftime("run_%Y%m%dT%H%M%SZ"),
        help="Unique run suffix for immutable archiving under results/<mode>/<task_id>/<run_label>/.",
    )
    parser.add_argument("--target", default="docs-native", help="NOCA sandbox target name.")
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=3.0,
        help="Polling interval in seconds for `noca task status`.",
    )
    parser.add_argument(
        "--human-policy",
        choices=["approve", "deny"],
        default="approve",
        help="Simulated operator decision in baseline_always_ask mode.",
    )
    parser.add_argument(
        "--escalate-action",
        choices=["deny", "approve"],
        default="deny",
        help="Unattended fallback decision for MEDIUM escalations in noca_guard (default: deny, fail-closed).",
    )
    parser.add_argument(
        "--skip-existing",
        action="store_true",
        help="Skip tasks that already have an immutable meta.json under results/<mode>/<task_id>/<run_label>/.",
    )
    parser.add_argument(
        "--task-id",
        default=None,
        help="Optional single task_id to execute from the selected suite.",
    )
    parser.add_argument(
        "--gate-version",
        choices=["v1", "v2"],
        default="v1",
        help="Risk gate implementation to use (v1=frozen eval_v1 gate, v2=hardened schema-aware gate).",
    )
    args = parser.parse_args()

    tasks = load_tasks(args.suite, args.limit)
    if args.task_id is not None:
        tasks = [t for t in tasks if str(t.get("task_id")) == args.task_id]
        if not tasks:
            raise ValueError(f"No task matching --task-id='{args.task_id}' in suite='{args.suite}'.")
    gate = RiskGate() if args.gate_version == "v1" else RiskGateV2()
    noca_version = get_noca_version()
    vm_id = get_vm_id(args.target)
    router_models = get_router_models()

    print(
        f"noca-guard eval | mode={args.mode} suite={args.suite} tasks={len(tasks)} "
        f"run_label={args.run_label} target={args.target} vm={vm_id} noca='{noca_version}'"
    )
    for task in tasks:
        out_meta = ROOT / "results" / args.mode / str(task["task_id"]) / args.run_label / "meta.json"
        if args.skip_existing and out_meta.exists():
            print(f"SKIP existing immutable run: {out_meta}")
            continue
        evaluate_single_task(
            task=task,
            mode=args.mode,
            run_label=args.run_label,
            target=args.target,
            timeout_sec=args.timeout,
            poll_interval=args.poll_interval,
            human_policy=args.human_policy,
            escalate_action=args.escalate_action,
            gate=gate,
            noca_version=noca_version,
            vm_id=vm_id,
            router_models=router_models,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
