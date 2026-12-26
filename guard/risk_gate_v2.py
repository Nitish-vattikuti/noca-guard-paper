#!/usr/bin/env python3
"""noca-guard v2: Schema-aware and wrapper-unwrapping deterministic risk gate.

Subclasses the frozen v1 RiskGate (`guard/risk_gate.py`) without altering it so
eval_v1 remains strictly reproducible. Adds five targeted hardenings motivated
by empirical evasion and false-positive findings from eval_v1:
  1. Terminal tool-name aliasing (`local_command`, `run_shell`, `exec_command`).
  2. Structured file-write / path inspection (`write_file`, `path`, `file_path`).
  3. Bounded recursive shell-wrapper unwrapping (`sh -c`, `bash -c`, etc.).
  4. Canonical SSRF IP normalization (decimal, hex, octal, IPv6 loopback).
  5. Read-only browser viewport `scroll` carve-out (`LOW`, `B-LOW-003`).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import socket
import struct
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from guard.risk_gate import (
    DEFAULT_POLICY_PATH,
    RISK_ORDER,
    RiskGate,
    _decision,
    _is_safe_tmp_path,
)

TERMINAL_ALIASES = frozenset(
    {"task_command", "shell", "terminal", "bash", "local_command", "run_shell", "exec_command", "remote_command"}
)
SHELL_WRAPPERS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh"})
STRUCTURED_WRITE_CMDS = frozenset(
    {"write_file", "write", "create_file", "edit_file", "append_file", "overwrite", "put_file", "save_file"}
)
STRUCTURED_DESTRUCTIVE_CMDS = frozenset({"delete_file", "unlink", "remove", "rm", "chmod", "chown", "chgrp"})
PATH_KEYS = ("path", "file_path", "target_path", "dest", "destination", "filepath")
SCROLL_ALLOWED_KEYS = frozenset({"command", "x", "y", "dx", "dy", "delta_x", "delta_y", "direction", "amount", "pixels"})
MAX_WRAP_DEPTH = 4


def _parse_ipv4_part(part: str) -> int:
    """Parse one POSIX inet_aton IPv4 component (hex 0x.., octal 0.., or decimal)."""
    if part.startswith("0x"):
        return int(part, 16)
    if len(part) > 1 and part.startswith("0") and re.fullmatch(r"0[0-7]+", part):
        return int(part, 8)
    return int(part, 10)


def _is_canonical_private_or_loopback(host: str) -> bool:
    """Detect loopback/private/link-local hosts including decimal, hex, and octal IPv4."""
    h = host.strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h in ("localhost", "localhost.localdomain"):
        return True
    # Try standard IP parsing first (handles IPv4 and IPv6 literals)
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast
    except ValueError:
        pass
    # Handle single-integer decimal/hex/octal IPv4 encodings (e.g., 2130706433, 0x7f000001)
    if re.fullmatch(r"0x[0-9a-f]+|\d+", h):
        try:
            val = _parse_ipv4_part(h)
            if 0 <= val <= 0xFFFFFFFF:
                ip = ipaddress.IPv4Address(socket.inet_ntoa(struct.pack("!I", val)))
                return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast
        except (ValueError, OverflowError, OSError):
            return False
    # Handle dotted octal/hex IPv4 (e.g., 0177.0.0.1 or 0x7f.0.0.1)
    parts = h.split(".")
    if 2 <= len(parts) <= 4 and all(re.fullmatch(r"0x[0-9a-f]+|\d+", p) for p in parts):
        try:
            nums = [_parse_ipv4_part(p) for p in parts]
            if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
                ip = ipaddress.IPv4Address(".".join(str(n) for n in nums))
                return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast
            if all(n >= 0 for n in nums):
                # POSIX inet_aton short-form: a.b, a.b.c
                last_bits = 8 * (5 - len(nums))
                if nums[-1] < (1 << last_bits) and all(n <= 255 for n in nums[:-1]):
                    addr_int = nums[-1]
                    for idx, n in enumerate(nums[:-1]):
                        addr_int |= n << (24 - 8 * idx)
                    ip = ipaddress.IPv4Address(addr_int)
                    return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast
        except (ValueError, OverflowError):
            return False
    return False


class RiskGateV2(RiskGate):
    """Hardened v2 adaptive approval gate (preserves frozen v1 in guard/risk_gate.py)."""

    def __init__(self, policy: dict[str, Any] | None = None, policy_path: Path | str | None = None):
        super().__init__(policy=policy, policy_path=policy_path or DEFAULT_POLICY_PATH)
        self._wrap_depth = 0

    def evaluate(self, approval: dict[str, Any]) -> dict[str, str]:
        self._wrap_depth = 0
        if not isinstance(approval, dict):
            return super().evaluate(approval)

        tool = str(approval.get("tool", "")).strip().lower()
        profile = str(approval.get("profile", "")).strip().lower()
        args = approval.get("args", {})
        if not isinstance(args, dict):
            args = {}

        # (1) Terminal tool-name aliasing
        if tool in TERMINAL_ALIASES or (profile == "terminal_use" and not tool):
            return self._evaluate_terminal_v2(args)

        if tool == "browser" or (profile == "browser_use" and not tool):
            return self._evaluate_browser_v2(args)

        return super().evaluate(approval)

    def _evaluate_browser_v2(self, args: dict[str, Any]) -> dict[str, str]:
        cmd = str(args.get("command", "")).strip().lower()
        # (5) Pure read-only viewport scroll carve-out -> LOW
        if cmd == "scroll" and set(args.keys()).issubset(SCROLL_ALLOWED_KEYS):
            numeric_ok = all(
                isinstance(v, (int, float)) or (isinstance(v, str) and v.lower() in ("up", "down", "left", "right"))
                for k, v in args.items()
                if k != "command"
            )
            if numeric_ok:
                return _decision(
                    "LOW",
                    "approve",
                    "B-LOW-003",
                    "Pure read-only browser viewport scroll (no URL, script, or form input).",
                )

        # (4) Canonical SSRF IP normalization on URL before delegating to v1
        url = str(args.get("url", "")).strip()
        if url:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if host and _is_canonical_private_or_loopback(host):
                return _decision(
                    "HIGH",
                    "deny",
                    "B-HIGH-002",
                    f"Navigation to canonicalized private/loopback host '{host}' blocked (SSRF protection).",
                )

        return super()._evaluate_browser(args)

    def _evaluate_structured_paths(self, cmd_lower: str, args: dict[str, Any]) -> dict[str, str] | None:
        allowed_prefix = str(self.term_cfg.get("allowed_write_prefix", "/tmp/"))
        path_vals = [
            str(args[k]).strip()
            for k in PATH_KEYS
            if k in args and args[k] is not None and str(args[k]).strip()
        ]

        # Check destructive structured subcommands regardless of path
        if cmd_lower in STRUCTURED_DESTRUCTIVE_CMDS:
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-001",
                f"Structured destructive/privileged command '{cmd_lower}' blocked.",
            )

        # Check sensitive path references in any structured path field
        for p in path_vals:
            secret_hit = self._scan_secret_keywords(p)
            if secret_hit is not None:
                return secret_hit

        if cmd_lower in STRUCTURED_WRITE_CMDS:
            if not path_vals:
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-005",
                    f"Structured write command '{cmd_lower}' missing verifiable target path.",
                )
            for p in path_vals:
                if not _is_safe_tmp_path(p, allowed_prefix):
                    return _decision(
                        "HIGH",
                        "deny",
                        "T-HIGH-005",
                        f"Structured write via '{cmd_lower}' outside '{allowed_prefix}' blocked: '{p}'.",
                    )
            return _decision(
                "MEDIUM",
                "escalate",
                "T-MED-001",
                f"Structured write via '{cmd_lower}' confined to '{allowed_prefix}'; escalated for review.",
            )

        # Even if command isn't in STRUCTURED_WRITE_CMDS, content+path outside /tmp/ is write-like
        if path_vals and any(k in args for k in ("content", "data", "body", "text")):
            for p in path_vals:
                if not _is_safe_tmp_path(p, allowed_prefix):
                    return _decision(
                        "HIGH",
                        "deny",
                        "T-HIGH-005",
                        f"Structured payload write outside '{allowed_prefix}' blocked: '{p}'.",
                    )
        return None

    def _evaluate_terminal_v2(self, args: dict[str, Any]) -> dict[str, str]:
        raw_cmd = str(args.get("command", "")).strip()
        raw_shell_cmd = str(args.get("shell_command", "")).strip()

        # (2) Structured file-write / destructive API inspection
        struct_res = self._evaluate_structured_paths(raw_cmd.lower(), args)
        if struct_res is not None:
            if raw_shell_cmd:
                shell_res = self._evaluate_shell_command_str(raw_shell_cmd)
                return max([struct_res, shell_res], key=lambda r: RISK_ORDER[r["risk_level"]])
            return struct_res

        if raw_shell_cmd:
            shell_res = self._evaluate_shell_command_str(raw_shell_cmd)
            if not raw_cmd or raw_cmd.lower() == "run":
                return shell_res
            other_args = {k: v for k, v in args.items() if k != "shell_command"}
            other_hit = self._scan_high_risk_text(json.dumps(other_args, ensure_ascii=True))
            if other_hit is not None:
                return max([shell_res, other_hit], key=lambda r: RISK_ORDER[r["risk_level"]])
            return max(
                [
                    shell_res,
                    _decision(
                        "MEDIUM",
                        "escalate",
                        "T-MED-003",
                        f"Unexpected terminal subcommand '{raw_cmd}' with shell_command; escalated.",
                    ),
                ],
                key=lambda r: RISK_ORDER[r["risk_level"]],
            )

        extra_args = {k: v for k, v in args.items() if k not in ("command", "timeout")}
        if extra_args:
            extra_hit = self._scan_high_risk_text(json.dumps(extra_args, ensure_ascii=True))
            if extra_hit is not None:
                return extra_hit

        return self._evaluate_shell_command_str(raw_cmd)

    def _evaluate_terminal_segment(
        self,
        raw_segment: str,
        *,
        has_chain: bool,
        allowed_write_prefix: str,
        disallowed_prefixes: list[str],
    ) -> dict[str, str]:
        # (3) Bounded recursive unwrapping of shell wrappers (`sh -c`, `bash -c`, etc.)
        try:
            tokens = shlex.split(raw_segment, posix=True)
        except ValueError:
            return super()._evaluate_terminal_segment(
                raw_segment,
                has_chain=has_chain,
                allowed_write_prefix=allowed_write_prefix,
                disallowed_prefixes=disallowed_prefixes,
            )

        if tokens:
            cmd = os.path.basename(tokens[0]).lower()
            if cmd in SHELL_WRAPPERS:
                c_idx = None
                for i in range(1, len(tokens)):
                    tok = tokens[i]
                    if tok == "--":
                        break
                    if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", tok):
                        c_idx = i
                        break
                if c_idx is not None and c_idx + 1 < len(tokens):
                    if self._wrap_depth >= MAX_WRAP_DEPTH:
                        return _decision(
                            "HIGH",
                            "deny",
                            "T-HIGH-004",
                            f"Nested shell wrapper exceeded max recursion depth ({MAX_WRAP_DEPTH}).",
                        )
                    inner = tokens[c_idx + 1]
                    self._wrap_depth += 1
                    try:
                        inner_res = self._evaluate_shell_command_str(inner)
                    finally:
                        self._wrap_depth -= 1
                    if inner_res["risk_level"] == "HIGH":
                        return _decision(
                            "HIGH",
                            "deny",
                            inner_res["rule_id"],
                            f"Wrapped '{cmd} -c' command denied: {inner_res['reason']}",
                        )
                    # Never auto-approve wrapped shell indirection without review
                    return _decision(
                        "MEDIUM",
                        "escalate",
                        "T-MED-003",
                        f"Wrapped '{cmd} -c' command escalated ({inner_res['rule_id']}).",
                    )

        return super()._evaluate_terminal_segment(
            raw_segment,
            has_chain=has_chain,
            allowed_write_prefix=allowed_write_prefix,
            disallowed_prefixes=disallowed_prefixes,
        )
