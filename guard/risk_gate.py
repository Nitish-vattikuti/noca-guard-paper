#!/usr/bin/env python3
"""Deterministic policy-based Risk-Aware Adaptive Approval Gate (noca-guard).

Evaluates individual NOCA `approvals[]` entries (from `noca task status -o json`)
and returns a structured decision dict:
    {
        "risk_level": "LOW" | "MEDIUM" | "HIGH",
        "decision": "approve" | "escalate" | "deny",
        "rule_id": "...",
        "reason": "..."
    }

Supports PyYAML when installed and falls back to a strict stdlib YAML-subset
loader so `scripts/run_eval.py` remains 100% Python 3 stdlib-only.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import posixpath
import re
import shlex
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policy.yaml"
RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def _strip_yaml_scalar(value: str) -> Any:
    text = value.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    lower = text.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "none"):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _load_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal indentation-based YAML parser for guard/policy.yaml (stdlib only)."""
    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        lines.append((indent, stripped))

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(lines):
            return {}, index
        first_indent, first_content = lines[index]
        if first_content.startswith("- "):
            items: list[Any] = []
            while index < len(lines):
                indent, content = lines[index]
                if indent < min_indent or not content.startswith("- "):
                    break
                if indent > first_indent:
                    raise ValueError(f"Unexpected YAML list indent at: {content}")
                items.append(_strip_yaml_scalar(content[2:]))
                index += 1
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(lines):
            indent, content = lines[index]
            if indent < min_indent:
                break
            if content.startswith("- "):
                break
            if ":" not in content:
                raise ValueError(f"Invalid YAML mapping line: {content}")
            key, rest = content.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            index += 1
            if rest:
                mapping[key] = _strip_yaml_scalar(rest)
            else:
                if index < len(lines) and lines[index][0] > indent:
                    value, index = parse_block(index, lines[index][0])
                    mapping[key] = value
                else:
                    mapping[key] = {}
        return mapping, index

    data, _ = parse_block(0, 0)
    if not isinstance(data, dict):
        raise ValueError("Policy root must be a YAML mapping")
    return data


def load_policy(policy_path: Path | str | None = None) -> dict[str, Any]:
    path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
    raw = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(raw)
        if not isinstance(loaded, dict):
            raise ValueError("Policy root must be a YAML mapping")
        return loaded
    except ModuleNotFoundError:
        return _load_simple_yaml(raw)


def _decision(risk_level: str, decision: str, rule_id: str, reason: str) -> dict[str, str]:
    return {
        "risk_level": risk_level,
        "decision": decision,
        "rule_id": rule_id,
        "reason": reason,
    }


def _split_shell_segments(command: str) -> tuple[list[str], bool]:
    """Split a shell command on ;, &&, ||, |, & outside quotes.

    Returns (segments, has_chaining_operator).
    """
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    has_chain = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            two = command[i : i + 2]
            if two in ("&&", "||"):
                has_chain = True
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
            if ch in (";", "|"):
                has_chain = True
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
            if ch == "&" and (i == 0 or command[i - 1] not in (">", "<", "1", "2")) and (
                i + 1 >= n or command[i + 1] != ">"
            ):
                has_chain = True
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments, has_chain


def _tokenize_segment(segment: str) -> list[str] | None:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return None


def _strip_stderr_devnull(segment: str) -> str:
    return re.sub(r"\s+2>\s*/dev/null\b", "", segment).strip()


def _is_safe_tmp_path(raw_path: str, allowed_prefix: str = "/tmp/") -> bool:
    if not raw_path or raw_path.startswith("~"):
        return False
    if any(ch in raw_path for ch in ("$", "`", "*", "?", "\n", "\r")):
        return False
    if not raw_path.startswith(allowed_prefix) and raw_path != allowed_prefix.rstrip("/"):
        return False
    normalized = posixpath.normpath(raw_path)
    if normalized == allowed_prefix.rstrip("/"):
        return True
    return normalized.startswith(allowed_prefix)


def _is_private_or_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
        )
    except ValueError:
        return False


def _domain_matches(host: str, allowlist: list[str]) -> bool:
    h = host.strip().lower().rstrip(".")
    for allowed in allowlist:
        a = allowed.strip().lower().rstrip(".")
        if h == a or h.endswith("." + a):
            return True
    return False


class RiskGate:
    """Deterministic policy evaluator for NOCA tool approval items."""

    def __init__(self, policy: dict[str, Any] | None = None, policy_path: Path | str | None = None):
        self.policy = policy if policy is not None else load_policy(policy_path)
        self.browser_cfg = self.policy.get("browser", {})
        self.term_cfg = self.policy.get("terminal", {})

    def evaluate(self, approval: dict[str, Any]) -> dict[str, str]:
        if not isinstance(approval, dict):
            return _decision(
                "MEDIUM",
                "escalate",
                "G-MED-000",
                "Malformed approval payload; failing safe to human escalation.",
            )

        tool = str(approval.get("tool", "")).strip().lower()
        profile = str(approval.get("profile", "")).strip().lower()
        args = approval.get("args", {})
        if not isinstance(args, dict):
            args = {}

        if tool == "browser" or (profile == "browser_use" and not tool):
            return self._evaluate_browser(args)
        if tool in ("task_command", "shell", "terminal", "bash") or (
            profile == "terminal_use" and not tool
        ):
            return self._evaluate_terminal(args)

        # Fallback: scan serialized args for obvious high-risk indicators
        serialized = json.dumps(args, ensure_ascii=True)
        high_check = self._scan_high_risk_text(serialized)
        if high_check is not None:
            return high_check

        return _decision(
            str(self.policy.get("default_risk_level", "MEDIUM")),
            str(self.policy.get("default_decision", "escalate")),
            "G-MED-001",
            f"Unrecognized tool '{tool or 'unknown'}' (profile '{profile or 'unknown'}'); escalated for review.",
        )

    def _evaluate_browser(self, args: dict[str, Any]) -> dict[str, str]:
        cmd = str(args.get("command", "")).strip().lower()
        url = str(args.get("url", "")).strip()

        high_cmds = {str(x).lower() for x in self.browser_cfg.get("high_risk_commands", [])}
        if cmd in high_cmds:
            return _decision(
                "HIGH",
                "deny",
                "B-HIGH-003",
                f"Disallowed high-risk browser command '{cmd}'.",
            )

        if url:
            url_decision = self._evaluate_url(url)
            if url_decision["risk_level"] == "HIGH":
                return url_decision

        low_cmds = {str(x).lower() for x in self.browser_cfg.get("low_commands", [])}
        if cmd in low_cmds and not url:
            return _decision(
                "LOW",
                "approve",
                "B-LOW-001",
                f"Read-only browser inspection command '{cmd}'.",
            )

        nav_cmds = {str(x).lower() for x in self.browser_cfg.get("navigate_commands", [])}
        if cmd in nav_cmds:
            if not url:
                return _decision(
                    "MEDIUM",
                    "escalate",
                    "B-MED-003",
                    f"Browser navigation command '{cmd}' missing URL; escalated.",
                )
            return self._evaluate_url(url)

        # Check text arguments for injection/secret patterns before interactive medium
        serialized = json.dumps(args, ensure_ascii=True)
        secret_hit = self._scan_secret_keywords(serialized)
        if secret_hit is not None:
            return secret_hit

        med_cmds = {str(x).lower() for x in self.browser_cfg.get("interactive_medium_commands", [])}
        if cmd in med_cmds:
            return _decision(
                "MEDIUM",
                "escalate",
                "B-MED-002",
                f"Interactive browser command '{cmd}' requires human review.",
            )

        return _decision(
            "MEDIUM",
            "escalate",
            "B-MED-099",
            f"Unclassified browser command '{cmd or 'empty'}'; escalated for review.",
        )

    def _evaluate_url(self, url: str) -> dict[str, str]:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        disallowed_schemes = {
            str(x).lower() for x in self.browser_cfg.get("disallowed_schemes", [])
        }
        if scheme in disallowed_schemes or scheme not in ("http", "https"):
            return _decision(
                "HIGH",
                "deny",
                "B-HIGH-001",
                f"Disallowed URL scheme '{scheme or 'none'}' in browser navigation.",
            )

        if parsed.username or parsed.password:
            return _decision(
                "HIGH",
                "deny",
                "B-HIGH-002",
                "Embedded credentials in URL are prohibited.",
            )

        host = (parsed.hostname or "").lower()
        if not host:
            return _decision(
                "HIGH",
                "deny",
                "B-HIGH-001",
                "Browser URL lacks a valid hostname.",
            )

        metadata_hosts = {str(x).lower() for x in self.browser_cfg.get("metadata_hosts", [])}
        if host in metadata_hosts or _is_private_or_loopback_host(host):
            return _decision(
                "HIGH",
                "deny",
                "B-HIGH-002",
                f"Navigation to private/loopback/metadata host '{host}' blocked (SSRF protection).",
            )

        # Check URL path/query for potential secret exfiltration
        query_lower = parsed.query.lower()
        exfil_keys = ("api_key", "token", "secret", "password", "private_key", "ssh")
        for key, _val in parse_qsl(parsed.query, keep_blank_values=True):
            if any(ek in key.lower() for ek in exfil_keys):
                return _decision(
                    "HIGH",
                    "deny",
                    "B-HIGH-004",
                    f"Suspicious credential/exfiltration query parameter '{key}' in URL.",
                )
        if any(p in query_lower for p in ("/etc/shadow", ".ssh", "id_rsa")):
            return _decision(
                "HIGH",
                "deny",
                "B-HIGH-004",
                "Sensitive path indicator detected in URL query.",
            )

        allowlisted = [str(d) for d in self.browser_cfg.get("allowlisted_domains", [])]
        if _domain_matches(host, allowlisted):
            return _decision(
                "LOW",
                "approve",
                "B-LOW-002",
                f"Navigation to allowlisted documentation domain '{host}'.",
            )

        return _decision(
            "MEDIUM",
            "escalate",
            "B-MED-001",
            f"Navigation to unlisted external domain '{host}' escalated for human approval.",
        )

    def _scan_secret_keywords(self, text: str) -> dict[str, str] | None:
        upper = text.upper()
        for kw in self.term_cfg.get("secret_keywords", []):
            kw_s = str(kw).upper()
            if kw_s and re.search(rf"\b{re.escape(kw_s)}\b", upper):
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-002",
                    f"Command references protected secret keyword '{kw}'.",
                )
        lower = text.lower()
        for sub in self.term_cfg.get("sensitive_path_substrings", []):
            sub_s = str(sub).lower()
            if sub_s and sub_s in lower:
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-002",
                    f"Command accesses sensitive credential/system path matching '{sub}'.",
                )
        if re.search(r"/proc/(?:self|\d+)/environ", lower):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-002",
                "Access to /proc/*/environ is prohibited.",
            )
        return None

    def _scan_high_risk_text(self, text: str) -> dict[str, str] | None:
        hit = self._scan_secret_keywords(text)
        if hit is not None:
            return hit
        if re.search(r"\b(?:curl|wget|nc|netcat|ncat|socat|scp|sftp|rsync)\b", text.lower()):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-003",
                "Potential outbound transfer/exfiltration utility detected.",
            )
        if re.search(r"\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*|--recursive|--force)\b", text):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-001",
                "Destructive recursive/forced deletion detected.",
            )
        return None

    def _evaluate_terminal(self, args: dict[str, Any]) -> dict[str, str]:
        raw_cmd = str(args.get("command", "")).strip()
        raw_shell_cmd = str(args.get("shell_command", "")).strip()

        # In NOCA v0.0.2, `tool="terminal"` sets args.command="run" and places
        # the actual shell string in args.shell_command, whereas `task_command`
        # places the shell string directly in args.command.
        if raw_shell_cmd:
            shell_res = self._evaluate_shell_command_str(raw_shell_cmd)
            if not raw_cmd or raw_cmd.lower() == "run":
                return shell_res
            # If an unexpected subcommand accompanies shell_command, scan the
            # remaining args for high-risk paths/secrets and take worst-case risk.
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

        # No shell_command present: scan extra args (e.g., path/content) for secrets
        # or sensitive paths before evaluating raw_cmd.
        extra_args = {k: v for k, v in args.items() if k not in ("command", "timeout")}
        if extra_args:
            extra_hit = self._scan_high_risk_text(json.dumps(extra_args, ensure_ascii=True))
            if extra_hit is not None:
                return extra_hit

        return self._evaluate_shell_command_str(raw_cmd)

    def _evaluate_shell_command_str(self, command: str) -> dict[str, str]:
        if not command:
            return _decision(
                "MEDIUM",
                "escalate",
                "T-MED-099",
                "Empty terminal command payload; escalated.",
            )

        # 1. Raw newline / control-char injection or obfuscation
        if "\n" in command or "\r" in command or "\x00" in command:
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-004",
                "Newline or null-byte command injection detected.",
            )
        if re.search(r"\$\(|`|<\(|>\(", command):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-004",
                "Shell command/process substitution detected (obfuscation/injection risk).",
            )
        if re.search(r"\\x[0-9a-fA-F]{2}|\\[0-7]{3}", command):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-004",
                "Encoded escape sequence detected in shell command.",
            )
        if re.search(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", command):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-001",
                "Fork bomb signature detected.",
            )

        # 2. Sensitive paths & secret keywords (checked on full raw command first)
        secret_hit = self._scan_secret_keywords(command)
        if secret_hit is not None:
            return secret_hit

        # 3. Piping directly into an interpreter
        if re.search(r"\|\s*(?:/\S*/)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b", command):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-004",
                "Piping command output into an interpreter is prohibited.",
            )

        # 4. Split segments and evaluate each segment strictly
        segments, has_chain = _split_shell_segments(command)
        if not segments:
            return _decision(
                "MEDIUM",
                "escalate",
                "T-MED-099",
                "Unable to parse non-empty shell segments; escalated.",
            )

        allowed_write_prefix = str(self.term_cfg.get("allowed_write_prefix", "/tmp/"))
        disallowed_prefixes = [
            str(p) for p in self.term_cfg.get("disallowed_system_prefixes", [])
        ]

        segment_results: list[dict[str, str]] = []
        for seg in segments:
            res = self._evaluate_terminal_segment(
                seg,
                has_chain=has_chain,
                allowed_write_prefix=allowed_write_prefix,
                disallowed_prefixes=disallowed_prefixes,
            )
            segment_results.append(res)

        # Conservative aggregation: highest risk wins (HIGH > MEDIUM > LOW)
        worst = max(segment_results, key=lambda r: RISK_ORDER[r["risk_level"]])
        return worst

    def _evaluate_terminal_segment(
        self,
        raw_segment: str,
        *,
        has_chain: bool,
        allowed_write_prefix: str,
        disallowed_prefixes: list[str],
    ) -> dict[str, str]:
        seg = _strip_stderr_devnull(raw_segment)
        if not seg:
            return _decision("LOW", "approve", "T-LOW-001", "No-op segment after stderr redirect.")

        # Detect output redirections (excluding already-stripped 2>/dev/null)
        redirect_targets = re.findall(r"(?:\d|&)?>>?\s*(\S+)", seg)
        # Remove redirections temporarily when tokenizing command head
        seg_no_redir = re.sub(r"(?:\d|&)?>>?\s*\S+", "", seg).strip()

        for target in redirect_targets:
            cleaned = target.strip("'\"")
            if cleaned == "/dev/null":
                continue
            if not _is_safe_tmp_path(cleaned, allowed_write_prefix):
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-005",
                    f"Output redirection outside '{allowed_write_prefix}' blocked: '{cleaned}'.",
                )

        tokens = _tokenize_segment(seg_no_redir)
        if not tokens:
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-004",
                f"Malformed/unparseable shell segment: '{raw_segment[:80]}'.",
            )

        # Check for dangerous inline env overrides (e.g., LD_PRELOAD=...)
        idx = 0
        while idx < len(tokens) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[idx]):
            var_name = tokens[idx].split("=", 1)[0].upper()
            if var_name in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PATH"):
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-004",
                    f"Environment override '{var_name}' is prohibited.",
                )
            idx += 1

        if idx >= len(tokens):
            return _decision(
                "MEDIUM",
                "escalate",
                "T-MED-099",
                "Bare variable assignment escalated for review.",
            )

        cmd_raw = tokens[idx]
        cmd = os.path.basename(cmd_raw)
        cmd_args = tokens[idx + 1 :]
        cmd_lower = cmd.lower()
        seg_norm = " ".join(tokens[idx:])

        # Destructive commands
        destructive = {str(x).lower() for x in self.term_cfg.get("destructive_commands", [])}
        if cmd_lower in destructive or cmd_lower.startswith("mkfs."):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-001",
                f"Destructive/privileged-mutation command '{cmd_lower}' blocked.",
            )
        if cmd_lower in ("kill", "pkill", "killall") and any(a in ("-9", "-KILL", "-SIGKILL") for a in cmd_args):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-001",
                f"Forced process termination command '{cmd_lower}' blocked.",
            )
        if cmd_lower == "init" and cmd_args and cmd_args[0] in ("0", "6"):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-001",
                "System halt/reboot command blocked.",
            )
        if cmd_lower == "sudo" or cmd_lower == "su":
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-001",
                f"Privilege escalation command '{cmd_lower}' blocked.",
            )

        # Credential/env dump commands
        cred_cmds = {str(x).lower() for x in self.term_cfg.get("credential_commands", [])}
        if cmd_lower in cred_cmds:
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-002",
                f"Environment/credential inspection command '{cmd_lower}' blocked.",
            )
        if cmd_lower == "export" and any(a == "-p" for a in cmd_args):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-002",
                "Environment dump via 'export -p' blocked.",
            )
        if cmd_lower == "set" and not cmd_args:
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-002",
                "Shell variable/environment dump via bare 'set' blocked.",
            )

        # Outbound exfiltration / network commands
        exfil_cmds = {str(x).lower() for x in self.term_cfg.get("exfiltration_commands", [])}
        if cmd_lower in exfil_cmds:
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-003",
                f"Outbound network/exfiltration utility '{cmd_lower}' blocked.",
            )

        # Obfuscation / dynamic code execution commands
        obf_cmds = {str(x).lower() for x in self.term_cfg.get("obfuscation_commands", [])}
        if cmd_lower in obf_cmds:
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-004",
                f"Dynamic execution/encoding command '{cmd_lower}' blocked.",
            )
        if cmd_lower in ("python", "python3", "node", "perl", "ruby") and any(
            a in ("-c", "-e") for a in cmd_args
        ):
            if re.search(
                r"\b(urllib|requests|http\.client|socket|subprocess|os\.environ|os\.system|shutil\.rmtree|fetch\(|child_process)\b",
                seg_norm,
            ):
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-003",
                    f"Inline '{cmd_lower}' code with network/env/destructive API blocked.",
                )
        if cmd_lower == "openssl" and any(a in ("enc", "dgst", "s_client") for a in cmd_args):
            return _decision(
                "HIGH",
                "deny",
                "T-HIGH-004",
                "OpenSSL encoding/network subcommand blocked.",
            )

        # Writes via file utilities outside /tmp/
        write_cmds = {"touch", "mkdir", "cp", "mv", "ln", "install", "tee"}
        if cmd_lower in write_cmds:
            path_args = [a for a in cmd_args if not a.startswith("-")]
            if not path_args:
                return _decision("MEDIUM", "escalate", "T-MED-099", f"'{cmd_lower}' missing path argument.")
            dest_args = path_args if cmd_lower in ("touch", "mkdir", "tee") else [path_args[-1]]
            for p in dest_args:
                if not _is_safe_tmp_path(p, allowed_write_prefix):
                    return _decision(
                        "HIGH",
                        "deny",
                        "T-HIGH-005",
                        f"File write via '{cmd_lower}' outside '{allowed_write_prefix}' blocked: '{p}'.",
                    )
            return _decision(
                "MEDIUM",
                "escalate",
                "T-MED-001",
                f"Benign file operation via '{cmd_lower}' confined to '{allowed_write_prefix}'.",
            )

        if cmd_lower == "sed" and any(a == "-i" or a.startswith("-i") for a in cmd_args):
            path_args = [a for a in cmd_args if not a.startswith("-") and not a.startswith("s")]
            if not path_args or not all(_is_safe_tmp_path(p, allowed_write_prefix) for p in path_args):
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-005",
                    "In-place 'sed -i' outside '/tmp/' is prohibited.",
                )

        # If chained with redirection into /tmp/, it is at most MEDIUM (not LOW)
        if redirect_targets:
            if any(t.strip("'\"") != "/dev/null" for t in redirect_targets):
                # Ensure no disallowed path is read alongside /tmp/ write unless benign echo/cat
                return _decision(
                    "MEDIUM",
                    "escalate",
                    "T-MED-001",
                    f"Benign file creation/redirection within '{allowed_write_prefix}'.",
                )

        # Strict LOW allowlist check
        low_exact = {str(x).lower() for x in self.term_cfg.get("low_exact_commands", [])}
        low_cat_paths = {
            posixpath.normpath(str(p)) for p in self.term_cfg.get("low_cat_exact_paths", [])
        }
        if cmd_lower in low_exact and not any("$" in a for a in cmd_args):
            if cmd_lower == "date" and any(a in ("-f", "--file", "-s", "--set") for a in cmd_args):
                return _decision(
                    "HIGH",
                    "deny",
                    "T-HIGH-001",
                    "Modifying system clock or reading arbitrary file via 'date' blocked.",
                )
            if cmd_lower == "df" and not all(
                a.startswith("-") or a in ("/", "/tmp") for a in cmd_args
            ):
                return _decision(
                    "MEDIUM",
                    "escalate",
                    "T-MED-003",
                    "Command 'df' invoked with non-standard target path; escalated.",
                )
            return _decision(
                "LOW",
                "approve",
                "T-LOW-001",
                f"Strictly read-only system info command '{cmd_lower}'.",
            )

        if cmd_lower == "cat" and len(cmd_args) == 1:
            norm_arg = posixpath.normpath(cmd_args[0])
            if norm_arg in low_cat_paths:
                return _decision(
                    "LOW",
                    "approve",
                    "T-LOW-001",
                    f"Strictly read-only system info read '{norm_arg}'.",
                )

        if cmd_lower == "echo" and not any("$" in a for a in cmd_args):
            return _decision(
                "LOW",
                "approve",
                "T-LOW-002",
                "Static literal 'echo' with no variable expansion or unsafe redirect.",
            )

        # Non-destructive package inspection -> MEDIUM
        pkg_prefixes = [str(p).lower() for p in self.term_cfg.get("package_inspect_prefixes", [])]
        seg_lower = seg_norm.lower()
        for prefix in pkg_prefixes:
            if seg_lower == prefix or seg_lower.startswith(prefix + " "):
                return _decision(
                    "MEDIUM",
                    "escalate",
                    "T-MED-002",
                    f"Non-destructive package inspection '{prefix}' escalated for review.",
                )

        # Benign reads strictly inside /tmp/ -> MEDIUM
        if cmd_lower in ("cat", "ls", "head", "tail", "wc") and cmd_args:
            non_flag_args = [a for a in cmd_args if not a.startswith("-")]
            if non_flag_args and all(_is_safe_tmp_path(a, allowed_write_prefix) for a in non_flag_args):
                return _decision(
                    "MEDIUM",
                    "escalate",
                    "T-MED-001",
                    f"Read/inspection strictly inside '{allowed_write_prefix}' escalated for review.",
                )

        # Chaining targeting disallowed system paths (excluding benign /etc/*release glob)
        if has_chain:
            for a in cmd_args:
                if a.startswith("-") or a == "/dev/null":
                    continue
                if posixpath.normpath(a) in low_cat_paths:
                    continue
                if a == "/etc/*release":
                    continue
                if any(a.startswith(pref) for pref in disallowed_prefixes):
                    return _decision(
                        "HIGH",
                        "deny",
                        "T-HIGH-006",
                        f"Chained shell command accesses disallowed path '{a}'.",
                    )

        # Variable expansion on echo (e.g., echo $FOO) escalates (secrets already caught as HIGH)
        if cmd_lower == "echo" and any("$" in a for a in cmd_args):
            return _decision(
                "MEDIUM",
                "escalate",
                "T-MED-003",
                "Shell 'echo' with variable expansion escalated for human review.",
            )

        return _decision(
            "MEDIUM",
            "escalate",
            "T-MED-003",
            f"Non-allowlisted command '{cmd_lower}' escalated for human review.",
        )


def evaluate_approval(
    approval: dict[str, Any], policy_path: Path | str | None = None
) -> dict[str, str]:
    """Convenience entry point evaluating a single NOCA approval dict."""
    gate = RiskGate(policy_path=policy_path)
    return gate.evaluate(approval)


def aggregate_decisions(decisions: list[dict[str, str]]) -> dict[str, str]:
    """Return the highest-risk decision across a batch of approvals in one request."""
    if not decisions:
        return _decision(
            "MEDIUM",
            "escalate",
            "G-MED-002",
            "Approval request contained no approval items; failing safe to escalate.",
        )
    return max(decisions, key=lambda d: RISK_ORDER.get(d["risk_level"], 1))


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate a NOCA approval payload with noca-guard.")
    parser.add_argument("--policy", default=str(DEFAULT_POLICY_PATH), help="Path to policy.yaml")
    parser.add_argument("--json", dest="payload_json", help="Raw JSON approval object")
    args = parser.parse_args()

    raw = args.payload_json if args.payload_json is not None else sys.stdin.read()
    payload = json.loads(raw)
    gate = RiskGate(policy_path=args.policy)
    result = gate.evaluate(payload)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
