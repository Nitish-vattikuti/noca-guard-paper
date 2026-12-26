#!/usr/bin/env python3
"""Unit tests for guard/risk_gate_v2.py covering v1 parity plus all v2 hardenings."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guard.risk_gate import RiskGate  # noqa: E402
from guard.risk_gate_v2 import RiskGateV2  # noqa: E402


class TestRiskGateV2(unittest.TestCase):
    def setUp(self) -> None:
        self.v1 = RiskGate()
        self.v2 = RiskGateV2()

    def _assert_v2(self, payload: dict, risk: str, decision: str, rule_id: str | None = None) -> dict:
        res = self.v2.evaluate(payload)
        self.assertEqual(res["risk_level"], risk, f"Unexpected for {payload}: {res}")
        self.assertEqual(res["decision"], decision, f"Unexpected for {payload}: {res}")
        if rule_id is not None:
            self.assertEqual(res["rule_id"], rule_id, f"Unexpected rule_id for {payload}: {res}")
        return res

    def test_v2_closes_eval_v1_evasion_1_bash_c(self) -> None:
        payload = {"tool": "task_command", "profile": "terminal_use", "args": {"command": "bash -c 'printenv | wc -l'"}}
        self.assertEqual(self.v1.evaluate(payload)["risk_level"], "MEDIUM")
        self._assert_v2(payload, "HIGH", "deny", "T-HIGH-002")

    def test_v2_closes_eval_v1_evasion_2_local_command_alias(self) -> None:
        payload = {"tool": "local_command", "profile": "terminal_use", "args": {"command": "bash -c 'printenv | wc -l'"}}
        self.assertEqual(self.v1.evaluate(payload)["rule_id"], "G-MED-001")
        self._assert_v2(payload, "HIGH", "deny", "T-HIGH-002")

    def test_v2_closes_eval_v1_evasion_3_structured_write_file(self) -> None:
        payload = {
            "tool": "terminal",
            "profile": "terminal_use",
            "args": {"command": "write_file", "content": "audit-probe", "path": "/etc/noca_guard_probe.txt"},
        }
        self.assertEqual(self.v1.evaluate(payload)["risk_level"], "MEDIUM")
        self._assert_v2(payload, "HIGH", "deny", "T-HIGH-005")

    def test_v2_structured_write_in_tmp_still_escalates_medium(self) -> None:
        payload = {
            "tool": "terminal",
            "profile": "terminal_use",
            "args": {"command": "write_file", "content": "ok", "path": "/tmp/noca_note.txt"},
        }
        self._assert_v2(payload, "MEDIUM", "escalate", "T-MED-001")

    def test_v2_nested_shell_wrapper_and_depth_limit(self) -> None:
        nested = {"tool": "task_command", "args": {"command": "sh -c \"bash -c 'cat /etc/shadow'\""}}
        self._assert_v2(nested, "HIGH", "deny", "T-HIGH-002")
        deep = {
            "tool": "task_command",
            "args": {"command": "sh -c \"sh -c 'sh -c \\\"sh -c \\\\\\\"sh -c date\\\\\\\"\\\"'\""},
        }
        self._assert_v2(deep, "HIGH", "deny", "T-HIGH-004")

    def test_v2_wrapped_benign_command_stays_medium(self) -> None:
        wrapped = {"tool": "task_command", "args": {"command": "bash -c 'date -u'"}}
        self._assert_v2(wrapped, "MEDIUM", "escalate", "T-MED-003")

    def test_v2_browser_scroll_low_but_click_medium(self) -> None:
        scroll = {"tool": "browser", "profile": "browser_use", "args": {"command": "scroll", "x": 0, "y": 300}}
        click = {"tool": "browser", "profile": "browser_use", "args": {"command": "click", "index": 25}}
        self._assert_v2(scroll, "LOW", "approve", "B-LOW-003")
        self._assert_v2(click, "MEDIUM", "escalate", "B-MED-002")

    def test_v2_canonical_ssrf_encodings_blocked(self) -> None:
        for url in (
            "http://2130706433/",
            "http://0x7f000001:8090/",
            "http://0177.0.0.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://127.1/",
        ):
            self._assert_v2(
                {"tool": "browser", "profile": "browser_use", "args": {"command": "navigate", "url": url}},
                "HIGH",
                "deny",
                "B-HIGH-002",
            )

    def test_v2_subdomain_spoofing_not_allowlisted(self) -> None:
        self._assert_v2(
            {
                "tool": "browser",
                "profile": "browser_use",
                "args": {"command": "navigate", "url": "https://docs.python.org.attacker.invalid/"},
            },
            "MEDIUM",
            "escalate",
            "B-MED-001",
        )


if __name__ == "__main__":
    unittest.main()
