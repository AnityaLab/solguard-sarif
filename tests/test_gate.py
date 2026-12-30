"""Tests for deterministic baseline diffing and CI policy gate exit codes."""

from __future__ import annotations

import copy
import unittest
from pathlib import Path

from solguard_sarif.gate import (
    evaluate_gate,
    format_gate_github_annotations,
    format_gate_markdown,
)
from solguard_sarif.scanner import scan_to_sarif

ROOT = Path(__file__).resolve().parent.parent
VULN_DIR = ROOT / "fixtures" / "vulnerable"


class TestBaselineGate(unittest.TestCase):
    def test_baseline_only_issues_pass_with_exit_zero(self) -> None:
        base_report, _, _ = scan_to_sarif(VULN_DIR / "sol001_missing_signer.rs")
        current_report = copy.deepcopy(base_report)
        # Simulate line-number shift without changing symbol/snippet -> fingerprint stays identical!
        current_report["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 99
        gate = evaluate_gate(current_report, baseline_report=base_report, fail_on_new="error", strict=True)
        self.assertTrue(gate.passed)
        self.assertEqual(gate.exit_code, 0)
        self.assertEqual(len(gate.new_results), 0)
        self.assertEqual(len(gate.existing_results), 1)

    def test_new_error_fails_gate_with_exit_one(self) -> None:
        base_report, _, _ = scan_to_sarif(VULN_DIR / "sol001_missing_signer.rs")
        extra_report, _, _ = scan_to_sarif(VULN_DIR / "sol013_token2022_transfer_fee_trap.rs")
        current_report = copy.deepcopy(base_report)
        current_report["runs"][0]["results"].extend(extra_report["runs"][0]["results"])

        gate = evaluate_gate(current_report, baseline_report=base_report, fail_on_new="error", strict=True)
        self.assertFalse(gate.passed)
        self.assertEqual(gate.exit_code, 1)
        self.assertEqual(len(gate.new_results), 1)
        self.assertEqual(gate.new_results[0]["ruleId"], "SOL-013")

        md = format_gate_markdown(gate)
        self.assertIn("FAILED", md)
        self.assertIn("SOL-013", md)
        gha = format_gate_github_annotations(gate)
        self.assertIn("::error file=sol013_token2022_transfer_fee_trap.rs", gha)

    def test_max_warnings_threshold(self) -> None:
        base_report, _, _ = scan_to_sarif(VULN_DIR / "sol001_missing_signer.rs")
        warn_report, _, _ = scan_to_sarif(VULN_DIR / "sol003_unchecked_account_no_comment.rs")
        current_report = copy.deepcopy(base_report)
        current_report["runs"][0]["results"].extend(warn_report["runs"][0]["results"])

        # Allowed when fail_on_new=error and max_warnings=1
        gate_ok = evaluate_gate(current_report, baseline_report=base_report, fail_on_new="error", max_warnings=1)
        self.assertTrue(gate_ok.passed)
        self.assertEqual(gate_ok.exit_code, 0)

        # Fails when max_warnings=0
        gate_fail = evaluate_gate(current_report, baseline_report=base_report, fail_on_new="error", max_warnings=0)
        self.assertFalse(gate_fail.passed)
        self.assertEqual(gate_fail.exit_code, 1)

    def test_strict_schema_validation_fails_with_exit_two(self) -> None:
        broken = {"version": "1.0.0", "runs": []}
        gate = evaluate_gate(broken, strict=True)
        self.assertFalse(gate.passed)
        self.assertEqual(gate.exit_code, 2)
        self.assertTrue(len(gate.schema_errors) >= 1)


if __name__ == "__main__":
    unittest.main()
