"""Benchmark tests verifying 18/18 True Positives (100% recall) and 0/18 False Positives (100% precision)."""

from __future__ import annotations

import unittest
from pathlib import Path

from solguard_sarif.rules import RULE_IDS
from solguard_sarif.scanner import scan_path

ROOT = Path(__file__).resolve().parent.parent
VULN_DIR = ROOT / "fixtures" / "vulnerable"
PATCHED_DIR = ROOT / "fixtures" / "patched"

EXPECTED_FIXTURES = [
    ("SOL-001", "sol001_missing_signer.rs"),
    ("SOL-002", "sol002_missing_owner_check.rs"),
    ("SOL-003", "sol003_unchecked_account_no_comment.rs"),
    ("SOL-004", "sol004_missing_pda_bump.rs"),
    ("SOL-005", "sol005_duplicate_mutable_accounts.rs"),
    ("SOL-006", "sol006_unvalidated_remaining_accounts.rs"),
    ("SOL-007", "sol007_unchecked_arithmetic.rs"),
    ("SOL-008", "sol008_incomplete_account_closure.rs"),
    ("SOL-009", "sol009_arbitrary_cpi.rs"),
    ("SOL-010", "sol010_missing_reload_after_cpi.rs"),
    ("SOL-011", "sol011_init_if_needed_reinit.rs"),
    ("SOL-012", "sol012_unverified_sysvar.rs"),
    ("SOL-013", "sol013_token2022_transfer_fee_trap.rs"),
    ("SOL-014", "sol014_token2022_permanent_delegate.rs"),
    ("SOL-015", "sol015_token2022_close_authority.rs"),
    ("SOL-016", "sol016_token2022_transfer_hook_cpi.rs"),
    ("SOL-017", "sol017_hardcoded_keypair_array.rs"),
    ("SOL-018", "sol018_hardcoded_secret_key.env"),
]


class TestThirtySixFixtureCorpus(unittest.TestCase):
    def test_exactly_18_rules_and_36_fixtures_exist(self) -> None:
        self.assertEqual(len(RULE_IDS), 18)
        vuln_files = sorted(p.name for p in VULN_DIR.iterdir() if p.is_file())
        patched_files = sorted(p.name for p in PATCHED_DIR.iterdir() if p.is_file())
        self.assertEqual(len(vuln_files), 18)
        self.assertEqual(len(patched_files), 18)
        self.assertEqual(vuln_files, patched_files)

    def test_18_vulnerable_fixtures_100_percent_recall_and_isolation(self) -> None:
        tp = 0
        for expected_rule, filename in EXPECTED_FIXTURES:
            fpath = VULN_DIR / filename
            with self.subTest(rule=expected_rule, fixture=filename):
                findings, scanned = scan_path(fpath)
                self.assertEqual(scanned, 1)
                found_rules = {f.rule_id for f in findings}
                self.assertIn(
                    expected_rule,
                    found_rules,
                    f"Expected {expected_rule} in {filename}, got {sorted(found_rules)}",
                )
                # Ensure no spurious cross-rule false positives on isolated fixtures
                self.assertEqual(
                    found_rules,
                    {expected_rule},
                    f"Unexpected cross-rule findings in {filename}: {sorted(found_rules)}",
                )
                for f in findings:
                    self.assertGreaterEqual(f.start_line, 1)
                    self.assertTrue(bool(f.snippet), f"Missing snippet on {expected_rule}")
                tp += 1
        self.assertEqual(tp, 18)

    def test_18_patched_fixtures_zero_false_positives(self) -> None:
        fp = 0
        for expected_rule, filename in EXPECTED_FIXTURES:
            fpath = PATCHED_DIR / filename
            with self.subTest(rule=expected_rule, fixture=filename):
                findings, scanned = scan_path(fpath)
                self.assertEqual(scanned, 1)
                if findings:
                    fp += len(findings)
                self.assertEqual(
                    findings,
                    [],
                    f"False positive(s) on patched {filename}: {[(f.rule_id, f.start_line, f.message) for f in findings]}",
                )
        self.assertEqual(fp, 0)

    def test_directory_scan_precision_and_recall(self) -> None:
        vuln_findings, vuln_count = scan_path(VULN_DIR)
        patched_findings, patched_count = scan_path(PATCHED_DIR)
        self.assertEqual(vuln_count, 18)
        self.assertEqual(patched_count, 18)
        self.assertEqual({f.rule_id for f in vuln_findings}, set(RULE_IDS))
        self.assertEqual(patched_findings, [])


if __name__ == "__main__":
    unittest.main()
