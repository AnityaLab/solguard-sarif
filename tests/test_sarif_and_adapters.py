"""Tests for SARIF 2.1.0 schema compliance, cargo-audit / cargo-clippy adapters, and multi-run merge."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from solguard_sarif.adapters import convert_cargo_audit_to_sarif, convert_cargo_clippy_to_sarif
from solguard_sarif.sarif import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    format_github_annotations,
    format_markdown_table,
    merge_sarif_reports,
    validate_sarif,
)
from solguard_sarif.scanner import scan_to_sarif

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "fixtures" / "samples"
VULN_DIR = ROOT / "fixtures" / "vulnerable"


class TestSarifAndAdapters(unittest.TestCase):
    def test_scan_sarif_schema_validity(self) -> None:
        report, findings, scanned = scan_to_sarif(VULN_DIR)
        self.assertEqual(scanned, 18)
        self.assertGreaterEqual(len(findings), 18)
        self.assertEqual(report["$schema"], SARIF_SCHEMA_URI)
        self.assertEqual(report["version"], SARIF_VERSION)
        self.assertEqual(validate_sarif(report), [])

        driver = report["runs"][0]["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 18)
        first_res = report["runs"][0]["results"][0]
        self.assertIn("ruleId", first_res)
        self.assertIn("level", first_res)
        self.assertIn("text", first_res["message"])
        phys = first_res["locations"][0]["physicalLocation"]
        self.assertIn("uri", phys["artifactLocation"])
        self.assertGreaterEqual(phys["region"]["startLine"], 1)
        self.assertIn("text", phys["region"]["snippet"])

    def test_cargo_audit_adapter(self) -> None:
        raw = json.loads((SAMPLES / "cargo_audit_sample.json").read_text(encoding="utf-8"))
        sarif = convert_cargo_audit_to_sarif(raw, lockfile_uri="Cargo.lock")
        self.assertEqual(validate_sarif(sarif), [])
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        by_id = {r["ruleId"]: r for r in results}
        self.assertEqual(by_id["RUSTSEC-2024-0344"]["level"], "error")
        self.assertEqual(by_id["RUSTSEC-2023-0071"]["level"], "warning")
        self.assertEqual(by_id["RUSTSEC-2021-0145"]["level"], "warning")

    def test_cargo_clippy_adapter(self) -> None:
        raw = (SAMPLES / "cargo_clippy_sample.jsonl").read_text(encoding="utf-8")
        sarif = convert_cargo_clippy_to_sarif(raw)
        self.assertEqual(validate_sarif(sarif), [])
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["ruleId"], "clippy::arithmetic_side_effects")
        self.assertEqual(results[0]["level"], "warning")
        self.assertEqual(results[1]["ruleId"], "clippy::unwrap_used")
        self.assertEqual(results[1]["level"], "error")

    def test_multi_run_merge(self) -> None:
        scan_rep, _findings, _scanned = scan_to_sarif(VULN_DIR / "sol001_missing_signer.rs")
        audit_rep = convert_cargo_audit_to_sarif(
            json.loads((SAMPLES / "cargo_audit_sample.json").read_text(encoding="utf-8"))
        )
        clippy_rep = convert_cargo_clippy_to_sarif(
            (SAMPLES / "cargo_clippy_sample.jsonl").read_text(encoding="utf-8")
        )
        merged = merge_sarif_reports([scan_rep, audit_rep, clippy_rep])
        self.assertEqual(validate_sarif(merged), [])
        self.assertEqual(len(merged["runs"]), 3)
        tools = [run["tool"]["driver"]["name"] for run in merged["runs"]]
        self.assertEqual(tools, ["SolGuard-SARIF", "cargo-audit", "cargo-clippy"])

    def test_markdown_and_gha_formatters(self) -> None:
        report, findings, _ = scan_to_sarif(VULN_DIR / "sol001_missing_signer.rs")
        md = format_markdown_table(findings)
        self.assertIn("SOL-001", md)
        self.assertIn("| Rule |", md)
        gha = format_github_annotations(report["runs"][0]["results"])
        self.assertIn("::error file=sol001_missing_signer.rs,line=", gha)


if __name__ == "__main__":
    unittest.main()
