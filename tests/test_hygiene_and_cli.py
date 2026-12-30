"""Static hygiene checks (zero external imports, zero network calls, zero privacy leaks) and CLI E2E tests."""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "solguard_sarif"
VIEWER_HTML = ROOT / "viewer" / "index.html"
SAMPLES = ROOT / "fixtures" / "samples"

ALLOWED_STDLIB = frozenset({
    "__future__", "argparse", "collections", "dataclasses", "decimal", "hashlib",
    "json", "os", "pathlib", "re", "sys", "typing",
})

NETWORK_MODULES = frozenset({
    "urllib", "http", "socket", "ssl", "ftplib", "smtplib", "requests", "httpx", "aiohttp",
})


class TestZeroDependencyAndPrivacyHygiene(unittest.TestCase):
    def test_zero_external_imports_and_zero_network_modules(self) -> None:
        py_files = sorted(PKG_DIR.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 7)
        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, NETWORK_MODULES, f"Network import '{top}' in {py_file.name}")
                        self.assertTrue(
                            top == "solguard_sarif" or top in ALLOWED_STDLIB,
                            f"Non-stdlib import '{top}' in {py_file.name}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, NETWORK_MODULES, f"Network import '{top}' in {py_file.name}")
                    self.assertTrue(
                        top == "solguard_sarif" or top in ALLOWED_STDLIB,
                        f"Non-stdlib import '{top}' in {py_file.name}",
                    )

    def test_offline_viewer_zero_cdn_zero_network_and_safe_dom(self) -> None:
        html = VIEWER_HTML.read_text(encoding="utf-8")
        self.assertIn("connect-src 'none'", html)
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("outerHTML", html)
        self.assertNotIn("document.write", html)
        self.assertNotIn("fetch(", html)
        self.assertNotIn("XMLHttpRequest", html)
        self.assertNotRegex(html, r"<(?:script|link)\b[^>]+(?:src|href)\s*=\s*['\"]https?://")

    def test_zero_privacy_leaks_across_deliverables(self) -> None:
        forbidden_patterns = [
            re.compile(r"/Users/"),
            re.compile(r"/home/[A-Za-z0-9_.-]+/"),
            re.compile(r"[\u4e00-\u9fff]"),
            re.compile(r"\b(?:\+86|1[3-9]\d{9})\b"),
        ]
        skip_parts = {".git", "__pycache__", ".pytest_cache"}
        for path in ROOT.rglob("*"):
            if not path.is_file() or any(part in skip_parts for part in path.parts):
                continue
            if path.name == "test_hygiene_and_cli.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in forbidden_patterns:
                self.assertIsNone(
                    pat.search(text),
                    f"Privacy hygiene violation ({pat.pattern}) found in {path.relative_to(ROOT)}",
                )


class TestCliEndToEnd(unittest.TestCase):
    def _run_cli(self, args: list[str], stdin_data: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "solguard_sarif", *args],
            cwd=str(ROOT),
            input=stdin_data,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_scan_and_gate_pipeline(self) -> None:
        scan_proc = self._run_cli(["scan", "fixtures/vulnerable", "--format", "sarif"])
        self.assertEqual(scan_proc.returncode, 0, scan_proc.stderr)
        sarif = json.loads(scan_proc.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 18)

        # Gate against no baseline should fail (new error findings)
        gate_proc = self._run_cli(["gate", "-", "--fail-on-new", "error", "--strict", "--format", "json"], stdin_data=scan_proc.stdout)
        self.assertEqual(gate_proc.returncode, 1)
        gate_json = json.loads(gate_proc.stdout)
        self.assertFalse(gate_json["passed"])

    def test_cli_convert_and_firewall(self) -> None:
        conv_proc = self._run_cli(["convert", "cargo-audit", str(SAMPLES / "cargo_audit_sample.json")])
        self.assertEqual(conv_proc.returncode, 0, conv_proc.stderr)
        self.assertEqual(json.loads(conv_proc.stdout)["version"], "2.1.0")

        ok_tx = self._run_cli([
            "firewall", "check-tx",
            "--policy", str(SAMPLES / "policy_usdc_agent.json"),
            "--tx", str(SAMPLES / "tx_compliant_usdc.json"),
        ])
        self.assertEqual(ok_tx.returncode, 0, ok_tx.stderr)
        self.assertEqual(json.loads(ok_tx.stdout)["decision"], "ALLOW")

        bad_tx = self._run_cli([
            "firewall", "check-tx",
            "--policy", str(SAMPLES / "policy_usdc_agent.json"),
            "--tx", str(SAMPLES / "tx_set_authority_attack.json"),
        ])
        self.assertEqual(bad_tx.returncode, 1)
        self.assertEqual(json.loads(bad_tx.stdout)["decision"], "DENY")

        redact_proc = self._run_cli(
            ["firewall", "redact", "--fail-on-secret"],
            stdin_data="RPC=https://mainnet.helius-rpc.com/?api-key=9a7c2b1e-4f8d-49c3-a2e1-7d5f9c0b8e41",
        )
        self.assertEqual(redact_proc.returncode, 1)
        self.assertIn("[REDACTED:SOLANA_RPC_API_KEY]", redact_proc.stdout)


if __name__ == "__main__":
    unittest.main()
