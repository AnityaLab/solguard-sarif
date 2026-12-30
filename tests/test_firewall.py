"""Tests for the offline AI-agent Solana secret egress redactor and SPL/USDC transaction policy gate."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from solguard_sarif.firewall import (
    SPL_TOKEN_PROGRAM_ID,
    evaluate_tx_policy,
    load_json_file,
    redact_secrets,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "fixtures" / "samples"


class TestAgentSecretRedactor(unittest.TestCase):
    def test_redacts_64_byte_keypair_array(self) -> None:
        keypair = "[" + ", ".join(str((i * 37 + 13) % 256) for i in range(64)) + "]"
        prompt = f"Here is my ~/.config/solana/id.json contents:\n{keypair}\nPlease deploy."
        res = redact_secrets(prompt)
        self.assertEqual(res.redacted_count, 1)
        self.assertEqual(res.findings[0].secret_type, "SOLANA_KEYPAIR_64B")
        self.assertIn("[REDACTED:SOLANA_KEYPAIR_64B]", res.redacted_text)
        self.assertNotIn(keypair, res.redacted_text)

    def test_redacts_base58_secret_mnemonic_and_rpc_keys(self) -> None:
        sample = "\n".join([
            "WALLET_SK=4wBqpZM9xaSheZzJSMawUHDgZ7miWfSsxmfVF5jJp7k9mN2xQ8vR5tY3uP6wA1sD4fG7hJ2kL9zX3cV6bN8mK4qW",
            "SEED_PHRASE='legal winner thank year wave sausage worth useful legal winner thank yellow'",
            "RPC=https://mainnet.helius-rpc.com/?api-key=9a7c2b1e-4f8d-49c3-a2e1-7d5f9c0b8e41",
            "QN=https://solana-mainnet.quiknode.pro/a1b2c3d4e5f60718293a4b5c6d7e8f90/",
            "ALCHEMY_API_KEY=alcht_9283746510abcdefXYZ98765",
        ])
        res = redact_secrets(sample)
        types = [f.secret_type for f in res.findings]
        self.assertIn("SOLANA_BASE58_SECRET", types)
        self.assertIn("BIP39_MNEMONIC", types)
        self.assertGreaterEqual(types.count("SOLANA_RPC_API_KEY"), 3)
        self.assertNotIn("4wBqpZM9xaSheZz", res.redacted_text)
        self.assertNotIn("sausage worth useful", res.redacted_text)
        self.assertNotIn("9a7c2b1e-4f8d", res.redacted_text)

    def test_does_not_false_positive_on_public_addresses_prose_or_placeholders(self) -> None:
        safe_text = "\n".join([
            "Public USDC Mint: EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            "Explorer link: https://solscan.io/tx/5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW",
            "HELIUS_API_KEY=YOUR_HELIUS_API_KEY",
            "Normal documentation sentence explaining how Anchor validates accounts before transferring tokens safely.",
            "Zero buffer: [" + ", ".join(["0"] * 64) + "]",
        ])
        res = redact_secrets(safe_text)
        self.assertEqual(res.redacted_count, 0)
        self.assertEqual(res.redacted_text, safe_text)


class TestSplUsdcTxPolicyGate(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_json_file(str(SAMPLES / "policy_usdc_agent.json"))

    def test_compliant_usdc_transfer_allowed(self) -> None:
        tx = load_json_file(str(SAMPLES / "tx_compliant_usdc.json"))
        decision = evaluate_tx_policy(tx, self.policy, daily_spent_usdc=20.0)
        self.assertEqual(decision.decision, "ALLOW")
        self.assertEqual(decision.exit_code, 0)
        self.assertEqual(decision.total_usdc, "12.500000")
        self.assertEqual(decision.projected_daily_usdc, "32.500000")
        self.assertEqual(decision.violations, [])

    def test_over_cap_usdc_transfer_denied(self) -> None:
        tx = load_json_file(str(SAMPLES / "tx_over_cap_usdc.json"))
        decision = evaluate_tx_policy(tx, self.policy, daily_spent_usdc=0.0)
        self.assertEqual(decision.decision, "DENY")
        self.assertEqual(decision.exit_code, 1)
        rule_ids = {v.rule_id for v in decision.violations}
        self.assertIn("FW-008", rule_ids)
        self.assertIn("FW-009", rule_ids)

    def test_daily_cap_exceeded_denied(self) -> None:
        tx = load_json_file(str(SAMPLES / "tx_compliant_usdc.json"))
        decision = evaluate_tx_policy(tx, self.policy, daily_spent_usdc=95.0)
        self.assertEqual(decision.decision, "DENY")
        self.assertEqual(decision.exit_code, 1)
        self.assertEqual([v.rule_id for v in decision.violations], ["FW-009"])

    def test_unknown_program_id_denied(self) -> None:
        tx = load_json_file(str(SAMPLES / "tx_unknown_program.json"))
        decision = evaluate_tx_policy(tx, self.policy)
        self.assertEqual(decision.decision, "DENY")
        self.assertEqual(decision.exit_code, 1)
        self.assertIn("FW-001", {v.rule_id for v in decision.violations})

    def test_set_authority_attack_denied(self) -> None:
        tx = load_json_file(str(SAMPLES / "tx_set_authority_attack.json"))
        decision = evaluate_tx_policy(tx, self.policy)
        self.assertEqual(decision.decision, "DENY")
        self.assertEqual(decision.exit_code, 1)
        self.assertIn("FW-003", {v.rule_id for v in decision.violations})

    def test_permanent_delegate_attack_denied(self) -> None:
        tx = load_json_file(str(SAMPLES / "tx_permanent_delegate_attack.json"))
        decision = evaluate_tx_policy(tx, self.policy)
        self.assertEqual(decision.decision, "DENY")
        self.assertEqual(decision.exit_code, 1)
        self.assertIn("FW-006", {v.rule_id for v in decision.violations})

    def test_approve_close_and_disallowed_mint_denied(self) -> None:
        tx = {
            "version": "0",
            "instructions": [
                {
                    "program_id": SPL_TOKEN_PROGRAM_ID,
                    "type": "Approve",
                    "mint": "UnknownMemeMint1111111111111111111111111111",
                },
                {
                    "program_id": SPL_TOKEN_PROGRAM_ID,
                    "type": "CloseAccount",
                },
            ],
        }
        decision = evaluate_tx_policy(tx, self.policy)
        self.assertEqual(decision.decision, "DENY")
        rule_ids = {v.rule_id for v in decision.violations}
        self.assertTrue({"FW-002", "FW-004", "FW-005"}.issubset(rule_ids))


if __name__ == "__main__":
    unittest.main()
