# SolGuard-SARIF (`v0.1.0`)

**Zero-dependency, deterministic SARIF 2.1.0 security scanner, baseline CI gate, and offline AI-agent transaction firewall for Solana Anchor/Rust programs, Token-2022 extensions, and SPL/USDC agent workflows.**

- **License:** Apache-2.0 (100% open-source public good; zero paywalls, zero telemetry, zero network calls)
- **Maintainer:** Zhiyang Guo / AnityaLab (`https://github.com/AnityaLab/solguard-sarif`)
- **Runtime Requirements:** Python 3.9+ standard library only (`dependencies = []`)

---

## Components

1. **`solguard-scan` (`python3 -m solguard_sarif scan`)**: 18 deterministic static security rules (`SOL-001`..`SOL-018`) covering Anchor account validation, PDA canonical bumps, duplicate mutable account aliasing, `remaining_accounts`, unsafe financial arithmetic, account closure revival, arbitrary CPI, missing `reload()`, `init_if_needed`, unverified sysvars, Token-2022 transfer-fee/PermanentDelegate/MintCloseAuthority/TransferHook hazards, and hardcoded Solana keypairs/mnemonics/RPC keys. Emits schema-valid **SARIF 2.1.0**, JSON, Markdown tables, and GitHub Actions annotations.
2. **`solguard-convert` (`python3 -m solguard_sarif convert`)**: Normalizes `cargo-audit` JSON and `cargo-clippy` JSONL into SARIF 2.1.0 and merges multiple SARIF runs into a single validated report.
3. **`solguard-gate` (`python3 -m solguard_sarif gate`)**: Deterministic baseline differ using stable fingerprints (`ruleId + normalized path + symbol/context`), failing CI **only** on new findings at or above `--fail-on-new` or exceeding `--max-warnings`.
4. **`solguard-agent-firewall` (`python3 -m solguard_sarif firewall`)**:
   - **Egress Secret Redactor (`redact`)**: Deterministically detects and redacts 64-byte Solana `id.json` keypair arrays, 87-88 char base58 private keys, 12/24-word BIP-39 mnemonics, and Helius/QuickNode/Alchemy RPC keys prior to LLM egress.
   - **Offline SPL/USDC Pre-Flight Transaction Policy Gate (`check-tx`)**: Validates Solana v0/legacy transaction instruction payloads against declarative JSON policies (`allowed_program_ids`, `allowed_mint_addresses`, `max_usdc_per_tx`, `max_usdc_daily`, `deny_set_authority`, `deny_approve`, `deny_permanent_delegate`, `deny_close_account`).
5. **Offline Single-File SARIF Viewer (`viewer/index.html`)**: Zero-CDN, zero-network HTML viewer with strict CSP (`connect-src 'none'`), severity/category filters (`Anchor`, `Token-2022`, `Secrets`), and one-click Markdown audit checklist export.

---

## 18 Deterministic Rules (`SOL-001` .. `SOL-018`)

| Rule ID | Category | Severity | Detection Target |
| :---: | :---: | :---: | --- |
| `SOL-001` | Anchor | `error` | Missing `Signer<'info>` / `is_signer` check on privileged authority account |
| `SOL-002` | Anchor | `error` | Missing `.owner` check on raw `AccountInfo` deserialization |
| `SOL-003` | Anchor | `warning` | `UncheckedAccount` / `AccountInfo` missing `/// CHECK:` safety rationale |
| `SOL-004` | Anchor | `error` | Missing canonical PDA `bump` constraint or unverified user-supplied bump |
| `SOL-005` | Anchor | `error` | Duplicate mutable account aliasing without `key() != key()` guard |
| `SOL-006` | Anchor | `error` | Unvalidated `remaining_accounts` iteration without owner/key check |
| `SOL-007` | Anchor | `warning` | Unchecked arithmetic (`+`, `-`, `*`, `/`) on token/lamport/amount variables |
| `SOL-008` | Anchor | `error` | Incomplete account closure (zeroing lamports without wiping data / reassigning owner) |
| `SOL-009` | Anchor | `error` | Arbitrary CPI / unvalidated program ID in `invoke` or `invoke_signed` |
| `SOL-010` | Anchor | `warning` | Missing account `.reload()?` after CPI mutation before reading fields |
| `SOL-011` | Anchor | `error` | `init_if_needed` without explicit re-initialization / discriminator guard |
| `SOL-012` | Anchor | `warning` | Unverified Sysvar `AccountInfo` instead of `Sysvar<'info, T>` or address check |
| `SOL-013` | Token-2022 | `error` | Token-2022 transfer-fee balance-delta trap (missing pre/post balance delta) |
| `SOL-014` | Token-2022 | `error` | Token-2022 `PermanentDelegate` extension accepted without rejection guard |
| `SOL-015` | Token-2022 | `error` | Token-2022 `MintCloseAuthority` / `close_authority` unguarded acceptance |
| `SOL-016` | Token-2022 | `error` | Token-2022 `TransferHook` arbitrary CPI / reentrancy risk without allowlist |
| `SOL-017` | Secrets | `error` | Hardcoded 64-byte Solana Ed25519 keypair array (`[u8; 64]` / `id.json`) |
| `SOL-018` | Secrets | `error` | Hardcoded base58 Solana secret key, BIP-39 mnemonic, or RPC API key literal |

---

## Verified Quickstart CLI Commands

```bash
# 1. Scan an Anchor/Solana codebase and emit SARIF 2.1.0
python3 -m solguard_sarif scan fixtures/vulnerable --format sarif -o scan.sarif

# 2. Gate a PR against a committed baseline (exit 0 when only baseline issues exist)
python3 -m solguard_sarif gate scan.sarif --baseline scan.sarif --fail-on-new error --strict --format markdown

# 3. Normalize cargo-audit / cargo-clippy outputs into SARIF 2.1.0 and merge runs
python3 -m solguard_sarif convert cargo-audit fixtures/samples/cargo_audit_sample.json -o audit.sarif
python3 -m solguard_sarif convert cargo-clippy fixtures/samples/cargo_clippy_sample.jsonl -o clippy.sarif
python3 -m solguard_sarif convert merge scan.sarif audit.sarif clippy.sarif -o merged.sarif

# 4. Redact Solana keypairs, mnemonics, and RPC keys before LLM egress
python3 -m solguard_sarif firewall redact --input fixtures/vulnerable/sol018_hardcoded_secret_key.env --fail-on-secret

# 5. Enforce offline SPL/USDC pre-flight transaction policy
python3 -m solguard_sarif firewall check-tx \
  --policy fixtures/samples/policy_usdc_agent.json \
  --tx fixtures/samples/tx_compliant_usdc.json \
  --daily-spent 20.0

# 6. Run the full zero-dependency unit and 36-fixture benchmark suite
python3 -m unittest discover -s tests -v
```

---

## Verified Benchmark Results (`v0.1.0`)

### 36-Fixture Seeded Anchor/Token-2022/Secrets Corpus
- **True Positives:** `18 / 18` (**100.0% recall**, 100% single-rule isolation)
- **False Positives:** `0 / 18` (**100.0% precision** on patched counterparts)
- **Automated Test Suite:** `28 / 28` tests passing in `~0.63s` (including SARIF 2.1.0 schema, adapters, baseline gate, firewall ALLOW/DENY matrix, zero-dependency AST audit, and privacy hygiene checks)

### Real Public Open-Source Solana Repositories (Read-Only Local Benchmarks)
See [REAL_REPO_BENCHMARK.md](REAL_REPO_BENCHMARK.md) for full rule breakdowns and honest false-positive analysis:

| Repository | Commit | Files Scanned | Time | Findings | Notes |
| --- | :---: | ---: | ---: | ---: | --- |
| `coral-xyz/sealevel-attacks` | `24555d0` | 110 | 56.5 ms | 39 | 8/8 non-comment alerts in `insecure/`; **0 false positives** across all `recommended/` Anchor programs |
| `raydium-io/raydium-cp-swap` | `4de1349` | 59 | 298.7 ms | 60 | Production Token-2022 AMM; baseline gate suppresses existing cross-file findings cleanly |
| `solana-developers/program-examples` | `dbda107` | 851 | 1,304.0 ms | 187 | Caught 2 real committed Solana keypair JSON files (`SOL-017`) plus tutorial simplifications |
