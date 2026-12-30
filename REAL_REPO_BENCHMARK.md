# Real-World Public Solana Repository Benchmark (`v0.1.0`)

All benchmarks below were executed locally in read-only mode on shallow clones (`git clone --depth 1`) in `/tmp/solguard_bench_*` (deleted immediately after measurement), using zero external dependencies on Python 3.9 (`python3 -m solguard_sarif scan`).

## Summary Table

| Repository | Commit | Files Scanned | Wall Time | Total Findings | Errors | Warnings | SARIF 2.1.0 Valid |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d0` | 110 | 56.5 ms | 39 | 11 | 28 | Yes (0 errors) |
| `raydium-io/raydium-cp-swap` | `4de1349` | 59 | 298.7 ms | 60 | 52 | 8 | Yes (0 errors) |
| `solana-developers/program-examples` | `dbda107` | 851 | 1,304.0 ms | 187 | 150 | 37 | Yes (0 errors) |
| **Total (3 Public Repos)** | — | **1,020** | **1,659.2 ms** | **286** | **213** | **73** | **100% Valid** |

---

## 1. `coral-xyz/sealevel-attacks` (`24555d0`)

The canonical Solana/Anchor security benchmark suite separating `insecure/`, `secure/`, and `recommended/` Anchor implementations across classic Sealevel vulnerability classes.

- **Execution:** 110 files in **56.5 ms**
- **Findings by rule:** `SOL-001` (3), `SOL-002` (5), `SOL-003` (27), `SOL-004` (1), `SOL-008` (2), `SOL-012` (1)
- **Bucket Breakdown (excluding `SOL-003` Anchor 0.25+ `/// CHECK:` doc-comment lint):**
  - `insecure/`: **8 true positives** caught accurately across:
    - `0-signer-authorization/insecure` (`SOL-001`)
    - `1-account-data-matching/insecure` (`SOL-002`)
    - `2-owner-checks/insecure` (`SOL-002`)
    - `4-initialization/insecure` (`SOL-002`)
    - `5-arbitrary-cpi/insecure` (`SOL-001`)
    - `7-bump-seed-canonicalization/insecure` (`SOL-004`)
    - `9-closing-accounts/insecure` (`SOL-008`)
    - `10-sysvar-address-checking/insecure` (`SOL-012`)
  - `secure/`: **3 findings** (`1-account-data-matching/secure`, `4-initialization/secure`, `5-arbitrary-cpi/secure`). Each of these intentionally isolates a single manual check while leaving another unrelated check unhardened (for example, `1-account-data-matching/secure` still unpacks a raw `AccountInfo` without an explicit `.owner` check).
  - `recommended/`: **0 findings** (`0` false positives across every idiomatic Anchor `recommended/` program).
- **Precision Note on `SOL-003`:** All 27 `SOL-003` warnings are real omissions of `/// CHECK:` comments because `sealevel-attacks` targets pre-0.25 Anchor syntax. Under modern Anchor (`>=0.25`), the Anchor IDL compiler itself requires `/// CHECK:` on every `AccountInfo` / `UncheckedAccount`.

---

## 2. `raydium-io/raydium-cp-swap` (`4de1349`)

A production-audited Anchor + Token-2022 constant-product AMM program with complex multi-vault instructions, custom curve math, and shared Token-2022 extension helpers.

- **Execution:** 59 files in **298.7 ms**
- **Findings by rule:** `SOL-001` (4), `SOL-002` (3), `SOL-005` (30), `SOL-006` (1), `SOL-007` (8), `SOL-009` (2), `SOL-011` (4), `SOL-014` (4), `SOL-015` (4)
- **Honest False-Positive & Precision Analysis:**
  1. **Cross-file helper blindness (`SOL-014`, `SOL-015`):** Raydium CP-Swap validates Token-2022 mint extensions (`PermanentDelegate`, `MintCloseAuthority`, `TransferHook`) centrally inside `utils/token.rs` (`is_supported_mint()`), rather than inline inside each instruction file. Because v0.1.0 operates per-file without inter-procedural call-graph resolution, 4 instruction files that onboard mints trigger `SOL-014`/`SOL-015` as cross-file false positives.
  2. **Indirect state-constrained account distinctness (`SOL-005`):** Several `TokenAccount` pairs (e.g., `token_0_vault` vs. `recipient_token_0_account`) are disjoint through `pool_state` invariants or authority ownership rather than explicit `key() != key()` constraints, accounting for the majority of the 30 `SOL-005` alerts.
  3. **Custom big-int/curve math & client helpers (`SOL-002`, `SOL-007`):** `client/src/instructions/utils.rs` is off-chain client deserialization code rather than an on-chain instruction handler, and `curve/calculator.rs` contains checked-precondition U128 arithmetic blocks.
  4. **Baseline Gate Workflow:** Running `solguard-gate --baseline baseline.sarif` on a mature repository like `raydium-cp-swap` immediately suppresses these 60 pre-existing findings via stable fingerprints and enforces exit code `1` strictly on **newly introduced** regressions in pull requests.
  5. **Milestone 1 Roadmap Improvement:** Adding workspace-level call-graph resolution (detecting `is_supported_mint` / helper validators across modules) and Cargo manifest role classification (separating on-chain `cdylib`/`lib` program crates from off-chain `client/` crates) will eliminate these false-positive classes in `v1.0.0`.

---

## 3. `solana-developers/program-examples` (`dbda107`)

Official Solana developer examples spanning Anchor, native `solana_program`, Pinocchio, and Token-2022 extension templates.

- **Execution:** 851 files in **1,304.0 ms** (~652 files/sec on pure Python stdlib)
- **Findings by rule:** `SOL-001` (20), `SOL-002` (11), `SOL-003` (1), `SOL-004` (9), `SOL-005` (22), `SOL-006` (2), `SOL-007` (34), `SOL-008` (1), `SOL-009` (19), `SOL-010` (2), `SOL-011` (22), `SOL-014` (10), `SOL-015` (11), `SOL-016` (21), `SOL-017` (2)
- **Notable True Positives:**
  - **`SOL-017` (2 real committed Solana keypair JSON files):** Detected `basics/cross-program-invocation/anchor/keypairs/hand-keypair.json` and `lever-keypair.json` containing literal 64-byte Ed25519 keypair arrays committed to the repository.
  - **`SOL-011` (`init_if_needed` without re-initialization guard):** Accurately surfaced tutorial contracts such as `basics/favorites/anchor/programs/favorites/src/lib.rs` that use `init_if_needed` for simplicity without an `is_initialized` guard.
  - **`SOL-001`, `SOL-002`, `SOL-004` in minimal native/Pinocchio demos:** Accurately identified simplified educational handlers that omit signer checks, owner checks, or canonical bump verification.
- **Honest False-Positive Notes:**
  - Several Token-2022 tutorial programs intentionally demonstrate *creating* a mint with a `TransferHook` (`SOL-016`) or `PermanentDelegate` (`SOL-014`) rather than defending a DeFi vault against untrusted third-party mints.
  - Native `invoke` calls wrapped in custom helper builders can trigger `SOL-009` when the program ID constant lives in a separate helper module.

---

## Key Takeaway

On our controlled **36-fixture benchmark corpus**, `SolGuard-SARIF v0.1.0` achieves **100% recall (18/18 TP)** and **100% precision (0/18 FP)**. On **1,020 real-world files** across 3 public Solana repositories, it completes in **1.66 seconds total** with **0 SARIF 2.1.0 schema errors**, achieves **0 false positives on all `sealevel-attacks/recommended` programs**, catches real committed keypairs and Sealevel vulnerabilities, and clearly motivates the inter-procedural Rust/Anchor analysis enhancements scoped for Grant Milestones 1 and 2.
