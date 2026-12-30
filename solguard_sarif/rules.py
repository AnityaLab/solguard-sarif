"""Deterministic catalog of 18 Solana / Anchor / Token-2022 / Secret security rules (SOL-001..SOL-018)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple


@dataclass(frozen=True)
class SecurityRule:
    rule_id: str
    name: str
    category: str  # "Anchor" | "Token-2022" | "Secrets"
    level: str  # "error" | "warning" | "note"
    short_description: str
    full_description: str
    remediation: str
    cwe: str
    tags: Tuple[str, ...]

    def to_sarif_descriptor(self) -> Dict[str, object]:
        return {
            "id": self.rule_id,
            "name": self.name,
            "shortDescription": {"text": self.short_description},
            "fullDescription": {"text": self.full_description},
            "help": {
                "text": self.remediation,
                "markdown": f"**Remediation ({self.rule_id})**: {self.remediation}",
            },
            "defaultConfiguration": {"level": self.level},
            "properties": {
                "category": self.category,
                "cwe": self.cwe,
                "tags": list(self.tags),
                "precision": "high",
            },
        }


RULES: Tuple[SecurityRule, ...] = (
    SecurityRule(
        rule_id="SOL-001",
        name="MissingSignerCheck",
        category="Anchor",
        level="error",
        short_description="Missing Signer check on privileged authority account",
        full_description=(
            "A privileged authority account (e.g., authority, admin, owner, payer) is declared as "
            "AccountInfo or UncheckedAccount without an Anchor Signer<'info> type, #[account(signer)] "
            "constraint, or explicit is_signer runtime verification."
        ),
        remediation=(
            "Use Anchor's Signer<'info> type (or #[account(signer)]) for privileged accounts, or "
            "enforce `require!(authority.is_signer, ErrorCode::MissingSigner)` before privileged actions."
        ),
        cwe="CWE-862",
        tags=("solana", "anchor", "access-control", "signer"),
    ),
    SecurityRule(
        rule_id="SOL-002",
        name="MissingOwnerCheck",
        category="Anchor",
        level="error",
        short_description="Missing owner check on raw AccountInfo deserialization",
        full_description=(
            "Raw AccountInfo data is deserialized (via try_from_slice, try_deserialize, unpack, or "
            "bytemuck) without verifying that account.owner matches the expected program ID, allowing "
            "attackers to substitute forged accounts owned by an arbitrary program."
        ),
        remediation=(
            "Use Anchor's typed Account<'info, T> wrapper (which verifies owner and discriminator), "
            "or explicitly assert `require_keys_eq!(*account.owner, crate::ID)` prior to deserialization."
        ),
        cwe="CWE-285",
        tags=("solana", "anchor", "account-validation", "owner-check"),
    ),
    SecurityRule(
        rule_id="SOL-003",
        name="UncheckedAccountWithoutCheckComment",
        category="Anchor",
        level="warning",
        short_description="UncheckedAccount / AccountInfo without /// CHECK: safety comment",
        full_description=(
            "An Anchor #[derive(Accounts)] struct includes an UncheckedAccount<'info> or "
            "AccountInfo<'info> field without an explicit `/// CHECK:` safety rationale documenting "
            "why skipping Anchor's automatic type and owner checks is safe."
        ),
        remediation=(
            "Replace with a strongly typed Anchor account (Account<'info, T>, Signer<'info>, "
            "SystemAccount<'info>, Program<'info, T>) or add a clear `/// CHECK: <reason>` doc comment."
        ),
        cwe="CWE-754",
        tags=("solana", "anchor", "account-validation", "auditability"),
    ),
    SecurityRule(
        rule_id="SOL-004",
        name="MissingCanonicalPdaBump",
        category="Anchor",
        level="error",
        short_description="Missing canonical PDA bump constraint or unverified user-supplied bump",
        full_description=(
            "A PDA is derived using Anchor `seeds = [...]` without a canonical `bump` constraint, "
            "uses an unverified user-supplied instruction bump directly, or invokes "
            "`Pubkey::create_program_address` without canonical `find_program_address` derivation."
        ),
        remediation=(
            "Add `bump` (or `bump = state.bump` referencing a stored canonical bump) to the Anchor "
            "`#[account(seeds = [...], bump)]` constraint, or derive canonical bumps via `Pubkey::find_program_address`."
        ),
        cwe="CWE-345",
        tags=("solana", "anchor", "pda", "canonical-bump"),
    ),
    SecurityRule(
        rule_id="SOL-005",
        name="DuplicateMutableAccountAliasing",
        category="Anchor",
        level="error",
        short_description="Duplicate mutable account aliasing without distinct key constraint",
        full_description=(
            "Two or more mutable accounts of the same concrete Anchor account type appear in the same "
            "#[derive(Accounts)] struct without a `key() != key()` inequality constraint or disjoint "
            "PDA seeds, allowing an attacker to pass the same account twice and corrupt state."
        ),
        remediation=(
            "Add `#[account(mut, constraint = account_a.key() != account_b.key())]` or enforce "
            "`require_keys_neq!(ctx.accounts.account_a.key(), ctx.accounts.account_b.key())` in the handler."
        ),
        cwe="CWE-362",
        tags=("solana", "anchor", "aliasing", "duplicate-accounts"),
    ),
    SecurityRule(
        rule_id="SOL-006",
        name="UnvalidatedRemainingAccounts",
        category="Anchor",
        level="error",
        short_description="Unvalidated remaining_accounts iteration without owner or key check",
        full_description=(
            "The instruction iterates over `ctx.remaining_accounts` without validating each account's "
            "owner program ID or expected public key before reading, mutating, or passing it to CPI."
        ),
        remediation=(
            "Validate every account in `remaining_accounts` by checking `acc.owner == &expected_program` "
            "and/or verifying its expected PDA/key before deserialization or state mutation."
        ),
        cwe="CWE-20",
        tags=("solana", "anchor", "remaining-accounts", "account-validation"),
    ),
    SecurityRule(
        rule_id="SOL-007",
        name="UncheckedFinancialArithmetic",
        category="Anchor",
        level="warning",
        short_description="Unchecked arithmetic (+, -, *, /) on token, lamport, or amount variables",
        full_description=(
            "Raw arithmetic operators (+, -, *, /, +=, -=, *=, /=) are applied to financial, lamport, "
            "token, or accounting variables without `checked_*` or `saturating_*` safe math, risking "
            "silent wraparound in release builds or unexpected panics."
        ),
        remediation=(
            "Replace raw operators with `.checked_add()`, `.checked_sub()`, `.checked_mul()`, "
            "`.checked_div()` (returning a program error via `.ok_or(ErrorCode::MathOverflow)?`) or `.saturating_*()`."
        ),
        cwe="CWE-190",
        tags=("solana", "rust", "arithmetic", "overflow"),
    ),
    SecurityRule(
        rule_id="SOL-008",
        name="IncompleteAccountClosure",
        category="Anchor",
        level="error",
        short_description="Incomplete account closure vulnerable to same-transaction revival",
        full_description=(
            "An account is closed manually by zeroing its lamports without also wiping its data buffer, "
            "writing CLOSED_ACCOUNT_DISCRIMINATOR, or reassigning ownership to the System Program, "
            "allowing an attacker to refund lamports in the same transaction and revive stale state."
        ),
        remediation=(
            "Use Anchor's `#[account(mut, close = destination)]` constraint, or zero account data, "
            "write `CLOSED_ACCOUNT_DISCRIMINATOR`, and call `account.assign(&system_program::ID)`."
        ),
        cwe="CWE-672",
        tags=("solana", "anchor", "account-closure", "revival"),
    ),
    SecurityRule(
        rule_id="SOL-009",
        name="ArbitraryCpiProgram",
        category="Anchor",
        level="error",
        short_description="Arbitrary CPI or unvalidated target program ID in invoke / invoke_signed",
        full_description=(
            "A cross-program invocation (`invoke` or `invoke_signed`) targets a program ID derived from "
            "an unvalidated AccountInfo or instruction without verifying the program's public key against "
            "a known constant or Anchor Program<'info, T> wrapper."
        ),
        remediation=(
            "Use Anchor's `Program<'info, T>` or `Interface<'info, T>` with `CpiContext`, or assert "
            "`require_keys_eq!(*program_info.key, expected_program::ID)` before calling `invoke`/`invoke_signed`."
        ),
        cwe="CWE-470",
        tags=("solana", "cpi", "arbitrary-cpi", "program-validation"),
    ),
    SecurityRule(
        rule_id="SOL-010",
        name="MissingReloadAfterCpi",
        category="Anchor",
        level="warning",
        short_description="Missing account.reload() after CPI mutation before reading account fields",
        full_description=(
            "An Anchor Account/InterfaceAccount is mutated during a CPI call and one of its deserialized "
            "fields (e.g., `.amount`, `.supply`, `.balance`) is read afterwards without calling `.reload()?`, "
            "resulting in stale in-memory values."
        ),
        remediation=(
            "Call `ctx.accounts.<account>.reload()?;` immediately after the CPI call and before reading "
            "any post-CPI account state fields."
        ),
        cwe="CWE-662",
        tags=("solana", "anchor", "cpi", "stale-state"),
    ),
    SecurityRule(
        rule_id="SOL-011",
        name="UnsafeInitIfNeeded",
        category="Anchor",
        level="error",
        short_description="Missing re-initialization / discriminator guard with init_if_needed",
        full_description=(
            "Anchor's `#[account(init_if_needed, ...)]` allows an instruction to execute on an already "
            "initialized account; without an explicit `is_initialized` or discriminator guard, an attacker "
            "can overwrite authority or reset protocol state."
        ),
        remediation=(
            "Prefer `#[account(init, ...)]` where possible, or gate state initialization behind an "
            "explicit `require!(!account.is_initialized, ErrorCode::AlreadyInitialized)` check."
        ),
        cwe="CWE-665",
        tags=("solana", "anchor", "reinitialization", "init-if-needed"),
    ),
    SecurityRule(
        rule_id="SOL-012",
        name="UnverifiedSysvarAccount",
        category="Anchor",
        level="warning",
        short_description="Unverified Sysvar AccountInfo instead of typed Sysvar<'info, T>",
        full_description=(
            "A Solana sysvar (Clock, Rent, Instructions, SlotHashes, StakeHistory, EpochSchedule) is "
            "accepted via raw AccountInfo / UncheckedAccount without typed `Sysvar<'info, T>` or explicit "
            "sysvar ID verification (`address = sysvar::...::ID` / `check_id`), enabling sysvar spoofing."
        ),
        remediation=(
            "Declare sysvars using Anchor's `Sysvar<'info, Clock>` / `Sysvar<'info, Rent>` or constrain "
            "them with `#[account(address = anchor_lang::solana_program::sysvar::instructions::ID)]`."
        ),
        cwe="CWE-290",
        tags=("solana", "anchor", "sysvar", "spoofing"),
    ),
    SecurityRule(
        rule_id="SOL-013",
        name="Token2022TransferFeeDeltaTrap",
        category="Token-2022",
        level="error",
        short_description="Token-2022 transfer-fee balance-delta trap (missing pre/post balance check)",
        full_description=(
            "A Token-2022 `transfer_checked` or `transfer` credits deposits using the nominal requested "
            "amount without measuring the actual pre-transfer vs. post-transfer vault balance delta (or "
            "accounting for TransferFeeConfig), causing insolvency on fee-bearing Token-2022 mints."
        ),
        remediation=(
            "Record `pre_balance = vault.amount`, invoke `transfer_checked`, call `vault.reload()?`, "
            "and credit `received = vault.amount.checked_sub(pre_balance)?` (or inspect `TransferFeeConfig`)."
        ),
        cwe="CWE-682",
        tags=("solana", "token-2022", "transfer-fee", "accounting"),
    ),
    SecurityRule(
        rule_id="SOL-014",
        name="Token2022PermanentDelegateHazard",
        category="Token-2022",
        level="error",
        short_description="Token-2022 PermanentDelegate extension accepted without rejection guard",
        full_description=(
            "A protocol initializes or registers a Token-2022 mint without inspecting and rejecting the "
            "`PermanentDelegate` extension, allowing the mint's permanent delegate to unilaterally drain "
            "tokens from program-controlled vaults."
        ),
        remediation=(
            "Inspect mint extensions with `StateWithExtensions::<Mint>::unpack` and reject any mint "
            "containing `ExtensionType::PermanentDelegate` (or `get_extension::<PermanentDelegate>().is_ok()`)."
        ),
        cwe="CWE-269",
        tags=("solana", "token-2022", "permanent-delegate", "extension"),
    ),
    SecurityRule(
        rule_id="SOL-015",
        name="Token2022CloseAuthorityHazard",
        category="Token-2022",
        level="error",
        short_description="Token-2022 MintCloseAuthority / CloseAuthority accepted without guard",
        full_description=(
            "A protocol onboards a Token-2022 mint without checking for `MintCloseAuthority` (or accepts "
            "token accounts with an external `close_authority`), enabling an external authority to close "
            "the mint/account and disrupt accounting or re-create a mint with altered extensions."
        ),
        remediation=(
            "Inspect mint extensions and reject `ExtensionType::MintCloseAuthority` (or verify that "
            "`close_authority` is `None` / owned by a trusted protocol PDA)."
        ),
        cwe="CWE-284",
        tags=("solana", "token-2022", "close-authority", "extension"),
    ),
    SecurityRule(
        rule_id="SOL-016",
        name="Token2022TransferHookCpiRisk",
        category="Token-2022",
        level="error",
        short_description="Token-2022 TransferHook arbitrary CPI / reentrancy risk without verification",
        full_description=(
            "Code invokes or supports a Token-2022 `TransferHook` without verifying the hook program ID "
            "against an explicit allowlist (or rejecting unknown hooks) and without a reentrancy guard, "
            "exposing the protocol to arbitrary CPI execution during token transfers."
        ),
        remediation=(
            "Inspect `ExtensionType::TransferHook`, reject untrusted hook program IDs via an explicit "
            "allowlist (`require_keys_eq!`), and enforce checks-effects-interactions or a reentrancy lock."
        ),
        cwe="CWE-841",
        tags=("solana", "token-2022", "transfer-hook", "reentrancy"),
    ),
    SecurityRule(
        rule_id="SOL-017",
        name="HardcodedSolanaKeypairArray",
        category="Secrets",
        level="error",
        short_description="Hardcoded Solana 64-byte Ed25519 keypair array in source or config",
        full_description=(
            "A literal 64-byte integer array matching the Solana CLI `id.json` / Rust `[u8; 64]` keypair "
            "format is embedded in source or configuration files, risking immediate wallet compromise."
        ),
        remediation=(
            "Remove the hardcoded keypair array, rotate the compromised Solana keypair immediately, "
            "and load signing keys at runtime from a restricted path or local secret manager."
        ),
        cwe="CWE-798",
        tags=("solana", "secrets", "keypair", "credentials"),
    ),
    SecurityRule(
        rule_id="SOL-018",
        name="HardcodedSolanaSecretOrRpcKey",
        category="Secrets",
        level="error",
        short_description="Hardcoded base58 Solana secret key, BIP-39 mnemonic, or RPC API key literal",
        full_description=(
            "A hardcoded 87-88 character base58 Solana private key, 12/24-word BIP-39 seed phrase, or "
            "RPC provider API key (Helius, QuickNode, Alchemy, etc.) was detected in source or config."
        ),
        remediation=(
            "Revoke and rotate the exposed key or wallet immediately, move secrets into untracked local "
            "environment variables or secret managers, and commit only placeholder templates (`.env.example`)."
        ),
        cwe="CWE-798",
        tags=("solana", "secrets", "mnemonic", "rpc-key", "credentials"),
    ),
)

RULES_BY_ID: Dict[str, SecurityRule] = {rule.rule_id: rule for rule in RULES}
RULE_IDS: List[str] = [rule.rule_id for rule in RULES]
