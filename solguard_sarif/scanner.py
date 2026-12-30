"""Deterministic zero-dependency Solana / Anchor / Token-2022 / Secrets static analyzer."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from solguard_sarif.firewall import detect_secrets
from solguard_sarif.rules import RULES, RULES_BY_ID
from solguard_sarif.sarif import Finding, build_sarif_report, normalize_uri

SKIP_DIRS = frozenset({
    ".git", "target", "node_modules", ".anchor", "dist", "build", "__pycache__", ".venv", "venv", ".pytest_cache",
})
SKIP_FILES = frozenset({
    "Cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
})
RUST_EXTENSIONS = frozenset({".rs"})
SECRET_SCAN_EXTENSIONS = frozenset({
    ".rs", ".json", ".ts", ".js", ".tsx", ".jsx", ".py", ".toml", ".env", ".yaml", ".yml", ".sh", ".cfg", ".ini",
})

PRIVILEGED_FIELD_RE = re.compile(
    r"^(?:authority|admin|owner|payer|updater|governor|multisig|signer|operator|manager|creator|"
    r"fee_payer|withdraw_authority|mint_authority|freeze_authority|upgrade_authority|close_authority|"
    r"protocol_authority|vault_authority|pool_authority|treasury_authority|config_authority|"
    r"global_authority|program_authority|super_admin|guardian|treasurer|minter|burner)$",
    re.IGNORECASE,
)

SYSVAR_NAME_RE = re.compile(
    r"(?:^|_)(?:clock|rent|instructions|slot_hashes|stake_history|epoch_schedule|recent_blockhashes|sysvar)(?:$|_)",
    re.IGNORECASE,
)

FINANCIAL_IDENT_RE = re.compile(
    r"\b[a-zA-Z_]*(?:amount|lamport|balance|supply|fee|reward|stake|liquidity|reserve|share|"
    r"debt|collateral|deposit|withdraw|payout|principal|interest|minted|burned|total_|vault_|"
    r"price|rate|bps|escrow|credit|debit)[a-zA-Z0-9_]*\b",
    re.IGNORECASE,
)

TOKEN2022_MARKER_RE = re.compile(
    r"\b(?:token_2022|spl_token_2022|token_interface|TokenInterface|Token2022)\b"
)

MINT_ONBOARD_CONTEXT_RE = re.compile(
    r"(?:#\[account\([^\]]*\binit\b|\b(?:init_vault|initialize_vault|create_vault|init_pool|"
    r"initialize_pool|create_pool|register_mint|onboard_mint|validate_mint|add_mint|initialize_market|"
    r"init_market|initialize_config|StateWithExtensions::<(?:Mint|spl_token_2022::state::Mint)>)\b)"
)

KNOWN_PROGRAM_CONST_RE = re.compile(
    r"\b(?:spl_token::(?:ID|id\(\))|spl_token_2022::(?:ID|id\(\))|system_program::(?:ID|id\(\))|"
    r"associated_token::(?:ID|id\(\))|spl_associated_token_account::(?:ID|id\(\))|"
    r"anchor_spl::token::ID|anchor_spl::token_2022::ID|crate::ID|crate::id\(\)|"
    r"solana_program::system_program::(?:ID|id\(\))|solana_system_interface::instruction::|"
    r"TOKEN_PROGRAM_ID|SYSTEM_PROGRAM_ID)\b"
)


@dataclass
class AccountField:
    struct_name: str
    name: str
    raw_type: str
    wrapper: str
    inner_type: str
    attrs: str
    attr_line: int
    field_line: int
    doc_comments: str
    is_mut: bool
    is_init: bool
    is_init_if_needed: bool
    has_signer_attr: bool
    has_seeds: bool
    has_bump: bool
    bump_expr: Optional[str]


@dataclass
class AccountsStruct:
    name: str
    start_line: int
    end_line: int
    instruction_args: Dict[str, str]
    fields: List[AccountField]


@dataclass
class RustFunction:
    name: str
    start_line: int
    end_line: int
    header: str
    body: str
    lines: List[Tuple[int, str]]


def _strip_line_comment(line: str) -> str:
    in_str = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str:
            escaped = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if not in_str and ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
            return line[:idx]
    return line


def _strip_comments_preserve_lines(source: str) -> List[str]:
    """Remove block and line comments while keeping 1-to-1 line count."""
    out_chars: List[str] = []
    i = 0
    n = len(source)
    in_str = False
    escaped = False
    block_depth = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                out_chars.extend((" ", " "))
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out_chars.extend((" ", " "))
                i += 2
            elif ch == "\n":
                out_chars.append("\n")
                i += 1
            else:
                out_chars.append(" ")
                i += 1
            continue
        if in_str:
            out_chars.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out_chars.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            out_chars.extend((" ", " "))
            i += 2
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out_chars.append(" ")
                i += 1
            continue
        out_chars.append(ch)
        i += 1
    return "".join(out_chars).splitlines()


def _find_cfg_test_lines(lines: List[str]) -> Set[int]:
    """Return 1-based line numbers inside `#[cfg(test)]` modules/functions."""
    test_lines: Set[int] = set()
    i = 0
    n = len(lines)
    while i < n:
        if re.search(r"#\[cfg\(test\)\]", lines[i]):
            brace_depth = 0
            started = False
            j = i
            while j < n:
                test_lines.add(j + 1)
                code = _strip_line_comment(lines[j])
                opens = code.count("{")
                closes = code.count("}")
                if opens > 0:
                    started = True
                brace_depth += opens - closes
                if started and brace_depth <= 0:
                    break
                if not started and ";" in code and j > i:
                    break
                j += 1
            i = j + 1
        else:
            i += 1
    return test_lines


def _unwrap_anchor_type(raw_type: str) -> Tuple[str, str]:
    """Extract (wrapper, inner_type) from types like Box<Account<'info, Vault>>."""
    cleaned = re.sub(r"\s+", " ", raw_type.strip().rstrip(","))
    while True:
        m = re.match(r"^(?:Box|Option)<(.+)>$", cleaned)
        if not m:
            break
        cleaned = m.group(1).strip()

    # Match Wrapper<'info, Inner> or Wrapper<'_, Inner> or Wrapper<Inner>
    m = re.match(r"^([A-Za-z0-9_:]+)\s*<(.+)>$", cleaned)
    if not m:
        wrapper = cleaned.split("::")[-1]
        return wrapper, ""
    wrapper = m.group(1).split("::")[-1]
    generic_body = m.group(2).strip()
    # Strip leading lifetime like `'info,`
    generic_body = re.sub(r"^'[a-zA-Z_]+\s*,\s*", "", generic_body).strip()
    if generic_body.startswith("'"):
        return wrapper, ""
    # Strip Box<...> inside InterfaceAccount<'info, Box<Mint>>
    inner_m = re.match(r"^Box<(.+)>$", generic_body)
    if inner_m:
        generic_body = inner_m.group(1).strip()
    inner_type = generic_body.split("::")[-1].strip()
    return wrapper, inner_type


def parse_accounts_structs(raw_lines: List[str], skip_lines: Set[int]) -> List[AccountsStruct]:
    structs: List[AccountsStruct] = []
    n = len(raw_lines)
    i = 0
    while i < n:
        if (i + 1) in skip_lines:
            i += 1
            continue
        if not re.search(r"#\[derive\([^\]]*\bAccounts\b", raw_lines[i]):
            i += 1
            continue

        instruction_args: Dict[str, str] = {}
        j = i + 1
        struct_line = -1
        struct_name = ""
        # Scan header attributes (including #[instruction(...)]) until `struct Name`
        while j < n and j < i + 25:
            line = raw_lines[j]
            if "#[instruction(" in line:
                # Collect balanced parentheses for #[instruction(...)]
                buf = line
                k = j
                while buf.count("(") > buf.count(")") and k + 1 < n:
                    k += 1
                    buf += " " + raw_lines[k]
                im = re.search(r"#\[instruction\((.*)\)\]", buf, re.DOTALL)
                if im:
                    for part in im.group(1).split(","):
                        if ":" in part:
                            aname, atype = part.split(":", 1)
                            instruction_args[aname.strip()] = atype.strip()
                j = k + 1
                continue
            sm = re.search(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)", line)
            if sm:
                struct_line = j + 1
                struct_name = sm.group(1)
                break
            j += 1

        if not struct_name:
            i += 1
            continue

        # Find opening '{' and matching '}'
        body_start = j
        while body_start < n and "{" not in raw_lines[body_start]:
            body_start += 1
        if body_start >= n:
            i += 1
            continue

        depth = 0
        body_end = body_start
        for k in range(body_start, n):
            code = _strip_line_comment(raw_lines[k])
            depth += code.count("{") - code.count("}")
            if depth <= 0 and k >= body_start:
                body_end = k
                break

        # Parse fields inside raw_lines[body_start + 1 : body_end]
        fields: List[AccountField] = []
        doc_buf: List[str] = []
        attr_buf: List[str] = []
        attr_first_line: Optional[int] = None
        in_attr_parens = 0
        k = body_start + 1
        while k < body_end:
            line = raw_lines[k]
            stripped = line.strip()
            if not stripped:
                k += 1
                continue

            if in_attr_parens > 0:
                attr_buf.append(stripped)
                in_attr_parens += stripped.count("(") - stripped.count(")")
                k += 1
                continue

            if stripped.startswith("///") or stripped.startswith("//"):
                doc_buf.append(stripped)
                k += 1
                continue

            if stripped.startswith("#["):
                if attr_first_line is None:
                    attr_first_line = k + 1
                attr_buf.append(stripped)
                in_attr_parens = stripped.count("(") - stripped.count(")")
                k += 1
                continue

            # Field declaration: `pub name: Type,` (possibly spanning multiple lines until `,` or `}`)
            fm = re.match(r"^(?:pub(?:\([^)]*\))?\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.*)$", stripped)
            if fm:
                fname = fm.group(1)
                ftype_parts = [fm.group(2)]
                field_line = k + 1
                while not ftype_parts[-1].rstrip().endswith(",") and k + 1 < body_end:
                    # Stop if angle brackets are balanced and next line looks like new attr/field
                    joined = " ".join(ftype_parts)
                    if joined.count("<") <= joined.count(">"):
                        break
                    k += 1
                    ftype_parts.append(raw_lines[k].strip())
                raw_type = _strip_line_comment(" ".join(ftype_parts)).strip().rstrip(",")
                wrapper, inner_type = _unwrap_anchor_type(raw_type)
                attrs_text = " ".join(attr_buf)
                doc_text = "\n".join(doc_buf)

                is_mut = bool(re.search(r"\bmut\b", attrs_text))
                is_init_if_needed = bool(re.search(r"\binit_if_needed\b", attrs_text))
                is_init = bool(re.search(r"\binit\b", attrs_text)) and not is_init_if_needed
                has_signer_attr = bool(re.search(r"\bsigner\b", attrs_text))
                has_seeds = bool(re.search(r"\bseeds\s*=", attrs_text))
                has_bump = bool(re.search(r"\bbump\b", attrs_text))
                bump_m = re.search(r"\bbump\s*=\s*([A-Za-z0-9_.\(\)]+)", attrs_text)
                bump_expr = bump_m.group(1).strip() if bump_m else None

                fields.append(
                    AccountField(
                        struct_name=struct_name,
                        name=fname,
                        raw_type=raw_type,
                        wrapper=wrapper,
                        inner_type=inner_type,
                        attrs=attrs_text,
                        attr_line=attr_first_line or field_line,
                        field_line=field_line,
                        doc_comments=doc_text,
                        is_mut=is_mut,
                        is_init=is_init,
                        is_init_if_needed=is_init_if_needed,
                        has_signer_attr=has_signer_attr,
                        has_seeds=has_seeds,
                        has_bump=has_bump,
                        bump_expr=bump_expr,
                    )
                )
                doc_buf = []
                attr_buf = []
                attr_first_line = None
            else:
                doc_buf = []
                attr_buf = []
                attr_first_line = None
            k += 1

        structs.append(
            AccountsStruct(
                name=struct_name,
                start_line=struct_line,
                end_line=body_end + 1,
                instruction_args=instruction_args,
                fields=fields,
            )
        )
        i = body_end + 1
    return structs


def parse_rust_functions(raw_lines: List[str], code_lines: List[str], skip_lines: Set[int]) -> List[RustFunction]:
    functions: List[RustFunction] = []
    n = len(raw_lines)
    i = 0
    fn_re = re.compile(r"\bfn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\(")
    while i < n:
        if (i + 1) in skip_lines:
            i += 1
            continue
        m = fn_re.search(code_lines[i])
        if not m:
            i += 1
            continue
        fn_name = m.group(1)
        start_idx = i
        # Find opening '{' of function body (skip trait declarations ending in ';')
        j = i
        header_parts: List[str] = []
        found_brace = False
        while j < n and j < i + 20:
            cl = code_lines[j]
            header_parts.append(cl)
            if "{" in cl:
                found_brace = True
                break
            if ";" in cl and "{" not in cl:
                break
            j += 1
        if not found_brace:
            i = j + 1
            continue

        depth = 0
        end_idx = j
        for k in range(j, n):
            cl = code_lines[k]
            depth += cl.count("{") - cl.count("}")
            if depth <= 0 and k >= j:
                end_idx = k
                break

        fn_lines = [(idx + 1, raw_lines[idx]) for idx in range(start_idx, end_idx + 1)]
        body_code = "\n".join(code_lines[start_idx : end_idx + 1])
        functions.append(
            RustFunction(
                name=fn_name,
                start_line=start_idx + 1,
                end_line=end_idx + 1,
                header=" ".join(header_parts),
                body=body_code,
                lines=fn_lines,
            )
        )
        # Continue inside module/impl blocks without skipping nested functions, advance by 1
        i = start_idx + 1
    return functions


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    snippet: str = "",
    symbol: str = "",
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        level=rule.level,
        message=message,
        file_path=file_path,
        start_line=max(1, line),
        snippet=snippet.strip(),
        symbol=symbol,
        category=rule.category,
        remediation=rule.remediation,
    )


def _extract_seed_literals(attrs: str) -> Optional[Tuple[str, ...]]:
    m = re.search(r"\bseeds\s*=\s*\[([^\]]*)\]", attrs)
    if not m:
        return None
    lits = re.findall(r'b"([^"]+)"', m.group(1))
    return tuple(lits) if lits else None


def scan_rust_source(source: str, rel_path: str, include_tests: bool = False) -> List[Finding]:
    """Run deterministic Solana/Anchor/Token-2022 static rules SOL-001..SOL-016 on a Rust source file."""
    raw_lines = source.splitlines()
    code_lines = _strip_comments_preserve_lines(source)
    skip_lines = set() if include_tests else _find_cfg_test_lines(raw_lines)
    full_code = "\n".join(cl for idx, cl in enumerate(code_lines) if (idx + 1) not in skip_lines)

    structs = parse_accounts_structs(raw_lines, skip_lines)
    functions = parse_rust_functions(raw_lines, code_lines, skip_lines)

    # Index typed accounts (Account / InterfaceAccount / Program / Interface / Sysvar) across structs
    typed_data_accounts: Set[str] = set()
    typed_program_accounts: Set[str] = set()
    for st in structs:
        for fld in st.fields:
            if fld.wrapper in ("Account", "InterfaceAccount", "AccountLoader", "Box"):
                typed_data_accounts.add(fld.name)
            if fld.wrapper in ("Program", "Interface"):
                typed_program_accounts.add(fld.name)

    findings: List[Finding] = []
    seen_keys: Set[Tuple[str, int, str]] = set()

    def add_once(f: Finding) -> None:
        key = (f.rule_id, f.start_line, f.symbol)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(f)

    # ------------------------------------------------------------------
    # Struct-based checks: SOL-001, SOL-003, SOL-004, SOL-005, SOL-011, SOL-012
    # ------------------------------------------------------------------
    for st in structs:
        # SOL-005: collect mutable accounts grouped by inner type
        mut_by_type: Dict[str, List[AccountField]] = {}

        for fld in st.fields:
            snippet = raw_lines[fld.field_line - 1] if 0 < fld.field_line <= len(raw_lines) else ""

            # SOL-001: Privileged AccountInfo / UncheckedAccount without Signer / is_signer
            # Skip PDA authorities (fields with `seeds = [...]`) since PDAs sign via invoke_signed, not tx signature
            if fld.wrapper in ("AccountInfo", "UncheckedAccount") and PRIVILEGED_FIELD_RE.match(fld.name) and not fld.has_seeds:
                has_runtime_signer = bool(
                    re.search(rf"\b{re.escape(fld.name)}\.is_signer\b", full_code)
                    or re.search(rf"\baccounts\.{re.escape(fld.name)}\.is_signer\b", full_code)
                )
                if not fld.has_signer_attr and not has_runtime_signer:
                    add_once(
                        _make_finding(
                            "SOL-001",
                            rel_path,
                            fld.field_line,
                            f"Privileged account '{fld.name}' in '{st.name}' uses {fld.wrapper} without Signer<'info> or is_signer check.",
                            snippet=snippet,
                            symbol=f"{st.name}.{fld.name}",
                        )
                    )

            # SOL-003: UncheckedAccount / AccountInfo without /// CHECK: comment
            if fld.wrapper in ("UncheckedAccount", "AccountInfo"):
                if not re.search(r"CHECK\s*:", fld.doc_comments, re.IGNORECASE):
                    add_once(
                        _make_finding(
                            "SOL-003",
                            rel_path,
                            fld.field_line,
                            f"Account '{fld.name}' in '{st.name}' ({fld.wrapper}) lacks a '/// CHECK:' safety rationale comment.",
                            snippet=snippet,
                            symbol=f"{st.name}.{fld.name}",
                        )
                    )

            # SOL-004: Missing canonical PDA bump or user-supplied instruction bump
            if fld.has_seeds:
                if not fld.has_bump:
                    add_once(
                        _make_finding(
                            "SOL-004",
                            rel_path,
                            fld.attr_line,
                            f"PDA account '{fld.name}' in '{st.name}' defines 'seeds = [...]' without a canonical 'bump' constraint.",
                            snippet=raw_lines[fld.attr_line - 1],
                            symbol=f"{st.name}.{fld.name}:seeds",
                        )
                    )
                elif fld.bump_expr and "." not in fld.bump_expr and fld.bump_expr in st.instruction_args:
                    add_once(
                        _make_finding(
                            "SOL-004",
                            rel_path,
                            fld.attr_line,
                            f"PDA account '{fld.name}' in '{st.name}' uses unverified instruction arg bump '{fld.bump_expr}' instead of canonical 'bump'.",
                            snippet=raw_lines[fld.attr_line - 1],
                            symbol=f"{st.name}.{fld.name}:bump={fld.bump_expr}",
                        )
                    )

            # SOL-011: init_if_needed without re-initialization guard
            if fld.is_init_if_needed:
                has_reinit_guard = bool(
                    re.search(
                        r"\b(?:is_initialized|initialized|AlreadyInitialized|already_initialized)\b|"
                        r"authority\s*!=\s*Pubkey::default\(\)|authority\s*==\s*Pubkey::default\(\)",
                        full_code,
                    )
                )
                if not has_reinit_guard:
                    add_once(
                        _make_finding(
                            "SOL-011",
                            rel_path,
                            fld.attr_line,
                            f"Account '{fld.name}' in '{st.name}' uses 'init_if_needed' without an explicit re-initialization / discriminator guard.",
                            snippet=raw_lines[fld.attr_line - 1],
                            symbol=f"{st.name}.{fld.name}:init_if_needed",
                        )
                    )

            # SOL-012: Unverified Sysvar AccountInfo
            if fld.wrapper in ("AccountInfo", "UncheckedAccount") and SYSVAR_NAME_RE.search(fld.name):
                has_sysvar_check = bool(
                    re.search(r"\baddress\s*=\s*[^,\)]*(?:sysvar|SYSVAR|ID|id\(\))", fld.attrs)
                    or re.search(r"sysvar::[a-zA-Z0-9_:]+::check_id\s*\(", full_code)
                    or re.search(rf"{re.escape(fld.name)}\.key\(\)?\s*==\s*.*sysvar", full_code)
                    or re.search(rf"require(?:_keys)?_eq!\s*\([^\n;]*{re.escape(fld.name)}[^\n;]*sysvar", full_code)
                )
                if not has_sysvar_check:
                    add_once(
                        _make_finding(
                            "SOL-012",
                            rel_path,
                            fld.field_line,
                            f"Sysvar account '{fld.name}' in '{st.name}' uses raw {fld.wrapper} without Sysvar<'info, T> or sysvar address constraint.",
                            snippet=snippet,
                            symbol=f"{st.name}.{fld.name}",
                        )
                    )

            # Collect candidates for SOL-005
            if fld.is_mut and fld.wrapper in ("Account", "InterfaceAccount", "AccountLoader") and fld.inner_type:
                mut_by_type.setdefault(fld.inner_type, []).append(fld)

        # SOL-005 evaluation across same-type mutable accounts
        for inner_type, group in mut_by_type.items():
            if len(group) < 2:
                continue
            for idx_a in range(len(group)):
                for idx_b in range(idx_a + 1, len(group)):
                    fa, fb = group[idx_a], group[idx_b]
                    # Skip if one is newly `init` (non-reinit) and the other is existing
                    if fa.is_init != fb.is_init:
                        continue
                    # Skip if both have disjoint literal PDA seed prefixes
                    seeds_a = _extract_seed_literals(fa.attrs)
                    seeds_b = _extract_seed_literals(fb.attrs)
                    if seeds_a and seeds_b and seeds_a != seeds_b:
                        continue
                    # Skip if both accounts are pinned to distinct addresses or distinct token mints
                    addr_a = re.search(r"\b(?:address\s*=|key\(\)\s*==|token::mint\s*=)\s*([^,\)\]]+)", fa.attrs)
                    addr_b = re.search(r"\b(?:address\s*=|key\(\)\s*==|token::mint\s*=)\s*([^,\)\]]+)", fb.attrs)
                    if addr_a and addr_b and addr_a.group(1).strip() != addr_b.group(1).strip():
                        continue
                    # Check if either field's attributes or file body asserts key inequality
                    pair_pat = (
                        rf"(?:{re.escape(fa.name)}\.key\(\)\s*!=\s*{re.escape(fb.name)}\.key\(\)|"
                        rf"{re.escape(fb.name)}\.key\(\)\s*!=\s*{re.escape(fa.name)}\.key\(\)|"
                        rf"require_keys_neq!\s*\([^)]*{re.escape(fa.name)}[^)]*{re.escape(fb.name)}|"
                        rf"require_keys_neq!\s*\([^)]*{re.escape(fb.name)}[^)]*{re.escape(fa.name)})"
                    )
                    combined_attrs = fa.attrs + " " + fb.attrs
                    if re.search(pair_pat, combined_attrs) or re.search(pair_pat, full_code):
                        continue
                    add_once(
                        _make_finding(
                            "SOL-005",
                            rel_path,
                            fb.field_line,
                            f"Mutable accounts '{fa.name}' and '{fb.name}' in '{st.name}' share type '{inner_type}' without a key() != key() aliasing guard.",
                            snippet=raw_lines[fb.field_line - 1],
                            symbol=f"{st.name}:{fa.name}!={fb.name}",
                        )
                    )

    # ------------------------------------------------------------------
    # Function-based checks: SOL-001 (native), SOL-002, SOL-004 (native),
    # SOL-006, SOL-007, SOL-008, SOL-009, SOL-010, SOL-012 (native),
    # SOL-013, SOL-016
    # ------------------------------------------------------------------
    has_token2022 = bool(TOKEN2022_MARKER_RE.search(full_code))

    for fn in functions:
        body = fn.body

        # SOL-001 (native Solana): next_account_info bound to privileged name without is_signer
        for ln, raw in fn.lines:
            code = code_lines[ln - 1]
            nm = re.search(r"\blet\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*next_account_info\s*\(", code)
            if nm and PRIVILEGED_FIELD_RE.match(nm.group(1)):
                var = nm.group(1)
                if not re.search(rf"\b{re.escape(var)}\.is_signer\b", body):
                    add_once(
                        _make_finding(
                            "SOL-001",
                            rel_path,
                            ln,
                            f"Native privileged account '{var}' in '{fn.name}' is never checked for '.is_signer'.",
                            snippet=raw,
                            symbol=f"{fn.name}.{var}",
                        )
                    )

        # SOL-002: Raw AccountInfo deserialization without owner check
        deser_re = re.compile(
            r"\b(?:try_from_slice|try_deserialize|try_deserialize_unchecked|unpack|unpack_unchecked|"
            r"bytemuck::from_bytes|bytemuck::try_from_bytes)\s*\("
        )
        for ln, raw in fn.lines:
            code = code_lines[ln - 1]
            if not deser_re.search(code):
                continue
            # Must operate on raw account data borrow or an AccountInfo
            if not re.search(r"(?:\.data\.borrow\b|\.try_borrow_data\b|account_data|&data\b|&mut\s+.*data)", code):
                continue
            acct_m = re.search(
                r"(?:ctx\.accounts\.)?([a-zA-Z_][a-zA-Z0-9_]*)\.(?:to_account_info\(\)\.)?(?:data|try_borrow_data)",
                code,
            )
            acct_var = acct_m.group(1) if acct_m else None
            # Skip if deserializing a typed Anchor Account/InterfaceAccount already validated by Anchor
            if acct_var and acct_var in typed_data_accounts:
                continue
            if "StateWithExtensions" in code and any(t in code for t in typed_data_accounts):
                continue
            # Check that the AccountInfo's program owner (not a deserialized struct's .owner field) is verified
            has_owner_check = bool(
                re.search(
                    r"\.owner\s*(?:==|!=)\s*&?(?:program_id|ctx\.program_id|[a-zA-Z0-9_:]+::(?:ID|id\(\))|ID\b)|"
                    r"require_keys_eq!\s*\([^)]*\.owner\s*,\s*&?(?:program_id|ctx\.program_id|[a-zA-Z0-9_:]+::(?:ID|id\(\))|ID\b)|"
                    r"check_owner|check_program_account",
                    body,
                )
            )
            if not has_owner_check and acct_var:
                has_owner_check = bool(
                    re.search(
                        rf"\b{re.escape(acct_var)}\.owner\s*(?:==|!=)|"
                        rf"require_keys_eq!\s*\([^)]*{re.escape(acct_var)}\.owner|"
                        rf"assert_eq!\s*\([^)]*{re.escape(acct_var)}\.owner",
                        body,
                    )
                )
            if not has_owner_check:
                add_once(
                    _make_finding(
                        "SOL-002",
                        rel_path,
                        ln,
                        f"Raw account data deserialized in '{fn.name}' without verifying account.owner against the expected program ID.",
                        snippet=raw,
                        symbol=f"{fn.name}:owner_check",
                    )
                )
                break

        # SOL-004 (native): Pubkey::create_program_address without find_program_address
        if "create_program_address(" in body and "find_program_address(" not in body:
            for ln, raw in fn.lines:
                if "create_program_address(" in code_lines[ln - 1]:
                    add_once(
                        _make_finding(
                            "SOL-004",
                            rel_path,
                            ln,
                            f"'{fn.name}' calls Pubkey::create_program_address without canonical find_program_address derivation.",
                            snippet=raw,
                            symbol=f"{fn.name}:create_program_address",
                        )
                    )
                    break

        # SOL-006: Unvalidated remaining_accounts iteration
        if "remaining_accounts" in body:
            iter_line = None
            iter_raw = ""
            for ln, raw in fn.lines:
                code = code_lines[ln - 1]
                if re.search(r"\bfor\s+.*remaining_accounts|\bremaining_accounts\.iter\(|\bremaining_accounts\[", code):
                    iter_line = ln
                    iter_raw = raw
                    break
            if iter_line is not None:
                has_rem_validation = bool(
                    re.search(
                        r"\.owner\s*(?:==|!=)|require_keys_eq!|check_owner|\.key\(\)?\s*(?:==|!=)|"
                        r"find_program_address|Account::<[^>]+>::try_from|InterfaceAccount::<[^>]+>::try_from",
                        body,
                    )
                )
                if not has_rem_validation:
                    add_once(
                        _make_finding(
                            "SOL-006",
                            rel_path,
                            iter_line,
                            f"Function '{fn.name}' iterates over 'remaining_accounts' without validating account owner or key.",
                            snippet=iter_raw,
                            symbol=f"{fn.name}:remaining_accounts",
                        )
                    )

        # SOL-007: Unchecked financial arithmetic (+, -, *, /, +=, -=, *=, /=)
        arith_op_re = re.compile(r"(?:\+=|-=|\*=|/=|(?<![-=!<>&|+/*])\s[+\-*/]\s(?![=>]))")
        for ln, raw in fn.lines:
            code = code_lines[ln - 1].strip()
            if not code or code.startswith("#[") or code.startswith("use ") or code.startswith("const ") or code.startswith("pub const "):
                continue
            if any(safe in code for safe in ("checked_add", "checked_sub", "checked_mul", "checked_div", "saturating_", "overflowing_")):
                continue
            if re.match(r"^(?:msg!|emit!|format!|panic!|require!|require_gt!|require_gte!|assert!)", code):
                continue
            # Strip string literals before operator inspection
            no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
            if not FINANCIAL_IDENT_RE.search(no_str):
                continue
            if arith_op_re.search(no_str):
                # Ensure operator is actually adjacent to an assignment or expression involving the financial variable
                if re.search(
                    r"(?:amount|lamport|balance|supply|fee|reward|stake|liquidity|reserve|share|"
                    r"debt|collateral|deposit|withdraw|payout|principal|interest|minted|burned|total_|vault_|price|rate|bps|escrow)"
                    r"[a-zA-Z0-9_.\(\)]*\s*(?:\+=|-=|\*=|/=|[+\-*/]\s)",
                    no_str,
                    re.IGNORECASE,
                ) or re.search(
                    r"\s[+\-*/]\s+[a-zA-Z0-9_.]*(?:amount|lamport|balance|supply|fee|reward|stake|liquidity|reserve|share|"
                    r"debt|collateral|deposit|withdraw|payout|principal|interest|minted|burned|total_|vault_|price|rate|bps|escrow)",
                    no_str,
                    re.IGNORECASE,
                ):
                    add_once(
                        _make_finding(
                            "SOL-007",
                            rel_path,
                            ln,
                            f"Unchecked arithmetic on financial/accounting variable in '{fn.name}'; use checked_* or saturating_* math.",
                            snippet=raw,
                            symbol=f"{fn.name}:line:{ln}",
                        )
                    )

        # SOL-008: Incomplete account closure (zeroing lamports without wiping data / reassigning owner)
        lamport_zero_re = re.compile(
            r"(?:lamports\.borrow_mut\(\)\s*=\s*0\b|try_borrow_mut_lamports\(\)\??\s*=\s*0\b|set_lamports\(\s*0\s*\))"
        )
        if lamport_zero_re.search(body):
            has_safe_close = bool(
                re.search(
                    r"CLOSED_ACCOUNT_DISCRIMINATOR|\.fill\(\s*0\s*\)|\.assign\s*\(\s*&.*system_program|"
                    r"\.realloc\(\s*0|\.resize\(\s*0|close\s*=",
                    body,
                )
            )
            if not has_safe_close:
                for ln, raw in fn.lines:
                    if lamport_zero_re.search(code_lines[ln - 1]):
                        add_once(
                            _make_finding(
                                "SOL-008",
                                rel_path,
                                ln,
                                f"Incomplete account closure in '{fn.name}': lamports zeroed without wiping data/CLOSED_ACCOUNT_DISCRIMINATOR or reassigning owner.",
                                snippet=raw,
                                symbol=f"{fn.name}:incomplete_close",
                            )
                        )
                        break

        # SOL-009: Arbitrary CPI / unvalidated program ID in invoke / invoke_signed
        invoke_re = re.compile(r"(?<!\.)\b(?:invoke|invoke_signed)\s*\(")
        if invoke_re.search(body):
            has_prog_validation = bool(
                KNOWN_PROGRAM_CONST_RE.search(body)
                or re.search(r"require_keys_eq!\s*\([^)]*(?:program|key)|\.key\(\)?\s*==\s*[A-Za-z0-9_:]+::(?:ID|id\(\))", body)
                or re.search(r"spl_token::instruction::|system_instruction::|spl_token_2022::instruction::", body)
            )
            # Also check if invoke uses a typed Anchor Program<'info, ...>
            if not has_prog_validation and typed_program_accounts:
                for tp in typed_program_accounts:
                    if re.search(rf"\b{re.escape(tp)}\b", body):
                        has_prog_validation = True
                        break
            if not has_prog_validation:
                for ln, raw in fn.lines:
                    if invoke_re.search(code_lines[ln - 1]):
                        add_once(
                            _make_finding(
                                "SOL-009",
                                rel_path,
                                ln,
                                f"Unvalidated CPI target program in '{fn.name}' via invoke/invoke_signed; verify program ID or use Program<'info, T>.",
                                snippet=raw,
                                symbol=f"{fn.name}:arbitrary_cpi",
                            )
                        )
                        break

        # SOL-010: Missing reload() after CPI mutation before reading account fields
        cpi_re = re.compile(
            r"\b(?:token::(?:transfer|mint_to|burn)|token_interface::(?:transfer_checked|transfer|mint_to|burn)|"
            r"token_2022::(?:transfer_checked|transfer|mint_to|burn)|cpi::[a-zA-Z0-9_]+|invoke|invoke_signed)\s*\("
        )
        cpi_line_idx: Optional[int] = None
        for idx_in_fn, (ln, _raw) in enumerate(fn.lines):
            if cpi_re.search(code_lines[ln - 1]):
                cpi_line_idx = idx_in_fn
                break
        if cpi_line_idx is not None:
            reloaded_accounts: Set[str] = set()
            for ln, raw in fn.lines[cpi_line_idx + 1 :]:
                code = code_lines[ln - 1]
                for rm in re.finditer(r"(?:ctx\.accounts\.)?([a-zA-Z_][a-zA-Z0-9_]*)\.reload\s*\(", code):
                    reloaded_accounts.add(rm.group(1))
                # Check for post-CPI state field read (.amount, .supply, .balance, .delegate)
                for fm in re.finditer(
                    r"(?:ctx\.accounts\.)?([a-zA-Z_][a-zA-Z0-9_]*)\.(amount|supply|balance|delegate)\b",
                    code,
                ):
                    acc_name = fm.group(1)
                    field_name = fm.group(2)
                    if acc_name in reloaded_accounts:
                        continue
                    # Only flag if acc_name is a known Anchor Account/InterfaceAccount or accessed via ctx.accounts.
                    if f"ctx.accounts.{acc_name}" in code or acc_name in typed_data_accounts:
                        add_once(
                            _make_finding(
                                "SOL-010",
                                rel_path,
                                ln,
                                f"Account '{acc_name}.{field_name}' read after CPI in '{fn.name}' without calling '{acc_name}.reload()?' first.",
                                snippet=raw,
                                symbol=f"{fn.name}:{acc_name}.{field_name}",
                            )
                        )
                        break

        # SOL-012 (native): Sysvar from_account_info / load_instruction_at without check_id
        sysvar_call_re = re.compile(r"\b(?:load_instruction_at(?:_checked)?|load_current_index_checked|from_account_info)\s*\(")
        if sysvar_call_re.search(body):
            has_sys_check = bool(
                re.search(r"sysvar::[a-zA-Z0-9_:]+::check_id|sysvar::[a-zA-Z0-9_:]+::(?:ID|id\(\))|Sysvar<", full_code)
            )
            if not has_sys_check:
                for ln, raw in fn.lines:
                    if sysvar_call_re.search(code_lines[ln - 1]):
                        add_once(
                            _make_finding(
                                "SOL-012",
                                rel_path,
                                ln,
                                f"Sysvar deserialized in '{fn.name}' without verifying sysvar ID (check_id / Sysvar<'info, T>).",
                                snippet=raw,
                                symbol=f"{fn.name}:sysvar",
                            )
                        )
                        break

        # SOL-013: Token-2022 transfer-fee balance-delta trap
        if has_token2022:
            t22_xfer_re = re.compile(
                r"\b(?:token_interface|token_2022|spl_token_2022::instruction)::(?:transfer_checked|transfer)\s*\("
            )
            if t22_xfer_re.search(body):
                # Check if function credits deposits/shares/ledger using transfer amount without delta accounting
                credits_state = bool(
                    re.search(
                        r"(?:deposit|credit|stake|escrow|swap|mint_shares|shares|balance|deposited|total_deposited|user_balance)",
                        fn.name + " " + body,
                        re.IGNORECASE,
                    )
                )
                has_delta_accounting = bool(
                    re.search(r"\.reload\s*\(", body)
                    and re.search(r"(?:checked_sub|saturating_sub|pre_balance|balance_before|before_balance|initial_balance|post_balance)", body)
                ) or bool(
                    re.search(r"\b(?:TransferFeeConfig|calculate_epoch_fee|calculate_inverse_epoch_fee|transfer_fee)\b", body)
                )
                if credits_state and not has_delta_accounting:
                    for ln, raw in fn.lines:
                        if t22_xfer_re.search(code_lines[ln - 1]):
                            add_once(
                                _make_finding(
                                    "SOL-013",
                                    rel_path,
                                    ln,
                                    f"Token-2022 transfer in '{fn.name}' lacks pre/post balance-delta accounting (reload + checked_sub) or TransferFeeConfig calculation.",
                                    snippet=raw,
                                    symbol=f"{fn.name}:transfer_fee_delta",
                                )
                            )
                            break

        # SOL-016: Token-2022 TransferHook arbitrary CPI / reentrancy risk
        hook_re = re.compile(
            r"\b(?:TransferHook|transfer_hook|spl_transfer_hook_interface|ExtraAccountMetaList|"
            r"onchain::invoke_execute|invoke_execute|execute_with_cpi)\b"
        )
        if hook_re.search(body):
            has_hook_guard = bool(
                re.search(
                    r"(?:allowed_hooks|hook_allowlist|approved_hook|require_keys_eq!.*hook|"
                    r"ExtensionType::TransferHook\s*=>\s*return\s+Err|TransferHookNotAllowed|"
                    r"hook_program_id\.is_none\(\)|reentrancy_guard|is_locked)",
                    body,
                    re.IGNORECASE,
                )
            )
            if not has_hook_guard:
                for ln, raw in fn.lines:
                    if hook_re.search(code_lines[ln - 1]):
                        add_once(
                            _make_finding(
                                "SOL-016",
                                rel_path,
                                ln,
                                f"Token-2022 TransferHook usage in '{fn.name}' lacks hook program ID allowlist verification or reentrancy guard.",
                                snippet=raw,
                                symbol=f"{fn.name}:transfer_hook",
                            )
                        )
                        break

    # ------------------------------------------------------------------
    # File-level Token-2022 Mint Onboarding Checks: SOL-014 & SOL-015
    # ------------------------------------------------------------------
    if has_token2022 and MINT_ONBOARD_CONTEXT_RE.search(full_code):
        # Find the mint onboarding line (InterfaceAccount<..., Mint> or StateWithExtensions::<Mint>)
        mint_line = None
        mint_raw = ""
        for idx, cl in enumerate(code_lines):
            if (idx + 1) in skip_lines:
                continue
            if re.search(r"InterfaceAccount\s*<[^>]*Mint>|StateWithExtensions::<[^>]*Mint>", cl):
                mint_line = idx + 1
                mint_raw = raw_lines[idx]
                break

        if mint_line is not None:
            # SOL-014: PermanentDelegate guard
            if not re.search(r"\b(?:PermanentDelegate|permanent_delegate)\b", full_code):
                add_once(
                    _make_finding(
                        "SOL-014",
                        rel_path,
                        mint_line,
                        "Token-2022 mint onboarding does not inspect or reject the PermanentDelegate extension.",
                        snippet=mint_raw,
                        symbol="token2022:permanent_delegate",
                    )
                )

            # SOL-015: MintCloseAuthority / close_authority guard
            if not re.search(r"\b(?:MintCloseAuthority|mint_close_authority|close_authority)\b", full_code):
                add_once(
                    _make_finding(
                        "SOL-015",
                        rel_path,
                        mint_line,
                        "Token-2022 mint onboarding does not inspect or guard against MintCloseAuthority / close_authority.",
                        snippet=mint_raw,
                        symbol="token2022:close_authority",
                    )
                )

    return findings


def scan_secrets_in_text(source: str, rel_path: str) -> List[Finding]:
    """Run SOL-017 and SOL-018 secret leak rules on any supported source/config file."""
    findings: List[Finding] = []
    lines = source.splitlines()
    for hit in detect_secrets(source):
        snippet = lines[hit.line - 1] if 0 < hit.line <= len(lines) else ""
        # Redact the secret value inside the SARIF snippet so the report itself never leaks credentials!
        safe_snippet = snippet
        if len(safe_snippet) > 120:
            safe_snippet = safe_snippet[:40] + " ... " + hit.placeholder
        else:
            safe_snippet = f"{hit.placeholder} (detected at line {hit.line})"

        if hit.secret_type == "SOLANA_KEYPAIR_64B":
            findings.append(
                _make_finding(
                    "SOL-017",
                    rel_path,
                    hit.line,
                    "Hardcoded 64-byte Solana Ed25519 keypair array detected in source/config.",
                    snippet=safe_snippet,
                    symbol=f"secret:{hit.secret_type}:L{hit.line}",
                )
            )
        else:
            findings.append(
                _make_finding(
                    "SOL-018",
                    rel_path,
                    hit.line,
                    f"Hardcoded Solana credential ({hit.secret_type}) detected in source/config.",
                    snippet=safe_snippet,
                    symbol=f"secret:{hit.secret_type}:L{hit.line}",
                )
            )
    return findings


def iter_target_files(target: Path, include_tests: bool = False) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        skip_dirs = SKIP_DIRS if include_tests else (SKIP_DIRS | {"tests"})
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        for fname in sorted(files):
            if fname in SKIP_FILES:
                continue
            fpath = Path(root) / fname
            ext = fpath.suffix.lower()
            if ext in RUST_EXTENSIONS or ext in SECRET_SCAN_EXTENSIONS or fname == ".env" or fname.startswith(".env."):
                yield fpath


def scan_path(
    target_path: str | Path,
    enabled_rules: Optional[Sequence[str]] = None,
    include_tests: bool = False,
) -> Tuple[List[Finding], int]:
    """Scan a file or directory and return (findings, files_scanned)."""
    target = Path(target_path).resolve()
    base_dir = target.parent if target.is_file() else target
    enabled_set = set(enabled_rules) if enabled_rules else None

    all_findings: List[Finding] = []
    files_scanned = 0

    for fpath in iter_target_files(target, include_tests=include_tests):
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        rel_path = normalize_uri(str(fpath.relative_to(base_dir)))

        file_findings: List[Finding] = []
        if fpath.suffix.lower() == ".rs":
            file_findings.extend(scan_rust_source(text, rel_path, include_tests=include_tests))
        file_findings.extend(scan_secrets_in_text(text, rel_path))

        if enabled_set is not None:
            file_findings = [f for f in file_findings if f.rule_id in enabled_set]
        all_findings.extend(file_findings)

    all_findings.sort(key=lambda f: (f.file_path, f.start_line, f.rule_id))
    return all_findings, files_scanned


def scan_to_sarif(
    target_path: str | Path,
    enabled_rules: Optional[Sequence[str]] = None,
    include_tests: bool = False,
) -> Tuple[Dict[str, object], List[Finding], int]:
    findings, files_scanned = scan_path(target_path, enabled_rules=enabled_rules, include_tests=include_tests)
    rules_to_emit = [r for r in RULES if not enabled_rules or r.rule_id in enabled_rules]
    report = build_sarif_report(findings=findings, rules=rules_to_emit)
    return report, findings, files_scanned
