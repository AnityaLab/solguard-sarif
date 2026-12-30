"""Command-line interface for SolGuard-SARIF (`python3 -m solguard_sarif scan|gate|convert|firewall`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from solguard_sarif import __version__
from solguard_sarif.adapters import convert_cargo_audit_to_sarif, convert_cargo_clippy_to_sarif
from solguard_sarif.firewall import evaluate_tx_policy, load_json_file, redact_secrets
from solguard_sarif.gate import (
    evaluate_gate,
    format_gate_github_annotations,
    format_gate_markdown,
)
from solguard_sarif.sarif import (
    format_github_annotations,
    format_markdown_table,
    merge_sarif_reports,
    validate_sarif,
)
from solguard_sarif.scanner import scan_to_sarif


def _write_output(text: str, output_path: Optional[str]) -> None:
    if output_path:
        Path(output_path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _cmd_scan(args: argparse.Namespace) -> int:
    enabled = [r.strip().upper() for r in args.rules.split(",") if r.strip()] if args.rules else None
    report, findings, files_scanned = scan_to_sarif(
        args.target,
        enabled_rules=enabled,
        include_tests=args.include_tests,
    )

    if args.format == "sarif":
        out = json.dumps(report, indent=2)
    elif args.format == "json":
        payload = {
            "tool": "SolGuard-SARIF",
            "version": __version__,
            "files_scanned": files_scanned,
            "total_findings": len(findings),
            "findings": [f.to_sarif_result() for f in findings],
        }
        out = json.dumps(payload, indent=2)
    elif args.format == "markdown":
        out = format_markdown_table(findings)
    elif args.format == "github":
        out = format_github_annotations([f.to_sarif_result() for f in findings])
    else:
        sys.stderr.write(f"Unknown format: {args.format}\n")
        return 2

    _write_output(out, args.output)
    if args.fail_on_findings and findings:
        return 1
    return 0


def _cmd_convert(args: argparse.Namespace) -> int:
    if args.tool == "merge":
        if not args.inputs:
            sys.stderr.write("convert merge requires one or more input SARIF files.\n")
            return 2
        reports = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.inputs]
        merged = merge_sarif_reports(reports)
        _write_output(json.dumps(merged, indent=2), args.output)
        return 0

    if args.inputs:
        raw = Path(args.inputs[0]).read_text(encoding="utf-8")
    else:
        raw = sys.stdin.read()

    if args.tool == "cargo-audit":
        data = json.loads(raw)
        sarif = convert_cargo_audit_to_sarif(data, lockfile_uri=args.lockfile)
    elif args.tool == "cargo-clippy":
        sarif = convert_cargo_clippy_to_sarif(raw)
    else:
        sys.stderr.write(f"Unsupported converter tool: {args.tool}\n")
        return 2

    errs = validate_sarif(sarif)
    if errs:
        sys.stderr.write("Converted SARIF failed validation: " + "; ".join(errs) + "\n")
        return 2

    _write_output(json.dumps(sarif, indent=2), args.output)
    return 0


def _cmd_gate(args: argparse.Namespace) -> int:
    if args.input and args.input != "-":
        current = json.loads(Path(args.input).read_text(encoding="utf-8"))
    else:
        current = json.loads(sys.stdin.read())

    baseline = None
    if args.baseline:
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))

    result = evaluate_gate(
        current_report=current,
        baseline_report=baseline,
        fail_on_new=args.fail_on_new,
        max_warnings=args.max_warnings,
        strict=args.strict,
    )

    if args.format == "json":
        out = json.dumps(result.to_dict(), indent=2)
    elif args.format == "markdown":
        out = format_gate_markdown(result)
    elif args.format == "github":
        out = format_gate_github_annotations(result)
    else:
        out = format_gate_markdown(result)

    _write_output(out, args.output)
    if args.github_annotations and args.format != "github":
        gha = format_gate_github_annotations(result)
        if gha:
            sys.stderr.write(gha)
    return result.exit_code


def _cmd_firewall(args: argparse.Namespace) -> int:
    if args.firewall_cmd == "redact":
        if args.input and args.input != "-":
            raw = Path(args.input).read_text(encoding="utf-8")
        else:
            raw = sys.stdin.read()
        res = redact_secrets(raw)
        if args.format == "json":
            _write_output(json.dumps(res.to_dict(), indent=2), args.output)
        else:
            _write_output(res.redacted_text, args.output)
        if args.fail_on_secret and res.redacted_count > 0:
            return 1
        return 0

    if args.firewall_cmd == "check-tx":
        policy = load_json_file(args.policy)
        tx_payload = load_json_file(args.tx)
        decision = evaluate_tx_policy(tx_payload, policy, daily_spent_usdc=args.daily_spent)
        if args.format == "json":
            _write_output(json.dumps(decision.to_dict(), indent=2), args.output)
        else:
            lines = [
                f"Decision: {decision.decision}",
                f"Transaction Version: {decision.tx_version}",
                f"Total USDC: {decision.total_usdc}",
                f"Projected Daily USDC: {decision.projected_daily_usdc}",
                f"Programs: {', '.join(decision.program_ids) if decision.program_ids else 'none'}",
            ]
            if decision.violations:
                lines.append("Violations:")
                for v in decision.violations:
                    lines.append(f"  - [{v.rule_id}] (ix={v.instruction_index}) {v.message}")
            _write_output("\n".join(lines), args.output)
        return decision.exit_code

    sys.stderr.write("Missing firewall subcommand (use 'redact' or 'check-tx').\n")
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solguard-sarif",
        description="Zero-dependency Solana/Anchor SARIF 2.1.0 security scanner, CI gate, and AI-agent firewall.",
    )
    parser.add_argument("--version", action="version", version=f"SolGuard-SARIF {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Scan Solana/Anchor/Token-2022 files with 18 deterministic rules.")
    p_scan.add_argument("target", help="File or directory path to scan.")
    p_scan.add_argument("--format", choices=("sarif", "json", "markdown", "github"), default="sarif")
    p_scan.add_argument("--output", "-o", help="Write output to file instead of stdout.")
    p_scan.add_argument("--rules", help="Comma-separated rule IDs to enable (e.g., SOL-001,SOL-013).")
    p_scan.add_argument("--include-tests", action="store_true", help="Also scan #[cfg(test)] modules.")
    p_scan.add_argument("--fail-on-findings", action="store_true", help="Exit 1 if any finding is emitted.")
    p_scan.set_defaults(func=_cmd_scan)

    # convert
    p_conv = sub.add_parser("convert", help="Normalize cargo-audit / cargo-clippy outputs to SARIF 2.1.0 or merge SARIF runs.")
    p_conv.add_argument("tool", choices=("cargo-audit", "cargo-clippy", "merge"))
    p_conv.add_argument("inputs", nargs="*", help="Input file path(s); omit to read stdin.")
    p_conv.add_argument("--lockfile", default="Cargo.lock", help="Lockfile URI for cargo-audit findings.")
    p_conv.add_argument("--output", "-o", help="Write SARIF output to file.")
    p_conv.set_defaults(func=_cmd_convert)

    # gate
    p_gate = sub.add_parser("gate", help="Diff current SARIF against a baseline and enforce CI thresholds.")
    p_gate.add_argument("input", nargs="?", default="-", help="Current SARIF JSON file (or '-' for stdin).")
    p_gate.add_argument("--baseline", help="Baseline SARIF JSON file for deterministic diffing.")
    p_gate.add_argument("--fail-on-new", choices=("error", "warning", "note", "none"), default="error")
    p_gate.add_argument("--max-warnings", type=int, default=None, help="Maximum allowed new warnings.")
    p_gate.add_argument("--strict", action="store_true", help="Fail with exit code 2 on any SARIF schema violation.")
    p_gate.add_argument("--format", choices=("markdown", "json", "github"), default="markdown")
    p_gate.add_argument("--github-annotations", action="store_true", help="Also emit GitHub Actions annotations to stderr.")
    p_gate.add_argument("--output", "-o", help="Write gate report to file.")
    p_gate.set_defaults(func=_cmd_gate)

    # firewall
    p_fw = sub.add_parser("firewall", help="Offline AI-agent Solana secret redactor and SPL/USDC tx policy gate.")
    fw_sub = p_fw.add_subparsers(dest="firewall_cmd", required=True)

    p_redact = fw_sub.add_parser("redact", help="Detect and redact Solana keypairs, mnemonics, and RPC keys.")
    p_redact.add_argument("--input", "-i", default="-", help="Input file path (or '-' for stdin).")
    p_redact.add_argument("--format", choices=("text", "json"), default="text")
    p_redact.add_argument("--fail-on-secret", action="store_true", help="Exit 1 if any secret was detected.")
    p_redact.add_argument("--output", "-o", help="Write redacted output to file.")
    p_redact.set_defaults(func=_cmd_firewall)

    p_tx = fw_sub.add_parser("check-tx", help="Validate a Solana v0/legacy transaction payload against JSON policy.")
    p_tx.add_argument("--policy", required=True, help="Declarative JSON policy file.")
    p_tx.add_argument("--tx", required=True, help="Structured Solana transaction payload JSON file.")
    p_tx.add_argument("--daily-spent", type=float, default=0.0, help="Already-spent rolling daily USDC total.")
    p_tx.add_argument("--format", choices=("json", "text"), default="json")
    p_tx.add_argument("--output", "-o", help="Write policy decision to file.")
    p_tx.set_defaults(func=_cmd_firewall)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


def main_scan() -> int:
    return main(["scan", *sys.argv[1:]])


def main_gate() -> int:
    return main(["gate", *sys.argv[1:]])


def main_firewall() -> int:
    return main(["firewall", *sys.argv[1:]])
