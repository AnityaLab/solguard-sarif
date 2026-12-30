"""Deterministic SARIF 2.1.0 baseline differ, CI policy gate, and PR/GHA summary renderer."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from solguard_sarif.sarif import (
    SEVERITY_RANK,
    compute_result_fingerprint,
    extract_results_with_tool,
    format_github_annotations,
    normalize_uri,
    validate_sarif,
)


@dataclass
class GateResult:
    passed: bool
    exit_code: int
    schema_errors: List[str] = field(default_factory=list)
    new_results: List[Dict[str, Any]] = field(default_factory=list)
    existing_results: List[Dict[str, Any]] = field(default_factory=list)
    resolved_count: int = 0
    blocking_results: List[Dict[str, Any]] = field(default_factory=list)
    failure_reasons: List[str] = field(default_factory=list)

    def counts_by_level(self, results: List[Dict[str, Any]]) -> Dict[str, int]:
        counts = {"error": 0, "warning": 0, "note": 0}
        for r in results:
            lvl = str(r.get("level", "warning"))
            if lvl in counts:
                counts[lvl] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "exit_code": self.exit_code,
            "schema_errors": self.schema_errors,
            "new_count": len(self.new_results),
            "existing_count": len(self.existing_results),
            "resolved_count": self.resolved_count,
            "blocking_count": len(self.blocking_results),
            "new_by_level": self.counts_by_level(self.new_results),
            "existing_by_level": self.counts_by_level(self.existing_results),
            "failure_reasons": self.failure_reasons,
        }


def diff_sarif_results(
    current_report: Dict[str, Any],
    baseline_report: Optional[Dict[str, Any]] = None,
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    """Compare current SARIF results against baseline using stable fingerprints."""
    current_items = [res for _tool, res in extract_results_with_tool(current_report)]
    if baseline_report is None:
        return current_items, [], 0

    baseline_items = [res for _tool, res in extract_results_with_tool(baseline_report)]
    baseline_counts: Counter[str] = Counter(compute_result_fingerprint(res) for res in baseline_items)
    remaining = Counter(baseline_counts)

    new_results: List[Dict[str, Any]] = []
    existing_results: List[Dict[str, Any]] = []

    for res in current_items:
        fp = compute_result_fingerprint(res)
        if remaining[fp] > 0:
            remaining[fp] -= 1
            existing_results.append(res)
        else:
            new_results.append(res)

    resolved_count = sum(remaining.values())
    return new_results, existing_results, resolved_count


def evaluate_gate(
    current_report: Dict[str, Any],
    baseline_report: Optional[Dict[str, Any]] = None,
    fail_on_new: str = "error",
    max_warnings: Optional[int] = None,
    strict: bool = False,
) -> GateResult:
    """Evaluate a SARIF 2.1.0 report against baseline and CI threshold policy."""
    schema_errors = validate_sarif(current_report)
    if baseline_report is not None:
        base_errs = validate_sarif(baseline_report)
        schema_errors.extend(f"baseline: {e}" for e in base_errs)

    if schema_errors and strict:
        return GateResult(
            passed=False,
            exit_code=2,
            schema_errors=schema_errors,
            failure_reasons=["SARIF 2.1.0 strict schema validation failed."],
        )

    new_results, existing_results, resolved_count = diff_sarif_results(current_report, baseline_report)

    threshold = SEVERITY_RANK.get(fail_on_new.lower(), SEVERITY_RANK["error"])
    blocking: List[Dict[str, Any]] = []
    failure_reasons: List[str] = []

    if fail_on_new.lower() != "none":
        for res in new_results:
            lvl = str(res.get("level", "warning")).lower()
            if SEVERITY_RANK.get(lvl, 2) >= threshold:
                blocking.append(res)
        if blocking:
            failure_reasons.append(
                f"Detected {len(blocking)} new finding(s) at or above severity '{fail_on_new}'."
            )

    new_warnings = sum(1 for r in new_results if str(r.get("level", "warning")).lower() == "warning")
    if max_warnings is not None and new_warnings > max_warnings:
        failure_reasons.append(
            f"New warning count ({new_warnings}) exceeds --max-warnings ({max_warnings})."
        )

    passed = len(failure_reasons) == 0 and (not strict or len(schema_errors) == 0)
    return GateResult(
        passed=passed,
        exit_code=0 if passed else 1,
        schema_errors=schema_errors,
        new_results=new_results,
        existing_results=existing_results,
        resolved_count=resolved_count,
        blocking_results=blocking,
        failure_reasons=failure_reasons,
    )


def format_gate_markdown(gate: GateResult) -> str:
    """Render a concise Markdown PR summary for CI comments."""
    status = "PASSED" if gate.passed else "FAILED"
    new_lvl = gate.counts_by_level(gate.new_results)
    ext_lvl = gate.counts_by_level(gate.existing_results)
    lines = [
        f"## SolGuard-SARIF CI Gate: **{status}**",
        "",
        "| Bucket | Errors | Warnings | Notes | Total |",
        "| --- | :---: | :---: | :---: | :---: |",
        f"| **New Findings** | {new_lvl['error']} | {new_lvl['warning']} | {new_lvl['note']} | **{len(gate.new_results)}** |",
        f"| Baseline (Existing) | {ext_lvl['error']} | {ext_lvl['warning']} | {ext_lvl['note']} | {len(gate.existing_results)} |",
        f"| Resolved Since Baseline | - | - | - | {gate.resolved_count} |",
        "",
    ]
    if gate.failure_reasons:
        lines.append("### Failure Reasons")
        for reason in gate.failure_reasons:
            lines.append(f"- {reason}")
        lines.append("")

    if gate.new_results:
        lines.extend([
            "### New Findings",
            "",
            "| Rule | Severity | Location | Message |",
            "| --- | :---: | --- | --- |",
        ])
        for res in gate.new_results:
            rule_id = str(res.get("ruleId", "UNKNOWN"))
            level = str(res.get("level", "warning")).upper()
            msg = str(res.get("message", {}).get("text", "")).replace("|", "\\|").replace("\n", " ")
            loc = "unknown:1"
            locs = res.get("locations") or []
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation", {})
                uri = normalize_uri(str(phys.get("artifactLocation", {}).get("uri", "")))
                ln = int(phys.get("region", {}).get("startLine", 1) or 1)
                loc = f"`{uri}:{ln}`"
            lines.append(f"| `{rule_id}` | **{level}** | {loc} | {msg} |")
        lines.append("")
    else:
        lines.append("No new findings introduced relative to baseline.")
        lines.append("")
    return "\n".join(lines)


def format_gate_github_annotations(gate: GateResult, include_existing: bool = False) -> str:
    targets = list(gate.new_results) + (list(gate.existing_results) if include_existing else [])
    return format_github_annotations(targets)
