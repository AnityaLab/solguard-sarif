"""SARIF 2.1.0 builder, schema validator, multi-run merger, and report formatters."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from solguard_sarif import __info_uri__, __tool_name__, __version__
from solguard_sarif.rules import RULES_BY_ID, SecurityRule

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
VALID_LEVELS = ("error", "warning", "note", "none")
SEVERITY_RANK = {"none": 0, "note": 1, "warning": 2, "error": 3}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    level: str
    message: str
    file_path: str
    start_line: int
    snippet: str = ""
    symbol: str = ""
    category: str = ""
    remediation: str = ""

    def fingerprint(self) -> str:
        norm_path = normalize_uri(self.file_path)
        context = normalize_context(self.symbol or self.snippet or f"line:{self.start_line}")
        raw = f"{self.rule_id}|{norm_path}|{context}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def to_sarif_result(self) -> Dict[str, Any]:
        rule = RULES_BY_ID.get(self.rule_id)
        category = self.category or (rule.category if rule else "General")
        remediation = self.remediation or (rule.remediation if rule else "")
        region: Dict[str, Any] = {"startLine": max(1, int(self.start_line))}
        if self.snippet:
            region["snippet"] = {"text": self.snippet.strip()}
        return {
            "ruleId": self.rule_id,
            "level": self.level if self.level in VALID_LEVELS else "warning",
            "message": {"text": self.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": normalize_uri(self.file_path)},
                        "region": region,
                    }
                }
            ],
            "partialFingerprints": {
                "solguard/v1": self.fingerprint(),
            },
            "properties": {
                "category": category,
                "symbol": self.symbol,
                "remediation": remediation,
            },
        }


def normalize_uri(uri: str) -> str:
    clean = uri.replace("\\", "/").strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean


def normalize_context(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text.strip())
    return collapsed[:160]


def compute_result_fingerprint(result: Dict[str, Any]) -> str:
    partial = result.get("partialFingerprints")
    if isinstance(partial, dict):
        existing = partial.get("solguard/v1") or partial.get("primaryLocationLineHash")
        if isinstance(existing, str) and existing.strip():
            return existing.strip()

    rule_id = str(result.get("ruleId", "UNKNOWN"))
    uri = ""
    snippet = ""
    start_line = 1
    locations = result.get("locations")
    if isinstance(locations, list) and locations:
        phys = locations[0].get("physicalLocation", {})
        if isinstance(phys, dict):
            art = phys.get("artifactLocation", {})
            if isinstance(art, dict):
                uri = normalize_uri(str(art.get("uri", "")))
            region = phys.get("region", {})
            if isinstance(region, dict):
                start_line = int(region.get("startLine", 1) or 1)
                snip = region.get("snippet", {})
                if isinstance(snip, dict):
                    snippet = str(snip.get("text", ""))
    props = result.get("properties")
    symbol = str(props.get("symbol", "")) if isinstance(props, dict) else ""
    context = normalize_context(symbol or snippet or f"line:{start_line}")
    raw = f"{rule_id}|{uri}|{context}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def build_sarif_report(
    findings: Sequence[Finding],
    rules: Sequence[SecurityRule],
    tool_name: str = __tool_name__,
    tool_version: str = __version__,
    info_uri: str = __info_uri__,
) -> Dict[str, Any]:
    rule_descriptors = [r.to_sarif_descriptor() for r in rules]
    results = [f.to_sarif_result() for f in findings]
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": info_uri,
                        "rules": rule_descriptors,
                    }
                },
                "results": results,
            }
        ],
    }


def validate_sarif(report: Any) -> List[str]:
    """Validate core SARIF 2.1.0 structural invariants. Returns a list of error strings (empty if valid)."""
    errors: List[str] = []
    if not isinstance(report, dict):
        return ["SARIF root must be a JSON object."]

    if report.get("version") != SARIF_VERSION:
        errors.append(f"SARIF version must be '{SARIF_VERSION}', got {report.get('version')!r}.")

    schema = report.get("$schema")
    if not isinstance(schema, str) or "sarif" not in schema.lower():
        errors.append("SARIF '$schema' must be a valid SARIF schema URI string.")

    runs = report.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        errors.append("SARIF 'runs' must be a non-empty list.")
        return errors

    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            errors.append(f"runs[{run_idx}] must be an object.")
            continue
        tool = run.get("tool")
        if not isinstance(tool, dict) or not isinstance(tool.get("driver"), dict):
            errors.append(f"runs[{run_idx}].tool.driver must be an object.")
        else:
            driver = tool["driver"]
            if not isinstance(driver.get("name"), str) or not driver["name"].strip():
                errors.append(f"runs[{run_idx}].tool.driver.name must be a non-empty string.")
            rules = driver.get("rules")
            if rules is not None and not isinstance(rules, list):
                errors.append(f"runs[{run_idx}].tool.driver.rules must be a list when present.")

        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"runs[{run_idx}].results must be a list.")
            continue

        for res_idx, res in enumerate(results):
            if not isinstance(res, dict):
                errors.append(f"runs[{run_idx}].results[{res_idx}] must be an object.")
                continue
            if not isinstance(res.get("ruleId"), str) or not res["ruleId"].strip():
                errors.append(f"runs[{run_idx}].results[{res_idx}].ruleId must be a non-empty string.")
            level = res.get("level", "warning")
            if level not in VALID_LEVELS:
                errors.append(f"runs[{run_idx}].results[{res_idx}].level invalid: {level!r}.")
            msg = res.get("message")
            if not isinstance(msg, dict) or not isinstance(msg.get("text"), str):
                errors.append(f"runs[{run_idx}].results[{res_idx}].message.text must be a string.")
            locs = res.get("locations")
            if not isinstance(locs, list) or not locs:
                errors.append(f"runs[{run_idx}].results[{res_idx}].locations must be a non-empty list.")
            else:
                phys = locs[0].get("physicalLocation") if isinstance(locs[0], dict) else None
                if not isinstance(phys, dict):
                    errors.append(f"runs[{run_idx}].results[{res_idx}].locations[0].physicalLocation missing.")
                else:
                    art = phys.get("artifactLocation")
                    reg = phys.get("region")
                    if not isinstance(art, dict) or not isinstance(art.get("uri"), str):
                        errors.append(
                            f"runs[{run_idx}].results[{res_idx}].locations[0].physicalLocation.artifactLocation.uri missing."
                        )
                    if not isinstance(reg, dict) or not isinstance(reg.get("startLine"), int) or reg["startLine"] < 1:
                        errors.append(
                            f"runs[{run_idx}].results[{res_idx}].locations[0].physicalLocation.region.startLine must be >= 1."
                        )

    return errors


def merge_sarif_reports(reports: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge multiple SARIF 2.1.0 documents into a single validated multi-run SARIF document."""
    merged_runs: List[Dict[str, Any]] = []
    for idx, rep in enumerate(reports):
        errs = validate_sarif(rep)
        if errs:
            raise ValueError(f"Input SARIF report #{idx} failed validation: {'; '.join(errs)}")
        for run in rep["runs"]:
            merged_runs.append(run)
    if not merged_runs:
        raise ValueError("Cannot merge zero SARIF runs.")
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": merged_runs,
    }


def extract_results_with_tool(report: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    items: List[Tuple[str, Dict[str, Any]]] = []
    for run in report.get("runs", []):
        tool_name = str(run.get("tool", {}).get("driver", {}).get("name", "unknown"))
        for res in run.get("results", []):
            items.append((tool_name, res))
    return items


def format_markdown_table(findings: Sequence[Finding]) -> str:
    if not findings:
        return "## SolGuard-SARIF Scan Summary\n\nNo security findings detected.\n"
    lines = [
        "## SolGuard-SARIF Scan Summary",
        "",
        f"Total findings: **{len(findings)}**",
        "",
        "| Rule | Severity | Category | Location | Message |",
        "| --- | :---: | --- | --- | --- |",
    ]
    for f in findings:
        msg = f.message.replace("|", "\\|").replace("\n", " ")
        loc = f"`{normalize_uri(f.file_path)}:{f.start_line}`"
        lines.append(f"| `{f.rule_id}` | **{f.level.upper()}** | {f.category} | {loc} | {msg} |")
    lines.append("")
    return "\n".join(lines)


def format_github_annotations(results: Iterable[Dict[str, Any]]) -> str:
    """Emit GitHub Actions workflow command annotations (::error / ::warning / ::notice)."""
    lines: List[str] = []
    for res in results:
        level = str(res.get("level", "warning"))
        gha_level = "error" if level == "error" else ("warning" if level == "warning" else "notice")
        rule_id = str(res.get("ruleId", "SOL-UNKNOWN"))
        msg = str(res.get("message", {}).get("text", "")).replace("\r", " ").replace("\n", " ")
        uri = ""
        line = 1
        locs = res.get("locations") or []
        if locs and isinstance(locs[0], dict):
            phys = locs[0].get("physicalLocation", {})
            uri = normalize_uri(str(phys.get("artifactLocation", {}).get("uri", "")))
            line = int(phys.get("region", {}).get("startLine", 1) or 1)
        lines.append(f"::{gha_level} file={uri},line={line},title={rule_id}::{msg}")
    return "\n".join(lines) + ("\n" if lines else "")
