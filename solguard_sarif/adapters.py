"""Adapters normalizing cargo-audit JSON and cargo-clippy JSONL into schema-valid SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from solguard_sarif.sarif import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    compute_result_fingerprint,
    normalize_uri,
)


def _cargo_audit_level(cvss: Optional[str], kind: str = "vulnerability") -> str:
    if kind != "vulnerability":
        return "warning"
    if not cvss:
        return "error"
    low = str(cvss).lower()
    if "critical" in low or "high" in low:
        return "error"
    if "medium" in low:
        return "warning"
    # CVSS numeric score check if present
    try:
        score = float(low)
        if score >= 7.0:
            return "error"
        if score >= 4.0:
            return "warning"
        return "note"
    except ValueError:
        return "error"


def convert_cargo_audit_to_sarif(
    audit_data: Dict[str, Any],
    lockfile_uri: str = "Cargo.lock",
) -> Dict[str, Any]:
    """Convert `cargo audit --json` output into a SARIF 2.1.0 document."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    vulns = audit_data.get("vulnerabilities", {})
    vuln_list = vulns.get("list", []) if isinstance(vulns, dict) else []

    for item in vuln_list:
        if not isinstance(item, dict):
            continue
        advisory = item.get("advisory") or {}
        pkg = item.get("package") or {}
        versions = item.get("versions") or {}

        adv_id = str(advisory.get("id") or "RUSTSEC-UNKNOWN")
        title = str(advisory.get("title") or "RustSec vulnerability")
        desc = str(advisory.get("description") or title)
        url = str(advisory.get("url") or f"https://rustsec.org/advisories/{adv_id}.html")
        pkg_name = str(pkg.get("name") or "unknown-crate")
        pkg_ver = str(pkg.get("version") or "0.0.0")
        patched = versions.get("patched") or []
        level = _cargo_audit_level(advisory.get("cvss"), kind="vulnerability")

        if adv_id not in rules_map:
            rules_map[adv_id] = {
                "id": adv_id,
                "name": adv_id.replace("-", "_"),
                "shortDescription": {"text": title},
                "fullDescription": {"text": desc},
                "helpUri": url,
                "defaultConfiguration": {"level": level},
                "properties": {"category": "SupplyChain", "tags": ["rust", "cargo-audit", "rustsec"]},
            }

        patched_str = ", ".join(str(p) for p in patched) if patched else "none listed"
        msg = f"{pkg_name} {pkg_ver}: {title} (patched: {patched_str})"
        res: Dict[str, Any] = {
            "ruleId": adv_id,
            "level": level,
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": normalize_uri(lockfile_uri)},
                        "region": {
                            "startLine": 1,
                            "snippet": {"text": f'{pkg_name} = "{pkg_ver}"'},
                        },
                    }
                }
            ],
            "properties": {
                "category": "SupplyChain",
                "symbol": f"{pkg_name}@{pkg_ver}",
                "package": pkg_name,
                "version": pkg_ver,
            },
        }
        res["partialFingerprints"] = {"solguard/v1": compute_result_fingerprint(res)}
        results.append(res)

    # Also capture cargo-audit warnings (unmaintained, unsound, yanked)
    warnings = audit_data.get("warnings") or {}
    if isinstance(warnings, dict):
        for warn_kind, entries in warnings.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                advisory = entry.get("advisory") or {}
                pkg = entry.get("package") or {}
                pkg_name = str(pkg.get("name") or "unknown-crate")
                pkg_ver = str(pkg.get("version") or "0.0.0")
                adv_id = str(advisory.get("id") or f"CARGO-AUDIT-{str(warn_kind).upper()}")
                title = str(advisory.get("title") or f"Crate warning: {warn_kind}")
                if adv_id not in rules_map:
                    rules_map[adv_id] = {
                        "id": adv_id,
                        "name": adv_id.replace("-", "_"),
                        "shortDescription": {"text": title},
                        "defaultConfiguration": {"level": "warning"},
                        "properties": {"category": "SupplyChain", "tags": ["rust", "cargo-audit", str(warn_kind)]},
                    }
                res = {
                    "ruleId": adv_id,
                    "level": "warning",
                    "message": {"text": f"{pkg_name} {pkg_ver} ({warn_kind}): {title}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": normalize_uri(lockfile_uri)},
                                "region": {
                                    "startLine": 1,
                                    "snippet": {"text": f'{pkg_name} = "{pkg_ver}"'},
                                },
                            }
                        }
                    ],
                    "properties": {
                        "category": "SupplyChain",
                        "symbol": f"{pkg_name}@{pkg_ver}",
                    },
                }
                res["partialFingerprints"] = {"solguard/v1": compute_result_fingerprint(res)}
                results.append(res)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cargo-audit",
                        "version": str(audit_data.get("database", {}).get("advisory-count", "unknown")),
                        "informationUri": "https://rustsec.org/",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _clippy_level(level: str) -> str:
    low = level.lower()
    if low in ("error", "ice", "failure-note"):
        return "error"
    if low == "warning":
        return "warning"
    return "note"


def convert_cargo_clippy_to_sarif(raw_jsonl: str) -> Dict[str, Any]:
    """Convert `cargo clippy --message-format=json` JSONL output into SARIF 2.1.0."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for raw_line in raw_jsonl.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("reason") != "compiler-message":
            continue

        msg_obj = obj.get("message")
        if not isinstance(msg_obj, dict):
            continue
        code_obj = msg_obj.get("code")
        rule_id = (
            str(code_obj.get("code"))
            if isinstance(code_obj, dict) and code_obj.get("code")
            else "rustc::diagnostic"
        )
        level = _clippy_level(str(msg_obj.get("level", "warning")))
        text = str(msg_obj.get("message") or "").strip()
        spans = msg_obj.get("spans") or []
        primary = next((s for s in spans if isinstance(s, dict) and s.get("is_primary")), None)
        if primary is None and spans and isinstance(spans[0], dict):
            primary = spans[0]
        if primary is None:
            continue

        file_uri = normalize_uri(str(primary.get("file_name") or "src/lib.rs"))
        start_line = max(1, int(primary.get("line_start") or 1))
        snippet_text = ""
        span_text = primary.get("text")
        if isinstance(span_text, list) and span_text and isinstance(span_text[0], dict):
            snippet_text = str(span_text[0].get("text") or "").strip()

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("::", "_"),
                "shortDescription": {"text": text or rule_id},
                "defaultConfiguration": {"level": level},
                "properties": {"category": "RustClippy", "tags": ["rust", "cargo-clippy"]},
            }

        region: Dict[str, Any] = {"startLine": start_line}
        if snippet_text:
            region["snippet"] = {"text": snippet_text}

        res: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_uri},
                        "region": region,
                    }
                }
            ],
            "properties": {
                "category": "RustClippy",
                "symbol": snippet_text[:80] if snippet_text else f"line:{start_line}",
            },
        }
        res["partialFingerprints"] = {"solguard/v1": compute_result_fingerprint(res)}
        results.append(res)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cargo-clippy",
                        "version": "1.0",
                        "informationUri": "https://rust-lang.github.io/rust-clippy/",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
