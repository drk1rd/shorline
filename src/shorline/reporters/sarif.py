"""SARIF 2.1.0 for GitHub code scanning."""

from __future__ import annotations

import json
from typing import Any

from shorline import DOCS_URL, REPO_URL, __version__
from shorline.models import Category, Finding, ScanResult, Severity

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}


def guide_url(guide: str | None) -> str:
    return f"{DOCS_URL}/migration-guides/{guide or 'hybrid-why'}.md"


def _rule(f: Finding) -> dict[str, Any]:
    tags = ["security", "cryptography", "post-quantum", f.category.value]
    return {
        "id": f.rule_id,
        "name": f.rule_id.replace("-", ""),
        "shortDescription": {"text": f.title if f.detector == "code-rules" else _catalog_title(f)},
        "fullDescription": {"text": f.remediation or f.title},
        "helpUri": guide_url(f.guide),
        "help": {
            "text": f.remediation,
            "markdown": f"{f.remediation}\n\nSee [migration guide]({guide_url(f.guide)}).",
        },
        "defaultConfiguration": {"level": LEVEL[f.severity]},
        "properties": {
            "tags": tags,
            "security-severity": SECURITY_SEVERITY[f.severity],
            "precision": f.confidence,
        },
    }


def _catalog_title(f: Finding) -> str:
    from shorline.catalog import CATALOG

    r = CATALOG.get(f.rule_id)
    return r.title if r else f.title


def _result(f: Finding, rule_index: int) -> dict[str, Any]:
    msg = f.title
    if f.target:
        msg = f"{f.target}: {msg}"
    res: dict[str, Any] = {
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": LEVEL[f.severity],
        "message": {"text": f"{msg}. {f.remediation}".strip()},
        "partialFingerprints": {"shorline/v1": f.fingerprint},
        "properties": {
            "category": f.category.value,
            "algorithm": f.algorithm,
            "confidence": f.confidence,
            "tags": list(f.tags),
        },
    }
    if f.location and f.location.path:
        region: dict[str, Any] = {}
        if f.location.line:
            region["startLine"] = f.location.line
            if f.location.column:
                region["startColumn"] = f.location.column
        phys: dict[str, Any] = {
            "artifactLocation": {"uri": f.location.path, "uriBaseId": "%SRCROOT%"}
        }
        if region:
            phys["region"] = region
        res["locations"] = [{"physicalLocation": phys}]
    return res


def sarif_dict(result: ScanResult) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results = []
    for f in result.findings:
        if f.category == Category.PQ_READY:
            continue  # positive signals are not alerts
        if f.rule_id not in index:
            index[f.rule_id] = len(rules)
            rules.append(_rule(f))
        if f.location is None or not f.location.path:
            continue  # SARIF results for code scanning need a file location
        results.append(_result(f, index[f.rule_id]))
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "shorline",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": REPO_URL,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    return json.dumps(sarif_dict(result), indent=2) + "\n"
