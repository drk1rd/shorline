"""Output formats."""

from __future__ import annotations

from collections import Counter
from typing import Any

from shorline.models import Finding, ScanResult

FORMATS = ("terminal", "json", "sarif", "cbom", "markdown")


def summary(findings: list[Finding]) -> dict[str, Any]:
    return {
        "total": len(findings),
        "by_category": dict(sorted(Counter(f.category.value for f in findings).items())),
        "by_severity": dict(sorted(Counter(f.severity.value for f in findings).items())),
    }


def render(result: ScanResult, fmt: str, **kw: Any) -> str:
    if fmt == "json":
        from shorline.reporters.json_out import render_json

        return render_json(result)
    if fmt == "sarif":
        from shorline.reporters.sarif import render_sarif

        return render_sarif(result)
    if fmt == "cbom":
        from shorline.reporters.cbom import render_cbom

        return render_cbom(result)
    if fmt == "markdown":
        from shorline.reporters.markdown import render_markdown

        return render_markdown(result)
    if fmt == "terminal":
        from shorline.reporters.terminal import render_terminal_text

        return render_terminal_text(result, **kw)
    raise ValueError(f"unknown format {fmt}")
