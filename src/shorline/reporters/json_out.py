"""JSON report. Schema: docs/schema/report.schema.json."""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from shorline import __version__
from shorline.models import ScanResult
from shorline.reporters import summary

SCHEMA_VERSION = "1"


def report_dict(result: ScanResult) -> dict[str, Any]:
    return {
        "tool": "shorline",
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
        "scanned_path": result.scanned_path,
        "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "score": result.score,
        "grade": result.grade,
        "files_scanned": result.files_scanned,
        "suppressed": result.suppressed,
        "summary": summary(result.findings),
        "findings": [f.to_dict() for f in result.findings],
        "warnings": list(result.warnings),
    }


def render_json(result: ScanResult) -> str:
    return json.dumps(report_dict(result), indent=2, sort_keys=False) + "\n"
