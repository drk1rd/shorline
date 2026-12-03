"""shields.io badge: static URL (no hosted service) and endpoint JSON."""

from __future__ import annotations

import json
from urllib.parse import quote

from shorline import REPO_URL

COLORS = {"A": "brightgreen", "B": "yellowgreen", "C": "yellow", "D": "orange", "F": "red"}
LABEL = "PQ readiness"


def _shields_escape(s: str) -> str:
    return quote(s.replace("-", "--").replace("_", "__"), safe="")


def badge_url(score: int, grade: str) -> str:
    return f"https://img.shields.io/badge/{_shields_escape(LABEL)}-{_shields_escape(f'{grade} {score}')}-{COLORS.get(grade, 'lightgrey')}"


def badge_markdown(score: int, grade: str, link: str = REPO_URL) -> str:
    return f"[![{LABEL}: {grade} {score}]({badge_url(score, grade)})]({link})"


def endpoint_json(score: int, grade: str) -> str:
    return (
        json.dumps(
            {
                "schemaVersion": 1,
                "label": LABEL,
                "message": f"{grade} {score}",
                "color": COLORS.get(grade, "lightgrey"),
            },
            indent=2,
        )
        + "\n"
    )
