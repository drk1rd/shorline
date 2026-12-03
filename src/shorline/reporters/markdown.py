"""Compact markdown for PR comments and $GITHUB_STEP_SUMMARY."""

from __future__ import annotations

from shorline import __version__
from shorline.models import Category, ScanResult
from shorline.reporters.badge import badge_url
from shorline.reporters.terminal import group_rows

SECTIONS = [
    (Category.SECRET, "Secrets (rotate now)"),
    (Category.QUANTUM_VULNERABLE, "Quantum-vulnerable (must migrate)"),
    (Category.CLASSICAL_WEAK, "Classical-weak"),
    (Category.NOT_AGILE, "Not agile"),
    (Category.PQ_READY, "Already PQ-ready"),
]


def _esc(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult, max_rows: int = 50) -> str:
    out = [
        f"## shorline {__version__}: post-quantum readiness",
        "",
        f"![PQ readiness]({badge_url(result.score, result.grade)})  **Score {result.score}/100, grade {result.grade}**"
        f" · {len(result.findings)} findings in {result.files_scanned} files",
        "",
    ]
    for cat, title in SECTIONS:
        rows = group_rows([f for f in result.findings if f.category == cat])
        if not rows:
            continue
        out += [
            f"### {title}",
            "",
            "| Severity | Finding | Location | Count | Rule |",
            "|---|---|---|---:|---|",
        ]
        for r in rows[:max_rows]:
            out.append(
                f"| {r.severity} | {_esc(r.title)} | `{_esc(r.where)}` | {r.count} | `{r.rule_id}` |"
            )
        if len(rows) > max_rows:
            out.append(f"| | … {len(rows) - max_rows} more | | | |")
        out.append("")
    out.append(
        "_The score is a motivator, not a certification. No public break of RSA or ECC has been demonstrated; migrating key exchange first protects against harvest-now-decrypt-later._"
    )
    return "\n".join(out) + "\n"
