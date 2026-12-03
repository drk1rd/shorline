"""Rich terminal output."""

from __future__ import annotations

import io
import os
from dataclasses import dataclass
from typing import IO

from rich.console import Console
from rich.table import Table
from rich.text import Text

from shorline import __version__
from shorline.models import Category, Finding, ScanResult, Severity

SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "bold red"}
SECTIONS = [
    (Category.SECRET, "SECRETS (rotate now)", "●", "bold red"),
    (Category.QUANTUM_VULNERABLE, "QUANTUM-VULNERABLE (must migrate)", "●", "red"),
    (Category.CLASSICAL_WEAK, "CLASSICAL-WEAK (hygiene)", "●", "yellow"),
    (Category.NOT_AGILE, "NOT AGILE (hard-coded algorithm, harder to swap later)", "○", "yellow"),
    (Category.INFO, "NOTES", "·", "dim"),
    (Category.PQ_READY, "ALREADY PQ-READY ✓", "✓", "green"),
]


@dataclass
class Row:
    rule_id: str
    title: str
    where: str
    count: int
    severity: str
    sev: Severity


def _where(f: Finding) -> str:
    if f.target:
        return f.target
    if not f.location:
        return ""
    w = f.location.path
    if f.location.line:
        w += f":{f.location.line}"
    exp = f.details.get("not_after") if f.primitive == "certificate" else None
    if exp:
        w += f" (exp {str(exp)[:4]})"
    return w


def group_rows(findings: list[Finding]) -> list[Row]:
    rows: dict[tuple[str, str], Row] = {}
    for f in findings:
        key = (f.rule_id, f.title)
        r = rows.get(key)
        if r is None:
            rows[key] = Row(f.rule_id, f.title, _where(f), 1, f.severity.value, f.severity)
        else:
            r.count += 1
            if f.severity.rank > r.sev.rank:
                r.sev, r.severity = f.severity, f.severity.value
    return sorted(rows.values(), key=lambda r: (-r.sev.rank, r.where))


def score_bar(score: int, width: int = 20) -> str:
    filled = round(score / 100 * width)
    return "█" * filled + "░" * (width - filled)


def make_console(
    file: IO[str] | None = None, *, color: bool | None = None, width: int | None = None
) -> Console:
    no_color = bool(os.environ.get("NO_COLOR"))
    return Console(
        file=file,
        no_color=no_color or color is False,
        force_terminal=color if color is not None else None,
        highlight=False,
        width=width,
        soft_wrap=False,
    )


def print_report(
    result: ScanResult,
    console: Console,
    *,
    quiet: bool = False,
    display_path: str | None = None,
    fixable: int = 0,
    show_notes: bool = False,
) -> None:
    findings = result.findings
    grade_style = GRADE_STYLE.get(result.grade, "bold")
    if quiet:
        counts = {c: sum(1 for f in findings if f.category == c) for c, *_ in SECTIONS}
        console.print(
            f"shorline: score {result.score}/100 grade {result.grade} | "
            f"vulnerable {counts[Category.QUANTUM_VULNERABLE]} | secrets {counts[Category.SECRET]} | "
            f"not-agile {counts[Category.NOT_AGILE]} | pq-ready {counts[Category.PQ_READY]}",
            soft_wrap=True,
            markup=False,
        )
        return
    console.print()
    console.print(
        Text.assemble(
            (f" shorline {__version__}", "bold"),
            f" — post-quantum readiness scan of {display_path or result.scanned_path}",
        )
    )
    console.print()
    console.print(
        Text.assemble(
            " Score: ",
            (f"{result.score}/100", grade_style),
            "  ",
            (score_bar(result.score), grade_style),
            "  ",
            (f"Grade {result.grade}", grade_style),
        )
    )
    sections = []
    notes = 0
    for cat, title, bullet, _style in SECTIONS:
        rows = group_rows([f for f in findings if f.category == cat])
        if cat == Category.INFO and not show_notes:
            notes = len(rows)
            continue
        if rows:
            sections.append((cat, title, bullet, rows))
    all_rows = [r for *_, rows in sections for r in rows]
    w_title = min(
        56,
        max([len(r.title) + 4 for r in all_rows] + [len(t) + 1 for _, t, _, _ in sections] or [20]),
    )
    w_where = min(44, max([len(r.where) for r in all_rows] or [10]))
    for cat, title, bullet, rows in sections:
        console.print()
        table = Table(
            box=None,
            show_header=True,
            header_style="bold",
            pad_edge=False,
            padding=(0, 1),
            expand=False,
        )
        table.add_column(f" {title}", no_wrap=True, overflow="ellipsis", width=w_title)
        table.add_column("", no_wrap=True, overflow="ellipsis", width=w_where)
        table.add_column("count", justify="right", width=5)
        for r in rows:
            sev_style = SEV_STYLE[r.sev] if cat != Category.PQ_READY else "green"
            table.add_row(
                Text.assemble("  ", (bullet, sev_style), " ", r.title),
                Text(r.where, style="dim"),
                str(r.count),
            )
        console.print(table)
    if notes:
        console.print()
        console.print(
            f" [dim]{notes} informational note(s) hidden (library defaults, config-dependent libraries); use --all or --format json.[/dim]"
        )
    if not findings:
        console.print()
        console.print(" [green]No RSA / elliptic-curve usage found.[/green]")
    console.print()
    first_vuln = next(
        (f for f in findings if f.category in (Category.QUANTUM_VULNERABLE, Category.SECRET)), None
    )
    steps = []
    if fixable:
        steps.append(
            f"shorline scan . --fix   ({fixable} config fix{'es' if fixable != 1 else ''} available)"
        )
    if first_vuln:
        steps.append(f"shorline explain {first_vuln.rule_id}")
    if steps:
        console.print(" Next steps:  " + steps[0])
        for s in steps[1:]:
            console.print("              " + s)
    if result.suppressed:
        console.print(
            f" [dim]{result.suppressed} finding(s) suppressed by inline comments or baseline.[/dim]"
        )
    for w in result.warnings:
        console.print(f" [yellow]warning:[/yellow] {w}")
    console.print(
        f" [dim]{result.files_scanned} files scanned in {result.duration_s:.2f}s. The score is a motivator, not a certification.[/dim]"
    )
    console.print()


def render_terminal_text(result: ScanResult, **kw: object) -> str:
    buf = io.StringIO()
    console = make_console(buf, color=False, width=120)
    print_report(result, console, **kw)  # type: ignore[arg-type]
    return buf.getvalue()
