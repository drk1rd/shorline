"""Render docs/assets/demo.svg: a real `shorline scan` of tests/fixtures/mixed-repo.

Usage: python scripts/gen_demo.py
"""

from __future__ import annotations

import io
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import MONOKAI

from shorline.config import load_config
from shorline.engine import scan_path
from shorline.fixers import plan_fixes
from shorline.reporters.terminal import print_report

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "mixed-repo"
OUT = ROOT / "docs" / "assets" / "demo.svg"


def main() -> None:
    result = scan_path(FIXTURE, load_config(FIXTURE))
    console = Console(
        file=io.StringIO(), record=True, width=104, force_terminal=True, highlight=False
    )
    console.print("[bold green]$[/] shorline scan .", highlight=False)
    print_report(
        result,
        console,
        display_path="./my-app",
        fixable=len(plan_fixes(FIXTURE, result.findings)),
    )
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(console.export_svg(title="shorline scan .", theme=MONOKAI), "utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
