"""Config fixers (``--fix``). Code changes are advice only, never automated."""

from __future__ import annotations

from pathlib import Path

from shorline.fixers.base import FileFix, Fixer
from shorline.fixers.nginx import NginxFixer
from shorline.fixers.openssl_cnf import HaproxyFixer, OpensslCnfFixer
from shorline.fixers.sshd import SshdFixer
from shorline.fixers.terraform import TerraformFixer
from shorline.models import Finding

FIXERS: list[Fixer] = [
    NginxFixer(),
    SshdFixer(),
    OpensslCnfFixer(),
    HaproxyFixer(),
    TerraformFixer(),
]


def fixer_for(rule_id: str) -> Fixer | None:
    for f in FIXERS:
        if rule_id in f.rule_ids:
            return f
    return None


def plan_fixes(root: Path, findings: list[Finding]) -> list[FileFix]:
    """Build one FileFix per (file, fixer) for findings that have an automatic fix."""
    base = root if root.is_dir() else root.parent
    seen: set[tuple[str, str]] = set()
    fixes: list[FileFix] = []
    for f in findings:
        if not f.fix_available or not f.path:
            continue
        fixer = fixer_for(f.rule_id)
        if fixer is None or (f.path, fixer.name) in seen:
            continue
        seen.add((f.path, fixer.name))
        p = base / f.path
        try:
            with p.open("r", encoding="utf-8", newline="") as fh:
                before = fh.read()
        except (OSError, UnicodeDecodeError):
            continue
        after = fixer.fix(before)
        fixes.append(FileFix(f.path, fixer.name, before, after, fixer.runtime_note))
    return [x for x in fixes if x.changed]
