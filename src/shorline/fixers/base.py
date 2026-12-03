"""Fixer protocol and patch/apply/branch plumbing. Fixers only touch config files."""

from __future__ import annotations

import difflib
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

COMMENT_TLS = "shorline: hybrid PQ key exchange; requires OpenSSL >= 3.5 or BoringSSL/AWS-LC"
COMMENT_SSH = (
    "shorline: post-quantum hybrid key exchange first; mlkem768x25519-sha256 needs OpenSSH >= 9.9"
)


class Fixer(Protocol):
    name: str
    rule_ids: frozenset[str]
    runtime_note: str

    def fix(self, text: str) -> str: ...


@dataclass
class FileFix:
    path: str  # repo-relative
    fixer: str
    before: str
    after: str
    runtime_note: str

    @property
    def changed(self) -> bool:
        return self.before != self.after

    def diff(self) -> str:
        return "".join(
            difflib.unified_diff(
                self.before.splitlines(keepends=True),
                self.after.splitlines(keepends=True),
                fromfile=f"a/{self.path}",
                tofile=f"b/{self.path}",
            )
        )


def leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def line_ending(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def write_patch(fixes: list[FileFix], out: Path) -> str:
    patch = "".join(f.diff() for f in fixes if f.changed)
    out.write_text(patch, "utf-8")
    return patch


def apply_fixes(root: Path, fixes: list[FileFix]) -> list[str]:
    written = []
    for f in fixes:
        if f.changed:
            p = root / f.path
            with p.open("w", encoding="utf-8", newline="") as fh:
                fh.write(f.after)
            written.append(f.path)
    return written


class GitError(RuntimeError):
    pass


BRANCH = "shorline/pq-fixes"
COMMIT_MSG = "shorline: enable hybrid post-quantum key exchange"


def _git(root: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise GitError(r.stderr.strip() or f"git {' '.join(args)} failed")
    return r.stdout


def apply_on_branch(root: Path, fixes: list[FileFix]) -> str:
    """Create branch shorline/pq-fixes, apply and commit. Never pushes."""
    top = Path(_git(root, "rev-parse", "--show-toplevel").strip())
    if _git(top, "status", "--porcelain").strip():
        raise GitError("working tree is not clean; commit or stash first")
    _git(top, "checkout", "-b", BRANCH)
    written = apply_fixes(root, fixes)
    if not written:
        return BRANCH
    rel = [str((root / w).resolve().relative_to(top)) for w in written]
    _git(top, "add", "--", *rel)
    _git(top, "commit", "-q", "-m", COMMIT_MSG)
    return BRANCH
