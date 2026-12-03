"""File discovery: respects .gitignore/.shorlineignore, skips binaries, vendored and large files."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pathspec

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        "dist",
        "build",
        ".venv",
        "venv",
        "__pycache__",
        "target",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".idea",
        ".gradle",
    }
)

# Binary files we still want to read (DER certs/keys and key stores).
BINARY_OK_EXT = frozenset({".der", ".cer", ".crt", ".p12", ".pfx", ".jks", ".key"})

SNIFF_BYTES = 8192


@dataclass(frozen=True)
class WalkedFile:
    abs_path: Path
    rel_path: str  # POSIX, relative to the scan root


def _load_spec(root: Path, names: tuple[str, ...]) -> pathspec.GitIgnoreSpec | None:
    lines: list[str] = []
    for name in names:
        p = root / name
        if p.is_file():
            try:
                lines.extend(p.read_text("utf-8", errors="replace").splitlines())
            except OSError:
                continue
    if not lines:
        return None
    return pathspec.GitIgnoreSpec.from_lines(lines)


def is_binary(head: bytes) -> bool:
    return b"\x00" in head[:SNIFF_BYTES]


class Walker:
    def __init__(
        self,
        root: Path,
        *,
        max_file_size: int,
        exclude: list[str] | None = None,
    ) -> None:
        self.root = root
        self.max_file_size = max_file_size
        self.ignore = _load_spec(root, (".gitignore", ".shorlineignore"))
        self.exclude = pathspec.GitIgnoreSpec.from_lines(exclude) if exclude else None
        self.skipped_large = 0

    def _ignored(self, rel: str, is_dir: bool) -> bool:
        probe = rel + "/" if is_dir else rel
        if self.ignore is not None and self.ignore.match_file(probe):
            return True
        return self.exclude is not None and self.exclude.match_file(probe)

    def __iter__(self) -> Iterator[WalkedFile]:
        if self.root.is_file():
            yield WalkedFile(self.root, self.root.name)
            return
        for dirpath, dirnames, filenames in os.walk(self.root):
            d = Path(dirpath)
            rel_dir = d.relative_to(self.root).as_posix()
            rel_dir = "" if rel_dir == "." else rel_dir
            keep = []
            for name in sorted(dirnames):
                if name in SKIP_DIRS:
                    continue
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if self._ignored(rel, True):
                    continue
                if (d / name).is_symlink():
                    continue
                keep.append(name)
            dirnames[:] = keep
            for name in sorted(filenames):
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if self._ignored(rel, False):
                    continue
                p = d / name
                if p.is_symlink():
                    continue
                try:
                    size = p.stat().st_size
                except OSError:
                    continue
                if size > self.max_file_size:
                    self.skipped_large += 1
                    continue
                yield WalkedFile(p, rel)


def read_file(wf: WalkedFile) -> bytes | None:
    """Read a file, returning None for binaries we don't handle."""
    try:
        data = wf.abs_path.read_bytes()
    except OSError:
        return None
    if is_binary(data) and wf.abs_path.suffix.lower() not in BINARY_OK_EXT:
        return None
    return data
