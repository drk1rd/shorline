"""Detector protocol and helpers shared by detectors."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePosixPath
from typing import Protocol, runtime_checkable

from shorline.models import Finding

# Paths handed to detectors are repo-relative POSIX paths.
RelPath = PurePosixPath


@runtime_checkable
class Detector(Protocol):
    name: str

    def applies_to(self, path: RelPath) -> bool: ...

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]: ...


def decode(content: bytes) -> str:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return content.decode("latin-1")


_TEST_DIRS = {"test", "tests", "spec", "specs", "__tests__", "testdata"}
_TEST_FILE = re.compile(
    r"(_test\.go|\.test\.[cm]?[jt]sx?|\.spec\.[cm]?[jt]sx?|^test_.*\.py|_test\.py|Test\.java|Tests?\.cs|_spec\.rb)$"
)


def is_test_path(path: str) -> bool:
    p = PurePosixPath(path)
    if any(part in _TEST_DIRS for part in p.parts[:-1]):
        return True
    return bool(_TEST_FILE.search(p.name))


_COMMENT_PREFIX = re.compile(r"^\s*(#|//|/\*|\*|--|;|<!--)")


def in_comment(line: str, col: int) -> bool:
    """Cheap check: is the text at ``col`` inside a single-line comment?"""
    if _COMMENT_PREFIX.match(line):
        return True
    before = line[:col]
    # Strip string literals crudely so "http://" inside a string isn't a comment.
    stripped = re.sub(r"'[^']*'|\"[^\"]*\"", "", before)
    return "//" in stripped or " #" in stripped or stripped.startswith("#") or "/*" in stripped


def line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    start = text.rfind("\n", 0, offset) + 1
    return line, offset - start + 1
