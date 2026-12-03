"""AST helpers for Python: resolve imports and report fully-qualified call names.

``CodeRulesDetector`` uses this for Python rules that declare ``ast:`` globs. On a
SyntaxError it falls back to the rule's regex ``patterns``.
"""

from __future__ import annotations

import ast
import warnings
from dataclasses import dataclass


@dataclass(frozen=True)
class CallSite:
    name: str  # fully-qualified dotted name, e.g. cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key
    line: int
    col: int


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


class _Collector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.calls: list[tuple[str, int, int]] = []

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:
                top = a.name.split(".")[0]
                self.aliases.setdefault(top, top)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is None or node.level:
            # Relative imports can't be resolved to a known library.
            return
        for a in node.names:
            if a.name == "*":
                continue
            self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        if name:
            self.calls.append((name, node.lineno, node.col_offset + 1))
        self.generic_visit(node)


def call_sites(source: str) -> list[CallSite] | None:
    """Return resolved call sites, or None if the source doesn't parse."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    c = _Collector()
    c.visit(tree)
    out = []
    for name, line, col in c.calls:
        head, _, rest = name.partition(".")
        full = c.aliases[head] + ("." + rest if rest else "") if head in c.aliases else name
        out.append(CallSite(full, line, col))
    return out
