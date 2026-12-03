"""Syntax awareness for code rules: tree-sitter contexts, Go imports and algorithm constants.

Three precision aids, each with a safe fallback:

- ``SyntaxIndex`` parses JavaScript, TypeScript, Go and Java with tree-sitter and answers
  "is this offset code, a comment, or inside a string?". Without tree-sitter (or for other
  languages) callers fall back to the line-based comment heuristic.
- ``go_imports`` resolves Go import paths to their local names, so ``r "crypto/rsa"`` aliases
  are followed and an unrelated local package called ``rsa`` is not.
- ``string_constants`` / ``substitute_constants`` implement data-flow-lite: a string constant
  defined once in a file (``const ALG = "RSA"``) is followed to the line that uses it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from typing import Any, Literal

Context = Literal["code", "comment", "string"]

# ------------------------------------------------------------------ tree-sitter

_EXT_LANG = {
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".java": "java",
}
_COMMENTS = {"comment", "line_comment", "block_comment", "html_comment"}
_STRINGS = {
    "string",
    "template_string",
    "regex",
    "interpreted_string_literal",
    "raw_string_literal",
    "rune_literal",
    "string_literal",
    "text_block",
    "character_literal",
}
_CODE_INSIDE_STRING = {"template_substitution"}
MAX_PARSE_BYTES = 1_000_000


def language_for(suffix: str) -> str | None:
    return _EXT_LANG.get(suffix.lower())


@cache
def _parser(lang: str) -> Any | None:
    """A cached tree-sitter parser for ``lang``, or None if tree-sitter is unavailable."""
    try:
        import tree_sitter as ts

        if lang == "javascript":
            import tree_sitter_javascript as mod

            cap = mod.language()
        elif lang in ("typescript", "tsx"):
            import tree_sitter_typescript as tsmod

            cap = tsmod.language_typescript() if lang == "typescript" else tsmod.language_tsx()
        elif lang == "go":
            import tree_sitter_go as gomod

            cap = gomod.language()
        elif lang == "java":
            import tree_sitter_java as jmod

            cap = jmod.language()
        else:
            return None
        return ts.Parser(ts.Language(cap))
    except Exception:  # ImportError, ABI mismatch: fall back to regex-only scanning
        return None


def available() -> bool:
    return _parser("javascript") is not None


class SyntaxIndex:
    """Classify character offsets of one source file as code, comment or string content."""

    def __init__(self, text: str, root: Any) -> None:
        self._text = text
        self._root = root
        self._ascii = text.isascii()

    @classmethod
    def build(cls, text: str, suffix: str) -> SyntaxIndex | None:
        lang = language_for(suffix)
        if lang is None:
            return None
        parser = _parser(lang)
        if parser is None:
            return None
        data = text.encode("utf-8")
        if len(data) > MAX_PARSE_BYTES:
            return None
        try:
            tree = parser.parse(data)
        except Exception:  # pragma: no cover - tree-sitter does not raise on bad input
            return None
        return cls(text, tree.root_node)

    def _byte(self, pos: int) -> int:
        return pos if self._ascii else len(self._text[:pos].encode("utf-8"))

    def context(self, pos: int) -> Context:
        """Context of the character at ``pos``. A match that starts on a string's opening
        quote counts as code (the rule matched the literal itself, e.g. ``"RS256"``)."""
        b = self._byte(pos)
        node = self._root.descendant_for_byte_range(b, b + 1)
        while node is not None:
            t = node.type
            if t in _COMMENTS:
                return "comment"
            if t in _CODE_INSIDE_STRING:
                return "code"
            if t in _STRINGS:
                return "string" if b > node.start_byte else "code"
            node = node.parent
        return "code"


# ------------------------------------------------------------------ Go imports

_GO_IMPORT_SINGLE = re.compile(r'^\s*import\s+(?:([\w.]+)\s+)?"([^"]+)"', re.M)
_GO_IMPORT_BLOCK = re.compile(r"^\s*import\s*\((.*?)\)", re.M | re.S)
_GO_IMPORT_LINE = re.compile(r'^\s*(?:([\w.]+)\s+)?"([^"]+)"', re.M)


def go_imports(text: str) -> dict[str, str] | None:
    """Map import path -> local name for a Go file; None if it has no import declarations
    (a snippet), in which case callers should not filter on imports."""
    found: dict[str, str] = {}
    for m in _GO_IMPORT_SINGLE.finditer(text):
        found[m.group(2)] = m.group(1) or m.group(2).rsplit("/", 1)[-1]
    for block in _GO_IMPORT_BLOCK.finditer(text):
        for m in _GO_IMPORT_LINE.finditer(block.group(1)):
            found[m.group(2)] = m.group(1) or m.group(2).rsplit("/", 1)[-1]
    return found or None


# ------------------------------------------------------------------ data-flow-lite

_CONST_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "js": [
        re.compile(
            r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?="
            r"\s*(['\"`])([^'\"`\n\\$]{1,64})\2"
        )
    ],
    "java": [
        re.compile(r"\b(?:final\s+)?String\s+([A-Za-z_]\w*)\s*=\s*(\")([^\"\n\\]{1,64})\""),
    ],
    "kotlin": [
        re.compile(
            r"\b(?:const\s+)?val\s+([A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*(\")([^\"\n\\$]{1,64})\""
        ),
    ],
    "go": [
        re.compile(r"\b(?:const|var)\s+([A-Za-z_]\w*)\s*(?:string\s*)?=\s*(\")([^\"\n\\]{1,64})\""),
        re.compile(r"^\s+([A-Za-z_]\w*)\s*(?:string\s*)?=\s*(\")([^\"\n\\]{1,64})\"", re.M),
    ],
}
_FAMILY = {
    ".js": "js",
    ".jsx": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".ts": "js",
    ".tsx": "js",
    ".mts": "js",
    ".cts": "js",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
}


@dataclass(frozen=True)
class Constant:
    name: str
    value: str
    quote: str
    line: int


def string_constants(text: str, suffix: str) -> dict[str, Constant]:
    """String constants assigned exactly once in the file."""
    family = _FAMILY.get(suffix.lower())
    if family is None:
        return {}
    hits: dict[str, list[Constant]] = {}
    for pat in _CONST_PATTERNS[family]:
        for m in pat.finditer(text):
            line = text.count("\n", 0, m.start(1)) + 1
            hits.setdefault(m.group(1), []).append(
                Constant(m.group(1), m.group(3), m.group(2), line)
            )
    out = {}
    for name, defs in hits.items():
        if len({(d.line, d.value) for d in defs}) != 1:
            continue
        # Reassigned later (``ALG = "..."``, ``ALG += ...``)? Then it is not a constant.
        reassigned = re.compile(rf"(?<![\w$.]){re.escape(name)}\s*[+\-]?=(?!=)")
        if len(reassigned.findall(text)) > 1:
            continue
        out[name] = defs[0]
    return out


def substitute_constants(
    text: str, constants: dict[str, Constant]
) -> tuple[str, dict[int, Constant]]:
    """Replace uses of each constant with its literal. Returns the new text (same line
    structure) and, for each changed line, the constant that changed it."""
    if not constants:
        return text, {}
    names = sorted(constants, key=len, reverse=True)
    # A use: the bare identifier, not a property access, declaration or object key.
    use = re.compile(
        r"(?<![\w$.'\"`])(" + "|".join(map(re.escape, names)) + r")(?![\w$'\"`])(?!\s*[:=](?!=))"
    )
    lines = text.split("\n")
    changed: dict[int, Constant] = {}
    for i, line in enumerate(lines, 1):
        if not any(n in line for n in names):
            continue

        def repl(m: re.Match[str], i: int = i) -> str:
            c = constants[m.group(1)]
            if c.line == i:
                return m.group(0)
            changed.setdefault(i, c)
            return f"{c.quote}{c.value}{c.quote}"

        lines[i - 1] = use.sub(repl, line)
    return "\n".join(lines), changed
