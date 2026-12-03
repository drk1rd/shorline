"""YAML-driven code rules (regex per language, AST for Python, syntax-aware for JS/TS/Go/Java)."""

from __future__ import annotations

import dataclasses
import fnmatch
import re
from collections.abc import Iterable, Sequence
from functools import lru_cache

from shorline.detectors.base import RelPath, decode, in_comment, line_col
from shorline.detectors.python_ast import call_sites
from shorline.models import Finding, Location
from shorline.rules import Rule, load_code_rules
from shorline.syntax import (
    Constant,
    SyntaxIndex,
    go_imports,
    string_constants,
    substitute_constants,
)


@lru_cache(maxsize=512)
def _requalify(pattern: str, qualifier: str, alias: str) -> re.Pattern[str]:
    old = rf"\b{qualifier}\."
    return re.compile(rf"\b{re.escape(alias)}\." + pattern[len(old) :])


def finding_from_rule(
    rule: Rule,
    path: str,
    line: int,
    col: int,
    text: str,
    confidence: str,
    via: Constant | None = None,
) -> Finding:
    details = {}
    title = rule.title
    if via is not None:
        title = f"{rule.title} (via constant {via.name})"
        details = {"via_constant": via.name, "constant_line": via.line, "value": via.value}
    return Finding(
        rule_id=rule.id,
        title=title,
        category=rule.category,
        severity=rule.severity,
        algorithm=rule.algorithm,
        primitive=rule.primitive,
        detector="code-rules",
        location=Location(path, line, col, text),
        confidence=confidence,
        remediation=rule.remediation,
        references=list(rule.references),
        guide=rule.guide_name,
        details=details,
    )


class CodeRulesDetector:
    name = "code-rules"

    def __init__(self, rules: Sequence[Rule] | None = None, disabled: Iterable[str] = ()) -> None:
        disabled_set = set(disabled)
        self.rules = [
            r
            for r in (rules if rules is not None else load_code_rules())
            if r.id not in disabled_set
        ]
        self._by_name: dict[str, list[Rule]] = {}
        self._filenames = {f for r in self.rules for f in r.filenames}

    def _rules_for(self, name: str) -> list[Rule]:
        if name in self._filenames:
            key = name
        else:
            dot = name.rfind(".")
            key = name[dot:].lower() if dot > 0 else "\x00" + name
        cached = self._by_name.get(key)
        if cached is None:
            cached = [r for r in self.rules if r.applies_to_name(name)]
            self._by_name[key] = cached
        return cached

    def applies_to(self, path: RelPath) -> bool:
        return bool(self._rules_for(path.name))

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]:
        rules = self._rules_for(path.name)
        if not rules:
            return []
        text = decode(content)
        rel = path.as_posix()
        lines = text.splitlines()
        out: list[Finding] = []

        sites = None
        if path.suffix == ".py" and any(r.ast for r in rules):
            sites = call_sites(text)
        index = SyntaxIndex.build(text, path.suffix)
        imports = go_imports(text) if path.suffix == ".go" else None
        consts = string_constants(text, path.suffix)
        flowed, changed = substitute_constants(text, consts)
        flow_index = SyntaxIndex.build(flowed, path.suffix) if changed and index else None
        flow_lines = flowed.splitlines() if changed else []

        for rule in rules:
            if rule.unless_file_matches and any(p.search(text) for p in rule.unless_file_matches):
                continue
            if rule.ast and sites is not None:
                out.extend(self._scan_ast(rule, rel, lines, sites))
                continue
            if not rule.patterns:
                continue
            patterns = self._patterns(rule, imports)
            if not patterns:
                continue  # the file imports none of the rule's packages
            hits = list(self._scan_regex(rule, patterns, rel, text, lines, index))
            out.extend(hits)
            if changed:
                done = {f.location.line for f in hits if f.location}
                for f in self._scan_regex(
                    rule, patterns, rel, flowed, flow_lines, flow_index, changed
                ):
                    if f.location and f.location.line and f.location.line not in done:
                        # Report the original source line, not the substituted one.
                        loc = dataclasses.replace(f.location, snippet=lines[f.location.line - 1])
                        out.append(dataclasses.replace(f, location=loc))
        return out

    @staticmethod
    def _patterns(rule: Rule, imports: dict[str, str] | None) -> list[re.Pattern[str]]:
        if not rule.go_packages or imports is None:
            return rule.patterns
        aliases = {imports[p] for p in rule.go_packages if p in imports} - {"_", "."}
        out: list[re.Pattern[str]] = []
        for alias in sorted(aliases):
            if alias == rule.go_qualifier:
                out.extend(rule.patterns)
            else:
                out.extend(_requalify(p.pattern, rule.go_qualifier, alias) for p in rule.patterns)
        return out

    def _scan_ast(self, rule: Rule, rel: str, lines: list[str], sites: list) -> Iterable[Finding]:
        seen: set[int] = set()
        for site in sites:
            if site.line in seen:
                continue
            if any(fnmatch.fnmatchcase(site.name, g) for g in rule.ast):
                seen.add(site.line)
                text = lines[site.line - 1] if 0 < site.line <= len(lines) else ""
                if any(p.search(text) for p in rule.exclude_patterns):
                    continue
                yield finding_from_rule(rule, rel, site.line, site.col, text, rule.confidence)

    def _scan_regex(
        self,
        rule: Rule,
        patterns: list[re.Pattern[str]],
        rel: str,
        text: str,
        lines: list[str],
        index: SyntaxIndex | None,
        only_lines: dict[int, Constant] | None = None,
    ) -> Iterable[Finding]:
        seen: set[int] = set()
        for pat in patterns:
            for m in pat.finditer(text):
                line, col = line_col(text, m.start())
                if line in seen:
                    continue
                if only_lines is not None and line not in only_lines:
                    continue
                line_text = lines[line - 1] if 0 < line <= len(lines) else ""
                if any(p.search(line_text) for p in rule.exclude_patterns):
                    continue
                if index is not None:
                    ctx = index.context(m.start())
                    if ctx == "string" and not rule.in_strings:
                        continue  # e.g. example code inside a help string or docstring
                    commented = ctx == "comment"
                else:
                    commented = in_comment(line_text, col - 1)
                seen.add(line)
                via = only_lines[line] if only_lines is not None else None
                if commented and not rule.match_comments:
                    conf = "low"
                elif via is not None:
                    conf = "medium"
                else:
                    conf = rule.confidence
                yield finding_from_rule(rule, rel, line, col, line_text, conf, via)
