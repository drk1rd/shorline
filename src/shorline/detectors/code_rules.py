"""YAML-driven code rules (regex per language, AST for Python)."""

from __future__ import annotations

import fnmatch
from collections.abc import Iterable, Sequence

from shorline.detectors.base import RelPath, decode, in_comment, line_col
from shorline.detectors.python_ast import call_sites
from shorline.models import Finding, Location
from shorline.rules import Rule, load_code_rules


def finding_from_rule(
    rule: Rule, path: str, line: int, col: int, text: str, confidence: str
) -> Finding:
    return Finding(
        rule_id=rule.id,
        title=rule.title,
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

        for rule in rules:
            if rule.unless_file_matches and any(p.search(text) for p in rule.unless_file_matches):
                continue
            if rule.ast and sites is not None:
                out.extend(self._scan_ast(rule, rel, lines, sites))
                continue
            if rule.patterns:
                out.extend(self._scan_regex(rule, rel, text, lines))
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

    def _scan_regex(self, rule: Rule, rel: str, text: str, lines: list[str]) -> Iterable[Finding]:
        seen: set[int] = set()
        for pat in rule.patterns:
            for m in pat.finditer(text):
                line, col = line_col(text, m.start())
                if line in seen:
                    continue
                line_text = lines[line - 1] if 0 < line <= len(lines) else ""
                if any(p.search(line_text) for p in rule.exclude_patterns):
                    continue
                seen.add(line)
                conf = (
                    "low"
                    if not rule.match_comments and in_comment(line_text, col - 1)
                    else rule.confidence
                )
                yield finding_from_rule(rule, rel, line, col, line_text, conf)
