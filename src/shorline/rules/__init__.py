"""Rule pack loading. Rule packs are YAML files shipped as package data."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from shorline.models import Category, Severity

CODE_PACKS = (
    "python",
    "javascript",
    "go",
    "java",
    "rust",
    "csharp",
    "ruby",
    "php",
)


class RuleError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    title: str
    languages: list[str]
    extensions: list[str]
    filenames: list[str]
    algorithm: str
    primitive: str
    category: Category
    severity: Severity
    confidence: str
    patterns: list[re.Pattern[str]]
    exclude_patterns: list[re.Pattern[str]]
    unless_file_matches: list[re.Pattern[str]]
    ast: list[str]
    remediation: str
    references: list[str]
    guide: str | None
    examples: dict[str, list[str]] = field(default_factory=dict)
    match_comments: bool = False
    in_strings: bool = False
    go_packages: list[str] = field(default_factory=list)
    go_qualifier: str = ""
    pack: str = ""

    @property
    def guide_name(self) -> str | None:
        if not self.guide:
            return None
        return self.guide.rsplit("/", 1)[-1].removesuffix(".md")

    def applies_to_name(self, name: str) -> bool:
        lower = name.lower()
        if name in self.filenames:
            return True
        return any(lower.endswith(ext) for ext in self.extensions)


def _compile(pats: list[str], rid: str) -> list[re.Pattern[str]]:
    out = []
    for p in pats:
        try:
            out.append(re.compile(p))
        except re.error as exc:
            raise RuleError(f"{rid}: bad pattern {p!r}: {exc}") from exc
    return out


REQUIRED = ("id", "title", "algorithm", "primitive", "category", "severity", "remediation")


def rule_from_dict(d: dict[str, Any], pack: str) -> Rule:
    for key in REQUIRED:
        if key not in d:
            raise RuleError(f"rule in {pack} missing {key!r}: {d.get('id')}")
    rid = str(d["id"])
    patterns = list(d.get("patterns") or [])
    ast = list(d.get("ast") or [])
    if not patterns and not ast:
        raise RuleError(f"{rid}: needs patterns or ast")
    if d.get("go_packages") and not d.get("go_qualifier"):
        raise RuleError(f"{rid}: go_packages needs go_qualifier")
    if d.get("go_qualifier"):
        prefix = rf"\b{d['go_qualifier']}\."
        if not all(p.startswith(prefix) for p in patterns):
            raise RuleError(f"{rid}: every pattern must start with {prefix!r} to use go_qualifier")
    return Rule(
        id=rid,
        title=str(d["title"]),
        languages=list(d.get("languages") or []),
        extensions=[e.lower() for e in d.get("extensions") or []],
        filenames=list(d.get("filenames") or []),
        algorithm=str(d["algorithm"]),
        primitive=str(d["primitive"]),
        category=Category(d["category"]),
        severity=Severity.parse(d["severity"]),
        confidence=str(d.get("confidence", "high")),
        patterns=_compile(patterns, rid),
        exclude_patterns=_compile(list(d.get("exclude_patterns") or []), rid),
        unless_file_matches=_compile(list(d.get("unless_file_matches") or []), rid),
        ast=ast,
        remediation=" ".join(str(d["remediation"]).split()),
        references=list(d.get("references") or []),
        guide=d.get("guide"),
        examples={k: list(v) for k, v in (d.get("examples") or {}).items()},
        match_comments=bool(d.get("match_comments", False)),
        in_strings=bool(d.get("in_strings", False)),
        go_packages=list(d.get("go_packages") or []),
        go_qualifier=str(d.get("go_qualifier", "")),
        pack=pack,
    )


def _read_pack(name: str) -> list[dict[str, Any]]:
    text = resources.files("shorline.rules").joinpath(f"{name}.yaml").read_text("utf-8")
    data = yaml.safe_load(text) or []
    if not isinstance(data, list):
        raise RuleError(f"{name}.yaml must be a list of rules")
    return data


@lru_cache(maxsize=1)
def load_code_rules() -> tuple[Rule, ...]:
    rules: list[Rule] = []
    seen: set[str] = set()
    for pack in CODE_PACKS:
        for d in _read_pack(pack):
            r = rule_from_dict(d, pack)
            if r.id in seen:
                raise RuleError(f"duplicate rule id {r.id}")
            seen.add(r.id)
            rules.append(r)
    return tuple(rules)


@lru_cache(maxsize=1)
def load_dependency_rules() -> dict[tuple[str, str], dict[str, Any]]:
    """Map (ecosystem, package) -> info."""
    text = resources.files("shorline.rules").joinpath("dependencies.yaml").read_text("utf-8")
    data = yaml.safe_load(text) or []
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for d in data:
        out[(d["ecosystem"], d["package"].lower())] = d
    return out
