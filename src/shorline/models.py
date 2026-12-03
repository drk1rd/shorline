"""Core data model: findings, locations, categories and severities."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Category(str, Enum):
    QUANTUM_VULNERABLE = "quantum-vulnerable"
    NOT_AGILE = "not-agile"
    PQ_READY = "pq-ready"
    CLASSICAL_WEAK = "classical-weak"
    INFO = "info"  # informational: e.g. "relies on library defaults"
    SECRET = "secret"  # private key committed to the repository


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEV_RANK[self]

    def bump(self, steps: int) -> Severity:
        """Move severity by ``steps`` (positive = more severe), clamped to the range."""
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        idx = max(0, min(len(order) - 1, order.index(self) + steps))
        return order[idx]

    @classmethod
    def parse(cls, value: str) -> Severity:
        return cls(value.strip().lower())


_SEV_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class Location:
    path: str
    line: int | None = None
    column: int | None = None
    snippet: str | None = None


_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.DOTALL,
)
_PRIV_MARKER = re.compile(r"-----(BEGIN|END) [A-Z0-9 ]*PRIVATE KEY-----")
_LONG_B64 = re.compile(r"[A-Za-z0-9+/_\-]{40,}={0,2}")


def redact(text: str) -> str:
    """Remove anything that looks like key material or a long secret from ``text``."""
    text = _PEM_BLOCK.sub("[REDACTED KEY]", text)
    text = _PRIV_MARKER.sub("[REDACTED]", text)
    text = _LONG_B64.sub("[REDACTED]", text)
    return text


def make_snippet(line: str, limit: int = 200) -> str:
    s = redact(line.strip())
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def _normalize_snippet(snippet: str | None) -> str:
    if not snippet:
        return ""
    return re.sub(r"\s+", " ", snippet).strip()


def fingerprint_for(rule_id: str, path: str | None, snippet: str | None, target: str | None) -> str:
    h = hashlib.sha256()
    for part in (rule_id, path or "", _normalize_snippet(snippet), target or ""):
        h.update(part.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()[:32]


@dataclass
class Finding:
    rule_id: str
    title: str
    category: Category
    severity: Severity
    algorithm: str
    primitive: str
    detector: str
    location: Location | None = None
    target: str | None = None
    confidence: str = "high"
    fix_available: bool = False
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    guide: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if self.location is not None and self.location.snippet:
            # Defence in depth: snippets are always redacted, whoever built them.
            object.__setattr__(self.location, "snippet", make_snippet(self.location.snippet))
        if not self.fingerprint:
            self.fingerprint = fingerprint_for(
                self.rule_id,
                self.location.path if self.location else None,
                self.location.snippet if self.location else None,
                self.target,
            )

    @property
    def path(self) -> str | None:
        return self.location.path if self.location else None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["category"] = self.category.value
        d["severity"] = self.severity.value
        return d


@dataclass
class ScanResult:
    scanned_path: str
    findings: list[Finding]
    files_scanned: int = 0
    duration_s: float = 0.0
    score: int = 100
    grade: str = "A"
    suppressed: int = 0
    warnings: list[str] = field(default_factory=list)
