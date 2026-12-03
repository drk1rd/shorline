"""Deterministic 0-100 post-quantum readiness score. See docs/scoring.md."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from shorline.models import Category, Finding, Severity

PENALTY = {
    Severity.CRITICAL: 15,
    Severity.HIGH: 8,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
NOT_AGILE_EACH, NOT_AGILE_CAP = 2, 10
WEAK_EACH, WEAK_CAP = 3, 15
PQ_EACH, PQ_CAP = 3, 15


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def score_findings(findings: Iterable[Finding], *, hygiene: bool = False) -> tuple[int, str]:
    findings = list(findings)
    penalty = 0.0

    # Quantum-vulnerable: unique (rule_id, path/target),
    # only high/medium confidence, diminishing per rule (2nd+ occurrence costs half).
    unique: dict[tuple[str, str], Finding] = {}
    for f in findings:
        if f.category != Category.QUANTUM_VULNERABLE:
            continue
        if f.confidence not in ("high", "medium"):
            continue
        key = (f.rule_id, f.path or f.target or "")
        prev = unique.get(key)
        if prev is None or f.severity.rank > prev.severity.rank:
            unique[key] = f
    per_rule: Counter[str] = Counter()
    for (rule_id, _), f in sorted(unique.items()):
        cost = PENALTY[f.severity]
        penalty += cost if per_rule[rule_id] == 0 else cost / 2
        per_rule[rule_id] += 1

    n_agile = sum(1 for f in findings if f.category == Category.NOT_AGILE)
    penalty += min(NOT_AGILE_CAP, NOT_AGILE_EACH * n_agile)

    if hygiene:
        n_weak = sum(1 for f in findings if f.category == Category.CLASSICAL_WEAK)
        penalty += min(WEAK_CAP, WEAK_EACH * n_weak)

    n_pq = sum(1 for f in findings if f.category == Category.PQ_READY)
    bonus = min(PQ_CAP, PQ_EACH * n_pq)

    score = round(min(100.0, 100.0 - penalty + bonus))
    score = max(0, score)
    return score, grade_for(score)
