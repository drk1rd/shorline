from __future__ import annotations

from shorline.models import Category, Finding, Location, Severity
from shorline.scoring import grade_for, score_findings


def F(
    rule="R1", path="a.py", cat=Category.QUANTUM_VULNERABLE, sev=Severity.HIGH, conf="high", line=1
):
    return Finding(
        rule,
        "t",
        cat,
        sev,
        "RSA",
        "key",
        "test",
        location=Location(path, line, 1, f"x{line}"),
        confidence=conf,
    )


def test_empty_is_100():
    assert score_findings([]) == (100, "A")


def test_basic_penalties():
    assert score_findings([F(sev=Severity.CRITICAL)])[0] == 85
    assert score_findings([F(sev=Severity.HIGH)])[0] == 92
    assert score_findings([F(sev=Severity.MEDIUM)])[0] == 96
    assert score_findings([F(sev=Severity.LOW)])[0] == 99


def test_unique_rule_path_and_diminishing():
    # Same rule+path twice counts once.
    assert score_findings([F(line=1), F(line=2)])[0] == 92
    # Same rule in a second file costs half: 100 - 8 - 4
    assert score_findings([F(path="a.py"), F(path="b.py")])[0] == 88
    # Different rules each cost full.
    assert score_findings([F(rule="R1"), F(rule="R2")])[0] == 84


def test_low_confidence_ignored():
    assert score_findings([F(conf="low")])[0] == 100


def test_caps_and_bonus():
    agile = [F(rule=f"A{i}", cat=Category.NOT_AGILE, sev=Severity.LOW) for i in range(10)]
    assert score_findings(agile)[0] == 90
    weak = [F(rule=f"W{i}", cat=Category.CLASSICAL_WEAK) for i in range(10)]
    assert score_findings(weak)[0] == 100
    assert score_findings(weak, hygiene=True)[0] == 85
    pq = [F(rule=f"P{i}", cat=Category.PQ_READY, sev=Severity.INFO) for i in range(10)]
    assert score_findings(pq)[0] == 100  # cannot exceed 100
    assert score_findings([F(sev=Severity.CRITICAL), *pq[:2]])[0] == 91


def test_floor_and_grades():
    many = [F(rule=f"R{i}", sev=Severity.CRITICAL) for i in range(20)]
    assert score_findings(many) == (0, "F")
    assert [grade_for(s) for s in (100, 90, 89, 75, 74, 60, 59, 40, 39, 0)] == list("AABBCCDDFF")


def test_worked_example_from_docs():
    """Mirrors the worked example in docs/scoring.md."""
    findings = [
        F(rule="SL-PY-RSA-001", path="src/auth/keys.py", sev=Severity.HIGH),
        F(rule="SL-PY-RSA-001", path="src/auth/legacy.py", sev=Severity.HIGH),
        F(rule="SL-CFG-NGINX-001", path="deploy/nginx.conf", sev=Severity.HIGH),
        F(rule="SL-JWT-001", path="src/api/tokens.ts", sev=Severity.MEDIUM),
        F(rule="SL-DEP-001", path="requirements.txt", sev=Severity.LOW, conf="medium"),
        F(rule="SL-AGILE-001", path="src/api/tokens.ts", cat=Category.NOT_AGILE, sev=Severity.LOW),
        F(rule="SL-GO-MOD-001", path="go.mod", cat=Category.PQ_READY, sev=Severity.INFO),
    ]
    # 100 - 8 - 4 - 8 - 4 - 1 - 2 + 3 = 76
    assert score_findings(findings) == (76, "B")
