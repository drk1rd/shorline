"""Every YAML code rule ships positive and negative examples; run them all."""

from __future__ import annotations

import pytest

from shorline.detectors.code_rules import CodeRulesDetector
from shorline.rules import RuleError, load_code_rules, rule_from_dict
from tests.conftest import P

RULES = load_code_rules()
EXT_FOR = {
    "python": "example.py",
    "javascript": "example.ts",
    "typescript": "example.ts",
    "go": "example.go",
    "java": "Example.java",
    "kotlin": "Example.kt",
    "rust": "example.rs",
    "csharp": "Example.cs",
    "ruby": "example.rb",
    "php": "example.php",
}


def _filename(rule) -> str:
    if rule.extensions and ".go" in rule.extensions:
        return "example.go"
    return EXT_FOR[rule.languages[0]] if rule.languages else f"example{rule.extensions[0]}"


def _hits(rule, code: str) -> list:
    det = CodeRulesDetector(rules=[rule])
    return [f for f in det.scan(P(_filename(rule)), code.encode()) if f.confidence != "low"]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_has_examples(rule):
    assert rule.examples.get("positive"), f"{rule.id} needs positive examples"
    assert rule.examples.get("negative"), f"{rule.id} needs negative examples"
    assert rule.remediation and rule.guide


@pytest.mark.parametrize(
    ("rule", "code"),
    [(r, c) for r in RULES for c in r.examples.get("positive", [])],
    ids=lambda x: x.id if hasattr(x, "id") else "",
)
def test_positive(rule, code):
    assert _hits(rule, code), f"{rule.id} should match:\n{code}"


@pytest.mark.parametrize(
    ("rule", "code"),
    [(r, c) for r in RULES for c in r.examples.get("negative", [])],
    ids=lambda x: x.id if hasattr(x, "id") else "",
)
def test_negative(rule, code):
    assert not _hits(rule, code), f"{rule.id} should not match:\n{code}"


def test_rule_ids_unique_and_prefixed():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    assert all(i.startswith("SL-") for i in ids)


def test_python_ast_regex_fallback_on_syntax_error():
    rule = next(r for r in RULES if r.id == "SL-PY-RSA-001")
    code = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\nprint 'py2'\n"
    hits = _hits(rule, code)
    assert hits and hits[0].location.line == 2


def test_regex_comment_downgraded_to_low():
    rule = next(r for r in RULES if r.id == "SL-GO-RSA-001")
    det = CodeRulesDetector(rules=[rule])
    out = list(det.scan(P("x.go"), b"// rsa.GenerateKey(rand.Reader, 2048)\n"))
    assert out and out[0].confidence == "low"


def test_disabled_rules_skipped():
    det = CodeRulesDetector(disabled=["SL-GO-RSA-001"])
    assert not [
        f for f in det.scan(P("x.go"), b"rsa.GenerateKey(r, 2048)") if f.rule_id == "SL-GO-RSA-001"
    ]


def test_bad_rule_definitions():
    with pytest.raises(RuleError):
        rule_from_dict({"id": "X"}, "t")
    base = {
        "id": "X",
        "title": "t",
        "algorithm": "RSA",
        "primitive": "key",
        "category": "quantum-vulnerable",
        "severity": "high",
        "remediation": "r",
    }
    with pytest.raises(RuleError):
        rule_from_dict(base, "t")
    with pytest.raises(RuleError):
        rule_from_dict({**base, "patterns": ["("]}, "t")


def test_unless_file_matches():
    rule = next(r for r in RULES if r.id == "SL-GO-TLS-001")
    code = "a := tls.Config{CurvePreferences: x}\n// elsewhere\nb := tls.X25519MLKEM768\n"
    assert not _hits(rule, code)
