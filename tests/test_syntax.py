"""Syntax-aware scanning: tree-sitter contexts, Go import resolution and constant tracing."""

from __future__ import annotations

from pathlib import PurePosixPath

import pytest

from shorline import syntax
from shorline.detectors.code_rules import CodeRulesDetector

needs_ts = pytest.mark.skipif(not syntax.available(), reason="tree-sitter not installed")


def scan(name: str, src: str, show_all: bool = False):
    found = list(CodeRulesDetector().scan(PurePosixPath(name), src.encode()))
    return found if show_all else [f for f in found if f.confidence != "low"]


def ids(findings):
    return sorted({f.rule_id for f in findings})


# ------------------------------------------------------------------ contexts
@needs_ts
def test_js_match_inside_string_is_not_code():
    src = "const help = \"call crypto.generateKeyPairSync('rsa') to make a key\";\n"
    assert scan("a.js", src) == []


@needs_ts
def test_js_block_comment_is_low_confidence():
    src = "/* old code:\n   crypto.createECDH('prime256v1')\n*/\nconst x = 1;\n"
    assert scan("a.js", src) == []
    low = scan("a.js", src, show_all=True)
    assert ids(low) == ["SL-JS-ECDH-001"] and low[0].confidence == "low"


@needs_ts
def test_js_template_substitution_is_code():
    src = "const s = `key: ${crypto.generateKeyPairSync('rsa', opts)}`;\n"
    assert ids(scan("a.js", src)) == ["SL-JS-RSA-001"]


@needs_ts
def test_ts_and_tsx_parse():
    assert ids(scan("a.ts", "const k: KeyObject = crypto.createECDH('prime256v1');\n")) == [
        "SL-JS-ECDH-001"
    ]
    tsx = 'export const C = () => <div title="crypto.createECDH()">{x}</div>;\n'
    assert scan("a.tsx", tsx) == []


@needs_ts
def test_java_text_block_and_comment():
    src = (
        'class A {\n  String doc = """\n    KeyPairGenerator.getInstance("RSA")\n  """;\n'
        '  // KeyPairGenerator.getInstance("EC")\n'
        '  void f() throws Exception { KeyPairGenerator.getInstance("RSA"); }\n}\n'
    )
    found = scan("A.java", src)
    assert ids(found) == ["SL-JAVA-RSA-001"] and found[0].location.line == 6


@needs_ts
def test_go_raw_string_is_not_code():
    src = "package m\n\nvar usage = `rsa.GenerateKey(rand.Reader, 2048)`\n"
    assert scan("m.go", src) == []


@needs_ts
def test_non_ascii_before_match():
    src = "// héllo wörld ✓\nconst k = crypto.createECDH('prime256v1');\n"
    found = scan("a.js", src)
    assert ids(found) == ["SL-JS-ECDH-001"] and found[0].location.line == 2


def test_strings_rule_still_matches_inside_strings():
    src = 'package m\n\nimport "os"\n\nfunc init() { os.Setenv("GODEBUG", "tlsmlkem=0") }\n'
    assert "SL-GO-GODEBUG-001" in ids(scan("m.go", src))


def test_regex_fallback_without_tree_sitter(monkeypatch):
    monkeypatch.setattr(syntax.SyntaxIndex, "build", classmethod(lambda cls, t, s: None))
    src = "const help = \"crypto.generateKeyPairSync('rsa')\";\n"
    assert ids(scan("a.js", src)) == ["SL-JS-RSA-001"]  # regex mode cannot tell


def test_parser_unavailable_language():
    assert syntax.SyntaxIndex.build("x", ".kt") is None
    assert syntax._parser("cobol") is None


# ------------------------------------------------------------------ Go imports
def test_go_alias_import_is_followed():
    src = 'package m\n\nimport (\n\tr "crypto/rsa"\n\t"crypto/rand"\n)\n\nfunc f() { r.GenerateKey(rand.Reader, 3072) }\n'
    found = scan("m.go", src)
    assert ids(found) == ["SL-GO-RSA-001"] and found[0].location.line == 8


def test_go_local_package_named_rsa_is_ignored():
    src = 'package m\n\nimport "example.com/toy/rsa"\n\nfunc f() { rsa.GenerateKey(nil, 1) }\n'
    assert scan("m.go", src) == []


def test_go_single_import_and_blank_import():
    src = 'package m\n\nimport "crypto/ecdsa"\n\nfunc f() { ecdsa.GenerateKey(c, r) }\n'
    assert ids(scan("m.go", src)) == ["SL-GO-ECDSA-001"]
    blank = 'package m\n\nimport _ "crypto/ecdsa"\n\nfunc f() { ecdsa.GenerateKey(c, r) }\n'
    assert scan("m.go", blank) == []


def test_go_snippet_without_imports_is_not_filtered():
    assert ids(scan("m.go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n")) == ["SL-GO-RSA-001"]


def test_go_imports_parser():
    src = 'import "a/b"\nimport (\n  c "x/y"\n  . "dot/pkg"\n  "p/q"\n)\n'
    assert syntax.go_imports(src) == {"a/b": "b", "x/y": "c", "dot/pkg": ".", "p/q": "q"}
    assert syntax.go_imports("package m\n") is None


# ------------------------------------------------------------------ data-flow-lite
def test_java_constant_followed_to_use():
    src = (
        "class K {\n"
        '  private static final String ALG = "RSA";\n'
        "  KeyPair make() throws Exception {\n"
        "    return KeyPairGenerator.getInstance(ALG).generateKeyPair();\n"
        "  }\n}\n"
    )
    found = scan("K.java", src)
    assert ids(found) == ["SL-JAVA-RSA-001"]
    f = found[0]
    assert f.location.line == 4 and f.confidence == "medium"
    assert "via constant ALG" in f.title
    assert f.details == {"via_constant": "ALG", "constant_line": 2, "value": "RSA"}
    assert "getInstance(ALG)" in f.location.snippet


def test_js_constant_followed_to_use():
    src = "const KEY_TYPE = 'ec';\nconst { privateKey } = crypto.generateKeyPairSync(KEY_TYPE, { namedCurve: 'P-256' });\n"
    found = scan("k.mjs", src)
    assert ids(found) == ["SL-JS-EC-001"] and "via constant KEY_TYPE" in found[0].title


def test_kotlin_const_val():
    src = 'const val ALG = "EC"\nfun f() = KeyPairGenerator.getInstance(ALG)\n'
    assert ids(scan("K.kt", src)) == ["SL-JAVA-EC-001"]


def test_reassigned_variable_is_not_a_constant():
    src = "let alg = 'rsa';\nalg = pick();\ncrypto.generateKeyPairSync(alg, opts);\n"
    assert scan("a.js", src) == []


def test_constant_not_used_in_sink_adds_nothing():
    src = "const ALG = 'rsa';\nconsole.log(ALG);\n"
    assert scan("a.js", src) == []


def test_direct_literal_not_reported_twice():
    src = "const ALG = 'rsa';\ncrypto.generateKeyPairSync('rsa', o); use(ALG);\n"
    found = scan("a.js", src)
    assert len(found) == 1 and "via constant" not in found[0].title


def test_substitute_skips_property_access_and_keys():
    consts = syntax.string_constants("const ALG = 'rsa';\n", ".js")
    text, changed = syntax.substitute_constants(
        "const ALG = 'rsa';\nx.ALG; o = { ALG: 1 }; f(ALG)\n", consts
    )
    assert text.splitlines()[1] == "x.ALG; o = { ALG: 1 }; f('rsa')"
    assert set(changed) == {2}
