from __future__ import annotations

import base64
import json
import re
import shutil

import jsonschema
import pytest
from cryptography.hazmat.primitives import serialization
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from shorline.engine import scan_path
from shorline.reporters import FORMATS, render, summary
from shorline.reporters.badge import badge_markdown, badge_url, endpoint_json
from shorline.reporters.cbom import cbom_dict
from shorline.reporters.sarif import sarif_dict
from tests.conftest import FIXTURES, REPO, SCHEMAS, make_cert, pem_cert, pem_private


@pytest.fixture(scope="module")
def mixed():
    return scan_path(FIXTURES / "mixed-repo")


def test_json_validates_against_schema(mixed):
    schema = json.loads((REPO / "docs/schema/report.schema.json").read_text())
    data = json.loads(render(mixed, "json"))
    jsonschema.validate(data, schema)
    assert data["summary"]["total"] == len(mixed.findings)


def test_sarif_validates(mixed):
    schema = json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text())
    data = sarif_dict(mixed)
    jsonschema.validate(data, schema)
    run = data["runs"][0]
    rule_ids = (
        [r["id"] for r in run["rules"]]
        if "rules" in run
        else [r["id"] for r in run["tool"]["driver"]["rules"]]
    )
    assert len(rule_ids) == len(set(rule_ids))
    for res in run["results"]:
        assert res["partialFingerprints"]["shorline/v1"]
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        loc = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert not loc.startswith("/")
    for rule in run["tool"]["driver"]["rules"]:
        assert rule["helpUri"].startswith("https://")


def _cdx_validator():
    resources = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text())
        res = Resource.from_contents(doc, default_specification=DRAFT7)
        resources += [(name, res), (f"http://cyclonedx.org/schema/{name}", res)]
        if "$id" in doc:
            resources.append((doc["$id"], res))
    registry = Registry().with_resources(resources)
    schema = json.loads((SCHEMAS / "bom-1.6.schema.json").read_text())
    return jsonschema.Draft7Validator(schema, registry=registry)


def test_cbom_validates(mixed):
    data = cbom_dict(mixed)
    errors = sorted(_cdx_validator().iter_errors(data), key=str)
    assert not errors, errors[0].message
    comps = {c["name"]: c for c in data["components"]}
    assert comps["RSA"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert any(c["cryptoProperties"]["assetType"] == "certificate" for c in data["components"])
    occ = comps["RSA"]["evidence"]["occurrences"]
    assert any(o["location"] == "src/auth/keys.py" for o in occ)


def test_markdown_and_terminal(mixed):
    md = render(mixed, "markdown")
    assert md.startswith("## shorline") and "| Severity |" in md and "img.shields.io" in md
    term = render(mixed, "terminal", display_path="./mixed-repo", fixable=2)
    assert "QUANTUM-VULNERABLE (must migrate)" in term
    assert "ALREADY PQ-READY" in term
    assert "Score:" in term and "Grade" in term
    assert "--fix   (2 config fixes available)" in term
    quiet = render(mixed, "terminal", quiet=True)
    assert quiet.startswith("shorline: score") and quiet[-1] == "\n" and quiet.count("\n") == 1


def test_badge():
    assert badge_url(78, "B") == "https://img.shields.io/badge/PQ%20readiness-B%2078-yellowgreen"
    assert badge_markdown(41, "D").startswith("[![PQ readiness: D 41](")
    assert json.loads(endpoint_json(95, "A")) == {
        "schemaVersion": 1,
        "label": "PQ readiness",
        "message": "A 95",
        "color": "brightgreen",
    }


def test_render_unknown_format(mixed):
    with pytest.raises(ValueError):
        render(mixed, "xml")
    assert summary([])["total"] == 0


def test_no_private_key_material_in_any_output(tmp_path, rsa_key, ec_key):
    """Acceptance 8: private key material never appears in any output format."""
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "mixed-repo", root)
    pk1 = pem_private(rsa_key)
    pk2 = ec_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    (root / "server.key").write_bytes(pk1)
    (root / "id_ecdsa").write_bytes(pk2)
    (root / "settings.py").write_bytes(b'SECRET_KEY_PEM = """' + pk1 + b'"""\n')
    (root / "jwk.json").write_text(
        json.dumps(
            {
                "kty": "EC",
                "crv": "P-256",
                "x": "AAAA",
                "y": "BBBB",
                "d": "c2VjcmV0LWQtdmFsdWUtdGhhdC1tdXN0LW5vdC1sZWFr",
            }
        )
    )
    cert, _ = make_cert()
    (root / "bundle.pem").write_bytes(pem_cert(cert) + pk1)
    result = scan_path(root)
    assert sum(f.rule_id == "SL-SECRET-001" for f in result.findings) >= 5

    def b64_lines(pem: bytes) -> list[str]:
        return [
            ln
            for ln in pem.decode().splitlines()
            if ln and not ln.startswith("-----") and len(ln) > 20
        ]

    needles = b64_lines(pk1) + b64_lines(pk2) + ["c2VjcmV0LWQtdmFsdWUtdGhhdC1tdXN0LW5vdC1sZWFr"]
    der_hex = base64.b64decode("".join(b64_lines(pk1)))[-64:].hex()
    for fmt in FORMATS:
        for kw in ({}, {"quiet": True}) if fmt == "terminal" else ({},):
            out = render(result, fmt, **kw)
            assert not re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", out), fmt
            assert "PRIVATE KEY" not in out, fmt
            for n in needles:
                assert n not in out, (fmt, n[:16])
            assert der_hex not in out
