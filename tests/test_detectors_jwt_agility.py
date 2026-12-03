from __future__ import annotations

from shorline.detectors import agility
from shorline.detectors.agility import AgilityDetector
from shorline.detectors.jwt import JwtDetector
from shorline.detectors.python_ast import call_sites
from shorline.models import Category
from tests.conftest import P

JWT = JwtDetector()


def jwt_algs(name: str, text: str) -> list[str]:
    p = P(name)
    if not JWT.applies_to(p):
        return []
    return [f.details["jwt_alg"] for f in JWT.scan(p, text.encode()) if f.confidence != "low"]


def test_jwt_positive():
    assert jwt_algs("a.py", 'jwt.encode(c, k, algorithm="RS256")') == ["RS256"]
    assert jwt_algs("a.ts", "jwt.sign(c, k, { algorithm: 'ES384' })") == ["ES384"]
    assert jwt_algs(".env.example", "JWT_ALG=PS512\n") == ["PS512"]
    assert jwt_algs("config.yaml", "auth:\n  signing_alg: EdDSA\n") == ["EdDSA"]
    assert jwt_algs("a.rb", "JWT.encode(payload, rsa_private, 'RS256')") == ["RS256"]
    assert jwt_algs("a.go", 'jwt.NewWithClaims(jwt.GetSigningMethod("ES256K"), c)') == ["ES256K"]


def test_jwt_negative():
    assert jwt_algs("a.py", 'jwt.encode(c, k, algorithm="HS256")') == []
    assert jwt_algs("a.py", 'COUNTRY = "ES"\nproduct = "RS256X"\n') == []
    assert jwt_algs("a.py", 'colors = ["RS256"]') == []  # no JWT context on the line
    assert jwt_algs("README.md", 'algorithm="RS256"') == []
    assert jwt_algs("jwks.json", '{"keys": [{"kty": "RSA", "alg": "RS256"}]}') == []


def test_jwt_comment_low_confidence():
    out = list(JWT.scan(P("a.js"), b"// jwt.sign(c, k, { algorithm: 'RS256' })\n"))
    assert out and out[0].confidence == "low"


def _obs(name, text):
    return list(AgilityDetector().scan(P(name), text.encode()))


def test_agility_threshold():
    obs = (
        _obs("a.py", 'ALG = "RS256"\n')
        + _obs("b.ts", "const a = 'RS256';")
        + _obs("c.go", 'const a = "RS256"')
    )
    out = agility.aggregate(obs)
    assert len(out) == 1 and out[0].category == Category.NOT_AGILE
    assert out[0].details["count"] == 3
    assert agility.aggregate(obs[:2]) == []


def test_agility_fingerprint_stable_across_files():
    a = agility.aggregate(
        _obs("a.py", 'x="P-256"') + _obs("b.py", 'x="P-256"') + _obs("c.py", 'x="P-256"')
    )
    b = agility.aggregate(
        _obs("z.py", 'x="P-256"')
        + _obs("b.py", 'x="P-256"')
        + _obs("c.py", 'x="P-256"')
        + _obs("d.py", 'x="P-256"')
    )
    assert a[0].fingerprint == b[0].fingerprint


def test_agility_rsa_bits_and_comments():
    assert (
        _obs("a.py", "rsa.generate_private_key(65537, key_size=2048)")[0].details["literal"]
        == "RSA 2048"
    )
    assert _obs("a.py", '# ALG = "RS256"\n') == []
    assert not AgilityDetector().applies_to(P("notes.md"))


def test_python_ast_resolution():
    src = (
        "import cryptography.hazmat.primitives.asymmetric.rsa as R\n"
        "from Crypto.PublicKey import RSA as K\n"
        "from . import local\n"
        "R.generate_private_key(1, 2)\nK.generate(2048)\nlocal.x()\nfoo().bar()\n"
    )
    names = [c.name for c in call_sites(src)]
    assert "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key" in names
    assert "Crypto.PublicKey.RSA.generate" in names
    assert call_sites("def (:") is None
