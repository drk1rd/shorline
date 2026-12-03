from __future__ import annotations

import json

import pytest

from shorline.detectors.dependencies import DependenciesDetector
from shorline.models import Category, Severity
from tests.conftest import P

DET = DependenciesDetector()


def pkgs(name: str, text: str) -> dict[str, str]:
    p = P(name)
    assert DET.applies_to(p)
    return {
        f.details["package"]: f.rule_id
        for f in DET.scan(p, text.encode())
        if "package" in f.details
    }


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        (
            "requirements.txt",
            "rsa==4.9\nPyNaCl>=1.5 ; python_version>'3'\n# ecdsa\n-r other.txt\nrequests\n",
            {"rsa": "SL-DEP-001", "pynacl": "SL-DEP-001"},
        ),
        ("requirements-dev.in", "liboqs-python\n", {"liboqs-python": "SL-DEP-002"}),
        (
            "pyproject.toml",
            '[project]\ndependencies = ["ecdsa>=0.19", "pyjwt[crypto]"]\n[project.optional-dependencies]\nx = ["pycryptodome"]\n[tool.poetry.dependencies]\npython = "^3.10"\nrsa = "*"\n',
            {
                "ecdsa": "SL-DEP-001",
                "pyjwt": "SL-DEP-003",
                "pycryptodome": "SL-DEP-001",
                "rsa": "SL-DEP-001",
            },
        ),
        (
            "poetry.lock",
            '[[package]]\nname = "ecdsa"\nversion = "0.19.0"\n',
            {"ecdsa": "SL-DEP-001"},
        ),
        (
            "uv.lock",
            'version = 1\n[[package]]\nname = "paramiko"\nversion = "3.5.0"\n',
            {"paramiko": "SL-DEP-001"},
        ),
        (
            "Pipfile.lock",
            json.dumps({"default": {"rsa": {"version": "==4.9"}}, "develop": {}}),
            {"rsa": "SL-DEP-001"},
        ),
        (
            "package.json",
            json.dumps(
                {
                    "dependencies": {"node-rsa": "1.1.1"},
                    "devDependencies": {"@noble/post-quantum": "0.2.0"},
                }
            ),
            {"node-rsa": "SL-DEP-001", "@noble/post-quantum": "SL-DEP-002"},
        ),
        (
            "package-lock.json",
            json.dumps(
                {
                    "packages": {
                        "": {},
                        "node_modules/elliptic": {"version": "6.5.4"},
                        "node_modules/a/node_modules/tweetnacl": {"version": "1.0.3"},
                    }
                }
            ),
            {"elliptic": "SL-DEP-001", "tweetnacl": "SL-DEP-001"},
        ),
        (
            "yarn.lock",
            '"jsonwebtoken@^9.0.0":\n  version "9.0.2"\nelliptic@^6.5.4:\n  version "6.5.4"\n',
            {"jsonwebtoken": "SL-DEP-003", "elliptic": "SL-DEP-001"},
        ),
        (
            "pnpm-lock.yaml",
            "packages:\n\n  /node-forge@1.3.1:\n    resolution: {}\n  '@noble/curves@1.4.0':\n    resolution: {}\n",
            {"node-forge": "SL-DEP-001", "@noble/curves": "SL-DEP-001"},
        ),
        (
            "go.mod",
            "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n\tgithub.com/cloudflare/circl v1.5.0\n)\n",
            {
                "github.com/golang-jwt/jwt/v5": "SL-DEP-003",
                "github.com/cloudflare/circl": "SL-DEP-002",
            },
        ),
        (
            "go.sum",
            "golang.org/x/crypto v0.31.0 h1:abc=\ngolang.org/x/crypto v0.31.0/go.mod h1:def=\n",
            {"golang.org/x/crypto": "SL-DEP-003"},
        ),
        (
            "Cargo.toml",
            '[dependencies]\nrsa = "0.9"\nml-kem = { version = "0.2" }\n[target.x.dependencies]\nring = "0.17"\n',
            {"rsa": "SL-DEP-001", "ml-kem": "SL-DEP-002"},
        ),
        (
            "Cargo.lock",
            '[[package]]\nname = "x25519-dalek"\nversion = "2.0.1"\n',
            {"x25519-dalek": "SL-DEP-001"},
        ),
        (
            "pom.xml",
            "<project><dependencies><dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.79</version>\n</dependency></dependencies></project>",
            {"org.bouncycastle:bcprov-jdk18on": "SL-DEP-003"},
        ),
        (
            "build.gradle.kts",
            'implementation("io.jsonwebtoken:jjwt-api:0.12.6")\n',
            {"io.jsonwebtoken:jjwt-api": "SL-DEP-003"},
        ),
        (
            "Gemfile.lock",
            "GEM\n  specs:\n    ed25519 (1.3.0)\n    rails (7.1.0)\n",
            {"ed25519": "SL-DEP-001"},
        ),
        (
            "composer.lock",
            json.dumps({"packages": [{"name": "phpseclib/phpseclib", "version": "3.0.0"}]}),
            {"phpseclib/phpseclib": "SL-DEP-001"},
        ),
        (
            "App.csproj",
            '<Project><ItemGroup><PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" /></ItemGroup></Project>',
            {"BouncyCastle.Cryptography": "SL-DEP-003"},
        ),
    ],
)
def test_manifests(name, text, expected):
    assert pkgs(name, text) == expected


def test_dependency_severity_confidence():
    out = list(DET.scan(P("requirements.txt"), b"rsa==4.9\n"))
    assert out[0].severity == Severity.LOW and out[0].confidence == "medium"
    assert out[0].location.line == 1


def test_go_directive():
    out = list(DET.scan(P("go.mod"), b"module x\n\ngo 1.24.1\n"))
    assert any(f.rule_id == "SL-GO-MOD-001" and f.category == Category.PQ_READY for f in out)
    assert not [
        f for f in DET.scan(P("go.mod"), b"module x\ngo 1.23\n") if f.rule_id == "SL-GO-MOD-001"
    ]


def test_malformed_manifests_do_not_crash():
    assert list(DET.scan(P("package.json"), b"{not json")) == []
    assert list(DET.scan(P("pyproject.toml"), b"[[[")) == []
    assert not DET.applies_to(P("readme.txt"))
