from __future__ import annotations

import datetime as dt
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from shorline.detectors.keys_certs import (
    PQ_OIDS,
    KeysCertsDetector,
    analyze_certificate,
    describe_public_key,
    first_oid,
)
from shorline.models import Category, Severity
from tests.conftest import P, make_cert, pem_cert, pem_private, rule_ids

DET = KeysCertsDetector()


def scan(name, data):
    return list(DET.scan(P(name), data))


def test_rsa_certificate():
    cert, _ = make_cert(days=200)
    out = scan("certs/server.pem", pem_cert(cert))
    f = next(x for x in out if x.rule_id == "SL-CERT-001")
    assert f.algorithm == "RSA-2048"
    assert f.severity == Severity.MEDIUM
    assert f.details["subject_cn"] == "test.example"
    assert f.location.line == 1


def test_certificate_past_2030_bumped():
    cert, _ = make_cert(not_after=dt.datetime(2031, 6, 1, tzinfo=dt.timezone.utc))
    f = next(x for x in scan("a.crt", pem_cert(cert)) if x.rule_id == "SL-CERT-001")
    assert f.severity == Severity.HIGH
    assert "2030" in f.details["note"]


def test_ec_and_ed25519_certificates(ec_key):
    cert, _ = make_cert(ec_key)
    assert any(f.algorithm == "ECDSA-P256" for f in scan("ec.pem", pem_cert(cert)))
    cert, _ = make_cert(ed25519.Ed25519PrivateKey.generate())
    assert any(f.algorithm == "Ed25519" for f in scan("ed.pem", pem_cert(cert)))


def test_der_certificate():
    cert, _ = make_cert()
    out = scan("server.der", cert.public_bytes(serialization.Encoding.DER))
    assert "SL-CERT-001" in rule_ids(out)


def test_weak_rsa_and_sha1(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    cert, _ = make_cert(key)
    assert "SL-CERT-005" in rule_ids(scan("weak.pem", pem_cert(cert)))
    # cryptography refuses to *create* SHA-1 signatures, so fake the parsed name.
    from shorline.detectors import keys_certs

    monkeypatch.setattr(keys_certs, "_sig_name", lambda c: "sha1WithRSAEncryption")
    assert "SL-CERT-004" in rule_ids(scan("weak.pem", pem_cert(cert)))


def test_pq_certificate():
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    key = mldsa.MLDSA65PrivateKey.generate()
    cert, _ = make_cert(key)
    out = scan("pq.pem", pem_cert(cert))
    f = next(x for x in out if x.rule_id == "SL-CERT-002")
    assert f.category == Category.PQ_READY
    assert f.algorithm == "ML-DSA-65"
    assert analyze_certificate(cert)["signature_algorithm"] == "ML-DSA-65"


@pytest.mark.parametrize(
    "fmt", [serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL]
)
def test_private_key_reported_without_material(rsa_key, fmt):
    data = pem_private(rsa_key, fmt)
    out = scan("deploy/server.key", data)
    ids = rule_ids(out)
    assert {"SL-SECRET-001", "SL-KEY-001"} <= ids
    for f in out:
        assert f.location.snippet is None
        assert "PRIVATE KEY" not in json.dumps(f.to_dict())
    assert next(f for f in out if f.rule_id == "SL-KEY-001").algorithm == "RSA-2048"


def test_openssh_and_encrypted_private_keys(ec_key):
    ssh = ec_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    out = scan("id_ecdsa", ssh)
    assert any(f.algorithm == "ECDSA-P256" for f in out if f.rule_id == "SL-KEY-001")
    enc = pem_private(ec_key, password=b"pw")
    out = scan("enc.pem", enc)
    secret = next(f for f in out if f.rule_id == "SL-SECRET-001")
    assert secret.details["encrypted"] is True
    assert "SL-KEY-004" in rule_ids(out)


def test_private_key_embedded_in_source(rsa_key):
    src = b'KEY = """' + pem_private(rsa_key) + b'"""\n'
    out = scan("app/settings.py", src)
    assert "SL-SECRET-001" in rule_ids(out)
    assert out[0].location.line == 1


def test_pq_private_key_by_oid():
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    key = mldsa.MLDSA44PrivateKey.generate()
    out = scan("pq.key", pem_private(key))
    assert any(f.rule_id == "SL-KEY-003" and f.algorithm.startswith("ML-DSA") for f in out)


def test_public_key_pem(ec_key):
    pub = ec_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    out = scan("pub.pem", pub)
    assert rule_ids(out) == {"SL-KEY-002"}


def test_containers():
    out = scan("keystore.p12", b"\x30\x82\x00\x10binary")
    assert {"SL-KEY-004", "SL-SECRET-001"} <= rule_ids(out)
    assert "PKCS#12" in out[0].title


def test_jwks():
    jwks = {
        "keys": [
            {"kty": "RSA", "kid": "a", "n": "x", "e": "AQAB"},
            {"kty": "OKP", "kid": "b", "crv": "Ed25519", "x": "x"},
            {"kty": "AKP", "kid": "c", "alg": "ML-DSA-65", "pub": "x"},
            {"kty": "EC", "kid": "d", "crv": "P-256", "x": "x", "y": "y", "d": "secret"},
        ]
    }
    out = scan("jwks.json", json.dumps(jwks, indent=1).encode())
    assert sum(f.rule_id == "SL-JWKS-001" for f in out) == 3
    assert any(f.rule_id == "SL-JWKS-002" and f.algorithm == "ML-DSA-65" for f in out)
    assert any(f.rule_id == "SL-SECRET-001" for f in out)
    assert not scan("package.json", b'{"name": "x", "kty": 1}')


def test_ssh_public_keys():
    data = (
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@b\n"
        b'from="10.0.0.1" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7vbqajDhA4G3B1Txy x@y\n'
    )
    out = scan("authorized_keys", data)
    assert {f.algorithm for f in out} == {"Ed25519", "RSA"}
    assert all(f.severity == Severity.MEDIUM for f in out)
    assert not scan("README.md", b"Use `ssh-rsa` keys only if you must.\n")


def test_garbage_does_not_crash():
    assert (
        scan("x.pem", b"-----BEGIN CERTIFICATE-----\nnot base64!!\n-----END CERTIFICATE-----\n")
        == []
    )
    assert scan("x.der", b"\x30\x03\x02\x01\x01") == []
    assert first_oid(b"\x30\xff") is None


def test_first_oid_and_describe():
    der = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    assert first_oid(der) == "1.2.840.113549.1.1.1"
    assert PQ_OIDS["2.16.840.1.101.3.4.3.20"].startswith("SLH-DSA")
    assert PQ_OIDS["2.16.840.1.101.3.4.4.2"] == "ML-KEM-768"
    assert describe_public_key(ec.generate_private_key(ec.SECP384R1()))[0] == "ECDSA-P384"
    assert describe_public_key(object())[0].startswith("unknown")
