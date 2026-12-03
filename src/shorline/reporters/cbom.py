"""CycloneDX 1.6 cryptographic bill of materials (CBOM)."""

# shorline: ignore-file SL-AGILE-001, SL-JWT-001 -- algorithm-name lookup tables of the scanner itself

from __future__ import annotations

import datetime as dt
import json
import re
import uuid
from typing import Any

from shorline import REPO_URL, __version__
from shorline.models import Category, Finding, ScanResult

QUANTUM_LEVEL = {
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
    "ML-DSA-44": 2,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
    "X25519MLKEM768": 3,
    "SecP256r1MLKEM768": 3,
    "SecP384r1MLKEM1024": 5,
    "mlkem768x25519-sha256": 3,
}
_CURVES = {
    "P256": "secp256r1",
    "P-256": "secp256r1",
    "P384": "secp384r1",
    "P-384": "secp384r1",
    "P521": "secp521r1",
    "P-521": "secp521r1",
    "secp256k1": "secp256k1",
}


def _primitive(f: Finding) -> str:
    a = f.algorithm.upper()
    if "MLKEM" in a.replace("-", "") or "KYBER" in a or "SNTRUP" in a:
        return "kem"
    if a.startswith(("ML-DSA", "SLH-DSA", "HASHML", "HASHSLH")):
        return "signature"
    if f.primitive == "signature":
        return "signature"
    if f.primitive in ("key-exchange",) or a.startswith(
        ("X25519", "X448", "ECDH", "DH", "CURVE25519", "DIFFIE")
    ):
        return "key-agree"
    if f.primitive == "kem":
        return "kem"
    if f.primitive == "encryption":
        return "pke"
    if a.startswith(("ECDSA", "ED25519", "ED448", "EDDSA", "DSA")):
        return "signature"
    if a.startswith("RSA"):
        return "pke"
    return "unknown"


def _params(alg: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m = re.match(r"(?:RSA|DSA|DH)-(\d+)", alg)
    if m:
        out["parameterSetIdentifier"] = m.group(1)
    m = re.match(r"ECDSA-(\S+)", alg)
    if m and m.group(1) in _CURVES:
        out["curve"] = _CURVES[m.group(1)]
    m = re.match(r"ML-(?:KEM|DSA)-(\d+)", alg)
    if m:
        out["parameterSetIdentifier"] = m.group(1)
    if alg in ("Ed25519", "X25519"):
        out["curve"] = "curve25519" if alg == "X25519" else "ed25519"
    return out


def _occurrence(f: Finding) -> dict[str, Any]:
    occ: dict[str, Any] = {"location": f.path or f.target or "unknown"}
    if f.location and f.location.line:
        occ["line"] = f.location.line
    occ["additionalContext"] = f"{f.rule_id}: {f.title}"
    return occ


def _ref(kind: str, name: str) -> str:
    return f"crypto/{kind}/{re.sub(r'[^A-Za-z0-9._-]+', '-', name).strip('-').lower()}"


def cbom_dict(result: ScanResult) -> dict[str, Any]:
    algos: dict[str, dict[str, Any]] = {}
    certs: list[dict[str, Any]] = []
    for f in result.findings:
        if f.category not in (Category.QUANTUM_VULNERABLE, Category.PQ_READY):
            continue
        if f.detector == "dependencies" or f.primitive in ("library", "configuration"):
            continue
        if f.primitive == "certificate" and f.details.get("subject_cn") is not None:
            d = f.details
            not_after = d.get("not_after")
            cert: dict[str, Any] = {
                "type": "cryptographic-asset",
                "bom-ref": _ref("certificate", f"{d.get('subject_cn')}-{f.fingerprint[:8]}"),
                "name": str(d.get("subject_cn")),
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": str(d.get("subject_cn")),
                        "issuerName": str(d.get("issuer_cn")),
                        "certificateFormat": "X.509",
                        **({"notValidAfter": f"{not_after}T00:00:00Z"} if not_after else {}),
                    },
                },
                "evidence": {"occurrences": [_occurrence(f)]},
                "properties": [
                    {"name": "shorline:keyAlgorithm", "value": str(d.get("key_algorithm"))},
                    {
                        "name": "shorline:signatureAlgorithm",
                        "value": str(d.get("signature_algorithm")),
                    },
                    {"name": "shorline:category", "value": f.category.value},
                ],
            }
            certs.append(cert)
        name = f.algorithm
        if not name or name in ("n/a", "various") or name.startswith("unknown"):
            continue
        comp = algos.get(name)
        if comp is None:
            level = QUANTUM_LEVEL.get(
                name, 0 if f.category == Category.QUANTUM_VULNERABLE else None
            )
            props: dict[str, Any] = {
                "primitive": _primitive(f),
                "executionEnvironment": "unknown",
                "implementationPlatform": "unknown",
            }
            props.update(_params(name))
            if level is not None:
                props["nistQuantumSecurityLevel"] = level
            comp = {
                "type": "cryptographic-asset",
                "bom-ref": _ref("algorithm", name),
                "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "evidence": {"occurrences": []},
                "properties": [{"name": "shorline:category", "value": f.category.value}],
            }
            algos[name] = comp
        occs = comp["evidence"]["occurrences"]
        occ = _occurrence(f)
        if occ not in occs:
            occs.append(occ)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "shorline",
                        "version": __version__,
                        "externalReferences": [{"type": "vcs", "url": REPO_URL}],
                    }
                ]
            },
            "properties": [
                {"name": "shorline:score", "value": str(result.score)},
                {"name": "shorline:grade", "value": result.grade},
            ],
        },
        "components": list(algos.values()) + certs,
    }


def render_cbom(result: ScanResult) -> str:
    return json.dumps(cbom_dict(result), indent=2) + "\n"
