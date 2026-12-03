"""Keys and certificates: PEM/DER/OpenSSH keys, X.509 certificates, JWKS.

Parsing only, via ``cryptography``. Private key material never leaves this module:
findings carry the path, key type and size, and no snippet.
"""

# shorline: ignore-file SL-AGILE-001, SL-JWT-001 -- algorithm-name lookup tables of the scanner itself

from __future__ import annotations

import base64
import datetime as dt
import json
import re
from collections.abc import Iterable, Iterator
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519

from shorline.catalog import finding
from shorline.detectors.base import RelPath, decode
from shorline.models import Finding, Location, Severity

KEY_EXTS = {
    ".pem",
    ".crt",
    ".cer",
    ".der",
    ".key",
    ".pub",
    ".p12",
    ".pfx",
    ".jks",
    ".jwks",
    ".json",
    ".keystore",
    ".p7b",
    ".csr",
}
KEY_NAMES = {
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    "id_rsa",
    "id_ecdsa",
    "id_ed25519",
    "id_dsa",
    "ssh_host_rsa_key",
    "ssh_host_ecdsa_key",
    "ssh_host_ed25519_key",
}
CONTAINER_EXTS = {
    ".p12": "PKCS#12",
    ".pfx": "PKCS#12",
    ".jks": "Java KeyStore",
    ".keystore": "Java KeyStore",
}

FEDERAL_PQC_DEADLINE = dt.datetime(2030, 12, 31, tzinfo=dt.timezone.utc)

# NIST CSOR: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
PQ_OIDS: dict[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
_SLH = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
]
for _i, _n in enumerate(_SLH):
    PQ_OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = _n
for _i, _n in enumerate(["HashML-DSA-44", "HashML-DSA-65", "HashML-DSA-87"]):
    PQ_OIDS[f"2.16.840.1.101.3.4.3.{32 + _i}"] = _n
for _i in range(12):
    PQ_OIDS[f"2.16.840.1.101.3.4.3.{35 + _i}"] = "Hash" + _SLH[_i]

CLASSICAL_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10046.2.1": "DH",
}

_PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.DOTALL)
_SSH_LINE = re.compile(
    r"^(?:\S+\s+)?(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)|"
    r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+AAAA[0-9A-Za-z+/]{20,}={0,3}",
    re.MULTILINE,
)
SSH_TYPE_ALG = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ssh-ed25519": "Ed25519",
    "ssh-ed448": "Ed448",
    "ecdsa-sha2-nistp256": "ECDSA-P256",
    "ecdsa-sha2-nistp384": "ECDSA-P384",
    "ecdsa-sha2-nistp521": "ECDSA-P521",
    "sk-ssh-ed25519@openssh.com": "Ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-P256",
}
_CURVES = {"secp256r1": "P256", "secp384r1": "P384", "secp521r1": "P521", "secp256k1": "secp256k1"}


# ---------------------------------------------------------------- DER helpers
def _read_tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end). Raises ValueError on malformed input."""
    if i + 2 > len(buf):
        raise ValueError("short")
    tag = buf[i]
    length = buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > len(buf):
            raise ValueError("bad length")
        length = int.from_bytes(buf[i : i + n], "big")
        i += n
    if i + length > len(buf):
        raise ValueError("overflow")
    return tag, i, i + length


def _decode_oid(b: bytes) -> str:
    if not b:
        raise ValueError("empty oid")
    first = b[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def first_oid(der: bytes, max_depth: int = 4) -> str | None:
    """Depth-first search for the first OBJECT IDENTIFIER (the algorithm in PKCS#8 / SPKI)."""

    def walk(start: int, end: int, depth: int) -> str | None:
        i = start
        while i < end:
            tag, cs, ce = _read_tlv(der, i)
            if tag == 0x06:
                return _decode_oid(der[cs:ce])
            if tag & 0x20 and depth < max_depth:  # constructed
                r = walk(cs, ce, depth + 1)
                if r:
                    return r
            i = ce
        return None

    try:
        return walk(0, len(der), 0)
    except (ValueError, IndexError):
        return None


def describe_public_key(key: Any) -> tuple[str, int | None]:
    """Normalized algorithm name and size (bits) for a cryptography key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return f"RSA-{key.key_size}", key.key_size
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        c = _CURVES.get(key.curve.name, key.curve.name)
        return f"ECDSA-{c}", key.curve.key_size
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "Ed25519", 256
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "Ed448", 456
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return "X25519", 256
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return "X448", 448
    name = type(key).__name__
    # DSA / DH by class name: touching cryptography's dsa/dh modules emits deprecation warnings.
    if re.fullmatch(r"_?(DSA|DH)(Public|Private)Key", name):
        size = getattr(key, "key_size", None)
        alg = "DSA" if name.lstrip("_").startswith("DSA") else "DH"
        return (f"{alg}-{size}" if size else alg), size
    m = re.match(r"(MLDSA|MLKEM|SLHDSA)(\d*)", name.upper().replace("_", ""))
    if m:
        alg = {"MLDSA": "ML-DSA", "MLKEM": "ML-KEM", "SLHDSA": "SLH-DSA"}[m.group(1)]
        return (f"{alg}-{m.group(2)}" if m.group(2) else alg), None
    return f"unknown ({name})", None


def is_pq(alg: str) -> bool:
    return alg.startswith(("ML-", "SLH-", "HashML", "HashSLH"))


def _cn(name: x509.Name) -> str:
    try:
        attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if attrs:
            return str(attrs[0].value)
    except ValueError:
        pass
    return name.rfc4514_string()[:120]


def _not_after(cert: x509.Certificate) -> dt.datetime:
    v = getattr(cert, "not_valid_after_utc", None)
    if v is not None:
        return v
    return cert.not_valid_after.replace(tzinfo=dt.timezone.utc)  # pragma: no cover


def _sig_name(cert: x509.Certificate) -> str:
    try:
        name = cert.signature_algorithm_oid._name  # e.g. sha256WithRSAEncryption
    except AttributeError:  # pragma: no cover
        name = None
    oid = cert.signature_algorithm_oid.dotted_string
    if oid in PQ_OIDS:
        return PQ_OIDS[oid]
    return name if name and name != "Unknown OID" else f"OID {oid}"


def analyze_certificate(cert: x509.Certificate) -> dict[str, Any]:
    info: dict[str, Any] = {
        "subject_cn": _cn(cert.subject),
        "issuer_cn": _cn(cert.issuer),
        "not_after": _not_after(cert).date().isoformat(),
        "signature_algorithm": _sig_name(cert),
    }
    try:
        alg, size = describe_public_key(cert.public_key())
    except (UnsupportedAlgorithm, ValueError):
        alg, size = "unknown", None
    if alg.startswith("unknown"):
        oid_obj = getattr(cert, "public_key_algorithm_oid", None)
        oid = oid_obj.dotted_string if oid_obj is not None else "?"
        alg = PQ_OIDS.get(oid, f"unknown algorithm (OID {oid})")
    info["key_algorithm"] = alg
    info["key_size"] = size
    return info


def certificate_findings(
    cert: x509.Certificate,
    detector: str,
    *,
    location: Location | None = None,
    target: str | None = None,
) -> list[Finding]:
    info = analyze_certificate(cert)
    alg = info["key_algorithm"]
    not_after = _not_after(cert)
    out: list[Finding] = []
    title_base = f"{alg} certificate (CN={info['subject_cn']})"
    if is_pq(alg):
        out.append(
            finding(
                "SL-CERT-002",
                detector,
                location=location,
                target=target,
                title=title_base,
                algorithm=alg,
                details=info,
            )
        )
    elif alg.startswith("unknown"):
        out.append(
            finding(
                "SL-CERT-003",
                detector,
                location=location,
                target=target,
                title=f"Certificate with {alg}",
                algorithm=alg,
                details=info,
            )
        )
    else:
        sev = Severity.MEDIUM
        if not_after > FEDERAL_PQC_DEADLINE:
            sev = sev.bump(1)
            info["note"] = "will still be in use past the 2030 federal PQC deadline"
        rule = "SL-TLS-005" if target else "SL-CERT-001"
        out.append(
            finding(
                rule,
                detector,
                location=location,
                target=target,
                title=title_base,
                algorithm=alg,
                severity=sev,
                details=info,
            )
        )
        if alg.startswith("RSA-") and (info["key_size"] or 2048) < 2048:
            out.append(
                finding(
                    "SL-CERT-005",
                    detector,
                    location=location,
                    target=target,
                    title=f"{alg} key is shorter than 2048 bits",
                    algorithm=alg,
                )
            )
    sig = str(info["signature_algorithm"]).lower()
    if "md5" in sig or "sha1" in sig:
        out.append(
            finding(
                "SL-CERT-004",
                detector,
                location=location,
                target=target,
                title=f"Certificate signed with {info['signature_algorithm']}",
                algorithm=str(info["signature_algorithm"]),
            )
        )
    return out


class KeysCertsDetector:
    name = "keys-certs"

    def applies_to(self, path: RelPath) -> bool:
        # Content sniffing does the real work; PEM blocks embedded in any text file count.
        return True

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]:
        rel = path.as_posix()
        suffix = path.suffix.lower()
        out: list[Finding] = []

        if suffix in CONTAINER_EXTS:
            out.append(
                finding(
                    "SL-KEY-004",
                    self.name,
                    location=Location(rel),
                    title=f"{CONTAINER_EXTS[suffix]} key store ({len(content)} bytes)",
                    details={"container": CONTAINER_EXTS[suffix], "size": len(content)},
                )
            )
            out.append(
                finding(
                    "SL-SECRET-001",
                    self.name,
                    location=Location(rel),
                    title=f"Key store committed to repository ({CONTAINER_EXTS[suffix]})",
                    confidence="medium",
                )
            )
            return out

        if b"-----BEGIN " in content:
            out.extend(self._pem(rel, content))
        elif suffix in {".der", ".cer", ".crt", ".key"} and content[:1] == b"\x30":
            out.extend(self._der(rel, content))

        if suffix in {".json", ".jwks"} and b'"kty"' in content:
            out.extend(self._jwks(rel, content))

        if (
            suffix == ".pub"
            or path.name in KEY_NAMES
            or b"ssh-" in content
            or b"ecdsa-sha2-" in content
        ):
            out.extend(self._ssh_lines(rel, content))
        return out

    # ------------------------------------------------------------ PEM
    def _pem(self, rel: str, content: bytes) -> Iterator[Finding]:
        for m in _PEM_RE.finditer(content):
            label = m.group(1).decode("ascii", "replace")
            line = content.count(b"\n", 0, m.start()) + 1
            loc = Location(rel, line, 1, None)
            block = m.group(0)
            if label == "CERTIFICATE":
                try:
                    cert = x509.load_pem_x509_certificate(block)
                except ValueError:
                    continue
                yield from certificate_findings(
                    cert, self.name, location=Location(rel, line, 1, None)
                )
            elif label.endswith("PRIVATE KEY"):
                yield from self._private_key(rel, loc, label, block)
            elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
                yield from self._public_key(loc, block, pem=True)

    def _private_key(self, rel: str, loc: Location, label: str, block: bytes) -> Iterator[Finding]:
        alg: str
        size: int | None = None
        encrypted = label == "ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in block
        if encrypted:
            alg = "unknown (encrypted)"
        else:
            try:
                if label == "OPENSSH PRIVATE KEY":
                    key: Any = serialization.load_ssh_private_key(block, password=None)
                else:
                    key = serialization.load_pem_private_key(block, password=None)
                alg, size = describe_public_key(key)
            except TypeError:
                alg, encrypted = "unknown (encrypted)", True
            except (ValueError, UnsupportedAlgorithm):
                alg = self._oid_alg_from_pem(block) or {
                    "RSA PRIVATE KEY": "RSA",
                    "EC PRIVATE KEY": "ECDSA",
                    "DSA PRIVATE KEY": "DSA",
                }.get(label, "unknown")
        details = {
            "type": f"PEM {label.lower()}",
            "algorithm": alg,
            "size_bits": size,
            "encrypted": encrypted,
        }
        yield finding(
            "SL-SECRET-001",
            self.name,
            location=loc,
            title=f"Private key committed to repository ({alg}{', encrypted' if encrypted else ''})",
            algorithm=alg,
            details=details,
        )
        if is_pq(alg):
            yield finding(
                "SL-KEY-003",
                self.name,
                location=loc,
                title=f"{alg} private key",
                algorithm=alg,
                details=details,
            )
        elif not alg.startswith("unknown"):
            yield finding(
                "SL-KEY-001",
                self.name,
                location=loc,
                title=f"{alg} private key",
                algorithm=alg,
                details=details,
            )
        else:
            yield finding(
                "SL-KEY-004",
                self.name,
                location=loc,
                title=f"Private key of undetermined type ({label.lower()})",
                details=details,
            )

    @staticmethod
    def _oid_alg_from_pem(block: bytes) -> str | None:
        body = b"".join(
            ln for ln in block.splitlines() if ln and not ln.startswith(b"-----") and b":" not in ln
        )
        try:
            der = base64.b64decode(body, validate=False)
        except ValueError:
            return None
        oid = first_oid(der)
        if oid is None:
            return None
        return PQ_OIDS.get(oid) or CLASSICAL_OIDS.get(oid) or f"unknown algorithm (OID {oid})"

    def _public_key(self, loc: Location, data: bytes, *, pem: bool) -> Iterator[Finding]:
        try:
            key = (
                serialization.load_pem_public_key(data)
                if pem
                else serialization.load_der_public_key(data)
            )
            alg, size = describe_public_key(key)
        except (ValueError, UnsupportedAlgorithm):
            alg = (self._oid_alg_from_pem(data) if pem else None) or "unknown"
            size = None
        if is_pq(alg):
            yield finding(
                "SL-KEY-003", self.name, location=loc, title=f"{alg} public key", algorithm=alg
            )
        elif not alg.startswith("unknown"):
            yield finding(
                "SL-KEY-002",
                self.name,
                location=loc,
                title=f"{alg} public key",
                algorithm=alg,
                details={"size_bits": size},
            )

    # ------------------------------------------------------------ DER
    def _der(self, rel: str, content: bytes) -> Iterator[Finding]:
        loc = Location(rel)
        try:
            cert = x509.load_der_x509_certificate(content)
            yield from certificate_findings(cert, self.name, location=loc)
            return
        except ValueError:
            pass
        try:
            key = serialization.load_der_private_key(content, password=None)
            alg, size = describe_public_key(key)
            details = {"type": "DER private key", "algorithm": alg, "size_bits": size}
            yield finding(
                "SL-SECRET-001",
                self.name,
                location=loc,
                title=f"Private key committed to repository ({alg})",
                algorithm=alg,
                details=details,
            )
            if not alg.startswith("unknown"):
                yield finding(
                    "SL-KEY-003" if is_pq(alg) else "SL-KEY-001",
                    self.name,
                    location=loc,
                    title=f"{alg} private key",
                    algorithm=alg,
                    details=details,
                )
            return
        except TypeError:
            yield finding(
                "SL-SECRET-001",
                self.name,
                location=loc,
                title="Encrypted private key committed to repository",
            )
            return
        except (ValueError, UnsupportedAlgorithm):
            pass
        yield from self._public_key(loc, content, pem=False)

    # ------------------------------------------------------------ JWKS
    def _jwks(self, rel: str, content: bytes) -> Iterator[Finding]:
        try:
            data = json.loads(decode(content))
        except (json.JSONDecodeError, ValueError):
            return
        keys: list[Any]
        if isinstance(data, dict) and isinstance(data.get("keys"), list):
            keys = data["keys"]
        elif isinstance(data, dict) and "kty" in data:
            keys = [data]
        else:
            return
        text = decode(content)
        for idx, k in enumerate(keys):
            if not isinstance(k, dict):
                continue
            kty = str(k.get("kty", ""))
            crv = k.get("crv")
            alg_hdr = k.get("alg")
            kid = k.get("kid")
            needle = f'"{kid}"' if kid else '"kty"'
            pos = text.find(needle)
            line = text.count("\n", 0, pos) + 1 if pos >= 0 else None
            loc = Location(rel, line, None, None)
            label = "/".join(str(x) for x in (kty, crv, alg_hdr) if x)
            if kty == "AKP":
                yield finding(
                    "SL-JWKS-002",
                    self.name,
                    location=loc,
                    title=f"JWKS key #{idx} {label}",
                    algorithm=str(alg_hdr or "ML-DSA"),
                )
            elif kty in ("RSA", "EC", "OKP"):
                alg = {"RSA": "RSA", "EC": f"ECDSA-{crv}", "OKP": str(crv or "EdDSA")}[kty]
                yield finding(
                    "SL-JWKS-001",
                    self.name,
                    location=loc,
                    title=f"JWKS key #{idx} {label}",
                    algorithm=alg,
                )
            if "d" in k and kty in ("RSA", "EC", "OKP", "AKP"):
                yield finding(
                    "SL-SECRET-001",
                    self.name,
                    location=loc,
                    title=f"Private JWK committed to repository (key #{idx}, {kty})",
                    algorithm=kty,
                )

    # ------------------------------------------------------------ OpenSSH
    def _ssh_lines(self, rel: str, content: bytes) -> Iterator[Finding]:
        text = decode(content)
        seen: set[str] = set()
        for m in _SSH_LINE.finditer(text):
            typ = m.group(1)
            line = text.count("\n", 0, m.start()) + 1
            key = f"{typ}:{line}"
            if key in seen:
                continue
            seen.add(key)
            yield finding(
                "SL-SSH-KEY-001",
                self.name,
                location=Location(rel, line, 1, f"{typ} AAAA…"),
                title=f"SSH key {typ}",
                algorithm=SSH_TYPE_ALG.get(typ, typ),
            )
