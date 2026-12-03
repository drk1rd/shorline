"""Metadata for rules emitted by built-in (non-YAML) detectors and probes.

YAML code rules carry their own metadata; this catalog covers the rest so that
``shorline rules``, ``shorline explain`` and SARIF rule descriptors see every rule.
"""

# shorline: ignore-file SL-AGILE-001, SL-JWT-001 -- algorithm-name lookup tables of the scanner itself

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from shorline.models import Category, Finding, Location, Severity

NIST_IR_8547 = "https://csrc.nist.gov/pubs/ir/8547/ipd"
FIPS_203 = "https://csrc.nist.gov/pubs/fips/203/final"
FIPS_204 = "https://csrc.nist.gov/pubs/fips/204/final"
FIPS_205 = "https://csrc.nist.gov/pubs/fips/205/final"
OPENSSL_35 = "https://github.com/openssl/openssl/releases/tag/openssl-3.5.0"
OPENSSH_REL = "https://www.openssh.com/releasenotes.html"
GO_124 = "https://go.dev/doc/go1.24"

TLS_KEX_REMEDIATION = (
    "Enable the hybrid key exchange X25519MLKEM768 (ML-KEM-768 combined with X25519). "
    "Key exchange is the urgent part: traffic recorded today could be decrypted later "
    "('harvest now, decrypt later'). Use a TLS library that supports it (OpenSSL >= 3.5, "
    "BoringSSL, AWS-LC, Go >= 1.24) and keep X25519 as a fallback for older clients."
)
SIG_REMEDIATION = (
    "Plan a move to ML-DSA (FIPS 204) signatures, ideally alongside your current algorithm "
    "during the transition. Signatures are lower urgency than key exchange: they only need "
    "to hold at the moment of verification, unless they protect long-lived artifacts."
)
SSH_KEX_REMEDIATION = (
    "Put mlkem768x25519-sha256 (OpenSSH >= 9.9) and/or sntrup761x25519-sha512@openssh.com "
    "first in KexAlgorithms. Do not remove existing entries until all clients are upgraded."
)
SSH_HOSTKEY_REMEDIATION = (
    "OpenSSH has post-quantum key exchange but no standard post-quantum host or user key type "
    "yet. Make sure post-quantum key exchange is enabled (that protects session confidentiality) "
    "and monitor OpenSSH releases for PQ signature keys. Not urgent."
)


@dataclass(frozen=True)
class CatalogRule:
    id: str
    title: str
    category: Category
    severity: Severity
    algorithm: str
    primitive: str
    remediation: str
    guide: str
    references: tuple[str, ...] = field(default_factory=tuple)
    fixable: bool = False


def _r(*args: Any, **kw: Any) -> CatalogRule:
    return CatalogRule(*args, **kw)


QV, PQ, NA, CW, INFO, SECRET = (
    Category.QUANTUM_VULNERABLE,
    Category.PQ_READY,
    Category.NOT_AGILE,
    Category.CLASSICAL_WEAK,
    Category.INFO,
    Category.SECRET,
)
H, M, L, I_, C = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO, Severity.CRITICAL

_RULES = [
    # --- keys & certificates ---
    _r(
        "SL-CERT-001",
        "Certificate with quantum-vulnerable public key",
        QV,
        M,
        "RSA",
        "certificate",
        SIG_REMEDIATION + " Certificates are replaced on renewal; the ecosystem move to ML-DSA "
        "certificates depends on your CA and clients.",
        "certificates",
        (FIPS_204, NIST_IR_8547),
    ),
    _r(
        "SL-CERT-002",
        "Certificate with post-quantum public key",
        PQ,
        I_,
        "ML-DSA",
        "certificate",
        "Post-quantum certificate detected. Make sure relying parties can verify it.",
        "certificates",
        (FIPS_204,),
    ),
    _r(
        "SL-CERT-003",
        "Certificate with unknown public key algorithm",
        INFO,
        I_,
        "unknown",
        "certificate",
        "The certificate uses an algorithm shorline does not recognise. Check it manually.",
        "certificates",
    ),
    _r(
        "SL-CERT-004",
        "Certificate signed with a weak hash (MD5/SHA-1)",
        CW,
        M,
        "SHA-1",
        "certificate",
        "Reissue the certificate with a SHA-256 (or stronger) signature.",
        "certificates",
    ),
    _r(
        "SL-CERT-005",
        "RSA key shorter than 2048 bits",
        CW,
        H,
        "RSA",
        "key",
        "Replace keys shorter than 2048 bits. They are weak even against classical attacks.",
        "rsa",
    ),
    _r(
        "SL-KEY-001",
        "Private key of a quantum-vulnerable type",
        QV,
        H,
        "RSA",
        "key",
        "Plan to replace this key with an ML-KEM (encryption/key exchange) or ML-DSA (signature) "
        "key, ideally in a hybrid with the current algorithm.",
        "private-keys-in-repo",
        (FIPS_203, FIPS_204),
    ),
    _r(
        "SL-KEY-002",
        "Public key of a quantum-vulnerable type",
        QV,
        M,
        "RSA",
        "key",
        SIG_REMEDIATION,
        "rsa",
        (FIPS_204,),
    ),
    _r(
        "SL-KEY-003",
        "Post-quantum key",
        PQ,
        I_,
        "ML-DSA",
        "key",
        "Post-quantum key detected.",
        "hybrid-why",
        (FIPS_203, FIPS_204),
    ),
    _r(
        "SL-KEY-004",
        "Encrypted key store or key container",
        INFO,
        I_,
        "unknown",
        "key",
        "Key store found (not decrypted). Inventory the keys inside it with its own tooling "
        "(e.g. keytool -list, openssl pkcs12 -info).",
        "private-keys-in-repo",
    ),
    _r(
        "SL-SECRET-001",
        "Private key committed to repository",
        SECRET,
        H,
        "n/a",
        "key",
        "Remove the private key from the repository and its history, rotate it, and load "
        "keys from a secret manager or environment at runtime.",
        "private-keys-in-repo",
        (
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository",
        ),
    ),
    _r(
        "SL-SSH-KEY-001",
        "SSH key of a quantum-vulnerable type",
        QV,
        M,
        "Ed25519",
        "key",
        SSH_HOSTKEY_REMEDIATION,
        "ssh",
        (OPENSSH_REL,),
    ),
    _r(
        "SL-JWKS-001",
        "JWKS key of a quantum-vulnerable type",
        QV,
        M,
        "RSA",
        "signature",
        SIG_REMEDIATION + " For JOSE, ML-DSA is being standardised as the 'AKP' key type.",
        "jwt",
        (FIPS_204,),
    ),
    _r(
        "SL-JWKS-002",
        "JWKS key of a post-quantum type (AKP)",
        PQ,
        I_,
        "ML-DSA",
        "signature",
        "Post-quantum JWK detected.",
        "jwt",
        (FIPS_204,),
    ),
    # --- server configs ---
    _r(
        "SL-CFG-NGINX-001",
        "nginx TLS curves without hybrid post-quantum key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION,
        "tls-server",
        (OPENSSL_35,),
        True,
    ),
    _r(
        "SL-CFG-NGINX-002",
        "nginx TLS relies on library default groups",
        INFO,
        I_,
        "unknown",
        "key-exchange",
        "No ssl_ecdh_curve set: nginx uses its TLS library defaults. Run "
        "`shorline probe <host>` against the deployed server to confirm what is negotiated.",
        "tls-server",
        (OPENSSL_35,),
        True,
    ),
    _r(
        "SL-CFG-NGINX-003",
        "nginx TLS with hybrid post-quantum key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "tls-server",
        (OPENSSL_35,),
    ),
    _r(
        "SL-CFG-APACHE-001",
        "Apache TLS groups without hybrid post-quantum key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION,
        "tls-server",
        (OPENSSL_35,),
    ),
    _r(
        "SL-CFG-APACHE-002",
        "Apache TLS with hybrid post-quantum key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "tls-server",
    ),
    _r(
        "SL-CFG-HAPROXY-001",
        "HAProxy TLS curves without hybrid post-quantum key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION,
        "tls-server",
        (OPENSSL_35,),
        True,
    ),
    _r(
        "SL-CFG-HAPROXY-002",
        "HAProxy TLS with hybrid post-quantum key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "tls-server",
    ),
    _r(
        "SL-CFG-CADDY-001",
        "Caddy curves restricted without X25519MLKEM768",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION + " Caddy is built with Go; remove the explicit "
        "curves restriction or add x25519mlkem768.",
        "tls-server",
        (GO_124,),
    ),
    _r(
        "SL-CFG-OPENSSL-001",
        "openssl.cnf groups without hybrid post-quantum key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION,
        "tls-server",
        (OPENSSL_35,),
        True,
    ),
    _r(
        "SL-CFG-OPENSSL-002",
        "openssl.cnf with hybrid post-quantum key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "tls-server",
        (OPENSSL_35,),
    ),
    _r(
        "SL-CFG-K8S-001",
        "Ingress/Envoy ECDH curves without X25519MLKEM768",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION,
        "tls-server",
        (OPENSSL_35,),
    ),
    _r(
        "SL-CFG-SSHD-001",
        "SSH KexAlgorithms without post-quantum key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        SSH_KEX_REMEDIATION,
        "ssh",
        (OPENSSH_REL,),
        True,
    ),
    _r(
        "SL-CFG-SSHD-002",
        "SSH KexAlgorithms relies on OpenSSH defaults",
        INFO,
        I_,
        "unknown",
        "key-exchange",
        "No KexAlgorithms set. Recent OpenSSH defaults already prefer "
        "post-quantum hybrid key exchange; check the installed OpenSSH version.",
        "ssh",
        (OPENSSH_REL,),
    ),
    _r(
        "SL-CFG-SSHD-003",
        "SSH post-quantum key exchange configured",
        PQ,
        I_,
        "mlkem768x25519-sha256",
        "key-exchange",
        "Post-quantum hybrid SSH key exchange configured.",
        "ssh",
        (OPENSSH_REL,),
    ),
    _r(
        "SL-CFG-SSHD-004",
        "SSH host key algorithms are quantum-vulnerable",
        QV,
        M,
        "Ed25519",
        "signature",
        SSH_HOSTKEY_REMEDIATION,
        "ssh",
        (OPENSSH_REL,),
    ),
    # --- dependencies ---
    _r(
        "SL-DEP-001",
        "Dependency providing quantum-vulnerable cryptography",
        QV,
        L,
        "RSA",
        "library",
        "This dependency signals possible use of quantum-vulnerable algorithms; code findings "
        "confirm actual use. Check whether the library offers ML-KEM / ML-DSA, or plan a swap.",
        "hybrid-why",
    ),
    _r(
        "SL-DEP-002",
        "Dependency providing post-quantum cryptography",
        PQ,
        I_,
        "ML-KEM",
        "library",
        "Post-quantum capable dependency detected.",
        "hybrid-why",
    ),
    _r(
        "SL-DEP-003",
        "Dependency whose algorithm depends on configuration",
        INFO,
        I_,
        "unknown",
        "library",
        "The algorithm used depends on how this library is configured; see code findings.",
        "jwt",
    ),
    _r(
        "SL-GO-MOD-001",
        "Go >= 1.24 TLS defaults include X25519MLKEM768",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Go 1.24+ enables hybrid X25519MLKEM768 by default when "
        "tls.Config.CurvePreferences is nil.",
        "tls-server",
        (GO_124,),
    ),
    # --- jwt & agility ---
    _r(
        "SL-JWT-001",
        "JWT signed with a quantum-vulnerable algorithm",
        QV,
        M,
        "RSA",
        "signature",
        SIG_REMEDIATION + " For JOSE, use ML-DSA (draft algorithms ML-DSA-44/65/87) when your "
        "library supports it; meanwhile keep the algorithm in one config value.",
        "jwt",
        ("https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/", FIPS_204),
    ),
    _r(
        "SL-AGILE-001",
        "Hard-coded algorithm literal repeated across files",
        NA,
        L,
        "various",
        "configuration",
        "Centralize algorithm choice so you can swap it once. If the new PQC "
        "standards also need to change later, you'll be glad you did.",
        "agility",
    ),
    # --- probes ---
    _r(
        "SL-TLS-001",
        "TLS server negotiates classical-only key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION,
        "tls-server",
        (OPENSSL_35, NIST_IR_8547),
    ),
    _r(
        "SL-TLS-002",
        "TLS server negotiates hybrid post-quantum key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange negotiated.",
        "tls-server",
    ),
    _r(
        "SL-TLS-003",
        "TLS server uses legacy draft Kyber codepoint",
        PQ,
        L,
        "X25519Kyber768Draft00",
        "key-exchange",
        "The server prefers the pre-standard X25519Kyber768Draft00 codepoint. "
        "Upgrade to X25519MLKEM768.",
        "tls-server",
    ),
    _r(
        "SL-TLS-004",
        "TLS server does not support TLS 1.3",
        QV,
        H,
        "ECDH",
        "key-exchange",
        TLS_KEX_REMEDIATION + " Hybrid post-quantum key exchange requires TLS 1.3.",
        "tls-server",
    ),
    _r(
        "SL-TLS-005",
        "TLS certificate uses a quantum-vulnerable signature algorithm",
        QV,
        M,
        "RSA",
        "certificate",
        SIG_REMEDIATION,
        "certificates",
        (FIPS_204,),
    ),
    _r(
        "SL-TLS-006",
        "TLS certificate did not verify",
        CW,
        M,
        "n/a",
        "certificate",
        "The certificate chain did not verify against the system trust store.",
        "certificates",
    ),
    _r(
        "SL-SSH-001",
        "SSH server offers no post-quantum key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        SSH_KEX_REMEDIATION,
        "ssh",
        (OPENSSH_REL,),
    ),
    _r(
        "SL-SSH-002",
        "SSH server offers post-quantum key exchange",
        PQ,
        I_,
        "mlkem768x25519-sha256",
        "key-exchange",
        "Server supports post-quantum hybrid key "
        "exchange; clients on OpenSSH >= 9.9 can negotiate mlkem768x25519-sha256, and OpenSSH "
        ">= 10.0 prefers it by default.",
        "ssh",
        (OPENSSH_REL,),
    ),
    _r(
        "SL-SSH-003",
        "SSH server host key algorithms are quantum-vulnerable",
        QV,
        M,
        "Ed25519",
        "signature",
        SSH_HOSTKEY_REMEDIATION,
        "ssh",
        (OPENSSH_REL,),
    ),
]

CATALOG: dict[str, CatalogRule] = {r.id: r for r in _RULES}


def finding(
    rule_id: str,
    detector: str,
    *,
    location: Location | None = None,
    target: str | None = None,
    title: str | None = None,
    algorithm: str | None = None,
    severity: Severity | None = None,
    category: Category | None = None,
    confidence: str = "high",
    remediation: str | None = None,
    details: dict[str, Any] | None = None,
    fix_available: bool | None = None,
    primitive: str | None = None,
) -> Finding:
    r = CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        title=title or r.title,
        category=category or r.category,
        severity=severity or r.severity,
        algorithm=algorithm or r.algorithm,
        primitive=primitive or r.primitive,
        detector=detector,
        location=location,
        target=target,
        confidence=confidence,
        fix_available=r.fixable if fix_available is None else fix_available,
        remediation=remediation or r.remediation,
        references=list(r.references),
        guide=r.guide,
        details=details or {},
    )
