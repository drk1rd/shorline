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

AWS_ELB_POLICIES = (
    "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html"
)
AWS_NLB_POLICIES = (
    "https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html"
)
AWS_APIGW_POLICIES = "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html"
AWS_CLOUDFRONT_PQ = "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html"
AWS_ACM_KEYS = (
    "https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate-characteristics.html"
)
AWS_KMS_SPECS = (
    "https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html"
)
GCP_LB_PQ = "https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls"
GCP_KMS_ALGS = "https://docs.cloud.google.com/kms/docs/algorithms"
TF_TLS_KEY = (
    "https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/private_key"
)
CERT_MANAGER_API = "https://cert-manager.io/docs/reference/api-docs/"
TRAEFIK_35 = "https://github.com/traefik/traefik/blob/v3.5.0/CHANGELOG.md"
ISTIO_127 = "https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/"
ISTIO_MESH = "https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/"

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
    # --- infrastructure as code (iac detector) ---
    _r(
        "SL-TF-AWS-LB-001",
        "Load balancer TLS policy without hybrid PQ key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        "Use an ELB security policy with hybrid post-quantum key exchange (names containing "
        "'-PQ-', e.g. ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, which AWS recommends). "
        "--fix switches TLS13-*-2021-06 policies to their -PQ-2025-09 counterpart with the same "
        "minimum TLS version; for older policies pick one after checking client compatibility.",
        "infrastructure",
        (AWS_ELB_POLICIES, AWS_NLB_POLICIES),
        fixable=True,
    ),
    _r(
        "SL-TF-AWS-LB-002",
        "HTTPS/TLS listener without ssl_policy (API default ELBSecurityPolicy-2016-08 has no PQ)",
        QV,
        M,
        "ECDH",
        "key-exchange",
        "Set ssl_policy explicitly. Listeners created through the API, CLI or CloudFormation "
        "default to ELBSecurityPolicy-2016-08 (no TLS 1.3, no hybrid key exchange); "
        "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 is AWS's recommended policy.",
        "infrastructure",
        (AWS_ELB_POLICIES,),
    ),
    _r(
        "SL-TF-AWS-LB-003",
        "Load balancer TLS policy with hybrid PQ key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "infrastructure",
        (AWS_ELB_POLICIES,),
    ),
    _r(
        "SL-TF-AWS-APIGW-001",
        "API Gateway security policy without hybrid PQ key exchange",
        QV,
        M,
        "ECDH",
        "key-exchange",
        "Regional and private APIs can use SecurityPolicy_TLS13_1_2_PQ_2025_09 (or the PFS / FIPS "
        "PQ variants). Edge-optimized endpoints have no PQ-named policy.",
        "infrastructure",
        (AWS_APIGW_POLICIES,),
    ),
    _r(
        "SL-TF-AWS-APIGW-002",
        "API Gateway security policy with hybrid PQ key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "infrastructure",
        (AWS_APIGW_POLICIES,),
    ),
    _r(
        "SL-TF-AWS-CF-001",
        "CloudFront negotiates hybrid PQ key exchange with viewers (TLS 1.3, automatic)",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "CloudFront enables X25519MLKEM768 and SecP256r1MLKEM768 for TLS 1.3 viewers on every "
        "security policy; nothing to configure.",
        "infrastructure",
        (AWS_CLOUDFRONT_PQ,),
    ),
    _r(
        "SL-TF-AWS-ACM-001",
        "ACM certificate with a quantum-vulnerable key",
        QV,
        L,
        "RSA",
        "certificate",
        "ACM offers no ML-DSA certificates yet (RSA_2048 is the default). Nothing to change "
        "today: certificates are replaced on renewal. Prefer EC_prime256v1 for smaller keys.",
        "certificates",
        (AWS_ACM_KEYS,),
    ),
    _r(
        "SL-TF-AWS-KMS-001",
        "KMS asymmetric key with a quantum-vulnerable key spec",
        QV,
        M,
        "RSA",
        "signature",
        "For new signing keys that must stay trustworthy for years, consider ML_DSA_65 "
        "(AWS KMS supports ML_DSA_44/65/87). " + SIG_REMEDIATION,
        "infrastructure",
        (AWS_KMS_SPECS, FIPS_204),
    ),
    _r(
        "SL-TF-AWS-KMS-002",
        "KMS key with a post-quantum key spec",
        PQ,
        I_,
        "ML-DSA",
        "signature",
        "Post-quantum KMS key.",
        "infrastructure",
        (AWS_KMS_SPECS,),
    ),
    _r(
        "SL-TF-GCP-SSL-001",
        "Google Cloud SSL policy defers post-quantum key exchange",
        QV,
        H,
        "ECDH",
        "key-exchange",
        'post_quantum_key_exchange = "DEFERRED" turns off X25519MLKEM768 on Google Cloud load '
        "balancers until October 2027. Remove it (DEFAULT enables PQ) or set ENABLED.",
        "infrastructure",
        (GCP_LB_PQ,),
    ),
    _r(
        "SL-TF-GCP-SSL-002",
        "Google Cloud SSL policy enables post-quantum key exchange",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is enabled.",
        "infrastructure",
        (GCP_LB_PQ,),
    ),
    _r(
        "SL-TF-GCP-KMS-001",
        "Cloud KMS key with a quantum-vulnerable algorithm",
        QV,
        M,
        "RSA",
        "signature",
        "Cloud KMS offers PQ_SIGN_ML_DSA_44/65/87 and SLH-DSA signing, and ML_KEM_768/1024 and "
        "KEM_XWING key encapsulation. " + SIG_REMEDIATION,
        "infrastructure",
        (GCP_KMS_ALGS, FIPS_204),
    ),
    _r(
        "SL-TF-GCP-KMS-002",
        "Cloud KMS key with a post-quantum algorithm",
        PQ,
        I_,
        "ML-DSA",
        "signature",
        "Post-quantum Cloud KMS key.",
        "infrastructure",
        (GCP_KMS_ALGS,),
    ),
    _r(
        "SL-TF-TLS-001",
        "Terraform tls_private_key with a quantum-vulnerable algorithm",
        QV,
        M,
        "RSA",
        "key",
        "The hashicorp/tls provider only supports RSA, ECDSA and ED25519. Keys generated this "
        "way also end up in Terraform state; prefer a managed key service, and plan ML-DSA "
        "where the consumer supports it. " + SIG_REMEDIATION,
        "infrastructure",
        (TF_TLS_KEY,),
    ),
    _r(
        "SL-K8S-CERTMGR-001",
        "cert-manager Certificate with a quantum-vulnerable key",
        QV,
        L,
        "RSA",
        "certificate",
        "cert-manager releases support RSA (the default, 2048-bit), ECDSA and Ed25519 keys; "
        "ML-DSA is not in a release yet. Nothing urgent: certificates rotate on renewal. "
        "ECDSA P-256 is the smaller, faster choice today.",
        "certificates",
        (CERT_MANAGER_API,),
    ),
    _r(
        "SL-K8S-TRAEFIK-001",
        "Traefik curvePreferences without X25519MLKEM768",
        QV,
        H,
        "ECDH",
        "key-exchange",
        "An explicit curvePreferences list replaces Traefik's default. Add X25519MLKEM768 first "
        "(Traefik >= 3.5), or remove the list to use the default.",
        "infrastructure",
        (TRAEFIK_35,),
    ),
    _r(
        "SL-K8S-TRAEFIK-002",
        "Traefik curvePreferences include X25519MLKEM768",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "infrastructure",
        (TRAEFIK_35,),
    ),
    _r(
        "SL-K8S-ISTIO-001",
        "Istio tlsDefaults.ecdhCurves without X25519MLKEM768",
        QV,
        H,
        "ECDH",
        "key-exchange",
        "Add X25519MLKEM768 to meshConfig.tlsDefaults.ecdhCurves (Istio >= 1.26) for gateways, "
        "or set COMPLIANCE_POLICY=pqc (Istio >= 1.27) to require TLS 1.3 with X25519MLKEM768 "
        "on mTLS, gateways and xDS.",
        "infrastructure",
        (ISTIO_MESH, ISTIO_127),
    ),
    _r(
        "SL-K8S-ISTIO-002",
        "Istio post-quantum key exchange configured",
        PQ,
        I_,
        "X25519MLKEM768",
        "key-exchange",
        "Hybrid post-quantum key exchange is configured.",
        "infrastructure",
        (ISTIO_MESH, ISTIO_127),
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
