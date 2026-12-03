"""JWT / JOSE algorithm usage in code and config."""

# shorline: ignore-file SL-AGILE-001, SL-JWT-001 -- algorithm-name lookup tables of the scanner itself

from __future__ import annotations

import re
from collections.abc import Iterable

from shorline.catalog import finding
from shorline.detectors.base import RelPath, decode, in_comment, line_col
from shorline.models import Finding, Location

JWT_ALGS = {
    "RS256": "RSA",
    "RS384": "RSA",
    "RS512": "RSA",
    "PS256": "RSA-PSS",
    "PS384": "RSA-PSS",
    "PS512": "RSA-PSS",
    "ES256": "ECDSA-P256",
    "ES384": "ECDSA-P384",
    "ES512": "ECDSA-P521",
    "ES256K": "ECDSA-secp256k1",
    "EdDSA": "EdDSA",
    "Ed25519": "Ed25519",
}

# Quoted alg literal, or a config assignment like JWT_ALG=RS256 / alg: ES256.
_QUOTED = re.compile(
    r"""(?P<q>['"`])(?P<alg>RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256K|256|384|512)|EdDSA)(?P=q)"""
)
_ASSIGN = re.compile(
    r"""(?i:\b[\w.\-]*(?:alg|algorithm|algorithms)[\w.\-]*\s*[:=]\s*\[?\s*)(?P<alg>RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256K|256|384|512)|EdDSA)\b"""
)
# Context words that make a bare quoted literal plausible as a JWT alg.
_CONTEXT = re.compile(r"(?i)jwt|jws|jose|token|alg|sign|verify|encode|decode|algorithm")

TEXT_EXTS = {
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".kt",
    ".rb",
    ".php",
    ".cs",
    ".rs",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".env",
    ".properties",
    ".conf",
    ".example",
    ".tf",
}


class JwtDetector:
    name = "jwt"

    def applies_to(self, path: RelPath) -> bool:
        name = path.name.lower()
        if name.startswith(".env"):
            return True
        return path.suffix.lower() in TEXT_EXTS and name not in (
            "package-lock.json",
            "composer.lock",
        )

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]:
        text = decode(content)
        if not any(a in text for a in ("RS", "PS", "ES", "EdDSA")):
            return []
        if path.suffix.lower() in (".json", ".jwks") and '"kty"' in text:
            return []  # JWKS: reported per key by the keys/certs detector
        rel = path.as_posix()
        lines = text.splitlines()
        out: list[Finding] = []
        seen: set[int] = set()
        for pat, needs_ctx in ((_ASSIGN, False), (_QUOTED, True)):
            for m in pat.finditer(text):
                line, col = line_col(text, m.start("alg"))
                if line in seen:
                    continue
                line_text = lines[line - 1] if line <= len(lines) else ""
                if needs_ctx and not _CONTEXT.search(line_text):
                    continue
                seen.add(line)
                alg = m.group("alg")
                conf = "low" if in_comment(line_text, col - 1) else "high"
                out.append(
                    finding(
                        "SL-JWT-001",
                        self.name,
                        location=Location(rel, line, col, line_text),
                        title=f"JWT algorithm {alg} ({JWT_ALGS[alg]})",
                        algorithm=JWT_ALGS[alg],
                        confidence=conf,
                        details={"jwt_alg": alg},
                    )
                )
        return out
