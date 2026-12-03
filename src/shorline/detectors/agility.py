"""Crypto-agility: the same hard-coded algorithm literal repeated across files.

Per-file ``scan`` emits internal observations; ``aggregate`` (run once in the main
process) turns literals seen in >= ``MIN_FILES`` files into NOT_AGILE findings.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable

from shorline.catalog import finding
from shorline.detectors.base import RelPath, decode, in_comment, line_col
from shorline.models import Category, Finding, Location, Severity, fingerprint_for

OBSERVATION = "SL-AGILE-OBS"
MIN_FILES = 3

_LITERAL = re.compile(
    r"""(?P<q>['"`])(?P<lit>RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256K|256|384|512)|EdDSA|"""
    r"""P-(?:256|384|521)|secp(?:256|384|521)r1|secp256k1|prime256v1|RSA-OAEP(?:-256)?|RSA-PSS|"""
    r"""RSASSA-PKCS1-v1_5|SHA(?:256|384|512)with(?:RSA|ECDSA)|ECDH|ECDSA|X25519|Ed25519)(?P=q)"""
)
_RSA_BITS = re.compile(
    r"(?i)(rsa|modulus|key_?size|keysize|bits)[^\n]{0,40}?\b(1024|2048|3072|4096)\b"
)

CODE_EXTS = {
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
    ".kts",
    ".rb",
    ".php",
    ".cs",
    ".rs",
    ".scala",
    ".swift",
    ".c",
    ".h",
    ".cc",
    ".cpp",
}


class AgilityDetector:
    name = "agility"

    def applies_to(self, path: RelPath) -> bool:
        return path.suffix.lower() in CODE_EXTS

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]:
        text = decode(content)
        rel = path.as_posix()
        lines = text.splitlines()
        seen: set[str] = set()
        out: list[Finding] = []

        def add(lit: str, offset: int) -> None:
            if lit in seen:
                return
            line, col = line_col(text, offset)
            lt = lines[line - 1] if line <= len(lines) else ""
            if in_comment(lt, col - 1):
                return
            seen.add(lit)
            out.append(
                Finding(
                    rule_id=OBSERVATION,
                    title=lit,
                    category=Category.NOT_AGILE,
                    severity=Severity.INFO,
                    algorithm=lit,
                    primitive="configuration",
                    detector=self.name,
                    location=Location(rel, line, col, lt),
                    details={"literal": lit},
                )
            )

        for m in _LITERAL.finditer(text):
            add(m.group("lit"), m.start("lit"))
        for m in _RSA_BITS.finditer(text):
            add(f"RSA {m.group(2)}", m.start(2))
        return out


def aggregate(observations: list[Finding]) -> list[Finding]:
    by_lit: dict[str, list[Finding]] = defaultdict(list)
    for o in observations:
        by_lit[o.details["literal"]].append(o)
    out = []
    for lit, obs in sorted(by_lit.items()):
        files = sorted({o.path for o in obs if o.path})
        if len(files) < MIN_FILES:
            continue
        first = min(
            obs,
            key=lambda o: (o.path or "", o.location.line if o.location and o.location.line else 0),
        )
        f = finding(
            "SL-AGILE-001",
            "agility",
            location=first.location,
            title=f'Algorithm literal "{lit}" hard-coded in {len(files)} files',
            algorithm=lit,
            details={"literal": lit, "files": files, "count": len(files)},
        )
        # Fingerprint on the literal, not the first location, so it is stable as files change.
        f.fingerprint = fingerprint_for("SL-AGILE-001", None, lit, None)
        out.append(f)
    return out
