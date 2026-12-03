"""sshd_config / ssh_config: prepend PQ hybrid KEX to an existing KexAlgorithms line."""

from __future__ import annotations

import re

from shorline.detectors.configs import PQ_SSH_KEX
from shorline.fixers.base import COMMENT_SSH, line_ending

PQ_PREFIX = "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com"
_KEX = re.compile(r"^(\s*KexAlgorithms)(\s*=?\s*)(\S+)(.*)$", re.IGNORECASE)


class SshdFixer:
    name = "sshd"
    rule_ids = frozenset({"SL-CFG-SSHD-001"})
    runtime_note = (
        "mlkem768x25519-sha256 needs OpenSSH >= 9.9 and sntrup761x25519-sha512@openssh.com needs "
        ">= 8.5; unknown names make sshd refuse to start. Check with: ssh -V, then sshd -t"
    )

    def fix(self, text: str) -> str:
        nl = line_ending(text)
        out: list[str] = []
        for raw in text.splitlines():
            m = _KEX.match(raw)
            if m and not raw.lstrip().startswith("#"):
                val = m.group(3)
                algs = [a.lower() for a in val.lstrip("+-^").split(",")]
                if not val.startswith(("+", "-", "^")) and not any(a in PQ_SSH_KEX for a in algs):
                    if not (out and COMMENT_SSH in out[-1]):
                        out.append(f"# {COMMENT_SSH}")
                    raw = f"{m.group(1)}{m.group(2)}{PQ_PREFIX},{val}{m.group(4)}"
            out.append(raw)
        result = nl.join(out)
        if text.endswith(("\n", "\r\n")):
            result += nl
        return result
