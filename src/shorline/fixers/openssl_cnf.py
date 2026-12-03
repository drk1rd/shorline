"""openssl.cnf and HAProxy: put X25519MLKEM768 first in the groups list."""

from __future__ import annotations

import re

from shorline.detectors.configs import has_pq_group
from shorline.fixers.base import COMMENT_TLS, leading_ws, line_ending

_GROUPS = re.compile(r"^(\s*(?:Groups|Curves)\s*=\s*)(\S+)(.*)$", re.IGNORECASE)
_SYSDEF = re.compile(r"^\s*system_default\s*=\s*(\S+)")
_SECTION = re.compile(r"^\s*\[\s*([^\]\s]+)\s*\]")
DEFAULT_GROUPS = "X25519MLKEM768:X25519:P-256"
OPENSSL_NOTE = (
    "X25519MLKEM768 needs OpenSSL >= 3.5; older OpenSSL rejects the whole Groups line and TLS "
    "clients/servers may fail. Check with: openssl version"
)


def _finish(text: str, out: list[str]) -> str:
    nl = line_ending(text)
    result = nl.join(out)
    if text.endswith(("\n", "\r\n")):
        result += nl
    return result


class OpensslCnfFixer:
    name = "openssl.cnf"
    rule_ids = frozenset({"SL-CFG-OPENSSL-001"})
    runtime_note = OPENSSL_NOTE

    def fix(self, text: str) -> str:
        lines = text.splitlines()
        out: list[str] = []
        has_groups_line = False
        for raw in lines:
            m = _GROUPS.match(raw)
            if m and not raw.lstrip().startswith("#"):
                has_groups_line = True
                if not has_pq_group(m.group(2)):
                    if not (out and COMMENT_TLS in out[-1]):
                        out.append(f"{leading_ws(raw)}# {COMMENT_TLS}")
                    raw = f"{m.group(1)}X25519MLKEM768:{m.group(2)}{m.group(3)}"
            out.append(raw)
        if has_groups_line:
            return _finish(text, out)
        # No Groups line: add one under the system_default section, if the file defines one.
        sysdef = next((m.group(1) for ln in lines if (m := _SYSDEF.match(ln))), None)
        if not sysdef:
            return text
        for i, ln in enumerate(out):
            sm = _SECTION.match(ln)
            if sm and sm.group(1) == sysdef:
                out[i + 1 : i + 1] = [f"# {COMMENT_TLS}", f"Groups = {DEFAULT_GROUPS}"]
                return _finish(text, out)
        return text


_HAPROXY = re.compile(r"^(\s*ssl-default-bind-curves\s+)(\S+)(.*)$")


class HaproxyFixer:
    name = "haproxy"
    rule_ids = frozenset({"SL-CFG-HAPROXY-001"})
    runtime_note = (
        "HAProxy passes the curves list to its TLS library: build against OpenSSL >= 3.5 (or AWS-LC) "
        "for X25519MLKEM768. Validate with: haproxy -c -f haproxy.cfg"
    )

    def fix(self, text: str) -> str:
        out: list[str] = []
        for raw in text.splitlines():
            m = _HAPROXY.match(raw)
            if m and not has_pq_group(m.group(2)):
                if not (out and COMMENT_TLS in out[-1]):
                    out.append(f"{leading_ws(raw)}# {COMMENT_TLS}")
                raw = f"{m.group(1)}X25519MLKEM768:{m.group(2)}{m.group(3)}"
            out.append(raw)
        return _finish(text, out)
