"""nginx: put X25519MLKEM768 in ssl_ecdh_curve for every TLS server block."""

from __future__ import annotations

import re

from shorline.detectors.configs import has_pq_group
from shorline.fixers.base import COMMENT_TLS, leading_ws, line_ending

DEFAULT_CURVES = "X25519MLKEM768:X25519:prime256v1"
_CURVE = re.compile(r"^(\s*ssl_ecdh_curve\s+)([^;#]+?)(\s*;.*)$")


def _code(line: str) -> str:
    i = line.find("#")
    return line if i < 0 else line[:i]


class NginxFixer:
    name = "nginx"
    rule_ids = frozenset({"SL-CFG-NGINX-001", "SL-CFG-NGINX-002"})
    runtime_note = (
        "nginx must be built against OpenSSL >= 3.5 (or BoringSSL / AWS-LC) for X25519MLKEM768; "
        "on older OpenSSL nginx will refuse to start. Check with: nginx -V 2>&1 | grep -i openssl; openssl version"
    )

    def fix(self, text: str) -> str:
        nl = line_ending(text)
        lines = text.splitlines()
        out: list[str] = []
        # Block tracking: stack of (kind, has_curve, cert_line_out_index, indent)
        stack: list[dict[str, object]] = []
        inherited_curve = False
        pending_inserts: list[tuple[int, str]] = []

        for raw in lines:
            code = _code(raw)
            m = _CURVE.match(raw)
            if m and not raw.lstrip().startswith("#"):
                value = m.group(2).strip()
                if stack:
                    stack[-1]["has_curve"] = True
                else:
                    inherited_curve = True
                if not has_pq_group(value) and value.lower() != "auto":
                    ind = leading_ws(raw)
                    if not (out and COMMENT_TLS in out[-1]):
                        out.append(f"{ind}# {COMMENT_TLS}")
                    raw = f"{m.group(1)}X25519MLKEM768:{value}{m.group(3)}"
            elif (
                re.match(r"\s*ssl_certificate\s", code)
                and stack
                and stack[-1]["kind"] == "server"
                and stack[-1].get("cert_idx") is None
            ):
                stack[-1]["cert_idx"] = len(out)
                stack[-1]["indent"] = leading_ws(raw)
            out.append(raw)

            opens = code.count("{")
            closes = code.count("}")
            for _ in range(opens):
                kind = (
                    "server"
                    if re.match(r"\s*server\s*\{", code)
                    and not any(s["kind"] == "server" for s in stack)
                    else "block"
                )
                parent_has = any(bool(s.get("has_curve")) for s in stack) or inherited_curve
                stack.append(
                    {"kind": kind, "has_curve": False, "cert_idx": None, "parent_has": parent_has}
                )
            for _ in range(closes):
                if not stack:
                    break
                blk = stack.pop()
                if (
                    blk["kind"] == "server"
                    and blk["cert_idx"] is not None
                    and not blk["has_curve"]
                    and not blk["parent_has"]
                ):
                    ind = str(blk.get("indent", "    "))
                    pending_inserts.append((int(blk["cert_idx"]) + 1, ind))  # type: ignore[call-overload]

        for idx, ind in sorted(pending_inserts, reverse=True):
            out[idx:idx] = [f"{ind}# {COMMENT_TLS}", f"{ind}ssl_ecdh_curve {DEFAULT_CURVES};"]
        result = nl.join(out)
        if text.endswith(("\n", "\r\n")):
            result += nl
        return result
