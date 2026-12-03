"""Terraform: switch an aws_lb_listener ssl_policy to its hybrid post-quantum counterpart.

Only policies with an exact -PQ-2025-09 counterpart (same minimum TLS version and variant) are
changed. Older policies get advice only: their nearest PQ policy would change which clients
can connect.
"""

from __future__ import annotations

import re

from shorline.detectors.iac import _RESOURCE, _block_end, elb_pq_twin
from shorline.fixers.base import line_ending

_POLICY = re.compile(r'^(\s*ssl_policy\s*=\s*")([^"\n]+)(".*)$')
_LISTENERS = ("aws_lb_listener", "aws_alb_listener")


class TerraformFixer:
    name = "terraform"
    rule_ids = frozenset({"SL-TF-AWS-LB-001"})
    runtime_note = (
        "Hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) are negotiated "
        "over TLS 1.3; TLS 1.2 clients keep classical key exchange. Review with: terraform plan"
    )

    def fix(self, text: str) -> str:
        nl = line_ending(text)
        spans = []
        for m in _RESOURCE.finditer(text):
            if m.group(1) == "resource" and m.group(2) in _LISTENERS:
                start = m.end() - 1
                spans.append((start, _block_end(text, start)))
        if not spans:
            return text
        out, pos = [], 0
        for raw in text.splitlines(keepends=True):
            in_listener = any(a <= pos <= b for a, b in spans)
            pos += len(raw)
            body = raw.rstrip("\r\n")
            ending = raw[len(body) :]
            pm = _POLICY.match(body) if in_listener else None
            twin = elb_pq_twin(pm.group(2)) if pm else None
            if pm and twin:
                indent = body[: len(body) - len(body.lstrip())]
                out.append(
                    f"{indent}# shorline: was {pm.group(2)}; same TLS versions plus hybrid PQ key exchange{nl}"
                )
                body = f"{pm.group(1)}{twin}{pm.group(3)}"
            out.append(body + ending)
        return "".join(out)
