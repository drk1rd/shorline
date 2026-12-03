"""Infrastructure as code: Terraform (AWS, Google Cloud, tls provider) and Kubernetes / Helm
(cert-manager, Traefik, Istio). Facts and sources are in docs/decisions.md, entry 20.

ingress-nginx ``ssl-ecdh-curve`` and Envoy ``ecdh_curves`` are handled by the configs detector.
"""

# shorline: ignore-file SL-AGILE-001 -- policy and algorithm names are the scanner's lookup tables

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import yaml

from shorline.catalog import finding
from shorline.detectors.base import RelPath, decode
from shorline.models import Finding, Location

PQ_GROUP = re.compile(r"(?i)\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b")

# ------------------------------------------------------------------ AWS ELB policies
ELB_DEFAULT_POLICY = "ELBSecurityPolicy-2016-08"
ELB_RECOMMENDED = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
_ELB_TWIN = re.compile(r"^ELBSecurityPolicy-TLS13-1-(3|2|0)-(Res-|Ext1-|Ext2-)?2021-06$")


def elb_policy_is_pq(name: str) -> bool:
    return "-PQ-" in name


def elb_pq_twin(name: str) -> str | None:
    """The -PQ-2025-09 policy with the same minimum TLS version and variant, if AWS has one."""
    m = _ELB_TWIN.match(name)
    if not m:
        return None
    return f"ELBSecurityPolicy-TLS13-1-{m.group(1)}-{m.group(2) or ''}PQ-2025-09"


# ------------------------------------------------------------------ HCL (just enough)
_RESOURCE = re.compile(r'^\s*(resource|data)\s+"([\w-]+)"\s+"([\w-]+)"\s*\{', re.M)
_ATTR = re.compile(r'^\s*([\w-]+)\s*=\s*(?:"([^"\n]*)"|([\w.\[\]-]+))', re.M)
_VAR = re.compile(r'variable\s+"([\w-]+)"\s*\{[^{}]*?default\s*=\s*"([^"\n]*)"', re.S)


@dataclass
class Attr:
    value: str | None  # None when not a literal we could resolve
    raw: str
    line: int


@dataclass
class Block:
    type: str
    name: str
    line: int
    attrs: dict[str, list[Attr]]


def _block_end(text: str, open_brace: int) -> int:
    depth, i, n = 0, open_brace, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "#" or text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def hcl_blocks(text: str) -> list[Block]:
    variables = dict(_VAR.findall(text))
    out = []
    for m in _RESOURCE.finditer(text):
        start = m.end() - 1
        end = _block_end(text, start)
        body = text[start:end]
        base_line = text.count("\n", 0, start) + 1
        attrs: dict[str, list[Attr]] = {}
        for a in _ATTR.finditer(body):
            literal, expr = a.group(2), a.group(3)
            value = literal
            if value is None and expr and expr.startswith("var."):
                value = variables.get(expr[4:])
            line = base_line + body.count("\n", 0, a.start(1))
            attrs.setdefault(a.group(1), []).append(Attr(value, literal or expr or "", line))
        out.append(Block(m.group(2), m.group(3), text.count("\n", 0, m.start(1)) + 1, attrs))
    return out


def _first(block: Block, key: str) -> Attr | None:
    vals = block.attrs.get(key)
    return vals[0] if vals else None


# ------------------------------------------------------------------ YAML (with line numbers)
_TEMPLATE_LINE = re.compile(r"^\s*\{\{-?.*?-?\}\}\s*$")
_TEMPLATE_INLINE = re.compile(r"\{\{-?.*?-?\}\}")


def _detemplate(text: str) -> str:
    """Make a Helm template parseable: drop control lines, neutralise inline actions."""
    out = []
    for line in text.split("\n"):
        if _TEMPLATE_LINE.match(line):
            out.append("")
        else:
            out.append(_TEMPLATE_INLINE.sub("TEMPLATED", line))
    return "\n".join(out)


def _yaml_docs(text: str) -> list[yaml.Node]:
    for candidate in (text, _detemplate(text)):
        try:
            return [d for d in yaml.compose_all(candidate, Loader=yaml.SafeLoader) if d is not None]
        except yaml.YAMLError:
            continue
    return []


def _get(node: yaml.Node | None, *path: str) -> yaml.Node | None:
    for key in path:
        if not isinstance(node, yaml.MappingNode):
            return None
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode) and k.value == key:
                node = v
                break
        else:
            return None
    return node


def _scalar(node: yaml.Node | None) -> str | None:
    return node.value if isinstance(node, yaml.ScalarNode) else None


def _strings(node: yaml.Node | None) -> list[str]:
    if isinstance(node, yaml.ScalarNode):
        return [x.strip() for x in str(node.value).split(",") if x.strip()]
    if isinstance(node, yaml.SequenceNode):
        return [str(n.value) for n in node.value if isinstance(n, yaml.ScalarNode)]
    return []


def _walk(
    node: yaml.Node, key: str | None = None
) -> Iterator[tuple[str | None, yaml.Node, yaml.Node]]:
    """Yield (key, value node, parent mapping) for every mapping entry in the tree."""
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            kname = k.value if isinstance(k, yaml.ScalarNode) else None
            yield kname, v, node
            yield from _walk(v, kname)
    elif isinstance(node, yaml.SequenceNode):
        for v in node.value:
            yield from _walk(v, key)


def _line(node: yaml.Node) -> int:
    return node.start_mark.line + 1


# ------------------------------------------------------------------ detector
class IacDetector:
    name = "iac"

    def applies_to(self, path: RelPath) -> bool:
        lower = path.name.lower()
        return lower.endswith((".tf", ".yaml", ".yml"))

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]:
        text = decode(content)
        rel = path.as_posix()
        lines = text.splitlines()
        if path.name.lower().endswith(".tf"):
            return list(self._terraform(rel, text, lines))
        if not re.search(
            r"cert-manager\.io|curvePreferences|ecdhCurves|COMPLIANCE_POLICY|tlsDefaults", text
        ):
            return []
        return list(self._kubernetes(rel, text, lines))

    def _loc(self, rel: str, lines: list[str], line: int) -> Location:
        return Location(rel, line, 1, lines[line - 1] if 0 < line <= len(lines) else "")

    # -------------------------------------------------------------- terraform
    def _terraform(self, rel: str, text: str, lines: list[str]) -> Iterator[Finding]:
        for b in hcl_blocks(text):
            handler = getattr(self, "_tf_" + b.type, None)
            if handler is not None:
                yield from handler(rel, lines, b)

    def _tf_aws_lb_listener(self, rel: str, lines: list[str], b: Block) -> Iterator[Finding]:
        proto = _first(b, "protocol")
        policy = _first(b, "ssl_policy")
        if policy is None:
            if proto and (proto.value or "").upper() in ("HTTPS", "TLS"):
                yield finding(
                    "SL-TF-AWS-LB-002",
                    self.name,
                    location=self._loc(rel, lines, proto.line),
                    details={"resource": f"{b.type}.{b.name}", "default": ELB_DEFAULT_POLICY},
                )
            return
        if policy.value is None:
            return  # a reference we could not resolve
        loc = self._loc(rel, lines, policy.line)
        details: dict[str, Any] = {"resource": f"{b.type}.{b.name}", "policy": policy.value}
        if elb_policy_is_pq(policy.value):
            yield finding("SL-TF-AWS-LB-003", self.name, location=loc, details=details)
            return
        twin = elb_pq_twin(policy.value)
        if twin:
            details["suggested"] = twin
        yield finding(
            "SL-TF-AWS-LB-001",
            self.name,
            location=loc,
            title=f"Load balancer TLS policy {policy.value} has no hybrid PQ key exchange",
            details=details,
            fix_available=twin is not None and policy.raw == policy.value,
        )

    _tf_aws_alb_listener = _tf_aws_lb_listener

    def _tf_api_gateway(self, rel: str, lines: list[str], b: Block) -> Iterator[Finding]:
        for attr in b.attrs.get("security_policy", []):
            if attr.value is None:
                continue
            loc = self._loc(rel, lines, attr.line)
            details = {"resource": f"{b.type}.{b.name}", "policy": attr.value}
            if "_PQ_" in attr.value:
                yield finding("SL-TF-AWS-APIGW-002", self.name, location=loc, details=details)
            else:
                yield finding("SL-TF-AWS-APIGW-001", self.name, location=loc, details=details)

    _tf_aws_api_gateway_domain_name = _tf_api_gateway
    _tf_aws_apigatewayv2_domain_name = _tf_api_gateway

    def _tf_aws_cloudfront_distribution(
        self, rel: str, lines: list[str], b: Block
    ) -> Iterator[Finding]:
        yield finding(
            "SL-TF-AWS-CF-001",
            self.name,
            location=self._loc(rel, lines, b.line),
            details={"resource": f"{b.type}.{b.name}"},
        )

    def _tf_aws_acm_certificate(self, rel: str, lines: list[str], b: Block) -> Iterator[Finding]:
        if _first(b, "private_key") is not None:
            return  # imported certificate; the keys/certs detector reads the PEM itself
        alg = _first(b, "key_algorithm")
        value = alg.value if alg else "RSA_2048"
        if value is None:
            return
        yield finding(
            "SL-TF-AWS-ACM-001",
            self.name,
            location=self._loc(rel, lines, alg.line if alg else b.line),
            title=f"ACM certificate key {value}" + ("" if alg else " (default)"),
            algorithm="RSA" if value.startswith("RSA") else "ECDSA",
            details={"resource": f"{b.type}.{b.name}", "key_algorithm": value},
        )

    def _tf_aws_kms_key(self, rel: str, lines: list[str], b: Block) -> Iterator[Finding]:
        for key in ("customer_master_key_spec", "key_spec"):
            attr = _first(b, key)
            if attr is None or attr.value is None:
                continue
            v = attr.value
            loc = self._loc(rel, lines, attr.line)
            details = {"resource": f"{b.type}.{b.name}", "key_spec": v}
            if v.startswith(("ML_DSA_", "ML_KEM_")):
                yield finding(
                    "SL-TF-AWS-KMS-002", self.name, location=loc, algorithm=v, details=details
                )
            elif v.startswith(("RSA_", "ECC_", "SM2")):
                yield finding(
                    "SL-TF-AWS-KMS-001",
                    self.name,
                    location=loc,
                    title=f"KMS asymmetric key {v}",
                    algorithm="RSA" if v.startswith("RSA") else "ECC",
                    details=details,
                )

    def _tf_google_compute_ssl_policy(
        self, rel: str, lines: list[str], b: Block
    ) -> Iterator[Finding]:
        attr = _first(b, "post_quantum_key_exchange")
        if attr is None or attr.value is None:
            return
        loc = self._loc(rel, lines, attr.line)
        details = {"resource": f"{b.type}.{b.name}", "post_quantum_key_exchange": attr.value}
        if attr.value.upper() == "DEFERRED":
            yield finding("SL-TF-GCP-SSL-001", self.name, location=loc, details=details)
        elif attr.value.upper() == "ENABLED":
            yield finding("SL-TF-GCP-SSL-002", self.name, location=loc, details=details)

    def _tf_google_kms_crypto_key(self, rel: str, lines: list[str], b: Block) -> Iterator[Finding]:
        for attr in b.attrs.get("algorithm", []):
            v = attr.value
            if v is None:
                continue
            loc = self._loc(rel, lines, attr.line)
            details = {"resource": f"{b.type}.{b.name}", "algorithm": v}
            if v.startswith(("PQ_SIGN_", "ML_KEM_", "KEM_XWING")):
                yield finding(
                    "SL-TF-GCP-KMS-002", self.name, location=loc, algorithm=v, details=details
                )
            elif v.startswith(("RSA_", "EC_SIGN_")):
                yield finding(
                    "SL-TF-GCP-KMS-001",
                    self.name,
                    location=loc,
                    title=f"Cloud KMS key {v}",
                    algorithm="RSA" if v.startswith("RSA") else "ECDSA",
                    details=details,
                )

    def _tf_tls_private_key(self, rel: str, lines: list[str], b: Block) -> Iterator[Finding]:
        attr = _first(b, "algorithm")
        if attr is None or attr.value is None:
            return
        v = attr.value.upper()
        yield finding(
            "SL-TF-TLS-001",
            self.name,
            location=self._loc(rel, lines, attr.line),
            title=f"Terraform tls_private_key {v}",
            algorithm={"ED25519": "Ed25519"}.get(v, v),
            details={"resource": f"{b.type}.{b.name}", "algorithm": v},
        )

    # -------------------------------------------------------------- kubernetes / helm
    def _kubernetes(self, rel: str, text: str, lines: list[str]) -> Iterator[Finding]:
        for doc in _yaml_docs(text):
            kind = _scalar(_get(doc, "kind")) or ""
            api = _scalar(_get(doc, "apiVersion")) or ""
            if kind == "Certificate" and api.startswith("cert-manager.io/"):
                yield from self._cert_manager(rel, lines, doc)
            for key, value, parent in _walk(doc):
                if key == "curvePreferences":
                    yield from self._traefik(rel, lines, value)
                elif key == "ecdhCurves":
                    yield from self._istio_curves(rel, lines, value)
                elif key == "COMPLIANCE_POLICY" and (_scalar(value) or "").lower() == "pqc":
                    yield finding(
                        "SL-K8S-ISTIO-002", self.name, location=self._loc(rel, lines, _line(value))
                    )
                elif key == "name" and _scalar(value) == "COMPLIANCE_POLICY":
                    env_value = _scalar(_get(parent, "value")) or ""
                    if env_value.lower() == "pqc":
                        yield finding(
                            "SL-K8S-ISTIO-002",
                            self.name,
                            location=self._loc(rel, lines, _line(value)),
                        )

    def _cert_manager(self, rel: str, lines: list[str], doc: yaml.Node) -> Iterator[Finding]:
        pk = _get(doc, "spec", "privateKey")
        alg_node = _get(pk, "algorithm")
        alg = _scalar(alg_node)
        if alg and alg.upper() == "TEMPLATED":
            return
        size = _scalar(_get(pk, "size"))
        name = _scalar(_get(doc, "metadata", "name")) or "?"
        shown = alg or "RSA"
        if shown.upper() == "RSA":
            label = f"RSA-{size or 2048}"
        elif shown.upper() == "ECDSA":
            label = f"ECDSA P-{size or 256}"
        else:
            label = shown
        yield finding(
            "SL-K8S-CERTMGR-001",
            self.name,
            location=self._loc(rel, lines, _line(alg_node) if alg_node else _line(doc)),
            title=f"cert-manager Certificate {name}: {label} key" + ("" if alg else " (default)"),
            algorithm={"RSA": "RSA", "ECDSA": "ECDSA", "ED25519": "Ed25519"}.get(
                shown.upper(), shown
            ),
            details={"certificate": name, "algorithm": shown, "size": size},
        )

    def _traefik(self, rel: str, lines: list[str], node: yaml.Node) -> Iterator[Finding]:
        curves = _strings(node)
        if not curves or any(c.upper() == "TEMPLATED" for c in curves):
            return
        loc = self._loc(rel, lines, _line(node))
        if any(PQ_GROUP.search(c) for c in curves):
            yield finding("SL-K8S-TRAEFIK-002", self.name, location=loc, details={"curves": curves})
        else:
            yield finding("SL-K8S-TRAEFIK-001", self.name, location=loc, details={"curves": curves})

    def _istio_curves(self, rel: str, lines: list[str], node: yaml.Node) -> Iterator[Finding]:
        curves = _strings(node)
        if not curves or any(c.upper() == "TEMPLATED" for c in curves):
            return
        loc = self._loc(rel, lines, _line(node))
        if any(PQ_GROUP.search(c) for c in curves):
            yield finding("SL-K8S-ISTIO-002", self.name, location=loc, details={"curves": curves})
        else:
            yield finding("SL-K8S-ISTIO-001", self.name, location=loc, details={"curves": curves})
