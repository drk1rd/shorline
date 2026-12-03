"""Server configs: nginx, Apache, HAProxy, Caddy, sshd/ssh_config, openssl.cnf, Envoy/K8s ingress."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from pathlib import PurePosixPath

from shorline.catalog import finding
from shorline.detectors.base import RelPath, decode
from shorline.models import Finding, Location

PQ_TLS_GROUPS = (
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x25519kyber768draft00",
    "x25519kyber768",
)
PQ_SSH_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512@openssh.com",
    "sntrup761x25519-sha512",
)


def has_pq_group(value: str) -> bool:
    v = value.lower()
    return any(g in v for g in PQ_TLS_GROUPS)


def _strip_comment(line: str, marker: str = "#") -> str:
    idx = line.find(marker)
    return line if idx < 0 else line[:idx]


def kind_of(path: PurePosixPath, text: str) -> str | None:
    name = path.name
    lower = name.lower()
    parts = {p.lower() for p in path.parts[:-1]}
    if (
        lower in ("sshd_config", "ssh_config")
        or "sshd_config.d" in parts
        or "ssh_config.d" in parts
    ):
        return "ssh"
    if lower in ("openssl.cnf",) or lower.endswith(".cnf"):
        return "openssl"
    if lower == "caddyfile" or lower.endswith(".caddyfile") or lower.startswith("caddyfile."):
        return "caddy"
    if lower == "haproxy.cfg" or (lower.endswith(".cfg") and "ssl-default-bind" in text):
        return "haproxy"
    if lower.endswith((".yaml", ".yml")):
        if "ssl-ecdh-curve" in text or "ecdh_curves" in text:
            return "k8s"
        return None
    is_conf = (
        lower.endswith(".conf")
        or lower == "nginx.conf"
        or bool(parts & {"sites-available", "sites-enabled", "conf.d"})
    )
    if not is_conf:
        return None
    if re.search(r"^\s*SSLEngine\b|^\s*SSLOpenSSLConfCmd\b", text, re.MULTILINE | re.IGNORECASE):
        return "apache"
    if re.search(r"^\s*(ssl_certificate|ssl_ecdh_curve|ssl_protocols)\b", text, re.MULTILINE):
        return "nginx"
    if "ssl-default-bind" in text:
        return "haproxy"
    return None


def _line_iter(text: str, comment: str = "#") -> Iterator[tuple[int, str, str]]:
    """Yield (lineno, raw_line, line_without_comment)."""
    for i, raw in enumerate(text.splitlines(), 1):
        yield i, raw, _strip_comment(raw, comment)


class ConfigsDetector:
    name = "configs"

    def applies_to(self, path: RelPath) -> bool:
        lower = path.name.lower()
        return (
            lower.endswith((".conf", ".cnf", ".cfg", ".yaml", ".yml", ".caddyfile"))
            or lower in ("sshd_config", "ssh_config", "caddyfile", "nginx.conf")
            or lower.startswith("caddyfile")
            or any(
                p in ("sites-available", "sites-enabled", "conf.d", "sshd_config.d", "ssh_config.d")
                for p in path.parts[:-1]
            )
        )

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]:
        text = decode(content)
        kind = kind_of(path, text)
        if kind is None:
            return []
        rel = path.as_posix()
        return list(getattr(self, f"_{kind}")(rel, text))

    # ---------------------------------------------------------------- nginx
    def _nginx(self, rel: str, text: str) -> Iterator[Finding]:
        found_curve = False
        first_cert: tuple[int, str] | None = None
        for i, raw, line in _line_iter(text):
            m = re.match(r"\s*ssl_ecdh_curve\s+([^;]+);", line)
            if m:
                found_curve = True
                val = m.group(1).strip()
                loc = Location(rel, i, 1, raw)
                if has_pq_group(val):
                    yield finding("SL-CFG-NGINX-003", self.name, location=loc)
                elif val.lower() == "auto":
                    yield finding("SL-CFG-NGINX-002", self.name, location=loc)
                else:
                    yield finding(
                        "SL-CFG-NGINX-001",
                        self.name,
                        location=loc,
                        title="nginx ssl_ecdh_curve without hybrid PQ group",
                        details={"curves": val},
                    )
            if first_cert is None and re.match(r"\s*ssl_certificate\s", line):
                first_cert = (i, raw)
        if not found_curve and first_cert is not None:
            yield finding(
                "SL-CFG-NGINX-002",
                self.name,
                location=Location(rel, first_cert[0], 1, first_cert[1]),
            )

    # ---------------------------------------------------------------- apache
    def _apache(self, rel: str, text: str) -> Iterator[Finding]:
        for i, raw, line in _line_iter(text):
            m = re.match(
                r"\s*SSLOpenSSLConfCmd\s+(Curves|Groups|ECDHParameters)\s+(\S+)",
                line,
                re.IGNORECASE,
            )
            if m:
                loc = Location(rel, i, 1, raw)
                if has_pq_group(m.group(2)):
                    yield finding("SL-CFG-APACHE-002", self.name, location=loc)
                else:
                    yield finding(
                        "SL-CFG-APACHE-001", self.name, location=loc, details={"curves": m.group(2)}
                    )

    # ---------------------------------------------------------------- haproxy
    def _haproxy(self, rel: str, text: str) -> Iterator[Finding]:
        for i, raw, line in _line_iter(text):
            m = re.match(r"\s*ssl-default-bind-curves\s+(\S+)", line) or re.search(
                r"\bbind\b.*\bcurves\s+(\S+)", line
            )
            if m:
                loc = Location(rel, i, 1, raw)
                if has_pq_group(m.group(1)):
                    yield finding("SL-CFG-HAPROXY-002", self.name, location=loc)
                else:
                    yield finding(
                        "SL-CFG-HAPROXY-001",
                        self.name,
                        location=loc,
                        details={"curves": m.group(1)},
                    )

    # ---------------------------------------------------------------- caddy
    def _caddy(self, rel: str, text: str) -> Iterator[Finding]:
        for i, raw, line in _line_iter(text):
            m = re.match(r"\s*curves\s+(.+)$", line)
            if m and not has_pq_group(m.group(1)):
                yield finding(
                    "SL-CFG-CADDY-001",
                    self.name,
                    location=Location(rel, i, 1, raw),
                    details={"curves": m.group(1).strip()},
                )

    # ---------------------------------------------------------------- openssl.cnf
    def _openssl(self, rel: str, text: str) -> Iterator[Finding]:
        for i, raw, line in _line_iter(text):
            m = re.match(r"\s*(Groups|Curves)\s*=\s*(\S+)", line, re.IGNORECASE)
            if m:
                loc = Location(rel, i, 1, raw)
                if has_pq_group(m.group(2)):
                    yield finding("SL-CFG-OPENSSL-002", self.name, location=loc)
                else:
                    yield finding(
                        "SL-CFG-OPENSSL-001",
                        self.name,
                        location=loc,
                        details={"groups": m.group(2)},
                    )

    # ---------------------------------------------------------------- k8s / envoy
    def _k8s(self, rel: str, text: str) -> Iterator[Finding]:
        lines = text.splitlines()
        for idx, raw in enumerate(lines):
            line = _strip_comment(raw)
            m = re.search(r"ssl-ecdh-curve\s*:\s*[\"']?([^\"'\s]+)", line)
            if m:
                if not has_pq_group(m.group(1)):
                    yield finding(
                        "SL-CFG-K8S-001",
                        self.name,
                        location=Location(rel, idx + 1, 1, raw),
                        details={"curves": m.group(1)},
                    )
                continue
            m = re.search(r"ecdh_curves\s*:\s*(.*)$", line)
            if m:
                values = m.group(1)
                if not values.strip():
                    j = idx + 1
                    collected = []
                    while j < len(lines) and re.match(r"\s*-\s*\S", lines[j]):
                        collected.append(lines[j])
                        j += 1
                    values = " ".join(collected)
                if not has_pq_group(values):
                    yield finding(
                        "SL-CFG-K8S-001",
                        self.name,
                        location=Location(rel, idx + 1, 1, raw),
                        details={"curves": values.strip()},
                    )

    # ---------------------------------------------------------------- ssh
    def _ssh(self, rel: str, text: str) -> Iterator[Finding]:
        found_kex = False
        for i, raw, line in _line_iter(text):
            m = re.match(r"\s*KexAlgorithms\s*=?\s*(\S+)", line, re.IGNORECASE)
            if m:
                found_kex = True
                val = m.group(1)
                loc = Location(rel, i, 1, raw)
                algs = [a.strip().lower() for a in val.lstrip("+-^").split(",")]
                pq = any(a in PQ_SSH_KEX for a in algs)
                if val.startswith("-"):
                    # Removing algorithms from the defaults; removing PQ ones is the problem.
                    if pq:
                        yield finding(
                            "SL-CFG-SSHD-001",
                            self.name,
                            location=loc,
                            title="KexAlgorithms removes post-quantum key exchange",
                            fix_available=False,
                        )
                    continue
                if val.startswith("+"):
                    yield finding(
                        "SL-CFG-SSHD-002",
                        self.name,
                        location=loc,
                        title="KexAlgorithms extends OpenSSH defaults",
                    )
                    continue
                if pq:
                    details = (
                        {}
                        if algs[0] in PQ_SSH_KEX
                        else {"note": "post-quantum KEX is present but not first"}
                    )
                    yield finding("SL-CFG-SSHD-003", self.name, location=loc, details=details)
                else:
                    yield finding("SL-CFG-SSHD-001", self.name, location=loc, details={"kex": val})
            m = re.match(
                r"\s*(HostKeyAlgorithms|PubkeyAcceptedAlgorithms)\s*=?\s*(\S+)", line, re.IGNORECASE
            )
            if m:
                yield finding(
                    "SL-CFG-SSHD-004",
                    self.name,
                    location=Location(rel, i, 1, raw),
                    title=f"SSH {m.group(1)} lists only classical signature algorithms",
                )
        if not found_kex and PurePosixPath(rel).name.lower() in ("sshd_config", "ssh_config"):
            yield finding("SL-CFG-SSHD-002", self.name, location=Location(rel, None, None, None))
