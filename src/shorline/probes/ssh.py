"""SSH probe: read the server banner and its KEXINIT, then close. We never send our KEXINIT."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from shorline import __version__
from shorline.catalog import finding
from shorline.models import Finding
from shorline.probes import IncompleteData, ProbeError

SSH_MSG_KEXINIT = 20
PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512")
NAME_LISTS = (
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_client_to_server",
    "encryption_server_to_client",
    "mac_client_to_server",
    "mac_server_to_client",
    "compression_client_to_server",
    "compression_server_to_client",
    "languages_client_to_server",
    "languages_server_to_client",
)
MAX_PACKET = 35000


@dataclass
class KexInit:
    banner: str
    lists: dict[str, list[str]] = field(default_factory=dict)

    @property
    def kex(self) -> list[str]:
        return self.lists.get("kex_algorithms", [])

    @property
    def host_keys(self) -> list[str]:
        return self.lists.get("server_host_key_algorithms", [])


def split_banner(data: bytes) -> tuple[str, bytes]:
    """Return (identification line, remaining bytes). Skips pre-banner lines (RFC 4253 4.2)."""
    pos = 0
    for _ in range(64):
        nl = data.find(b"\n", pos)
        if nl < 0:
            if len(data) - pos > 1024:
                raise ProbeError("banner too long")
            raise IncompleteData("need banner")
        line = data[pos:nl].rstrip(b"\r")
        pos = nl + 1
        if line.startswith(b"SSH-"):
            try:
                banner = line.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ProbeError("non-ASCII SSH banner") from exc
            if not (banner.startswith("SSH-2.0-") or banner.startswith("SSH-1.99-")):
                raise ProbeError(f"unsupported SSH protocol: {banner[:40]}")
            return banner, data[pos:]
        if len(line) > 1024:
            raise ProbeError("pre-banner line too long")
    raise ProbeError("no SSH banner")


def parse_kexinit_packet(data: bytes) -> dict[str, list[str]]:
    """Parse one unencrypted SSH binary packet containing KEXINIT."""
    try:
        return _parse_packet(data)
    except ProbeError:
        raise
    except Exception as exc:  # parser must only raise ProbeError
        raise ProbeError(f"malformed KEXINIT: {exc!r}") from exc


def _parse_packet(data: bytes) -> dict[str, list[str]]:
    if len(data) < 5:
        raise IncompleteData("need packet header")
    packet_length = struct.unpack("!I", data[:4])[0]
    if packet_length < 2 or packet_length > MAX_PACKET:
        raise ProbeError(f"bad packet length {packet_length}")
    if len(data) < 4 + packet_length:
        raise IncompleteData("need packet body")
    padding = data[4]
    payload_end = 4 + packet_length - padding
    if payload_end <= 5:
        raise ProbeError("bad padding length")
    payload = data[5:payload_end]
    if payload[0] != SSH_MSG_KEXINIT:
        raise ProbeError(f"expected KEXINIT (20), got message {payload[0]}")
    p = 1 + 16  # message id + cookie
    out: dict[str, list[str]] = {}
    for name in NAME_LISTS:
        if p + 4 > len(payload):
            raise ProbeError("truncated name-list")
        n = struct.unpack("!I", payload[p : p + 4])[0]
        p += 4
        if p + n > len(payload):
            raise ProbeError("name-list overflow")
        raw = payload[p : p + n]
        p += n
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ProbeError("non-ASCII name-list") from exc
        out[name] = [x for x in text.split(",") if x]
    return out


def parse_server_stream(data: bytes) -> KexInit:
    banner, rest = split_banner(data)
    return KexInit(banner, parse_kexinit_packet(rest))


def classify(k: KexInit, target: str) -> list[Finding]:
    det = "ssh-probe"
    out: list[Finding] = []
    pq = [a for a in k.kex if a in PQ_KEX]
    details = {"banner": k.banner, "kex": k.kex, "host_keys": k.host_keys}
    if pq:
        out.append(
            finding(
                "SL-SSH-002",
                det,
                target=target,
                title=f"SSH key exchange offers {pq[0]}",
                algorithm=pq[0],
                details=details,
            )
        )
    else:
        first = k.kex[0] if k.kex else "none"
        out.append(
            finding(
                "SL-SSH-001",
                det,
                target=target,
                title=f"SSH key exchange offers no post-quantum method (prefers {first})",
                algorithm=first,
                details=details,
            )
        )
    if k.host_keys:
        out.append(
            finding(
                "SL-SSH-003",
                det,
                target=target,
                title=f"SSH host keys: {', '.join(k.host_keys[:4])}",
                algorithm=k.host_keys[0],
                details=details,
            )
        )
    return out


def probe_kexinit(host: str, port: int, timeout: float) -> KexInit:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(f"SSH-2.0-shorline_{__version__}\r\n".encode("ascii"))
            buf = b""
            while True:
                try:
                    return parse_server_stream(buf)
                except IncompleteData:
                    pass
                chunk = sock.recv(8192)
                if not chunk:
                    raise ProbeError("connection closed before KEXINIT")
                buf += chunk
                if len(buf) > MAX_PACKET + 4096:
                    raise ProbeError("response too large")
    except (TimeoutError, OSError) as exc:
        raise ProbeError(f"could not connect to {host}:{port}: {exc}") from exc


@dataclass
class SshProbeReport:
    target: str
    kexinit: KexInit | None
    findings: list[Finding]
    errors: list[str]


def probe(host: str, port: int = 22, timeout: float = 5.0) -> SshProbeReport:
    target = f"{host}:{port}"
    try:
        k = probe_kexinit(host, port, timeout)
    except ProbeError as exc:
        return SshProbeReport(target, None, [], [str(exc)])
    return SshProbeReport(target, k, classify(k, target), [])
