"""TLS probe.

Step A sends a hand-built TLS 1.3 ClientHello with an **empty** key_share. A TLS 1.3
server must answer with a HelloRetryRequest naming its preferred group from our
supported_groups, so we learn its key-exchange preference without any ML-KEM code and
without completing a handshake. Step B fetches the certificate with Python's ``ssl``.

The builder and parser are pure functions, tested against recorded bytes.
"""

from __future__ import annotations

import os
import socket
import ssl
import struct
from dataclasses import dataclass, field

from cryptography import x509

from shorline.catalog import finding
from shorline.detectors.keys_certs import analyze_certificate, certificate_findings
from shorline.models import Finding
from shorline.probes import IncompleteData, ProbeError

# IANA TLS Supported Groups. Hybrids standardized in RFC 10024; 0x6399 is obsolete.
GROUPS: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x001D: "x25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
}
OFFERED_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017, 0x0018]
PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED}
LEGACY_PQ_GROUPS = {0x6399}

SIG_ALGS = [
    0x0403,
    0x0503,
    0x0603,  # ecdsa_secp{256,384,521}r1_sha{256,384,512}
    0x0807,
    0x0808,  # ed25519, ed448
    0x0804,
    0x0805,
    0x0806,  # rsa_pss_rsae_sha*
    0x0809,
    0x080A,
    0x080B,  # rsa_pss_pss_sha*
    0x0401,
    0x0501,
    0x0601,  # rsa_pkcs1_sha*
    0x0904,
    0x0905,
    0x0906,  # mldsa44/65/87
]
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x009D]

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}
ALERTS = {
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
}


def _u16(n: int) -> bytes:
    return struct.pack("!H", n)


def _ext(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(body)) + body


def build_client_hello(
    host: str, *, random: bytes | None = None, session_id: bytes | None = None
) -> bytes:
    """Build a TLS record containing a ClientHello with an empty key_share."""
    random = random if random is not None else os.urandom(32)
    session_id = session_id if session_id is not None else os.urandom(32)
    if len(random) != 32 or len(session_id) > 32:
        raise ValueError("bad random/session_id")

    exts = b""
    try:
        sni = host.encode("idna")
    except UnicodeError:
        sni = host.encode("ascii", "ignore")
    is_ip = all(c in "0123456789.:" for c in host)
    if sni and not is_ip:
        name = b"\x00" + _u16(len(sni)) + sni
        exts += _ext(0x0000, _u16(len(name)) + name)
    groups = b"".join(_u16(g) for g in OFFERED_GROUPS)
    exts += _ext(0x000A, _u16(len(groups)) + groups)  # supported_groups
    exts += _ext(0x000B, b"\x01\x00")  # ec_point_formats (TLS 1.2 servers)
    sigs = b"".join(_u16(s) for s in SIG_ALGS)
    exts += _ext(0x000D, _u16(len(sigs)) + sigs)  # signature_algorithms
    exts += _ext(0x002B, b"\x04" + _u16(0x0304) + _u16(0x0303))  # supported_versions
    exts += _ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes: psk_dhe_ke
    exts += _ext(0x0033, _u16(0))  # key_share with zero entries -> forces HelloRetryRequest
    exts += _ext(0xFF01, b"\x00")  # renegotiation_info

    suites = b"".join(_u16(s) for s in TLS13_SUITES + TLS12_SUITES)
    body = (
        _u16(0x0303)
        + random
        + bytes([len(session_id)])
        + session_id
        + _u16(len(suites))
        + suites
        + b"\x01\x00"
        + _u16(len(exts))
        + exts
    )
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


@dataclass
class TlsKexResult:
    version: int | None = None
    selected_group: int | None = None
    hello_retry: bool = False
    cipher_suite: int | None = None
    alert: int | None = None
    extensions: list[int] = field(default_factory=list)

    @property
    def version_name(self) -> str:
        return VERSIONS.get(self.version or 0, f"0x{(self.version or 0):04x}")

    @property
    def group_name(self) -> str | None:
        if self.selected_group is None:
            return None
        return GROUPS.get(self.selected_group, f"0x{self.selected_group:04x}")


def parse_server_response(data: bytes) -> TlsKexResult:
    """Parse the server's first flight (ServerHello / HRR or an alert).

    Raises IncompleteData if more bytes are needed, ProbeError on malformed input.
    Never raises anything else.
    """
    try:
        return _parse(data)
    except ProbeError:
        raise
    except Exception as exc:  # defensive: the parser must only raise ProbeError
        raise ProbeError(f"malformed TLS response: {exc!r}") from exc


def _parse(data: bytes) -> TlsKexResult:
    hs = b""
    i = 0
    while True:
        if len(data) - i < 5:
            raise IncompleteData("need record header")
        ctype, ver, length = (
            data[i],
            struct.unpack("!H", data[i + 1 : i + 3])[0],
            struct.unpack("!H", data[i + 3 : i + 5])[0],
        )
        if ctype not in (0x14, 0x15, 0x16) or (ver >> 8) != 0x03 or length > 18432:
            raise ProbeError("not a TLS response")
        if len(data) - i - 5 < length:
            raise IncompleteData("need record body")
        payload = data[i + 5 : i + 5 + length]
        i += 5 + length
        if ctype == 0x15:
            if len(payload) < 2:
                raise ProbeError("short alert")
            return TlsKexResult(alert=payload[1])
        if ctype == 0x14:
            continue
        hs += payload
        if len(hs) >= 4:
            hlen = int.from_bytes(hs[1:4], "big")
            if hs[0] != 0x02:
                raise ProbeError(f"unexpected handshake message type {hs[0]}")
            if len(hs) >= 4 + hlen:
                return _parse_server_hello(hs[4 : 4 + hlen])


def _parse_server_hello(b: bytes) -> TlsKexResult:
    if len(b) < 38:
        raise ProbeError("short ServerHello")
    res = TlsKexResult()
    legacy_version = struct.unpack("!H", b[0:2])[0]
    random = b[2:34]
    res.hello_retry = random == HRR_RANDOM
    p = 34
    sid_len = b[p]
    p += 1 + sid_len
    if p + 3 > len(b):
        raise ProbeError("truncated ServerHello")
    res.cipher_suite = struct.unpack("!H", b[p : p + 2])[0]
    p += 3  # cipher suite + compression method
    res.version = legacy_version
    if p == len(b):
        return res  # no extensions (old TLS)
    if p + 2 > len(b):
        raise ProbeError("truncated extensions length")
    ext_len = struct.unpack("!H", b[p : p + 2])[0]
    p += 2
    end = p + ext_len
    if end > len(b):
        raise ProbeError("extensions overflow")
    while p < end:
        if p + 4 > end:
            raise ProbeError("truncated extension header")
        et, el = struct.unpack("!HH", b[p : p + 4])
        p += 4
        if p + el > end:
            raise ProbeError("extension overflow")
        body = b[p : p + el]
        p += el
        res.extensions.append(et)
        if et == 0x002B:
            if len(body) != 2:
                raise ProbeError("bad supported_versions")
            res.version = struct.unpack("!H", body)[0]
        elif et == 0x0033:
            if len(body) < 2:
                raise ProbeError("bad key_share")
            res.selected_group = struct.unpack("!H", body[:2])[0]
    return res


def classify_kex(res: TlsKexResult, target: str) -> list[Finding]:
    det = "tls-probe"
    if res.alert is not None:
        name = ALERTS.get(res.alert, str(res.alert))
        raise ProbeError(f"server rejected the probe ClientHello (alert {name})")
    if res.version != 0x0304:
        return [
            finding(
                "SL-TLS-004",
                det,
                target=target,
                title=f"Server negotiates {res.version_name}, no TLS 1.3",
                details={"version": res.version_name},
            )
        ]
    g = res.selected_group
    details = {"version": res.version_name, "group": res.group_name, "hello_retry": res.hello_retry}
    if g in PQ_GROUPS:
        return [
            finding(
                "SL-TLS-002",
                det,
                target=target,
                title=f"Key exchange {res.group_name} (hybrid ML-KEM)",
                algorithm=res.group_name,
                details=details,
            )
        ]
    if g in LEGACY_PQ_GROUPS:
        return [finding("SL-TLS-003", det, target=target, details=details)]
    if g is None:
        raise ProbeError("TLS 1.3 response without key_share")
    return [
        finding(
            "SL-TLS-001",
            det,
            target=target,
            title=f"Key exchange {res.group_name} (classical only)",
            algorithm=res.group_name or "ECDH",
            details=details,
        )
    ]


# ---------------------------------------------------------------- network
def _recv_until_parsed(sock: socket.socket) -> TlsKexResult:
    buf = b""
    while True:
        try:
            return parse_server_response(buf)
        except IncompleteData:
            pass
        chunk = sock.recv(16384)
        if not chunk:
            if not buf:
                raise ProbeError("connection closed by server without a response")
            raise ProbeError("connection closed mid-response")
        buf += chunk
        if len(buf) > 65536:
            raise ProbeError("response too large")


def probe_kex(host: str, port: int, timeout: float) -> TlsKexResult:
    hello = build_client_hello(host)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(hello)
            return _recv_until_parsed(sock)
    except (TimeoutError, OSError) as exc:
        raise ProbeError(f"could not connect to {host}:{port}: {exc}") from exc


def fetch_certificate(host: str, port: int, timeout: float) -> tuple[x509.Certificate, bool]:
    """Return (leaf certificate, verified)."""
    ctx = ssl.create_default_context()
    verified = True
    try:
        try:
            der = _get_cert(ctx, host, port, timeout)
        except ssl.SSLCertVerificationError:
            # Read the certificate anyway (reported as SL-TLS-006), on a fresh connection.
            verified = False
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            der = _get_cert(ctx, host, port, timeout)
    except (OSError, ssl.SSLError) as exc:
        raise ProbeError(f"TLS handshake failed: {exc}") from exc
    try:
        return x509.load_der_x509_certificate(der), verified
    except ValueError as exc:
        raise ProbeError(f"could not parse certificate: {exc}") from exc


def _get_cert(ctx: ssl.SSLContext, host: str, port: int, timeout: float) -> bytes:
    with (
        socket.create_connection((host, port), timeout=timeout) as raw,
        ctx.wrap_socket(raw, server_hostname=host) as s,
    ):
        der = s.getpeercert(binary_form=True)
    if not der:
        raise ProbeError("server sent no certificate")
    return der


@dataclass
class TlsProbeReport:
    target: str
    kex: TlsKexResult | None
    findings: list[Finding]
    certificate: dict[str, object] | None
    errors: list[str]


def probe(host: str, port: int = 443, timeout: float = 5.0) -> TlsProbeReport:
    target = f"{host}:{port}"
    findings: list[Finding] = []
    errors: list[str] = []
    kex = None
    try:
        kex = probe_kex(host, port, timeout)
        findings.extend(classify_kex(kex, target))
    except ProbeError as exc:
        errors.append(f"key exchange: {exc}")
    cert_info = None
    try:
        cert, verified = fetch_certificate(host, port, timeout)
        cert_info = analyze_certificate(cert)
        findings.extend(certificate_findings(cert, "tls-probe", target=target))
        if not verified:
            findings.append(finding("SL-TLS-006", "tls-probe", target=target))
    except ProbeError as exc:
        errors.append(f"certificate: {exc}")
    return TlsProbeReport(target, kex, findings, cert_info, errors)
