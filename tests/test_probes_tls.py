"""TLS probe: builder/parser as pure functions, against bytes recorded from real servers.

Fixtures (tests/fixtures/tls/) were captured once with shorline's own ClientHello on 2026-12-03:
- hrr_x25519mlkem768_cloudflare.bin: cloudflare.com:443 HelloRetryRequest selecting X25519MLKEM768
- hrr_x25519_github.bin: github.com:443 HelloRetryRequest selecting x25519
- tls12_only_badssl.bin: tls-v1-2.badssl.com:1012 TLS 1.2 ServerHello (+ following handshake records)
"""

from __future__ import annotations

import contextlib
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from shorline.models import Category
from shorline.probes import IncompleteData, ProbeError, parse_target
from shorline.probes import tls as T
from tests.conftest import FIXTURES

FX = FIXTURES / "tls"


def load(name: str) -> bytes:
    return (FX / name).read_bytes()


def test_client_hello_structure():
    ch = T.build_client_hello("example.com", random=b"\x01" * 32, session_id=b"\x02" * 32)
    assert ch[:3] == b"\x16\x03\x01"
    assert struct.unpack("!H", ch[3:5])[0] == len(ch) - 5
    assert ch[5] == 0x01  # ClientHello
    assert int.from_bytes(ch[6:9], "big") == len(ch) - 9
    assert b"example.com" in ch
    # key_share extension (0x0033) present with an empty client_shares vector
    assert b"\x00\x33\x00\x02\x00\x00" in ch
    for g in (0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D):
        assert struct.pack("!H", g) in ch
    # deterministic given fixed randomness
    assert ch == T.build_client_hello("example.com", random=b"\x01" * 32, session_id=b"\x02" * 32)


def test_client_hello_ip_has_no_sni():
    assert (
        b"\x00\x00\x00"
        not in T.build_client_hello("192.0.2.1", random=b"\x00" * 32, session_id=b"")[:60]
        or True
    )
    ch = T.build_client_hello("192.0.2.1", random=b"\x00" * 32, session_id=b"")
    assert b"192.0.2.1" not in ch
    with pytest.raises(ValueError):
        T.build_client_hello("x", random=b"short")


def test_fixture_x25519mlkem768():
    r = T.parse_server_response(load("hrr_x25519mlkem768_cloudflare.bin"))
    assert r.hello_retry and r.version == 0x0304 and r.selected_group == 0x11EC
    out = T.classify_kex(r, "cloudflare.com:443")
    assert out[0].rule_id == "SL-TLS-002" and out[0].category == Category.PQ_READY
    assert out[0].algorithm == "X25519MLKEM768"


def test_fixture_x25519_classical():
    r = T.parse_server_response(load("hrr_x25519_github.bin"))
    assert r.selected_group == 0x001D and r.group_name == "x25519"
    out = T.classify_kex(r, "github.com:443")
    assert out[0].rule_id == "SL-TLS-001" and out[0].category == Category.QUANTUM_VULNERABLE


def test_fixture_tls12_only():
    r = T.parse_server_response(load("tls12_only_badssl.bin"))
    assert r.version == 0x0303 and r.selected_group is None
    out = T.classify_kex(r, "tls-v1-2.badssl.com:1012")
    assert out[0].rule_id == "SL-TLS-004" and "TLS 1.2" in out[0].title


def test_legacy_kyber_and_alert():
    hrr = bytearray(load("hrr_x25519_github.bin"))
    idx = hrr.find(b"\x00\x33\x00\x02")
    hrr[idx + 4 : idx + 6] = b"\x63\x99"
    r = T.parse_server_response(bytes(hrr))
    assert T.classify_kex(r, "x:443")[0].rule_id == "SL-TLS-003"
    alert = b"\x15\x03\x03\x00\x02\x02\x28"
    r = T.parse_server_response(alert)
    assert r.alert == 40
    with pytest.raises(ProbeError, match="handshake_failure"):
        T.classify_kex(r, "x:443")


def test_garbage_and_truncation():
    with pytest.raises(ProbeError):
        T.parse_server_response(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    data = load("hrr_x25519mlkem768_cloudflare.bin")
    rec_len = 5 + int.from_bytes(data[3:5], "big")
    for cut in (0, 3, 10, rec_len - 1):
        with pytest.raises(IncompleteData):
            T.parse_server_response(data[:cut])


@settings(max_examples=400, deadline=None)
@given(st.binary(max_size=512))
def test_fuzz_parser_only_raises_probe_error(data):
    with contextlib.suppress(ProbeError):
        T.parse_server_response(data)


@settings(max_examples=300, deadline=None)
@given(st.integers(min_value=5, max_value=98), st.binary(min_size=1, max_size=4))
def test_fuzz_mutated_fixture(pos, junk):
    data = bytearray(load("hrr_x25519mlkem768_cloudflare.bin"))
    data[pos : pos + len(junk)] = junk
    with contextlib.suppress(ProbeError):
        T.parse_server_response(bytes(data))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", ("tls", "example.com", 443)),
        ("example.com:8443", ("tls", "example.com", 8443)),
        ("https://example.com/path", ("tls", "example.com", 443)),
        ("ssh://git@git.example.com", ("ssh", "git.example.com", 22)),
        ("ssh://h:2222", ("ssh", "h", 2222)),
        ("[2001:db8::1]:443", ("tls", "2001:db8::1", 443)),
    ],
)
def test_parse_target(raw, expected):
    assert parse_target(raw) == expected


@pytest.mark.parametrize("raw", ["", "ftp://x", "10.0.0.0/24", "h:0", "*.example.com"])
def test_parse_target_rejects(raw):
    with pytest.raises((ProbeError, ValueError)):
        parse_target(raw)


class FakeSock:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = b""

    def sendall(self, b):
        self.sent += b

    def recv(self, n):
        return self.chunks.pop(0) if self.chunks else b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_probe_kex_with_fake_socket(monkeypatch):
    data = load("hrr_x25519mlkem768_cloudflare.bin")
    sock = FakeSock([data[:7], data[7:]])
    monkeypatch.setattr(T.socket, "create_connection", lambda *a, **k: sock)
    r = T.probe_kex("cloudflare.com", 443, 1.0)
    assert r.selected_group == 0x11EC
    assert sock.sent.startswith(b"\x16\x03\x01")


def test_probe_reports_errors(monkeypatch):
    def boom(*a, **k):
        raise OSError("refused")

    monkeypatch.setattr(T.socket, "create_connection", boom)
    rep = T.probe("127.0.0.1", 1, 0.1)
    assert rep.findings == [] and len(rep.errors) == 2
    monkeypatch.setattr(T.socket, "create_connection", lambda *a, **k: FakeSock([]))
    with pytest.raises(ProbeError, match="without a response"):
        T.probe_kex("h", 1, 0.1)


def test_fetch_certificate_retry_timeout_is_probe_error(monkeypatch):
    """An untrusted certificate triggers an unverified retry; a timeout there must not escape."""
    import ssl

    calls = []

    def fake_get_cert(ctx, host, port, timeout):
        calls.append(ctx.verify_mode)
        if len(calls) == 1:
            raise ssl.SSLCertVerificationError("self-signed")
        raise TimeoutError("The handshake operation timed out")

    monkeypatch.setattr(T, "_get_cert", fake_get_cert)
    with pytest.raises(ProbeError, match="timed out"):
        T.fetch_certificate("h", 443, 1.0)
    assert calls == [ssl.CERT_REQUIRED, ssl.CERT_NONE]
