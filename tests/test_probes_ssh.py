"""SSH probe parser against recorded KEXINIT streams (banner + first binary packet).

Fixtures (tests/fixtures/ssh/), captured 2026-12-03:
- kexinit_openssh_10_5.bin: local OpenSSH_10.5 sshd with default settings
- kexinit_openssh_classical_only.bin: the same sshd with KexAlgorithms restricted to
  classical methods
- kexinit_openssh_8_2_ubuntu2004.bin: stock OpenSSH 8.2p1 from ubuntu:20.04 (no PQ method)
- kexinit_openssh_8_9_ubuntu2204.bin: stock OpenSSH 8.9p1 from ubuntu:22.04 (offers
  sntrup761x25519-sha512@openssh.com, but not first)
- kexinit_github.bin: github.com:22
"""

from __future__ import annotations

import contextlib
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from shorline.models import Category
from shorline.probes import IncompleteData, ProbeError
from shorline.probes import ssh as S
from tests.conftest import FIXTURES

FX = FIXTURES / "ssh"


def load(name):
    return (FX / name).read_bytes()


def test_openssh_10():
    k = S.parse_server_stream(load("kexinit_openssh_10_5.bin"))
    assert k.banner == "SSH-2.0-OpenSSH_10.5"
    assert k.kex[0] == "mlkem768x25519-sha256"
    assert "ssh-ed25519" in k.host_keys
    assert set(k.lists) == set(S.NAME_LISTS)
    out = S.classify(k, "h:22")
    assert out[0].rule_id == "SL-SSH-002" and out[0].category == Category.PQ_READY
    assert out[1].rule_id == "SL-SSH-003"


def test_classical_only():
    k = S.parse_server_stream(load("kexinit_openssh_classical_only.bin"))
    assert not any(a in S.PQ_KEX for a in k.kex)
    out = S.classify(k, "h:22")
    assert out[0].rule_id == "SL-SSH-001" and "curve25519-sha256" in out[0].title


def test_openssh_8_2_genuine_old_server():
    k = S.parse_server_stream(load("kexinit_openssh_8_2_ubuntu2004.bin"))
    assert k.banner.startswith("SSH-2.0-OpenSSH_8.2p1")
    assert not any(a in S.PQ_KEX for a in k.kex)
    assert "ssh-rsa" in k.host_keys
    out = S.classify(k, "h:22")
    assert out[0].rule_id == "SL-SSH-001" and "curve25519-sha256" in out[0].title
    assert out[1].rule_id == "SL-SSH-003"


def test_openssh_8_9_offers_sntrup_not_first():
    # In SSH the client's order decides, so offering a PQ method is enough for a modern client.
    k = S.parse_server_stream(load("kexinit_openssh_8_9_ubuntu2204.bin"))
    assert k.banner.startswith("SSH-2.0-OpenSSH_8.9p1")
    assert k.kex[0] == "curve25519-sha256"
    assert "sntrup761x25519-sha512@openssh.com" in k.kex
    assert "mlkem768x25519-sha256" not in k.kex
    out = S.classify(k, "h:22")
    assert out[0].rule_id == "SL-SSH-002"
    assert out[0].algorithm == "sntrup761x25519-sha512@openssh.com"


def test_github():
    k = S.parse_server_stream(load("kexinit_github.bin"))
    assert k.banner.startswith("SSH-2.0-")
    assert "mlkem768x25519-sha256" in k.kex


def _packet(payload: bytes, pad: int = 4) -> bytes:
    body = bytes([pad]) + payload + b"\x00" * pad
    return struct.pack("!I", len(body)) + body


def test_errors():
    with pytest.raises(IncompleteData):
        S.split_banner(b"SSH-2.0-partial")
    with pytest.raises(ProbeError):
        S.split_banner(b"SSH-1.5-old\r\n")
    banner, rest = S.split_banner(b"hello\r\nSSH-2.0-x\r\nrest")
    assert banner == "SSH-2.0-x" and rest == b"rest"
    with pytest.raises(ProbeError, match="expected KEXINIT"):
        S.parse_kexinit_packet(_packet(b"\x15" + b"\x00" * 20))
    with pytest.raises(ProbeError, match="bad packet length"):
        S.parse_kexinit_packet(b"\xff\xff\xff\xff\x04")
    with pytest.raises(ProbeError, match="truncated"):
        S.parse_kexinit_packet(_packet(b"\x14" + b"\x00" * 16))


@settings(max_examples=400, deadline=None)
@given(st.binary(max_size=600))
def test_fuzz(data):
    with contextlib.suppress(ProbeError):
        S.parse_server_stream(b"SSH-2.0-x\r\n" + data)


@settings(max_examples=300, deadline=None)
@given(st.integers(min_value=22, max_value=400), st.binary(min_size=1, max_size=4))
def test_fuzz_mutated(pos, junk):
    data = bytearray(load("kexinit_openssh_10_5.bin"))
    data[pos : pos + len(junk)] = junk
    with contextlib.suppress(ProbeError):
        S.parse_server_stream(bytes(data))


def test_probe_with_fake_socket(monkeypatch):
    from tests.test_probes_tls import FakeSock

    data = load("kexinit_openssh_10_5.bin")
    sock = FakeSock([data[:10], data[10:]])
    monkeypatch.setattr(S.socket, "create_connection", lambda *a, **k: sock)
    rep = S.probe("h", 22, 1.0)
    assert rep.findings[0].rule_id == "SL-SSH-002"
    assert sock.sent.startswith(b"SSH-2.0-shorline_")
    monkeypatch.setattr(S.socket, "create_connection", lambda *a, **k: FakeSock([]))
    rep = S.probe("h", 22, 1.0)
    assert rep.errors and not rep.findings
