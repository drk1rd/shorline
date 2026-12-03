"""Network probes. The only part of shorline that touches the network, and only hosts the user names."""

from __future__ import annotations


class ProbeError(Exception):
    """Any failure to probe or parse a response. Parsers raise nothing else."""


class IncompleteData(ProbeError):
    """Parser needs more bytes."""


def parse_target(raw: str) -> tuple[str, str, int]:
    """Parse 'host', 'host:port', 'https://host[:port]', 'ssh://host[:port]', '[v6]:port'.

    Returns (scheme, host, port) with scheme 'tls' or 'ssh'.
    """
    s = raw.strip()
    if not s:
        raise ProbeError("empty target")
    scheme = "tls"
    if "://" not in s and "/" in s:
        raise ProbeError(f"invalid target (ranges and paths are not probed): {raw}")
    if "://" in s:
        sch, s = s.split("://", 1)
        sch = sch.lower()
        if sch == "ssh":
            scheme = "ssh"
        elif sch not in ("https", "tls", "http"):
            raise ProbeError(f"unsupported scheme: {sch}")
    s = s.split("/", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    default_port = 22 if scheme == "ssh" else 443
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
    elif s.count(":") == 1:
        host, p = s.split(":")
        port = int(p)
    else:
        host, port = s, default_port
    if not host or not (0 < port < 65536):
        raise ProbeError(f"invalid target: {raw}")
    if any(c in host for c in "/ *"):
        raise ProbeError(f"invalid host (ranges and wildcards are not probed): {host}")
    return scheme, host, port
