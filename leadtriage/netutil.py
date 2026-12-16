"""Client-IP resolution behind a reverse proxy.

Forwarded headers are attacker-controlled unless the TCP peer is a proxy WE trust, so by default they are ignored
and the socket peer is the client. With TRUSTED_PROXIES set (e.g. 127.0.0.1,10.0.0.0/8) the header is read
right-to-left and the first address that is NOT a trusted proxy is the client (so a spoofed leftmost entry is useless).
"""
from __future__ import annotations

import ipaddress
from typing import Mapping, Sequence

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
MAX_HOPS = 20


def parse_networks(items: Sequence[str]) -> tuple[Network, ...]:
    """'127.0.0.1' and '10.0.0.0/8' both work. Raises ValueError on garbage (fail closed at startup)."""
    out = []
    for raw in items:
        raw = raw.strip()
        if raw:
            out.append(ipaddress.ip_network(raw, strict=False))
    return tuple(out)


def _in(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, nets: Sequence[Network]) -> bool:
    return any(addr.version == n.version and addr in n for n in nets)


def resolve_client_ip(peer: str, headers: Mapping[str, str], nets: Sequence[Network],
                      header: str = "x-forwarded-for") -> str:
    """-> the address to rate-limit and log. Never raises; any doubt returns the socket peer."""
    if not nets or not header:
        return peer
    try:
        peer_addr = ipaddress.ip_address((peer or "").split("%")[0])
    except ValueError:
        return peer
    if not _in(peer_addr, nets):
        return peer                                   # direct connection: forwarded headers are just a claim
    raw = headers.get(header.lower())
    if not raw:
        return peer
    hops = [h.strip() for h in raw.split(",")][-MAX_HOPS:]
    last_valid = peer
    for hop in reversed(hops):
        try:
            addr = ipaddress.ip_address(hop.split("%")[0])
        except ValueError:
            return peer                               # malformed chain: don't guess
        if not _in(addr, nets):
            return str(addr)
        last_valid = str(addr)
    return last_valid                                 # every hop was a trusted proxy
