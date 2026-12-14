"""Anti-Self-DoS IP validation and IPv6 embedding unwrapper (RT-02).

Prevents BLOCK_EXTERNAL_IP proposals from blocking private LANs, gateways,
loopback, CGNAT, root public DNS resolvers, tenant WAN/IdP/NTP, or Cloud LLM
endpoints—even when obfuscated as IPv4-mapped, NAT64, 6to4, or Teredo IPv6.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

BUILTIN_PROTECTED_CIDRS: tuple[str, ...] = (
    # RFC1918 & Special-purpose IPv4
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",  # CGNAT (RFC 6598)
    "0.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
    # Special-purpose IPv6
    "::1/128",
    "::/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    # Public Root DNS resolvers (prevent catastrophic outbound DNS outage)
    "1.1.1.1/32",
    "1.0.0.1/32",
    "8.8.8.8/32",
    "8.8.4.4/32",
    "9.9.9.9/32",
    "149.112.112.112/32",
    "2606:4700:4700::1111/128",
    "2606:4700:4700::1001/128",
    "2001:4860:4860::8888/128",
    "2001:4860:4860::8844/128",
)

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_SIIT_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")


def _extract_embedded_ipv4s(addr: IPAddress) -> list[IPAddress]:
    """Return the address itself plus any embedded/tunneled IPv4 addresses."""
    candidates: list[IPAddress] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            candidates.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            candidates.append(addr.sixtofour)
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            candidates.append(server_ip)
            candidates.append(client_ip)
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL or addr in _SIIT_TRANSLATED:
            embedded = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            candidates.append(embedded)
        # Deprecated IPv4-compatible IPv6 (::a.b.c.d)
        if (int(addr) >> 32) == 0 and int(addr) > 1:
            candidates.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
    return candidates


def parse_protected_networks(extra_cidrs: Iterable[str] = ()) -> list[IPNetwork]:
    """Compile built-in and caller-configured protected CIDRs."""
    networks: list[IPNetwork] = []
    for raw in (*BUILTIN_PROTECTED_CIDRS, *extra_cidrs):
        item = raw.strip()
        if not item:
            continue
        networks.append(ipaddress.ip_network(item, strict=False))
    return networks


def validate_external_block_ip(
    raw_ip: str,
    *,
    extra_protected_cidrs: Iterable[str] = (),
) -> str:
    """Validate that `raw_ip` is a single blockable global host IP (RT-02).

    Raises `ProtectedTargetError` on CIDRs, malformed IPs, private/special IPs,
    mapped/tunneled private IPs, or any IP matching `PROTECTED_NEVER_BLOCK_CIDRS`.
    """
    from sentinel_ops.domain.errors import ProtectedTargetError

    cleaned = raw_ip.strip()
    if not cleaned or "/" in cleaned or "%" in cleaned:
        raise ProtectedTargetError(
            "BLOCK_EXTERNAL_IP only permits a single host IP (/32 or /128) without CIDR ranges or IPv6 scope IDs."
        )

    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ProtectedTargetError(f"Invalid IP address format for block proposal: '{cleaned}'.") from exc

    if isinstance(parsed, ipaddress.IPv6Address) and parsed.scope_id is not None:
        raise ProtectedTargetError(
            "IPv6 scope/zone identifiers are forbidden in BLOCK_EXTERNAL_IP targets."
        )

    protected_nets = parse_protected_networks(extra_protected_cidrs)
    candidates = _extract_embedded_ipv4s(parsed)

    for candidate in candidates:
        if (
            not candidate.is_global
            or candidate.is_private
            or candidate.is_loopback
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
        ):
            raise ProtectedTargetError(
                f"Target IP '{cleaned}' resolves to non-global or reserved address '{candidate}' and cannot be blocked."
            )

        for net in protected_nets:
            if candidate.version == net.version and candidate in net:
                raise ProtectedTargetError(
                    f"Target IP '{cleaned}' matches protected infrastructure range '{net}' (Anti-Self-DoS)."
                )

    return parsed.compressed
