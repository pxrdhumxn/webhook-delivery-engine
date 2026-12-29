"""Destination URL validation and SSRF protection.

Resolves DNS ONCE, validates every returned IP against private/loopback/link-local/
reserved/metadata ranges (including IPv4-mapped IPv6), and returns the exact IP
address to connect to so callers cannot be hit by DNS rebinding.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from .exceptions import BlockedDestinationError

ALLOWED_SCHEMES = frozenset({"http", "https"})

# Extra non-global IPv4 ranges not always excluded by `is_private` on every platform:
# - RFC 6598 Carrier-Grade NAT: 100.64.0.0/10
# - Benchmarking: 198.18.0.0/15
# - Cloud metadata link-local IP (already in link-local, listed explicitly for clarity)
_EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class ValidatedDestination:
    url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    resolved_ip: str
    is_allowlisted_local: bool


def parse_destination_url(url: str) -> tuple[str, str, int, str]:
    """Validate URL syntax and return `(scheme, hostname, port, path_and_query)`."""
    if not isinstance(url, str):
        raise BlockedDestinationError("Destination URL must be a string.")
    cleaned = url.strip()
    if not cleaned:
        raise BlockedDestinationError("Destination URL cannot be empty.")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise BlockedDestinationError("Destination URL contains invalid control characters.")

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise BlockedDestinationError("Only http:// and https:// destination URLs are allowed.")

    if parts.username is not None or parts.password is not None:
        raise BlockedDestinationError("Embedded credentials in destination URLs are not allowed.")

    hostname = parts.hostname
    if not hostname:
        raise BlockedDestinationError("Destination URL must include a valid hostname.")

    try:
        port = parts.port
    except ValueError as exc:
        raise BlockedDestinationError("Destination URL contains an invalid port.") from exc

    if port is None:
        port = 443 if scheme == "https" else 80
    if not (1 <= port <= 65535):
        raise BlockedDestinationError("Destination port must be between 1 and 65535.")

    path = parts.path or "/"
    path_and_query = f"{path}?{parts.query}" if parts.query else path
    return scheme, hostname.lower(), port, path_and_query


def is_ip_publicly_routable(ip_str: str) -> bool:
    """Return True iff `ip_str` is a safe globally routable unicast address."""
    try:
        addr: IPAddress = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1 or ::ffff:169.254.169.254
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    ):
        return False

    for network in _EXTRA_BLOCKED_NETWORKS:
        if addr.version == network.version and addr in network:
            return False

    return True


def is_explicitly_allowlisted(
    hostname: str,
    port: int,
    allowlist: Iterable[tuple[str, int]],
) -> bool:
    """Check whether `(hostname, port)` matches an explicit local dev exception."""
    target = (hostname.lower().strip("[]"), int(port))
    return any((h.lower().strip("[]"), int(p)) == target for h, p in allowlist)


def validate_url_syntax(
    url: str,
    allowlist: Iterable[tuple[str, int]] = (),
) -> tuple[str, str, int, str, bool]:
    """Validate URL without performing DNS lookup (used during form/serializer checks).

    Still rejects IP literals pointing to blocked ranges unless explicitly allowlisted.
    """
    scheme, hostname, port, path_and_query = parse_destination_url(url)
    allowlisted = is_explicitly_allowlisted(hostname, port, allowlist)

    if not allowlisted:
        # Reject obvious blocked IP literals immediately at endpoint registration time.
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            if not is_ip_publicly_routable(hostname):
                raise BlockedDestinationError(
                    f"Destination IP address '{hostname}' is blocked by outbound security policy."
                )

        # Reject localhost names early unless explicitly allowlisted.
        if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".localhost"):
            raise BlockedDestinationError(
                "Loopback destination hostnames are blocked by outbound security policy."
            )

    return scheme, hostname, port, path_and_query, allowlisted


def resolve_and_validate_destination(
    url: str,
    allowlist: Iterable[tuple[str, int]] = (),
    resolver=socket.getaddrinfo,
) -> ValidatedDestination:
    """Validate URL, resolve DNS once, enforce SSRF checks, and pin a validated IP."""
    scheme, hostname, port, path_and_query, allowlisted = validate_url_syntax(
        url, allowlist=allowlist
    )

    try:
        addr_infos = resolver(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedDestinationError(f"DNS resolution failed for host '{hostname}'.") from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise BlockedDestinationError(f"No IP addresses resolved for host '{hostname}'.")

    if not allowlisted:
        for ip_str in resolved_ips:
            if not is_ip_publicly_routable(ip_str):
                raise BlockedDestinationError(
                    f"Resolved destination address '{ip_str}' for '{hostname}' "
                    "is blocked by outbound security policy."
                )

    # Prefer IPv4 when both exist for predictable container/local networking behavior.
    pinned_ip = next((ip for ip in resolved_ips if ":" not in ip), resolved_ips[0])

    return ValidatedDestination(
        url=url.strip(),
        scheme=scheme,
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
        resolved_ip=pinned_ip,
        is_allowlisted_local=allowlisted,
    )
