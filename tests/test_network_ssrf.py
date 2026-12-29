"""Tests for SSRF protection and URL validation."""

from __future__ import annotations

import socket

import pytest

from apps.webhooks.exceptions import BlockedDestinationError
from apps.webhooks.network import (
    is_ip_publicly_routable,
    resolve_and_validate_destination,
    validate_url_syntax,
)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.8",
        "fd00:ec2::254",
    ],
)
def test_non_public_ips_are_blocked(ip):
    assert is_ip_publicly_routable(ip) is False


@pytest.mark.parametrize("ip", ["93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"])
def test_public_ips_are_allowed(ip):
    assert is_ip_publicly_routable(ip) is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com/hook",
        "file:///etc/passwd",
        "https://user:pass@example.com/hook",
        "http://localhost:8000/hook",
        "http://127.0.0.1:8011/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/hook",
        "http://10.0.0.5/internal",
    ],
)
def test_validate_url_syntax_blocks_unsafe_destinations(bad_url):
    with pytest.raises(BlockedDestinationError):
        validate_url_syntax(bad_url, allowlist=[("demo-receiver", 8011)])


def test_dns_resolution_blocks_private_target_and_pins_public_ip():
    def private_resolver(host, port, type=socket.SOCK_STREAM):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    with pytest.raises(BlockedDestinationError):
        resolve_and_validate_destination("https://hooks.example.com/x", resolver=private_resolver)

    def mixed_resolver(host, port, type=socket.SOCK_STREAM):
        # One public + one private -> MUST block entire destination.
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", port)),
        ]

    with pytest.raises(BlockedDestinationError):
        resolve_and_validate_destination("https://dual.example.com/x", resolver=mixed_resolver)

    def public_resolver(host, port, type=socket.SOCK_STREAM):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    dest = resolve_and_validate_destination("https://hooks.example.com/cb", resolver=public_resolver)
    assert dest.resolved_ip == "93.184.216.34"
    assert dest.hostname == "hooks.example.com"
    assert dest.port == 443


def test_explicit_local_allowlist_only_matches_exact_host_and_port():
    def local_resolver(host, port, type=socket.SOCK_STREAM):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.20.0.10", port))]

    allowed = resolve_and_validate_destination(
        "http://demo-receiver:8011/webhooks/orders",
        allowlist=[("demo-receiver", 8011)],
        resolver=local_resolver,
    )
    assert allowed.is_allowlisted_local is True
    assert allowed.resolved_ip == "172.20.0.10"

    # Different port on same hostname must STILL be blocked!
    with pytest.raises(BlockedDestinationError):
        resolve_and_validate_destination(
            "http://demo-receiver:9000/webhooks/orders",
            allowlist=[("demo-receiver", 8011)],
            resolver=local_resolver,
        )
