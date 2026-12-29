"""Tests for HMAC-SHA256 webhook signing and verification."""

from __future__ import annotations

import time

from apps.webhooks.signing import (
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    build_delivery_headers,
    generate_signing_secret,
    verify_signature,
)


def test_signature_roundtrip_and_tamper_rejection():
    secret = generate_signing_secret()
    body = b'{"id":"evt-1","type":"order.created","data":{"amount":100}}'
    now = int(time.time())

    headers, ts = build_delivery_headers(
        event_id="evt-1",
        delivery_id="del-1",
        attempt_number=1,
        secret=secret,
        raw_body=body,
        timestamp=now,
    )
    assert ts == now

    ok = verify_signature(
        secret=secret,
        raw_body=body,
        signature_header=headers[HEADER_SIGNATURE],
        timestamp_header=headers[HEADER_TIMESTAMP],
        tolerance_seconds=300,
        now=now + 10,
    )
    assert ok.valid is True

    # Tampered payload must fail
    tampered = verify_signature(
        secret=secret,
        raw_body=body.replace(b"100", b"999"),
        signature_header=headers[HEADER_SIGNATURE],
        timestamp_header=headers[HEADER_TIMESTAMP],
        tolerance_seconds=300,
        now=now + 10,
    )
    assert tampered.valid is False
    assert "mismatch" in tampered.reason.lower()

    # Wrong secret must fail
    wrong_secret = verify_signature(
        secret=generate_signing_secret(),
        raw_body=body,
        signature_header=headers[HEADER_SIGNATURE],
        timestamp_header=headers[HEADER_TIMESTAMP],
        tolerance_seconds=300,
        now=now + 10,
    )
    assert wrong_secret.valid is False


def test_signature_timestamp_tolerance_enforced():
    secret = generate_signing_secret()
    body = b'{"id":"evt-2"}'
    old_ts = int(time.time()) - 600

    headers, _ = build_delivery_headers(
        event_id="evt-2",
        delivery_id="del-2",
        attempt_number=1,
        secret=secret,
        raw_body=body,
        timestamp=old_ts,
    )
    expired = verify_signature(
        secret=secret,
        raw_body=body,
        signature_header=headers[HEADER_SIGNATURE],
        timestamp_header=headers[HEADER_TIMESTAMP],
        tolerance_seconds=300,
    )
    assert expired.valid is False
    assert "tolerance" in expired.reason.lower()


def test_fresh_timestamp_and_signature_per_attempt():
    secret = generate_signing_secret()
    body = b'{"id":"evt-3"}'
    h1, _ = build_delivery_headers(
        event_id="evt-3",
        delivery_id="del-3",
        attempt_number=1,
        secret=secret,
        raw_body=body,
        timestamp=1_700_000_000,
    )
    h2, _ = build_delivery_headers(
        event_id="evt-3",
        delivery_id="del-3",
        attempt_number=2,
        secret=secret,
        raw_body=body,
        timestamp=1_700_000_005,
    )
    assert h1["X-Webhook-Event-Id"] == h2["X-Webhook-Event-Id"]
    assert h1["X-Webhook-Delivery-Id"] == h2["X-Webhook-Delivery-Id"]
    assert h1[HEADER_SIGNATURE] != h2[HEADER_SIGNATURE]
