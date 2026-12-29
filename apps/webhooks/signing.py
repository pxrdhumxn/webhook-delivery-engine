"""Webhook signing and verification using standard HMAC-SHA256.

Protocol:
  Signed message = f"{timestamp}.".encode("ascii") + raw_body_bytes
  Signature header: X-Webhook-Signature: t=<unix_timestamp>,v1=<hex_hmac_sha256>
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass

HEADER_EVENT_ID = "X-Webhook-Event-Id"
HEADER_DELIVERY_ID = "X-Webhook-Delivery-Id"
HEADER_ATTEMPT = "X-Webhook-Attempt"
HEADER_TIMESTAMP = "X-Webhook-Timestamp"
HEADER_SIGNATURE = "X-Webhook-Signature"

SIGNATURE_VERSION = "v1"


def generate_signing_secret() -> str:
    """Generate a high-entropy webhook signing secret with a readable prefix."""
    return f"whsec_{secrets.token_hex(32)}"


def compute_signature(secret: str, timestamp: int | str, raw_body: bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 over `<timestamp>.<raw_body_bytes>`."""
    ts_str = str(timestamp)
    signed_payload = ts_str.encode("ascii") + b"." + raw_body
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def build_signature_header(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Build the `X-Webhook-Signature` header value."""
    digest = compute_signature(secret, timestamp, raw_body)
    return f"t={timestamp},{SIGNATURE_VERSION}={digest}"


def build_delivery_headers(
    *,
    event_id: str,
    delivery_id: str,
    attempt_number: int,
    secret: str,
    raw_body: bytes,
    timestamp: int | None = None,
) -> tuple[dict[str, str], int]:
    """Return outbound webhook headers (including fresh timestamp & signature) and timestamp."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "WebhookDeliveryEngine/1.0",
        HEADER_EVENT_ID: str(event_id),
        HEADER_DELIVERY_ID: str(delivery_id),
        HEADER_ATTEMPT: str(attempt_number),
        HEADER_TIMESTAMP: str(ts),
        HEADER_SIGNATURE: build_signature_header(secret, ts, raw_body),
    }
    return headers, ts


def parse_signature_header(header_value: str) -> tuple[int, list[str]]:
    """Parse `t=<ts>,v1=<hex>` header into `(timestamp, [v1_digests])`."""
    if not header_value:
        raise ValueError("Missing signature header.")
    timestamp: int | None = None
    signatures: list[str] = []

    for part in header_value.split(","):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key == "t":
            timestamp = int(value)
        elif key == SIGNATURE_VERSION and value:
            signatures.append(value)

    if timestamp is None or not signatures:
        raise ValueError("Malformed signature header; expected 't=<unix_ts>,v1=<hex>'.")
    return timestamp, signatures


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    reason: str
    timestamp: int | None = None


def verify_signature(
    *,
    secret: str,
    raw_body: bytes,
    signature_header: str,
    timestamp_header: str | None = None,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> VerificationResult:
    """Verify a webhook signature using constant-time comparison and timestamp tolerance."""
    if not secret:
        return VerificationResult(False, "No signing secret configured.")
    try:
        ts, candidate_sigs = parse_signature_header(signature_header)
    except ValueError as exc:
        return VerificationResult(False, str(exc))

    if timestamp_header is not None and timestamp_header.strip() != "":
        try:
            header_ts = int(timestamp_header.strip())
        except ValueError:
            return VerificationResult(False, "Invalid X-Webhook-Timestamp header.", ts)
        if header_ts != ts:
            return VerificationResult(False, "Timestamp header mismatch.", ts)

    current_ts = int(time.time()) if now is None else int(now)
    if tolerance_seconds >= 0 and abs(current_ts - ts) > tolerance_seconds:
        return VerificationResult(False, "Signature timestamp outside tolerance window.", ts)

    expected = compute_signature(secret, ts, raw_body)
    matched = any(hmac.compare_digest(expected, sig) for sig in candidate_sigs)
    if not matched:
        return VerificationResult(False, "Signature mismatch.", ts)
    return VerificationResult(True, "ok", ts)
