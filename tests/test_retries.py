"""Tests for retry policy, backoff jitter, Retry-After clamping, and exhaustion."""

from __future__ import annotations

import random
from datetime import UTC, datetime

import pytest

from apps.webhooks.retries import (
    compute_backoff_seconds,
    decide_retry,
    is_retryable_outcome,
    parse_retry_after_seconds,
)


@pytest.mark.parametrize(
    "status,err,expected",
    [
        (200, "", False),
        (400, "http_error", False),
        (401, "http_error", False),
        (404, "http_error", False),
        (302, "http_redirect_blocked", False),
        (408, "http_error", True),
        (429, "http_error", True),
        (500, "http_error", True),
        (503, "http_error", True),
        (None, "timeout", True),
        (None, "connection_error", True),
        (None, "worker_lost", True),
        (None, "tls_error", False),
        (None, "blocked_destination", False),
    ],
)
def test_retry_eligibility(status, err, expected):
    assert is_retryable_outcome(status, err) is expected


def test_exponential_backoff_capped_with_jitter():
    rng = random.Random(42)
    d1 = compute_backoff_seconds(1, base_delay_seconds=5, max_delay_seconds=60, rng=rng)
    assert 2.5 <= d1 <= 5.0

    d5 = compute_backoff_seconds(5, base_delay_seconds=5, max_delay_seconds=60, rng=rng)
    assert 30.0 <= d5 <= 60.0  # capped at 60s


def test_retry_after_honored_and_clamped():
    now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert parse_retry_after_seconds("15", now=now, min_seconds=1, max_seconds=300) == 15.0
    assert parse_retry_after_seconds("9999", now=now, min_seconds=1, max_seconds=300) == 300.0
    assert parse_retry_after_seconds("0", now=now, min_seconds=1, max_seconds=300) == 1.0
    assert parse_retry_after_seconds("invalid", now=now) is None

    decision = decide_retry(
        attempt_number=1,
        max_attempts=5,
        status_code=429,
        error_category="http_error",
        retry_after_header="12",
        now=now,
    )
    assert decision.should_retry is True
    assert decision.used_retry_after is True
    assert decision.delay_seconds == 12.0

    # Exhausted when attempt_number == max_attempts
    exhausted = decide_retry(
        attempt_number=5,
        max_attempts=5,
        status_code=503,
        error_category="http_error",
        now=now,
    )
    assert exhausted.should_retry is False
