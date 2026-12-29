"""Retry policy: eligibility classification, exponential backoff with jitter, and Retry-After."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime

RETRYABLE_HTTP_STATUSES = frozenset({408, 429})
RETRYABLE_ERROR_CATEGORIES = frozenset({"timeout", "connection_error", "worker_lost"})
TERMINAL_ERROR_CATEGORIES = frozenset({"blocked_destination", "tls_error", "http_redirect_blocked"})


def is_retryable_outcome(status_code: int | None, error_category: str) -> bool:
    """Determine whether a failed attempt is eligible for automatic retry."""
    if error_category in TERMINAL_ERROR_CATEGORIES:
        return False
    if error_category in RETRYABLE_ERROR_CATEGORIES:
        return True
    if status_code is None:
        return False
    if 200 <= status_code <= 299:
        return False
    if status_code in RETRYABLE_HTTP_STATUSES or 500 <= status_code <= 599:
        return True
    return False


def parse_retry_after_seconds(
    header_value: str | None,
    *,
    now: datetime | None = None,
    min_seconds: int = 1,
    max_seconds: int = 300,
) -> float | None:
    """Parse HTTP `Retry-After` (delta-seconds or HTTP-date) clamped to safe bounds."""
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None

    seconds: float | None = None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            dt = parsedate_to_datetime(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            ref = now or datetime.now(UTC)
            seconds = (dt - ref).total_seconds()
        except Exception:
            return None

    if seconds is None:
        return None
    return max(float(min_seconds), min(float(max_seconds), seconds))


def compute_backoff_seconds(
    attempt_number: int,
    *,
    base_delay_seconds: int = 5,
    max_delay_seconds: int = 300,
    rng: random.Random | None = None,
) -> float:
    """Capped exponential backoff with equal jitter: [cap/2, cap]."""
    exp_delay = min(base_delay_seconds * (2 ** max(0, attempt_number - 1)), max_delay_seconds)
    generator = rng or random
    return round(generator.uniform(exp_delay * 0.5, exp_delay), 2)


@dataclass(frozen=True)
class RetryDecision:
    should_retry: bool
    next_attempt_at: datetime | None
    delay_seconds: float | None
    used_retry_after: bool


def decide_retry(
    *,
    attempt_number: int,
    max_attempts: int,
    status_code: int | None,
    error_category: str,
    retry_after_header: str | None = None,
    now: datetime | None = None,
    base_delay_seconds: int = 5,
    max_delay_seconds: int = 300,
    retry_after_max_seconds: int = 300,
    rng: random.Random | None = None,
) -> RetryDecision:
    """Decide whether to retry and compute `next_attempt_at`."""
    if attempt_number >= max_attempts:
        return RetryDecision(False, None, None, False)

    if not is_retryable_outcome(status_code, error_category):
        return RetryDecision(False, None, None, False)

    ref = now or datetime.now(UTC)
    retry_after_delay = None
    if status_code in (429, 503) and retry_after_header:
        retry_after_delay = parse_retry_after_seconds(
            retry_after_header,
            now=ref,
            min_seconds=1,
            max_seconds=retry_after_max_seconds,
        )

    if retry_after_delay is not None:
        delay = round(retry_after_delay, 2)
        return RetryDecision(True, ref + timedelta(seconds=delay), delay, True)

    delay = compute_backoff_seconds(
        attempt_number,
        base_delay_seconds=base_delay_seconds,
        max_delay_seconds=max_delay_seconds,
        rng=rng,
    )
    return RetryDecision(True, ref + timedelta(seconds=delay), delay, False)
