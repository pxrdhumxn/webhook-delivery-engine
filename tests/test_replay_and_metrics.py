"""Tests for manual replay history, rate limiting, metrics accuracy, and XSS-safe previews."""

from __future__ import annotations

import pytest
from django.urls import reverse

from apps.webhooks.exceptions import ReplayRateLimitError
from apps.webhooks.http_client import DeliveryHttpResult
from apps.webhooks.models import Delivery
from apps.webhooks.services import (
    create_endpoint,
    execute_delivery,
    get_dashboard_summary,
    publish_event,
    replay_delivery,
)


@pytest.mark.django_db
def test_empty_and_populated_dashboard_metrics(user_a):
    empty = get_dashboard_summary(user_a, window_days=30)
    assert empty["published_events"] == 0
    assert empty["success_rate"] is None
    assert empty["terminal_denominator"] == 0
    assert empty["pending_or_retrying"] == 0

    create_endpoint(
        owner=user_a,
        name="Metrics EP",
        url="https://metrics.example.com/hook",
        event_types=["order.created"],
    )
    res = publish_event(owner=user_a, event_type="order.created", payload={"m": 1}, enqueue_now=False)
    execute_delivery(
        res.deliveries[0].id,
        http_sender=lambda **_kw: DeliveryHttpResult(
            status_code=200,
            duration_ms=80,
            response_preview="ok",
            response_truncated=False,
            retry_after_header=None,
            error_category="",
            error_message="",
        ),
    )

    populated = get_dashboard_summary(user_a, window_days=30)
    assert populated["published_events"] == 1
    assert populated["succeeded_deliveries"] == 1
    assert populated["terminal_denominator"] == 1
    assert populated["success_rate"] == 100.0
    assert populated["avg_latency_ms"] == 80.0


@pytest.mark.django_db
def test_manual_replay_preserves_history_and_enforces_rate_limit(user_a, settings):
    settings.REPLAY_RATE_LIMIT = "2/m"
    create_endpoint(
        owner=user_a,
        name="Replay EP",
        url="https://replay.example.com/hook",
        event_types=["order.created"],
    )
    res = publish_event(owner=user_a, event_type="order.created", payload={"r": 1}, enqueue_now=False)
    original = res.deliveries[0]
    execute_delivery(
        original.id,
        http_sender=lambda **_kw: DeliveryHttpResult(
            status_code=400,
            duration_ms=25,
            response_preview="bad request",
            response_truncated=False,
            retry_after_header=None,
            error_category="http_error",
            error_message="HTTP 400 Bad Request",
        ),
    )
    original.refresh_from_db()
    assert original.status == Delivery.Status.EXHAUSTED

    r1 = replay_delivery(original, actor=user_a, enforce_rate_limit=True)
    assert r1.id != original.id
    assert r1.event_id == original.event_id
    assert r1.replay_of_id == original.id
    assert r1.is_replay is True
    assert original.attempts.count() == 1

    replay_delivery(original, actor=user_a, enforce_rate_limit=True)
    with pytest.raises(ReplayRateLimitError):
        replay_delivery(original, actor=user_a, enforce_rate_limit=True)


@pytest.mark.django_db
def test_xss_response_preview_is_html_escaped(client, user_a):
    create_endpoint(
        owner=user_a,
        name="XSS EP",
        url="https://xss.example.com/hook",
        event_types=["order.created"],
    )
    res = publish_event(owner=user_a, event_type="order.created", payload={"a": 1}, enqueue_now=False)
    d = res.deliveries[0]
    execute_delivery(
        d.id,
        http_sender=lambda **_kw: DeliveryHttpResult(
            status_code=200,
            duration_ms=10,
            response_preview='<script>alert("xss")</script>',
            response_truncated=False,
            retry_after_header=None,
            error_category="",
            error_message="",
        ),
    )

    client.force_login(user_a)
    resp = client.get(reverse("webhooks:delivery_detail", args=[d.id]))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert '<script>alert("xss")</script>' not in html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html
