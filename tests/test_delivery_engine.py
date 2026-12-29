"""Tests for durable dispatch, retries, lease recovery, stale worker fencing, pause/delete."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

import pytest
from django.db import IntegrityError
from django.utils import timezone

from apps.webhooks.http_client import DeliveryHttpResult
from apps.webhooks.models import Delivery, DeliveryAttempt
from apps.webhooks.services import (
    claim_delivery_for_attempt,
    create_endpoint,
    delete_endpoint,
    dispatch_due_deliveries,
    execute_delivery,
    finalize_delivery_attempt,
    pause_endpoint,
    publish_event,
    recover_expired_leases,
    resume_endpoint,
    rotate_endpoint_secret,
    update_endpoint,
)


def _ok_sender(**_kwargs):
    return DeliveryHttpResult(
        status_code=200,
        duration_ms=42,
        response_preview='{"ok":true}',
        response_truncated=False,
        retry_after_header=None,
        error_category="",
        error_message="",
        resolved_ip="93.184.216.34",
    )


def _fail_503_sender(**_kwargs):
    return DeliveryHttpResult(
        status_code=503,
        duration_ms=35,
        response_preview="service unavailable",
        response_truncated=False,
        retry_after_header="3",
        error_category="http_error",
        error_message="HTTP 503 Service Unavailable",
        resolved_ip="93.184.216.34",
    )


@pytest.mark.django_db(transaction=True)
def test_failed_broker_publish_is_recovered_by_db_dispatcher(user_a):
    create_endpoint(
        owner=user_a,
        name="EP",
        url="https://ep.example.com/hook",
        event_types=["order.created"],
    )

    with patch("apps.webhooks.tasks.execute_delivery_task.delay", side_effect=ConnectionError("redis down")):
        res = publish_event(
            owner=user_a,
            event_type="order.created",
            payload={"x": 1},
            enqueue_now=True,
        )

    delivery = Delivery.objects.get(pk=res.deliveries[0].id)
    assert delivery.status == Delivery.Status.PENDING
    assert delivery.last_dispatched_at is None

    dispatched = []
    count = dispatch_due_deliveries(publisher=dispatched.append)
    assert count == 1
    assert dispatched == [str(delivery.id)]


@pytest.mark.django_db
def test_retry_then_success_and_exhaustion(user_a, settings):
    settings.MAX_DELIVERY_ATTEMPTS = 2
    create_endpoint(
        owner=user_a,
        name="Retry EP",
        url="https://retry.example.com/hook",
        event_types=["order.created"],
    )
    res = publish_event(owner=user_a, event_type="order.created", payload={"k": 1}, enqueue_now=False)
    delivery = res.deliveries[0]

    # Attempt 1 fails with 503 -> retrying
    assert execute_delivery(delivery.id, http_sender=_fail_503_sender) == "applied"
    delivery.refresh_from_db()
    assert delivery.status == Delivery.Status.RETRYING
    assert delivery.attempt_count == 1
    assert delivery.next_attempt_at is not None

    # Make due and succeed on attempt 2
    delivery.next_attempt_at = timezone.now() - timedelta(seconds=1)
    delivery.save(update_fields=["next_attempt_at"])
    assert execute_delivery(delivery.id, http_sender=_ok_sender) == "applied"
    delivery.refresh_from_db()
    assert delivery.status == Delivery.Status.SUCCEEDED
    assert delivery.attempt_count == 2
    assert delivery.attempts.count() == 2

    # Second event fails twice -> exhausted
    res2 = publish_event(owner=user_a, event_type="order.created", payload={"k": 2}, enqueue_now=False)
    d2 = res2.deliveries[0]
    execute_delivery(d2.id, http_sender=_fail_503_sender)
    d2.refresh_from_db()
    d2.next_attempt_at = timezone.now() - timedelta(seconds=1)
    d2.save(update_fields=["next_attempt_at"])
    execute_delivery(d2.id, http_sender=_fail_503_sender)
    d2.refresh_from_db()
    assert d2.status == Delivery.Status.EXHAUSTED
    assert d2.attempt_count == 2


@pytest.mark.django_db
def test_duplicate_task_and_stale_worker_lease_fencing(user_a):
    create_endpoint(
        owner=user_a,
        name="Lease EP",
        url="https://lease.example.com/hook",
        event_types=["order.created"],
    )
    res = publish_event(owner=user_a, event_type="order.created", payload={"v": 1}, enqueue_now=False)
    delivery = res.deliveries[0]

    # Worker 1 claims the delivery
    claim1 = claim_delivery_for_attempt(delivery.id, worker_id="worker-1")
    assert claim1 is not None

    # Duplicate task / Worker 2 cannot claim while lease is active
    assert claim_delivery_for_attempt(delivery.id, worker_id="worker-2") is None

    # Simulate lease expiration -> Beat recovers it
    Delivery.objects.filter(pk=delivery.id).update(
        lease_expires_at=timezone.now() - timedelta(seconds=10)
    )
    assert recover_expired_leases() == 1
    delivery.refresh_from_db()
    assert delivery.status == Delivery.Status.RETRYING

    # Worker 1 wakes up late and tries to finalize with stale lease -> REJECTED!
    applied = finalize_delivery_attempt(claim=claim1, result=_ok_sender())
    assert applied is False
    delivery.refresh_from_db()
    assert delivery.status == Delivery.Status.RETRYING

    # Verify DB unique constraint on (delivery, attempt_number)
    with pytest.raises(IntegrityError):
        DeliveryAttempt.objects.create(
            delivery=delivery,
            attempt_number=1,
            lease_token=claim1.lease_token,
            started_at=timezone.now(),
        )


@pytest.mark.django_db
def test_paused_endpoint_defers_and_deleted_cancels_preserving_history(user_a):
    ep, _ = create_endpoint(
        owner=user_a,
        name="Pause EP",
        url="https://old.example.com/hook",
        event_types=["order.created"],
    )
    pause_endpoint(ep)
    res = publish_event(owner=user_a, event_type="order.created", payload={"a": 1}, enqueue_now=False)
    d = res.deliveries[0]

    # Editing URL applies to future deliveries only; existing delivery keeps snapshot.
    update_endpoint(endpoint=ep, url="https://new.example.com/hook")
    d.refresh_from_db()
    assert d.destination_url == "https://old.example.com/hook"

    # While paused, worker skips execution (leaves pending).
    assert claim_delivery_for_attempt(d.id) is None
    d.refresh_from_db()
    assert d.status == Delivery.Status.PENDING

    # Resuming makes delivery claimable again.
    resume_endpoint(ep)
    claim = claim_delivery_for_attempt(d.id)
    assert claim is not None
    finalize_delivery_attempt(claim=claim, result=_fail_503_sender())
    d.refresh_from_db()
    assert d.status == Delivery.Status.RETRYING

    # Deleting endpoint cancels pending/retrying delivery while preserving attempt history.
    cancelled = delete_endpoint(ep)
    assert cancelled == 1
    d.refresh_from_db()
    assert d.status == Delivery.Status.CANCELLED
    assert d.attempts.count() == 1


@pytest.mark.django_db
def test_secret_rotation_increments_version_and_hides_old_secret(user_a):
    ep, old_secret = create_endpoint(
        owner=user_a,
        name="Rotate EP",
        url="https://rot.example.com/hook",
        event_types=["order.created"],
    )
    assert old_secret not in ep.encrypted_signing_secret
    ep, new_secret = rotate_endpoint_secret(ep)
    assert new_secret != old_secret
    assert ep.secret_version == 2
    assert ep.secret_rotated_at is not None
