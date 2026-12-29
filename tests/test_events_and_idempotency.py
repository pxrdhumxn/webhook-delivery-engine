"""Tests for event publishing, validation, subscription matching, and concurrency-safe idempotency."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest
from django.db import connections

from apps.webhooks.exceptions import IdempotencyConflictError, ValidationError
from apps.webhooks.models import Delivery, Event
from apps.webhooks.services import create_endpoint, publish_event


@pytest.mark.django_db
def test_subscription_matching_and_zero_delivery_event(user_a):
    create_endpoint(
        owner=user_a,
        name="Orders Hook",
        url="https://orders.example.com/hook",
        event_types=["order.created"],
    )
    create_endpoint(
        owner=user_a,
        name="Users Hook",
        url="https://users.example.com/hook",
        event_types=["user.registered"],
    )

    matched = publish_event(
        owner=user_a,
        event_type="order.created",
        payload={"order_id": "1"},
        enqueue_now=False,
    )
    assert len(matched.deliveries) == 1
    assert matched.deliveries[0].endpoint.name == "Orders Hook"

    # Unmatched event is still durably recorded with 0 deliveries.
    unmatched = publish_event(
        owner=user_a,
        event_type="invoice.overdue",
        payload={"invoice_id": "inv_1"},
        enqueue_now=False,
    )
    assert unmatched.deliveries == []
    assert Event.objects.filter(pk=unmatched.event.id).exists()


@pytest.mark.django_db
def test_event_validation_rejects_bad_type_non_object_and_oversize(user_a, settings):
    settings.MAX_EVENT_PAYLOAD_BYTES = 128

    with pytest.raises(ValidationError):
        publish_event(owner=user_a, event_type="BAD EVENT!", payload={"a": 1}, enqueue_now=False)

    with pytest.raises(ValidationError):
        publish_event(owner=user_a, event_type="order.created", payload=["not", "object"], enqueue_now=False)

    with pytest.raises(ValidationError):
        publish_event(
            owner=user_a,
            event_type="order.created",
            payload={"blob": "x" * 300},
            enqueue_now=False,
        )


@pytest.mark.django_db
def test_idempotency_replay_conflict_and_owner_scoping(user_a, user_b):
    create_endpoint(
        owner=user_a,
        name="EP A",
        url="https://a.example.com/hook",
        event_types=["order.created"],
    )
    first = publish_event(
        owner=user_a,
        event_type="order.created",
        payload={"order_id": "ord_1", "amount": 50},
        idempotency_key="key-123",
        enqueue_now=False,
    )
    assert first.idempotent_replay is False

    # Same key + equivalent payload (different key ordering) returns same event, no extra deliveries.
    second = publish_event(
        owner=user_a,
        event_type="order.created",
        payload={"amount": 50, "order_id": "ord_1"},
        idempotency_key="key-123",
        enqueue_now=False,
    )
    assert second.idempotent_replay is True
    assert second.event.id == first.event.id
    assert Delivery.objects.filter(event=first.event).count() == 1

    # Same key + different content raises conflict.
    with pytest.raises(IdempotencyConflictError):
        publish_event(
            owner=user_a,
            event_type="order.created",
            payload={"order_id": "ord_1", "amount": 999},
            idempotency_key="key-123",
            enqueue_now=False,
        )

    # Different owner can use the exact same key without colliding.
    other_owner = publish_event(
        owner=user_b,
        event_type="order.created",
        payload={"order_id": "ord_bob"},
        idempotency_key="key-123",
        enqueue_now=False,
    )
    assert other_owner.idempotent_replay is False
    assert other_owner.event.id != first.event.id


@pytest.mark.django_db(transaction=True)
def test_concurrent_duplicate_idempotent_publish(user_a):
    """Real PostgreSQL concurrency test: parallel threads with the same Idempotency-Key."""
    create_endpoint(
        owner=user_a,
        name="Concurrent EP",
        url="https://concurrent.example.com/hook",
        event_types=["order.created"],
    )

    def worker(_idx):
        connections.close_all()
        try:
            res = publish_event(
                owner=user_a,
                event_type="order.created",
                payload={"order_id": "race_1"},
                idempotency_key="race-key-1",
                enqueue_now=False,
            )
            return str(res.event.id), res.idempotent_replay
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(worker, range(6)))

    event_ids = {r[0] for r in results}
    assert len(event_ids) == 1
    assert Event.objects.filter(owner=user_a, idempotency_key="race-key-1").count() == 1
    assert Delivery.objects.filter(event_id=next(iter(event_ids))).count() == 1
