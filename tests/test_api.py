"""Tests for the versioned DRF REST API and OpenAPI schema."""

from __future__ import annotations

import pytest


@pytest.mark.django_db
def test_endpoint_lifecycle_and_secret_redaction_in_api(api_client_a):
    create_resp = api_client_a.post(
        "/api/v1/endpoints/",
        {
            "name": "API Hook",
            "url": "https://api-hook.example.com/cb",
            "event_types": ["order.created", "order.paid"],
            "timeout_seconds": 8,
        },
        format="json",
    )
    assert create_resp.status_code == 201
    assert create_resp.data["signing_secret"].startswith("whsec_")
    ep_id = create_resp.data["id"]

    # List & retrieve MUST never expose signing_secret
    list_resp = api_client_a.get("/api/v1/endpoints/")
    assert list_resp.status_code == 200
    assert list_resp.data["count"] == 1
    assert "signing_secret" not in list_resp.data["results"][0]

    detail_resp = api_client_a.get(f"/api/v1/endpoints/{ep_id}/")
    assert detail_resp.status_code == 200
    assert "signing_secret" not in detail_resp.data

    # Pause & resume
    assert api_client_a.post(f"/api/v1/endpoints/{ep_id}/pause/").data["status"] == "paused"
    assert api_client_a.post(f"/api/v1/endpoints/{ep_id}/resume/").data["status"] == "active"

    # Rotate secret returns new secret ONCE
    rot = api_client_a.post(f"/api/v1/endpoints/{ep_id}/rotate-secret/")
    assert rot.status_code == 200
    assert rot.data["secret_version"] == 2
    assert rot.data["signing_secret"] != create_resp.data["signing_secret"]

    # SSRF URL blocked via API
    bad = api_client_a.post(
        "/api/v1/endpoints/",
        {"name": "Bad", "url": "http://127.0.0.1:8000/admin/", "event_types": ["order.created"]},
        format="json",
    )
    assert bad.status_code == 400


@pytest.mark.django_db
def test_event_publish_idempotency_and_schema(api_client_a):
    api_client_a.post(
        "/api/v1/endpoints/",
        {
            "name": "Orders",
            "url": "https://orders.example.com/hook",
            "event_types": ["order.created"],
        },
        format="json",
    )

    r1 = api_client_a.post(
        "/api/v1/events/",
        {"event_type": "order.created", "payload": {"order_id": "ord_42"}},
        format="json",
        HTTP_IDEMPOTENCY_KEY="idem-42",
    )
    assert r1.status_code == 201
    assert r1.data["delivery_count"] == 1

    r2 = api_client_a.post(
        "/api/v1/events/",
        {"event_type": "order.created", "payload": {"order_id": "ord_42"}},
        format="json",
        HTTP_IDEMPOTENCY_KEY="idem-42",
    )
    assert r2.status_code == 200
    assert r2["Idempotent-Replay"] == "true"
    assert r2.data["id"] == r1.data["id"]

    r3 = api_client_a.post(
        "/api/v1/events/",
        {"event_type": "order.created", "payload": {"order_id": "DIFFERENT"}},
        format="json",
        HTTP_IDEMPOTENCY_KEY="idem-42",
    )
    assert r3.status_code == 409

    # Dashboard summary returns real numbers
    summary = api_client_a.get("/api/v1/dashboard/summary/?window_days=30")
    assert summary.status_code == 200
    assert summary.data["published_events"] == 1

    # OpenAPI schema endpoint renders cleanly
    schema = api_client_a.get("/api/schema/")
    assert schema.status_code == 200
