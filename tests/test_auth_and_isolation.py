"""Tests for authentication, CSRF logout, and strict cross-user isolation."""

from __future__ import annotations

import pytest
from django.urls import reverse

from apps.webhooks.services import create_endpoint, publish_event


@pytest.mark.django_db
def test_dashboard_requires_login(client):
    resp = client.get(reverse("webhooks:dashboard"))
    assert resp.status_code == 302
    assert "/accounts/login/" in resp["Location"]


@pytest.mark.django_db
def test_logout_rejects_get_and_accepts_post(client, user_a):
    client.force_login(user_a)
    assert client.get(reverse("accounts:logout")).status_code == 405
    resp = client.post(reverse("accounts:logout"))
    assert resp.status_code == 302


@pytest.mark.django_db
def test_all_authenticated_dashboard_pages_render(client, user_a):
    client.force_login(user_a)
    for route_name in [
        "webhooks:dashboard",
        "webhooks:endpoint_list",
        "webhooks:endpoint_create",
        "webhooks:publish_event",
        "webhooks:event_list",
        "webhooks:delivery_list",
        "webhooks:api_access",
        "webhooks:docs",
    ]:
        resp = client.get(reverse(route_name))
        assert resp.status_code == 200, f"{route_name} returned {resp.status_code}"


@pytest.mark.django_db
def test_cross_user_access_blocked_in_ui_and_api(client, api_client_b, user_a):
    ep, _ = create_endpoint(
        owner=user_a,
        name="Alice Private Endpoint",
        url="https://alice.example.com/hook",
        event_types=["order.created"],
    )
    pub = publish_event(
        owner=user_a,
        event_type="order.created",
        payload={"order_id": "ord_secret"},
        enqueue_now=False,
    )
    delivery = pub.deliveries[0]

    # Bob cannot access Alice's endpoint, event, or delivery via DRF API.
    assert api_client_b.get(f"/api/v1/endpoints/{ep.id}/").status_code == 404
    assert api_client_b.post(f"/api/v1/endpoints/{ep.id}/pause/").status_code == 404
    assert api_client_b.post(f"/api/v1/endpoints/{ep.id}/rotate-secret/").status_code == 404
    assert api_client_b.get(f"/api/v1/events/{pub.event.id}/").status_code == 404
    assert api_client_b.get(f"/api/v1/deliveries/{delivery.id}/").status_code == 404
    assert api_client_b.post(f"/api/v1/deliveries/{delivery.id}/replay/").status_code == 404

    # Bob cannot access them via Django session dashboard views either.
    from django.contrib.auth import get_user_model

    bob = get_user_model().objects.get(username="bob")
    client.force_login(bob)
    assert client.get(reverse("webhooks:endpoint_detail", args=[ep.id])).status_code == 404
    assert client.get(reverse("webhooks:event_detail", args=[pub.event.id])).status_code == 404
    assert client.get(reverse("webhooks:delivery_detail", args=[delivery.id])).status_code == 404
    assert client.post(reverse("webhooks:delivery_replay", args=[delivery.id])).status_code == 404
