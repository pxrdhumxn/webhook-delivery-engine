"""Shared pytest fixtures for Webhook Delivery Engine tests."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.core.cache import cache
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

User = get_user_model()


@pytest.fixture(autouse=True)
def _test_settings(settings):
    settings.WEBHOOK_SECRET_ENCRYPTION_KEY = Fernet.generate_key().decode("ascii")
    settings.ALLOWED_LOCAL_DESTINATIONS = (("demo-receiver", 8011),)
    settings.MAX_DELIVERY_ATTEMPTS = 5
    settings.RETRY_BASE_DELAY_SECONDS = 5
    settings.RETRY_MAX_DELAY_SECONDS = 300
    settings.RETRY_AFTER_MAX_SECONDS = 300
    settings.MAX_EVENT_PAYLOAD_BYTES = 65536
    settings.CACHES = {
        "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}
    }
    cache.clear()


@pytest.fixture
def user_a(db):
    return User.objects.create_user(
        username="alice",
        email="alice@example.test",
        password="StrongPassword!1234",
    )


@pytest.fixture
def user_b(db):
    return User.objects.create_user(
        username="bob",
        email="bob@example.test",
        password="StrongPassword!5678",
    )


@pytest.fixture
def api_client_a(user_a):
    token = Token.objects.create(user=user_a)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
    return client


@pytest.fixture
def api_client_b(user_b):
    token = Token.objects.create(user=user_b)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
    return client
