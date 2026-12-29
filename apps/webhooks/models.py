"""Core domain models for Webhook Delivery Engine."""

from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q


class Endpoint(models.Model):
    """A user-registered destination URL subscribed to event types."""

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        PAUSED = "paused", "Paused"
        DELETED = "deleted", "Deleted"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webhook_endpoints",
    )
    name = models.CharField(max_length=120)
    url = models.URLField(max_length=500)
    description = models.TextField(blank=True, default="")
    event_types = models.JSONField(
        default=list,
        help_text="List of subscribed event types, e.g. ['order.created', 'user.registered'].",
    )
    # Stored encrypted at rest using Fernet (WEBHOOK_SECRET_ENCRYPTION_KEY).
    encrypted_signing_secret = models.TextField()
    secret_version = models.PositiveIntegerField(default=1)
    secret_rotated_at = models.DateTimeField(null=True, blank=True)
    timeout_seconds = models.PositiveSmallIntegerField(default=10)
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.ACTIVE,
        db_index=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    deleted_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["owner", "status", "-created_at"], name="idx_ep_owner_status_dt"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(timeout_seconds__gte=1) & Q(timeout_seconds__lte=30),
                name="chk_endpoint_timeout_bounds",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.get_status_display()})"


class Event(models.Model):
    """An immutable published JSON event with a stable serialized envelope."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webhook_events",
    )
    event_type = models.CharField(max_length=100, db_index=True)
    payload = models.JSONField()
    # Exact UTF-8 JSON envelope bytes (stored as text) preserved identically across all retries.
    envelope_body = models.TextField()
    payload_sha256 = models.CharField(max_length=64)
    idempotency_key = models.CharField(max_length=255, null=True, blank=True)
    created_at = models.DateTimeField()

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["owner", "-created_at"], name="idx_ev_owner_dt"),
            models.Index(fields=["owner", "event_type", "-created_at"], name="idx_ev_owner_type_dt"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "idempotency_key"],
                condition=Q(idempotency_key__isnull=False),
                name="uniq_event_owner_idempotency_key",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.event_type} ({self.id})"

    @property
    def envelope_bytes(self) -> bytes:
        return self.envelope_body.encode("utf-8")


class Delivery(models.Model):
    """A durable delivery record linking one event to one destination endpoint."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        IN_PROGRESS = "in_progress", "In Progress"
        RETRYING = "retrying", "Retrying"
        SUCCEEDED = "succeeded", "Succeeded"
        EXHAUSTED = "exhausted", "Exhausted"
        CANCELLED = "cancelled", "Cancelled"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webhook_deliveries",
    )
    event = models.ForeignKey(
        Event,
        on_delete=models.CASCADE,
        related_name="deliveries",
    )
    endpoint = models.ForeignKey(
        Endpoint,
        on_delete=models.PROTECT,
        related_name="deliveries",
    )
    # Snapshotted destination URL at delivery creation time.
    destination_url = models.URLField(max_length=500)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    max_attempts = models.PositiveSmallIntegerField(default=5)
    attempt_count = models.PositiveSmallIntegerField(default=0)

    # Scheduling & DB-backed dispatch tracking
    next_attempt_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_dispatched_at = models.DateTimeField(null=True, blank=True)

    # Lease ownership for concurrent worker safety & fencing stale workers
    lease_token = models.UUIDField(null=True, blank=True)
    lease_expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    locked_by = models.CharField(max_length=120, blank=True, default="")

    # Latest attempt summary (denormalized for fast list filtering/display)
    last_status_code = models.PositiveSmallIntegerField(null=True, blank=True)
    last_error_category = models.CharField(max_length=40, blank=True, default="")
    last_error_message = models.CharField(max_length=500, blank=True, default="")

    # Manual replay lineage
    is_replay = models.BooleanField(default=False)
    replay_of = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="replays",
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["owner", "status", "-created_at"], name="idx_del_owner_status_dt"),
            models.Index(fields=["status", "next_attempt_at"], name="idx_del_status_next"),
            models.Index(fields=["status", "lease_expires_at"], name="idx_del_status_lease"),
            models.Index(fields=["owner", "endpoint", "-created_at"], name="idx_del_owner_ep_dt"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["event", "endpoint"],
                condition=Q(replay_of__isnull=True),
                name="uniq_initial_delivery_per_event_endpoint",
            ),
        ]

    def __str__(self) -> str:
        return f"Delivery {self.id} -> {self.endpoint_id} [{self.status}]"


class DeliveryAttempt(models.Model):
    """Immutable-ish record of a single HTTP delivery attempt."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    delivery = models.ForeignKey(
        Delivery,
        on_delete=models.CASCADE,
        related_name="attempts",
    )
    attempt_number = models.PositiveSmallIntegerField()
    lease_token = models.UUIDField()
    request_timestamp = models.BigIntegerField(null=True, blank=True)
    started_at = models.DateTimeField()
    finished_at = models.DateTimeField(null=True, blank=True)
    status_code = models.PositiveSmallIntegerField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    error_category = models.CharField(max_length=40, blank=True, default="")
    error_message = models.CharField(max_length=500, blank=True, default="")
    response_preview = models.TextField(blank=True, default="")
    response_truncated = models.BooleanField(default=False)
    next_retry_at = models.DateTimeField(null=True, blank=True)
    resolved_ip = models.CharField(max_length=64, blank=True, default="")

    class Meta:
        ordering = ["attempt_number"]
        constraints = [
            models.UniqueConstraint(
                fields=["delivery", "attempt_number"],
                name="uniq_delivery_attempt_number",
            ),
        ]

    def __str__(self) -> str:
        return f"Attempt #{self.attempt_number} for {self.delivery_id}"
