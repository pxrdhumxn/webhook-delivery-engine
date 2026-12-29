"""Service layer for Webhook Delivery Engine.

All business rules, database transactions, lease claiming/fencing, and state
transitions live here so dashboard views, DRF API views, management commands,
and Celery tasks share identical behavior.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import socket
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.db.models import Avg, Count, Q
from django.utils import timezone

from .crypto import decrypt_secret, encrypt_secret
from .exceptions import (
    BlockedDestinationError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    ReplayRateLimitError,
    ValidationError,
)
from .http_client import DeliveryHttpResult, send_webhook_post
from .models import Delivery, DeliveryAttempt, Endpoint, Event
from .network import validate_url_syntax
from .retries import decide_retry
from .signing import build_delivery_headers, generate_signing_secret

logger = logging.getLogger(__name__)

EVENT_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$")
MAX_EVENT_TYPE_LENGTH = 100
MAX_IDEMPOTENCY_KEY_LENGTH = 255


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def normalize_and_validate_event_type(event_type: str) -> str:
    if not isinstance(event_type, str):
        raise ValidationError("Event type must be a string.")
    cleaned = event_type.strip().lower()
    if not cleaned:
        raise ValidationError("Event type is required.")
    if len(cleaned) > MAX_EVENT_TYPE_LENGTH:
        raise ValidationError(f"Event type must be at most {MAX_EVENT_TYPE_LENGTH} characters.")
    if not EVENT_TYPE_RE.match(cleaned):
        raise ValidationError(
            "Event type must use lowercase letters, digits, underscores, and dots "
            "(for example: order.created or user.registered)."
        )
    return cleaned


def validate_event_types_list(event_types: list[str] | tuple[str, ...]) -> list[str]:
    if not isinstance(event_types, (list, tuple)) or not event_types:
        raise ValidationError("Subscribe to at least one event type.")
    normalized: list[str] = []
    seen: set[str] = set()
    for item in event_types:
        norm = normalize_and_validate_event_type(item)
        if norm not in seen:
            seen.add(norm)
            normalized.append(norm)
    if len(normalized) > 50:
        raise ValidationError("An endpoint may subscribe to at most 50 event types.")
    return normalized


def validate_timeout_seconds(timeout_seconds: int) -> int:
    max_timeout = settings.DELIVERY_MAX_TIMEOUT_SECONDS
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool):
        raise ValidationError("Timeout must be a whole number of seconds.")
    if timeout_seconds < 1 or timeout_seconds > max_timeout:
        raise ValidationError(f"Timeout must be between 1 and {max_timeout} seconds.")
    return timeout_seconds


def validate_endpoint_url(url: str) -> str:
    cleaned = (url or "").strip()
    validate_url_syntax(cleaned, allowlist=settings.ALLOWED_LOCAL_DESTINATIONS)
    return cleaned


def validate_and_serialize_payload(payload: object) -> tuple[dict, bytes]:
    if not isinstance(payload, dict):
        raise ValidationError("Event payload must be a JSON object.")
    try:
        canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"Event payload is not valid JSON: {exc}") from exc

    encoded = canonical.encode("utf-8")
    max_bytes = settings.MAX_EVENT_PAYLOAD_BYTES
    if len(encoded) > max_bytes:
        raise ValidationError(
            f"Event payload size ({len(encoded)} bytes) exceeds maximum limit ({max_bytes} bytes)."
        )
    return payload, encoded


def compute_idempotency_fingerprint(event_type: str, canonical_payload_bytes: bytes) -> str:
    hasher = hashlib.sha256()
    hasher.update(event_type.encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(canonical_payload_bytes)
    return hasher.hexdigest()


def build_event_envelope_body(*, event_id: uuid.UUID, event_type: str, created_at, payload: dict) -> str:
    """Build stable canonical JSON envelope string whose exact UTF-8 bytes are signed & sent."""
    envelope = {
        "id": str(event_id),
        "type": event_type,
        "created_at": created_at.isoformat().replace("+00:00", "Z"),
        "data": payload,
    }
    return json.dumps(envelope, separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Endpoint lifecycle
# ---------------------------------------------------------------------------


def create_endpoint(
    *,
    owner,
    name: str,
    url: str,
    event_types: list[str],
    description: str = "",
    timeout_seconds: int | None = None,
) -> tuple[Endpoint, str]:
    """Create a destination endpoint and return `(endpoint, plaintext_secret_once)`."""
    cleaned_name = (name or "").strip()
    if not cleaned_name:
        raise ValidationError("Endpoint name is required.")
    if len(cleaned_name) > 120:
        raise ValidationError("Endpoint name must be at most 120 characters.")

    validated_url = validate_endpoint_url(url)
    normalized_events = validate_event_types_list(event_types)
    timeout = (
        settings.DELIVERY_DEFAULT_TIMEOUT_SECONDS
        if timeout_seconds is None
        else validate_timeout_seconds(timeout_seconds)
    )
    plaintext_secret = generate_signing_secret()
    endpoint = Endpoint.objects.create(
        owner=owner,
        name=cleaned_name,
        url=validated_url,
        description=(description or "").strip(),
        event_types=normalized_events,
        encrypted_signing_secret=encrypt_secret(plaintext_secret),
        timeout_seconds=timeout,
        status=Endpoint.Status.ACTIVE,
    )
    logger.info("Created endpoint id=%s owner=%s", endpoint.id, owner.pk)
    return endpoint, plaintext_secret


def update_endpoint(
    *,
    endpoint: Endpoint,
    name: str | None = None,
    url: str | None = None,
    description: str | None = None,
    event_types: list[str] | None = None,
    timeout_seconds: int | None = None,
) -> Endpoint:
    """Update endpoint settings. Existing deliveries retain their snapshotted destination URL."""
    if endpoint.status == Endpoint.Status.DELETED:
        raise InvalidStateTransitionError("Cannot edit a deleted endpoint.")

    update_fields = ["updated_at"]
    if name is not None:
        cleaned_name = name.strip()
        if not cleaned_name:
            raise ValidationError("Endpoint name is required.")
        endpoint.name = cleaned_name
        update_fields.append("name")
    if url is not None:
        endpoint.url = validate_endpoint_url(url)
        update_fields.append("url")
    if description is not None:
        endpoint.description = description.strip()
        update_fields.append("description")
    if event_types is not None:
        endpoint.event_types = validate_event_types_list(event_types)
        update_fields.append("event_types")
    if timeout_seconds is not None:
        endpoint.timeout_seconds = validate_timeout_seconds(timeout_seconds)
        update_fields.append("timeout_seconds")

    endpoint.save(update_fields=update_fields)
    logger.info("Updated endpoint id=%s fields=%s", endpoint.id, ",".join(update_fields))
    return endpoint


def pause_endpoint(endpoint: Endpoint) -> Endpoint:
    if endpoint.status == Endpoint.Status.DELETED:
        raise InvalidStateTransitionError("Cannot pause a deleted endpoint.")
    if endpoint.status != Endpoint.Status.PAUSED:
        endpoint.status = Endpoint.Status.PAUSED
        endpoint.save(update_fields=["status", "updated_at"])
        logger.info("Paused endpoint id=%s", endpoint.id)
    return endpoint


def resume_endpoint(endpoint: Endpoint) -> tuple[Endpoint, list[str]]:
    """Resume a paused endpoint and re-schedule deferred pending/retrying deliveries."""
    if endpoint.status == Endpoint.Status.DELETED:
        raise InvalidStateTransitionError("Cannot resume a deleted endpoint.")

    delivery_ids: list[str] = []
    with transaction.atomic():
        if endpoint.status != Endpoint.Status.ACTIVE:
            endpoint.status = Endpoint.Status.ACTIVE
            endpoint.save(update_fields=["status", "updated_at"])
        deferred_qs = Delivery.objects.filter(
            endpoint=endpoint,
            status__in=[Delivery.Status.PENDING, Delivery.Status.RETRYING],
        )
        delivery_ids = [str(pk) for pk in deferred_qs.values_list("id", flat=True)]
        deferred_qs.update(last_dispatched_at=None, updated_at=timezone.now())

        if delivery_ids:
            transaction.on_commit(lambda ids=list(delivery_ids): enqueue_deliveries_safely(ids))

    logger.info("Resumed endpoint id=%s deferred_deliveries=%d", endpoint.id, len(delivery_ids))
    return endpoint, delivery_ids


def delete_endpoint(endpoint: Endpoint) -> int:
    """Soft-delete endpoint and cancel all pending/retrying deliveries while preserving history."""
    if endpoint.status == Endpoint.Status.DELETED:
        return 0

    now = timezone.now()
    with transaction.atomic():
        locked = Endpoint.objects.select_for_update().get(pk=endpoint.pk)
        if locked.status == Endpoint.Status.DELETED:
            return 0
        locked.status = Endpoint.Status.DELETED
        locked.deleted_at = now
        locked.save(update_fields=["status", "deleted_at", "updated_at"])

        cancelled_count = Delivery.objects.filter(
            endpoint=locked,
            status__in=[Delivery.Status.PENDING, Delivery.Status.RETRYING],
        ).update(
            status=Delivery.Status.CANCELLED,
            last_error_category="endpoint_deleted",
            last_error_message="Endpoint was deleted before delivery completed.",
            next_attempt_at=None,
            completed_at=now,
            updated_at=now,
        )

    endpoint.refresh_from_db()
    logger.info("Soft-deleted endpoint id=%s cancelled_deliveries=%d", endpoint.id, cancelled_count)
    return cancelled_count


def rotate_endpoint_secret(endpoint: Endpoint) -> tuple[Endpoint, str]:
    """Rotate signing secret immediately.

    Because each attempt signs with the endpoint's current secret at send time,
    any pending or retrying delivery will use the new secret on its next attempt.
    """
    if endpoint.status == Endpoint.Status.DELETED:
        raise InvalidStateTransitionError("Cannot rotate secret for a deleted endpoint.")

    new_secret = generate_signing_secret()
    now = timezone.now()
    endpoint.encrypted_signing_secret = encrypt_secret(new_secret)
    endpoint.secret_version += 1
    endpoint.secret_rotated_at = now
    endpoint.save(
        update_fields=["encrypted_signing_secret", "secret_version", "secret_rotated_at", "updated_at"]
    )
    logger.info(
        "Rotated signing secret for endpoint id=%s version=%d",
        endpoint.id,
        endpoint.secret_version,
    )
    return endpoint, new_secret


# ---------------------------------------------------------------------------
# Event publishing & durable delivery creation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PublishEventResult:
    event: Event
    deliveries: list[Delivery]
    idempotent_replay: bool


def publish_event(
    *,
    owner,
    event_type: str,
    payload: object,
    idempotency_key: str | None = None,
    enqueue_now: bool = True,
) -> PublishEventResult:
    """Persist an event and its matching deliveries atomically.

    If `idempotency_key` matches an existing event for the same owner:
    - Equivalent `(event_type, payload)` returns the existing event (no new deliveries).
    - Different content raises `IdempotencyConflictError`.
    Concurrent duplicate requests are resolved safely via database UniqueConstraint.
    """
    normalized_type = normalize_and_validate_event_type(event_type)
    validated_payload, canonical_payload_bytes = validate_and_serialize_payload(payload)
    fingerprint = compute_idempotency_fingerprint(normalized_type, canonical_payload_bytes)

    cleaned_key: str | None = None
    if idempotency_key is not None and idempotency_key.strip() != "":
        cleaned_key = idempotency_key.strip()
        if len(cleaned_key) > MAX_IDEMPOTENCY_KEY_LENGTH:
            raise ValidationError(
                f"Idempotency-Key must be at most {MAX_IDEMPOTENCY_KEY_LENGTH} characters."
            )

    def _resolve_existing(key: str) -> PublishEventResult:
        existing = Event.objects.get(owner=owner, idempotency_key=key)
        if existing.payload_sha256 != fingerprint:
            raise IdempotencyConflictError(
                "This Idempotency-Key was already used with a different event type or payload."
            )
        existing_deliveries = list(
            existing.deliveries.filter(replay_of__isnull=True).select_related("endpoint")
        )
        return PublishEventResult(
            event=existing,
            deliveries=existing_deliveries,
            idempotent_replay=True,
        )

    # Fast path for repeated idempotency key.
    if cleaned_key is not None and Event.objects.filter(owner=owner, idempotency_key=cleaned_key).exists():
        return _resolve_existing(cleaned_key)

    now = timezone.now()
    event_id = uuid.uuid4()
    envelope_body = build_event_envelope_body(
        event_id=event_id,
        event_type=normalized_type,
        created_at=now,
        payload=validated_payload,
    )

    try:
        with transaction.atomic():
            event = Event.objects.create(
                id=event_id,
                owner=owner,
                event_type=normalized_type,
                payload=validated_payload,
                envelope_body=envelope_body,
                payload_sha256=fingerprint,
                idempotency_key=cleaned_key,
                created_at=now,
            )

            # Match both ACTIVE and PAUSED endpoints owned by this user.
            # Paused endpoints receive a pending delivery that stays deferred until resumed.
            matching_endpoints = list(
                Endpoint.objects.filter(
                    owner=owner,
                    status__in=[Endpoint.Status.ACTIVE, Endpoint.Status.PAUSED],
                    event_types__contains=[normalized_type],
                )
            )

            deliveries: list[Delivery] = []
            active_delivery_ids: list[str] = []
            for ep in matching_endpoints:
                delivery = Delivery.objects.create(
                    owner=owner,
                    event=event,
                    endpoint=ep,
                    destination_url=ep.url,  # Snapshot destination URL at publish time.
                    status=Delivery.Status.PENDING,
                    max_attempts=settings.MAX_DELIVERY_ATTEMPTS,
                    next_attempt_at=now,
                )
                deliveries.append(delivery)
                if ep.status == Endpoint.Status.ACTIVE:
                    active_delivery_ids.append(str(delivery.id))

            if enqueue_now and active_delivery_ids:
                transaction.on_commit(lambda ids=list(active_delivery_ids): enqueue_deliveries_safely(ids))

    except IntegrityError:
        # Lost a race with a concurrent request carrying the same (owner, idempotency_key).
        if cleaned_key is not None and Event.objects.filter(owner=owner, idempotency_key=cleaned_key).exists():
            return _resolve_existing(cleaned_key)
        raise

    logger.info(
        "Published event id=%s type=%s owner=%s deliveries=%d",
        event.id,
        event.event_type,
        owner.pk,
        len(deliveries),
    )
    return PublishEventResult(event=event, deliveries=deliveries, idempotent_replay=False)


# ---------------------------------------------------------------------------
# Broker dispatch (best-effort; PostgreSQL remains source of truth)
# ---------------------------------------------------------------------------


def enqueue_deliveries_safely(delivery_ids: list[str]) -> int:
    """Publish Celery tasks after commit without failing the caller if Redis is unavailable."""
    from .tasks import execute_delivery_task

    if not delivery_ids:
        return 0

    now = timezone.now()
    published = 0
    for delivery_id in delivery_ids:
        try:
            execute_delivery_task.delay(delivery_id)
        except Exception as exc:
            logger.warning(
                "Failed to publish Celery task for delivery=%s (%s); Beat dispatcher will recover it.",
                delivery_id,
                type(exc).__name__,
            )
            Delivery.objects.filter(pk=delivery_id).update(last_dispatched_at=None)
        else:
            Delivery.objects.filter(pk=delivery_id).update(last_dispatched_at=now)
            published += 1
    return published


def dispatch_due_deliveries(*, batch_size: int | None = None, publisher=None) -> int:
    """Database-backed dispatcher invoked by Celery Beat.

    Finds due pending/retrying deliveries for ACTIVE endpoints that have either never
    been dispatched (e.g., broker outage during publish) or have not been claimed within
    DISPATCH_STALE_AFTER_SECONDS.
    """
    now = timezone.now()
    limit = batch_size or settings.DISPATCH_BATCH_SIZE
    stale_cutoff = now - timedelta(seconds=settings.DISPATCH_STALE_AFTER_SECONDS)

    with transaction.atomic():
        qs = (
            Delivery.objects.select_for_update(skip_locked=True)
            .filter(
                status__in=[Delivery.Status.PENDING, Delivery.Status.RETRYING],
                endpoint__status=Endpoint.Status.ACTIVE,
            )
            .filter(Q(next_attempt_at__isnull=True) | Q(next_attempt_at__lte=now))
            .filter(Q(last_dispatched_at__isnull=True) | Q(last_dispatched_at__lte=stale_cutoff))
            .order_by("next_attempt_at", "created_at")[:limit]
        )
        deliveries = list(qs)
        delivery_ids = [str(d.id) for d in deliveries]
        if delivery_ids:
            Delivery.objects.filter(id__in=delivery_ids).update(last_dispatched_at=now)

    if not delivery_ids:
        return 0

    if publisher is not None:
        sent = 0
        for delivery_id in delivery_ids:
            try:
                publisher(delivery_id)
                sent += 1
            except Exception as exc:
                logger.warning("Dispatcher publish failed for delivery=%s (%s)", delivery_id, exc)
                Delivery.objects.filter(pk=delivery_id).update(last_dispatched_at=None)
        return sent

    return enqueue_deliveries_safely(delivery_ids)


# ---------------------------------------------------------------------------
# Lease claiming, HTTP execution (outside transaction), and fenced finalization
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClaimedAttempt:
    delivery_id: uuid.UUID
    attempt_id: uuid.UUID
    event_id: uuid.UUID
    endpoint_id: uuid.UUID
    attempt_number: int
    lease_token: uuid.UUID
    destination_url: str
    envelope_bytes: bytes
    encrypted_signing_secret: str
    timeout_seconds: int
    max_attempts: int


def claim_delivery_for_attempt(
    delivery_id: str | uuid.UUID,
    *,
    worker_id: str | None = None,
    now=None,
) -> ClaimedAttempt | None:
    """Atomically claim a due delivery with an expiring lease and create its attempt row.

    Returns None when the delivery is already claimed, completed, not yet due,
    paused (deferred), or deleted (cancelled).
    """
    ref = now or timezone.now()
    worker_label = (worker_id or socket.gethostname())[:120]

    with transaction.atomic():
        delivery = (
            Delivery.objects.select_for_update(skip_locked=True)
            .select_related("event", "endpoint")
            .filter(pk=delivery_id)
            .first()
        )
        if delivery is None:
            return None

        if delivery.status not in (Delivery.Status.PENDING, Delivery.Status.RETRYING):
            return None

        if delivery.endpoint.status == Endpoint.Status.DELETED:
            delivery.status = Delivery.Status.CANCELLED
            delivery.last_error_category = "endpoint_deleted"
            delivery.last_error_message = "Endpoint was deleted before delivery completed."
            delivery.next_attempt_at = None
            delivery.completed_at = ref
            delivery.save(
                update_fields=[
                    "status",
                    "last_error_category",
                    "last_error_message",
                    "next_attempt_at",
                    "completed_at",
                    "updated_at",
                ]
            )
            return None

        if delivery.endpoint.status == Endpoint.Status.PAUSED:
            # Defer cleanly until the endpoint is resumed.
            delivery.last_dispatched_at = None
            delivery.save(update_fields=["last_dispatched_at", "updated_at"])
            return None

        if delivery.next_attempt_at is not None and delivery.next_attempt_at > ref:
            return None

        if delivery.attempt_count >= delivery.max_attempts:
            delivery.status = Delivery.Status.EXHAUSTED
            delivery.next_attempt_at = None
            delivery.completed_at = ref
            delivery.save(update_fields=["status", "next_attempt_at", "completed_at", "updated_at"])
            return None

        lease_token = uuid.uuid4()
        lease_duration = delivery.endpoint.timeout_seconds + settings.DELIVERY_LEASE_BUFFER_SECONDS
        lease_expires_at = ref + timedelta(seconds=lease_duration)
        attempt_number = delivery.attempt_count + 1

        attempt = DeliveryAttempt.objects.create(
            delivery=delivery,
            attempt_number=attempt_number,
            lease_token=lease_token,
            started_at=ref,
        )

        delivery.status = Delivery.Status.IN_PROGRESS
        delivery.attempt_count = attempt_number
        delivery.lease_token = lease_token
        delivery.lease_expires_at = lease_expires_at
        delivery.locked_by = worker_label
        delivery.save(
            update_fields=[
                "status",
                "attempt_count",
                "lease_token",
                "lease_expires_at",
                "locked_by",
                "updated_at",
            ]
        )

        return ClaimedAttempt(
            delivery_id=delivery.id,
            attempt_id=attempt.id,
            event_id=delivery.event_id,
            endpoint_id=delivery.endpoint_id,
            attempt_number=attempt_number,
            lease_token=lease_token,
            destination_url=delivery.destination_url,
            envelope_bytes=delivery.event.envelope_bytes,
            encrypted_signing_secret=delivery.endpoint.encrypted_signing_secret,
            timeout_seconds=delivery.endpoint.timeout_seconds,
            max_attempts=delivery.max_attempts,
        )


def finalize_delivery_attempt(
    *,
    claim: ClaimedAttempt,
    result: DeliveryHttpResult,
    request_timestamp: int | None = None,
    now=None,
) -> bool:
    """Persist attempt outcome and transition delivery status ONLY if lease token still matches.

    Returns True if applied, False if rejected as a stale worker update.
    """
    ref = now or timezone.now()

    with transaction.atomic():
        delivery = (
            Delivery.objects.select_for_update()
            .select_related("endpoint")
            .filter(pk=claim.delivery_id)
            .first()
        )
        if delivery is None:
            return False

        # Fencing check: reject stale worker writes after lease reassignment/recovery.
        if (
            delivery.status != Delivery.Status.IN_PROGRESS
            or delivery.lease_token != claim.lease_token
        ):
            logger.warning(
                "Rejected stale worker finalize for delivery=%s attempt=%d expected_lease=%s actual_lease=%s status=%s",
                claim.delivery_id,
                claim.attempt_number,
                claim.lease_token,
                delivery.lease_token,
                delivery.status,
            )
            return False

        next_retry_at = None
        completed_at = None

        if result.is_success:
            new_status = Delivery.Status.SUCCEEDED
            completed_at = ref
        else:
            decision = decide_retry(
                attempt_number=claim.attempt_number,
                max_attempts=claim.max_attempts,
                status_code=result.status_code,
                error_category=result.error_category,
                retry_after_header=result.retry_after_header,
                now=ref,
                base_delay_seconds=settings.RETRY_BASE_DELAY_SECONDS,
                max_delay_seconds=settings.RETRY_MAX_DELAY_SECONDS,
                retry_after_max_seconds=settings.RETRY_AFTER_MAX_SECONDS,
            )
            if decision.should_retry:
                if delivery.endpoint.status == Endpoint.Status.DELETED:
                    new_status = Delivery.Status.CANCELLED
                    completed_at = ref
                else:
                    new_status = Delivery.Status.RETRYING
                    next_retry_at = decision.next_attempt_at
            else:
                new_status = Delivery.Status.EXHAUSTED
                completed_at = ref

        DeliveryAttempt.objects.filter(pk=claim.attempt_id, lease_token=claim.lease_token).update(
            request_timestamp=request_timestamp,
            finished_at=ref,
            status_code=result.status_code,
            duration_ms=result.duration_ms,
            error_category=result.error_category,
            error_message=result.error_message[:500],
            response_preview=result.response_preview,
            response_truncated=result.response_truncated,
            next_retry_at=next_retry_at,
            resolved_ip=result.resolved_ip,
        )

        delivery.status = new_status
        delivery.next_attempt_at = next_retry_at
        delivery.last_dispatched_at = None
        delivery.lease_token = None
        delivery.lease_expires_at = None
        delivery.locked_by = ""
        delivery.last_status_code = result.status_code
        delivery.last_error_category = result.error_category
        delivery.last_error_message = result.error_message[:500]
        delivery.completed_at = completed_at
        delivery.save(
            update_fields=[
                "status",
                "next_attempt_at",
                "last_dispatched_at",
                "lease_token",
                "lease_expires_at",
                "locked_by",
                "last_status_code",
                "last_error_category",
                "last_error_message",
                "completed_at",
                "updated_at",
            ]
        )

    logger.info(
        "Finalized delivery=%s attempt=%d/%d status=%s http=%s duration=%dms",
        claim.delivery_id,
        claim.attempt_number,
        claim.max_attempts,
        new_status,
        result.status_code,
        result.duration_ms,
    )
    return True


def execute_delivery(
    delivery_id: str | uuid.UUID,
    *,
    worker_id: str | None = None,
    http_sender=send_webhook_post,
) -> str:
    """Claim, perform outbound HTTP POST outside any DB transaction, and finalize."""
    claim = claim_delivery_for_attempt(delivery_id, worker_id=worker_id)
    if claim is None:
        return "skipped"

    request_ts: int | None = None
    try:
        secret = decrypt_secret(claim.encrypted_signing_secret)
        headers, request_ts = build_delivery_headers(
            event_id=str(claim.event_id),
            delivery_id=str(claim.delivery_id),
            attempt_number=claim.attempt_number,
            secret=secret,
            raw_body=claim.envelope_bytes,
        )
        result = http_sender(
            url=claim.destination_url,
            body=claim.envelope_bytes,
            headers=headers,
            timeout_seconds=claim.timeout_seconds,
            allowlist=settings.ALLOWED_LOCAL_DESTINATIONS,
            max_read_bytes=settings.RESPONSE_READ_MAX_BYTES,
            max_preview_chars=settings.RESPONSE_PREVIEW_MAX_CHARS,
        )
    except BlockedDestinationError as exc:
        result = DeliveryHttpResult(
            status_code=None,
            duration_ms=0,
            response_preview="",
            response_truncated=False,
            retry_after_header=None,
            error_category="blocked_destination",
            error_message=str(exc)[:500],
        )
    except Exception as exc:
        logger.exception("Unexpected error executing delivery=%s", claim.delivery_id)
        result = DeliveryHttpResult(
            status_code=None,
            duration_ms=0,
            response_preview="",
            response_truncated=False,
            retry_after_header=None,
            error_category="internal_error",
            error_message=f"Internal delivery error: {type(exc).__name__}",
        )

    applied = finalize_delivery_attempt(claim=claim, result=result, request_timestamp=request_ts)
    return "applied" if applied else "stale_rejected"


def recover_expired_leases(*, now=None, batch_size: int = 100) -> int:
    """Recover deliveries abandoned by crashed workers whose lease has expired."""
    ref = now or timezone.now()
    recovered = 0

    with transaction.atomic():
        expired = list(
            Delivery.objects.select_for_update(skip_locked=True)
            .select_related("endpoint")
            .filter(
                status=Delivery.Status.IN_PROGRESS,
                lease_expires_at__lt=ref,
            )
            .order_by("lease_expires_at")[:batch_size]
        )

        for delivery in expired:
            old_lease = delivery.lease_token
            decision = decide_retry(
                attempt_number=delivery.attempt_count,
                max_attempts=delivery.max_attempts,
                status_code=None,
                error_category="worker_lost",
                now=ref,
                base_delay_seconds=settings.RETRY_BASE_DELAY_SECONDS,
                max_delay_seconds=settings.RETRY_MAX_DELAY_SECONDS,
                retry_after_max_seconds=settings.RETRY_AFTER_MAX_SECONDS,
            )

            next_retry_at = None
            completed_at = None
            if decision.should_retry:
                if delivery.endpoint.status == Endpoint.Status.DELETED:
                    new_status = Delivery.Status.CANCELLED
                    completed_at = ref
                else:
                    new_status = Delivery.Status.RETRYING
                    next_retry_at = decision.next_attempt_at
            else:
                new_status = Delivery.Status.EXHAUSTED
                completed_at = ref

            if old_lease is not None:
                DeliveryAttempt.objects.filter(
                    delivery=delivery,
                    lease_token=old_lease,
                    finished_at__isnull=True,
                ).update(
                    finished_at=ref,
                    error_category="worker_lost",
                    error_message="Worker lease expired before completion; recovered by Beat.",
                    next_retry_at=next_retry_at,
                )

            delivery.status = new_status
            delivery.next_attempt_at = next_retry_at
            delivery.last_dispatched_at = None
            delivery.lease_token = None
            delivery.lease_expires_at = None
            delivery.locked_by = ""
            delivery.last_error_category = "worker_lost"
            delivery.last_error_message = "Worker lease expired before completion."
            delivery.completed_at = completed_at
            delivery.save(
                update_fields=[
                    "status",
                    "next_attempt_at",
                    "last_dispatched_at",
                    "lease_token",
                    "lease_expires_at",
                    "locked_by",
                    "last_error_category",
                    "last_error_message",
                    "completed_at",
                    "updated_at",
                ]
            )
            recovered += 1
            logger.warning(
                "Recovered expired lease for delivery=%s -> status=%s",
                delivery.id,
                new_status,
            )

    return recovered


# ---------------------------------------------------------------------------
# Manual replay (with rate limiting & preserved lineage)
# ---------------------------------------------------------------------------


def _enforce_replay_rate_limit(user_id: int | str) -> None:
    """Simple Redis-backed fixed-window replay rate limit shared across UI and API."""
    limit_str = getattr(settings, "REPLAY_RATE_LIMIT", "20/m")
    try:
        count_str, period_str = limit_str.split("/", 1)
        max_calls = int(count_str)
        window_seconds = {"s": 1, "m": 60, "h": 3600}.get(period_str[0].lower(), 60)
    except Exception:
        max_calls, window_seconds = 20, 60

    cache_key = f"wde:replay_rl:{user_id}"
    try:
        added = cache.add(cache_key, 1, timeout=window_seconds)
        if not added:
            current = cache.incr(cache_key)
            if current > max_calls:
                raise ReplayRateLimitError(
                    f"Replay rate limit exceeded ({max_calls} per {window_seconds}s). Try again shortly."
                )
    except ReplayRateLimitError:
        raise
    except Exception:
        # Don't break replays if cache is temporarily unreachable in minimal test runs.
        logger.warning("Replay rate limit cache unavailable; allowing request.")


def replay_delivery(original: Delivery, *, actor, enforce_rate_limit: bool = True) -> Delivery:
    """Create a linked manual replay delivery preserving original history and event ID."""
    if original.owner_id != actor.pk:
        raise InvalidStateTransitionError("You do not own this delivery.")
    if original.status == Delivery.Status.IN_PROGRESS:
        raise InvalidStateTransitionError("Cannot replay a delivery that is currently in progress.")
    if original.endpoint.status == Endpoint.Status.DELETED:
        raise InvalidStateTransitionError(
            "Cannot replay delivery because its destination endpoint has been deleted."
        )

    if enforce_rate_limit:
        _enforce_replay_rate_limit(actor.pk)

    now = timezone.now()
    with transaction.atomic():
        replay = Delivery.objects.create(
            owner=original.owner,
            event=original.event,
            endpoint=original.endpoint,
            destination_url=original.destination_url,
            status=Delivery.Status.PENDING,
            max_attempts=settings.MAX_DELIVERY_ATTEMPTS,
            next_attempt_at=now,
            is_replay=True,
            replay_of=original,
        )
        if original.endpoint.status == Endpoint.Status.ACTIVE:
            transaction.on_commit(lambda rid=str(replay.id): enqueue_deliveries_safely([rid]))

    logger.info(
        "Created manual replay delivery=%s replay_of=%s event=%s actor=%s",
        replay.id,
        original.id,
        original.event_id,
        actor.pk,
    )
    return replay


# ---------------------------------------------------------------------------
# Dashboard metrics (real database records only)
# ---------------------------------------------------------------------------


def get_dashboard_summary(owner, *, window_days: int = 30) -> dict:
    """Compute honest dashboard metrics scoped to `owner` for the requested reporting window."""
    now = timezone.now()
    window_start = now - timedelta(days=window_days)

    events_qs = Event.objects.filter(owner=owner, created_at__gte=window_start)
    deliveries_qs = Delivery.objects.filter(owner=owner, created_at__gte=window_start)
    all_deliveries_qs = Delivery.objects.filter(owner=owner)

    published_events = events_qs.count()
    status_counts = {
        row["status"]: row["cnt"]
        for row in deliveries_qs.values("status").annotate(cnt=Count("id"))
    }
    succeeded_count = status_counts.get(Delivery.Status.SUCCEEDED, 0)
    exhausted_count = status_counts.get(Delivery.Status.EXHAUSTED, 0)
    cancelled_count = status_counts.get(Delivery.Status.CANCELLED, 0)

    # Current live backlog across all time (active operational state).
    live_pending_or_retrying = all_deliveries_qs.filter(
        status__in=[Delivery.Status.PENDING, Delivery.Status.RETRYING, Delivery.Status.IN_PROGRESS]
    ).count()
    live_exhausted_total = all_deliveries_qs.filter(status=Delivery.Status.EXHAUSTED).count()

    # Success rate denominator = terminal completed attempts (succeeded + exhausted).
    terminal_denominator = succeeded_count + exhausted_count
    success_rate = (
        round((succeeded_count / terminal_denominator) * 100.0, 1)
        if terminal_denominator > 0
        else None
    )

    avg_latency_ms = (
        DeliveryAttempt.objects.filter(
            delivery__owner=owner,
            started_at__gte=window_start,
            duration_ms__isnull=False,
        ).aggregate(avg=Avg("duration_ms"))["avg"]
    )
    avg_latency_ms = round(avg_latency_ms, 1) if avg_latency_ms is not None else None

    active_endpoints = Endpoint.objects.filter(owner=owner, status=Endpoint.Status.ACTIVE).count()
    paused_endpoints = Endpoint.objects.filter(owner=owner, status=Endpoint.Status.PAUSED).count()

    recent_deliveries = list(
        all_deliveries_qs.select_related("event", "endpoint").order_by("-created_at")[:10]
    )
    recent_events = list(
        Event.objects.filter(owner=owner)
        .annotate(delivery_count=Count("deliveries", filter=Q(deliveries__replay_of__isnull=True)))
        .order_by("-created_at")[:8]
    )

    return {
        "window_days": window_days,
        "window_start": window_start,
        "window_end": now,
        "published_events": published_events,
        "total_deliveries_window": sum(status_counts.values()),
        "succeeded_deliveries": succeeded_count,
        "exhausted_deliveries_window": exhausted_count,
        "cancelled_deliveries_window": cancelled_count,
        "terminal_denominator": terminal_denominator,
        "success_rate": success_rate,
        "pending_or_retrying": live_pending_or_retrying,
        "exhausted_deliveries_total": live_exhausted_total,
        "avg_latency_ms": avg_latency_ms,
        "active_endpoints": active_endpoints,
        "paused_endpoints": paused_endpoints,
        "recent_deliveries": recent_deliveries,
        "recent_events": recent_events,
    }
