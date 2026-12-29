"""Owner-scoped Django template views for the Webhook Delivery Engine dashboard."""

from __future__ import annotations

import json

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.dateparse import parse_date
from django.views.decorators.http import require_http_methods
from rest_framework.authtoken.models import Token

from .exceptions import (
    BlockedDestinationError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    ReplayRateLimitError,
    ValidationError,
)
from .forms import EndpointForm, PublishEventForm
from .models import Delivery, Endpoint, Event
from .services import (
    create_endpoint,
    delete_endpoint,
    get_dashboard_summary,
    pause_endpoint,
    publish_event,
    replay_delivery,
    resume_endpoint,
    rotate_endpoint_secret,
    update_endpoint,
)


def _pop_once(request, session_key: str):
    return request.session.pop(session_key, None)


@login_required
def dashboard_view(request):
    raw_window = request.GET.get("window", "30")
    try:
        window_days = int(raw_window)
        if window_days not in (7, 30, 90):
            window_days = 30
    except ValueError:
        window_days = 30

    summary = get_dashboard_summary(request.user, window_days=window_days)
    return render(
        request,
        "webhooks/dashboard.html",
        {
            "nav_section": "dashboard",
            "summary": summary,
            "window_days": window_days,
        },
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@login_required
def endpoint_list_view(request):
    status_filter = request.GET.get("status", "").strip()
    qs = (
        Endpoint.objects.filter(owner=request.user)
        .exclude(status=Endpoint.Status.DELETED)
        .annotate(
            delivery_total=Count("deliveries"),
            succeeded_total=Count("deliveries", filter=Q(deliveries__status=Delivery.Status.SUCCEEDED)),
            exhausted_total=Count("deliveries", filter=Q(deliveries__status=Delivery.Status.EXHAUSTED)),
        )
        .order_by("-created_at")
    )
    if status_filter in (Endpoint.Status.ACTIVE, Endpoint.Status.PAUSED):
        qs = qs.filter(status=status_filter)

    return render(
        request,
        "webhooks/endpoint_list.html",
        {
            "nav_section": "endpoints",
            "endpoints": qs,
            "status_filter": status_filter,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def endpoint_create_view(request):
    if request.method == "POST":
        form = EndpointForm(request.POST)
        if form.is_valid():
            try:
                endpoint, plaintext_secret = create_endpoint(
                    owner=request.user,
                    name=form.cleaned_data["name"],
                    url=form.cleaned_data["url"],
                    description=form.cleaned_data["description"],
                    event_types=form.cleaned_data["event_types_text"],
                    timeout_seconds=form.cleaned_data["timeout_seconds"],
                )
            except (ValidationError, BlockedDestinationError) as exc:
                form.add_error(None, str(exc))
            else:
                # One-time reveal via session flash; cleared immediately on next render.
                request.session[f"reveal_secret_{endpoint.id}"] = {
                    "secret": plaintext_secret,
                    "reason": "created",
                }
                messages.success(request, f"Endpoint '{endpoint.name}' created.")
                return redirect("webhooks:endpoint_detail", endpoint_id=endpoint.id)
    else:
        form = EndpointForm(
            initial={"timeout_seconds": settings.DELIVERY_DEFAULT_TIMEOUT_SECONDS}
        )

    return render(
        request,
        "webhooks/endpoint_form.html",
        {
            "nav_section": "endpoints",
            "form": form,
            "is_edit": False,
            "allowed_local_destinations": settings.ALLOWED_LOCAL_DESTINATIONS,
        },
    )


@login_required
def endpoint_detail_view(request, endpoint_id):
    endpoint = get_object_or_404(
        Endpoint.objects.filter(owner=request.user).exclude(status=Endpoint.Status.DELETED),
        pk=endpoint_id,
    )
    revealed_secret = _pop_once(request, f"reveal_secret_{endpoint.id}")
    recent_deliveries = (
        Delivery.objects.filter(owner=request.user, endpoint=endpoint)
        .select_related("event")
        .order_by("-created_at")[:15]
    )
    pending_count = Delivery.objects.filter(
        owner=request.user,
        endpoint=endpoint,
        status__in=[Delivery.Status.PENDING, Delivery.Status.RETRYING],
    ).count()

    return render(
        request,
        "webhooks/endpoint_detail.html",
        {
            "nav_section": "endpoints",
            "endpoint": endpoint,
            "revealed_secret": revealed_secret,
            "recent_deliveries": recent_deliveries,
            "pending_count": pending_count,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def endpoint_edit_view(request, endpoint_id):
    endpoint = get_object_or_404(
        Endpoint.objects.filter(owner=request.user).exclude(status=Endpoint.Status.DELETED),
        pk=endpoint_id,
    )
    if request.method == "POST":
        form = EndpointForm(request.POST)
        if form.is_valid():
            try:
                update_endpoint(
                    endpoint=endpoint,
                    name=form.cleaned_data["name"],
                    url=form.cleaned_data["url"],
                    description=form.cleaned_data["description"],
                    event_types=form.cleaned_data["event_types_text"],
                    timeout_seconds=form.cleaned_data["timeout_seconds"],
                )
            except (ValidationError, BlockedDestinationError, InvalidStateTransitionError) as exc:
                form.add_error(None, str(exc))
            else:
                messages.success(
                    request,
                    "Endpoint updated. URL and subscription changes apply to future events; "
                    "existing deliveries retain their snapshotted URL.",
                )
                return redirect("webhooks:endpoint_detail", endpoint_id=endpoint.id)
    else:
        form = EndpointForm(
            initial={
                "name": endpoint.name,
                "url": endpoint.url,
                "description": endpoint.description,
                "event_types_text": ", ".join(endpoint.event_types),
                "timeout_seconds": endpoint.timeout_seconds,
            }
        )

    return render(
        request,
        "webhooks/endpoint_form.html",
        {
            "nav_section": "endpoints",
            "form": form,
            "endpoint": endpoint,
            "is_edit": True,
            "allowed_local_destinations": settings.ALLOWED_LOCAL_DESTINATIONS,
        },
    )


@login_required
@require_http_methods(["POST"])
def endpoint_pause_view(request, endpoint_id):
    endpoint = get_object_or_404(
        Endpoint.objects.filter(owner=request.user).exclude(status=Endpoint.Status.DELETED),
        pk=endpoint_id,
    )
    pause_endpoint(endpoint)
    messages.info(request, f"Endpoint '{endpoint.name}' paused. Pending deliveries are deferred.")
    return redirect(request.POST.get("next") or "webhooks:endpoint_detail", endpoint_id=endpoint.id)


@login_required
@require_http_methods(["POST"])
def endpoint_resume_view(request, endpoint_id):
    endpoint = get_object_or_404(
        Endpoint.objects.filter(owner=request.user).exclude(status=Endpoint.Status.DELETED),
        pk=endpoint_id,
    )
    _, requeued = resume_endpoint(endpoint)
    messages.success(
        request,
        f"Endpoint '{endpoint.name}' resumed. Re-dispatched {len(requeued)} deferred delivery record(s).",
    )
    return redirect("webhooks:endpoint_detail", endpoint_id=endpoint.id)


@login_required
@require_http_methods(["POST"])
def endpoint_rotate_secret_view(request, endpoint_id):
    endpoint = get_object_or_404(
        Endpoint.objects.filter(owner=request.user).exclude(status=Endpoint.Status.DELETED),
        pk=endpoint_id,
    )
    endpoint, new_secret = rotate_endpoint_secret(endpoint)
    request.session[f"reveal_secret_{endpoint.id}"] = {
        "secret": new_secret,
        "reason": "rotated",
    }
    messages.warning(
        request,
        "Signing secret rotated. Pending and retrying deliveries will be signed with the new secret on their next attempt.",
    )
    return redirect("webhooks:endpoint_detail", endpoint_id=endpoint.id)


@login_required
@require_http_methods(["GET", "POST"])
def endpoint_delete_view(request, endpoint_id):
    endpoint = get_object_or_404(
        Endpoint.objects.filter(owner=request.user).exclude(status=Endpoint.Status.DELETED),
        pk=endpoint_id,
    )
    pending_count = Delivery.objects.filter(
        owner=request.user,
        endpoint=endpoint,
        status__in=[Delivery.Status.PENDING, Delivery.Status.RETRYING],
    ).count()

    if request.method == "POST":
        cancelled = delete_endpoint(endpoint)
        messages.success(
            request,
            f"Endpoint '{endpoint.name}' deleted. Cancelled {cancelled} pending/retrying delivery record(s); historical attempts were preserved.",
        )
        return redirect("webhooks:endpoint_list")

    return render(
        request,
        "webhooks/endpoint_confirm_delete.html",
        {
            "nav_section": "endpoints",
            "endpoint": endpoint,
            "pending_count": pending_count,
        },
    )


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


@login_required
@require_http_methods(["GET", "POST"])
def publish_event_view(request):
    if request.method == "POST":
        form = PublishEventForm(request.POST)
        if form.is_valid():
            try:
                result = publish_event(
                    owner=request.user,
                    event_type=form.cleaned_data["event_type"],
                    payload=form.cleaned_data["payload_json"],
                    idempotency_key=form.cleaned_data["idempotency_key"] or None,
                )
            except (ValidationError, IdempotencyConflictError) as exc:
                form.add_error(None, str(exc))
            else:
                if result.idempotent_replay:
                    messages.info(
                        request,
                        "Idempotent replay: an event with that key and payload already exists. No new deliveries were created.",
                    )
                elif not result.deliveries:
                    messages.warning(
                        request,
                        f"Event '{result.event.event_type}' recorded with 0 matching endpoints.",
                    )
                else:
                    messages.success(
                        request,
                        f"Event '{result.event.event_type}' published to {len(result.deliveries)} matching endpoint(s).",
                    )
                return redirect("webhooks:event_detail", event_id=result.event.id)
    else:
        default_payload = json.dumps(
            {
                "order_id": "ord_1001",
                "amount_cents": 4900,
                "currency": "USD",
                "customer_email": "customer@example.test",
            },
            indent=2,
        )
        form = PublishEventForm(
            initial={"event_type": "order.created", "payload_json": default_payload}
        )

    known_event_types = sorted(
        {
            et
            for ep_events in Endpoint.objects.filter(owner=request.user)
            .exclude(status=Endpoint.Status.DELETED)
            .values_list("event_types", flat=True)
            for et in ep_events
        }
    )

    return render(
        request,
        "webhooks/publish_event.html",
        {
            "nav_section": "publish",
            "form": form,
            "known_event_types": known_event_types,
            "max_payload_bytes": settings.MAX_EVENT_PAYLOAD_BYTES,
        },
    )


@login_required
def event_list_view(request):
    query = request.GET.get("q", "").strip()
    qs = (
        Event.objects.filter(owner=request.user)
        .annotate(
            delivery_count=Count("deliveries", filter=Q(deliveries__replay_of__isnull=True)),
            replay_count=Count("deliveries", filter=Q(deliveries__replay_of__isnull=False)),
        )
        .order_by("-created_at")
    )
    if query:
        qs = qs.filter(Q(event_type__icontains=query) | Q(idempotency_key__icontains=query) | Q(id__icontains=query))

    page_obj = Paginator(qs, 20).get_page(request.GET.get("page"))
    return render(
        request,
        "webhooks/event_list.html",
        {
            "nav_section": "events",
            "page_obj": page_obj,
            "query": query,
        },
    )


@login_required
def event_detail_view(request, event_id):
    event = get_object_or_404(Event.objects.filter(owner=request.user), pk=event_id)
    deliveries = (
        event.deliveries.select_related("endpoint")
        .order_by("created_at")
    )
    pretty_payload = json.dumps(event.payload, indent=2, ensure_ascii=False)
    try:
        pretty_envelope = json.dumps(json.loads(event.envelope_body), indent=2, ensure_ascii=False)
    except Exception:
        pretty_envelope = event.envelope_body

    return render(
        request,
        "webhooks/event_detail.html",
        {
            "nav_section": "events",
            "event": event,
            "deliveries": deliveries,
            "pretty_payload": pretty_payload,
            "pretty_envelope": pretty_envelope,
            "envelope_size_bytes": len(event.envelope_bytes),
        },
    )


# ---------------------------------------------------------------------------
# Deliveries
# ---------------------------------------------------------------------------


@login_required
def delivery_list_view(request):
    status_filter = request.GET.get("status", "").strip()
    endpoint_filter = request.GET.get("endpoint", "").strip()
    date_from = request.GET.get("date_from", "").strip()
    date_to = request.GET.get("date_to", "").strip()

    qs = Delivery.objects.filter(owner=request.user).select_related("event", "endpoint").order_by("-created_at")
    valid_statuses = {choice[0] for choice in Delivery.Status.choices}
    if status_filter in valid_statuses:
        qs = qs.filter(status=status_filter)
    if endpoint_filter:
        qs = qs.filter(endpoint_id=endpoint_filter)
    if date_from:
        parsed = parse_date(date_from)
        if parsed:
            qs = qs.filter(created_at__date__gte=parsed)
    if date_to:
        parsed = parse_date(date_to)
        if parsed:
            qs = qs.filter(created_at__date__lte=parsed)

    endpoints = Endpoint.objects.filter(owner=request.user).order_by("name")
    page_obj = Paginator(qs, 25).get_page(request.GET.get("page"))

    return render(
        request,
        "webhooks/delivery_list.html",
        {
            "nav_section": "deliveries",
            "page_obj": page_obj,
            "endpoints": endpoints,
            "status_choices": Delivery.Status.choices,
            "filters": {
                "status": status_filter,
                "endpoint": endpoint_filter,
                "date_from": date_from,
                "date_to": date_to,
            },
        },
    )


@login_required
def delivery_detail_view(request, delivery_id):
    delivery = get_object_or_404(
        Delivery.objects.filter(owner=request.user).select_related("event", "endpoint", "replay_of"),
        pk=delivery_id,
    )
    attempts = list(delivery.attempts.order_by("attempt_number"))
    replays = list(delivery.replays.select_related("endpoint").order_by("created_at"))
    can_replay = (
        delivery.status != Delivery.Status.IN_PROGRESS
        and delivery.endpoint.status != Endpoint.Status.DELETED
    )

    return render(
        request,
        "webhooks/delivery_detail.html",
        {
            "nav_section": "deliveries",
            "delivery": delivery,
            "attempts": attempts,
            "replays": replays,
            "can_replay": can_replay,
        },
    )


@login_required
@require_http_methods(["POST"])
def delivery_replay_view(request, delivery_id):
    delivery = get_object_or_404(
        Delivery.objects.filter(owner=request.user).select_related("event", "endpoint"),
        pk=delivery_id,
    )
    try:
        replay = replay_delivery(delivery, actor=request.user, enforce_rate_limit=True)
    except (InvalidStateTransitionError, ReplayRateLimitError) as exc:
        messages.error(request, str(exc))
        return redirect("webhooks:delivery_detail", delivery_id=delivery.id)

    messages.success(
        request,
        f"Manual replay queued as new delivery {replay.id}. Original history was preserved.",
    )
    return redirect("webhooks:delivery_detail", delivery_id=replay.id)


# ---------------------------------------------------------------------------
# API Access Settings & Documentation
# ---------------------------------------------------------------------------


@login_required
@require_http_methods(["GET", "POST"])
def api_access_view(request):
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "create_or_rotate":
            Token.objects.filter(user=request.user).delete()
            token = Token.objects.create(user=request.user)
            request.session["reveal_api_token"] = token.key
            messages.success(request, "New API token generated. Copy it now; it will not be shown again.")
            return redirect("webhooks:api_access")
        if action == "revoke":
            deleted, _ = Token.objects.filter(user=request.user).delete()
            if deleted:
                messages.info(request, "API token revoked.")
            return redirect("webhooks:api_access")

    revealed_token = _pop_once(request, "reveal_api_token")
    token = Token.objects.filter(user=request.user).first()
    masked_token = f"{token.key[:4]}…{token.key[-4:]}" if token else None

    return render(
        request,
        "webhooks/api_access.html",
        {
            "nav_section": "api_access",
            "token": token,
            "masked_token": masked_token,
            "revealed_token": revealed_token,
            "replay_rate_limit": settings.REPLAY_RATE_LIMIT,
        },
    )


@login_required
def docs_view(request):
    return render(
        request,
        "webhooks/docs.html",
        {
            "nav_section": "docs",
            "max_attempts": settings.MAX_DELIVERY_ATTEMPTS,
            "base_delay": settings.RETRY_BASE_DELAY_SECONDS,
            "max_delay": settings.RETRY_MAX_DELAY_SECONDS,
            "retry_after_max": settings.RETRY_AFTER_MAX_SECONDS,
            "max_payload_bytes": settings.MAX_EVENT_PAYLOAD_BYTES,
            "timestamp_tolerance": settings.WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS,
            "allowed_local_destinations": settings.ALLOWED_LOCAL_DESTINATIONS,
            "response_read_max_bytes": settings.RESPONSE_READ_MAX_BYTES,
        },
    )
