"""DRF API v1 views — all resources strictly scoped to the authenticated owner."""

from __future__ import annotations

from django.db.models import Count, Q
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.webhooks.exceptions import (
    BlockedDestinationError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    ReplayRateLimitError,
    ValidationError,
)
from apps.webhooks.models import Delivery, Endpoint, Event
from apps.webhooks.services import (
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

from .filters import DeliveryFilter, EndpointFilter, EventFilter
from .permissions import IsOwner
from .serializers import (
    DashboardSummarySerializer,
    DeliveryAttemptSerializer,
    DeliveryDetailSerializer,
    DeliverySummarySerializer,
    EndpointCreateResponseSerializer,
    EndpointSecretRotateResponseSerializer,
    EndpointSerializer,
    EndpointWriteSerializer,
    EventDetailSerializer,
    EventListSerializer,
    EventPublishSerializer,
)
from .throttling import DeliveryReplayThrottle, EventPublishThrottle


class EndpointViewSet(viewsets.ModelViewSet):
    """Manage destination endpoints owned by the authenticated user."""

    permission_classes = [IsAuthenticated, IsOwner]
    filterset_class = EndpointFilter
    ordering_fields = ["created_at", "updated_at", "name", "status"]
    ordering = ["-created_at"]
    http_method_names = ["get", "post", "put", "patch", "delete", "head", "options"]

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return Endpoint.objects.none()
        return (
            Endpoint.objects.filter(owner=self.request.user)
            .exclude(status=Endpoint.Status.DELETED)
            .order_by("-created_at")
        )

    def get_serializer_class(self):
        if self.action in ("create", "update", "partial_update"):
            return EndpointWriteSerializer
        return EndpointSerializer

    @extend_schema(
        request=EndpointWriteSerializer,
        responses={201: EndpointCreateResponseSerializer},
        description="Register a new destination endpoint. Returns the generated signing_secret ONCE.",
    )
    def create(self, request, *args, **kwargs):
        serializer = EndpointWriteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            endpoint, plaintext_secret = create_endpoint(
                owner=request.user,
                **serializer.validated_data,
            )
        except (ValidationError, BlockedDestinationError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        data = EndpointSerializer(endpoint).data
        data["signing_secret"] = plaintext_secret
        return Response(data, status=status.HTTP_201_CREATED)

    @extend_schema(request=EndpointWriteSerializer, responses={200: EndpointSerializer})
    def update(self, request, *args, **kwargs):
        partial = kwargs.pop("partial", False)
        endpoint = self.get_object()
        serializer = EndpointWriteSerializer(data=request.data, partial=partial)
        serializer.is_valid(raise_exception=True)
        try:
            endpoint = update_endpoint(endpoint=endpoint, **serializer.validated_data)
        except (ValidationError, BlockedDestinationError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except InvalidStateTransitionError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        return Response(EndpointSerializer(endpoint).data)

    def destroy(self, request, *args, **kwargs):
        endpoint = self.get_object()
        cancelled = delete_endpoint(endpoint)
        return Response(
            {
                "id": str(endpoint.id),
                "status": endpoint.status,
                "cancelled_pending_deliveries": cancelled,
            },
            status=status.HTTP_200_OK,
        )

    @extend_schema(request=None, responses={200: EndpointSerializer})
    @action(detail=True, methods=["post"])
    def pause(self, request, pk=None):
        endpoint = self.get_object()
        try:
            endpoint = pause_endpoint(endpoint)
        except InvalidStateTransitionError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        return Response(EndpointSerializer(endpoint).data)

    @extend_schema(request=None, responses={200: EndpointSerializer})
    @action(detail=True, methods=["post"])
    def resume(self, request, pk=None):
        endpoint = self.get_object()
        try:
            endpoint, delivery_ids = resume_endpoint(endpoint)
        except InvalidStateTransitionError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        data = EndpointSerializer(endpoint).data
        data["requeued_deliveries"] = len(delivery_ids)
        return Response(data)

    @extend_schema(
        request=None,
        responses={200: EndpointSecretRotateResponseSerializer},
        description=(
            "Rotate the endpoint's signing secret. Returns the new secret ONCE. "
            "Pending and retrying deliveries will be signed with the new secret on their next attempt."
        ),
    )
    @action(detail=True, methods=["post"], url_path="rotate-secret")
    def rotate_secret(self, request, pk=None):
        endpoint = self.get_object()
        try:
            endpoint, new_secret = rotate_endpoint_secret(endpoint)
        except InvalidStateTransitionError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        return Response(
            {
                "id": str(endpoint.id),
                "secret_version": endpoint.secret_version,
                "secret_rotated_at": endpoint.secret_rotated_at,
                "signing_secret": new_secret,
                "warning": (
                    "Store this secret immediately; it will not be shown again. "
                    "Pending and retrying deliveries will be signed with the new secret on their next attempt."
                ),
            }
        )


class EventViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    viewsets.GenericViewSet,
):
    """Publish JSON events and inspect event history scoped to the authenticated user."""

    permission_classes = [IsAuthenticated, IsOwner]
    filterset_class = EventFilter
    ordering_fields = ["created_at", "event_type"]
    ordering = ["-created_at"]

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return Event.objects.none()
        qs = Event.objects.filter(owner=self.request.user)
        if self.action == "list":
            qs = qs.annotate(
                delivery_count=Count("deliveries", filter=Q(deliveries__replay_of__isnull=True))
            )
        else:
            qs = qs.prefetch_related("deliveries__endpoint")
        return qs.order_by("-created_at")

    def get_serializer_class(self):
        if self.action == "create":
            return EventPublishSerializer
        if self.action == "list":
            return EventListSerializer
        return EventDetailSerializer

    def get_throttles(self):
        if self.action == "create":
            return [*super().get_throttles(), EventPublishThrottle()]
        return super().get_throttles()

    @extend_schema(
        request=EventPublishSerializer,
        parameters=[
            OpenApiParameter(
                name="Idempotency-Key",
                location=OpenApiParameter.HEADER,
                required=False,
                type=str,
                description="Optional owner-scoped key to prevent duplicate event publishing.",
            )
        ],
        responses={201: EventDetailSerializer, 200: EventDetailSerializer, 409: None},
    )
    def create(self, request, *args, **kwargs):
        serializer = EventPublishSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        idempotency_key = request.headers.get("Idempotency-Key")

        try:
            result = publish_event(
                owner=request.user,
                event_type=serializer.validated_data["event_type"],
                payload=serializer.validated_data["payload"],
                idempotency_key=idempotency_key,
            )
        except ValidationError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except IdempotencyConflictError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)

        event = (
            Event.objects.filter(pk=result.event.pk)
            .prefetch_related("deliveries__endpoint")
            .get()
        )
        data = EventDetailSerializer(event).data
        headers = {}
        http_status = status.HTTP_201_CREATED
        if result.idempotent_replay:
            http_status = status.HTTP_200_OK
            headers["Idempotent-Replay"] = "true"
        return Response(data, status=http_status, headers=headers)


class DeliveryViewSet(viewsets.ReadOnlyModelViewSet):
    """Inspect webhook deliveries, attempts, and trigger manual replays."""

    permission_classes = [IsAuthenticated, IsOwner]
    filterset_class = DeliveryFilter
    ordering_fields = ["created_at", "updated_at", "next_attempt_at", "status"]
    ordering = ["-created_at"]

    def get_queryset(self):
        if getattr(self, "swagger_fake_view", False):
            return Delivery.objects.none()
        qs = Delivery.objects.filter(owner=self.request.user).select_related("event", "endpoint")
        if self.action == "retrieve":
            qs = qs.prefetch_related("attempts", "replays")
        return qs.order_by("-created_at")

    def get_serializer_class(self):
        if self.action == "retrieve":
            return DeliveryDetailSerializer
        if self.action == "attempts":
            return DeliveryAttemptSerializer
        return DeliverySummarySerializer

    @extend_schema(responses={200: DeliveryAttemptSerializer(many=True)})
    @action(detail=True, methods=["get"])
    def attempts(self, request, pk=None):
        delivery = self.get_object()
        qs = delivery.attempts.order_by("attempt_number")
        page = self.paginate_queryset(qs)
        if page is not None:
            serializer = DeliveryAttemptSerializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        return Response(DeliveryAttemptSerializer(qs, many=True).data)

    @extend_schema(
        request=None,
        responses={201: DeliveryDetailSerializer, 409: None, 429: None},
        description="Create a new linked replay delivery preserving original history and event ID.",
    )
    @action(
        detail=True,
        methods=["post"],
        throttle_classes=[DeliveryReplayThrottle],
    )
    def replay(self, request, pk=None):
        original = self.get_object()
        try:
            replay = replay_delivery(original, actor=request.user, enforce_rate_limit=True)
        except InvalidStateTransitionError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except ReplayRateLimitError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_429_TOO_MANY_REQUESTS)

        replay = (
            Delivery.objects.select_related("event", "endpoint")
            .prefetch_related("attempts", "replays")
            .get(pk=replay.pk)
        )
        return Response(DeliveryDetailSerializer(replay).data, status=status.HTTP_201_CREATED)


class DashboardSummaryAPIView(APIView):
    """Real database-backed delivery metrics for the authenticated owner."""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name="window_days",
                location=OpenApiParameter.QUERY,
                required=False,
                type=int,
                description="Reporting window in days (1–365, default 30).",
            )
        ],
        responses={200: DashboardSummarySerializer},
    )
    def get(self, request):
        raw_days = request.query_params.get("window_days", "30")
        try:
            window_days = max(1, min(365, int(raw_days)))
        except ValueError:
            return Response(
                {"detail": "window_days must be an integer between 1 and 365."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        summary = get_dashboard_summary(request.user, window_days=window_days)
        summary_data = {
            k: v
            for k, v in summary.items()
            if k not in {"recent_deliveries", "recent_events"}
        }
        return Response(DashboardSummarySerializer(summary_data).data)
