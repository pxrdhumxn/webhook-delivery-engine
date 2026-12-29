"""DRF serializers for Webhook Delivery Engine API v1."""

from __future__ import annotations

from rest_framework import serializers

from apps.webhooks.models import Delivery, DeliveryAttempt, Endpoint, Event


class EndpointSerializer(serializers.ModelSerializer):
    """Ordinary endpoint representation — NEVER includes the signing secret."""

    class Meta:
        model = Endpoint
        fields = [
            "id",
            "name",
            "url",
            "description",
            "event_types",
            "timeout_seconds",
            "status",
            "secret_version",
            "secret_rotated_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class EndpointCreateResponseSerializer(EndpointSerializer):
    signing_secret = serializers.CharField(
        read_only=True,
        help_text="Returned once on creation. Store securely; it cannot be retrieved again.",
    )

    class Meta(EndpointSerializer.Meta):
        fields = [*EndpointSerializer.Meta.fields, "signing_secret"]


class EndpointWriteSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=120)
    url = serializers.URLField(max_length=500)
    description = serializers.CharField(required=False, allow_blank=True, default="")
    event_types = serializers.ListField(
        child=serializers.CharField(max_length=100),
        allow_empty=False,
        max_length=50,
    )
    timeout_seconds = serializers.IntegerField(required=False, min_value=1, max_value=30)


class EndpointSecretRotateResponseSerializer(serializers.Serializer):
    id = serializers.UUIDField(read_only=True)
    secret_version = serializers.IntegerField(read_only=True)
    secret_rotated_at = serializers.DateTimeField(read_only=True)
    signing_secret = serializers.CharField(read_only=True)
    warning = serializers.CharField(read_only=True)


class DeliveryAttemptSerializer(serializers.ModelSerializer):
    class Meta:
        model = DeliveryAttempt
        fields = [
            "id",
            "delivery",
            "attempt_number",
            "request_timestamp",
            "started_at",
            "finished_at",
            "status_code",
            "duration_ms",
            "error_category",
            "error_message",
            "response_preview",
            "response_truncated",
            "next_retry_at",
        ]
        read_only_fields = fields


class DeliverySummarySerializer(serializers.ModelSerializer):
    endpoint_name = serializers.CharField(source="endpoint.name", read_only=True)
    event_type = serializers.CharField(source="event.event_type", read_only=True)

    class Meta:
        model = Delivery
        fields = [
            "id",
            "event",
            "event_type",
            "endpoint",
            "endpoint_name",
            "destination_url",
            "status",
            "attempt_count",
            "max_attempts",
            "next_attempt_at",
            "last_status_code",
            "last_error_category",
            "last_error_message",
            "is_replay",
            "replay_of",
            "created_at",
            "updated_at",
            "completed_at",
        ]
        read_only_fields = fields


class DeliveryDetailSerializer(DeliverySummarySerializer):
    attempts = DeliveryAttemptSerializer(many=True, read_only=True)
    replay_ids = serializers.SerializerMethodField()

    class Meta(DeliverySummarySerializer.Meta):
        fields = [*DeliverySummarySerializer.Meta.fields, "attempts", "replay_ids"]

    def get_replay_ids(self, obj: Delivery) -> list[str]:
        return [str(pk) for pk in obj.replays.order_by("created_at").values_list("id", flat=True)]


class EventListSerializer(serializers.ModelSerializer):
    delivery_count = serializers.IntegerField(read_only=True)

    class Meta:
        model = Event
        fields = [
            "id",
            "event_type",
            "idempotency_key",
            "delivery_count",
            "created_at",
        ]
        read_only_fields = fields


class EventDetailSerializer(serializers.ModelSerializer):
    deliveries = DeliverySummarySerializer(many=True, read_only=True)
    delivery_count = serializers.SerializerMethodField()

    class Meta:
        model = Event
        fields = [
            "id",
            "event_type",
            "payload",
            "idempotency_key",
            "delivery_count",
            "deliveries",
            "created_at",
        ]
        read_only_fields = fields

    def get_delivery_count(self, obj: Event) -> int:
        return obj.deliveries.filter(replay_of__isnull=True).count()


class EventPublishSerializer(serializers.Serializer):
    event_type = serializers.CharField(
        max_length=100,
        help_text="Lowercase event name, e.g. 'order.created' or 'user.registered'.",
    )
    payload = serializers.JSONField(
        help_text="JSON object payload delivered inside the event envelope's 'data' field.",
    )


class DashboardSummarySerializer(serializers.Serializer):
    window_days = serializers.IntegerField()
    window_start = serializers.DateTimeField()
    window_end = serializers.DateTimeField()
    published_events = serializers.IntegerField()
    total_deliveries_window = serializers.IntegerField()
    succeeded_deliveries = serializers.IntegerField()
    exhausted_deliveries_window = serializers.IntegerField()
    cancelled_deliveries_window = serializers.IntegerField()
    terminal_denominator = serializers.IntegerField()
    success_rate = serializers.FloatField(allow_null=True)
    pending_or_retrying = serializers.IntegerField()
    exhausted_deliveries_total = serializers.IntegerField()
    avg_latency_ms = serializers.FloatField(allow_null=True)
    active_endpoints = serializers.IntegerField()
    paused_endpoints = serializers.IntegerField()
