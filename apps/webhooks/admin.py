"""Django admin configuration with signing secrets safely excluded."""

from __future__ import annotations

from django.contrib import admin

from .models import Delivery, DeliveryAttempt, Endpoint, Event


@admin.register(Endpoint)
class EndpointAdmin(admin.ModelAdmin):
    list_display = ("name", "owner", "url", "status", "timeout_seconds", "secret_version", "updated_at")
    list_filter = ("status",)
    search_fields = ("name", "url", "owner__username")
    readonly_fields = ("id", "secret_version", "secret_rotated_at", "created_at", "updated_at", "deleted_at")
    # Never expose raw or encrypted signing secret in Django admin forms.
    exclude = ("encrypted_signing_secret",)


class DeliveryInline(admin.TabularInline):
    model = Delivery
    extra = 0
    fields = ("id", "endpoint", "status", "attempt_count", "last_status_code", "is_replay", "created_at")
    readonly_fields = fields
    can_delete = False
    show_change_link = True


@admin.register(Event)
class EventAdmin(admin.ModelAdmin):
    list_display = ("id", "event_type", "owner", "idempotency_key", "created_at")
    list_filter = ("event_type",)
    search_fields = ("id", "event_type", "idempotency_key", "owner__username")
    readonly_fields = ("id", "owner", "event_type", "payload", "envelope_body", "payload_sha256", "idempotency_key", "created_at")
    inlines = [DeliveryInline]

    def has_add_permission(self, request):
        return False


class DeliveryAttemptInline(admin.TabularInline):
    model = DeliveryAttempt
    extra = 0
    fields = (
        "attempt_number",
        "status_code",
        "duration_ms",
        "error_category",
        "started_at",
        "finished_at",
        "next_retry_at",
    )
    readonly_fields = fields
    can_delete = False
    show_change_link = True


@admin.register(Delivery)
class DeliveryAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "event",
        "endpoint",
        "status",
        "attempt_count",
        "max_attempts",
        "last_status_code",
        "is_replay",
        "next_attempt_at",
    )
    list_filter = ("status", "is_replay")
    search_fields = ("id", "event__id", "event__event_type", "endpoint__name", "destination_url")
    readonly_fields = (
        "id",
        "owner",
        "event",
        "endpoint",
        "destination_url",
        "attempt_count",
        "lease_token",
        "lease_expires_at",
        "locked_by",
        "last_status_code",
        "last_error_category",
        "last_error_message",
        "is_replay",
        "replay_of",
        "created_at",
        "updated_at",
        "completed_at",
    )
    inlines = [DeliveryAttemptInline]

    def has_add_permission(self, request):
        return False


@admin.register(DeliveryAttempt)
class DeliveryAttemptAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "delivery",
        "attempt_number",
        "status_code",
        "duration_ms",
        "error_category",
        "started_at",
    )
    list_filter = ("error_category", "status_code")
    search_fields = ("id", "delivery__id", "error_message")
    readonly_fields = [f.name for f in DeliveryAttempt._meta.fields]

    def has_add_permission(self, request):
        return False
