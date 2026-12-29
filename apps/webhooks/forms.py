"""Django forms for the Webhook Delivery Engine dashboard UI."""

from __future__ import annotations

import json

from django import forms
from django.conf import settings

from .exceptions import BlockedDestinationError, ValidationError
from .services import (
    normalize_and_validate_event_type,
    validate_endpoint_url,
    validate_event_types_list,
    validate_timeout_seconds,
)


class EndpointForm(forms.Form):
    name = forms.CharField(
        max_length=120,
        widget=forms.TextInput(attrs={"class": "input", "placeholder": "Orders Service Receiver"}),
    )
    url = forms.URLField(
        max_length=500,
        assume_scheme="https",
        widget=forms.URLInput(
            attrs={"class": "input mono", "placeholder": "https://api.example.com/webhooks/orders"}
        ),
        help_text="Only HTTP and HTTPS URLs without embedded credentials. Private/loopback IPs are blocked by default.",
    )
    description = forms.CharField(
        required=False,
        widget=forms.Textarea(
            attrs={"class": "input", "rows": 2, "placeholder": "Optional notes about this receiver"}
        ),
    )
    event_types_text = forms.CharField(
        label="Subscribed event types",
        widget=forms.TextInput(
            attrs={
                "class": "input mono",
                "placeholder": "order.created, order.paid, user.registered",
            }
        ),
        help_text="Comma- or whitespace-separated lowercase event names (e.g. order.created, user.registered).",
    )
    timeout_seconds = forms.IntegerField(
        initial=10,
        min_value=1,
        max_value=30,
        widget=forms.NumberInput(attrs={"class": "input", "min": 1, "max": 30}),
        help_text="Maximum wait per attempt (1–30 seconds).",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        max_timeout = settings.DELIVERY_MAX_TIMEOUT_SECONDS
        self.fields["timeout_seconds"].max_value = max_timeout
        self.fields["timeout_seconds"].widget.attrs["max"] = max_timeout
        self.fields["timeout_seconds"].help_text = f"Maximum wait per attempt (1–{max_timeout} seconds)."

    def clean_url(self) -> str:
        raw = self.cleaned_data["url"]
        try:
            return validate_endpoint_url(raw)
        except BlockedDestinationError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean_event_types_text(self) -> list[str]:
        raw = self.cleaned_data["event_types_text"]
        parts = [p.strip() for p in raw.replace("\n", ",").replace(" ", ",").split(",") if p.strip()]
        try:
            return validate_event_types_list(parts)
        except ValidationError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean_timeout_seconds(self) -> int:
        raw = self.cleaned_data["timeout_seconds"]
        try:
            return validate_timeout_seconds(raw)
        except ValidationError as exc:
            raise forms.ValidationError(str(exc)) from exc


class PublishEventForm(forms.Form):
    event_type = forms.CharField(
        max_length=100,
        widget=forms.TextInput(
            attrs={"class": "input mono", "placeholder": "order.created", "id": "id_event_type"}
        ),
        help_text="Lowercase dot-separated name, e.g. order.created or user.registered.",
    )
    payload_json = forms.CharField(
        label="JSON payload",
        widget=forms.Textarea(
            attrs={
                "class": "input mono code-editor",
                "rows": 12,
                "id": "id_payload_json",
                "spellcheck": "false",
            }
        ),
        help_text="Must be a valid JSON object ({ ... }). Wrapped automatically in the stable event envelope.",
    )
    idempotency_key = forms.CharField(
        required=False,
        max_length=255,
        widget=forms.TextInput(
            attrs={"class": "input mono", "placeholder": "Optional unique key (e.g. req-2026-0001)"}
        ),
        help_text="Optional owner-scoped key to avoid duplicate events if you retry submission.",
    )

    def clean_event_type(self) -> str:
        try:
            return normalize_and_validate_event_type(self.cleaned_data["event_type"])
        except ValidationError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean_payload_json(self) -> dict:
        raw = self.cleaned_data["payload_json"]
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise forms.ValidationError(f"Invalid JSON syntax: {exc.msg} (line {exc.lineno}).") from exc
        if not isinstance(parsed, dict):
            raise forms.ValidationError("Payload must be a JSON object ({ ... }), not a list or primitive.")
        encoded = json.dumps(parsed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > settings.MAX_EVENT_PAYLOAD_BYTES:
            raise forms.ValidationError(
                f"Payload is {len(encoded)} bytes, exceeding the {settings.MAX_EVENT_PAYLOAD_BYTES}-byte limit."
            )
        return parsed
