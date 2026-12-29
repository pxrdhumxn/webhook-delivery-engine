"""Publish real demo events through the service layer and Celery workers."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from apps.webhooks.services import publish_event

User = get_user_model()

SAMPLE_EVENTS = [
    (
        "order.created",
        {
            "order_id": "ord_1001",
            "currency": "USD",
            "amount_cents": 4900,
            "customer_email": "alex@example.test",
            "items": [{"sku": "sku-pro-plan", "qty": 1}],
        },
    ),
    (
        "user.registered",
        {
            "user_id": "usr_2001",
            "email": "priya@example.test",
            "plan": "starter",
            "signup_source": "web",
        },
    ),
    (
        "order.paid",
        {
            "order_id": "ord_1001",
            "payment_id": "pay_9001",
            "amount_cents": 4900,
            "currency": "USD",
        },
    ),
]


class Command(BaseCommand):
    help = "Publish real sample events for the specified user (defaults to `admin`)."

    def add_arguments(self, parser):
        parser.add_argument("--username", default="admin", help="Owner username (default: admin).")
        parser.add_argument(
            "--event-type",
            default=None,
            help="Publish only a specific event type (e.g. order.created).",
        )

    def handle(self, *args, **options):
        username = options["username"]
        user = User.objects.filter(username=username).first()
        if user is None:
            raise CommandError(
                f"User '{username}' does not exist. Run `python manage.py setup_demo` first."
            )

        selected = SAMPLE_EVENTS
        if options["event_type"]:
            et = options["event_type"].strip().lower()
            selected = [(t, p) for t, p in SAMPLE_EVENTS if t == et]
            if not selected:
                selected = [(et, {"source": "publish_demo_events", "sample": True})]

        for event_type, payload in selected:
            res = publish_event(owner=user, event_type=event_type, payload=payload)
            self.stdout.write(
                self.style.SUCCESS(
                    f"Published event {res.event.id} ({res.event.event_type}) -> "
                    f"{len(res.deliveries)} delivery record(s)."
                )
            )
