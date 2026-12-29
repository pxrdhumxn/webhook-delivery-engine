"""Explicit, idempotent local demo setup command.

Creates:
- Local demo user `admin` / `admin` ONLY when it does not already exist
  (or when `--reset-demo-password` is explicitly passed).
- Sample destination endpoints pointing at the local demo receiver service.
Does NOT seed any fabricated events, deliveries, or attempt history.
"""

from __future__ import annotations

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from apps.webhooks.crypto import encrypt_secret
from apps.webhooks.models import Endpoint
from apps.webhooks.signing import generate_signing_secret

User = get_user_model()


class Command(BaseCommand):
    help = "Set up local demo account (admin/admin) and sample receiver endpoints without fake history."

    def add_arguments(self, parser):
        parser.add_argument(
            "--reset-demo-password",
            action="store_true",
            help="Explicitly reset the existing `admin` account password to `admin` (local demo only).",
        )

    def handle(self, *args, **options):
        username = "admin"
        password = "admin"

        user = User.objects.filter(username=username).first()
        if user is None:
            # Uses Django's password hasher directly; global AUTH_PASSWORD_VALIDATORS stay intact.
            user = User.objects.create_superuser(
                username=username,
                email="admin@example.local",
                password=password,
            )
            self.stdout.write(
                self.style.SUCCESS("Created local demo account: username='admin' password='admin'")
            )
        elif options["reset_demo_password"]:
            user.set_password(password)
            user.save(update_fields=["password"])
            self.stdout.write(
                self.style.WARNING("Reset existing `admin` password to local demo credential.")
            )
        else:
            self.stdout.write(
                "Account `admin` already exists; password was NOT overwritten "
                "(pass --reset-demo-password to reset explicitly)."
            )

        base_url = settings.DEMO_RECEIVER_BASE_URL.rstrip("/")
        shared_secret = settings.DEMO_RECEIVER_SHARED_SECRET.strip()

        sample_endpoints = [
            {
                "name": "Orders Demo Receiver",
                "url": f"{base_url}/webhooks/orders",
                "description": "Receives order lifecycle events on the local demo receiver service.",
                "event_types": ["order.created", "order.paid", "order.refunded"],
                "timeout_seconds": 5,
            },
            {
                "name": "Users Demo Receiver",
                "url": f"{base_url}/webhooks/users",
                "description": "Receives user registration and profile events on the local demo receiver.",
                "event_types": ["user.registered", "user.updated"],
                "timeout_seconds": 5,
            },
            {
                "name": "Audit Archive Receiver (Paused)",
                "url": f"{base_url}/webhooks/audit",
                "description": "Demonstrates paused endpoint deferral behavior. Resume to deliver queued events.",
                "event_types": ["order.created", "user.registered", "invoice.finalized"],
                "timeout_seconds": 5,
                "status": Endpoint.Status.PAUSED,
            },
        ]

        created_count = 0
        for spec in sample_endpoints:
            existing = Endpoint.objects.filter(
                owner=user,
                name=spec["name"],
            ).exclude(status=Endpoint.Status.DELETED).first()

            if existing:
                self.stdout.write(f"Endpoint already exists: {existing.name}")
                continue

            secret = shared_secret or generate_signing_secret()
            Endpoint.objects.create(
                owner=user,
                name=spec["name"],
                url=spec["url"],
                description=spec["description"],
                event_types=spec["event_types"],
                encrypted_signing_secret=encrypt_secret(secret),
                timeout_seconds=spec["timeout_seconds"],
                status=spec.get("status", Endpoint.Status.ACTIVE),
            )
            created_count += 1
            self.stdout.write(self.style.SUCCESS(f"Created sample endpoint: {spec['name']} -> {spec['url']}"))

        if created_count and not shared_secret:
            self.stdout.write(
                self.style.WARNING(
                    "DEMO_RECEIVER_SHARED_SECRET is empty; each endpoint received a unique secret. "
                    "Configure the demo receiver via `docker compose exec demo-receiver python control.py set-secret`."
                )
            )
        elif shared_secret:
            self.stdout.write(
                "Sample endpoints use DEMO_RECEIVER_SHARED_SECRET so demo receiver HMAC verification works immediately."
            )

        self.stdout.write(
            self.style.SUCCESS("Demo setup complete. No fabricated events or deliveries were created.")
        )
