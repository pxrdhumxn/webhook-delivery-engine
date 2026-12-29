# Learning Guide: Backend Concepts in This Project

This map links each major file in **Webhook Delivery Engine** to the Django and distributed-systems concepts it demonstrates.

| File | Concepts Demonstrated |
| :--- | :--- |
| [apps/webhooks/models.py](../apps/webhooks/models.py) | UUID primary keys, `TextChoices` state enums, partial `UniqueConstraint`s, `CheckConstraint`s, composite DB indexes, soft-delete pattern (`deleted_at`), denormalized summary fields, replay lineage self-FK |
| [apps/webhooks/services.py](../apps/webhooks/services.py) | Service layer separating domain logic from views/tasks, `transaction.atomic()`, `transaction.on_commit()`, `select_for_update(skip_locked=True)`, expiring lease + fencing token pattern, `IntegrityError` race recovery for idempotency |
| [apps/webhooks/tasks.py](../apps/webhooks/tasks.py) | Thin Celery task wrappers, DB-backed Beat dispatcher (`dispatch_pending_deliveries`), abandoned-work lease recovery (`recover_stale_leases`), `acks_late` and `prefetch_multiplier=1` |
| [apps/webhooks/network.py](../apps/webhooks/network.py) | SSRF defense, `urllib.parse.urlsplit`, `ipaddress` range filtering, IPv4-mapped IPv6 unwrapping (`::ffff:127.0.0.1`), single DNS resolution pinning |
| [apps/webhooks/http_client.py](../apps/webhooks/http_client.py) | Low-level `socket` + `ssl` + `http.client` composition to pin TCP destination IP while keeping `Host`, TLS SAN check, and SNI intact; bounded streaming reads; error taxonomy |
| [apps/webhooks/signing.py](../apps/webhooks/signing.py) | Standard-library `hmac.new` + `hashlib.sha256`, constant-time comparison (`hmac.compare_digest`), replay-attack prevention via timestamp tolerance |
| [apps/webhooks/crypto.py](../apps/webhooks/crypto.py) | Envelope/symmetric encryption at rest using `cryptography.fernet.MultiFernet` with key-rotation support |
| [apps/webhooks/retries.py](../apps/webhooks/retries.py) | Retryable vs terminal error classification, capped exponential backoff with jitter, HTTP `Retry-After` parsing (seconds & HTTP-date) and clamping |
| [config/logging.py](../config/logging.py) | Custom `logging.Filter` to redact credentials, tokens, cookies, and webhook signatures |
| [apps/api/views.py](../apps/api/views.py) | DRF `ModelViewSet`, custom `@action` endpoints, queryset owner scoping, `django-filter`, scoped `UserRateThrottle`, OpenAPI annotations via `drf-spectacular` |
| [demo_receiver/receiver.py](../demo_receiver/receiver.py) | Independent HTTP receiver with `ThreadingHTTPServer`, SQLite WAL mode, durable deduplication table (`seen_events`), reference HMAC verification |
| [tests/test_events_and_idempotency.py](../tests/test_events_and_idempotency.py) | Real PostgreSQL multithreaded concurrency testing (`ThreadPoolExecutor` + `django_db(transaction=True)`) |
| [tests/test_delivery_engine.py](../tests/test_delivery_engine.py) | Testing broker outages, lease expiry, stale worker fencing, pause/resume deferral, and soft-delete cancellation |

## Suggested Reading Order

1. Start with `apps/webhooks/models.py` to see the data model and database invariants.
2. Read `apps/webhooks/services.py` top to bottom — it tells the entire story of the engine.
3. Read `apps/webhooks/network.py` + `http_client.py` + `signing.py` to understand outbound security.
4. Read `apps/webhooks/tasks.py` and `config/settings.py` (`CELERY_BEAT_SCHEDULE`) to see how PostgreSQL and Celery Beat cooperate.
5. Inspect `apps/api/views.py` and `apps/webhooks/views.py` to see how thin both the API and HTML layers stay when business logic lives in services.
6. Run `pytest` and read `tests/test_delivery_engine.py` and `tests/test_events_and_idempotency.py` to see how concurrency and failures are verified.
