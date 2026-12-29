# Webhook Delivery Engine

A durable, at-least-once webhook delivery platform built with **Python 3.12**, **Django 5.2 LTS**, **Django REST Framework**, **PostgreSQL**, **Celery**, **Redis**, and a standalone **Demo Receiver** service.

Built as a personal backend engineering portfolio project to demonstrate transactional durability, idempotent event publishing, lease-based concurrent worker safety, HMAC-SHA256 webhook signing, and SSRF-safe pinned-IP outbound HTTP delivery.

> **Delivery Guarantee:** This system provides **at-least-once** delivery semantics, not exactly-once. If a worker crashes after a receiver accepts a request, or when a user triggers a manual replay, the receiver can see the same event again. Receivers **must** deduplicate using the `X-Webhook-Event-Id` header.

---

## Architecture Overview

| Service | Purpose | Host Port |
| :--- | :--- | :--- |
| `web` | Django dashboard UI, DRF REST API (`/api/v1/`), OpenAPI docs (`/api/docs/`) | `127.0.0.1:8010` |
| `worker` | Celery worker executing outbound HTTP POST deliveries | None (internal) |
| `beat` | Celery Beat running DB-backed dispatcher (every 5s) and lease recovery (every 15s) | None (internal) |
| `db` | PostgreSQL 16 (source of truth for events, deliveries, leases, attempts) | None (internal) |
| `redis` | Redis 7 (Celery broker + shared rate-limit cache) | None (internal) |
| `demo-receiver` | Isolated stdlib HTTP receiver with SQLite receipts & HMAC verification | `127.0.0.1:8011` |

Docker Compose uses its own project name (`webhook-delivery-engine`), network, and named volumes (`postgres_data`, `redis_data`, `demo_receiver_data`). No fixed container names are used, and all exposed development ports bind strictly to `127.0.0.1`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/LEARNING_GUIDE.md](docs/LEARNING_GUIDE.md) for deep dives.

---

## Quick Start (Windows PowerShell)

### 1. Create `.env` with freshly generated local keys

```powershell
Copy-Item .env.example .env

# Generate real local keys and fill them in:
python -c "import secrets; from cryptography.fernet import Fernet; print('DJANGO_SECRET_KEY=' + secrets.token_urlsafe(50)); print('WEBHOOK_SECRET_ENCRYPTION_KEY=' + Fernet.generate_key().decode()); print('POSTGRES_PASSWORD=' + secrets.token_urlsafe(24)); print('DEMO_RECEIVER_SHARED_SECRET=whsec_' + secrets.token_hex(32))"
```

Update `.env` with the generated values. (Never commit `.env`.)

### 2. Start the stack

```powershell
docker compose up -d --build
```

The `web` container waits for PostgreSQL, runs migrations, and collects static files automatically.

Check container health:

```powershell
docker compose ps
```

### 3. Run idempotent local demo setup

Creates the local demo login and three sample receiver endpoints (with **zero** fabricated event or delivery history):

```powershell
docker compose exec web python manage.py setup_demo
```

**Local Demo Login (development only):**
- URL: `http://localhost:8010`
- Username: `admin`
- Password: `admin`

> Global `AUTH_PASSWORD_VALIDATORS` remain strict (10+ characters, similarity/common/numeric checks). The weak `admin`/`admin` credential is created strictly by `setup_demo` using Django's password hasher, and re-running `setup_demo` will **not** overwrite an existing account password unless you pass `--reset-demo-password`.

### 4. Publish real demo events

```powershell
docker compose exec web python manage.py publish_demo_events
```

### 5. Inspect & control the demo receiver (local CLI only)

No unauthenticated HTTP control endpoints exist on the receiver. Use `control.py` inside the container:

```powershell
# Current mode and receipt counts
docker compose exec demo-receiver python control.py status

# Inspect received webhooks (signature status, deduplication flag, HTTP status)
docker compose exec demo-receiver python control.py receipts --limit 20

# Switch to failing mode (503 with Retry-After: 2s)
docker compose exec demo-receiver python control.py mode fail --status 503 --retry-after 2

# Fail the first 2 attempts per delivery, then return 200 OK
docker compose exec demo-receiver python control.py mode fail-first-n --count 2 --status 503 --retry-after 2

# Delay responses by 12 seconds (triggers client timeout on 5s endpoints)
docker compose exec demo-receiver python control.py mode delay --seconds 12

# Return to healthy 200 OK mode
docker compose exec demo-receiver python control.py mode healthy

# Update signing secret for a specific path (after rotating a secret in the UI/API)
docker compose exec demo-receiver python control.py set-secret orders whsec_YOUR_NEW_SECRET
```

---

## Running Tests & Lint

Tests run against real PostgreSQL inside the container network:

```powershell
docker compose exec web pytest
docker compose exec web ruff check apps config tests demo_receiver
```

---

## Key URLs

- Dashboard UI: `http://localhost:8010/`
- API v1 root: `http://localhost:8010/api/v1/`
- Interactive Swagger UI: `http://localhost:8010/api/docs/`
- ReDoc UI: `http://localhost:8010/api/redoc/`
- OpenAPI Schema (YAML/JSON): `http://localhost:8010/api/schema/`
- Django Admin: `http://localhost:8010/admin/`
- App Health Check: `http://localhost:8010/health/`
- Demo Receiver Health: `http://localhost:8011/health`

---

## Retry Policy Defaults

| Setting | Default | Behavior |
| :--- | :--- | :--- |
| `MAX_DELIVERY_ATTEMPTS` | `5` | Delivery moves to `exhausted` after 5 failed attempts |
| `RETRY_BASE_DELAY_SECONDS` | `5` | Exponential base: `min(base * 2^(attempt - 1), max)` |
| `RETRY_MAX_DELAY_SECONDS` | `300` | Backoff capped at 5 minutes; equal jitter `[cap/2, cap]` |
| `RETRY_AFTER_MAX_SECONDS` | `300` | Valid `Retry-After` on 429/503 clamped to `[1s, 300s]` |
| `DELIVERY_MAX_TIMEOUT_SECONDS` | `30` | Upper bound for per-endpoint request timeout |
| `RESPONSE_READ_MAX_BYTES` | `4096` | Bounded streaming read; preview truncated to 2048 chars |
| `WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS` | `300` | Receiver signature freshness window |
| `REPLAY_RATE_LIMIT` | `20/m` | Shared per-user replay rate limit (UI & API) |

- **Success:** HTTP `2xx`
- **Retryable:** network errors, timeouts, worker lease loss, HTTP `408`, `429`, and `5xx`
- **Terminal (`exhausted`):** other HTTP responses (including `3xx` redirects), TLS verification errors, and SSRF-blocked destinations

---

## Security Notes & Known Limitations

1. **HTTPS for API Token Auth:** Serve `/api/v1/` strictly over HTTPS in production so `Authorization: Token <token>` headers are never sent in plaintext. Plain HTTP is for local loopback development only.
2. **Encryption Key Management:** Endpoint signing secrets are encrypted at rest with `cryptography.fernet.MultiFernet` using `WEBHOOK_SECRET_ENCRYPTION_KEY` from the environment. Comma-separated keys allow manual rotation (first key encrypts new values). For production, store keys in a managed KMS / secrets manager rather than `.env`.
3. **DRF Token Storage:** The built-in `rest_framework.authtoken.Token` model stores keys in plaintext in PostgreSQL (masked in UI/admin, never logged). A production upgrade would store only SHA-256 token hashes with prefix lookup.
4. **Idempotency Key Retention:** Keys remain scoped to `(owner, idempotency_key)` for the lifetime of the `Event` row. A production upgrade would add a configurable TTL pruning job.
5. **No Custom Outbound Headers in v1:** Intentionally excluded to avoid header-smuggling / `Host` spoofing pitfalls.
6. **Destination Snapshot Behavior:** Editing an endpoint's URL applies to future deliveries; existing pending/retrying/replayed deliveries keep the destination URL snapshotted at creation time.
7. **Secret Rotation Behavior:** Rotating an endpoint's signing secret takes effect immediately—pending and retrying deliveries will be signed with the new active secret on their next attempt.
8. **Single-Key Signing Window:** During rotation, dual-secret signing (`v1` old + new) is not yet implemented; receivers should update promptly or support temporary dual verification.

---

## Shutting Down

Stop containers while keeping database/Redis/receipt volumes:

```powershell
docker compose down
```

Stop containers and delete all local project data volumes:

```powershell
docker compose down -v
```
