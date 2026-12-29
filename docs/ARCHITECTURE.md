# Architecture & Delivery Lifecycle

Webhook Delivery Engine treats **PostgreSQL as the single source of truth** and **Redis/Celery as a best-effort work accelerator**. Losing a Redis message never loses a delivery because Celery Beat continuously polls PostgreSQL for undispatched or expired work.

## End-to-End Event Flow

```mermaid
flowchart TD
    A["Client / Dashboard: Publish Event"] --> B["Validate type, JSON object, size"]
    B --> C["TX: Insert Event + matching Deliveries<br/>(UniqueConstraint on owner + Idempotency-Key)"]
    C --> D["Snapshot destination_url & exact envelope_body"]
    D --> E["on_commit: Try Celery .delay()"]
    E -->|Broker OK| F["Celery Worker executes task"]
    E -->|Broker Down| G["Row stays pending with last_dispatched_at = NULL"]
    H["Celery Beat: dispatch_pending_deliveries (5s)"] --> G
    H --> F
    F --> I["Short TX: select_for_update(skip_locked)<br/>Claim lease_token + lease_expires_at + create DeliveryAttempt"]
    I --> J["Outside TX: Decrypt secret, HMAC-SHA256 sign,<br/>SSRF-safe pinned-IP HTTP POST (no redirects, bounded read)"]
    J --> K["Short TX: Fencing check<br/>(delivery.lease_token == claim.lease_token)"]
    K -->|2xx| L["status = succeeded"]
    K -->|Retryable & attempts < max| M["status = retrying, next_attempt_at set"]
    K -->|Terminal or attempts == max| N["status = exhausted"]
    K -->|Lease mismatch| O["Reject stale worker write"]
    M --> H
    P["Celery Beat: recover_stale_leases (15s)"] --> Q["Expired in_progress -> retrying / exhausted<br/>Attempt marked worker_lost"]
    Q --> H
```

## Key Design Decisions

### 1. Atomic Event & Delivery Creation
Inside a single `transaction.atomic()` block:
1. Insert the immutable `Event` with its pre-generated UUID and canonical JSON `envelope_body`.
2. Query matching endpoints owned by the user (`status IN ('active', 'paused')`).
3. Create one `Delivery` per matching endpoint with a snapshotted `destination_url`.
4. Enforce uniqueness with partial `UniqueConstraint`s:
   - `uniq_event_owner_idempotency_key`: prevents duplicate events under concurrent retries.
   - `uniq_initial_delivery_per_event_endpoint`: prevents duplicate initial deliveries per event/endpoint.

### 2. Why No DB Transaction Is Held During HTTP Requests
Network calls can stall for up to 30 seconds. Holding a PostgreSQL row lock across an HTTP request would exhaust the connection pool and block concurrent queries. Instead, execution uses three short phases:
1. **Claim (short TX):** `select_for_update(skip_locked=True)` creates `DeliveryAttempt`, increments `attempt_count`, sets `status='in_progress'`, writes a fresh `lease_token` UUID and `lease_expires_at`, and commits immediately.
2. **Send (no TX):** Decrypt secret, compute fresh timestamp + HMAC-SHA256 signature, and perform the pinned-IP HTTP POST.
3. **Finalize (short TX):** Re-lock the row and verify `delivery.lease_token == claim.lease_token`. If Beat reclaimed the lease while the worker was stalled, the stale update is rejected cleanly.

### 3. SSRF Protection Without DNS Rebinding (TOCTOU)
Naive SSRF checks validate DNS once and then let an HTTP library resolve DNS a second time—vulnerable to DNS rebinding. In `apps/webhooks/network.py` and `apps/webhooks/http_client.py`:
1. Parse and validate scheme (`http`/`https`), reject embedded credentials (`user:pass@host`).
2. Resolve DNS **once** via `socket.getaddrinfo`.
3. Validate **every** returned IP (unwrap IPv4-mapped IPv6, block loopback, private, link-local, reserved, multicast, unspecified, CGNAT `100.64.0.0/10`, and cloud metadata `169.254.169.254` / `fd00:ec2::254`).
4. Only explicit `(host, port)` entries in `ALLOWED_LOCAL_DESTINATIONS` bypass IP range checks for local demo use.
5. Open the TCP socket directly to `(pinned_ip, port)`.
6. For HTTPS, wrap with `ssl.create_default_context()` using `server_hostname=original_hostname` so **TLS certificate verification and SNI** remain intact.
7. Send explicit `Host: original_hostname` header and disable redirects completely.

### 4. Exact Wire Bytes & HMAC-SHA256 Signing
The event envelope (`{"id":...,"type":...,"created_at":...,"data":...}`) is serialized once on publish and saved in `Event.envelope_body`. Every retry signs:

```text
signed_payload = f"{unix_timestamp}.".encode("ascii") + event.envelope_bytes
signature = HMAC-SHA256(endpoint_secret, signed_payload).hexdigest()
```

Event ID and Delivery ID stay identical across automatic retries, while timestamp and signature are refreshed on each attempt. Manual replays create a new `Delivery` ID linked via `replay_of` while keeping the same `Event` ID and preserving original attempt history.

### 5. Why Duplicates Can Still Happen
If a worker delivers an HTTP POST, the receiver processes it and returns `200 OK`, and the worker crashes (or loses DB connectivity) right before committing `status='succeeded'`, Beat's lease recovery will reschedule the delivery. That is the fundamental trade-off behind **at-least-once** delivery and why receivers must deduplicate by `X-Webhook-Event-Id`.
