"""Standalone local demo webhook receiver.

Features:
- Verifies HMAC-SHA256 signatures (`X-Webhook-Signature: t=<ts>,v1=<hex>`) using
  constant-time comparison and timestamp tolerance.
- Deduplicates events using `X-Webhook-Event-Id` in durable SQLite storage.
- Supports configurable modes controlled strictly via local CLI (`control.py`):
    healthy | fail | delay | fail_first_n
- Exposes NO unauthenticated control HTTP endpoints.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("DEMO_RECEIVER_DB", "/data/receiver.sqlite3")
PORT = int(os.environ.get("DEMO_RECEIVER_PORT", "8011"))
DEFAULT_SHARED_SECRET = os.environ.get("DEMO_RECEIVER_SHARED_SECRET", "").strip()
REQUIRE_SIGNATURE = os.environ.get("DEMO_RECEIVER_REQUIRE_SIGNATURE", "true").lower() in {
    "1",
    "true",
    "yes",
    "on",
}
TIMESTAMP_TOLERANCE_SECONDS = int(os.environ.get("WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS", "300"))

_DB_LOCK = threading.Lock()


def connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    with _DB_LOCK, connect_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                mode TEXT NOT NULL DEFAULT 'healthy',
                fail_status INTEGER NOT NULL DEFAULT 503,
                retry_after INTEGER,
                delay_seconds REAL NOT NULL DEFAULT 0,
                fail_first_n INTEGER NOT NULL DEFAULT 2,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS secrets (
                path_key TEXT PRIMARY KEY,
                secret TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS delivery_attempts_seen (
                delivery_id TEXT PRIMARY KEY,
                count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS seen_events (
                event_id TEXT PRIMARY KEY,
                first_received_at TEXT NOT NULL,
                first_delivery_id TEXT
            );

            CREATE TABLE IF NOT EXISTS receipts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                received_at TEXT NOT NULL,
                path TEXT NOT NULL,
                event_id TEXT,
                delivery_id TEXT,
                attempt_number TEXT,
                signature_valid INTEGER NOT NULL,
                signature_reason TEXT NOT NULL,
                is_duplicate INTEGER NOT NULL,
                response_status INTEGER NOT NULL,
                mode_applied TEXT NOT NULL,
                body_preview TEXT NOT NULL
            );
            """
        )
        now = datetime.now(UTC).isoformat()
        conn.execute(
            """
            INSERT OR IGNORE INTO config (id, mode, fail_status, retry_after, delay_seconds, fail_first_n, updated_at)
            VALUES (1, 'healthy', 503, NULL, 0, 2, ?)
            """,
            (now,),
        )
        conn.commit()


def verify_webhook_signature(
    *,
    secret: str,
    raw_body: bytes,
    signature_header: str,
    timestamp_header: str,
    tolerance_seconds: int = TIMESTAMP_TOLERANCE_SECONDS,
) -> tuple[bool, str]:
    """Reference receiver verification using HMAC-SHA256 + hmac.compare_digest."""
    if not secret:
        return False, "no_secret_configured"
    if not signature_header:
        return False, "missing_signature_header"

    ts: int | None = None
    candidate_sigs: list[str] = []
    for part in signature_header.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "t":
            try:
                ts = int(v)
            except ValueError:
                return False, "invalid_timestamp"
        elif k == "v1" and v:
            candidate_sigs.append(v)

    if ts is None or not candidate_sigs:
        return False, "malformed_signature_header"

    if timestamp_header:
        try:
            if int(timestamp_header) != ts:
                return False, "timestamp_header_mismatch"
        except ValueError:
            return False, "invalid_timestamp_header"

    now = int(time.time())
    if abs(now - ts) > tolerance_seconds:
        return False, "timestamp_outside_tolerance"

    signed_payload = str(ts).encode("ascii") + b"." + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, sig) for sig in candidate_sigs):
        return False, "signature_mismatch"
    return True, "ok"


def _resolve_secret(conn: sqlite3.Connection, path: str) -> str:
    row = conn.execute("SELECT secret FROM secrets WHERE path_key = ?", (path,)).fetchone()
    if row:
        return row["secret"]
    # Also allow short suffix key, e.g. "orders" for "/webhooks/orders"
    short = path.strip("/").split("/")[-1] if path.strip("/") else ""
    if short:
        row = conn.execute("SELECT secret FROM secrets WHERE path_key = ?", (short,)).fetchone()
        if row:
            return row["secret"]
    return DEFAULT_SHARED_SECRET


class ReceiverHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
        print(f"{ts} [demo-receiver] {fmt % args}", flush=True)

    def _send_json(self, status: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] == "/health":
            self._send_json(200, {"status": "ok", "service": "demo-receiver"})
            return
        self._send_json(404, {"error": "Not found. Use `control.py` CLI to inspect receipts or change mode."})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if not path.startswith("/webhooks"):
            self._send_json(404, {"error": "Only /webhooks/* accepts webhook deliveries."})
            return

        content_length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(min(content_length, 1024 * 1024)) if content_length > 0 else b""

        event_id = self.headers.get("X-Webhook-Event-Id", "").strip()
        delivery_id = self.headers.get("X-Webhook-Delivery-Id", "").strip()
        attempt_number = self.headers.get("X-Webhook-Attempt", "").strip()
        timestamp_header = self.headers.get("X-Webhook-Timestamp", "").strip()
        signature_header = self.headers.get("X-Webhook-Signature", "").strip()

        now_iso = datetime.now(UTC).isoformat()
        body_preview = raw_body.decode("utf-8", errors="replace")[:500]

        with _DB_LOCK, connect_db() as conn:
            cfg = conn.execute("SELECT * FROM config WHERE id = 1").fetchone()
            secret = _resolve_secret(conn, path)
            sig_valid, sig_reason = verify_webhook_signature(
                secret=secret,
                raw_body=raw_body,
                signature_header=signature_header,
                timestamp_header=timestamp_header,
            )

            mode = cfg["mode"]
            fail_status = int(cfg["fail_status"])
            retry_after = cfg["retry_after"]
            delay_seconds = float(cfg["delay_seconds"])
            fail_first_n = int(cfg["fail_first_n"])

            is_duplicate = False
            response_status = 200
            extra_headers: dict[str, str] = {}
            mode_applied = mode

            if REQUIRE_SIGNATURE and not sig_valid:
                response_status = 401
                mode_applied = "signature_rejected"
            else:
                if mode == "fail":
                    response_status = fail_status
                    if retry_after is not None:
                        extra_headers["Retry-After"] = str(int(retry_after))
                elif mode == "fail_first_n":
                    key = delivery_id or event_id or "global"
                    row = conn.execute(
                        "SELECT count FROM delivery_attempts_seen WHERE delivery_id = ?", (key,)
                    ).fetchone()
                    seen_count = (row["count"] if row else 0) + 1
                    conn.execute(
                        """
                        INSERT INTO delivery_attempts_seen (delivery_id, count) VALUES (?, ?)
                        ON CONFLICT(delivery_id) DO UPDATE SET count = excluded.count
                        """,
                        (key, seen_count),
                    )
                    if seen_count <= fail_first_n:
                        response_status = fail_status
                        mode_applied = f"fail_first_n ({seen_count}/{fail_first_n})"
                        if retry_after is not None:
                            extra_headers["Retry-After"] = str(int(retry_after))
                    else:
                        response_status = 200
                        mode_applied = f"fail_first_n_recovered (attempt {seen_count})"
                elif mode == "delay":
                    mode_applied = f"delay ({delay_seconds}s)"
                    response_status = 200

                # Record durable deduplication ONLY for accepted (2xx) deliveries.
                if 200 <= response_status <= 299 and event_id:
                    existing = conn.execute(
                        "SELECT event_id FROM seen_events WHERE event_id = ?", (event_id,)
                    ).fetchone()
                    if existing:
                        is_duplicate = True
                    else:
                        conn.execute(
                            "INSERT INTO seen_events (event_id, first_received_at, first_delivery_id) VALUES (?, ?, ?)",
                            (event_id, now_iso, delivery_id),
                        )

            conn.execute(
                """
                INSERT INTO receipts (
                    received_at, path, event_id, delivery_id, attempt_number,
                    signature_valid, signature_reason, is_duplicate,
                    response_status, mode_applied, body_preview
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso,
                    path,
                    event_id,
                    delivery_id,
                    attempt_number,
                    1 if sig_valid else 0,
                    sig_reason,
                    1 if is_duplicate else 0,
                    response_status,
                    mode_applied,
                    body_preview,
                ),
            )
            conn.commit()

        if mode == "delay" and response_status == 200 and delay_seconds > 0:
            time.sleep(delay_seconds)

        payload = {
            "received": 200 <= response_status <= 299,
            "path": path,
            "event_id": event_id,
            "delivery_id": delivery_id,
            "signature_valid": sig_valid,
            "signature_reason": sig_reason,
            "duplicate": is_duplicate,
            "mode": mode_applied,
        }
        self._send_json(response_status, payload, extra_headers=extra_headers)


def main() -> None:
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), ReceiverHandler)
    print(f"Demo receiver listening on 0.0.0.0:{PORT} (db={DB_PATH}, require_sig={REQUIRE_SIGNATURE})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
