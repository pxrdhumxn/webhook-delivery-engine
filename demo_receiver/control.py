"""Local CLI controller for the demo webhook receiver.

No HTTP control endpoints are exposed; run this inside the container:
  docker compose exec demo-receiver python control.py status
  docker compose exec demo-receiver python control.py mode healthy
  docker compose exec demo-receiver python control.py mode fail --status 503 --retry-after 2
  docker compose exec demo-receiver python control.py mode delay --seconds 10
  docker compose exec demo-receiver python control.py mode fail-first-n --count 2 --status 503 --retry-after 2
  docker compose exec demo-receiver python control.py set-secret orders whsec_...
  docker compose exec demo-receiver python control.py receipts --limit 20
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime

from receiver import connect_db, init_db


def cmd_status(_args) -> None:
    init_db()
    with connect_db() as conn:
        cfg = conn.execute("SELECT * FROM config WHERE id = 1").fetchone()
        receipts_count = conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
        unique_events = conn.execute("SELECT COUNT(*) FROM seen_events").fetchone()[0]
        secrets_count = conn.execute("SELECT COUNT(*) FROM secrets").fetchone()[0]
    print(
        json.dumps(
            {
                "mode": cfg["mode"],
                "fail_status": cfg["fail_status"],
                "retry_after": cfg["retry_after"],
                "delay_seconds": cfg["delay_seconds"],
                "fail_first_n": cfg["fail_first_n"],
                "updated_at": cfg["updated_at"],
                "receipts_count": receipts_count,
                "unique_events_accepted": unique_events,
                "custom_secrets_count": secrets_count,
            },
            indent=2,
        )
    )


def cmd_mode(args) -> None:
    init_db()
    now = datetime.now(UTC).isoformat()
    mode = args.mode_name.replace("-", "_")
    with connect_db() as conn:
        if mode == "healthy":
            conn.execute(
                "UPDATE config SET mode='healthy', delay_seconds=0, retry_after=NULL, updated_at=? WHERE id=1",
                (now,),
            )
        elif mode == "fail":
            conn.execute(
                "UPDATE config SET mode='fail', fail_status=?, retry_after=?, delay_seconds=0, updated_at=? WHERE id=1",
                (args.status, args.retry_after, now),
            )
        elif mode == "delay":
            conn.execute(
                "UPDATE config SET mode='delay', delay_seconds=?, updated_at=? WHERE id=1",
                (args.seconds, now),
            )
        elif mode == "fail_first_n":
            conn.execute(
                "UPDATE config SET mode='fail_first_n', fail_first_n=?, fail_status=?, retry_after=?, updated_at=? WHERE id=1",
                (args.count, args.status, args.retry_after, now),
            )
            conn.execute("DELETE FROM delivery_attempts_seen")
        conn.commit()
    print(f"Demo receiver mode updated to: {mode}")
    cmd_status(args)


def cmd_set_secret(args) -> None:
    init_db()
    now = datetime.now(UTC).isoformat()
    with connect_db() as conn:
        conn.execute(
            """
            INSERT INTO secrets (path_key, secret, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(path_key) DO UPDATE SET secret=excluded.secret, updated_at=excluded.updated_at
            """,
            (args.path_key, args.secret, now),
        )
        conn.commit()
    print(f"Signing secret saved for path key '{args.path_key}'. (Secret value not echoed.)")


def cmd_receipts(args) -> None:
    init_db()
    with connect_db() as conn:
        rows = conn.execute(
            """
            SELECT id, received_at, path, event_id, delivery_id, attempt_number,
                   signature_valid, signature_reason, is_duplicate, response_status, mode_applied
            FROM receipts
            ORDER BY id DESC
            LIMIT ?
            """,
            (args.limit,),
        ).fetchall()
    if not rows:
        print("No receipts recorded yet.")
        return
    print(json.dumps([dict(r) for r in rows], indent=2))


def cmd_clear(_args) -> None:
    init_db()
    with connect_db() as conn:
        conn.execute("DELETE FROM receipts")
        conn.execute("DELETE FROM seen_events")
        conn.execute("DELETE FROM delivery_attempts_seen")
        conn.commit()
    print("Cleared all demo receipts and deduplication state.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Control the local demo webhook receiver.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show current receiver configuration and counts.")
    p_status.set_defaults(func=cmd_status)

    p_mode = sub.add_parser("mode", help="Switch receiver response mode.")
    mode_sub = p_mode.add_subparsers(dest="mode_name", required=True)

    m_healthy = mode_sub.add_parser("healthy", help="Return HTTP 200 OK for valid signatures.")
    m_healthy.set_defaults(func=cmd_mode)

    m_fail = mode_sub.add_parser("fail", help="Return a failing HTTP status.")
    m_fail.add_argument("--status", type=int, default=503)
    m_fail.add_argument("--retry-after", type=int, default=None)
    m_fail.set_defaults(func=cmd_mode)

    m_delay = mode_sub.add_parser("delay", help="Delay before returning HTTP 200 OK.")
    m_delay.add_argument("--seconds", type=float, default=12.0)
    m_delay.set_defaults(func=cmd_mode)

    m_ffn = mode_sub.add_parser("fail-first-n", help="Fail the first N attempts per delivery, then succeed.")
    m_ffn.add_argument("--count", type=int, default=2)
    m_ffn.add_argument("--status", type=int, default=503)
    m_ffn.add_argument("--retry-after", type=int, default=2)
    m_ffn.set_defaults(func=cmd_mode)

    p_secret = sub.add_parser("set-secret", help="Set HMAC signing secret for a receiver path key (e.g. 'orders').")
    p_secret.add_argument("path_key")
    p_secret.add_argument("secret")
    p_secret.set_defaults(func=cmd_set_secret)

    p_receipts = sub.add_parser("receipts", help="List recent durable delivery receipts.")
    p_receipts.add_argument("--limit", type=int, default=20)
    p_receipts.set_defaults(func=cmd_receipts)

    p_clear = sub.add_parser("clear-receipts", help="Clear receipts and deduplication tables.")
    p_clear.set_defaults(func=cmd_clear)

    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
