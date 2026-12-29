#!/usr/bin/env sh
set -eu

# Wait for PostgreSQL using psycopg before running migrations or starting servers.
if [ -n "${POSTGRES_HOST:-}" ]; then
    echo "Waiting for PostgreSQL at ${POSTGRES_HOST}:${POSTGRES_PORT:-5432}..."
    python - <<'PY'
import os, sys, time
import psycopg

host = os.environ.get("POSTGRES_HOST", "db")
port = int(os.environ.get("POSTGRES_PORT", "5432"))
db = os.environ.get("POSTGRES_DB", "webhook_engine")
user = os.environ.get("POSTGRES_USER", "webhook_user")
password = os.environ.get("POSTGRES_PASSWORD", "")

deadline = time.time() + 60
last_err = None
while time.time() < deadline:
    try:
        with psycopg.connect(host=host, port=port, dbname=db, user=user, password=password, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
        print("PostgreSQL is ready.")
        sys.exit(0)
    except Exception as exc:
        last_err = exc
        time.sleep(1)

print(f"PostgreSQL did not become ready in time: {last_err}", file=sys.stderr)
sys.exit(1)
PY
fi

if [ "${RUN_MIGRATIONS:-0}" = "1" ]; then
    echo "Applying database migrations..."
    python manage.py migrate --noinput
fi

if [ "${RUN_COLLECTSTATIC:-0}" = "1" ]; then
    echo "Collecting static files..."
    python manage.py collectstatic --noinput
fi

exec "$@"
