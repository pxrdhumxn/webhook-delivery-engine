"""Django settings for Webhook Delivery Engine."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_list(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _parse_allowed_local_destinations(raw: str) -> tuple[tuple[str, int], ...]:
    items: list[tuple[str, int]] = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        if ":" not in entry:
            raise ValueError(
                f"ALLOWED_LOCAL_DESTINATIONS entry '{entry}' must use host:port format."
            )
        host, port_str = entry.rsplit(":", 1)
        host = host.strip().lower().strip("[]")
        port = int(port_str.strip())
        if not host or not (1 <= port <= 65535):
            raise ValueError(f"Invalid ALLOWED_LOCAL_DESTINATIONS entry: '{entry}'")
        items.append((host, port))
    return tuple(items)


SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "insecure-local-dev-only-change-me")
DEBUG = _env_bool("DJANGO_DEBUG", False)
ALLOWED_HOSTS = _env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1,web")
CSRF_TRUSTED_ORIGINS = _env_list(
    "DJANGO_CSRF_TRUSTED_ORIGINS", "http://localhost:8010,http://127.0.0.1:8010"
)

# Encryption key(s) for signing secrets at rest (Fernet URL-safe base64 keys).
# Comma-separated list enables rotation: first key encrypts, all keys decrypt.
WEBHOOK_SECRET_ENCRYPTION_KEY = os.environ.get("WEBHOOK_SECRET_ENCRYPTION_KEY", "")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third-party apps
    "rest_framework",
    "rest_framework.authtoken",
    "django_filters",
    "drf_spectacular",
    # Local apps
    "apps.accounts",
    "apps.webhooks",
    "apps.api",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

# PostgreSQL database configuration
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("POSTGRES_DB", "webhook_engine"),
        "USER": os.environ.get("POSTGRES_USER", "webhook_user"),
        "PASSWORD": os.environ.get("POSTGRES_PASSWORD", ""),
        "HOST": os.environ.get("POSTGRES_HOST", "localhost"),
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
    }
}

# Redis-backed cache (used for rate limiting / throttling across workers)
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
    }
}

# Keep global password validators strong (demo user setup never weakens these).
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 10},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Authentication redirects
LOGIN_URL = "/accounts/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/accounts/login/"

# Cookie & browser security defaults (local HTTP dev keeps SECURE=False)
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
SESSION_COOKIE_SECURE = _env_bool("DJANGO_SECURE_COOKIES", False)
CSRF_COOKIE_SECURE = _env_bool("DJANGO_SECURE_COOKIES", False)

# Rate limit shared between dashboard replay action and DRF replay endpoint.
REPLAY_RATE_LIMIT = os.environ.get("REPLAY_RATE_LIMIT", "20/min")

# Django REST Framework
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
        "rest_framework.authentication.TokenAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_FILTER_BACKENDS": [
        "django_filters.rest_framework.DjangoFilterBackend",
        "rest_framework.filters.OrderingFilter",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 20,
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "user": os.environ.get("API_USER_RATE_LIMIT", "120/min"),
        "events_publish": os.environ.get("API_PUBLISH_RATE_LIMIT", "60/min"),
        "delivery_replay": REPLAY_RATE_LIMIT,
    },
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
}

SPECTACULAR_SETTINGS = {
    "TITLE": "Webhook Delivery Engine API",
    "DESCRIPTION": (
        "REST API for managing webhook destination endpoints, publishing JSON events "
        "with idempotency keys, inspecting durable delivery attempts, and triggering manual replays. "
        "All resources are strictly scoped to the authenticated owner. "
        "Delivery uses at-least-once semantics; receivers must deduplicate using X-Webhook-Event-Id. "
        "In production, always serve API Token authentication exclusively over HTTPS."
    ),
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
    "SECURITY": [{"tokenAuth": []}, {"sessionAuth": []}],
}

# Celery configuration
CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/0")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")
CELERY_TASK_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_RESULT_SERIALIZER = "json"
CELERY_TIMEZONE = "UTC"
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_TRACK_STARTED = False
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_TASK_PUBLISH_RETRY = False  # Don't hang HTTP requests if broker is down; Beat recovers from DB.

CELERY_BEAT_SCHEDULE = {
    "dispatch-pending-deliveries": {
        "task": "apps.webhooks.tasks.dispatch_pending_deliveries",
        "schedule": 5.0,
    },
    "recover-stale-leases": {
        "task": "apps.webhooks.tasks.recover_stale_leases",
        "schedule": 15.0,
    },
}

# Webhook Delivery Engine domain settings
MAX_EVENT_PAYLOAD_BYTES = _env_int("MAX_EVENT_PAYLOAD_BYTES", 65536)
MAX_DELIVERY_ATTEMPTS = _env_int("MAX_DELIVERY_ATTEMPTS", 5)
RETRY_BASE_DELAY_SECONDS = _env_int("RETRY_BASE_DELAY_SECONDS", 5)
RETRY_MAX_DELAY_SECONDS = _env_int("RETRY_MAX_DELAY_SECONDS", 300)
RETRY_AFTER_MAX_SECONDS = _env_int("RETRY_AFTER_MAX_SECONDS", 300)
DELIVERY_LEASE_BUFFER_SECONDS = _env_int("DELIVERY_LEASE_BUFFER_SECONDS", 30)
DELIVERY_MAX_TIMEOUT_SECONDS = _env_int("DELIVERY_MAX_TIMEOUT_SECONDS", 30)
DELIVERY_DEFAULT_TIMEOUT_SECONDS = _env_int("DELIVERY_DEFAULT_TIMEOUT_SECONDS", 10)
DISPATCH_BATCH_SIZE = _env_int("DISPATCH_BATCH_SIZE", 100)
DISPATCH_STALE_AFTER_SECONDS = _env_int("DISPATCH_STALE_AFTER_SECONDS", 20)
RESPONSE_READ_MAX_BYTES = _env_int("RESPONSE_READ_MAX_BYTES", 4096)
RESPONSE_PREVIEW_MAX_CHARS = _env_int("RESPONSE_PREVIEW_MAX_CHARS", 2048)
WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS = _env_int("WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS", 300)

ALLOWED_LOCAL_DESTINATIONS = _parse_allowed_local_destinations(
    os.environ.get("ALLOWED_LOCAL_DESTINATIONS", "demo-receiver:8011")
)

DEMO_RECEIVER_BASE_URL = os.environ.get("DEMO_RECEIVER_BASE_URL", "http://demo-receiver:8011")
DEMO_RECEIVER_SHARED_SECRET = os.environ.get("DEMO_RECEIVER_SHARED_SECRET", "")

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {
        "redact_secrets": {
            "()": "config.logging.SensitiveDataFilter",
        },
    },
    "formatters": {
        "standard": {
            "format": "%(asctime)s %(levelname)s [%(name)s] %(message)s",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "filters": ["redact_secrets"],
            "formatter": "standard",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "INFO",
    },
    "loggers": {
        "django.request": {
            "handlers": ["console"],
            "level": "WARNING",
            "propagate": False,
        },
        "apps": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": False,
        },
    },
}
