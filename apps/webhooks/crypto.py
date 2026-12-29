"""Encryption at rest for endpoint signing secrets using Fernet (AES-128-CBC + HMAC-SHA256).

Uses `cryptography.fernet.MultiFernet` when comma-separated keys are supplied,
so the first key encrypts new secrets while older keys can still decrypt existing ones
during manual key rotation.
"""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings

from .exceptions import EncryptionConfigurationError


def _get_cipher() -> MultiFernet:
    raw = getattr(settings, "WEBHOOK_SECRET_ENCRYPTION_KEY", "") or ""
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        raise EncryptionConfigurationError(
            "WEBHOOK_SECRET_ENCRYPTION_KEY is not configured. "
            "Provide a valid Fernet key in the environment."
        )
    try:
        fernets = [Fernet(k.encode("ascii")) for k in keys]
    except Exception as exc:
        raise EncryptionConfigurationError(
            "WEBHOOK_SECRET_ENCRYPTION_KEY contains an invalid Fernet key."
        ) from exc
    return MultiFernet(fernets)


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a plaintext signing secret for database storage."""
    if not plaintext:
        raise ValueError("Signing secret cannot be empty.")
    cipher = _get_cipher()
    token = cipher.encrypt(plaintext.encode("utf-8"))
    return token.decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt a stored signing secret immediately before signing an outbound attempt."""
    if not ciphertext:
        raise EncryptionConfigurationError("Stored signing secret ciphertext is empty.")
    cipher = _get_cipher()
    try:
        plaintext = cipher.decrypt(ciphertext.encode("ascii"))
    except InvalidToken as exc:
        raise EncryptionConfigurationError(
            "Unable to decrypt signing secret with the configured WEBHOOK_SECRET_ENCRYPTION_KEY."
        ) from exc
    return plaintext.decode("utf-8")
