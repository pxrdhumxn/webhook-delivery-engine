"""Logging filters that redact sensitive secrets, tokens, and signatures."""

from __future__ import annotations

import logging
import re

_REDACT_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:token|bearer)\s+)[^\s,;\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-webhook-signature\s*[:=]\s*)[^\r\n,;\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"\bwhsec_[A-Za-z0-9_-]{8,}\b"), "whsec_[REDACTED]"),
    (re.compile(r"(?i)(signing_secret['\"]?\s*[:=]\s*['\"]?)[^'\",\s}]+"), r"\1[REDACTED]"),
]


def redact_text(value: str) -> str:
    """Scrub known credential/secret patterns from log text."""
    text = value
    for pattern, replacement in _REDACT_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class SensitiveDataFilter(logging.Filter):
    """Best-effort log record filter to keep tokens and signing secrets out of logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
            redacted = redact_text(message)
            if redacted != message:
                record.msg = redacted
                record.args = ()
        except Exception:
            pass
        return True
