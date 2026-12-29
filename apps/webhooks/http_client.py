"""SSRF-safe pinned-IP HTTP/HTTPS webhook delivery client.

Design:
1. Validate URL syntax, resolve DNS ONCE, verify every returned IP, and pick `pinned_ip`.
2. Open a TCP socket directly to `(pinned_ip, port)` — immune to DNS rebinding.
3. For HTTPS, wrap the socket with `ssl.create_default_context()` using
   `server_hostname=original_hostname` so TLS certificate validation and SNI both
   check the original hostname.
4. Pass the connected socket to `http.client.HTTPConnection` initialized with the
   original hostname so the HTTP `Host` header is preserved.
5. Never follow redirects. Bound both total timeout and response body bytes read.
"""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
from collections.abc import Iterable
from dataclasses import dataclass

from .exceptions import BlockedDestinationError
from .network import resolve_and_validate_destination

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class DeliveryHttpResult:
    status_code: int | None
    duration_ms: int
    response_preview: str
    response_truncated: bool
    retry_after_header: str | None
    error_category: str
    error_message: str
    resolved_ip: str = ""

    @property
    def is_success(self) -> bool:
        return self.status_code is not None and 200 <= self.status_code <= 299


def sanitize_preview(raw_bytes: bytes, max_chars: int = 2048) -> tuple[str, bool]:
    """Decode bounded response bytes safely and strip control characters."""
    text = raw_bytes.decode("utf-8", errors="replace")
    text = _CONTROL_CHARS_RE.sub("", text)
    if len(text) > max_chars:
        return text[:max_chars], True
    return text, False


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection backed by an already-connected, SSRF-validated socket."""

    def __init__(
        self,
        *,
        host_header: str,
        port: int,
        connected_socket: socket.socket,
        timeout: float,
    ) -> None:
        super().__init__(host=host_header, port=port, timeout=timeout)
        self.sock = connected_socket

    def connect(self) -> None:  # pragma: no cover - socket is pre-connected
        # Prevent http.client from performing a second DNS lookup.
        if self.sock is None:
            raise RuntimeError("Pinned socket is not connected.")


def _default_host_port(scheme: str, port: int) -> bool:
    return (scheme == "http" and port == 80) or (scheme == "https" and port == 443)


def send_webhook_post(
    *,
    url: str,
    body: bytes,
    headers: dict[str, str],
    timeout_seconds: float,
    allowlist: Iterable[tuple[str, int]] = (),
    max_read_bytes: int = 4096,
    max_preview_chars: int = 2048,
    resolver=socket.getaddrinfo,
    socket_connector=socket.create_connection,
    ssl_context_factory=ssl.create_default_context,
) -> DeliveryHttpResult:
    """Execute a bounded, SSRF-safe HTTP POST with pinned IP and intact TLS/SNI."""
    started = time.monotonic()
    deadline = started + max(0.5, float(timeout_seconds))

    def elapsed_ms() -> int:
        return max(0, int((time.monotonic() - started) * 1000))

    def remaining_timeout() -> float:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Request timed out.")
        return rem

    try:
        dest = resolve_and_validate_destination(url, allowlist=allowlist, resolver=resolver)
    except BlockedDestinationError as exc:
        return DeliveryHttpResult(
            status_code=None,
            duration_ms=elapsed_ms(),
            response_preview="",
            response_truncated=False,
            retry_after_header=None,
            error_category="blocked_destination",
            error_message=str(exc)[:500],
        )

    sock: socket.socket | None = None
    conn: _PinnedHTTPConnection | None = None
    try:
        sock = socket_connector((dest.resolved_ip, dest.port), timeout=remaining_timeout())
        sock.settimeout(remaining_timeout())

        if dest.scheme == "https":
            ctx = ssl_context_factory()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            # Wrap with ORIGINAL hostname so SNI & certificate SAN verification work properly.
            sock = ctx.wrap_socket(sock, server_hostname=dest.hostname)
            sock.settimeout(remaining_timeout())

        host_for_conn = f"[{dest.hostname}]" if ":" in dest.hostname else dest.hostname
        conn_port = dest.port if not _default_host_port(dest.scheme, dest.port) else (
            443 if dest.scheme == "https" else 80
        )
        conn = _PinnedHTTPConnection(
            host_header=host_for_conn,
            port=conn_port,
            connected_socket=sock,
            timeout=remaining_timeout(),
        )

        # Explicitly send Host header matching the original hostname (plus non-default port).
        outbound_headers = dict(headers)
        outbound_headers["Host"] = (
            host_for_conn
            if _default_host_port(dest.scheme, dest.port)
            else f"{host_for_conn}:{dest.port}"
        )
        outbound_headers["Content-Length"] = str(len(body))
        outbound_headers["Connection"] = "close"

        conn.request("POST", dest.path_and_query, body=body, headers=outbound_headers)
        sock.settimeout(remaining_timeout())
        response = conn.getresponse()

        raw_preview = response.read(max_read_bytes + 1)
        read_truncated = len(raw_preview) > max_read_bytes
        if read_truncated:
            raw_preview = raw_preview[:max_read_bytes]

        preview_text, char_truncated = sanitize_preview(raw_preview, max_chars=max_preview_chars)
        retry_after = response.getheader("Retry-After")
        status_code = response.status

        if 200 <= status_code <= 299:
            error_category = ""
            error_message = ""
        elif 300 <= status_code <= 399:
            error_category = "http_redirect_blocked"
            error_message = f"HTTP {status_code}: redirects are disabled for webhook deliveries."
        else:
            error_category = "http_error"
            error_message = f"HTTP {status_code} {response.reason or ''}".strip()

        return DeliveryHttpResult(
            status_code=status_code,
            duration_ms=elapsed_ms(),
            response_preview=preview_text,
            response_truncated=read_truncated or char_truncated,
            retry_after_header=retry_after,
            error_category=error_category,
            error_message=error_message[:500],
            resolved_ip=dest.resolved_ip,
        )

    except ssl.SSLError as exc:
        return DeliveryHttpResult(
            status_code=None,
            duration_ms=elapsed_ms(),
            response_preview="",
            response_truncated=False,
            retry_after_header=None,
            error_category="tls_error",
            error_message=f"TLS verification or handshake failed: {type(exc).__name__}"[:500],
            resolved_ip=dest.resolved_ip,
        )
    except TimeoutError:
        return DeliveryHttpResult(
            status_code=None,
            duration_ms=elapsed_ms(),
            response_preview="",
            response_truncated=False,
            retry_after_header=None,
            error_category="timeout",
            error_message=f"Destination did not respond within {timeout_seconds}s.",
            resolved_ip=dest.resolved_ip,
        )
    except (OSError, http.client.HTTPException) as exc:
        return DeliveryHttpResult(
            status_code=None,
            duration_ms=elapsed_ms(),
            response_preview="",
            response_truncated=False,
            retry_after_header=None,
            error_category="connection_error",
            error_message=f"Connection failed: {type(exc).__name__}: {str(exc)}"[:500],
            resolved_ip=dest.resolved_ip,
        )
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass
