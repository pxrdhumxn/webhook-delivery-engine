"""Tests for pinned-IP HTTP client (Host header, TLS SNI, no redirects, bounded reads)."""

from __future__ import annotations

import socket
import ssl

from apps.webhooks.http_client import sanitize_preview, send_webhook_post


class _FakeSocket:
    def __init__(self, response_bytes: bytes):
        self._buf = response_bytes
        self._pos = 0
        self.sent = b""
        self.timeout = None
        self.closed = False

    def settimeout(self, t):
        self.timeout = t

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode="r", buffering=None):
        class _RO:
            def __init__(self, parent):
                self._parent = parent

            def readline(self, limit=-1):
                nl = self._parent._buf.find(b"\n", self._parent._pos)
                if nl == -1:
                    chunk = self._parent._buf[self._parent._pos :]
                    self._parent._pos = len(self._parent._buf)
                else:
                    end = nl + 1
                    if limit > 0:
                        end = min(end, self._parent._pos + limit)
                    chunk = self._parent._buf[self._parent._pos : end]
                    self._parent._pos = end
                return chunk

            def read(self, n=-1):
                if n is None or n < 0:
                    chunk = self._parent._buf[self._parent._pos :]
                    self._parent._pos = len(self._parent._buf)
                else:
                    chunk = self._parent._buf[self._parent._pos : self._parent._pos + n]
                    self._parent._pos += len(chunk)
                return chunk

            def readinto(self, b):
                chunk = self.read(len(b))
                b[: len(chunk)] = chunk
                return len(chunk)

            def close(self):
                pass

        return _RO(self)

    def close(self):
        self.closed = True


def test_pinned_ip_connect_preserves_host_and_sni():
    connected_to = []
    sni_names = []
    raw_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 11\r\n\r\n"
        b'{"ok":true}'
    )
    fake_sock = _FakeSocket(raw_resp)

    def resolver(host, port, type=socket.SOCK_STREAM):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def connector(addr, timeout=None):
        connected_to.append(addr)
        return fake_sock

    class _FakeSSLContext:
        check_hostname = False
        verify_mode = ssl.CERT_NONE

        def wrap_socket(self, sock, server_hostname=None):
            sni_names.append(server_hostname)
            return sock

    res = send_webhook_post(
        url="https://webhooks.example.com/receive",
        body=b'{"id":"1"}',
        headers={"Content-Type": "application/json"},
        timeout_seconds=5,
        resolver=resolver,
        socket_connector=connector,
        ssl_context_factory=_FakeSSLContext,
    )

    assert res.is_success is True
    assert res.status_code == 200
    assert connected_to == [("93.184.216.34", 443)]  # Connected to PINNED IP
    assert sni_names == ["webhooks.example.com"]      # SNI preserved ORIGINAL hostname
    assert b"Host: webhooks.example.com\r\n" in fake_sock.sent


def test_redirects_are_not_followed_and_read_is_bounded():
    raw_redirect = (
        b"HTTP/1.1 302 Found\r\n"
        b"Location: http://169.254.169.254/latest/meta-data/\r\n"
        b"Content-Length: 10\r\n\r\n"
        b"redirected"
    )
    fake_sock = _FakeSocket(raw_redirect)

    def resolver(host, port, type=socket.SOCK_STREAM):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    res = send_webhook_post(
        url="http://webhooks.example.com/hook",
        body=b"{}",
        headers={"Content-Type": "application/json"},
        timeout_seconds=5,
        resolver=resolver,
        socket_connector=lambda addr, timeout=None: fake_sock,
    )
    assert res.status_code == 302
    assert res.error_category == "http_redirect_blocked"

    # Bounded read & preview truncation
    big_body = b"A" * 500
    raw_big = f"HTTP/1.1 200 OK\r\nContent-Length: {len(big_body)}\r\n\r\n".encode() + big_body
    fake_big = _FakeSocket(raw_big)
    res_big = send_webhook_post(
        url="http://webhooks.example.com/hook",
        body=b"{}",
        headers={"Content-Type": "application/json"},
        timeout_seconds=5,
        max_read_bytes=128,
        max_preview_chars=64,
        resolver=resolver,
        socket_connector=lambda addr, timeout=None: fake_big,
    )
    assert res_big.response_truncated is True
    assert len(res_big.response_preview) == 64


def test_timeout_and_tls_errors_are_classified():
    def resolver(host, port, type=socket.SOCK_STREAM):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def timeout_conn(addr, timeout=None):
        raise TimeoutError("timed out")

    res_t = send_webhook_post(
        url="http://example.com/hook",
        body=b"{}",
        headers={},
        timeout_seconds=2,
        resolver=resolver,
        socket_connector=timeout_conn,
    )
    assert res_t.error_category == "timeout"

    class _BadSSLContext:
        check_hostname = False
        verify_mode = ssl.CERT_NONE

        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLCertVerificationError("certificate verify failed")

    res_tls = send_webhook_post(
        url="https://example.com/hook",
        body=b"{}",
        headers={},
        timeout_seconds=2,
        resolver=resolver,
        socket_connector=lambda addr, timeout=None: _FakeSocket(b""),
        ssl_context_factory=_BadSSLContext,
    )
    assert res_tls.error_category == "tls_error"


def test_sanitize_preview_strips_control_chars():
    text, truncated = sanitize_preview(b"ok\x00\x07\r\n<script>alert(1)</script>", max_chars=200)
    assert "\x00" not in text
    assert "\x07" not in text
    assert truncated is False
