"""Browser-attack guards for the local API (config: pipeline.yaml `api:`).

- Host allowlist (Starlette TrustedHostMiddleware): a DNS-rebinding page (evil.example -> 127.0.0.1) sends
  Host: evil.example and is refused, so it cannot reach /api/uploads/local or /api/runs.
- Origin check on state-changing /api requests (POST/PUT/DELETE/PATCH): multipart and text/plain POSTs are CORS
  "simple requests" the browser sends without a preflight, so CORS alone does not stop a foreign page from
  uploading. A request whose Origin header is present and not allowed (or "null") gets 403. No Origin header
  (curl, scripts, the Vite dev proxy forwarding a same-origin fetch) passes; the API's own origin always passes.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import threading
import time
from collections.abc import Iterable
from typing import Any

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

log = logging.getLogger(__name__)

DEFAULT_HOSTS = ("localhost", "127.0.0.1", "[::1]",
                 "testserver")  # Starlette TestClient's Host (single label: not a public DNS name to rebind)
DEFAULT_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")
UNSAFE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
TOKEN_ENV = "ATTACKLENS_API_TOKEN"
DEFAULT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", DEFAULT_CSP.encode("ascii")),
)
_DEFAULT_PORT = {"http": "80", "https": "443"}


def norm_origin(origin: str) -> str:
    """scheme://host[:port], lower-case, default port dropped ('http://LOCALHOST:80' -> 'http://localhost')."""
    o = origin.strip().rstrip("/").lower()
    scheme, sep, netloc = o.partition("://")
    if not sep:
        return o
    host, _, port = netloc.rpartition(":") if netloc.rfind(":") > netloc.rfind("]") else (netloc, "", "")
    return f"{scheme}://{host}" if port in ("", _DEFAULT_PORT.get(scheme)) else f"{scheme}://{host}:{port}"


def guard_config(pipe: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(trusted hosts, allowed origins): the defaults plus pipeline.yaml api.trusted_hosts / api.allowed_origins."""
    api = pipe.get("api") if isinstance(pipe.get("api"), dict) else {}
    hosts = [*DEFAULT_HOSTS, *(str(h).lower() for h in api.get("trusted_hosts") or [])]
    origins = [*DEFAULT_ORIGINS, *(str(o) for o in api.get("allowed_origins") or [])]
    return list(dict.fromkeys(hosts)), list(dict.fromkeys(origins))


class OriginGuard:
    """Pure ASGI middleware (does not wrap the body stream: uploads stay streamed)."""

    def __init__(self, app: ASGIApp, allowed_origins: Iterable[str], prefix: str = "/api") -> None:
        self.app = app
        self.allowed = {norm_origin(o) for o in allowed_origins}
        self.prefix = prefix

    def _ok(self, scope: Scope, headers: Headers) -> bool:
        origin = headers.get("origin")
        if origin is None:
            return True
        o = norm_origin(origin)
        own = norm_origin(f"{scope.get('scheme', 'http')}://{headers.get('host', '')}")
        return o != "null" and (o in self.allowed or o == own)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("method", "").upper() in UNSAFE_METHODS:
            path = scope.get("path", "")
            if path == self.prefix or path.startswith(self.prefix + "/"):
                headers = Headers(scope=scope)
                if not self._ok(scope, headers):
                    log.warning("api: refused %s %s from foreign origin", scope.get("method"), path)
                    body = json.dumps({"detail": "cross-origin request refused"}).encode()
                    await send({"type": "http.response.start", "status": 403,
                                "headers": [(b"content-type", b"application/json"),
                                            (b"content-length", str(len(body)).encode())]})
                    await send({"type": "http.response.body", "body": body})
                    return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    """Pure ASGI middleware adding baseline browser security headers without buffering streaming bodies."""

    def __init__(self, app: ASGIApp, headers: Iterable[tuple[bytes, bytes]] = SECURITY_HEADERS) -> None:
        self.app = app
        self.headers = tuple(headers)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                raw = list(message.get("headers") or [])
                existing = {k.lower() for k, _ in raw}
                for k, v in self.headers:
                    if k not in existing:
                        raw.append((k, v))
                message = {**message, "headers": raw}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class BearerAuthGuard:
    """Optional Bearer token auth for mutating /api requests and /api/integrations/* (pure ASGI).

    Disabled when neither `token` nor $ATTACKLENS_API_TOKEN is set (local solo workflow unchanged).
    When enabled, requires `Authorization: Bearer <token>` using constant-time comparison.
    """

    def __init__(self, app: ASGIApp, token: str | None = None, prefix: str = "/api",
                 protected_prefixes: Iterable[str] = ("/api/integrations",)) -> None:
        self.app = app
        self._explicit = token
        self.prefix = prefix
        self.protected_prefixes = tuple(protected_prefixes)

    def _token(self) -> str:
        t = os.environ.get(TOKEN_ENV, "") if self._explicit is None else self._explicit
        return t.strip()

    def _needs_auth(self, method: str, path: str) -> bool:
        if any(path == p or path.startswith(p + "/") for p in self.protected_prefixes):
            return True
        return method in UNSAFE_METHODS and (path == self.prefix or path.startswith(self.prefix + "/"))

    def _authorized(self, headers: Headers, expected: str) -> bool:
        auth = headers.get("authorization", "")
        scheme, _, creds = auth.partition(" ")
        if scheme.lower() != "bearer" or not creds:
            return False
        return hmac.compare_digest(creds.strip().encode("utf-8"), expected.encode("utf-8"))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            expected = self._token()
            method = scope.get("method", "").upper()
            path = scope.get("path", "")
            if expected and self._needs_auth(method, path):
                if not self._authorized(Headers(scope=scope), expected):
                    log.warning("api: refused unauthorized %s %s", method, path)
                    body = json.dumps({"detail": "missing or invalid bearer token"}).encode()
                    await send({"type": "http.response.start", "status": 401,
                                "headers": [(b"content-type", b"application/json"),
                                            (b"www-authenticate", b"Bearer"),
                                            (b"content-length", str(len(body)).encode())]})
                    await send({"type": "http.response.body", "body": body})
                    return
        await self.app(scope, receive, send)


RATE_LIMIT_ENV = "ATTACKLENS_RATE_LIMIT"  # max mutating /api requests per window per client IP (0 disables)


class RateLimitMiddleware:
    """Lightweight fixed-window per-IP rate limiter for mutating /api/* requests (pure ASGI)."""

    def __init__(self, app: ASGIApp, limit: int | None = None, window_s: float = 60.0,
                 prefix: str = "/api") -> None:
        self.app = app
        self._explicit = limit
        self.window_s = float(window_s)
        self.prefix = prefix
        self._buckets: dict[str, tuple[float, int]] = {}
        self._lock = threading.Lock()

    def _limit(self) -> int:
        if self._explicit is not None:
            return self._explicit
        raw = os.environ.get(RATE_LIMIT_ENV, "").strip()
        if not raw:
            return 60
        try:
            return max(0, int(raw))
        except ValueError:
            return 60

    def _allow(self, client_key: str, limit: int) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        with self._lock:
            start, count = self._buckets.get(client_key, (now, 0))
            if now - start >= self.window_s:
                start, count = now, 0
            if count >= limit:
                retry_after = max(1, int(self.window_s - (now - start)) + 1)
                return False, retry_after
            self._buckets[client_key] = (start, count + 1)
            return True, 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            method = scope.get("method", "").upper()
            path = scope.get("path", "")
            if method in UNSAFE_METHODS and (path == self.prefix or path.startswith(self.prefix + "/")):
                client = scope.get("client")
                key = str(client[0]) if client else "unknown"
                ok, retry_after = self._allow(key, self._limit())
                if not ok:
                    log.warning("api: rate limited %s %s from %s", method, path, key)
                    body = json.dumps({"detail": "rate limit exceeded; slow down and retry"}).encode()
                    await send({"type": "http.response.start", "status": 429,
                                "headers": [(b"content-type", b"application/json"),
                                            (b"retry-after", str(retry_after).encode()),
                                            (b"content-length", str(len(body)).encode())]})
                    await send({"type": "http.response.body", "body": body})
                    return
        await self.app(scope, receive, send)
