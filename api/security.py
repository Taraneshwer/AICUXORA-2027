"""Request hardening shared by the local API and the online scanner.

A pure ASGI middleware. Add it last, so that it is outermost and also covers the answers
of the other middleware (CORS, rate limiting). It refuses ambiguous HTTP framing and
oversized requests, and sets the security headers on every HTTP answer.
"""

from __future__ import annotations

import json
import os
from typing import Any

from starlette.exceptions import HTTPException

from api.config import MAX_UPLOAD_BYTES

MAX_PATH_BYTES = 512
MAX_QUERY_BYTES = 2048
MAX_HEADER_BYTES = 32 * 1024
MAX_API_KEY_BYTES = 4096
MAX_BODY_BYTES = 64 * 1024  # JSON and other non-file bodies; the largest real one is two scan ids
MAX_MULTIPART_BYTES = MAX_UPLOAD_BYTES + 1024 * 1024  # the file plus the form around it

SECURITY_HEADERS = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
)


def allowed_hosts() -> frozenset[str]:
    """Host names from FIRMSCOPE_ALLOWED_HOSTS. Empty (the default) means no host check."""
    raw = os.getenv("FIRMSCOPE_ALLOWED_HOSTS", "")
    return frozenset(h.strip().lower() for h in raw.split(",") if h.strip())


def _host_name(value: bytes) -> str:
    """The Host header without its port."""
    host = value.decode("latin-1").strip().lower()
    if host.startswith("["):  # IPv6 literal
        return host.partition("]")[0] + "]"
    return host.partition(":")[0]


def check_request(scope: dict[str, Any], hosts: frozenset[str]) -> tuple[int, str] | None:
    """Return (status, reason) for a request that must be refused before the application sees it."""
    values: dict[bytes, list[bytes]] = {}
    total = 0
    for name, value in scope.get("headers", []):
        total += len(name) + len(value)
        values.setdefault(name.lower(), []).append(value)
    if total > MAX_HEADER_BYTES:
        return 431, "The request headers are too large."

    lengths = values.get(b"content-length", [])
    encodings = values.get(b"transfer-encoding", [])
    if len(lengths) > 1 or (lengths and not lengths[0].isdigit()):
        return 400, "Ambiguous Content-Length."
    if encodings and (lengths or len(encodings) > 1 or encodings[0].strip().lower() != b"chunked"):
        return 400, "Ambiguous or unsupported Transfer-Encoding."

    host_headers = values.get(b"host", [])
    if len(host_headers) > 1:
        return 400, "More than one Host header."
    if hosts and (not host_headers or _host_name(host_headers[0]) not in hosts):
        return 400, "Host not allowed."

    if any(len(v) > MAX_API_KEY_BYTES for v in values.get(b"x-api-key", [])):
        return 431, "The X-API-Key header is too long."
    if len(scope.get("raw_path") or scope.get("path", "").encode()) > MAX_PATH_BYTES:
        return 414, "The address is too long."
    if len(scope.get("query_string", b"")) > MAX_QUERY_BYTES:
        return 414, "The query string is too long."
    if lengths and int(lengths[0]) > _body_limit(scope):
        return 413, "The request body is too large."
    return None


def _body_limit(scope: dict[str, Any]) -> int:
    content_type = dict(scope.get("headers", [])).get(b"content-type", b"")
    is_upload = scope.get("path") == "/api/scans" and content_type.lower().startswith(b"multipart/form-data")
    return MAX_MULTIPART_BYTES if is_upload else MAX_BODY_BYTES


class SecurityMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.hosts = allowed_hosts()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        kind = scope["type"]
        if kind not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        # uvicorn lets any caller on 127.0.0.1 name its own address with X-Forwarded-For (it then
        # sets port 0), which would give each request a fresh rate-limit count. Undo that, unless
        # the operator declared a proxy with FORWARDED_ALLOW_IPS.
        client = scope.get("client")
        if client and client[1] == 0 and not os.getenv("FORWARDED_ALLOW_IPS"):
            scope = {**scope, "client": ("127.0.0.1", 0)}

        refusal = check_request(scope, self.hosts)
        if kind == "websocket":
            if refusal:
                await send({"type": "websocket.close", "code": 1008})
                return
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                ours = {name for name, _ in SECURITY_HEADERS}
                headers = [(n, v) for n, v in message.get("headers", []) if n.lower() not in ours]
                # CORS answers differ by Origin, including the ones that carry no CORS header.
                if not any(n.lower() == b"vary" and b"origin" in v.lower() for n, v in headers):
                    headers.append((b"vary", b"Origin"))
                message = {**message, "headers": [*headers, *SECURITY_HEADERS]}
            await send(message)

        if refusal:
            status, reason = refusal
            body = json.dumps({"detail": reason}).encode()
            await send_with_headers(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                        (b"connection", b"close"),  # nothing after a bad request is read as a new one
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        limit = _body_limit(scope)
        received = 0

        async def limited_receive() -> dict[str, Any]:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:  # a chunked body announces no length
                    raise HTTPException(status_code=413, detail="The request body is too large.")
            return message

        await self.app(scope, limited_receive, send_with_headers)
