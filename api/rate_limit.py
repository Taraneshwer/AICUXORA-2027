"""In-memory sliding-window rate limiting (standard library only).

Counts live in this process: they reset on restart and are not shared between instances.
Client addresses are used as keys in memory and are never logged or stored.

Reuse: `limiter = SlidingWindowLimiter({"login": (5, 300)})`, then `limiter.check("login", key)`
returns 0 (allowed and counted) or the seconds to wait. `peek` asks without counting and
`clear` forgets a key, for example after a successful login.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Callable, Optional

MAX_TRACKED_CLIENTS = 10_000


class SlidingWindowLimiter:
    """At most `limit` hits per `window` seconds for each (group, key). A limit of 0 disables."""

    def __init__(
        self,
        rules: dict[str, tuple[int, float]],
        clock: Callable[[], float] = time.monotonic,
        max_clients: int = MAX_TRACKED_CLIENTS,
    ) -> None:
        self.rules = dict(rules)
        self.clock = clock
        self.max_clients = max_clients
        # Each group has its own cap, so flooding one cannot push another group's counts out.
        self._hits: dict[str, OrderedDict[str, deque[float]]] = {}
        self._lock = threading.Lock()

    def check(self, group: str, key: str) -> int:
        """Count one attempt. Returns 0 if allowed, otherwise the seconds to wait."""
        return self._use(group, key, count=True)

    def hit(self, client: str, group: str) -> int:
        """check() for one client address; the request handlers call this."""
        return self.check(group, client)

    def peek(self, group: str, key: str) -> int:
        """Like check, without counting the attempt."""
        return self._use(group, key, count=False)

    def clear(self, group: str, key: str) -> None:
        with self._lock:
            self._hits.get(group, {}).pop(key, None)

    def undo(self, group: str, key: str) -> None:
        """Take back one counted attempt, for limits that count only failures."""
        with self._lock:
            stamps = self._hits.get(group, {}).get(key)
            if stamps:
                stamps.pop()
                if not stamps:
                    del self._hits[group][key]

    def _use(self, group: str, key: str, count: bool) -> int:
        limit, window = self.rules.get(group, (0, 0))
        if limit <= 0:
            return 0
        with self._lock:
            now = self.clock()
            clients = self._hits.setdefault(group, OrderedDict())
            while clients:  # drop idle clients, least recently seen first
                oldest, stamps = next(iter(clients.items()))
                if stamps and now - stamps[-1] < window:
                    break
                del clients[oldest]
            stamps = clients.pop(key, None) or deque()
            while stamps and now - stamps[0] >= window:
                stamps.popleft()
            retry_after = max(1, math.ceil(window - (now - stamps[0]))) if len(stamps) >= limit else 0
            if count and not retry_after:
                stamps.append(now)
            if stamps:
                clients[key] = stamps  # most recently seen goes last
                while len(clients) > self.max_clients:
                    clients.popitem(last=False)
            return retry_after

    def __len__(self) -> int:
        return sum(len(clients) for clients in self._hits.values())

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def message(retry_after: int) -> str:
    return f"Too many requests. Try again in {retry_after} seconds."


def normalise_address(address: str) -> str:
    """One key per client: an IPv6 client owns a whole /64, and mapped IPv4 is plain IPv4."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return address[:64]
    if ip.version == 6:
        if ip.ipv4_mapped is None:
            return str(ipaddress.ip_network((ip, 64), strict=False))
        ip = ip.ipv4_mapped
    return str(ip)


def client_address(scope: dict[str, Any], behind_vercel: bool = False) -> str:
    """The client key. Forwarded headers are ignored unless Vercel is in front.

    Vercel sets x-vercel-forwarded-for itself and overwrites whatever the caller sent
    (https://vercel.com/docs/headers/request-headers). No other header is read.
    """
    if behind_vercel:
        for name, value in scope.get("headers", []):
            if name == b"x-vercel-forwarded-for":
                first = value.decode("latin-1").split(",")[0].strip()
                if first:
                    return normalise_address(first)
    peer: Optional[tuple[str, int]] = scope.get("client")
    return normalise_address(peer[0]) if peer else "unknown"


def normalise_route(path: str) -> str:
    """Case, repeated slashes and a trailing slash must not open a separate bucket."""
    return re.sub(r"/{2,}", "/", path).rstrip("/").lower()


class ApiRateLimitMiddleware:
    """ASGI middleware for the local API: refuses before the request body is read."""

    def __init__(self, app: Any, limiter: SlidingWindowLimiter) -> None:
        self.app = app
        self.limiter = limiter

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        group = self._group(scope)
        retry_after = self.limiter.hit(client_address(scope), group) if group else 0
        if not retry_after:
            await self.app(scope, receive, send)
            return
        body = json.dumps({"detail": message(retry_after), "code": "rate_limited"}).encode()
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"retry-after", str(retry_after).encode()),
        ]
        await send({"type": "http.response.start", "status": 429, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    def _group(scope: dict[str, Any]) -> Optional[str]:
        if scope["type"] != "http" or scope["method"].upper() == "OPTIONS":
            return None
        path = normalise_route(scope["path"])
        if path == "/api/health" or not (path == "/api" or path.startswith("/api/")):
            return None
        if scope["method"] == "POST" and path == "/api/scans":
            return "scan"
        if scope["method"] == "POST" and path == "/api/comparisons":
            return "compare"
        return "api"
