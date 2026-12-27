import math
import os
import threading
import time
from collections import deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp

from app.core.config import settings


def _extract_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for", "")
    if forwarded_for:
        first_ip = forwarded_for.split(",", 1)[0].strip()
        if first_ip:
            return first_ip
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SlidingWindowRateLimitMiddleware(BaseHTTPMiddleware):
    """Zero-dependency per-IP sliding-window rate limiter for analysis endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        max_requests: int = 30,
        window_seconds: int = 60,
        protected_prefixes: tuple[str, ...] = ("/api/v1/scam", "/api/v1/qr"),
        bypass_paths: tuple[str, ...] = ("/api/v1/health",),
    ) -> None:
        super().__init__(app)
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.protected_prefixes = protected_prefixes
        self.bypass_paths = bypass_paths
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _is_enabled(self) -> bool:
        if not settings.rate_limit_enabled:
            return False
        if "PYTEST_CURRENT_TEST" in os.environ:
            return False
        return True

    def _is_protected_path(self, path: str) -> bool:
        if path in self.bypass_paths:
            return False
        return any(
            path == prefix or path.startswith(f"{prefix}/")
            for prefix in self.protected_prefixes
        )

    def _allow_request(self, client_ip: str, now: float) -> tuple[bool, int]:
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.get(client_ip)
            if bucket is None:
                bucket = deque()
                self._buckets[client_ip] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, math.ceil(self.window_seconds - (now - bucket[0])))
                return False, retry_after

            bucket.append(now)

            # Prune stale IPs opportunistically if map grows large
            if len(self._buckets) > 1000:
                stale_ips = [
                    ip for ip, q in self._buckets.items() if not q or q[-1] <= cutoff
                ]
                for stale_ip in stale_ips:
                    del self._buckets[stale_ip]

            return True, 0

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method == "OPTIONS" or not self._is_enabled():
            return await call_next(request)

        path = request.url.path
        if not self._is_protected_path(path):
            return await call_next(request)

        client_ip = _extract_client_ip(request)
        allowed, retry_after = self._allow_request(client_ip, time.monotonic())
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please try again in a minute."},
                headers={"Retry-After": str(retry_after)},
            )

        return await call_next(request)
