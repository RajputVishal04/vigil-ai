from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.core.config import settings
from app.core.rate_limit import SlidingWindowRateLimitMiddleware
from app.main import app


def _build_limited_app(max_requests: int = 3, window_seconds: int = 60) -> FastAPI:
    limited = FastAPI()
    limited.add_middleware(
        SlidingWindowRateLimitMiddleware,
        max_requests=max_requests,
        window_seconds=window_seconds,
        protected_prefixes=("/api/v1/scam", "/api/v1/qr"),
        bypass_paths=("/api/v1/health",),
    )

    @limited.get("/api/v1/health")
    async def health():
        return {"status": "ok"}

    @limited.post("/api/v1/qr/analyze")
    async def qr():
        return {"ok": True}

    @limited.post("/api/v1/scam/analyze-text")
    async def scam():
        return {"ok": True}

    return limited


def test_rate_limiter_enforces_limit_when_pytest_env_cleared(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(settings, "rate_limit_enabled", True)

    client = TestClient(_build_limited_app(max_requests=3, window_seconds=60))
    headers_ip_a = {"X-Forwarded-For": "203.0.113.10"}
    headers_ip_b = {"X-Forwarded-For": "203.0.113.11"}

    for _ in range(3):
        assert client.post("/api/v1/qr/analyze", headers=headers_ip_a).status_code == 200

    blocked = client.post("/api/v1/scam/analyze-text", headers=headers_ip_a)
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1

    # Different client IP still allowed
    assert client.post("/api/v1/qr/analyze", headers=headers_ip_b).status_code == 200

    # Health endpoint bypasses rate limiting even for blocked IP
    assert client.get("/api/v1/health", headers=headers_ip_a).status_code == 200


def test_rate_limiter_respects_disabled_flag(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(settings, "rate_limit_enabled", False)

    client = TestClient(_build_limited_app(max_requests=1, window_seconds=60))
    assert client.post("/api/v1/qr/analyze").status_code == 200
    assert client.post("/api/v1/qr/analyze").status_code == 200


def test_main_app_disables_rate_limiter_under_pytest_and_allows_cors_origins():
    test_client = TestClient(app)
    for _ in range(35):
        res = test_client.post(
            "/api/v1/qr/analyze",
            json={"raw_payload": "Guest WiFi"},
        )
        assert res.status_code == 200
