from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.api import api_router
from app.core.config import settings
from app.core.rate_limit import SlidingWindowRateLimitMiddleware

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
)

allow_wildcard = "*" in settings.allowed_origins

app.add_middleware(
    SlidingWindowRateLimitMiddleware,
    max_requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_seconds,
    protected_prefixes=(
        f"{settings.api_v1_prefix}/scam",
        f"{settings.api_v1_prefix}/qr",
    ),
    bypass_paths=(f"{settings.api_v1_prefix}/health",),
)

# Register CORSMiddleware after rate limiter so CORS wraps all responses including HTTP 429
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=not allow_wildcard,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix=settings.api_v1_prefix)


@app.get(f"{settings.api_v1_prefix}/health", tags=["health"])
async def health_check() -> dict[str, str]:
    """Return service health status."""
    return {
        "status": "ok",
        "service": settings.app_name,
    }
