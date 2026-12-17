"""In-memory sliding-window rate limiter middleware (single-process baseline).

Production multi-worker deployments should place Redis or an API gateway rate
limiter in front of FastAPI.
"""

import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import Settings


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter()


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, settings: Settings) -> None:
        super().__init__(app)
        self.settings = settings

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not self.settings.rate_limit_enabled:
            return await call_next(request)

        path = request.url.path
        if path in {"/api/health", "/openapi.json", "/docs", "/redoc"}:
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        if path == "/api/auth/login" and request.method == "POST":
            bucket_key, limit = f"login:{client_ip}", self.settings.rate_limit_login_per_minute
        elif path == "/api/logs/upload" and request.method == "POST":
            bucket_key, limit = f"upload:{client_ip}", self.settings.rate_limit_upload_per_minute
        else:
            bucket_key, limit = f"default:{client_ip}", self.settings.rate_limit_default_per_minute

        allowed, retry_after = rate_limiter.check(bucket_key, limit=limit, window_seconds=60)
        if not allowed:
            req_id = getattr(request.state, "request_id", "unknown")
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after)},
                content={
                    "error": {
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": f"Rate limit exceeded ({limit}/minute). Retry in {retry_after}s.",
                        "request_id": req_id,
                        "details": {"retry_after_seconds": retry_after},
                    }
                },
            )
        return await call_next(request)
