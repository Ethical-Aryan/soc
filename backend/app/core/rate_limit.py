"""In-memory sliding-window rate limiter middleware (single-process baseline).

Production multi-worker deployments should place Redis or an API gateway rate
limiter in front of FastAPI.
"""

import ipaddress
import time
from collections import OrderedDict, deque
from threading import Lock

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import Settings


class SlidingWindowRateLimiter:
    """Bounded in-memory sliding-window rate limiter with LRU eviction."""

    def __init__(self, max_buckets: int = 10_000) -> None:
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._max_buckets = max_buckets
        self._lock = Lock()

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, key: str, limit: int, window_seconds: int = 60, max_buckets: int | None = None) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        cap = max_buckets or self._max_buckets
        with self._lock:
            q = self._buckets.get(key)
            if q is None:
                while len(self._buckets) >= cap:
                    self._buckets.popitem(last=False)
                q = deque()
                self._buckets[key] = q
            else:
                self._buckets.move_to_end(key)
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter()


def _parse_trusted_nets(cidrs_csv: str) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    for raw in (cidrs_csv or "").split(","):
        token = raw.strip()
        if not token or token == "*":
            continue
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


def resolve_client_ip(request: Request, trusted_proxy_cidrs: str = "127.0.0.1,::1") -> str:
    """Resolve client IP from X-Forwarded-For right-to-left ONLY if direct peer is a trusted proxy."""
    peer_raw = request.client.host if request.client else ""
    if not peer_raw:
        return "unknown"
    trusted_nets = _parse_trusted_nets(trusted_proxy_cidrs)
    try:
        peer_ip = ipaddress.ip_address(peer_raw)
    except ValueError:
        return peer_raw

    if not any(peer_ip in net for net in trusted_nets):
        return peer_raw

    xff = request.headers.get("x-forwarded-for", "")
    if not xff:
        return peer_raw

    hops = [part.strip() for part in xff.split(",") if part.strip()]
    for hop in reversed(hops):
        try:
            hop_ip = ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not any(hop_ip in net for net in trusted_nets):
            return str(hop_ip)
    return peer_raw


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

        client_ip = resolve_client_ip(request, self.settings.trusted_proxy_cidrs)
        if path == "/api/auth/login" and request.method == "POST":
            bucket_key, limit = f"login:{client_ip}", self.settings.rate_limit_login_per_minute
        elif path == "/api/logs/upload" and request.method == "POST":
            bucket_key, limit = f"upload:{client_ip}", self.settings.rate_limit_upload_per_minute
        else:
            bucket_key, limit = f"default:{client_ip}", self.settings.rate_limit_default_per_minute

        allowed, retry_after = rate_limiter.check(
            bucket_key,
            limit=limit,
            window_seconds=60,
            max_buckets=self.settings.rate_limit_max_buckets,
        )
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
