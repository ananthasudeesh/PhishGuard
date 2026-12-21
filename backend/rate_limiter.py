"""Bounded, single-process API rate limiting."""

from collections import OrderedDict, deque
from threading import Lock
from time import monotonic
from math import ceil

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


WINDOW_SECONDS = 60
MAX_BUCKETS = 10000


class RateLimitMiddleware(BaseHTTPMiddleware):

    def __init__(self, app):
        super().__init__(app)
        self.buckets = OrderedDict()
        self.lock = Lock()

    @staticmethod
    def get_policy(path):

        if path in {
            "/api/auth/verify",
            "/api/auth/login",
        }:
            return "authentication", 10

        if path == "/api/auth/register":
            return "registration", 3

        if path == "/api/auth/resend-verification":
            return "verification_resend", 2

        if path == "/api/auth/verify-email":
            return "email_verification", 10

        if path == "/api/auth/change-password":
            return "password_change", 3

        if path == "/api/auth/forgot-password":
            return "password_recovery", 2

        if path == "/api/auth/reset-password":
            return "password_reset", 5

        if path.startswith("/api/analyze/"):
            return "analysis", 20

        if path.startswith("/api/report/"):
            return "reports", 10

        if path == "/api/health":
            return "health", 120

        return "general", 60

    async def dispatch(self, request, call_next):

        path = request.url.path

        if (
            not path.startswith("/api/")
            or request.method == "OPTIONS"
        ):
            return await call_next(request)

        client_ip = (
            request.client.host
            if request.client
            else "unknown"
        )

        category, limit = self.get_policy(path)
        key = (client_ip, category)
        now = monotonic()

        retry_after = None

        with self.lock:

            while self.buckets:
                oldest_key = next(iter(self.buckets))
                oldest = self.buckets[oldest_key]

                if oldest and oldest[-1] > now - WINDOW_SECONDS:
                    break

                self.buckets.popitem(last=False)

            if key not in self.buckets:

                if len(self.buckets) >= MAX_BUCKETS:
                    retry_after = WINDOW_SECONDS
                else:
                    self.buckets[key] = deque()

            if retry_after is None:

                bucket = self.buckets[key]

                while (
                    bucket
                    and bucket[0] <= now - WINDOW_SECONDS
                ):
                    bucket.popleft()

                if len(bucket) >= limit:
                    retry_after = max(
                        1,
                        ceil(
                            WINDOW_SECONDS
                            - (now - bucket[0])
                        ),
                    )
                else:
                    bucket.append(now)
                    self.buckets.move_to_end(key)

        if retry_after is not None:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": (
                        "Rate limit exceeded. "
                        "Please try again later."
                    )
                },
                headers={
                    "Retry-After": str(retry_after),
                    "Cache-Control": "no-store",
                },
            )

        return await call_next(request)
