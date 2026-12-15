"""Small in-process sliding-window rate limiter for sensitive endpoints.

Works for the single-process deployment this lab uses. A multi-worker or multi-host deployment
needs a shared store (e.g. Redis) instead; see SECURITY_REVIEW.md.
"""
import threading
import time
from collections import deque


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._hits.setdefault(key, deque())
        while q and q[0] <= now - self.window:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int:
        """Seconds until `key` may try again; 0 when it is not limited."""
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) < self.limit:
                return 0
            return max(1, int(q[0] + self.window - now) + 1)

    def hit(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune(key, now).append(now)
            if len(self._hits) > 50_000:  # bound memory under a flood of distinct keys
                for k in [k for k, v in self._hits.items() if not v][:25_000]:
                    del self._hits[k]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


# Failed sign-ins per client IP. Complements per-account lockout, which cannot stop one source
# from trying one password against many usernames (password spraying).
LOGIN_FAILURES_PER_IP = SlidingWindowLimiter(limit=10, window_seconds=5 * 60)
# Wrong "current password" answers per user on the password-change endpoint.
PASSWORD_CHANGE_FAILURES = SlidingWindowLimiter(limit=5, window_seconds=15 * 60)

# Every sign-up attempt per client IP (successful or not): limits invite-code guessing and mass sign-up.
SIGNUP_ATTEMPTS_PER_IP = SlidingWindowLimiter(limit=10, window_seconds=60 * 60)

# Public certificate verification per client IP: stops enumeration of certificate ids.
CERT_VERIFY_PER_IP = SlidingWindowLimiter(limit=30, window_seconds=10 * 60)


def reset_all() -> None:
    LOGIN_FAILURES_PER_IP.reset()
    PASSWORD_CHANGE_FAILURES.reset()
    SIGNUP_ATTEMPTS_PER_IP.reset()
    CERT_VERIFY_PER_IP.reset()
