"""In-memory sliding-window rate limiter, auth brute-force guard, and script CSP hasher."""

from __future__ import annotations

import base64
import hashlib
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

_INLINE_SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)


def compute_script_csp_sources(html_text: str) -> tuple[str, ...]:
    """Compute base64 SHA-256 CSP source tokens for inline <script> blocks without unsafe-inline."""
    tokens: list[str] = []
    for body in _INLINE_SCRIPT_RE.findall(html_text):
        digest = hashlib.sha256(body.encode("utf-8")).digest()
        b64 = base64.b64encode(digest).decode("ascii")
        tokens.append(f"'sha256-{b64}'")
    return tuple(dict.fromkeys(tokens))


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Outcome of evaluating per-client request and auth brute-force budgets."""

    allowed: bool
    retry_after_s: int = 0
    reason: str = ""


class SlidingWindowRateLimiter:
    """Bounded per-IP sliding-window request & failed-auth lockout tracker."""

    _MAX_TRACKED_IPS = 2048

    def __init__(
        self,
        *,
        window_s: float = 10.0,
        lan_max_requests: int = 120,
        loopback_max_requests: int = 1200,
        auth_window_s: float = 60.0,
        max_auth_failures: int = 15,
        lockout_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._window_s = max(1.0, float(window_s))
        self._lan_max_requests = max(1, int(lan_max_requests))
        self._loopback_max_requests = max(10, int(loopback_max_requests))
        self._auth_window_s = max(5.0, float(auth_window_s))
        self._max_auth_failures = max(1, int(max_auth_failures))
        self._lockout_s = max(1.0, float(lockout_s))
        self._clock = clock
        self._lock = threading.Lock()
        self._req_windows: OrderedDict[str, deque[float]] = OrderedDict()
        self._auth_failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._locked_until: OrderedDict[str, float] = OrderedDict()

    @staticmethod
    def _evict_oldest_if_full(mapping: OrderedDict[str, Any], max_items: int) -> None:
        while len(mapping) >= max_items:
            mapping.popitem(last=False)

    def check_request(self, client_ip: str, *, is_loopback: bool) -> RateLimitDecision:
        """Return RateLimitDecision enforcing lockout and sliding-window request rate."""
        key = client_ip.strip().lower() or "unknown"
        now = float(self._clock())
        limit = self._loopback_max_requests if is_loopback else self._lan_max_requests

        with self._lock:
            locked_until = self._locked_until.get(key)
            if locked_until is not None:
                if now < locked_until:
                    rem = max(1, int(round(locked_until - now)))
                    return RateLimitDecision(
                        allowed=False,
                        retry_after_s=rem,
                        reason="Too many unauthorized attempts; temporary lockout active.",
                    )
                self._locked_until.pop(key, None)

            bucket = self._req_windows.get(key)
            if bucket is None:
                self._evict_oldest_if_full(self._req_windows, self._MAX_TRACKED_IPS)
                bucket = deque()
                self._req_windows[key] = bucket
            else:
                self._req_windows.move_to_end(key)

            cutoff = now - self._window_s
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                oldest = bucket[0]
                rem = max(1, int(round((oldest + self._window_s) - now)))
                return RateLimitDecision(
                    allowed=False,
                    retry_after_s=rem,
                    reason="Rate limit exceeded; slow down requests.",
                )
            bucket.append(now)
            return RateLimitDecision(allowed=True)

    def record_auth_failure(self, client_ip: str, *, is_loopback: bool) -> bool:
        """Record a 401/auth failure; return True if IP entered temporary lockout."""
        if is_loopback:
            return False
        key = client_ip.strip().lower() or "unknown"
        now = float(self._clock())
        with self._lock:
            bucket = self._auth_failures.get(key)
            if bucket is None:
                self._evict_oldest_if_full(self._auth_failures, self._MAX_TRACKED_IPS)
                bucket = deque()
                self._auth_failures[key] = bucket
            else:
                self._auth_failures.move_to_end(key)

            cutoff = now - self._auth_window_s
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            bucket.append(now)
            if len(bucket) >= self._max_auth_failures:
                self._evict_oldest_if_full(self._locked_until, self._MAX_TRACKED_IPS)
                self._locked_until[key] = now + self._lockout_s
                bucket.clear()
                return True
            return False
