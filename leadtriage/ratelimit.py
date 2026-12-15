"""In-memory sliding-window rate limiter (shared by the webhook and the alert dispatcher)."""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from typing import Callable


# --------------------------------------------------------------------------
class RateLimiter:
    def __init__(self, limit: int, window_s: float = 60.0, max_keys: int = 10_000,
                 clock: Callable[[], float] = time.monotonic):
        self.limit, self.window, self.max_keys, self.clock = limit, window_s, max_keys, clock
        self._hits: dict[str, deque] = {}
        self._denied: set[str] = set()
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int, bool]:
        """-> (allowed, retry_after_seconds, first_denial_in_this_episode)."""
        now = self.clock()
        with self._lock:
            dq = self._hits.get(key)
            if dq is None:
                if len(self._hits) >= self.max_keys:
                    self._evict(now)
                dq = self._hits[key] = deque()
            while dq and now - dq[0] >= self.window:
                dq.popleft()
            if len(dq) >= self.limit:
                retry = max(1, math.ceil(dq[0] + self.window - now))
                first = key not in self._denied
                self._denied.add(key)
                return False, retry, first
            dq.append(now)
            self._denied.discard(key)
            return True, 0, False

    def _evict(self, now: float) -> None:
        for k in [k for k, dq in self._hits.items() if not dq or now - dq[-1] >= self.window]:
            self._hits.pop(k, None)
            self._denied.discard(k)
        if len(self._hits) >= self.max_keys:           # still full: drop the oldest 10%
            for k in list(self._hits)[: max(1, self.max_keys // 10)]:
                self._hits.pop(k, None)
                self._denied.discard(k)
