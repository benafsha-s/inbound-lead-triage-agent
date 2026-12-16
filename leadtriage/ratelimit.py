"""Sliding-window rate limiters.

  RateLimiter        in-memory; used by the alert dispatcher (best-effort spam control, fine to lose on restart).
  SqliteRateLimiter  persistent; used by the webhook. Counters live in the same SQLite file as the leads, so they
                     survive restarts and are shared by every worker process. That is what stops "restart the
                     server to reset the limit" and keeps limits correct behind a reverse proxy with several workers.
"""
from __future__ import annotations

import math
import threading
import sqlite3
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


# --------------------------------------------------------------------------
class SqliteRateLimiter:
    """Same contract as RateLimiter.check(), but the counters are rows in SQLite.

    `clock` must be wall-clock seconds (time.time): monotonic clocks restart from ~0 on every boot and would make
    persisted rows meaningless. Memory is bounded: expired rows are pruned as we go and the table is capped at
    `max_rows` (oldest first), so a flood of spoofed keys cannot grow the database without limit.
    """

    def __init__(self, db_path: str, limit: int, window_s: float = 60.0, max_rows: int = 100_000,
                 clock: Callable[[], float] = time.time, prune_every: int = 100):
        self.db_path, self.limit, self.window, self.max_rows = db_path, limit, window_s, max_rows
        self.clock, self.prune_every = clock, max(1, prune_every)
        self._calls = 0
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int, bool]:
        """-> (allowed, retry_after_seconds, first_denial_in_this_episode). Raises sqlite3.Error if the DB is unusable
        (the caller must fail closed)."""
        from .db import Store                       # local import: db.py does not import this module
        key = (key or "unknown")[:128]
        now = self.clock()
        with self._lock:
            self._calls += 1
            prune = self._calls % self.prune_every == 0
        with Store(self.db_path, init_schema=False) as s:
            c = s.conn
            try:
                c.execute("BEGIN IMMEDIATE")        # check-then-write must be atomic across processes
                c.execute("DELETE FROM rate_hits WHERE bucket = ? AND ts <= ?", (key, now - self.window))
                count, oldest = c.execute("SELECT COUNT(*), MIN(ts) FROM rate_hits WHERE bucket = ?", (key,)).fetchone()
                if count >= self.limit:
                    retry = max(1, math.ceil(oldest + self.window - now))
                    first = c.execute("INSERT OR IGNORE INTO rate_denied (bucket, since) VALUES (?, ?)",
                                      (key, now)).rowcount == 1
                    c.commit()
                    return False, retry, first
                c.execute("INSERT INTO rate_hits (bucket, ts) VALUES (?, ?)", (key, now))
                c.execute("DELETE FROM rate_denied WHERE bucket = ?", (key,))
                if prune:
                    self._prune(c, now)
                c.commit()
                return True, 0, False
            except Exception:
                c.rollback()
                raise

    def _prune(self, c: sqlite3.Connection, now: float) -> None:
        c.execute("DELETE FROM rate_hits WHERE ts <= ?", (now - self.window,))
        c.execute("DELETE FROM rate_denied WHERE since <= ?", (now - 2 * self.window,))
        total = c.execute("SELECT COUNT(*) FROM rate_hits").fetchone()[0]
        if total > self.max_rows:                    # still too big: drop the oldest 10%
            c.execute("DELETE FROM rate_hits WHERE rowid IN "
                      "(SELECT rowid FROM rate_hits ORDER BY ts LIMIT ?)", (max(1, self.max_rows // 10),))
