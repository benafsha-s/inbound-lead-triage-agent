"""Replay protection for HMAC-signed webhook requests.

A signed request carries   X-Timestamp: <unix seconds>   and   X-Signature-256: sha256=<hex>
where the signature is HMAC-SHA256(secret, "<timestamp>." + raw_body).

Two checks, both required:
  1. FRESHNESS   |now - timestamp| <= window (default 300 s). An old captured request is stale.
  2. UNIQUENESS  the exact signature may be accepted once. Inside the window a captured request cannot be re-sent.
                 The signature already covers timestamp + body, so it IS the nonce; no separate nonce header is needed.

Accepted signatures are remembered in SQLite (table replay_cache) until they could no longer pass the freshness
check anyway. The cache is persistent, so restarting the server does not reopen the replay window.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time
from typing import Callable

_TS = re.compile(r"^\d{1,12}$")          # unix seconds. 13 digits (milliseconds) is a common client bug: refused on purpose.


def sign(secret: str, timestamp: int | str, body: bytes) -> str:
    """The header value a legitimate sender produces: 'sha256=<hex>'."""
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return "sha256=" + mac


class ReplayGuard:
    def __init__(self, db_path: str, window_s: int = 300, clock: Callable[[], float] = time.time,
                 max_rows: int = 100_000, prune_every: int = 50):
        self.db_path, self.window, self.clock = db_path, int(window_s), clock
        self.max_rows, self.prune_every = max_rows, max(1, prune_every)
        self._n = 0
        self._lock = threading.Lock()

    def fresh(self, timestamp_header: str | None) -> tuple[bool, str]:
        """-> (ok, reason). Pure check of the X-Timestamp value; touches no storage."""
        ts = (timestamp_header or "").strip()
        if not ts:
            return False, "missing_timestamp"
        if not _TS.match(ts):
            return False, "bad_timestamp"
        if abs(self.clock() - int(ts)) > self.window:
            return False, "stale_timestamp"
        return True, ""

    def register(self, scope: str, signature: str) -> bool:
        """Remember an ALREADY VERIFIED signature. False if it was seen before (= replay). Only call after the HMAC matched,
        otherwise an attacker could fill the cache with junk."""
        from .db import Store
        key = hashlib.sha256(f"{scope}|{signature.strip().lower()}".encode()).hexdigest()
        now = self.clock()
        with self._lock:
            self._n += 1
            prune = self._n % self.prune_every == 0
        with Store(self.db_path, init_schema=False) as s:
            c = s.conn
            try:
                c.execute("BEGIN IMMEDIATE")
                if prune:
                    c.execute("DELETE FROM replay_cache WHERE expires <= ?", (now,))
                    if c.execute("SELECT COUNT(*) FROM replay_cache").fetchone()[0] > self.max_rows:
                        c.execute("DELETE FROM replay_cache WHERE rowid IN "
                                  "(SELECT rowid FROM replay_cache ORDER BY expires LIMIT ?)", (max(1, self.max_rows // 10),))
                # a signature stays acceptable-by-timestamp for at most `window` seconds after its timestamp, which is at
                # most `window` seconds ahead of now: remember it for 2*window to be safe.
                fresh = c.execute("INSERT OR IGNORE INTO replay_cache (sig, expires) VALUES (?, ?)",
                                  (key, now + 2 * self.window)).rowcount == 1
                if not fresh:   # an expired row with the same key could still be sitting there: it is a genuine replay only if live
                    live = c.execute("SELECT expires > ? FROM replay_cache WHERE sig = ?", (now, key)).fetchone()
                    if live and not live[0]:
                        c.execute("UPDATE replay_cache SET expires = ? WHERE sig = ?", (now + 2 * self.window, key))
                        fresh = True
                c.commit()
                return fresh
            except Exception:
                c.rollback()
                raise
