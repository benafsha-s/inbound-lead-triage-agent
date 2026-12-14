"""Step 2: the inbound webhook, as a framework-agnostic core.

`WebhookService.handle(Request) -> Response` contains EVERY guardrail, so it can be unit-tested without a
network and mounted behind any HTTP server (the stdlib adapter lives in server.py).

Order of checks (cheapest and least-trusting first):
    route -> rate limit -> body size -> shared secret / HMAC -> content type -> JSON -> plain-text sanitising
    -> SAVE (atomic, with `ingested` audit row) -> duplicate check -> JUDGE (rules firewall, LLM or offline fallback)

Responses never contain: stack traces, exception text, input values, emails/phones, the tier or the score
(spammers must not be able to tune payloads against the scorer).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import secrets as pysecrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Mapping

from .config import PROFILE, Profile
from .db import Store
from .llm import SafeLLM
from .normalize import ALIASES, _key
from .pipeline import ingest, judge
from .safety import mask_ip

logger = logging.getLogger("leadtriage.webhook")

WEBHOOK_PATH = "/webhook/lead"
MIN_SECRET_LEN = 16
_MESSAGE_KEYS = frozenset(ALIASES["message"])


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class WebhookConfig:
    secret: str
    host: str = "127.0.0.1"                # loopback by default: nothing is exposed unless you choose to
    port: int = 8787
    max_body_bytes: int = 10_240           # 10 KB
    max_message_chars: int = 4_000
    max_field_chars: int = 300             # every non-message field is truncated to this
    rate_limit_per_min: int = 30           # per client IP
    dedupe_window_s: int = 600             # "double-click" window; identical leads are never duplicated at all
    max_concurrent: int = 16

    @classmethod
    def from_env(cls) -> "WebhookConfig":
        def num(name: str, default: int) -> int:
            try:
                return int(os.getenv(name, str(default)))
            except ValueError:
                return default

        return cls(
            secret=os.getenv("WEBHOOK_SECRET", "").strip(),
            host=os.getenv("WEBHOOK_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=num("WEBHOOK_PORT", 8787),
            max_body_bytes=num("WEBHOOK_MAX_BODY_BYTES", 10_240),
            max_message_chars=num("WEBHOOK_MAX_MESSAGE_CHARS", 4_000),
            rate_limit_per_min=num("WEBHOOK_RATE_LIMIT_PER_MIN", 30),
            dedupe_window_s=num("WEBHOOK_DEDUPE_WINDOW_S", 600),
            max_concurrent=num("WEBHOOK_MAX_CONCURRENT", 16),
        )

    def problem(self) -> str | None:
        """A reason the server must refuse to start, or None. Fail closed: no secret, no server."""
        if len(self.secret) < MIN_SECRET_LEN:
            return (f"WEBHOOK_SECRET is missing or shorter than {MIN_SECRET_LEN} characters. "
                    "Generate one with:  py -c \"import secrets; print(secrets.token_urlsafe(32))\"")
        if self.rate_limit_per_min < 1 or self.max_body_bytes < 256 or self.max_concurrent < 1:
            return "rate limit, body size and concurrency settings must be positive"
        return None


# --------------------------------------------------------------------------
# Wire types
# --------------------------------------------------------------------------
@dataclass
class Request:
    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes
    client_ip: str
    declared_length: int | None = None     # Content-Length as sent; lets us refuse without reading the body


@dataclass
class Response:
    status: int
    payload: dict
    headers: dict = field(default_factory=dict)


class _Reject(Exception):
    def __init__(self, status: int, code: str):
        self.status, self.code = status, code


# --------------------------------------------------------------------------
# Rate limiter (sliding window, per key, in memory)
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
# Service
# --------------------------------------------------------------------------
class WebhookService:
    def __init__(self, config: WebhookConfig, db_path: str, llm: SafeLLM, profile: Profile = PROFILE,
                 clock: Callable[[], float] = time.monotonic):
        self.cfg, self.db_path, self.llm, self.profile = config, db_path, llm, profile
        self.limiter = RateLimiter(config.rate_limit_per_min, 60.0, clock=clock)
        Store(db_path).close()  # create the schema once; request handlers skip it

    @property
    def mode(self) -> str:
        """MOCK = nothing leaves this machine, no LLM calls. LIVE = the LLM may be called (daily-capped)."""
        return "LIVE" if self.llm.is_live else "MOCK"

    # ---- entry point -------------------------------------------------------
    def handle(self, req: Request) -> Response:
        rid = pysecrets.token_hex(4)
        t0 = time.perf_counter()
        try:
            resp = self._route(req, rid)
        except Exception as e:  # noqa: BLE001 - last line of defence: generic body, type-only log
            logger.error("req=%s unhandled_error=%s", rid, type(e).__name__,
                         exc_info=os.getenv("LEADTRIAGE_DEBUG") == "1")
            self._audit("webhook_error", error=type(e).__name__, request_id=rid)
            resp = Response(500, {"error": "internal_error"})
        resp.payload.setdefault("request_id", rid)
        resp.headers.setdefault("X-Lead-Agent-Mode", self.mode)
        lead = str(resp.payload.get("lead_id") or "")[:8]
        logger.info("req=%s %s %s -> %d ip=%s %dms%s", rid, req.method, req.path.split("?", 1)[0][:60],
                    resp.status, mask_ip(req.client_ip), (time.perf_counter() - t0) * 1000,
                    f" lead={lead}" if lead else "")
        return resp

    # ---- helpers -----------------------------------------------------------
    def _audit(self, event: str, lead_id: str | None = None, **detail) -> None:
        """Best-effort audit write for events that have no open Store (blocked / rejected requests)."""
        try:
            with Store(self.db_path, init_schema=False) as s:
                s.log(event, lead_id, None, **detail)
        except Exception as e:  # noqa: BLE001 - never let an audit hiccup change the HTTP answer
            logger.error("audit write failed event=%s error=%s", event, type(e).__name__)

    def _authorized(self, headers: Mapping[str, str], body: bytes) -> tuple[bool, str]:
        secret = self.cfg.secret
        if len(secret) < MIN_SECRET_LEN:
            return False, "server_misconfigured"
        sig = headers.get("x-signature-256")
        if sig:  # HMAC-SHA256 of the raw body, GitHub-style: "sha256=<hex>"
            expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            return hmac.compare_digest(sig.strip().encode(), expected.encode()), "bad_signature"
        given = headers.get("x-webhook-secret")
        if given is None:
            return False, "missing_secret"
        return hmac.compare_digest(given.encode("utf-8", "ignore"), secret.encode()), "bad_secret"

    def _sanitize(self, obj: object) -> dict[str, str]:
        """Every value becomes PLAIN TEXT. Only scalar fields survive; nested objects, arrays and booleans are ignored."""
        if not isinstance(obj, dict):
            raise _Reject(400, "invalid_payload")
        out: dict[str, str] = {}
        for k, v in list(obj.items())[:60]:
            if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, (str, int, float)):
                continue
            key, text = _key(k)[:64], str(v)
            if key in _MESSAGE_KEYS:
                if len(text) > self.cfg.max_message_chars:
                    raise _Reject(413, "message_too_long")
            else:
                text = text[: self.cfg.max_field_chars]
            out.setdefault(key, text)
        return out

    # ---- routing -----------------------------------------------------------
    def _route(self, req: Request, rid: str) -> Response:
        headers = {k.lower(): v for k, v in req.headers.items()}
        path = req.path.split("?", 1)[0]
        ip = req.client_ip

        if path == "/health":
            if req.method != "GET":
                return Response(405, {"error": "method_not_allowed"}, {"Allow": "GET"})
            return Response(200, {"status": "ok", "mode": self.mode})
        if path != WEBHOOK_PATH:
            return Response(404, {"error": "not_found"})          # no approve/send routes exist, by design
        if req.method != "POST":
            return Response(405, {"error": "method_not_allowed"}, {"Allow": "POST"})

        allowed, retry, first = self.limiter.check(ip)             # before auth: floods and brute force cost us ~nothing
        if not allowed:
            if first:                                              # one audit row per episode, not per request
                self._audit("webhook_rate_limited", ip=mask_ip(ip), retry_after_s=retry,
                            limit_per_min=self.cfg.rate_limit_per_min)
            return Response(429, {"error": "rate_limited", "retry_after_s": retry}, {"Retry-After": str(retry)})

        declared = req.declared_length if req.declared_length is not None else len(req.body)
        if max(declared, len(req.body)) > self.cfg.max_body_bytes:
            self._audit("webhook_rejected", reason="body_too_large", ip=mask_ip(ip), declared_bytes=declared)
            return Response(413, {"error": "payload_too_large", "max_bytes": self.cfg.max_body_bytes})

        ok, why = self._authorized(headers, req.body)
        if not ok:
            self._audit("webhook_blocked", reason=why, ip=mask_ip(ip), request_id=rid)
            logger.warning("req=%s blocked reason=%s ip=%s", rid, why, mask_ip(ip))
            return Response(401, {"error": "unauthorized"})

        if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            self._audit("webhook_rejected", reason="unsupported_media_type", ip=mask_ip(ip))
            return Response(415, {"error": "unsupported_media_type", "expected": "application/json"})

        try:
            obj = json.loads(req.body.decode("utf-8"))
            record = self._sanitize(obj)
        except _Reject as r:
            self._audit("webhook_rejected", reason=r.code, ip=mask_ip(ip))
            return Response(r.status, {"error": r.code})
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._audit("webhook_rejected", reason="invalid_json", ip=mask_ip(ip))
            return Response(400, {"error": "invalid_json"})

        with Store(self.db_path, init_schema=False) as store:
            try:
                lead, created = ingest(record, "webhook", store, {"ip": mask_ip(ip), "request_id": rid})  # SAVE FIRST
            except ValueError:
                store.log("webhook_rejected", reason="no_message", ip=mask_ip(ip))
                return Response(422, {"error": "message_required"})

            if not created:
                return self._duplicate(store, lead.id, ip, rid)

            store.log("webhook_accepted", lead.id, request_id=rid, ip=mask_ip(ip))
            outcome = judge(lead, store, self.llm, self.profile)   # JUDGE SECOND (never raises on scoring errors)

        return Response(201, {"status": "accepted", "lead_id": lead.id, "draft_id": outcome.draft_id,
                              "draft_status": "pending_approval", "mode": self.mode})

    def _duplicate(self, store: Store, lead_id: str, ip: str, rid: str) -> Response:
        st = store.lead_status(lead_id) or {}
        age = None
        if st.get("received_at"):
            age = int((datetime.now(timezone.utc) - datetime.fromisoformat(st["received_at"])).total_seconds())
        store.log("webhook_duplicate", lead_id, st.get("draft_id"), age_s=age,
                  within_window=age is not None and age <= self.cfg.dedupe_window_s,
                  ip=mask_ip(ip), request_id=rid)
        return Response(200, {"status": "duplicate", "lead_id": lead_id, "draft_id": st.get("draft_id"),
                              "draft_status": st.get("draft_status"), "mode": self.mode})
