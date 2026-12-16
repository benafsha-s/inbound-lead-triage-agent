"""Step 2 + v5: the inbound webhook, as a framework-agnostic core.

`WebhookService.handle(Request) -> Response` contains EVERY guardrail, so it can be unit-tested without a
network and mounted behind any HTTP server (the stdlib adapter lives in server.py).

PUBLIC SURFACE (exactly two routes; everything else is 404, by design):
    POST /webhook/lead   write-only: creates ONE lead + ONE pending_approval draft. Cannot read, edit, approve or send.
    GET  /health         status-only: {"status": "ok", "mode": ...}. No counts, no data.
Queue, audit, edit, approve, send and export exist ONLY as operator CLI commands on the machine itself.

Order of checks (cheapest and least-trusting first):
    route -> client IP (trusted proxy only) -> persistent rate limit -> body size -> auth (secret, or HMAC + fresh timestamp +
    not-replayed) -> content type -> JSON -> form adapter (forbidden fields refused, allowlist, plain text)
    -> SAVE (atomic, with `ingested` audit row) -> duplicate check -> JUDGE (rules firewall, LLM or offline fallback)

Responses never contain: stack traces, exception text, input values, emails/phones, the tier or the score
(spammers must not be able to tune payloads against the scorer). Every audit row written here is stamped
actor=webhook_form, source_channel=webhook.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import secrets as pysecrets
import sqlite3
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Callable, Mapping

from .clients import MIN_SECRET_LEN, ClientSettings, secret_problem
from .config import PROFILE, Profile
from .connectors.base import FORM_IDENTITY, SOURCE_FORM, IntakeRejected
from .connectors.form import sanitize_form
from .db import Store
from .llm import SafeLLM
from .netutil import parse_networks, resolve_client_ip
from .pipeline import ingest, judge
from .ratelimit import RateLimiter, SqliteRateLimiter    # RateLimiter re-exported: v4 tests import it from here
from .replay import ReplayGuard, sign
from .safety import mask_ip

logger = logging.getLogger("leadtriage.webhook")

WEBHOOK_PATH = "/webhook/lead"
HEALTH_PATH = "/health"
PUBLIC_ROUTES = frozenset({("POST", WEBHOOK_PATH), ("GET", HEALTH_PATH)})   # the complete public API. Tests pin this.
AUTH_MODES = ("both", "hmac", "secret")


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
    # ---- v5 ----
    client_id: str = "default"             # which client this process serves (see clients.py)
    previous_secret: str = ""              # accepted during secret rotation, then removed
    auth_mode: str = "both"                # hmac = signed+timestamped only | secret = X-Webhook-Secret only | both
    replay_window_s: int = 300             # max clock skew AND replay-cache lifetime for signed requests
    trusted_proxies: tuple[str, ...] = ()  # CIDRs/IPs of YOUR reverse proxy; only then is client_ip_header believed
    client_ip_header: str = "x-forwarded-for"
    strict_fields: bool = False            # True: any field outside the allowlist is refused (422) instead of dropped
    live: bool = False                     # --live: weak/demo secrets are refused

    @classmethod
    def from_env(cls, settings: ClientSettings | None = None, live: bool = False) -> "WebhookConfig":
        st = settings or ClientSettings.from_env()
        proxies = tuple(p.strip() for p in st.get("WEBHOOK_TRUSTED_PROXIES").split(",") if p.strip())
        return cls(
            secret=st.secret,
            host=st.get("WEBHOOK_HOST", "127.0.0.1") or "127.0.0.1",
            port=st.get_int("WEBHOOK_PORT", 8787),
            max_body_bytes=st.get_int("WEBHOOK_MAX_BODY_BYTES", 10_240),
            max_message_chars=st.get_int("WEBHOOK_MAX_MESSAGE_CHARS", 4_000),
            rate_limit_per_min=st.get_int("WEBHOOK_RATE_LIMIT_PER_MIN", 30),
            dedupe_window_s=st.get_int("WEBHOOK_DEDUPE_WINDOW_S", 600),
            max_concurrent=st.get_int("WEBHOOK_MAX_CONCURRENT", 16),
            client_id=st.client_id,
            previous_secret=st.previous_secret,
            auth_mode=st.get("WEBHOOK_AUTH_MODE", "both").lower() or "both",
            replay_window_s=st.get_int("WEBHOOK_REPLAY_WINDOW_S", 300),
            trusted_proxies=proxies,
            client_ip_header=st.get("WEBHOOK_CLIENT_IP_HEADER", "x-forwarded-for").lower() or "x-forwarded-for",
            strict_fields=st.get("WEBHOOK_STRICT_FIELDS", "0") in ("1", "true", "yes"),
            live=live,
        )

    def problems(self) -> list[str]:
        """Every reason the server must refuse to start. Fail closed: no strong secret, no server."""
        out: list[str] = []
        label = "WEBHOOK_SECRET" if self.client_id == "default" else f"CLIENT_{self.client_id.upper().replace('-', '_')}_WEBHOOK_SECRET"
        if (p := secret_problem(self.secret, live=self.live, label=label)):
            out.append(p)
        if self.previous_secret:
            if (p := secret_problem(self.previous_secret, live=self.live, label=label + "_PREVIOUS")):
                out.append(p)
            elif self.previous_secret == self.secret:
                out.append("the previous secret equals the current one; remove it or rotate properly")
        if self.rate_limit_per_min < 1 or self.max_body_bytes < 256 or self.max_concurrent < 1:
            out.append("rate limit, body size and concurrency settings must be positive")
        if self.auth_mode not in AUTH_MODES:
            out.append(f"WEBHOOK_AUTH_MODE must be one of {', '.join(AUTH_MODES)}")
        if not 30 <= self.replay_window_s <= 3600:
            out.append("WEBHOOK_REPLAY_WINDOW_S must be between 30 and 3600 seconds")
        try:
            parse_networks(self.trusted_proxies)
        except ValueError:
            out.append("WEBHOOK_TRUSTED_PROXIES must be a comma-separated list of IPs or CIDRs")
        return out

    def problem(self) -> str | None:
        p = self.problems()
        return p[0] if p else None

    def warnings(self) -> list[str]:
        """Things that are allowed but worth a human's attention (shown in the startup banner)."""
        w: list[str] = []
        if self.live and self.auth_mode != "hmac":
            w.append("WEBHOOK_AUTH_MODE is not 'hmac': the plain shared-secret header is not replay-protected. "
                     "Prefer signed requests for production.")
        if self.host not in ("127.0.0.1", "localhost", "::1") and not self.trusted_proxies:
            w.append("listening on a non-loopback address with no TRUSTED_PROXIES: put a TLS reverse proxy in front")
        if self.trusted_proxies and self.host not in ("127.0.0.1", "localhost", "::1"):
            w.append("trusted proxies are set but the server is reachable directly: bind to 127.0.0.1 so only the proxy connects")
        return w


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


# --------------------------------------------------------------------------
# Service
# --------------------------------------------------------------------------
class WebhookService:
    def __init__(self, config: WebhookConfig, db_path: str, llm: SafeLLM, profile: Profile = PROFILE,
                 clock: Callable[[], float] = time.time, alerts=None, limiter=None):
        """`clock` must be wall-clock seconds (the default). It drives the persistent rate limiter AND the signed-request
        freshness check, so tests inject a fake one; a monotonic clock would be meaningless after a restart."""
        self.cfg, self.db_path, self.llm, self.profile, self.alerts = config, db_path, llm, profile, alerts
        self.clock = clock
        Store(db_path).close()  # create / migrate the schema once; request handlers skip it
        self.limiter = limiter or SqliteRateLimiter(db_path, config.rate_limit_per_min, 60.0, clock=clock)
        self.replay = ReplayGuard(db_path, config.replay_window_s, clock=clock)
        try:
            self._proxies = parse_networks(config.trusted_proxies)
        except ValueError:
            self._proxies = ()                                  # config.problems() already refuses to start with this

    @property
    def mode(self) -> str:
        """MOCK = nothing leaves this machine, no LLM calls. LIVE = the LLM may be called (daily-capped)."""
        return "LIVE" if self.llm.is_live else "MOCK"

    # ---- entry point -------------------------------------------------------
    def handle(self, req: Request) -> Response:
        rid = pysecrets.token_hex(4)
        t0 = time.perf_counter()
        hdrs = {k.lower(): v for k, v in req.headers.items()}
        req = replace(req, client_ip=resolve_client_ip(req.client_ip, hdrs, self._proxies, self.cfg.client_ip_header))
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
    def _store(self) -> Store:
        """Every connection this service opens stamps its audit rows actor=webhook_form / source_channel=webhook."""
        actor, channel = FORM_IDENTITY
        return Store(self.db_path, init_schema=False, actor=actor, source_channel=channel)

    def _audit(self, event: str, lead_id: str | None = None, **detail) -> None:
        """Best-effort audit write for events that have no open Store (blocked / rejected requests)."""
        try:
            with self._store() as s:
                s.log(event, lead_id, None, **detail)
        except Exception as e:  # noqa: BLE001 - never let an audit hiccup change the HTTP answer
            logger.error("audit write failed event=%s error=%s", event, type(e).__name__)

    def _authorized(self, headers: Mapping[str, str], body: bytes) -> tuple[bool, str]:
        """-> (ok, reason). The reason goes to the audit log only; the caller always sees a plain 401.

        Signed mode:  X-Timestamp: <unix seconds>   X-Signature-256: sha256=HMAC(secret, "<timestamp>." + body)
        The signature must match, the timestamp must be fresh, and the exact signature must not have been used before.
        A request that carries a signature is judged ONLY on the signature: a valid plain secret cannot rescue a bad one.
        """
        cfg = self.cfg
        secrets = [x for x in (cfg.secret, cfg.previous_secret) if len(x) >= MIN_SECRET_LEN]
        if len(cfg.secret) < MIN_SECRET_LEN or not secrets:
            return False, "server_misconfigured"
        sig = headers.get("x-signature-256")
        if sig and cfg.auth_mode != "secret":
            ts = (headers.get("x-timestamp") or "").strip()
            fresh, why = self.replay.fresh(ts)
            if not fresh:
                return False, why
            sig = sig.strip()
            matches = [hmac.compare_digest(sig.encode("utf-8", "ignore"), sign(k, ts, body).encode()) for k in secrets]
            if not any(matches):
                return False, "bad_signature"
            if not self.replay.register(cfg.client_id, sig):          # only AFTER the HMAC checked out
                return False, "replayed"
            return True, ""
        if cfg.auth_mode == "hmac":
            return False, "signature_required"
        given = headers.get("x-webhook-secret")
        if given is None:
            return False, "missing_secret"
        matches = [hmac.compare_digest(given.encode("utf-8", "ignore"), k.encode()) for k in secrets]
        return any(matches), "bad_secret"

    # ---- routing -----------------------------------------------------------
    def _route(self, req: Request, rid: str) -> Response:
        headers = {k.lower(): v for k, v in req.headers.items()}
        path = req.path.split("?", 1)[0]
        ip = req.client_ip                                         # already resolved: socket peer, or proxy-reported if trusted

        if path == HEALTH_PATH:
            if req.method != "GET":
                return Response(405, {"error": "method_not_allowed"}, {"Allow": "GET"})
            return Response(200, {"status": "ok", "mode": self.mode})
        if path != WEBHOOK_PATH:
            return Response(404, {"error": "not_found"})          # no queue/audit/edit/approve/send routes exist, by design
        if req.method != "POST":
            return Response(405, {"error": "method_not_allowed"}, {"Allow": "POST"})

        try:
            allowed, retry, first = self.limiter.check(ip)         # before auth: floods and brute force cost us ~nothing
        except sqlite3.Error as e:                                 # cannot count -> cannot safely admit: fail closed
            logger.error("rate limiter unavailable: %s", type(e).__name__)
            return Response(503, {"error": "busy"}, {"Retry-After": "2"})
        if not allowed:
            if first:                                              # one audit row per episode, not per request
                self._audit("webhook_rate_limited", ip=mask_ip(ip), retry_after_s=retry,
                            limit_per_min=self.cfg.rate_limit_per_min)
            return Response(429, {"error": "rate_limited", "retry_after_s": retry}, {"Retry-After": str(retry)})

        declared = req.declared_length if req.declared_length is not None else len(req.body)
        if max(declared, len(req.body)) > self.cfg.max_body_bytes:
            self._audit("webhook_rejected", reason="body_too_large", ip=mask_ip(ip), declared_bytes=declared)
            return Response(413, {"error": "payload_too_large", "max_bytes": self.cfg.max_body_bytes})

        try:
            ok, why = self._authorized(headers, req.body)
        except sqlite3.Error as e:                                 # replay cache unavailable: fail closed
            logger.error("replay guard unavailable: %s", type(e).__name__)
            return Response(503, {"error": "busy"}, {"Retry-After": "2"})
        if not ok:
            self._audit("webhook_blocked", reason=why, ip=mask_ip(ip), request_id=rid)
            logger.warning("req=%s blocked reason=%s ip=%s", rid, why, mask_ip(ip))
            return Response(401, {"error": "unauthorized"})

        if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            self._audit("webhook_rejected", reason="unsupported_media_type", ip=mask_ip(ip))
            return Response(415, {"error": "unsupported_media_type", "expected": "application/json"})

        try:
            obj = json.loads(req.body.decode("utf-8"))
            sub = sanitize_form(obj, max_message_chars=self.cfg.max_message_chars,
                                max_field_chars=self.cfg.max_field_chars, strict_fields=self.cfg.strict_fields)
        except IntakeRejected as r:
            # r.detail holds OUR labels for forbidden fields ("approved", "tier"...), never the caller's raw strings
            self._audit("webhook_rejected", reason=r.code, ip=mask_ip(ip), request_id=rid, **r.detail)
            return Response(r.status, {"error": r.code})
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._audit("webhook_rejected", reason="invalid_json", ip=mask_ip(ip))
            return Response(400, {"error": "invalid_json"})

        with self._store() as store:
            try:
                lead, created = ingest(sub.record, SOURCE_FORM, store,
                                       {"ip": mask_ip(ip), "request_id": rid, "dropped_fields": sub.dropped})  # SAVE FIRST
            except ValueError:
                store.log("webhook_rejected", reason="no_message", ip=mask_ip(ip))
                return Response(422, {"error": "message_required"})

            if not created:
                return self._duplicate(store, lead.id, ip, rid)

            store.log("webhook_accepted", lead.id, request_id=rid, ip=mask_ip(ip))
            outcome = judge(lead, store, self.llm, self.profile, self.alerts)   # JUDGE SECOND, then alert if Hot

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
