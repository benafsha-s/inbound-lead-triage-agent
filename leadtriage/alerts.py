"""Hot-lead alerts (standard library only).

Contract:
  * Fired only AFTER the lead, triage and draft are committed (save first, alert second). `dispatch` never raises.
  * The alert is built from STRUCTURED fields only (scores, tags, buckets). No free text from the lead is ever
    copied in, so the default `masked` alert cannot leak what the lead typed. Contact details are masked unless
    ALERT_PII=full (explicit opt-in) and omitted entirely with ALERT_PII=none.
  * Targets fail independently: console, file (local), webhook (Slack/Discord/generic).
  * MOCK mode: nothing leaves the machine. The webhook target is SIMULATED (recorded, not sent); console and
    file are local and keep working. LIVE mode (or `alert-test --network`) really POSTs.
  * If the webhook fails or is paused, the alert is still written to the local file (delivery="fallback"),
    the failure is recorded in the append-only audit log, and the lead pipeline is unaffected.
  * Circuit breaker (2 failures -> 60 s pause) and a per-minute cap protect both the target and the pipeline.
  * The webhook URL is a secret (Slack URLs embed a token): it is never logged or audited, only its host.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Literal

from pydantic import BaseModel, Field

from .ratelimit import RateLimiter
from .safety import mask_email, mask_name, mask_words, scrub

if TYPE_CHECKING:
    from .db import Store
    from .models import Lead, TriageResult

logger = logging.getLogger("leadtriage.alerts")

VALID_TARGETS = ("console", "file", "webhook")
VALID_FORMATS = ("slack", "discord", "generic")
VALID_PII = ("none", "masked", "full")
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class AlertError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class AlertConfig:
    enabled: bool = True
    targets: tuple[str, ...] = ("console", "file")
    file_path: str = "hot_alerts.jsonl"      # empty string disables the file target and the fallback
    webhook_url: str = ""
    webhook_format: str = "slack"
    pii: str = "masked"
    timeout_s: float = 3.0
    max_per_min: int = 20

    @classmethod
    def from_env(cls) -> "AlertConfig":
        url = os.getenv("ALERT_WEBHOOK_URL", "").strip()
        raw_targets = os.getenv("ALERT_TARGETS")
        targets = (tuple(t.strip().lower() for t in raw_targets.split(",") if t.strip())
                   if raw_targets is not None else ("console", "file") + (("webhook",) if url else ()))
        file_path = os.getenv("ALERT_FILE")

        def num(name: str, default: float) -> float:
            try:
                return float(os.getenv(name, default))
            except ValueError:
                return default

        return cls(
            enabled=os.getenv("ALERTS_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off"),
            targets=targets, file_path="hot_alerts.jsonl" if file_path is None else file_path.strip(),
            webhook_url=url, webhook_format=os.getenv("ALERT_WEBHOOK_FORMAT", "slack").strip().lower(),
            pii=os.getenv("ALERT_PII", "masked").strip().lower(),
            timeout_s=num("ALERT_TIMEOUT_S", 3.0), max_per_min=int(num("ALERT_MAX_PER_MIN", 20)),
        )

    # ---- derived (always fail SAFE: unknown PII mode -> masked) ------------
    @property
    def effective_pii(self) -> str:
        return self.pii if self.pii in VALID_PII else "masked"

    @property
    def effective_format(self) -> str:
        return self.webhook_format if self.webhook_format in VALID_FORMATS else "slack"

    @property
    def webhook_host(self) -> str:
        return urllib.parse.urlparse(self.webhook_url).hostname or ""

    def _url_problem(self) -> str | None:
        if not self.webhook_url:
            return "ALERT_WEBHOOK_URL is empty"
        u = urllib.parse.urlparse(self.webhook_url)
        if not u.hostname:
            return "ALERT_WEBHOOK_URL is not a valid URL"
        if u.scheme == "https" or (u.scheme == "http" and u.hostname in LOOPBACK):
            return None
        return "ALERT_WEBHOOK_URL must be https:// (plain http is only allowed for localhost)"

    @property
    def effective_targets(self) -> tuple[str, ...]:
        out = []
        for t in self.targets:
            if t not in VALID_TARGETS or t in out:
                continue
            if t == "webhook" and self._url_problem():
                continue
            if t == "file" and not self.file_path:
                continue
            out.append(t)
        return tuple(out)

    def problems(self) -> list[str]:
        p = []
        if self.pii not in VALID_PII:
            p.append(f"ALERT_PII='{self.pii}' is not none|masked|full; using 'masked'")
        if self.webhook_format not in VALID_FORMATS:
            p.append(f"ALERT_WEBHOOK_FORMAT='{self.webhook_format}' is not slack|discord|generic; using 'slack'")
        for t in self.targets:
            if t not in VALID_TARGETS:
                p.append(f"unknown ALERT_TARGETS entry '{t}' ignored")
        if "webhook" in self.targets and (e := self._url_problem()):
            p.append(f"webhook alerts disabled: {e}")
        if self.timeout_s <= 0 or self.max_per_min < 1:
            p.append("ALERT_TIMEOUT_S and ALERT_MAX_PER_MIN must be positive")
        return p


# --------------------------------------------------------------------------
# The structured alert
# --------------------------------------------------------------------------
class HotLeadAlert(BaseModel):
    event: Literal["hot_lead"] = "hot_lead"
    schema_version: int = 1
    test: bool = False
    created_at: str
    mode: Literal["MOCK", "LIVE"]
    lead_id: str
    draft_id: int
    score: int
    confidence: str
    channel: str
    budget_usd: float | None = None
    timeline: str = "unknown"                       # bucket: urgent | defined | exploratory | unknown
    scope: list[str] = Field(default_factory=list)  # fixed vocabulary (automation, CRM, ...)
    decision_maker: bool = False
    signals: list[dict] = Field(default_factory=list)   # [{"key": ..., "points": ...}] no free text
    pii: Literal["none", "masked", "full"]
    contact: dict[str, str | None] | None = None
    reason: str | None = None                       # free-text explanation: only with ALERT_PII=full
    review_command: str

    def to_text(self) -> str:
        head = ("🧪 TEST ALERT (not a real lead)" if self.test
                else f"🔥 HOT LEAD · draft #{self.draft_id} · score {self.score}")
        who = [self.channel]
        if self.contact:
            who = [x for x in (self.contact.get("name"), self.contact.get("company")) if x] + who
        facts = [f"Budget ≈ ${self.budget_usd:,.0f}" if self.budget_usd is not None else "Budget not stated"]
        if self.timeline in ("urgent", "defined"):
            facts.append(f"{self.timeline} timeline")
        facts += self.scope[:4]
        if self.decision_maker:
            facts.append("decision-maker")
        lines = [head, " · ".join(who), " · ".join(facts)]
        if not self.test:
            lines.append(f"Review: {self.review_command}")
        return "\n".join(lines)


def review_command(draft_id: int) -> str:
    return f"{'py' if sys.platform == 'win32' else 'python3'} -m leadtriage show {draft_id}"


def build_alert(lead: "Lead", triage: "TriageResult", draft_id: int, pii: str, mode: str) -> HotLeadAlert:
    contact = None
    if pii == "full":
        contact = {"name": lead.name, "email": lead.email, "company": lead.company, "role": lead.role}
    elif pii == "masked":
        contact = {"name": mask_name(lead.name),
                   "email": mask_email(lead.email, hide_domain=True) if lead.email else None,
                   "company": mask_words(lead.company)}
    return HotLeadAlert(
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), mode=mode,   # type: ignore[arg-type]
        lead_id=lead.id, draft_id=draft_id, score=triage.score, confidence=triage.confidence, channel=lead.channel,
        budget_usd=lead.budget_usd, timeline=lead.timeline_urgency, scope=list(triage.scope_tags),
        decision_maker=any(s.key == "decision_maker" for s in triage.signals),
        signals=[{"key": s.key, "points": s.points} for s in triage.signals if s.points],
        pii=pii, contact=contact,                                                          # type: ignore[arg-type]
        reason=triage.reason if pii == "full" else None, review_command=review_command(draft_id))


def build_test_alert(pii: str, mode: str) -> HotLeadAlert:
    contact = ({"name": "Test L.", "email": "t***@e***.com", "company": "T*** C***"} if pii == "masked"
               else {"name": "Test Lead", "email": "test@example.com", "company": "Test Co", "role": "Founder"}
               if pii == "full" else None)
    return HotLeadAlert(
        test=True, created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), mode=mode,  # type: ignore[arg-type]
        lead_id="test-alert", draft_id=0, score=9, confidence="high", channel="website_form", budget_usd=8400.0,
        timeline="urgent", scope=["automation", "CRM"], decision_maker=True,
        signals=[{"key": "budget_ok", "points": 3}], pii=pii, contact=contact,                  # type: ignore[arg-type]
        reason="synthetic test alert" if pii == "full" else None, review_command="n/a (test alert)")


def format_payload(alert: HotLeadAlert, fmt: str) -> dict:
    if fmt == "discord":
        return {"content": alert.to_text()[:1900]}
    if fmt == "generic":
        return alert.model_dump(mode="json")
    return {"text": alert.to_text()}        # slack


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: the URL is a secret and must not be replayed to another host."""

    def redirect_request(self, *a, **k):
        return None


# --------------------------------------------------------------------------
# Dispatcher
# --------------------------------------------------------------------------
class AlertDispatcher:
    MAX_FAILURES = 2
    COOLDOWN_S = 60.0

    def __init__(self, cfg: AlertConfig, *, network: bool, mode: str,
                 console_sink: Callable[[HotLeadAlert], None] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.cfg, self.network, self.mode, self.console_sink, self.clock = cfg, network, mode, console_sink, clock
        self.limiter = RateLimiter(max(1, cfg.max_per_min), 60.0, clock=clock)
        self._lock, self._file_lock = threading.Lock(), threading.Lock()
        self.failures, self.open_until = 0, 0.0

    # ---- public --------------------------------------------------------------------------------
    def describe(self) -> str:
        c = self.cfg
        if not c.enabled:
            return "disabled (ALERTS_ENABLED=0)"
        parts = []
        for t in c.effective_targets:
            if t == "file":
                parts.append(f"file({c.file_path})")
            elif t == "webhook":
                state = "LIVE" if self.network else "SIMULATED, MOCK mode"
                parts.append(f"webhook[{c.effective_format}] {c.webhook_host} ({state})")
            else:
                parts.append(t)
        return f"{', '.join(parts) or 'no targets'} · PII: {c.effective_pii} · ≤{c.max_per_min}/min"

    def dispatch(self, outcome, store: "Store") -> None:
        """Alert for one freshly triaged Hot lead. NEVER raises: the pipeline has already committed."""
        if not self.cfg.enabled:
            return
        lead_id = getattr(getattr(outcome, "lead", None), "id", None)
        try:
            alert = build_alert(outcome.lead, outcome.triage, outcome.draft_id, self.cfg.effective_pii, self.mode)
            results, errors, suppressed = self._deliver(alert)
            self._record(store, alert, results, errors, suppressed)
        except Exception as e:  # noqa: BLE001 - alerting must never break lead intake
            logger.error("alert dispatch failed lead=%s error=%s", str(lead_id)[:8], type(e).__name__)
            try:
                store.log("alert_failed", lead_id, None, stage="dispatch", error=type(e).__name__)
            except Exception:  # noqa: BLE001
                pass

    def send_test(self, store: "Store | None" = None) -> dict:
        alert = build_test_alert(self.cfg.effective_pii, self.mode)
        results, errors, _ = self._deliver(alert)
        if store is not None:
            store.log("alert_test", None, None, results=results, errors=errors, network=self.network)
        return {"results": results, "errors": errors}

    # ---- delivery ------------------------------------------------------------------------------
    def _deliver(self, alert: HotLeadAlert) -> tuple[dict, dict, bool]:
        targets = self.cfg.effective_targets
        suppressed = False if alert.test else not self.limiter.check("hot")[0]
        results: dict[str, str] = {}
        errors: dict[str, str] = {}
        for t in targets:
            if suppressed and t != "file":
                results[t] = "suppressed"
                continue
            try:
                if t == "console":
                    self._console(alert)
                    results[t] = "ok"
                elif t == "file":
                    self._file(alert, "suppressed" if suppressed else "normal")
                    results[t] = "ok"
                else:
                    results[t] = self._webhook(alert)
            except Exception as e:  # noqa: BLE001 - one broken target must not affect the others
                results[t] = "failed"
                errors[t] = scrub(f"{type(e).__name__}: {e}", (self.cfg.webhook_url,))[:120]
        # Durable local copy whenever the remote target failed or the alert was rate-capped
        needs_copy = suppressed or results.get("webhook") == "failed"
        if needs_copy and "file" not in results and self.cfg.file_path:
            try:
                self._file(alert, "suppressed" if suppressed else "fallback")
                results["file"] = "suppressed" if suppressed else "fallback"
            except Exception as e:  # noqa: BLE001
                errors["file"] = scrub(f"{type(e).__name__}: {e}")[:120]
        return results, errors, suppressed

    def _console(self, alert: HotLeadAlert) -> None:
        if self.console_sink is not None:
            self.console_sink(alert)
        else:
            logger.warning("%s", alert.to_text().replace("\n", " | "))

    def _file(self, alert: HotLeadAlert, delivery: str) -> None:
        line = json.dumps({**alert.model_dump(mode="json"), "delivery": delivery}, ensure_ascii=False)
        path = Path(self.cfg.file_path)
        with self._file_lock:
            if path.parent and str(path.parent) not in ("", "."):
                path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

    def _webhook(self, alert: HotLeadAlert) -> str:
        if not self.network:
            return "simulated"                      # MOCK: nothing leaves this machine
        with self._lock:
            if self.failures >= self.MAX_FAILURES and self.clock() < self.open_until:
                raise AlertError("webhook target paused after repeated failures (circuit open)")
        try:
            self._post(alert)
        except Exception:
            with self._lock:
                self.failures += 1
                if self.failures >= self.MAX_FAILURES:
                    self.open_until = self.clock() + self.COOLDOWN_S
            raise
        with self._lock:
            self.failures = 0
        return "ok"

    def _post(self, alert: HotLeadAlert) -> None:
        body = json.dumps(format_payload(alert, self.cfg.effective_format), ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.cfg.webhook_url, data=body, method="POST",
            headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "leadtriage-alerts/1"})
        handlers: list = [_NoRedirect()]
        if self.cfg.webhook_host in LOOPBACK:
            handlers.append(urllib.request.ProxyHandler({}))
        with urllib.request.build_opener(*handlers).open(req, timeout=self.cfg.timeout_s) as r:
            r.read(1024)
            if not 200 <= r.status < 300:
                raise AlertError(f"HTTP {r.status}")

    # ---- audit ---------------------------------------------------------------------------------
    def _record(self, store: "Store", alert: HotLeadAlert, results: dict, errors: dict, suppressed: bool) -> None:
        for target, err in errors.items():
            store.log("alert_target_failed", alert.lead_id, alert.draft_id, target=target, error=err,
                      fallback_file=results.get("file") == "fallback")
        delivered = any(r in ("ok", "simulated", "fallback", "suppressed") for r in results.values())
        event = "alert_suppressed" if suppressed else ("alert_sent" if delivered else "alert_failed")
        store.log(event, alert.lead_id, alert.draft_id, results=results, pii=alert.pii, mode=alert.mode,
                  network=self.network)
        logger.info("hot alert %s lead=%s draft=%s results=%s", event, alert.lead_id[:8], alert.draft_id, results)
