"""Orchestration: SAVE FIRST, JUDGE SECOND.

    ingest()  normalize -> atomic insert (lead + `ingested` audit row)         [lead is now safe]
    judge()   rules -> LLM (or offline fallback) -> reconcile -> draft -> one transaction

If judging fails for ANY reason the lead stays saved and is routed to manual review (Warm + needs_review);
if even that fails, `recover_untriaged()` picks it up on the next start. Nothing is ever dropped silently.

v1 has NO outbound integration on purpose. `send_draft` is a gate + a simulation.
"""
from __future__ import annotations

import csv
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .config import PROFILE, Profile
from .db import Store, draft_hash
from .drafts import decline_hint, template_draft, validate_draft
from .llm import SafeLLM
from .models import DraftContent, DraftStatus, Lead, LLMTriage, Tier, TriageResult
from .normalize import normalize
from .rules import SKIP_LLM_KINDS, evaluate
from .triage import reconcile

if TYPE_CHECKING:  # alerts are optional; importing lazily avoids a hard dependency cycle
    from .alerts import AlertDispatcher

logger = logging.getLogger("leadtriage.pipeline")


@dataclass
class Outcome:
    lead: Lead
    triage: TriageResult
    draft_id: int
    draft: DraftContent
    draft_engine: str


def load_records(path: Path) -> list[dict]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        return data["leads"] if isinstance(data, dict) and "leads" in data else (data if isinstance(data, list) else [data])
    if suffix == ".csv":
        with path.open(newline="", encoding="utf-8-sig") as f:
            return list(csv.DictReader(f))
    raise ValueError(f"unsupported file type: {suffix} (use .json or .csv)")


def _apply_fills(lead: Lead, out: LLMTriage | None) -> Lead:
    """LLM-extracted name/company/role are cosmetic (greeting, display). They never feed the score,
    so a prompt-injected 'I am the CEO' cannot raise a lead's tier."""
    if not out:
        return lead
    upd = {f: getattr(out, f).strip()[:80] for f in ("name", "company", "role")
           if getattr(out, f) and not getattr(lead, f)}
    return lead.model_copy(update=upd) if upd else lead


# --------------------------------------------------------------------------
# Stage 1: SAVE FIRST
# --------------------------------------------------------------------------
def ingest(record: dict, source: str, store: Store, detail: dict | None = None) -> tuple[Lead, bool]:
    """Normalize and persist. Returns (lead, created). Raises ValueError only if there is no message at all."""
    lead = normalize(record, source)
    return lead, store.try_save_lead(lead, detail)


# --------------------------------------------------------------------------
# Stage 2: JUDGE SECOND
# --------------------------------------------------------------------------
def _log_fallback(store: Store, lead_id: str, stage: str, reason: str | None) -> None:
    store.log("llm_fallback", lead_id, stage=stage, reason=reason)
    logger.warning("LLM fallback to offline rules stage=%s lead=%s reason=%s", stage, lead_id[:8], reason)


def _judge(lead: Lead, store: Store, llm: SafeLLM, profile: Profile) -> Outcome:
    rules = evaluate(lead, profile)
    skip_llm = bool(rules.hard_kinds & SKIP_LLM_KINDS)

    # The deterministic firewall ran first. Spam / injection never reaches a model: no tokens, no exposure.
    if skip_llm:
        llm_out, engine, err = None, "rules-only", None
    else:
        llm_out, engine, err = llm.triage(lead, rules)
        if engine == "mock-fallback":
            _log_fallback(store, lead.id, "triage", err)
        filled = _apply_fills(lead, llm_out)
        if filled is not lead:
            store.update_lead_fills(lead.id, **{f: getattr(filled, f) for f in ("name", "company", "role")})
            lead = filled

    result = reconcile(lead, rules, llm_out, engine, llm.model if engine == "llm" else None, err)

    hint = decline_hint(rules.hard_kinds, profile)

    def tmpl() -> DraftContent:
        return template_draft(lead, result.tier, tags=rules.scope_tags, missing=rules.missing_info,
                              hint=hint, profile=profile)

    if skip_llm:
        draft, d_engine = tmpl(), "template"
    else:
        draft, d_engine, d_err = llm.draft(lead, result.tier, rules)
        if d_engine == "mock-fallback":
            _log_fallback(store, lead.id, "draft", d_err)
        problem = validate_draft(draft, profile) if d_engine == "llm" else None
        if problem:
            store.log("draft_rejected_by_guardrail", lead.id, problem=problem)
            draft, d_engine = tmpl(), "template-fallback"

    draft_id = store.save_triage_and_draft(
        lead.id, result, draft, d_engine,
        triage_detail={"tier": result.tier.value, "score": result.score, "engine": engine,
                       "needs_review": result.needs_review, "rule_tier": result.rule_tier.value,
                       "llm_tier": result.llm_tier.value if result.llm_tier else None, "error": err})
    return Outcome(lead, result, draft_id, draft, d_engine)


def _manual_review(lead: Lead, store: Store, profile: Profile, err_type: str) -> Outcome:
    """Last resort when scoring itself fails: keep the lead, make it visible, never auto-escalate."""
    result = TriageResult(
        tier=Tier.WARM, score=0, rule_tier=Tier.WARM, needs_review=True, confidence="low", engine="rules-only",
        reason=f"Automatic triage failed ({err_type}); routed to Warm for manual review",
        suggested_action="Review this lead manually", missing_info=["budget", "timeline", "scope"],
        error=err_type)
    draft = template_draft(lead, Tier.WARM, tags=[], missing=result.missing_info, hint="", profile=profile)
    draft_id = store.save_triage_and_draft(lead.id, result, draft, "template",
                                           {"tier": "Warm", "engine": "rules-only", "needs_review": True,
                                            "error": err_type})
    return Outcome(lead, result, draft_id, draft, "template")


def _notify_if_hot(outcome: Outcome, store: Store, alerts: "AlertDispatcher | None") -> None:
    """Alert AFTER everything is committed. Nothing in here may raise or change the outcome."""
    if alerts is None or outcome.triage.tier != Tier.HOT:
        return
    try:
        alerts.dispatch(outcome, store)
    except Exception as e:  # noqa: BLE001 - belt and braces: dispatch() is already defensive
        logger.error("alert dispatch crashed lead=%s error=%s", outcome.lead.id[:8], type(e).__name__)
        try:
            store.log("alert_failed", outcome.lead.id, None, stage="dispatch", error=type(e).__name__)
        except Exception:  # noqa: BLE001
            pass


def judge(lead: Lead, store: Store, llm: SafeLLM, profile: Profile = PROFILE,
          alerts: "AlertDispatcher | None" = None) -> Outcome:
    """Score + draft an already-saved lead. Falls back to manual review instead of raising on scoring errors.
    A Hot result triggers a (failure-isolated) alert once the triage and draft are safely committed."""
    try:
        outcome = _judge(lead, store, llm, profile)
    except Exception as e:  # noqa: BLE001
        logger.error("triage failed lead=%s error=%s", lead.id[:8], type(e).__name__)
        store.log("triage_failed", lead.id, error=type(e).__name__)
        outcome = _manual_review(lead, store, profile, type(e).__name__)
    _notify_if_hot(outcome, store, alerts)
    return outcome


def process(record: dict, source: str, store: Store, llm: SafeLLM, profile: Profile = PROFILE,
            alerts: "AlertDispatcher | None" = None) -> Outcome | None:
    """File/CLI path. Returns None for duplicates; raises ValueError for unusable input."""
    lead, created = ingest(record, source, store)
    if not created:
        store.log("duplicate_skipped", lead.id, source=source)
        return None
    return judge(lead, store, llm, profile, alerts)


def run_file(path: Path, store: Store, llm: SafeLLM, profile: Profile = PROFILE,
             alerts: "AlertDispatcher | None" = None):
    """-> (outcomes, notes). Bad records are logged and skipped; the batch always completes."""
    outcomes, notes = [], []
    for i, rec in enumerate(load_records(path), 1):
        try:
            out = process(rec, f"file:{path.name}", store, llm, profile, alerts)
            if out is None:
                notes.append(f"row {i}: duplicate skipped")
            else:
                outcomes.append(out)
        except ValueError as e:
            store.log("input_rejected", source=f"file:{path.name}", row=i, reason=str(e))
            notes.append(f"row {i}: rejected ({e})")
    return outcomes, notes


def recover_untriaged(store: Store, llm: SafeLLM, profile: Profile = PROFILE,
                      alerts: "AlertDispatcher | None" = None) -> int:
    """Triage any lead that was saved but never scored (crash, power loss, DB error). Safe to run any time."""
    leads = store.untriaged_leads()
    for lead in leads:
        store.log("recovery_started", lead.id)
        judge(lead, store, llm, profile, alerts)
    return len(leads)


def require_sendable(store: Store, draft_id: int):
    """THE gate. Returns the draft row only if a human approved EXACTLY the text that is stored right now.

    Used by `send_draft` and by `outbox.export_approved`. Nothing reachable from the webhook, the form adapter or the
    mailbox connector calls it (tests/test_connectors.py scans for that).
    """
    row = store.get_draft(draft_id)
    if row is None:
        raise KeyError(f"no draft with id {draft_id}")
    if row["status"] != DraftStatus.APPROVED.value:
        store.log("send_blocked", row["lead_id"], draft_id, status=row["status"])
        raise PermissionError(f"Draft {draft_id} is '{row['status']}'. Human approval is required before sending.")
    if not row["approved_hash"] or row["approved_hash"] != draft_hash(row["subject"], row["body"]):
        # The text is not what a human approved (edited or tampered with after approval): refuse.
        store.log("send_blocked", row["lead_id"], draft_id, status=row["status"], reason="content_changed_after_approval")
        raise PermissionError(f"Draft {draft_id} changed after it was approved. Review and approve it again.")
    return row


def send_draft(store: Store, draft_id: int) -> str:
    """The ONLY path to 'sent'. Refuses anything a human has not approved."""
    row = require_sendable(store, draft_id)
    # >>> Simulation only. Replace with SMTP / Gmail API once you want real sends, and keep require_sendable() above it. <<<
    store.set_status(draft_id, DraftStatus.SENT, note="simulated send (no outbound integration yet)")
    return row["email"] or "(no email on file)"
