"""Orchestration: load -> normalize -> rules -> LLM -> reconcile -> draft -> store.

v1 has NO outbound integration on purpose. `send_draft` is a gate + a simulation;
swap its body for SMTP / Gmail API only after approvals are wired up in your own workflow.
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path

from .config import PROFILE, Profile
from .db import Store
from .drafts import decline_hint, template_draft, validate_draft
from .llm import SafeLLM
from .models import DraftContent, DraftStatus, Lead, LLMTriage, TriageResult
from .normalize import normalize
from .rules import SKIP_LLM_KINDS, evaluate
from .triage import reconcile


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


def process(record: dict, source: str, store: Store, llm: SafeLLM, profile: Profile = PROFILE) -> Outcome | None:
    """Process one record. Returns None for duplicates; raises ValueError for unusable input."""
    lead = normalize(record, source)
    if store.lead_exists(lead.id):
        store.log("duplicate_skipped", lead.id, source=source)
        return None

    rules = evaluate(lead, profile)
    skip_llm = bool(rules.hard_kinds & SKIP_LLM_KINDS)

    if skip_llm:   # obvious spam / injection: no tokens spent, adversarial text never reaches a model
        llm_out, engine, err = None, "rules-only", None
    else:
        llm_out, engine, err = llm.triage(lead, rules)
        lead = _apply_fills(lead, llm_out)

    store.save_lead(lead)
    store.log("ingested", lead.id, source=source, channel=lead.channel, gaps=lead.data_gaps)

    result = reconcile(lead, rules, llm_out, engine, llm.model if engine == "llm" else None, err)
    store.save_triage(lead.id, result)
    store.log("triaged", lead.id, tier=result.tier.value, score=result.score, engine=engine,
              needs_review=result.needs_review, rule_tier=result.rule_tier.value,
              llm_tier=result.llm_tier.value if result.llm_tier else None, error=err)

    # ---- draft (always pending_approval) -----------------------------------
    hint = decline_hint(rules.hard_kinds, profile)
    tmpl = lambda: template_draft(lead, result.tier, tags=rules.scope_tags, missing=rules.missing_info,  # noqa: E731
                                  hint=hint, profile=profile)
    if skip_llm:
        draft, d_engine = tmpl(), "template"
    else:
        draft, d_engine, d_err = llm.draft(lead, result.tier, rules)
        problem = validate_draft(draft, profile) if d_engine == "llm" else None
        if problem:
            store.log("draft_rejected_by_guardrail", lead.id, problem=problem)
            draft, d_engine = tmpl(), "template-fallback"
        elif d_err:
            store.log("draft_llm_error", lead.id, error=d_err)

    draft_id = store.save_draft(lead.id, result.tier, draft, d_engine)
    store.log("draft_created", lead.id, draft_id, engine=d_engine, status=DraftStatus.PENDING.value)
    return Outcome(lead, result, draft_id, draft, d_engine)


def run_file(path: Path, store: Store, llm: SafeLLM, profile: Profile = PROFILE):
    """-> (outcomes, notes). Bad records are logged and skipped; the batch always completes."""
    outcomes, notes = [], []
    for i, rec in enumerate(load_records(path), 1):
        try:
            out = process(rec, f"file:{path.name}", store, llm, profile)
            if out is None:
                notes.append(f"row {i}: duplicate skipped")
            else:
                outcomes.append(out)
        except ValueError as e:
            store.log("input_rejected", source=f"file:{path.name}", row=i, reason=str(e))
            notes.append(f"row {i}: rejected ({e})")
    return outcomes, notes


def send_draft(store: Store, draft_id: int) -> str:
    """The ONLY path to 'sent'. Refuses anything a human has not approved."""
    row = store.get_draft(draft_id)
    if row is None:
        raise KeyError(f"no draft with id {draft_id}")
    if row["status"] != DraftStatus.APPROVED.value:
        store.log("send_blocked", row["lead_id"], draft_id, status=row["status"])
        raise PermissionError(f"Draft {draft_id} is '{row['status']}'. Human approval is required before sending.")
    # >>> v1: simulation only. Replace with SMTP / Gmail API once you want real sends. <<<
    store.set_status(draft_id, DraftStatus.SENT, note="simulated send (v1 has no outbound integration)")
    return row["email"] or "(no email on file)"
