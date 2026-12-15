"""Pydantic schemas. One place to see every shape of data in the system."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Tier(str, Enum):
    HOT = "Hot"
    WARM = "Warm"
    LOW_FIT = "Low-Fit / Spam"


class DraftStatus(str, Enum):
    PENDING = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    SENT = "sent"


Channel = Literal[
    "website_form", "email", "linkedin", "whatsapp", "referral", "social", "phone", "other", "unknown"
]
Urgency = Literal["urgent", "defined", "exploratory", "unknown"]
EmailType = Literal["business", "free", "disposable", "missing"]


# --------------------------------------------------------------------------
# 1) Normalized lead
# --------------------------------------------------------------------------
class Lead(BaseModel):
    id: str                       # stable hash -> idempotent re-runs / webhook retries
    received_at: datetime
    source: str                   # e.g. "file:sample_leads.json" or "webhook"
    channel: Channel = "unknown"
    name: str | None = None
    email: str | None = None
    email_type: EmailType = "missing"
    company: str | None = None
    role: str | None = None
    message: str                  # cleaned + truncated, never the raw payload
    budget_text: str | None = None
    budget_usd: float | None = None
    timeline_text: str | None = None
    timeline_urgency: Urgency = "unknown"
    data_gaps: list[str] = Field(default_factory=list)  # what we could not find

    @property
    def first_name(self) -> str | None:
        return self.name.split()[0] if self.name and self.name.strip() else None


# --------------------------------------------------------------------------
# 2) Deterministic rule engine output
# --------------------------------------------------------------------------
class Signal(BaseModel):
    key: str
    points: int = 0
    reason: str                   # human-readable, shown in the UI and the DB


class RuleResult(BaseModel):
    score: int
    tier: Tier
    signals: list[Signal]         # soft signals (positive, negative and zero-point "gaps")
    hard_flags: list[Signal]      # automatic disqualifiers
    missing_info: list[str]       # keys: budget | timeline | scope
    scope_tags: list[str]
    budget_ok: bool = False

    @property
    def hard_kinds(self) -> set[str]:
        return {s.key for s in self.hard_flags}


# --------------------------------------------------------------------------
# 3) LLM-facing structured outputs (flat on purpose: simple JSON schema)
# --------------------------------------------------------------------------
class LLMTriage(BaseModel):
    tier: Literal["Hot", "Warm", "Low-Fit / Spam"] = Field(
        description="Hot = clear fit + intent + budget/timeline. Warm = plausible but details missing. "
        "Low-Fit / Spam = spam, vendor pitch, job seeker, free work, or budget far too low."
    )
    reasons: list[str] = Field(
        min_length=1, max_length=4,
        description="1-4 plain-language reasons (<25 words each) citing evidence from the lead.",
    )
    confidence: Literal["low", "medium", "high"]
    scope_summary: str = Field(max_length=200, description="One line: what the lead wants.")
    # Optional fill-ins (cosmetic only: they never change the deterministic score)
    name: str | None = Field(default=None, max_length=80)
    company: str | None = Field(default=None, max_length=80)
    role: str | None = Field(default=None, max_length=80)


class DraftContent(BaseModel):
    subject: str = Field(max_length=120)
    body: str = Field(max_length=1500, description="Plain-text email body, signed with the sender name.")


# --------------------------------------------------------------------------
# 4) Final triage decision (what we store + show)
# --------------------------------------------------------------------------
class TriageResult(BaseModel):
    tier: Tier
    score: int
    reason: str                   # the human-readable "why"
    ai_note: str | None = None    # the LLM's independent opinion (if any)
    rule_tier: Tier
    llm_tier: Tier | None = None
    confidence: Literal["low", "medium", "high"] = "medium"
    needs_review: bool = False    # rules and AI disagreed, or AI was unsure
    engine: Literal["llm", "mock", "mock-fallback", "rules-only"] = "mock"
    model: str | None = None
    suggested_action: str
    scope_summary: str | None = None
    missing_info: list[str] = Field(default_factory=list)
    signals: list[Signal] = Field(default_factory=list)
    scope_tags: list[str] = Field(default_factory=list)   # fixed vocabulary only (safe to show in alerts); not persisted
    error: str | None = None
