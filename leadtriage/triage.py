"""Stage 3: combine the deterministic rules with the LLM's independent opinion.

Policy (simple enough to explain in one breath):
  1. Hard rule hit (spam, vendor pitch, free work, injection...)  -> Low-Fit. The LLM cannot overrule it.
  2. Rules and LLM agree                                          -> that tier.
  3. Rules and LLM disagree                                       -> Warm + `needs_review`.
     (never auto-escalate to Hot, never auto-decline a possibly real lead)
  4. Hot with low LLM confidence                                  -> downgraded to Warm + `needs_review`.
"""
from __future__ import annotations

from .models import LLMTriage, Lead, RuleResult, Tier, TriageResult

_NO_REPLY_KINDS = {"prompt_injection", "spam", "link_spam", "disposable_email"}


def suggested_action(tier: Tier, rules: RuleResult) -> str:
    if tier == Tier.HOT:
        return "Approve booking draft and reply today"
    if tier == Tier.WARM:
        return "Send clarifying questions"
    if rules.hard_kinds & _NO_REPLY_KINDS:
        return "Archive: likely spam, no reply recommended"
    return "Send polite decline (optional)"


def build_reason(tier: Tier, rules: RuleResult) -> str:
    if rules.hard_flags:
        parts = [s.reason for s in rules.hard_flags[:2]]
    else:
        pos = sorted((s for s in rules.signals if s.points > 0), key=lambda s: -s.points)
        neg = [s for s in rules.signals if s.points < 0]
        gaps = [s for s in rules.signals if s.points == 0]
        parts = [s.reason for s in pos][:4] + [s.reason for s in neg][:2]
        if tier != Tier.HOT:
            parts += [s.reason for s in gaps][:2]
    return "; ".join(parts) or "Not enough information to judge fit"


def reconcile(lead: Lead, rules: RuleResult, llm_out: LLMTriage | None, engine: str,
              model: str | None = None, error: str | None = None) -> TriageResult:
    llm_tier = Tier(llm_out.tier) if llm_out else None
    tier, needs_review, notes = rules.tier, False, []

    if rules.hard_flags:
        tier = Tier.LOW_FIT
        if llm_tier and llm_tier != Tier.LOW_FIT:
            needs_review = True
            notes.append("AI disagreed with a hard rule; kept Low-Fit but flagged")
    elif llm_tier and llm_tier != rules.tier:
        tier, needs_review = Tier.WARM, True
        notes.append(f"Rules said {rules.tier.value}, AI said {llm_tier.value}: routed to Warm for review")

    if tier == Tier.HOT and llm_out and llm_out.confidence == "low":
        tier, needs_review = Tier.WARM, True
        notes.append("Low AI confidence: not auto-promoted to Hot")

    reason = build_reason(tier, rules)
    if notes:
        reason += " | " + "; ".join(notes)

    if needs_review:
        confidence = "low"
    elif llm_out:
        confidence = llm_out.confidence
    else:
        confidence = "high" if rules.hard_flags else "medium"

    return TriageResult(
        tier=tier, score=rules.score, reason=reason,
        ai_note="; ".join(llm_out.reasons[:2]) if (llm_out and engine == "llm") else None,  # mock output is not "AI"
        rule_tier=rules.tier, llm_tier=llm_tier, confidence=confidence, needs_review=needs_review,
        engine=engine, model=model, suggested_action=suggested_action(tier, rules),
        scope_summary=llm_out.scope_summary if llm_out else lead.message[:120],
        missing_info=rules.missing_info, signals=rules.signals + rules.hard_flags, scope_tags=rules.scope_tags,
        error=error,
    )
