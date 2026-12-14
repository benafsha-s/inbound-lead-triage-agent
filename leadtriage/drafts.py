"""Reply drafts: deterministic templates (used in mock/fallback mode) + a safety validator for LLM drafts.

Nothing in this module sends anything. Drafts are stored as `pending_approval`.
"""
from __future__ import annotations

import re

from .config import PROFILE, Profile
from .models import DraftContent, Lead, Tier

_QUESTIONS = {
    "budget": "Do you have a rough budget range in mind for this project?",
    "timeline": "When would you ideally like this live (or at least started)?",
    "scope": "What's the main problem you want solved, and what would success look like?",
}
ASK_LABELS = {"budget": "a rough budget range", "timeline": "desired timing", "scope": "scope / what success looks like"}

_DECLINE_HINTS = {
    "budget_far_below_min": "our projects usually start around ${floor:,.0f}",
    "free_work": "we only take on paid client work",
    "student_project": "we focus on commercial client projects",
    "job_seeker": "we can't take applications through this channel",
    "vendor_pitch": "we're not looking for new vendors right now",
}


def decline_hint(hard_kinds: set[str], profile: Profile = PROFILE) -> str:
    for kind, hint in _DECLINE_HINTS.items():
        if kind in hard_kinds:
            return hint.format(floor=profile.min_budget_usd)
    return "our current focus is a bit different"


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def template_draft(lead: Lead, tier: Tier, *, tags: list[str], missing: list[str], hint: str,
                   profile: Profile = PROFILE) -> DraftContent:
    hi = f"Hi {lead.first_name or 'there'},"
    sign = f"{profile.sender_name}\n{profile.business_name}"

    if tier == Tier.HOT:
        fit = f"{_join(tags[:3])} work is a good match for what we do at {profile.business_name}." if tags \
            else f"This looks like a good match for what we do at {profile.business_name}."
        fit = fit[0].upper() + fit[1:]
        ask = ""
        if "budget" in missing:
            ask = "\nIf you can share a rough budget range beforehand, that will make the call more useful.\n"
        elif "timeline" in missing:
            ask = "\nIt would also help to know your ideal start date.\n"
        body = (f"{hi}\n\nThanks for the detailed note. {fit}\n\n"
                f"The quickest next step is a 20-30 minute intro call to confirm scope, timeline and a realistic "
                f"investment range. You can grab a slot here: {profile.booking_link}\n{ask}\n"
                f"Looking forward to it,\n{sign}")
        return DraftContent(subject="Re: your inquiry - let's set up a quick call", body=body)

    if tier == Tier.WARM:
        qs = [_QUESTIONS[k] for k in missing if k in _QUESTIONS][:3] or \
            ["Could you share a bit more about your business and what prompted this?"]
        numbered = "\n".join(f"{i}. {q}" for i, q in enumerate(qs, 1))
        body = (f"{hi}\n\nThanks for getting in touch with {profile.business_name}. "
                f"To point you in the right direction, a few quick questions:\n\n{numbered}\n\n"
                f"Once I have those I can suggest next steps. If it's easier to talk it through, "
                f"you can book a short call here: {profile.booking_link}\n\nBest,\n{sign}")
        return DraftContent(subject="Re: your inquiry - a few quick questions", body=body)

    body = (f"{hi}\n\nThank you for thinking of {profile.business_name}. Based on what you've shared, "
            f"we're not the right fit right now ({hint}).\n\n"
            f"In case it helps, here's a starting point: {profile.resources_link}\n\n"
            f"Wishing you the best,\n{sign}")
    return DraftContent(subject="Re: your inquiry", body=body)


# --------------------------------------------------------------------------
# Guardrail: never let an LLM draft introduce links we didn't approve
# --------------------------------------------------------------------------
_URL = re.compile(r"https?://[^\s)>\]]+", re.I)


_JUNK = re.compile(r"\b(?:None|null|undefined|NaN)\b|\{\{|\}\}|\{[a-z_ ]+\}|\[(?:first ?name|name|company|your name)\]")


def validate_draft(content: DraftContent, profile: Profile = PROFILE) -> str | None:
    """Return an error string if the draft breaks a rule, else None."""
    if not content.body.strip() or not content.subject.strip():
        return "empty subject or body"
    if _JUNK.search(content.subject) or _JUNK.search(content.body):
        return "draft contains a null/None value or an unfilled placeholder"
    allowed = (profile.booking_link, profile.resources_link)
    for url in _URL.findall(content.body):
        url = url.rstrip(".,;:!?")
        if not any(url.startswith(a) for a in allowed):
            return f"unapproved link in draft: {url[:60]}"
    return None
