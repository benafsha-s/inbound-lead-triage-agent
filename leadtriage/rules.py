"""Stage 2: deterministic, explainable rule engine.

Every point added or removed comes with a human-readable reason, so the final
"why" is never a black box. The LLM gives an independent second opinion later;
this module is the source of truth for hard disqualifiers.
"""
from __future__ import annotations

import re

from .config import (HARD_LOW_BUDGET_RATIO, HOT_MIN_SCORE, LOW_MAX_SCORE, PROFILE,
                     SOFT_LOW_BUDGET_RATIO, Profile)
from .models import Lead, RuleResult, Signal, Tier

# ---- Points (the whole rubric in one place) --------------------------------
PTS = {
    "budget_ok": 3,        # stated budget >= minimum
    "budget_slightly_low": -1,   # 50-100% of minimum: maybe a smaller first phase
    "budget_low": -3,      # 15-50% of minimum
    "timeline_urgent": 2,  # <= ~6 weeks / ASAP
    "timeline_defined": 1, # a quarter / month / date
    "timeline_exploring": -1,
    "scope_specific": 2,   # >= 2 distinct service areas mentioned
    "scope_partial": 1,    # exactly 1
    "decision_maker": 1,
    "company_known": 1,
    "all_caps": -1,
    "generic_greeting": -1,
}

# ---- Scope: which of OUR service areas does the message touch? -------------
SERVICE_TAGS: dict[str, re.Pattern] = {k: re.compile(v, re.I) for k, v in {
    "automation": r"automat",
    "CRM": r"\bcrm\b|hubspot|salesforce|zoho|pipedrive",
    "website": r"website|web ?site|landing page|web ?app|e-?commerce|shopify|woocommerce",
    "integration": r"integrat|\bapi\b|webhook|zapier|n8n|make\.com",
    "AI": r"\bai\b|chatbot|\bllm\b|\bgpt\b|ai agent",
    "dashboard": r"dashboard|reporting|analytics",
    "product build": r"\bmvp\b|prototype|saas|mobile app|\bios\b|android",
    "data": r"data pipeline|\betl\b|scrap(?:e|ing)|database",
}.items()}

DECISION_MAKER = re.compile(
    r"\b(founder|co-?founder|ceo|cto|coo|cmo|cfo|chief|owner|proprietor|director|head of|vp|"
    r"vice president|president|partner|principal|managing)\b", re.I)

# ---- Hard disqualifiers: key -> (label, patterns) -------------------------
_HARD_RAW: dict[str, tuple[str, list[str]]] = {
    "prompt_injection": ("Prompt-injection attempt", [
        r"ignore (?:all |any )?(?:previous|prior|above) (?:instructions|prompts?)",
        r"disregard (?:the )?(?:above|previous)", r"system prompt", r"<\s*system\s*>",
        r"(?:mark|classify|label|rate) (?:me|this|it|this lead) as (?:hot|high)"]),
    "spam": ("Spam / SEO / scam pattern", [
        r"\bbacklinks?\b", r"\bguest post", r"\bseo (?:services|packages?|audit|expert)",
        r"first page of google|rank(?:ing)? #?1 on google", r"\b(?:crypto|bitcoin|forex|casino|betting)\b",
        r"\bclick (?:here|the link|below)\b", r"\b(?:limited[- ]time|exclusive) offer\b",
        r"\b(?:buy|get) (?:real )?(?:followers|likes|views)\b", r"\bcongratulations\b.{0,40}\b(?:won|winner|selected)\b",
        r"\bunsubscribe\b", r"\b100% guaranteed\b", r"\bearn \$?\d+.{0,20}(?:per|a) (?:day|week)\b"]),
    "vendor_pitch": ("Vendor solicitation, not a buyer", [
        r"\bour (?:agency|company|team|firm) (?:offers?|provides?|specializes?|can help you)",
        r"\bwe (?:offer|provide|specialize in) [^.]{0,60}(?:services|solutions|packages|developers)",
        r"\bpartnership opportunit", r"\bwhite[- ]?label (?:development|partner)", r"\boutsourc(?:e|ing) (?:your|to us)",
        r"\b(?:schedule|book) a (?:quick )?demo of our"]),
    "free_work": ("Asks for free or unpaid work", [
        r"\b(?:for|at) free\b", r"\bunpaid\b", r"\bno budget\b(?! (?:constraints?|limit|cap))", r"\bzero budget\b",
        r"\bequity[- ]only\b", r"\bpro bono\b", r"\bpay(?:ment)? (?:in|with) exposure\b", r"\bfree of cost\b"]),
    "job_seeker": ("Job / internship seeker", [
        r"\blooking for (?:a )?(?:job|internship)", r"\bmy (?:resume|cv)\b", r"\binternships?\b",
        r"\bapply(?:ing)? for (?:the )?(?:position|role|job)\b", r"\bopen positions?\b"]),
    "student_project": ("Student / academic project", [
        r"\b(?:student|college|university|class|final[- ]year|academic|mini|fest) ?(?:project)\b", r"\bassignment\b",
        r"\bthesis\b", r"\bcapstone\b"]),
}
HARD_PATTERNS = {k: (label, [re.compile(p, re.I) for p in pats]) for k, (label, pats) in _HARD_RAW.items()}

# If any of these fire we don't even send the text to an LLM (cost + injection safety).
SKIP_LLM_KINDS = {"prompt_injection", "spam", "link_spam", "disposable_email"}

_URL_RE = re.compile(r"https?://|www\.", re.I)
_GENERIC_GREETING = re.compile(r"\bdear (?:sir|madam|sir/madam|sir or madam)\b", re.I)


def evaluate(lead: Lead, profile: Profile = PROFILE) -> RuleResult:
    text = " ".join(filter(None, [lead.message, lead.budget_text, lead.timeline_text]))
    # Prompt-injection is scanned in EVERY free-text field, because name/company/role also reach the model.
    all_text = " ".join(filter(None, [lead.name, lead.company, lead.role, text]))
    hard: list[Signal] = []
    soft: list[Signal] = []
    floor = profile.min_budget_usd

    # ---- 1) Hard disqualifiers ---------------------------------------------
    for key, (label, patterns) in HARD_PATTERNS.items():
        scan = all_text if key == "prompt_injection" else text
        for pat in patterns:
            if (m := pat.search(scan)):
                hard.append(Signal(key=key, reason=f"{label} (matched '{m.group(0).strip()[:40]}')"))
                break
    if lead.email_type == "disposable":
        hard.append(Signal(key="disposable_email", reason="Disposable email domain"))
    if len(_URL_RE.findall(lead.message)) >= 3:
        hard.append(Signal(key="link_spam", reason="Message contains 3+ links"))

    ratio = lead.budget_usd / floor if lead.budget_usd is not None else None
    if ratio is not None and ratio < HARD_LOW_BUDGET_RATIO:
        hard.append(Signal(key="budget_far_below_min",
                           reason=f"Budget ≈ ${lead.budget_usd:,.0f} is far below the ${floor:,.0f} minimum"))

    # ---- 2) Soft signals (each one explains itself) ------------------------
    if ratio is None:
        if lead.budget_text:
            soft.append(Signal(key="budget_unclear",
                               reason=f"Budget given ('{lead.budget_text}') but amount/currency unclear"))
        else:
            soft.append(Signal(key="budget_missing", reason="No budget stated"))
    elif ratio >= 1:
        soft.append(Signal(key="budget_ok", points=PTS["budget_ok"],
                           reason=f"Budget ≈ ${lead.budget_usd:,.0f} ('{lead.budget_text}') meets the ${floor:,.0f} minimum"))
    elif ratio >= SOFT_LOW_BUDGET_RATIO:
        soft.append(Signal(key="budget_slightly_low", points=PTS["budget_slightly_low"],
                           reason=f"Budget ≈ ${lead.budget_usd:,.0f} is a bit under the ${floor:,.0f} minimum (smaller first phase?)"))
    elif ratio >= HARD_LOW_BUDGET_RATIO:
        soft.append(Signal(key="budget_low", points=PTS["budget_low"],
                           reason=f"Budget ≈ ${lead.budget_usd:,.0f} is well under the ${floor:,.0f} minimum"))

    t = lead.timeline_text
    if lead.timeline_urgency == "urgent":
        soft.append(Signal(key="timeline_urgent", points=PTS["timeline_urgent"], reason=f"Urgent timeline ('{t}')"))
    elif lead.timeline_urgency == "defined":
        soft.append(Signal(key="timeline_defined", points=PTS["timeline_defined"], reason=f"Defined timeline ('{t}')"))
    elif lead.timeline_urgency == "exploratory":
        soft.append(Signal(key="timeline_exploring", points=PTS["timeline_exploring"], reason=f"Only exploring ('{t}')"))
    else:
        soft.append(Signal(key="timeline_missing", reason="No timeline given"))

    tags = [tag for tag, pat in SERVICE_TAGS.items() if pat.search(lead.message)]
    if len(tags) >= 2:
        soft.append(Signal(key="scope_specific", points=PTS["scope_specific"], reason=f"Specific scope ({', '.join(tags)})"))
    elif len(tags) == 1:
        soft.append(Signal(key="scope_partial", points=PTS["scope_partial"], reason=f"Scope only partly clear (mentions {tags[0]})"))
    else:
        soft.append(Signal(key="scope_missing", reason="Scope unclear: no concrete deliverable mentioned"))

    if lead.role and DECISION_MAKER.search(lead.role):
        soft.append(Signal(key="decision_maker", points=PTS["decision_maker"], reason=f"Decision-maker role ({lead.role})"))
    if lead.company:
        soft.append(Signal(key="company_known", points=PTS["company_known"], reason=f"Identifiable company ({lead.company})"))

    letters = [c for c in lead.message if c.isalpha()]
    if len(letters) >= 20 and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        soft.append(Signal(key="all_caps", points=PTS["all_caps"], reason="Message is mostly ALL CAPS"))
    if _GENERIC_GREETING.search(lead.message):
        soft.append(Signal(key="generic_greeting", points=PTS["generic_greeting"], reason="Generic 'Dear Sir/Madam' greeting"))

    # ---- 3) Decide ---------------------------------------------------------
    score = sum(s.points for s in soft)
    budget_ok = ratio is not None and ratio >= 1
    urgent = lead.timeline_urgency == "urgent"

    if hard or score <= LOW_MAX_SCORE:
        tier = Tier.LOW_FIT
    elif score >= HOT_MIN_SCORE and (budget_ok or urgent):  # gate: never Hot on vibes alone
        tier = Tier.HOT
    else:
        tier = Tier.WARM

    missing = [k for k, absent in (
        ("budget", ratio is None),
        ("timeline", lead.timeline_urgency == "unknown"),
        ("scope", len(tags) < 2),
    ) if absent]

    return RuleResult(score=score, tier=tier, signals=soft, hard_flags=hard,
                      missing_info=missing, scope_tags=tags, budget_ok=budget_ok)
