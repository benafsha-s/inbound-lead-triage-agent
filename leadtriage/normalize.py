"""Stage 1: messy input (JSON/CSV/webhook dict) -> one validated `Lead`.

Design rules:
  * Never crash on a weird record. Missing/ambiguous fields become `None` + an entry in `data_gaps`.
  * Only a record with no message at all is rejected (there is nothing to triage).
  * Store the cleaned, truncated message, never the raw payload (data minimisation).
"""
from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timezone

from .config import FX_TO_USD, MAX_MESSAGE_CHARS
from .models import Lead

# --------------------------------------------------------------------------
# Field aliases: real-world forms/CSVs never agree on column names
# --------------------------------------------------------------------------
ALIASES: dict[str, tuple[str, ...]] = {
    "name": ("name", "full_name", "fullname", "contact_name", "from_name", "sender", "your_name"),
    "email": ("email", "e_mail", "email_address", "work_email", "contact_email", "from_email"),
    "company": ("company", "company_name", "organization", "organisation", "org", "business", "business_name"),
    "role": ("role", "title", "job_title", "position", "designation"),
    "channel": ("channel", "source", "inquiry_channel", "lead_source", "via", "medium"),
    "message": ("message", "msg", "body", "text", "inquiry", "enquiry", "details", "comments", "notes",
                "description", "project_details"),
    "budget": ("budget", "budget_range", "est_budget", "estimated_budget"),
    "timeline": ("timeline", "timeframe", "deadline", "when", "start_date", "urgency"),
}
_EMPTY = {"", "n/a", "n.a.", "na", "none", "null", "nil", "undefined", "-", "--", "unknown", "nan", "tbd",
          "to be decided", "not provided", "not applicable"}
# Unresolved template variables that form/automation tools sometimes send verbatim, e.g. {{contact.name}}
_PLACEHOLDER = re.compile(r"^\s*(?:\{\{.*\}\}|\$\{.*\}|<<.*>>|\[\[.*\]\]|%[A-Za-z_][\w.]*%)\s*$")

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "live.com", "icloud.com",
    "proton.me", "protonmail.com", "rediffmail.com", "aol.com", "mail.com", "gmx.com",
}
DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "guerrillamail.com", "10minutemail.com", "yopmail.com",
    "trashmail.com", "getnada.com", "sharklasers.com", "throwawaymail.com",
}

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def _key(k: object) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(k).strip().lower()).strip("_")


def _pick(rec: dict, field: str) -> str | None:
    """First usable value for a field, treated strictly as PLAIN TEXT: tags/scripts stripped,
    control chars removed, length capped. Blanks, 'null'/'N/A' and unresolved {{placeholders}} count as missing."""
    limit = MAX_MESSAGE_CHARS if field == "message" else 200
    for alias in ALIASES[field]:
        v = rec.get(alias)
        if v is None or _PLACEHOLDER.match(str(v)):
            continue
        if field == "email":  # keep "Name <a@b.com>" intact; the email regex extracts the address later
            s = re.sub(r"[\x00-\x1f\x7f]", " ", str(v)).strip()[:limit]
        else:
            s = clean_text(str(v), limit)
        if s and s.lower() not in _EMPTY:
            return s
    return None


def clean_text(s: str, limit: int = MAX_MESSAGE_CHARS) -> str:
    """Strip HTML/scripts/control chars, collapse whitespace, hard-truncate."""
    s = html.unescape(s)
    s = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", s)
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", s)
    return re.sub(r"\s+", " ", s).strip()[:limit]


# --------------------------------------------------------------------------
# Budget parsing: "$15,000-20,000", "₹6-8 lakh", "~$8k", "Rs. 5000", "4 lakh"
# --------------------------------------------------------------------------
_NUM = r"\d[\d,]*(?:\.\d+)?"
_CUR = r"(?:us\$|\$|₹|€|£|(?<![a-z])(?:rs\.?|inr|usd|eur|gbp)(?![a-z]))"
_CUR_WORD = r"(?:usd|inr|eur|gbp|dollars?|rupees?|rs)"
_MUL = r"(?:lakhs?|lacs?|crores?|cr|million|mn|thousand|k|m|l)"
_MULT = {
    "k": 1e3, "thousand": 1e3, "m": 1e6, "mn": 1e6, "million": 1e6,
    "l": 1e5, "lakh": 1e5, "lakhs": 1e5, "lac": 1e5, "lacs": 1e5,
    "cr": 1e7, "crore": 1e7, "crores": 1e7,
}
_INDIAN_MULT = {"lakh", "lakhs", "lac", "lacs", "cr", "crore", "crores"}

_MONEY = re.compile(
    rf"(?P<cur>{_CUR})?\s*(?P<n1>{_NUM})(?:\s*(?P<m1>{_MUL})\b)?"
    rf"(?:\s*(?:-|–|—|to)\s*(?:{_CUR})?\s*(?P<n2>{_NUM})(?:\s*(?P<m2>{_MUL})\b)?)?"
    rf"(?:\s*(?P<cur_after>{_CUR_WORD})\b)?",
    re.I,
)
_BARE = re.compile(rf"(?P<n>{_NUM})\s*(?P<m>k|thousand|m|million)\b", re.I)
_BUDGET_KW = re.compile(r"budget|spend|invest\w*|afford|allocat\w*|ballpark|(?:can|willing to|able to) pay|pay up to", re.I)


def _first_money(text: str) -> tuple[float, str] | None:
    for m in _MONEY.finditer(text):
        cur = (m.group("cur") or m.group("cur_after") or "").lower().rstrip(".")
        mult_word = (m.group("m1") or m.group("m2") or "").lower()  # "6-8 lakh" -> lakh applies to both
        if not cur and mult_word not in _INDIAN_MULT:
            continue  # a bare number is not money ("3 weeks", "2,000 orders")
        cur = cur or "inr"    # lakh/crore without a symbol means rupees
        usd = float(m.group("n1").replace(",", "")) * _MULT.get(mult_word, 1.0) * FX_TO_USD.get(cur, 1.0)
        return round(usd, 2), m.group(0).strip()
    return None


def _bare_amount(text: str) -> tuple[float | None, str] | None:
    """'10k' with no currency symbol. Rs 10k vs $10k is an 80x difference, so we do NOT guess:
    the amount is reported as unclear (usd=None) and the reviewer / Warm draft asks for it."""
    m = _BARE.search(text)
    return (None, m.group(0)) if m else None


def parse_budget(text: str | None, is_field: bool = False) -> tuple[float | None, str] | None:
    """Return (usd, matched_text), (None, matched_text) if an amount is present but its currency is unclear, or None.

    Message text only counts when a budget-ish word is nearby, so "$18/hour" in a vendor pitch
    or "we raised $2M" is not mistaken for the lead's budget.
    """
    if not text:
        return None
    if is_field:
        return _first_money(text) or _bare_amount(text)
    for kw in _BUDGET_KW.finditer(text):
        window = text[max(0, kw.start() - 60): kw.end() + 60]
        hit = _first_money(window) or _bare_amount(window)
        if hit:
            return hit
    return None


# --------------------------------------------------------------------------
# Timeline parsing -> urgency bucket
# --------------------------------------------------------------------------
_EXPLORATORY = re.compile(
    r"\b(no rush|not in a hurry|just (?:exploring|looking|browsing|curious)|exploring (?:options|ideas)|"
    r"researching|someday|eventually|down the line|no fixed timeline|not sure when|next year|"
    r"not (?:very |that |really |so )?urgent|no urgency|not in a rush|not time[- ]sensitive)\b", re.I)
_URGENT = re.compile(
    r"\b(asap|urgent(?:ly)?|immediately|right away|time[- ]sensitive|this week|next week|this month|next month|"
    r"end of (?:the |this )?month)\b", re.I)
_RELATIVE = re.compile(
    r"\b(?:within|in|over|next|by)\s+(?:the next\s+)?(\d{1,2})(?:\s*(?:-|to)\s*(\d{1,2}))?\s*(day|week|month)s?\b", re.I)
_DEFINED = re.compile(
    r"\b(q[1-4]|next quarter|this quarter|(?:by|in|before|from|starting)\s+"
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*)\b", re.I)
_UNIT_DAYS = {"day": 1, "week": 7, "month": 30}


def parse_timeline(text: str | None) -> tuple[str | None, str]:
    if not text:
        return None, "unknown"
    if (m := _EXPLORATORY.search(text)):
        return m.group(0), "exploratory"
    if (m := _URGENT.search(text)):
        return m.group(0), "urgent"
    if (m := _RELATIVE.search(text)):
        n = int(m.group(2) or m.group(1))
        days = n * _UNIT_DAYS[m.group(3).lower()]
        return m.group(0), ("urgent" if days <= 45 else "defined")
    if (m := _DEFINED.search(text)):
        return m.group(0), "defined"
    return None, "unknown"


# --------------------------------------------------------------------------
# Small heuristics for fields people forget to fill in
# --------------------------------------------------------------------------
_SIG = re.compile(
    r"(?i:\b(?P<role>(?:co-?)?founder|ceo|cto|coo|cmo|owner|director|head of [a-z]+|vp(?: of)? [a-z]+|"
    r"managing partner|principal|manager))\s*(?i:at|of|@|,)\s*"
    r"(?P<company>[A-Z][\w&.\-]*(?:\s+[A-Z][\w&.\-]*){0,3})"
)
_INTRO = re.compile(r"(?i:\b(?:my name is|this is|i am|i'm)\s+)(?P<name>[A-Z][a-z]+(?:\s[A-Z][a-z]+)?)")

_CHANNEL_HINTS = [
    ("linkedin", "linkedin"), ("whatsapp", "whatsapp"), ("wa.me", "whatsapp"), ("referr", "referral"),
    ("website", "website_form"), ("web form", "website_form"), ("contact form", "website_form"),
    ("form", "website_form"), ("email", "email"), ("mail", "email"), ("instagram", "social"),
    ("twitter", "social"), ("facebook", "social"), ("call", "phone"), ("phone", "phone"),
]


def _channel(raw: str | None) -> str:
    if not raw:
        return "unknown"
    low = raw.lower()
    return next((v for k, v in _CHANNEL_HINTS if k in low), "other")


def _parse_email(raw: str | None) -> tuple[str | None, str, bool]:
    """-> (email, email_type, was_invalid)"""
    if not raw:
        return None, "missing", False
    m = _EMAIL_RE.search(raw)
    if not m:
        return None, "missing", True
    email = m.group(0).lower()
    domain = email.split("@", 1)[1]
    if domain in DISPOSABLE_DOMAINS:
        return email, "disposable", False
    return email, ("free" if domain in FREE_EMAIL_DOMAINS else "business"), False


def lead_id(email: str | None, name: str | None, message: str) -> str:
    squashed = re.sub(r"\s+", " ", message.lower())
    basis = (email or name or "").lower() + "|" + squashed
    return hashlib.sha256(basis.encode()).hexdigest()[:12]


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------
def normalize(record: dict, source: str = "unknown") -> Lead:
    rec = {_key(k): v for k, v in record.items() if k is not None}

    raw_msg = _pick(rec, "message")
    if not raw_msg:
        raise ValueError("no message text to triage")
    message = clean_text(raw_msg)
    if not message:
        raise ValueError("message is empty after cleaning")

    email, email_type, email_invalid = _parse_email(_pick(rec, "email"))
    name, company, role = _pick(rec, "name"), _pick(rec, "company"), _pick(rec, "role")
    if not name and (m := _INTRO.search(message)):
        name = m.group("name")
    if (not company or not role) and (m := _SIG.search(message)):
        company = company or m.group("company").strip()
        role = role or m.group("role").strip()

    # Budget: explicit field first, then message text (context-gated)
    b_field = _pick(rec, "budget")
    hit = parse_budget(b_field, is_field=True) if b_field else None
    budget_text = b_field
    if hit is None:  # field missing/unreadable: look in the message (only near budget-ish words)
        hit = parse_budget(message)
        budget_text = hit[1] if hit else b_field
    budget_usd = hit[0] if hit else None

    # Timeline: explicit field first, then message
    t_field = _pick(rec, "timeline")
    t_text, urgency = parse_timeline(t_field)
    if urgency == "unknown":
        m_text, m_urg = parse_timeline(message)
        if m_urg != "unknown":
            t_text, urgency = m_text, m_urg
    timeline_text = t_text or t_field

    gaps = [f for f, v in (("name", name), ("email", email), ("company", company), ("role", role),
                           ("budget", budget_usd), ("timeline", None if urgency == "unknown" else urgency))
            if v is None]
    if email_invalid:
        gaps.append("email_invalid")
    channel = _channel(_pick(rec, "channel"))
    if channel == "unknown":
        gaps.append("channel")

    return Lead(
        id=lead_id(email, name, message),
        received_at=datetime.now(timezone.utc),
        source=source,
        channel=channel,
        name=name, email=email, email_type=email_type,
        company=company, role=role,
        message=message,
        budget_text=budget_text, budget_usd=budget_usd,
        timeline_text=timeline_text, timeline_urgency=urgency,
        data_gaps=gaps,
    )
