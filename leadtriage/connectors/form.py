"""Website Form Adapter: turns an untrusted JSON form submission into a record that is safe to ingest.

Rules (strictest first):
  1. INTERNAL-CONTROL FIELDS ARE REFUSED, not ignored. A payload that contains a key such as `approved`, `status`,
     `tier`, `score`, `draft_id`, `auto_send`, `needs_review` ... (at any nesting depth, in any spelling: Draft-Status,
     isApproved, approved_by) is rejected with 422 and an audit row. Real forms never send these; anyone who does is
     probing for a way to skip human approval.
  2. ALLOWLIST. Only fields the lead normalizer understands (name, email, company, role, message, budget, timeline and their
     aliases) survive. Every other field (utm_*, captcha tokens, hidden CRM ids ...) is dropped; with strict_fields=True
     it is refused instead.
  3. BOUNDED. More than 500 keys, nesting deeper than 5, or a 200+ item array is refused (422 payload_too_complex): a scan
     that quietly gave up could be dodged by padding.
  4. PLAIN TEXT ONLY. Only scalar string/number values are kept; objects, arrays and booleans are ignored. Messages over the
     limit are refused with 413, other fields are truncated.
  5. The `channel` is set by US ("website_form"). A caller cannot choose it.

Nothing in this module (or its caller in the webhook) can approve, edit or send a draft: the worst a payload can do
is create one lead with one pending_approval draft.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..normalize import ALIASES, _key
from .base import IntakeRejected

CHANNEL_VALUE = "website_form"

# Canonical -> aliases that a website form is allowed to use. `channel` is intentionally absent (server-controlled).
ALLOWED_ALIASES: dict[str, frozenset[str]] = {
    canon: frozenset(aliases) for canon, aliases in ALIASES.items() if canon != "channel"
}
ALLOWED_KEYS: frozenset[str] = frozenset().union(*ALLOWED_ALIASES.values())
_MESSAGE_KEYS = ALLOWED_ALIASES["message"]

# Tokens (after splitting snake_case, kebab-case and camelCase) that mean "internal state / control".
FORBIDDEN_TOKENS = frozenset({
    "approved", "approve", "approval", "approvals", "tier", "status", "score", "reviewer", "reviewed", "sent",
    "draft", "drafts", "engine", "triage", "verdict", "hot", "admin", "override", "bypass", "autosend",
})
# Whole keys (normalized) that are forbidden even though no single token is.
FORBIDDEN_KEYS = frozenset({
    "lead_id", "leadid", "needs_review", "needsreview", "auto_send", "send_now", "sendnow", "send_email",
    "skip_review", "force_tier", "rule_tier", "llm_tier", "is_admin", "isadmin", "requires_approval",
})
FORBIDDEN_PREFIXES = ("auto_", "force_", "skip_", "internal_")

_TOKEN = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
MAX_KEYS_SCANNED = 500
MAX_DEPTH = 5


@dataclass
class FormSubmission:
    record: dict[str, str]                       # allowlisted plain-text fields + channel, ready for pipeline.ingest
    dropped: int = 0                             # top-level fields that were not on the allowlist
    ignored_non_scalar: int = 0                  # allowlisted names with an object/array/bool value
    forbidden: tuple[str, ...] = field(default_factory=tuple)   # always empty on success


def _tokens(raw: str) -> set[str]:
    return {t.lower() for t in _TOKEN.findall(str(raw))}


def forbidden_reason(raw_key: object) -> str | None:
    """-> a short label from OUR vocabulary if `raw_key` is an internal-control field name, else None.
    The label is what gets logged, never the attacker's string."""
    if not isinstance(raw_key, str):
        return None
    norm = _key(raw_key)
    if norm in FORBIDDEN_KEYS:
        return norm
    if norm.startswith(FORBIDDEN_PREFIXES):
        return norm.split("_", 1)[0] + "_*"
    hit = _tokens(raw_key) & FORBIDDEN_TOKENS
    if hit:
        return sorted(hit)[0]
    # glued lowercase variants such as "isapproved" / "draftstatus" (no separators to split on)
    glued = norm.replace("_", "")
    for tok in ("approv", "draftid", "draftstatus", "needsreview", "autosend"):   # not "tier": it would hit "frontier"
        if tok in glued:
            return tok
    return None


def _collect_keys(obj: object) -> tuple[list, bool]:
    """-> (every key at any depth, exhausted). `exhausted` means the payload is bigger/deeper than any real form
    (more than MAX_KEYS_SCANNED keys, nesting deeper than MAX_DEPTH, or an array of 200+ items); it is then refused, because
    a scan that gave up early could be dodged by padding."""
    keys: list = []
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            if depth > MAX_DEPTH:
                return keys, True
            for k, v in cur.items():
                if len(keys) >= MAX_KEYS_SCANNED:
                    return keys, True
                keys.append(k)
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            if depth > MAX_DEPTH or len(cur) > 200:
                return keys, True
            stack.extend((v, depth + 1) for v in cur)
    return keys, False


def sanitize_form(obj: object, *, max_message_chars: int = 4000, max_field_chars: int = 300,
                  strict_fields: bool = False) -> FormSubmission:
    """-> FormSubmission, or raises IntakeRejected (400 invalid_payload / 413 message_too_long / 422 forbidden_field|unknown_field)."""
    if not isinstance(obj, dict):
        raise IntakeRejected(400, "invalid_payload")

    keys, exhausted = _collect_keys(obj)
    bad = sorted({lbl for k in keys if (lbl := forbidden_reason(k))})
    if bad:
        raise IntakeRejected(422, "forbidden_field", fields=bad[:8])
    if exhausted:
        raise IntakeRejected(422, "payload_too_complex")

    record: dict[str, str] = {}
    dropped = non_scalar = 0
    for k, v in obj.items():          # bounded: _collect_keys already refused anything with > MAX_KEYS_SCANNED keys
        if not isinstance(k, str):
            continue
        key = _key(k)[:64]
        if key not in ALLOWED_KEYS:
            if strict_fields:
                raise IntakeRejected(422, "unknown_field")
            dropped += 1
            continue
        if isinstance(v, bool) or not isinstance(v, (str, int, float)):
            non_scalar += 1
            continue
        text = str(v)
        if key in _MESSAGE_KEYS:
            if len(text) > max_message_chars:
                raise IntakeRejected(413, "message_too_long")
        else:
            text = text[:max_field_chars]
        record.setdefault(key, text)                 # first occurrence wins
    record["channel"] = CHANNEL_VALUE                # ours, never the caller's
    return FormSubmission(record, dropped, non_scalar)
