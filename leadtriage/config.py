"""Central configuration: business profile + rubric thresholds.

Everything you'd tune for a different client lives here (or in .env).
"""
from __future__ import annotations

import getpass
import os
from dataclasses import dataclass

try:  # optional dependency
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


@dataclass(frozen=True)
class Profile:
    """Who we are replying as. Used in prompts, templates and scoring."""

    business_name: str
    sender_name: str
    booking_link: str
    resources_link: str
    min_budget_usd: float
    services: tuple[str, ...]


def load_profile() -> Profile:
    return Profile(
        business_name=os.getenv("BUSINESS_NAME", "Acme Digital Studio"),
        sender_name=os.getenv("SENDER_NAME", "Alex"),
        booking_link=os.getenv("BOOKING_LINK", "https://cal.com/your-handle/intro-call"),
        resources_link=os.getenv("RESOURCES_LINK", "https://example.com/resources"),
        min_budget_usd=float(os.getenv("MIN_BUDGET_USD", "2000")),
        services=(
            "workflow automation",
            "CRM setup & integrations",
            "websites & web apps",
            "dashboards & reporting",
            "AI assistants & chatbots",
        ),
    )


def _num(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return float(default)


def _reviewer() -> str:
    """Recorded in the audit trail next to every edit / approval. Override with REVIEWER_NAME."""
    name = os.getenv("REVIEWER_NAME", "").strip()
    if name:
        return name[:60]
    try:
        return getpass.getuser()[:60]
    except Exception:  # noqa: BLE001 - some service accounts have no username
        return "unknown"


PROFILE = load_profile()
REVIEWER = _reviewer()
DB_PATH = os.getenv("DB_PATH", "leads.db")
MODEL = os.getenv("LEAD_AGENT_MODEL", "claude-haiku-5-5")

# ---- LLM cost controls ------------------------------------------------------
LLM_DAILY_CAP = int(_num("LLM_DAILY_CAP", 200))   # model operations per UTC day (one lead ~ 2: triage + draft)
LLM_TIMEOUT_S = _num("LLM_TIMEOUT_S", 15)         # per API call; on timeout we fall back to offline rules

# ---- Rubric thresholds (see README for the full table) --------------------
HOT_MIN_SCORE = 5            # score >= this (plus a budget/urgency gate) -> Hot
LOW_MAX_SCORE = -1           # score <= this -> Low-Fit
HARD_LOW_BUDGET_RATIO = 0.15  # budget < 15% of floor -> automatic Low-Fit
SOFT_LOW_BUDGET_RATIO = 0.50  # budget 50-100% of floor -> mild penalty (smaller phase may fit)

# ---- Data-handling limits --------------------------------------------------
MAX_MESSAGE_CHARS = 4000      # we never store or send more than this per lead (webhook rejects longer with 413)

# Rough static FX (to USD) so "₹6 lakh" can be compared with a USD floor.
# Good enough for qualification; replace with a live rate if you need precision.
FX_TO_USD = {
    "$": 1.0, "us$": 1.0, "usd": 1.0, "dollar": 1.0, "dollars": 1.0,
    "₹": 0.012, "rs": 0.012, "inr": 0.012, "rupee": 0.012, "rupees": 0.012,
    "€": 1.08, "eur": 1.08,
    "£": 1.27, "gbp": 1.27,
}
