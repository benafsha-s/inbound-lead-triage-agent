"""Persistent daily cap on live LLM operations (survives restarts; resets at 00:00 UTC)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from .db import Store


def utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class LLMBudget:
    """One 'operation' = one triage call or one draft call (a lead normally uses two).

    SDK-level retries of failed requests and the single validation retry are not counted separately.
    """

    def __init__(self, db_path: str, cap: int, today: Callable[[], str] = utc_today):
        self.db_path, self.cap, self._today = db_path, cap, today
        Store(db_path).close()  # make sure the llm_usage table exists

    def reserve(self) -> bool:
        with Store(self.db_path, init_schema=False) as s:
            return s.reserve_llm_call(self._today(), self.cap)

    def used_today(self) -> int:
        with Store(self.db_path, init_schema=False) as s:
            return s.llm_calls_on(self._today())
