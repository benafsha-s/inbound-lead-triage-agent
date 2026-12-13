"""SQLite persistence + append-style audit log. Standard library only.

Tables: leads -> triage (1:1) -> drafts (1:n) ; audit_log records every state change.
Status flow for drafts is enforced here, not in the UI:
    pending_approval -> approved -> sent
    pending_approval -> rejected        (approved -> rejected also allowed: revoke)
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from .models import DraftContent, DraftStatus, Lead, Tier, TriageResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS leads (
  id TEXT PRIMARY KEY,
  received_at TEXT NOT NULL,
  source TEXT, channel TEXT,
  name TEXT, email TEXT, email_type TEXT, company TEXT, role TEXT,
  message TEXT NOT NULL,                 -- cleaned + truncated, never the raw payload
  budget_text TEXT, budget_usd REAL,
  timeline_text TEXT, timeline_urgency TEXT,
  data_gaps TEXT                         -- JSON list
);
CREATE TABLE IF NOT EXISTS triage (
  lead_id TEXT PRIMARY KEY REFERENCES leads(id) ON DELETE CASCADE,
  tier TEXT NOT NULL, score INTEGER, reason TEXT, ai_note TEXT,
  rule_tier TEXT, llm_tier TEXT, confidence TEXT, needs_review INTEGER,
  engine TEXT, model TEXT, suggested_action TEXT, scope_summary TEXT,
  signals TEXT,                          -- JSON list of {key, points, reason}
  error TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS drafts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  lead_id TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
  tier TEXT, subject TEXT, body TEXT,
  status TEXT NOT NULL DEFAULT 'pending_approval',
  engine TEXT, created_at TEXT, reviewed_at TEXT, reviewer_note TEXT, sent_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, event TEXT NOT NULL,
  lead_id TEXT, draft_id INTEGER, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_drafts_status ON drafts(status);
CREATE INDEX IF NOT EXISTS idx_audit_lead ON audit_log(lead_id);
"""

TRANSITIONS = {
    DraftStatus.PENDING.value: {DraftStatus.APPROVED.value, DraftStatus.REJECTED.value},
    DraftStatus.APPROVED.value: {DraftStatus.SENT.value, DraftStatus.REJECTED.value},
    DraftStatus.REJECTED.value: set(),
    DraftStatus.SENT.value: set(),
}

_TIER_ORDER = "CASE t.tier WHEN 'Hot' THEN 0 WHEN 'Warm' THEN 1 ELSE 2 END"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str = "leads.db"):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)

    # ---- audit ----------------------------------------------------------
    def log(self, event: str, lead_id: str | None = None, draft_id: int | None = None, **detail) -> None:
        self.conn.execute(
            "INSERT INTO audit_log (ts, event, lead_id, draft_id, detail) VALUES (?,?,?,?,?)",
            (now(), event, lead_id, draft_id, json.dumps(detail, default=str) if detail else None))
        self.conn.commit()

    def audit(self, limit: int = 30, lead_id: str | None = None) -> list[sqlite3.Row]:
        sql, args = "SELECT * FROM audit_log", []
        if lead_id:
            sql, args = sql + " WHERE lead_id = ?", [lead_id]
        return self.conn.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()

    # ---- leads / triage / drafts -----------------------------------------
    def lead_exists(self, lead_id: str) -> bool:
        return self.conn.execute("SELECT 1 FROM leads WHERE id = ?", (lead_id,)).fetchone() is not None

    def save_lead(self, l: Lead) -> None:
        self.conn.execute(
            "INSERT INTO leads VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (l.id, l.received_at.isoformat(timespec="seconds"), l.source, l.channel, l.name, l.email,
             l.email_type, l.company, l.role, l.message, l.budget_text, l.budget_usd,
             l.timeline_text, l.timeline_urgency, json.dumps(l.data_gaps)))
        self.conn.commit()

    def save_triage(self, lead_id: str, t: TriageResult) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO triage VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (lead_id, t.tier.value, t.score, t.reason, t.ai_note, t.rule_tier.value,
             t.llm_tier.value if t.llm_tier else None, t.confidence, int(t.needs_review), t.engine, t.model,
             t.suggested_action, t.scope_summary, json.dumps([s.model_dump() for s in t.signals]),
             t.error, now()))
        self.conn.commit()

    def save_draft(self, lead_id: str, tier: Tier, d: DraftContent, engine: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO drafts (lead_id, tier, subject, body, status, engine, created_at) VALUES (?,?,?,?,?,?,?)",
            (lead_id, tier.value, d.subject, d.body, DraftStatus.PENDING.value, engine, now()))
        self.conn.commit()
        return int(cur.lastrowid)

    def get_draft(self, draft_id: int) -> sqlite3.Row | None:
        return self.conn.execute(self._DRAFT_SQL + " WHERE d.id = ?", (draft_id,)).fetchone()

    def drafts(self, status: str | None = None) -> list[sqlite3.Row]:
        sql, args = self._DRAFT_SQL, ()
        if status:
            sql, args = sql + " WHERE d.status = ?", (status,)
        return self.conn.execute(f"{sql} ORDER BY {_TIER_ORDER}, t.score DESC, d.id", args).fetchall()

    _DRAFT_SQL = """
      SELECT d.id AS draft_id, d.status, d.subject, d.body, d.engine AS draft_engine,
             d.reviewer_note, d.reviewed_at, d.sent_at,
             l.id AS lead_id, l.name, l.email, l.company, l.role, l.channel, l.message,
             t.tier, t.score, t.reason, t.ai_note, t.needs_review, t.suggested_action,
             t.engine AS triage_engine, t.signals, t.scope_summary
      FROM drafts d JOIN leads l ON l.id = d.lead_id JOIN triage t ON t.lead_id = l.id"""

    def set_status(self, draft_id: int, new: DraftStatus, note: str | None = None) -> None:
        row = self.conn.execute("SELECT status, lead_id FROM drafts WHERE id = ?", (draft_id,)).fetchone()
        if row is None:
            raise KeyError(f"no draft with id {draft_id}")
        if new.value not in TRANSITIONS[row["status"]]:
            raise ValueError(f"illegal transition {row['status']} -> {new.value}")
        stamp = now()
        self.conn.execute(
            "UPDATE drafts SET status = ?, reviewed_at = COALESCE(reviewed_at, ?), reviewer_note = COALESCE(?, reviewer_note),"
            " sent_at = CASE WHEN ? = 'sent' THEN ? ELSE sent_at END WHERE id = ?",
            (new.value, stamp, note, new.value, stamp, draft_id))
        self.conn.commit()
        self.log(f"draft_{new.value}", row["lead_id"], draft_id, note=note)

    # ---- housekeeping ---------------------------------------------------
    def purge_older_than(self, days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        ids = [r["id"] for r in self.conn.execute("SELECT id FROM leads WHERE received_at < ?", (cutoff,))]
        for lid in ids:
            self.conn.execute("DELETE FROM audit_log WHERE lead_id = ?", (lid,))
            self.conn.execute("DELETE FROM leads WHERE id = ?", (lid,))  # cascades to triage + drafts
        self.conn.commit()
        self.log("purge", days=days, leads_deleted=len(ids))  # counts only, no personal data
        return len(ids)

    def reset(self) -> None:
        for table in ("drafts", "triage", "audit_log", "leads"):
            self.conn.execute(f"DELETE FROM {table}")
        self.conn.execute("DELETE FROM sqlite_sequence")  # restart draft ids at #1 for clean demos
        self.conn.commit()
