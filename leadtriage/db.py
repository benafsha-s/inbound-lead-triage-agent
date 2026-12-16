"""SQLite persistence + APPEND-ONLY audit log. Standard library only.

Tables: leads -> triage (1:1) -> drafts (1:n) ; audit_log records every state change ; llm_usage counts model calls.

Guarantees enforced here (not in the UI):
  * audit_log rows can never be UPDATEd or DELETEd (database triggers raise).
  * A lead is inserted atomically with its `ingested` audit row, BEFORE any scoring happens.
  * Duplicate leads are impossible (PRIMARY KEY + INSERT OR IGNORE), even under concurrent requests.
  * Draft status flow: pending_approval -> approved -> sent ; pending_approval -> rejected ; approved -> rejected.
    The only way back to pending_approval is `edit_draft` on an approved draft, which REVOKES the approval.
  * An approval is bound to the SHA-256 of the exact subject+body that was approved; `send` re-checks it.
  * The audit log contains ids, tiers and counts, never names, emails or message text, so it can be
    kept after personal data is purged.
  * (v5) Every audit row records WHO acted (`actor`, e.g. cli_operator:ravi / webhook_form / email_connector) and
    through WHICH door (`source_channel`: cli / webhook / email / system). Both are stamped by the Store that wrote
    the row, never taken from request data.
  * (v5) Rate-limit counters, the signed-request replay cache and the mailbox cursor live in SQLite too, so they
    survive restarts and are shared by every worker process that uses the same database file.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import sqlite3
from contextlib import contextmanager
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
  engine TEXT, created_at TEXT, reviewed_at TEXT, reviewer_note TEXT, sent_at TEXT,
  orig_subject TEXT, orig_body TEXT,     -- first-generation text, kept once a draft has been edited
  edit_count INTEGER NOT NULL DEFAULT 0, edited_at TEXT, edited_by TEXT,
  approved_hash TEXT, approved_by TEXT   -- approval is bound to the exact subject+body
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, event TEXT NOT NULL,
  lead_id TEXT, draft_id INTEGER, detail TEXT,
  actor TEXT,                            -- who: cli_operator:<name> | webhook_form | email_connector | system
  source_channel TEXT                    -- which door: cli | webhook | email | system
);
CREATE TABLE IF NOT EXISTS llm_usage (
  day TEXT PRIMARY KEY,                  -- UTC date, e.g. 2026-12-13
  calls INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rate_hits (        -- sliding-window rate limiter (persistent, shared by all workers)
  bucket TEXT NOT NULL, ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_denied (      -- marks "this bucket is currently being denied" (1 audit row per episode)
  bucket TEXT PRIMARY KEY, since REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS replay_cache (     -- signatures of accepted signed requests: a replay is refused
  sig TEXT PRIMARY KEY, expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS connector_cursor ( -- local read position per mailbox. The mailbox itself is never modified.
  connector TEXT NOT NULL, mailbox TEXT NOT NULL, uidvalidity TEXT,
  last_uid INTEGER NOT NULL DEFAULT 0, updated_at TEXT,
  PRIMARY KEY (connector, mailbox)
);
CREATE INDEX IF NOT EXISTS idx_drafts_status ON drafts(status);
CREATE INDEX IF NOT EXISTS idx_audit_lead ON audit_log(lead_id);
CREATE INDEX IF NOT EXISTS idx_rate_hits ON rate_hits(bucket, ts);
CREATE INDEX IF NOT EXISTS idx_replay_expires ON replay_cache(expires);
"""

AUDIT_TRIGGERS = """
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""

AUDIT_TRIGGER_NAMES = ("audit_no_update", "audit_no_delete")

# Audit actors / channels. The Store stamps these; request data can never choose them.
ACTOR_SYSTEM, ACTOR_WEBHOOK, ACTOR_EMAIL, ACTOR_CLI = "system", "webhook_form", "email_connector", "cli_operator"
CHANNEL_SYSTEM, CHANNEL_WEBHOOK, CHANNEL_EMAIL, CHANNEL_CLI = "system", "webhook", "email", "cli"

TRANSITIONS = {
    DraftStatus.PENDING.value: {DraftStatus.APPROVED.value, DraftStatus.REJECTED.value},
    DraftStatus.APPROVED.value: {DraftStatus.SENT.value, DraftStatus.REJECTED.value},
    DraftStatus.REJECTED.value: set(),
    DraftStatus.SENT.value: set(),
}

_TIER_ORDER = "CASE t.tier WHEN 'Hot' THEN 0 WHEN 'Warm' THEN 1 ELSE 2 END"
_AUDIT_MIGRATIONS = (("actor", "TEXT"), ("source_channel", "TEXT"))
_DRAFT_MIGRATIONS = (
    ("orig_subject", "TEXT"), ("orig_body", "TEXT"), ("edit_count", "INTEGER NOT NULL DEFAULT 0"),
    ("edited_at", "TEXT"), ("edited_by", "TEXT"), ("approved_hash", "TEXT"), ("approved_by", "TEXT"),
)


def draft_hash(subject: str, body: str) -> str:
    """Fingerprint of exactly what a human approves (and what would be sent)."""
    return hashlib.sha256(f"{subject}\n\n{body}".encode("utf-8")).hexdigest()


def diff_stats(old: str, new: str) -> tuple[int, int]:
    """(characters added, characters removed): sizes only, never the text itself (keeps the audit log PII-free)."""
    added = removed = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed += i2 - i1
        if tag in ("replace", "insert"):
            added += j2 - j1
    return added, removed
_FILL_FIELDS = ("name", "company", "role")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _lead_params(l: Lead) -> tuple:
    return (l.id, l.received_at.isoformat(timespec="seconds"), l.source, l.channel, l.name, l.email,
            l.email_type, l.company, l.role, l.message, l.budget_text, l.budget_usd,
            l.timeline_text, l.timeline_urgency, json.dumps(l.data_gaps))


def _row_to_lead(r: sqlite3.Row) -> Lead:
    return Lead(
        id=r["id"], received_at=datetime.fromisoformat(r["received_at"]), source=r["source"] or "unknown",
        channel=r["channel"] or "unknown", name=r["name"], email=r["email"], email_type=r["email_type"] or "missing",
        company=r["company"], role=r["role"], message=r["message"], budget_text=r["budget_text"],
        budget_usd=r["budget_usd"], timeline_text=r["timeline_text"],
        timeline_urgency=r["timeline_urgency"] or "unknown", data_gaps=json.loads(r["data_gaps"] or "[]"))


class Store:
    """One Store = one SQLite connection. Use one per thread/request and close it (it is a context manager)."""

    def __init__(self, path: str = "leads.db", init_schema: bool = True,
                 actor: str = ACTOR_SYSTEM, source_channel: str = CHANNEL_SYSTEM):
        self.path = path
        self.actor, self.source_channel = actor, source_channel   # stamped on every audit row this Store writes
        self.conn = sqlite3.connect(path, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA busy_timeout = 10000")
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")   # readers never block the single writer
        if init_schema:
            self.conn.executescript(SCHEMA + AUDIT_TRIGGERS)
            self._migrate()

    def _migrate(self) -> None:
        """Upgrade databases created by earlier versions in place (idempotent, safe to run on every start)."""
        have_audit = {r["name"] for r in self.conn.execute("PRAGMA table_info(audit_log)")}
        for col, ddl in _AUDIT_MIGRATIONS:      # ALTER TABLE ADD COLUMN is not blocked by the UPDATE/DELETE triggers
            if col not in have_audit:
                try:
                    self.conn.execute(f"ALTER TABLE audit_log ADD COLUMN {col} {ddl}")
                except sqlite3.OperationalError as e:
                    if "duplicate column" not in str(e).lower():
                        raise
        have = {r["name"] for r in self.conn.execute("PRAGMA table_info(drafts)")}
        for col, ddl in _DRAFT_MIGRATIONS:
            if col not in have:
                try:
                    self.conn.execute(f"ALTER TABLE drafts ADD COLUMN {col} {ddl}")
                except sqlite3.OperationalError as e:      # another process won the race
                    if "duplicate column" not in str(e).lower():
                        raise
        self.conn.commit()
        # Drafts approved before approvals were content-bound could not have been edited (no edit feature existed),
        # so binding them to their current text now is faithful to what the human approved.
        legacy = self.conn.execute(
            "SELECT id, lead_id, subject, body FROM drafts WHERE status = 'approved' AND approved_hash IS NULL").fetchall()
        for r in legacy:
            h = draft_hash(r["subject"], r["body"])
            self.conn.execute("UPDATE drafts SET approved_hash = ? WHERE id = ?", (h, r["id"]))
            self._audit("approval_content_bound", r["lead_id"], r["id"], {"reason": "migration", "content_sha256": h[:16]})
        if legacy:
            self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- audit (append-only) ---------------------------------------------
    def _audit(self, event: str, lead_id: str | None, draft_id: int | None, detail: dict | None) -> None:
        self.conn.execute(
            "INSERT INTO audit_log (ts, event, lead_id, draft_id, detail, actor, source_channel) VALUES (?,?,?,?,?,?,?)",
            (now(), event, lead_id, draft_id, json.dumps(detail, default=str) if detail else None,
             self.actor, self.source_channel))

    @contextmanager
    def acting_as(self, actor: str, source_channel: str):
        """Temporarily stamp audit rows with a different actor/channel (e.g. the explicit send step)."""
        before = (self.actor, self.source_channel)
        self.actor, self.source_channel = actor, source_channel
        try:
            yield self
        finally:
            self.actor, self.source_channel = before

    def log(self, event: str, lead_id: str | None = None, draft_id: int | None = None, **detail) -> None:
        self._audit(event, lead_id, draft_id, detail)
        self.conn.commit()

    def audit(self, limit: int = 30, lead_id: str | None = None, prefix: str | None = None) -> list[sqlite3.Row]:
        where, args = [], []
        if lead_id:
            where.append("lead_id = ?")
            args.append(lead_id)
        if prefix:
            where.append("event LIKE ? ESCAPE '\\'")
            args.append(prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        sql = "SELECT * FROM audit_log" + (" WHERE " + " AND ".join(where) if where else "")
        return self.conn.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()

    # ---- leads -----------------------------------------------------------
    def lead_exists(self, lead_id: str) -> bool:
        return self.conn.execute("SELECT 1 FROM leads WHERE id = ?", (lead_id,)).fetchone() is not None

    def try_save_lead(self, l: Lead, detail: dict | None = None) -> bool:
        """SAVE FIRST. Atomically insert the lead and its `ingested` audit row.

        Returns False (and writes nothing) if the lead already exists, which makes duplicate
        protection race-free: two simultaneous identical requests cannot both win.
        """
        try:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO leads VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", _lead_params(l))
            created = cur.rowcount == 1
            if created:
                self._audit("ingested", l.id, None,
                            {"source": l.source, "channel": l.channel, "gaps": l.data_gaps, **(detail or {})})
            self.conn.commit()
            return created
        except Exception:
            self.conn.rollback()
            raise

    def save_lead(self, l: Lead) -> None:  # kept for simple callers/tests
        self.try_save_lead(l)

    def update_lead_fills(self, lead_id: str, **fields: str) -> None:
        """Cosmetic back-fill (name/company/role) from the LLM. Never used for scoring."""
        fields = {k: v for k, v in fields.items() if k in _FILL_FIELDS and v}
        if not fields:
            return
        sets = ", ".join(f"{k} = ?" for k in fields)
        self.conn.execute(f"UPDATE leads SET {sets} WHERE id = ?", (*fields.values(), lead_id))
        self.conn.commit()

    def lead_status(self, lead_id: str) -> dict | None:
        """Existing ids for a lead (used to answer duplicate submissions idempotently)."""
        lead = self.conn.execute("SELECT received_at FROM leads WHERE id = ?", (lead_id,)).fetchone()
        if lead is None:
            return None
        d = self.conn.execute("SELECT id, status FROM drafts WHERE lead_id = ? ORDER BY id DESC LIMIT 1",
                              (lead_id,)).fetchone()
        return {"lead_id": lead_id, "received_at": lead["received_at"],
                "draft_id": d["id"] if d else None, "draft_status": d["status"] if d else None}

    def untriaged_leads(self) -> list[Lead]:
        """Leads that were saved but never scored (crash, DB error...). Used by crash recovery."""
        rows = self.conn.execute(
            "SELECT l.* FROM leads l LEFT JOIN triage t ON t.lead_id = l.id "
            "WHERE t.lead_id IS NULL ORDER BY l.received_at").fetchall()
        return [_row_to_lead(r) for r in rows]

    # ---- triage + drafts -------------------------------------------------
    def _insert_triage(self, lead_id: str, t: TriageResult) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO triage VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (lead_id, t.tier.value, t.score, t.reason, t.ai_note, t.rule_tier.value,
             t.llm_tier.value if t.llm_tier else None, t.confidence, int(t.needs_review), t.engine, t.model,
             t.suggested_action, t.scope_summary, json.dumps([s.model_dump() for s in t.signals]),
             t.error, now()))

    def _insert_draft(self, lead_id: str, tier: Tier, d: DraftContent, engine: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO drafts (lead_id, tier, subject, body, status, engine, created_at) VALUES (?,?,?,?,?,?,?)",
            (lead_id, tier.value, d.subject, d.body, DraftStatus.PENDING.value, engine, now()))
        return int(cur.lastrowid)

    def save_triage(self, lead_id: str, t: TriageResult) -> None:
        self._insert_triage(lead_id, t)
        self.conn.commit()

    def save_draft(self, lead_id: str, tier: Tier, d: DraftContent, engine: str) -> int:
        draft_id = self._insert_draft(lead_id, tier, d, engine)
        self.conn.commit()
        return draft_id

    def save_triage_and_draft(self, lead_id: str, t: TriageResult, d: DraftContent, draft_engine: str,
                              triage_detail: dict | None = None) -> int:
        """One transaction: triage row + draft row + their audit events. All or nothing."""
        try:
            self._insert_triage(lead_id, t)
            draft_id = self._insert_draft(lead_id, t.tier, d, draft_engine)
            self._audit("triaged", lead_id, None, triage_detail)
            self._audit("draft_created", lead_id, draft_id,
                        {"engine": draft_engine, "status": DraftStatus.PENDING.value})
            self.conn.commit()
            return draft_id
        except Exception:
            self.conn.rollback()
            raise

    _DRAFT_SQL = """
      SELECT d.id AS draft_id, d.status, d.subject, d.body, d.engine AS draft_engine,
             d.reviewer_note, d.reviewed_at, d.sent_at,
             d.orig_subject, d.orig_body, d.edit_count, d.edited_at, d.edited_by, d.approved_hash, d.approved_by,
             l.id AS lead_id, l.name, l.email, l.company, l.role, l.channel, l.message,
             t.tier, t.score, t.reason, t.ai_note, t.needs_review, t.suggested_action,
             t.engine AS triage_engine, t.signals, t.scope_summary
      FROM drafts d JOIN leads l ON l.id = d.lead_id JOIN triage t ON t.lead_id = l.id"""

    def get_draft(self, draft_id: int) -> sqlite3.Row | None:
        return self.conn.execute(self._DRAFT_SQL + " WHERE d.id = ?", (draft_id,)).fetchone()

    def drafts(self, status: str | None = None) -> list[sqlite3.Row]:
        sql, args = self._DRAFT_SQL, ()
        if status:
            sql, args = sql + " WHERE d.status = ?", (status,)
        return self.conn.execute(f"{sql} ORDER BY {_TIER_ORDER}, t.score DESC, d.id", args).fetchall()

    def set_status(self, draft_id: int, new: DraftStatus, note: str | None = None,
                   reviewer: str | None = None) -> None:
        """Move a draft along the approval flow. Approving binds the approval to the draft's exact current text."""
        try:
            self.conn.execute("BEGIN IMMEDIATE")                      # check-then-write must be atomic
            row = self.conn.execute(
                "SELECT status, lead_id, subject, body, edit_count FROM drafts WHERE id = ?", (draft_id,)).fetchone()
            if row is None:
                raise KeyError(f"no draft with id {draft_id}")
            if new.value not in TRANSITIONS[row["status"]]:
                raise ValueError(f"illegal transition {row['status']} -> {new.value}")
            stamp = now()
            detail: dict = {"note": note}
            if reviewer:
                detail["reviewer"] = reviewer
            if new == DraftStatus.APPROVED:
                h = draft_hash(row["subject"], row["body"])
                self.conn.execute(
                    "UPDATE drafts SET status = ?, reviewed_at = COALESCE(reviewed_at, ?), "
                    "reviewer_note = COALESCE(?, reviewer_note), approved_hash = ?, approved_by = ? WHERE id = ?",
                    (new.value, stamp, note, h, reviewer, draft_id))
                detail.update(content_sha256=h[:16], edit_count=row["edit_count"], edited=bool(row["edit_count"]))
            else:
                self.conn.execute(
                    "UPDATE drafts SET status = ?, reviewed_at = COALESCE(reviewed_at, ?), "
                    "reviewer_note = COALESCE(?, reviewer_note), "
                    "sent_at = CASE WHEN ? = 'sent' THEN ? ELSE sent_at END WHERE id = ?",
                    (new.value, stamp, note, new.value, stamp, draft_id))
            self._audit(f"draft_{new.value}", row["lead_id"], draft_id, detail)
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def edit_draft(self, draft_id: int, subject: str, body: str, reviewer: str | None = None) -> dict:
        """Replace a draft's subject/body (callers validate first, see edit.apply_edit).

        * Only pending_approval or approved drafts can be edited; rejected/sent are final.
        * Editing an APPROVED draft revokes the approval: what gets sent is always exactly what a human approved.
        * The audit row stores hashes and character counts, never the text.
        * Nothing in the webhook/server code can reach this method.
        """
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            row = self.conn.execute(
                "SELECT status, lead_id, subject, body, edit_count FROM drafts WHERE id = ?", (draft_id,)).fetchone()
            if row is None:
                raise KeyError(f"no draft with id {draft_id}")
            if row["status"] not in (DraftStatus.PENDING.value, DraftStatus.APPROVED.value):
                raise ValueError(f"draft #{draft_id} is '{row['status']}' and can no longer be edited")
            if subject == row["subject"] and body == row["body"]:
                self.conn.rollback()
                return {"changed": False, "edit_count": row["edit_count"], "approval_revoked": False}
            before, after = draft_hash(row["subject"], row["body"]), draft_hash(subject, body)
            revoked = row["status"] == DraftStatus.APPROVED.value
            added, removed = diff_stats(f"{row['subject']}\n{row['body']}", f"{subject}\n{body}")
            self.conn.execute(
                "UPDATE drafts SET subject = ?, body = ?, edit_count = edit_count + 1, edited_at = ?, edited_by = ?, "
                "orig_subject = COALESCE(orig_subject, ?), orig_body = COALESCE(orig_body, ?) WHERE id = ?",
                (subject, body, now(), reviewer, row["subject"], row["body"], draft_id))
            if revoked:
                self.conn.execute(
                    "UPDATE drafts SET status = ?, approved_hash = NULL, approved_by = NULL, reviewed_at = NULL "
                    "WHERE id = ?", (DraftStatus.PENDING.value, draft_id))
            self._audit("draft_edited", row["lead_id"], draft_id, {
                "edit_no": row["edit_count"] + 1, "reviewer": reviewer,
                "before_sha256": before[:16], "after_sha256": after[:16],
                "subject_changed": subject != row["subject"], "body_changed": body != row["body"],
                "chars_added": added, "chars_removed": removed, "approval_revoked": revoked})
            if revoked:
                self._audit("draft_approval_revoked", row["lead_id"], draft_id,
                            {"reason": "content edited after approval", "reviewer": reviewer})
            self.conn.commit()
            return {"changed": True, "edit_count": row["edit_count"] + 1, "approval_revoked": revoked,
                    "before_sha256": before, "after_sha256": after}
        except Exception:
            self.conn.rollback()
            raise

    # ---- LLM daily budget ------------------------------------------------
    def reserve_llm_call(self, day: str, cap: int) -> bool:
        """Atomically take one LLM operation from today's budget. False once the cap is reached."""
        if cap <= 0:
            return False
        cur = self.conn.execute(
            "INSERT INTO llm_usage (day, calls) VALUES (?, 1) "
            "ON CONFLICT(day) DO UPDATE SET calls = calls + 1 WHERE calls < ?", (day, cap))
        self.conn.commit()
        return cur.rowcount == 1

    def llm_calls_on(self, day: str) -> int:
        row = self.conn.execute("SELECT calls FROM llm_usage WHERE day = ?", (day,)).fetchone()
        return int(row["calls"]) if row else 0

    # ---- housekeeping ----------------------------------------------------
    def purge_older_than(self, days: int) -> int:
        """Delete personal data (lead, triage, drafts) older than N days.

        Audit rows are intentionally kept: they hold hashed ids, tiers and counts only.
        """
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        ids = [r["id"] for r in self.conn.execute("SELECT id FROM leads WHERE received_at < ?", (cutoff,))]
        for lid in ids:
            self.conn.execute("DELETE FROM leads WHERE id = ?", (lid,))  # cascades to triage + drafts
        self.conn.commit()
        pruned = self.prune_security_tables()
        self.log("purge", days=days, leads_deleted=len(ids), security_rows_pruned=pruned)  # counts only, no personal data
        return len(ids)

    def prune_security_tables(self, at: float | None = None) -> int:
        """Drop expired replay-cache entries and rate-limit rows (they only matter inside their window)."""
        import time as _t
        t = _t.time() if at is None else at
        n = self.conn.execute("DELETE FROM replay_cache WHERE expires <= ?", (t,)).rowcount
        n += self.conn.execute("DELETE FROM rate_hits WHERE ts <= ?", (t - 3600,)).rowcount
        n += self.conn.execute("DELETE FROM rate_denied WHERE since <= ?", (t - 7200,)).rowcount
        self.conn.commit()
        return n

    def reset(self) -> None:
        """DEMO ONLY (`run --reset`): wipes everything including the audit trail so recordings start clean.

        Never reachable from the webhook server. The LLM usage counter is deliberately NOT cleared,
        so a reset cannot be used to dodge the daily cost cap.
        """
        self.conn.executescript("DROP TRIGGER IF EXISTS audit_no_update; DROP TRIGGER IF EXISTS audit_no_delete;")
        for table in ("drafts", "triage", "audit_log", "leads"):
            self.conn.execute(f"DELETE FROM {table}")
        self.conn.execute("DELETE FROM sqlite_sequence")  # restart draft ids at #1 for clean demos
        self.conn.commit()
        self.conn.executescript(AUDIT_TRIGGERS)
