"""`verify-audit`: does this database still tell the truth about who approved what?

Checks (severity: ERROR fails the command, WARN is reported, INFO is context)

  schema     required tables and columns exist (incl. audit_log.actor / source_channel)
  sqlite     PRAGMA integrity_check and foreign_key_check are clean
  triggers   both append-only triggers exist, have the canonical definition, AND really block UPDATE and DELETE
             (the probe runs inside a transaction that is always rolled back)
  sequence   audit ids are contiguous and nothing was deleted from the end (SQLite remembers the highest id ever issued)
  actors     every row written since v5 carries an actor and a source_channel; values look sane
  approvals  every approved/sent draft still hashes to its approved_hash AND the audit trail agrees:
               - a draft_approved (or migration) event with the same hash exists, with no later edit/revoke
               - sent drafts have a draft_sent event; pending drafts carry no approval hash; edit counts match

What this can and cannot prove (be honest with the client)
  The triggers stop accidental and casual changes, and this command detects removed triggers, deleted rows and drafts whose
  text no longer matches what was approved. Someone with write access to the database FILE can still drop the triggers and
  rewrite rows in place (an edited audit row is not detectable without an external anchor). Protect the file with OS
  permissions, keep encrypted backups, and for stronger guarantees ship the audit log to an append-only external store.
"""
from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field

from .db import AUDIT_TRIGGER_NAMES, AUDIT_TRIGGERS, ACTOR_CLI, Store, draft_hash

ERROR, WARN, INFO = "error", "warn", "info"

REQUIRED_COLUMNS: dict[str, set[str]] = {
    "leads": {"id", "received_at", "source", "channel", "name", "email", "message"},
    "triage": {"lead_id", "tier", "score", "reason", "engine"},
    "drafts": {"id", "lead_id", "subject", "body", "status", "approved_hash", "approved_by", "edit_count", "orig_subject",
               "orig_body", "edited_by", "reviewed_at", "sent_at"},
    "audit_log": {"id", "ts", "event", "lead_id", "draft_id", "detail", "actor", "source_channel"},
    "llm_usage": {"day", "calls"},
    "rate_hits": {"bucket", "ts"},
    "rate_denied": {"bucket", "since"},
    "replay_cache": {"sig", "expires"},
    "connector_cursor": {"connector", "mailbox", "uidvalidity", "last_uid"},
}
_ACTOR_OK = re.compile(r"^(system|webhook_form|email_connector|cli_operator(:[^\s]{1,60})?)$")
_CHANNEL_OK = {"cli", "webhook", "email", "system"}
_APPROVAL_EVENTS = ("draft_approved", "approval_content_bound")
_REVOKING = ("draft_edited", "draft_approval_revoked")


@dataclass
class Check:
    name: str
    severity: str
    ok: bool
    detail: str


@dataclass
class VerifyReport:
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str, severity: str = ERROR) -> None:
        self.checks.append(Check(name, severity, ok, detail))

    @property
    def errors(self) -> list[Check]:
        return [c for c in self.checks if not c.ok and c.severity == ERROR]

    @property
    def warnings(self) -> list[Check]:
        return [c for c in self.checks if not c.ok and c.severity == WARN]

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_json(self) -> str:
        return json.dumps({"ok": self.ok, "errors": len(self.errors), "warnings": len(self.warnings),
                           "checks": [c.__dict__ for c in self.checks]}, indent=2)


def _norm_sql(sql: str | None) -> str:
    return re.sub(r"\s+", " ", (sql or "").strip().rstrip(";")).lower()


def _canonical_trigger_sql() -> dict[str, str]:
    mem = sqlite3.connect(":memory:")
    try:
        mem.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT)")
        mem.executescript(AUDIT_TRIGGERS)
        return {r[0]: _norm_sql(r[1]) for r in mem.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'")}
    finally:
        mem.close()


# --------------------------------------------------------------------------
def _check_schema(c: sqlite3.Connection, rep: VerifyReport) -> bool:
    missing: list[str] = []
    for table, cols in REQUIRED_COLUMNS.items():
        have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
        if not have:
            missing.append(f"table {table}")
        else:
            missing += [f"{table}.{col}" for col in sorted(cols - have)]
    rep.add("schema", not missing, "all required tables and columns present" if not missing else
            "missing: " + ", ".join(missing) + "  (open the database with any normal command, e.g. `queue`, to migrate it)")
    return not missing


def _check_sqlite(c: sqlite3.Connection, rep: VerifyReport) -> None:
    integ = [r[0] for r in c.execute("PRAGMA integrity_check")]
    rep.add("sqlite_integrity", integ == ["ok"], "integrity_check ok" if integ == ["ok"] else "; ".join(integ[:3]))
    fk = c.execute("PRAGMA foreign_key_check").fetchall()
    rep.add("foreign_keys", not fk, "no orphaned rows" if not fk else f"{len(fk)} orphaned row(s)")


def _check_triggers(c: sqlite3.Connection, rep: VerifyReport) -> None:
    have = {r[0]: _norm_sql(r[1]) for r in c.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'")}
    canon = _canonical_trigger_sql()
    absent = [n for n in AUDIT_TRIGGER_NAMES if n not in have]
    changed = [n for n in AUDIT_TRIGGER_NAMES if n in have and have[n] != canon.get(n)]
    rep.add("triggers_present", not absent, "audit_no_update and audit_no_delete exist" if not absent else
            "MISSING trigger(s): " + ", ".join(absent) + "  -> the audit log is no longer append-only")
    rep.add("triggers_definition", not changed, "definitions match the canonical ones" if not changed else
            "trigger body was altered: " + ", ".join(changed))
    # Behavioural probe: prove they block, inside a transaction that is always rolled back.
    if not c.execute("SELECT 1 FROM audit_log LIMIT 1").fetchone():
        rep.add("triggers_probe", True, "no audit rows to probe yet", WARN)
        return
    results = {}
    try:
        c.execute("BEGIN IMMEDIATE")
        for label, sql in (("UPDATE", "UPDATE audit_log SET event = event WHERE id = (SELECT MIN(id) FROM audit_log)"),
                           ("DELETE", "DELETE FROM audit_log WHERE id = (SELECT MIN(id) FROM audit_log)")):
            try:
                c.execute(sql)
                results[label] = "ALLOWED"
            except sqlite3.IntegrityError:
                results[label] = "blocked"
            except sqlite3.DatabaseError as e:
                results[label] = f"error: {type(e).__name__}"
    finally:
        c.rollback()                                         # whatever happened above is undone
    ok = all(v == "blocked" for v in results.values())
    rep.add("triggers_probe", ok, "UPDATE and DELETE on audit_log are blocked" if ok else
            "probe result: " + ", ".join(f"{k}={v}" for k, v in results.items()))


def _check_sequence(c: sqlite3.Connection, rep: VerifyReport) -> None:
    count, lo, hi = c.execute("SELECT COUNT(*), MIN(id), MAX(id) FROM audit_log").fetchone()
    if not count:
        rep.add("audit_sequence", True, "audit log is empty", INFO)
        return
    seq_row = c.execute("SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'").fetchone()
    seq = seq_row[0] if seq_row else hi
    problems = []
    if lo > 1:
        problems.append(f"rows before id {lo} are missing")
    if count != hi - lo + 1:
        problems.append(f"{hi - lo + 1 - count} row(s) missing inside the id range {lo}-{hi}")
    if seq > hi:
        problems.append(f"{seq - hi} row(s) were removed from the end (highest id ever issued: {seq}, highest present: {hi})")
    rep.add("audit_sequence", not problems, f"{count} rows, ids {lo}-{hi}, contiguous" if not problems else "; ".join(problems))


def _check_actors(c: sqlite3.Connection, rep: VerifyReport) -> None:
    first = c.execute("SELECT MIN(id) FROM audit_log WHERE actor IS NOT NULL").fetchone()[0]
    legacy = c.execute("SELECT COUNT(*) FROM audit_log WHERE actor IS NULL" + (" AND id < ?" if first else ""),
                       (first,) if first else ()).fetchone()[0]
    if legacy:
        rep.add("actors_legacy", True, f"{legacy} row(s) predate v5 and carry no actor (expected after an upgrade)", INFO)
    if first is None:
        return
    untagged = c.execute("SELECT COUNT(*) FROM audit_log WHERE id > ? AND (actor IS NULL OR source_channel IS NULL)",
                         (first,)).fetchone()[0]
    rep.add("actors_tagged", not untagged, "every row since v5 has actor and source_channel" if not untagged else
            f"{untagged} row(s) written after v5 began have no actor/source_channel")
    odd = [r[0] for r in c.execute("SELECT DISTINCT actor FROM audit_log WHERE actor IS NOT NULL") if not _ACTOR_OK.match(r[0])]
    odd_ch = [r[0] for r in c.execute("SELECT DISTINCT source_channel FROM audit_log WHERE source_channel IS NOT NULL")
              if r[0] not in _CHANNEL_OK]
    rep.add("actors_known", not odd and not odd_ch, "actors and channels are all from the known set" if not (odd or odd_ch)
            else f"unexpected actor/channel values: {(odd + odd_ch)[:5]}", WARN)


def _check_approvals(c: sqlite3.Connection, rep: VerifyReport) -> None:
    drafts = c.execute("SELECT id, status, subject, body, approved_hash, edit_count FROM drafts ORDER BY id").fetchall()
    events: dict[int, list[tuple[str, dict]]] = {}
    for r in c.execute("SELECT draft_id, event, detail FROM audit_log WHERE draft_id IS NOT NULL ORDER BY id"):
        try:
            d = json.loads(r["detail"] or "{}")
        except ValueError:
            d = {}
        events.setdefault(r["draft_id"], []).append((r["event"], d if isinstance(d, dict) else {}))

    errs: list[str] = []
    warns: list[str] = []
    checked = 0
    for d in drafts:
        did, status, ev = d["id"], d["status"], events.get(d["id"], [])
        h = d["approved_hash"]
        if status in ("approved", "sent"):
            checked += 1
            if not h:
                errs.append(f"#{did} is {status} but has no approval hash")
                continue
            if h != draft_hash(d["subject"], d["body"]):
                errs.append(f"#{did} is {status} but its text no longer matches what was approved")
                continue
            idx = max((i for i, (e, _) in enumerate(ev) if e in _APPROVAL_EVENTS), default=None)
            if idx is None:
                errs.append(f"#{did} is {status} but the audit log has no approval event")
            else:
                if ev[idx][1].get("content_sha256") != h[:16]:
                    errs.append(f"#{did} approval hash differs from the one recorded in the audit log")
                if any(e in _REVOKING for e, _ in ev[idx + 1:]):
                    errs.append(f"#{did} was edited/revoked after its last approval event but is still {status}")
            if status == "sent" and not any(e == "draft_sent" for e, _ in ev):
                errs.append(f"#{did} is sent but the audit log has no draft_sent event")
        elif status == "pending_approval" and h:
            errs.append(f"#{did} is pending but still carries an approval hash (approval should have been revoked)")
        n_edits = sum(1 for e, _ in ev if e == "draft_edited")
        if ev and n_edits != d["edit_count"]:
            warns.append(f"#{did} edit_count={d['edit_count']} but audit shows {n_edits} edit event(s)")
    rep.add("approvals", not errs, f"{checked} approved/sent draft(s): hashes match and the audit trail agrees" if not errs
            else "; ".join(errs[:8]) + (f" (+{len(errs) - 8} more)" if len(errs) > 8 else ""))
    rep.add("edit_counts", not warns, "edit counts match the audit trail" if not warns else "; ".join(warns[:5]), WARN)


# --------------------------------------------------------------------------
def verify_audit(db_path: str, operator: str = "", record: bool = True) -> VerifyReport:
    """Run every check. With record=True the run itself is written to the audit log (actor cli_operator) so that
    verification is accountable too; a database that fails the schema check is never written to."""
    rep = VerifyReport()
    with Store(db_path, init_schema=False, actor=f"{ACTOR_CLI}:{operator}" if operator else ACTOR_CLI,
               source_channel="cli") as s:
        c = s.conn
        schema_ok = _check_schema(c, rep)
        _check_sqlite(c, rep)
        if schema_ok:
            if record and not c.execute("SELECT 1 FROM audit_log LIMIT 1").fetchone():
                s.log("audit_verify_started")                    # gives the trigger probe a row to aim at
            _check_triggers(c, rep)
            _check_sequence(c, rep)
            _check_actors(c, rep)
            _check_approvals(c, rep)
            if record:
                s.log("audit_verified" if rep.ok else "audit_verify_failed", errors=len(rep.errors),
                      warnings=len(rep.warnings), checks=len(rep.checks))
    return rep
