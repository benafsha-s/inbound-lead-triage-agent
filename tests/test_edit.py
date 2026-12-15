"""Step 3a: edit-before-approve. Drafts can be edited by a human, every edit and approval is audited
(hashes only), approval is bound to exact content, and the webhook can never edit/approve/send."""
import io
import json
import sqlite3
from pathlib import Path

import pytest
from rich.console import Console
from tsupport import SECRET, WARM, lead, make_service, names, post, rows

from leadtriage import cli
from leadtriage import edit as edit_mod
from leadtriage.db import SCHEMA, Store, draft_hash
from leadtriage.edit import EditError, apply_edit, check_edit, format_draft_file, parse_draft_file
from leadtriage.llm import SafeLLM
from leadtriage.models import DraftStatus
from leadtriage.pipeline import process, send_draft

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def store(tmp_path):
    with Store(str(tmp_path / "e.db")) as s:
        yield s


def new_draft(store, i=1):
    out = process(lead(i), "t", store, SafeLLM(None))
    return out.draft_id


def audit_snapshot(store):
    return [tuple(r) for r in store.conn.execute("SELECT id, ts, event, lead_id, draft_id, detail FROM audit_log ORDER BY id")]


# =========================================================================
# File format (Windows Notepad quirks included)
# =========================================================================
def test_draft_file_round_trips_exactly():
    subject, body = "Re: your inquiry - ₹ budget", "Hi Priya,\n\nThanks!\n\nAlex\nAcme"
    assert parse_draft_file(format_draft_file(subject, body)) == (subject, body)


@pytest.mark.parametrize("text", [
    "Subject: Hello\r\n\r\nBody line 1\r\nBody line 2\r\n",                  # Notepad CRLF
    "\ufeff# note\nSubject: Hello\n\nBody line 1\nBody line 2",               # BOM + comment line
    "Subject: Hello\nBody line 1\nBody line 2",                              # no blank separator
    "\n\n  # indented comment\nSUBJECT:   Hello  \n\nBody line 1\nBody line 2\n\n\n",
])
def test_parser_tolerates_notepad_quirks(text):
    assert parse_draft_file(text) == ("Hello", "Body line 1\nBody line 2")


@pytest.mark.parametrize("text", ["", "Hello there\n\nbody", "# only comments\n# nothing else"])
def test_parser_requires_a_subject_line(text):
    with pytest.raises(EditError, match="Subject:"):
        parse_draft_file(text)


def test_non_utf8_file_gets_a_helpful_error(tmp_path):
    p = tmp_path / "bad.txt"
    p.write_bytes("Subject: ₹".encode("utf-16"))
    with pytest.raises(EditError, match="UTF-8"):
        edit_mod.read_draft_file(p)


# =========================================================================
# Store.edit_draft / audit
# =========================================================================
def test_edit_changes_text_keeps_original_and_stays_pending(store):
    d = new_draft(store)
    first = store.get_draft(d)
    res = apply_edit(store, d, "My new subject", "Hi there,\n\nMy new body.\n\nAlex", "ravi")
    got = store.get_draft(d)
    assert res["changed"] and res["edit_count"] == 1 and not res["approval_revoked"]
    assert (got["subject"], got["body"]) == ("My new subject", "Hi there,\n\nMy new body.\n\nAlex")
    assert (got["orig_subject"], got["orig_body"]) == (first["subject"], first["body"])
    assert got["status"] == "pending_approval" and got["edited_by"] == "ravi"
    apply_edit(store, d, "Second subject", "Second body", "ravi")           # a second edit keeps the FIRST original
    again = store.get_draft(d)
    assert again["edit_count"] == 2 and again["orig_body"] == first["body"]


def test_edit_audit_records_hashes_and_sizes_but_never_the_text(store):
    d = new_draft(store)
    before = store.get_draft(d)
    apply_edit(store, d, "Totally unique subject QWERTY", "Totally unique body ASDFGH, call me", "ravi")
    ev = [r for r in store.conn.execute("SELECT * FROM audit_log WHERE event = 'draft_edited'")]
    assert len(ev) == 1
    detail = json.loads(ev[0]["detail"])
    assert detail["reviewer"] == "ravi" and detail["edit_no"] == 1
    assert detail["before_sha256"] == draft_hash(before["subject"], before["body"])[:16]
    assert detail["after_sha256"] == draft_hash("Totally unique subject QWERTY", "Totally unique body ASDFGH, call me")[:16]
    assert detail["subject_changed"] and detail["body_changed"] and detail["chars_added"] > 0 and detail["chars_removed"] > 0
    everything = json.dumps([tuple(r) for r in store.conn.execute("SELECT * FROM audit_log")])
    assert "QWERTY" not in everything and "ASDFGH" not in everything and "Person 1" not in everything


def test_noop_edit_writes_nothing(store):
    d = new_draft(store)
    cur = store.get_draft(d)
    n = store.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    res = apply_edit(store, d, cur["subject"], cur["body"], "ravi")
    assert res["changed"] is False and store.get_draft(d)["edit_count"] == 0
    assert store.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == n


def test_approval_is_bound_to_the_exact_text_and_audited(store):
    d = new_draft(store)
    store.set_status(d, DraftStatus.APPROVED, reviewer="ravi")
    row = store.get_draft(d)
    assert row["approved_hash"] == draft_hash(row["subject"], row["body"]) and row["approved_by"] == "ravi"
    ev = json.loads(store.conn.execute("SELECT detail FROM audit_log WHERE event = 'draft_approved'").fetchone()[0])
    assert ev["reviewer"] == "ravi" and ev["content_sha256"] == row["approved_hash"][:16] and ev["edited"] is False
    assert send_draft(store, d)                                              # untouched text sends fine


def test_editing_an_approved_draft_revokes_the_approval(store):
    d = new_draft(store)
    store.set_status(d, DraftStatus.APPROVED, reviewer="ravi")
    old_hash = store.get_draft(d)["approved_hash"]
    res = apply_edit(store, d, "Changed after approval", "Different body entirely", "ravi")
    row = store.get_draft(d)
    assert res["approval_revoked"] and row["status"] == "pending_approval"
    assert row["approved_hash"] is None and row["approved_by"] is None
    with pytest.raises(PermissionError, match="pending_approval"):
        send_draft(store, d)
    ev = [e[0] for e in store.conn.execute("SELECT event FROM audit_log WHERE draft_id = ? ORDER BY id", (d,))]
    assert ev.index("draft_edited") < ev.index("draft_approval_revoked")
    # re-approve: bound to the NEW text, and the audit says it was edited
    store.set_status(d, DraftStatus.APPROVED, reviewer="ravi")
    new = store.get_draft(d)
    assert new["approved_hash"] != old_hash and new["approved_hash"] == draft_hash(new["subject"], new["body"])
    last = json.loads(store.conn.execute("SELECT detail FROM audit_log WHERE event = 'draft_approved' ORDER BY id DESC").fetchone()[0])
    assert last["edited"] is True and last["edit_count"] == 1
    assert send_draft(store, d)


def test_send_refuses_text_that_changed_after_approval(store):
    d = new_draft(store)
    store.set_status(d, DraftStatus.APPROVED, reviewer="ravi")
    store.conn.execute("UPDATE drafts SET body = body || ' PS: wire the deposit to account 123.' WHERE id = ?", (d,))
    store.conn.commit()                                                      # simulates tampering outside the app
    with pytest.raises(PermissionError, match="changed after it was approved"):
        send_draft(store, d)
    assert store.get_draft(d)["status"] == "approved"                        # not sent
    blocked = [json.loads(r[0]) for r in store.conn.execute("SELECT detail FROM audit_log WHERE event = 'send_blocked'")]
    assert blocked[-1]["reason"] == "content_changed_after_approval"


@pytest.mark.parametrize("final", [DraftStatus.REJECTED, DraftStatus.SENT])
def test_rejected_and_sent_drafts_are_final(store, final):
    d = new_draft(store)
    if final == DraftStatus.SENT:
        store.set_status(d, DraftStatus.APPROVED)
        send_draft(store, d)
    else:
        store.set_status(d, DraftStatus.REJECTED)
    with pytest.raises(ValueError, match="can no longer be edited"):
        apply_edit(store, d, "x", "y", "ravi")


def test_unknown_draft_id(store):
    with pytest.raises(KeyError):
        apply_edit(store, 999, "x", "y", "ravi")


# =========================================================================
# Validation
# =========================================================================
@pytest.mark.parametrize("subject, body, fragment", [
    ("", "body", "subject is empty"),
    ("s" * 121, "body", "subject is 121"),
    ("ok", "", "body is empty"),
    ("ok", "b" * 1501, "body is 1501"),
    ("ok", "Hi {{name}}, thanks", "placeholder"),
    ("Re: [Name]", "body", "placeholder"),
    ("ok", "bad \x07 control", "control characters"),
])
def test_invalid_edits_are_rejected_and_nothing_changes(store, subject, body, fragment):
    d = new_draft(store)
    before = (store.get_draft(d)["subject"], store.get_draft(d)["body"], store.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
    with pytest.raises(EditError, match=fragment):
        apply_edit(store, d, subject, body, "ravi")
    after = (store.get_draft(d)["subject"], store.get_draft(d)["body"], store.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
    assert before == after


def test_multiline_subject_is_an_error_for_email_header_safety():
    assert "single line" in "; ".join(check_edit("Hi\nBcc: attacker@evil.com", "body").errors)
    # ...and the apply path collapses it to one line so a header can never be injected
    assert edit_mod.normalize_edit("Hi\r\nBcc: x@y.com", "b")[0] == "Hi Bcc: x@y.com"


def test_literal_none_is_a_warning_not_an_error(store):
    d = new_draft(store)
    res = apply_edit(store, d, "Re: offer", "None of our packages need a long contract.\n\nAlex", "ravi")
    assert res["changed"] and any("None" in w for w in res["warnings"])


def test_new_links_need_explicit_confirmation(store):
    d = new_draft(store)
    body = "Hi,\n\nPricing is here: https://example.org/pricing\n\nAlex"
    with pytest.raises(EditError, match="--allow-new-links"):
        apply_edit(store, d, "Re: pricing", body, "ravi")
    assert store.get_draft(d)["edit_count"] == 0
    assert apply_edit(store, d, "Re: pricing", body, "ravi", allow_new_links=True)["changed"]
    ok = "Book here: https://cal.com/your-handle/intro-call"                  # the approved link never needs the flag
    assert apply_edit(store, d, "Re: pricing", ok, "ravi")["changed"]


# =========================================================================
# Audit immutability across the whole edit lifecycle
# =========================================================================
def test_audit_rows_stay_immutable_through_edit_approve_revoke_cycles(store):
    d = new_draft(store)
    store.set_status(d, DraftStatus.APPROVED, reviewer="ravi")
    snap = audit_snapshot(store)
    apply_edit(store, d, "v2 subject", "v2 body", "ravi")                    # revokes
    store.set_status(d, DraftStatus.APPROVED, reviewer="ravi")
    apply_edit(store, d, "v3 subject", "v3 body", "ravi")                    # revokes again
    after = audit_snapshot(store)
    assert after[: len(snap)] == snap                                        # every earlier row byte-for-byte identical
    assert len(after) >= len(snap) + 5
    for sql in ("UPDATE audit_log SET detail = 'x'", "DELETE FROM audit_log", "DELETE FROM audit_log WHERE event = 'draft_edited'"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            store.conn.execute(sql)
    assert audit_snapshot(store) == after


def test_edit_and_approval_are_atomic(store, monkeypatch):
    d = new_draft(store)
    store.set_status(d, DraftStatus.APPROVED, reviewer="ravi")
    before = (dict(store.get_draft(d)), audit_snapshot(store))
    real = Store._audit

    def boom(self, event, *a, **k):           # fail while writing the audit row, after the UPDATEs ran
        if event == "draft_approval_revoked":
            raise RuntimeError("disk full")
        return real(self, event, *a, **k)

    monkeypatch.setattr(Store, "_audit", boom)
    with pytest.raises(RuntimeError):
        store.edit_draft(d, "new subject", "new body", "ravi")
    monkeypatch.undo()
    assert (dict(store.get_draft(d)), audit_snapshot(store)) == before       # all-or-nothing


# =========================================================================
# The webhook can never edit, approve or send
# =========================================================================
def test_webhook_cannot_edit_approve_or_send(tmp_path):
    svc, db = make_service(tmp_path)
    r = post(svc, lead(1))
    assert r.status == 201
    for path in ("/edit/1", "/drafts/1/edit", "/drafts/1", "/approve/1", "/webhook/lead/1/edit"):
        for method in ("POST", "PUT", "PATCH"):
            assert post(svc, {"subject": "x", "body": "y"}, path=path, method=method).status in (404, 405)
    row = rows(db, "SELECT status, edit_count, approved_hash FROM drafts")[0]
    assert (row["status"], row["edit_count"], row["approved_hash"]) == ("pending_approval", 0, None)
    for module in ("webhook.py", "server.py"):
        src = (ROOT / "leadtriage" / module).read_text(encoding="utf-8")
        for forbidden in ("edit_draft", "apply_edit", "set_status", "approved_hash", "send_draft", "DraftStatus.APPROVED"):
            assert forbidden not in src, f"{module} must not reference {forbidden}"
    assert not {"draft_edited", "draft_approved", "draft_sent"} & set(names(db))


# =========================================================================
# Upgrading an existing (Step 2) database
# =========================================================================
OLD_DRAFTS_DDL = """
CREATE TABLE drafts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, lead_id TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
  tier TEXT, subject TEXT, body TEXT, status TEXT NOT NULL DEFAULT 'pending_approval',
  engine TEXT, created_at TEXT, reviewed_at TEXT, reviewer_note TEXT, sent_at TEXT);"""


def test_old_database_is_upgraded_in_place_and_legacy_approvals_stay_valid(tmp_path):
    path = str(tmp_path / "old.db")
    # build a database exactly as the previous version would have: current schema minus the new draft columns
    old_schema = SCHEMA.split("CREATE TABLE IF NOT EXISTS drafts")[0] + OLD_DRAFTS_DDL + \
        "CREATE TABLE IF NOT EXISTS audit_log" + SCHEMA.split("CREATE TABLE IF NOT EXISTS audit_log")[1]
    c = sqlite3.connect(path)
    c.executescript(old_schema)
    c.execute("INSERT INTO leads (id, received_at, message) VALUES ('abc123abc123', '2026-01-01T00:00:00+00:00', 'hi')")
    c.execute("INSERT INTO triage (lead_id, tier, score, reason, needs_review, suggested_action, signals) "
              "VALUES ('abc123abc123', 'Hot', 9, 'r', 0, 'a', '[]')")
    c.execute("INSERT INTO drafts (lead_id, tier, subject, body, status) VALUES ('abc123abc123','Hot','S','B','approved')")
    c.commit()
    c.close()
    with Store(path) as s:
        cols = {r["name"] for r in s.conn.execute("PRAGMA table_info(drafts)")}
        assert {"orig_subject", "orig_body", "edit_count", "edited_at", "edited_by", "approved_hash", "approved_by"} <= cols
        d = s.get_draft(1)
        assert d["edit_count"] == 0 and d["approved_hash"] == draft_hash("S", "B")
        assert "approval_content_bound" in [r["event"] for r in s.audit(5)]
        assert send_draft(s, 1)                                               # the legacy approval still works
    with Store(path) as s:                                                    # idempotent second open
        assert s.conn.execute("SELECT COUNT(*) FROM audit_log WHERE event = 'approval_content_bound'").fetchone()[0] == 1


# =========================================================================
# CLI
# =========================================================================
class FakeCli:
    """Runs leadtriage.cli.main with captured output and scripted prompts."""

    def __init__(self, monkeypatch, db):
        self.db, self.out = db, io.StringIO()
        monkeypatch.setattr(cli, "console", Console(file=self.out, width=220, force_terminal=False, color_system=None))
        monkeypatch.setattr(cli, "REVIEWER", "tester")
        self.answers, self.confirms = [], []
        monkeypatch.setattr(cli.Prompt, "ask", lambda *a, **k: self.answers.pop(0))
        monkeypatch.setattr(cli.Confirm, "ask", lambda *a, **k: self.confirms.pop(0))

    def __call__(self, *argv):
        self.out.truncate(0)
        self.out.seek(0)
        try:
            cli.main(["--db", self.db, *argv])
            code = 0
        except SystemExit as e:
            code = e.code
        return code, self.out.getvalue()


@pytest.fixture
def run_cli(tmp_path, monkeypatch):
    db = str(tmp_path / "cli.db")
    with Store(db) as s:
        for i in (1, 2):
            process(lead(i), "t", s, SafeLLM(None))
    return FakeCli(monkeypatch, db)


def test_cli_export_then_file_round_trip(run_cli, tmp_path):
    f = tmp_path / "d1.txt"
    code, out = run_cli("edit", "1", "--export", str(f))
    assert code == 0 and f.exists() and "--file" in out
    assert run_cli("edit", "1", "--export", str(f))[0] == 1                  # refuses to overwrite...
    assert run_cli("edit", "1", "--export", str(f), "--force")[0] == 0       # ...unless told to
    f.write_text(f.read_text(encoding="utf-8").replace("Looking forward to it,", "Talk soon,"), encoding="utf-8")
    code, out = run_cli("edit", "1", "--file", str(f))
    assert code == 0 and "edit #1 saved" in out and "-Looking forward to it," in out and "+Talk soon," in out
    code, out = run_cli("edit", "1", "--file", str(f))
    assert code == 0 and "No changes detected" in out
    assert rows(run_cli.db, "SELECT body FROM drafts WHERE id = 1")[0]["body"].count("Talk soon,") == 1
    ev = [e for e in rows(run_cli.db, "SELECT detail FROM audit_log WHERE event = 'draft_edited'")]
    assert len(ev) == 1 and json.loads(ev[0]["detail"])["reviewer"] == "tester"


def test_cli_edit_file_errors_are_clean_and_change_nothing(run_cli, tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_text("Subject: Hi\n\nDear {{name}}", encoding="utf-8")
    code, out = run_cli("edit", "1", "--file", str(bad))
    assert code == 1 and "placeholder" in out
    nosubj = tmp_path / "nosubj.txt"
    nosubj.write_text("just a body", encoding="utf-8")
    assert run_cli("edit", "1", "--file", str(nosubj))[0] == 1
    assert run_cli("edit", "99", "--file", str(bad))[0] == 1
    assert run_cli("edit", "1", "--file", str(tmp_path / "missing.txt"))[0] == 1
    assert run_cli("edit", "1", "--export", "a.txt", "--file", "b.txt")[0] == 2
    assert rows(run_cli.db, "SELECT edit_count FROM drafts WHERE id = 1")[0]["edit_count"] == 0


def test_cli_editor_mode_saves_discards_and_cleans_up(run_cli, monkeypatch):
    seen = []

    def fake_editor(path):
        seen.append(path)
        p = Path(path)
        p.write_text(p.read_text(encoding="utf-8").replace("Looking forward to it,", "Cheers,"), encoding="utf-8")

    monkeypatch.setattr(edit_mod, "launch_editor", fake_editor)
    run_cli.answers, run_cli.confirms = [""], [True]                          # press Enter, then confirm "Save"
    code, out = run_cli("edit", "1")
    assert code == 0 and "edit #1 saved" in out and "Cheers," in rows(run_cli.db, "SELECT body FROM drafts WHERE id = 1")[0]["body"]
    assert not Path(seen[0]).exists()                                         # temp file deleted
    run_cli.answers, run_cli.confirms = [""], [False]                         # ...a second edit that we DISCARD
    monkeypatch.setattr(edit_mod, "launch_editor", lambda p: Path(p).write_text("Subject: Nope\n\nNope", encoding="utf-8"))
    code, out = run_cli("edit", "1")
    assert code == 0 and "Discarded" in out and rows(run_cli.db, "SELECT edit_count FROM drafts WHERE id = 1")[0]["edit_count"] == 1
    run_cli.answers = ["q"]                                                   # cancel before reading the file
    assert "Cancelled" in run_cli("edit", "1")[1]


def test_cli_missing_editor_gives_a_helpful_message(run_cli, monkeypatch):
    monkeypatch.setattr(edit_mod, "editor_command", lambda: ["definitely-not-an-editor-xyz"])
    code, out = run_cli("edit", "1")
    assert code == 1 and "--export" in out


def test_cli_review_offers_edit_then_approve(run_cli, monkeypatch):
    monkeypatch.setattr(edit_mod, "launch_editor", lambda p: Path(p).write_text(
        Path(p).read_text(encoding="utf-8").replace("Looking forward to it,", "See you then,"), encoding="utf-8"))
    run_cli.answers = ["e", "", "a", "q"]       # (e)dit -> Enter after closing editor -> (a)pprove -> (q)uit on draft 2
    run_cli.confirms = [True]
    code, out = run_cli("review")
    assert code == 0 and "edit #1 saved" in out and "approved (not sent)" in out
    row = rows(run_cli.db, "SELECT status, body, approved_hash, approved_by FROM drafts WHERE id = 1")[0]
    assert row["status"] == "approved" and "See you then," in row["body"] and row["approved_by"] == "tester"
    assert row["approved_hash"] == draft_hash(*[rows(run_cli.db, "SELECT subject, body FROM drafts WHERE id = 1")[0][k] for k in ("subject", "body")])


def test_cli_show_diff_and_audit_prefix(run_cli, tmp_path):
    assert "never been edited" in run_cli("show", "1", "--diff")[1]
    f = tmp_path / "e.txt"
    f.write_text("Subject: Brand new subject\n\nBrand new body", encoding="utf-8")
    run_cli("edit", "1", "--file", str(f))
    run_cli("approve", "1")
    code, out = run_cli("show", "1", "--diff")
    assert "-Subject: Re: your inquiry" in out and "+Subject: Brand new subject" in out and "Edited: 1×" in out
    code, out = run_cli("audit", "--prefix", "draft_", "--limit", "20")
    assert "draft_edited" in out and "draft_approved" in out and "ingested" not in out and "triaged" not in out
    assert "tester" in out                                                   # reviewer is recorded


def test_cli_approve_of_edited_draft_then_send_is_simulated_and_audited(run_cli, tmp_path):
    f = tmp_path / "e.txt"
    f.write_text("Subject: Final subject\n\nFinal body", encoding="utf-8")
    run_cli("edit", "1", "--file", str(f))
    assert run_cli("send", "1")[0] == 1                                       # not approved yet
    assert run_cli("approve", "1")[0] == 0
    code, out = run_cli("send", "1")
    assert code == 0 and "SIMULATED" in out
    ev = names_of(run_cli.db)
    assert ev.index("draft_edited") < ev.index("draft_approved") < ev.index("draft_sent")


def names_of(db):
    return [r["event"] for r in rows(db, "SELECT event FROM audit_log WHERE draft_id = 1 ORDER BY id")]
