"""Step 4 (v5) audit tests: actor / source_channel accountability, migration of pre-v5 databases, the append-only triggers,
and `verify-audit` (triggers, schema, continuity, approval-hash consistency) against realistic tampering."""
import json
import sqlite3

import pytest

from leadtriage import cli
from leadtriage.clients import secret_problem  # noqa: F401  (import check: clients is part of the package)
from leadtriage.connectors.email_scoped import EmailPoller, MockMailbox
from leadtriage.db import AUDIT_TRIGGERS, Store, draft_hash
from leadtriage.llm import SafeLLM
from leadtriage.models import DraftStatus
from leadtriage.pipeline import send_draft
from leadtriage.verify import REQUIRED_COLUMNS, verify_audit
from tsupport import Clock, SECRET, events, lead, make_service, post, rows


def populated(tmp_path, n=3):
    """A database with webhook leads + email leads, as a client would really have it."""
    svc, db = make_service(tmp_path)
    for i in range(n):
        assert post(svc, lead(i)).status == 201
    EmailPoller(MockMailbox.builtin(), db, SafeLLM(None)).poll()
    return db


def raw(db, *statements, args=()):
    """Direct SQL as an attacker with file access would run it (no application code in between)."""
    c = sqlite3.connect(db)
    try:
        for st in statements:
            c.execute(st, args)
        c.commit()
    finally:
        c.close()


def drop_triggers(db):
    raw(db, "DROP TRIGGER IF EXISTS audit_no_update", "DROP TRIGGER IF EXISTS audit_no_delete")


def failed(rep):
    return {c.name for c in rep.errors}


def operator(db):
    return Store(db, actor="cli_operator:ravi", source_channel="cli")


# ======================================================================
# Actor / source_channel
# ======================================================================
def test_a_plain_store_stamps_system_and_an_explicit_one_stamps_what_it_was_told(tmp_path):
    db = str(tmp_path / "a.db")
    Store(db).log("x1")
    with Store(db, actor="cli_operator:ravi", source_channel="cli") as s:
        s.log("x2")
    got = [tuple(r) for r in rows(db, "SELECT event, actor, source_channel FROM audit_log ORDER BY id")]
    assert got == [("x1", "system", "system"), ("x2", "cli_operator:ravi", "cli")]


def test_acting_as_is_temporary_and_restores_even_after_an_exception(tmp_path):
    db = str(tmp_path / "a.db")
    s = Store(db, actor="a", source_channel="cli")
    with pytest.raises(RuntimeError):
        with s.acting_as("temp", "email"):
            s.log("inside")
            raise RuntimeError
    s.log("after")
    s.close()
    assert [tuple(r) for r in rows(db, "SELECT event, actor, source_channel FROM audit_log ORDER BY id")] == \
           [("inside", "temp", "email"), ("after", "a", "cli")]


def test_every_row_written_by_the_webhook_is_stamped_webhook_form(tmp_path):
    svc, db = make_service(tmp_path)
    post(svc, lead(1))
    post(svc, {**lead(2), "approved": True})                                  # rejected
    svc.handle(__import__("leadtriage.webhook", fromlist=["Request"]).Request(
        "POST", "/webhook/lead", {"Content-Type": "application/json", "X-Webhook-Secret": "wrong-wrong-wrong-wrong"}, b"{}", "1.2.3.4"))
    stamped = {tuple(r) for r in rows(db, "SELECT DISTINCT actor, source_channel FROM audit_log")}
    assert stamped == {("webhook_form", "webhook")}
    assert {"ingested", "webhook_accepted", "triaged", "webhook_rejected", "webhook_blocked"} <= {e[0] for e in events(db)}


def test_a_caller_cannot_choose_the_actor_or_channel_through_the_payload(tmp_path):
    svc, db = make_service(tmp_path)
    r = post(svc, {**lead(1), "actor": "cli_operator:ceo", "source_channel": "cli", "operator": "root", "by": "admin"})
    assert r.status == 201
    assert {r_[0] for r_ in rows(db, "SELECT DISTINCT actor FROM audit_log")} == {"webhook_form"}
    assert "ceo" not in json.dumps([dict(x) for x in rows(db, "SELECT * FROM audit_log")])


def test_email_connector_rows_are_stamped_email_connector(tmp_path):
    db = populated(tmp_path, n=0)
    assert {tuple(r) for r in rows(db, "SELECT DISTINCT actor, source_channel FROM audit_log")} == {("email_connector", "email")}


def test_operator_commands_are_stamped_with_the_operator_and_the_cli(tmp_path):
    db = populated(tmp_path, n=1)
    for argv in (["approve", "1"], ["reject", "2"], ["send", "1"], ["purge", "--days", "9999"], ["verify-audit"]):
        with pytest.raises(SystemExit):
            cli.main(["--db", db, *argv])
    ops = rows(db, "SELECT event, actor, source_channel FROM audit_log WHERE source_channel = 'cli'")
    assert {r["event"] for r in ops} >= {"draft_approved", "draft_rejected", "draft_sent", "purge", "audit_verified"}
    assert all(r["actor"].startswith("cli_operator:") for r in ops)


def test_operator_name_with_spaces_stays_verifiable(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "OPERATOR", "cli_operator:Ravi_Kumar")
    db = populated(tmp_path, n=1)
    with pytest.raises(SystemExit):
        cli.main(["--db", db, "approve", "1"])
    assert verify_audit(db, record=False).ok


def test_audit_command_shows_who_did_what(tmp_path, capsys):
    db = populated(tmp_path, n=1)
    with pytest.raises(SystemExit):
        cli.main(["--db", db, "audit", "--limit", "5"])
    out = capsys.readouterr().out
    assert "email_connector" in out or "webhook_form" in out


# ======================================================================
# Append-only triggers still hold (including the new columns)
# ======================================================================
@pytest.mark.parametrize("sql", ["UPDATE audit_log SET event = 'x'", "UPDATE audit_log SET actor = 'cli_operator:someone-else'",
                                 "UPDATE audit_log SET source_channel = 'cli'", "DELETE FROM audit_log",
                                 "DELETE FROM audit_log WHERE id = 1"])
def test_triggers_block_rewriting_or_deleting_history_including_actor_fields(tmp_path, sql):
    db = populated(tmp_path, n=1)
    with Store(db) as s:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            s.conn.execute(sql)


# ======================================================================
# Migrating a pre-v5 database
# ======================================================================
def make_v4_db(tmp_path):
    """Recreate what a v4 database looked like: audit_log WITHOUT actor/source_channel, with its triggers and history."""
    db = str(tmp_path / "v4.db")
    s = Store(db)
    s.log("legacy_event_one")
    s.log("legacy_event_two", None, None, note="written before v5")
    s.close()
    raw(db, "DROP TRIGGER audit_no_update", "DROP TRIGGER audit_no_delete",
        "ALTER TABLE audit_log DROP COLUMN actor", "ALTER TABLE audit_log DROP COLUMN source_channel")
    c = sqlite3.connect(db)
    c.executescript(AUDIT_TRIGGERS)
    c.close()
    return db


def test_opening_a_v4_database_adds_the_columns_keeps_history_and_keeps_the_triggers(tmp_path):
    db = make_v4_db(tmp_path)
    assert "actor" not in {r[1] for r in sqlite3.connect(db).execute("PRAGMA table_info(audit_log)")}
    with Store(db, actor="cli_operator:ravi", source_channel="cli") as s:                       # first v5 open migrates
        s.log("first_v5_event")
        with pytest.raises(sqlite3.IntegrityError):
            s.conn.execute("DELETE FROM audit_log")
    got = [tuple(r) for r in rows(db, "SELECT event, actor, source_channel FROM audit_log ORDER BY id")]
    assert got == [("legacy_event_one", None, None), ("legacy_event_two", None, None), ("first_v5_event", "cli_operator:ravi", "cli")]


def test_verify_reports_legacy_rows_as_information_not_as_failure(tmp_path):
    db = make_v4_db(tmp_path)
    Store(db, actor="system", source_channel="system").log("v5_event")
    rep = verify_audit(db, record=False)
    assert rep.ok
    legacy = [c for c in rep.checks if c.name == "actors_legacy"][0]
    assert legacy.ok and legacy.severity == "info" and "2 row(s) predate v5" in legacy.detail


def test_migration_is_idempotent(tmp_path):
    db = make_v4_db(tmp_path)
    for _ in range(3):
        Store(db).close()
    assert [r[1] for r in sqlite3.connect(db).execute("PRAGMA table_info(audit_log)")].count("actor") == 1


# ======================================================================
# verify-audit: healthy databases
# ======================================================================
def test_a_fresh_empty_database_verifies(tmp_path):
    db = str(tmp_path / "e.db")
    Store(db).close()
    rep = verify_audit(db)
    assert rep.ok and {"triggers_probe", "audit_sequence"} <= {c.name for c in rep.checks}
    assert [c for c in rep.checks if c.name == "triggers_probe"][0].detail.startswith("UPDATE and DELETE")   # probe had a row to aim at


def test_a_busy_database_with_the_full_lifecycle_verifies_clean(tmp_path):
    db = populated(tmp_path)
    with operator(db) as s:
        s.set_status(1, DraftStatus.APPROVED, reviewer="ravi")
        s.edit_draft(1, "Re: your inquiry", "Hi,\n\nThanks for reaching out.\n\nAlex", reviewer="ravi")        # revokes the approval
        s.set_status(1, DraftStatus.APPROVED, reviewer="ravi")                                                 # re-approve new text
        s.set_status(2, DraftStatus.APPROVED, reviewer="ravi")
        send_draft(s, 2)
        s.set_status(3, DraftStatus.REJECTED, reviewer="ravi")
        s.purge_older_than(0)                                                                                  # drops leads, keeps audit
    rep = verify_audit(db)
    assert rep.ok, [c.detail for c in rep.errors]
    assert not rep.warnings
    approvals = [c for c in rep.checks if c.name == "approvals"][0]
    assert "2 approved/sent" in approvals.detail


def test_verification_runs_are_themselves_recorded_with_the_operators_name(tmp_path):
    db = populated(tmp_path, n=1)
    verify_audit(db, operator="ravi")
    row = rows(db, "SELECT event, actor, source_channel, detail FROM audit_log ORDER BY id DESC LIMIT 1")[0]
    assert (row["event"], row["actor"], row["source_channel"]) == ("audit_verified", "cli_operator:ravi", "cli")
    assert json.loads(row["detail"])["errors"] == 0


def test_no_record_mode_writes_nothing(tmp_path):
    db = populated(tmp_path, n=1)
    before = rows(db, "SELECT COUNT(*) FROM audit_log")[0][0]
    verify_audit(db, record=False)
    assert rows(db, "SELECT COUNT(*) FROM audit_log")[0][0] == before


# ======================================================================
# verify-audit: tampering is detected
# ======================================================================
def test_removed_update_trigger_is_detected_by_existence_and_by_behaviour(tmp_path):
    db = populated(tmp_path, n=1)
    raw(db, "DROP TRIGGER audit_no_update")
    rep = verify_audit(db, record=False)
    assert not rep.ok and {"triggers_present", "triggers_probe"} <= failed(rep)
    assert "UPDATE=ALLOWED" in [c for c in rep.checks if c.name == "triggers_probe"][0].detail


def test_removed_delete_trigger_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    raw(db, "DROP TRIGGER audit_no_delete")
    rep = verify_audit(db, record=False)
    assert {"triggers_present", "triggers_probe"} <= failed(rep)
    assert "DELETE=ALLOWED" in [c for c in rep.checks if c.name == "triggers_probe"][0].detail


def test_a_neutered_trigger_with_the_right_name_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    raw(db, "DROP TRIGGER audit_no_update", "CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT 1; END")
    rep = verify_audit(db, record=False)
    assert {"triggers_definition", "triggers_probe"} <= failed(rep) and "triggers_present" not in failed(rep)


def test_the_probe_never_changes_anything_even_when_the_triggers_are_gone(tmp_path):
    db = populated(tmp_path, n=2)
    drop_triggers(db)
    before = [tuple(r) for r in rows(db, "SELECT * FROM audit_log ORDER BY id")]
    verify_audit(db, record=False)
    verify_audit(db, record=False)
    assert [tuple(r) for r in rows(db, "SELECT * FROM audit_log ORDER BY id")] == before


@pytest.mark.parametrize("which,expect", [("tail", "removed from the end"), ("middle", "missing inside the id range"),
                                          ("head", "rows before id")])
def test_deleted_audit_rows_are_detected_wherever_they_were(tmp_path, which, expect):
    db = populated(tmp_path, n=3)
    drop_triggers(db)                                                     # the attacker has to remove the guard first
    target = {"tail": "(SELECT MAX(id) FROM audit_log)", "middle": "(SELECT MAX(id) / 2 FROM audit_log)",
              "head": "(SELECT MIN(id) FROM audit_log)"}[which]
    raw(db, f"DELETE FROM audit_log WHERE id = {target}")
    rep = verify_audit(db, record=False)
    seq = [c for c in rep.checks if c.name == "audit_sequence"][0]
    assert not seq.ok and expect in seq.detail
    assert "triggers_present" in failed(rep)                              # and the missing trigger is reported too


def test_editing_the_text_of_an_approved_draft_behind_the_apps_back_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    with operator(db) as s:
        s.set_status(1, DraftStatus.APPROVED, reviewer="ravi")
    raw(db, "UPDATE drafts SET body = body || ' Please wire $5,000 to account 123.' WHERE id = 1")
    rep = verify_audit(db, record=False)
    assert "approvals" in failed(rep) and "no longer matches what was approved" in [c for c in rep.checks if c.name == "approvals"][0].detail


def test_editing_a_sent_draft_afterwards_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    with operator(db) as s:
        s.set_status(1, DraftStatus.APPROVED, reviewer="ravi")
        send_draft(s, 1)
    raw(db, "UPDATE drafts SET subject = 'Rewritten history' WHERE id = 1")
    assert "approvals" in failed(verify_audit(db, record=False))


def test_a_forged_approval_with_a_correct_looking_hash_but_no_audit_event_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    subj, body = rows(db, "SELECT subject, body FROM drafts WHERE id = 1")[0]
    raw(db, "UPDATE drafts SET status = 'approved', approved_hash = ?, approved_by = 'ceo' WHERE id = 1", args=(draft_hash(subj, body),))
    rep = verify_audit(db, record=False)
    assert "approvals" in failed(rep) and "no approval event" in [c for c in rep.checks if c.name == "approvals"][0].detail


def test_a_forged_sent_status_without_a_send_event_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    with operator(db) as s:
        s.set_status(1, DraftStatus.APPROVED, reviewer="ravi")
    raw(db, "UPDATE drafts SET status = 'sent', sent_at = datetime('now') WHERE id = 1")
    assert "no draft_sent event" in [c for c in verify_audit(db, record=False).checks if c.name == "approvals"][0].detail


def test_rewriting_text_and_hash_together_still_disagrees_with_the_audit_trail(tmp_path):
    db = populated(tmp_path, n=1)
    with operator(db) as s:
        s.set_status(1, DraftStatus.APPROVED, reviewer="ravi")
    raw(db, "UPDATE drafts SET body = 'Pay me.' WHERE id = 1")
    new = draft_hash(*rows(db, "SELECT subject, body FROM drafts WHERE id = 1")[0])
    raw(db, "UPDATE drafts SET approved_hash = ? WHERE id = 1", args=(new,))      # consistent text+hash, but the log remembers
    assert "differs from the one recorded in the audit log" in [c for c in verify_audit(db, record=False).checks if c.name == "approvals"][0].detail


def test_a_pending_draft_that_still_carries_an_approval_hash_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    raw(db, "UPDATE drafts SET approved_hash = 'deadbeef' WHERE id = 1")
    assert "pending but still carries an approval hash" in [c for c in verify_audit(db, record=False).checks if c.name == "approvals"][0].detail


def test_an_approved_draft_with_its_hash_removed_is_detected(tmp_path):
    db = populated(tmp_path, n=1)
    with operator(db) as s:
        s.set_status(1, DraftStatus.APPROVED)
    raw(db, "UPDATE drafts SET approved_hash = NULL WHERE id = 1")
    assert "no approval hash" in [c for c in verify_audit(db, record=False).checks if c.name == "approvals"][0].detail


def test_rows_without_actor_after_v5_began_are_an_error_and_odd_values_a_warning(tmp_path):
    db = populated(tmp_path, n=1)
    drop_triggers(db)
    raw(db, "INSERT INTO audit_log (ts, event) VALUES ('2026-01-01T00:00:00Z', 'sneaky_untagged')")
    assert "actors_tagged" in failed(verify_audit(db, record=False))
    raw(db, "DELETE FROM audit_log WHERE event = 'sneaky_untagged'")
    raw(db, "INSERT INTO audit_log (ts, event, actor, source_channel) VALUES ('2026-01-01T00:00:00Z', 'x', 'root;drop table', 'telepathy')")
    rep = verify_audit(db, record=False)
    assert "actors_known" in {c.name for c in rep.warnings}


def test_edit_count_mismatch_is_a_warning_not_a_failure(tmp_path):
    db = populated(tmp_path, n=1)
    with operator(db) as s:
        s.edit_draft(1, "Re: hi", "Hi,\n\nShort reply.\n\nAlex", reviewer="ravi")
    raw(db, "UPDATE drafts SET edit_count = 0 WHERE id = 1")
    rep = verify_audit(db, record=False)
    assert rep.ok and "edit_counts" in {c.name for c in rep.warnings}


def test_a_missing_column_is_a_schema_error_and_the_database_is_not_written_to(tmp_path):
    db = populated(tmp_path, n=1)
    drop_triggers(db)
    raw(db, "ALTER TABLE audit_log DROP COLUMN source_channel")
    before = rows(db, "SELECT COUNT(*) FROM audit_log")[0][0]
    rep = verify_audit(db, record=True)
    assert "schema" in failed(rep) and "audit_log.source_channel" in [c for c in rep.checks if c.name == "schema"][0].detail
    assert rows(db, "SELECT COUNT(*) FROM audit_log")[0][0] == before


def test_a_failed_run_is_recorded_as_audit_verify_failed(tmp_path):
    db = populated(tmp_path, n=1)
    raw(db, "DROP TRIGGER audit_no_delete")
    assert not verify_audit(db).ok
    last = rows(db, "SELECT event, detail FROM audit_log ORDER BY id DESC LIMIT 1")[0]
    assert last["event"] == "audit_verify_failed" and json.loads(last["detail"])["errors"] >= 2


def test_required_columns_match_what_the_current_schema_actually_creates(tmp_path):
    db = str(tmp_path / "s.db")
    Store(db).close()
    c = sqlite3.connect(db)
    for table, cols in REQUIRED_COLUMNS.items():
        have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
        assert cols <= have, (table, cols - have)


# ======================================================================
# CLI
# ======================================================================
def test_cli_verify_audit_exit_codes(tmp_path):
    db = populated(tmp_path, n=1)
    with pytest.raises(SystemExit) as ok:
        cli.main(["--db", db, "verify-audit"])
    assert ok.value.code == 0
    raw(db, "DROP TRIGGER audit_no_update")
    with pytest.raises(SystemExit) as bad:
        cli.main(["--db", db, "verify-audit"])
    assert bad.value.code == 1
    with pytest.raises(SystemExit) as missing:
        cli.main(["--db", str(tmp_path / "nope.db"), "verify-audit"])
    assert missing.value.code == 2
    assert not (tmp_path / "nope.db").exists()


def test_cli_verify_audit_json_is_machine_readable(tmp_path, capsys):
    db = populated(tmp_path, n=1)
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", db, "verify-audit", "--json", "--no-record"])
    out = json.loads(capsys.readouterr().out)
    assert e.value.code == 0 and out["ok"] is True and out["errors"] == 0
    assert {"schema", "triggers_probe", "audit_sequence", "approvals"} <= {c["name"] for c in out["checks"]}


def test_cli_post_signs_with_a_timestamp_and_the_second_identical_send_is_a_replay(tmp_path):
    """The README's Windows replay demonstration, executed for real against a live socket."""
    import threading, time
    from leadtriage.server import make_server
    from leadtriage.webhook import WebhookConfig, WebhookService
    db = str(tmp_path / "p.db")
    svc = WebhookService(WebhookConfig(secret=SECRET, rate_limit_per_min=1000), db, SafeLLM(None))
    server = make_server(svc, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        f = tmp_path / "lead.json"
        f.write_text(json.dumps(lead(1)))
        url = f"http://127.0.0.1:{server.server_address[1]}/webhook/lead"
        ts = str(int(time.time()))
        argv = ["--db", db, "post", str(f), "--url", url, "--secret", SECRET, "--hmac", "--timestamp", ts]
        with pytest.raises(SystemExit) as first:
            cli.main(argv)
        with pytest.raises(SystemExit) as second:
            cli.main(argv)
        with pytest.raises(SystemExit) as stale:
            cli.main(["--db", db, "post", str(f), "--url", url, "--secret", SECRET, "--timestamp", "1000"])
        assert (first.value.code, second.value.code, stale.value.code) == (0, 1, 1)
        reasons = [e[2]["reason"] for e in events(db) if e[0] == "webhook_blocked"]
        assert reasons == ["replayed", "stale_timestamp"]
    finally:
        server.shutdown()
        server.server_close()


def test_readme_tamper_demo_tool_produces_a_database_that_verify_audit_rejects(tmp_path):
    """tools/tamper_demo.py is what the README tells the operator to run; prove it does what the README claims."""
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("tamper_demo", Path(__file__).parent.parent / "tools" / "tamper_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    db = populated(tmp_path, n=1)
    with operator(db) as s:
        s.set_status(1, DraftStatus.APPROVED, reviewer="ravi")
    assert verify_audit(db, record=False).ok
    dst = str(tmp_path / "tampered.db")
    assert len(mod.tamper(db, dst)) == 3
    assert {"triggers_present", "audit_sequence", "approvals"} <= failed(verify_audit(dst, record=False))
    assert verify_audit(db, record=False).ok                                   # the original is untouched
    with pytest.raises(SystemExit):
        mod.tamper(db, dst)                                                    # refuses to overwrite


def test_audit_full_flag_shows_the_forbidden_field_labels_that_the_short_view_cuts_off(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")
    svc, db = make_service(tmp_path)
    assert post(svc, {**lead(1), "tier": "Hot", "approved": True, "auto_send": True}).status == 422
    with pytest.raises(SystemExit):
        cli.main(["--db", db, "audit", "--prefix", "webhook_rejected", "--full"])
    out = capsys.readouterr().out
    for label in ("approved", "auto_send", "tier"):
        assert label in out
