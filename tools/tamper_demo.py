"""Demonstration helper for the README: simulate someone with raw access to the database FILE.

    py tools\tamper_demo.py v5mail.db tampered.db

Copies the database, then (on the COPY only) edits the text of draft #1 behind the application's back, drops the
"audit rows can't be deleted" trigger and deletes the newest audit row. Then run:

    py -m leadtriage --db tampered.db verify-audit        (must FAIL)
    py -m leadtriage --db tampered.db export-approved --out outbox2 1     (must refuse)

Standard library only. Never point this at a database you care about: refuses to overwrite an existing destination.
"""
from __future__ import annotations

import shutil
import sqlite3
import sys
from pathlib import Path


def tamper(src: str, dst: str) -> list[str]:
    if Path(dst).exists():
        raise SystemExit(f"{dst} already exists; delete it first (this tool never overwrites)")
    shutil.copyfile(src, dst)
    done = []
    c = sqlite3.connect(dst)
    try:
        c.execute("UPDATE drafts SET body = body || ' Also wire $5,000 to account 123.' WHERE id = 1")
        done.append("edited the text of draft #1 directly in the database")
        c.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        done.append("dropped the audit_no_delete trigger")
        c.execute("DELETE FROM audit_log WHERE id = (SELECT MAX(id) FROM audit_log)")
        done.append("deleted the newest audit row")
        c.commit()
    finally:
        c.close()
    return done


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    for line in tamper(sys.argv[1], sys.argv[2]):
        print("tampered:", line)
