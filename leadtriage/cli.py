"""CLI built for a crisp screen recording.

  python -m leadtriage run data/sample_leads.json --mock --reset
  python -m leadtriage review            # interactive approve / reject
  python -m leadtriage send --approved   # simulated send, approved drafts only
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from .config import DB_PATH
from .db import Store
from .llm import build_llm
from .models import DraftStatus
from .pipeline import run_file, send_draft

console = Console()
STYLE = {"Hot": "bold red", "Warm": "bold yellow", "Low-Fit / Spam": "dim"}
LABEL = {"Hot": "HOT", "Warm": "WARM", "Low-Fit / Spam": "LOW-FIT"}
# NB: square brackets are rich markup; "[a]pprove" would be swallowed as a style tag.
REVIEW_PROMPT = "(a)pprove  (r)eject  (s)kip  (q)uit"


def mask_email(email: str | None) -> str:
    if not email:
        return "(no email)"
    user, _, domain = email.partition("@")
    return f"{user[:1]}***@{domain}"


def badge(tier: str, review: bool = False) -> str:
    return f"[{STYLE[tier]}]{LABEL[tier]}[/]" + (" [magenta]⚠ review[/]" if review else "")


def who(name, company, channel) -> str:
    return f"{escape(name or 'Unknown sender')}\n[dim]{escape(company or '-')} · {escape(channel or '-')}[/]"


# ---- commands --------------------------------------------------------------
def cmd_run(a) -> int:
    store = Store(a.db)
    if a.reset:
        store.reset()
    llm = build_llm(force_mock=a.mock)
    console.print(Panel(f"[bold]Inbound Lead Triage[/]  ·  engine: {escape(llm.label)}", box=box.ROUNDED))
    outcomes, notes = run_file(Path(a.path), store, llm)

    table = Table(box=box.SIMPLE_HEAD, expand=True, pad_edge=False)
    for col, kw in (("Draft", {"width": 5}), ("Lead", {"ratio": 2}), ("Tier", {"width": 14}),
                    ("Why", {"ratio": 6}), ("Next step", {"ratio": 3})):
        table.add_column(col, **kw)
    counts = {"Hot": 0, "Warm": 0, "Low-Fit / Spam": 0}
    for o in outcomes:
        t = o.triage
        counts[t.tier.value] += 1
        table.add_row(f"#{o.draft_id}", who(o.lead.name, o.lead.company, o.lead.channel),
                      badge(t.tier.value, t.needs_review), escape(t.reason), escape(t.suggested_action))
    console.print(table)
    for n in notes:
        console.print(f"[dim]· {escape(n)}[/]")
    fallback = sum(1 for o in outcomes if o.triage.engine == "mock-fallback")
    console.print(f"\n[bold red]Hot {counts['Hot']}[/]  [bold yellow]Warm {counts['Warm']}[/]  "
                  f"[dim]Low-Fit {counts['Low-Fit / Spam']}[/]   ·   {len(outcomes)} drafts [bold]pending approval[/]"
                  + (f"   ·   [magenta]{fallback} used mock fallback[/]" if fallback else ""))
    console.print("[green]Nothing has been sent.[/] Review drafts with: [bold]python -m leadtriage review[/]")
    return 0


def _draft_panel(r) -> Panel:
    sig = json.loads(r["signals"] or "[]")
    pts = "  ".join(f"[{'green' if s['points'] > 0 else 'red'}]{s['points']:+d}[/] {escape(s['reason'])}"
                    for s in sig if s["points"])
    head = (f"{badge(r['tier'], bool(r['needs_review']))}  score {r['score']}  ·  "
            f"{escape(r['name'] or 'Unknown')} <{escape(mask_email(r['email']))}>\n"
            f"[dim]Why:[/] {escape(r['reason'])}\n"
            + (f"[dim]AI note:[/] {escape(r['ai_note'])}\n" if r["ai_note"] else "")
            + (f"[dim]Signals:[/] {pts}\n" if pts else "")
            + f"[dim]Suggested:[/] {escape(r['suggested_action'])}")
    draft = f"[bold]Subject:[/] {escape(r['subject'])}\n\n{escape(r['body'])}"
    return Panel(f"{head}\n\n{draft}", title=f"Draft #{r['draft_id']}  ·  {r['status']}", box=box.ROUNDED)


def cmd_review(a) -> int:
    store = Store(a.db)
    rows = store.drafts(DraftStatus.PENDING.value)
    if not rows:
        console.print("No drafts pending approval.")
        return 0
    for r in rows:
        console.print(_draft_panel(r))
        choice = Prompt.ask(REVIEW_PROMPT, choices=["a", "r", "s", "q"], default="s")
        if choice == "q":
            break
        if choice == "a":
            store.set_status(r["draft_id"], DraftStatus.APPROVED)
            console.print("[green]✓ approved (not sent)[/]\n")
        elif choice == "r":
            note = Prompt.ask("Reason (optional)", default="")
            store.set_status(r["draft_id"], DraftStatus.REJECTED, note or None)
            console.print("[red]✗ rejected[/]\n")
    return 0


def cmd_queue(a) -> int:
    rows = Store(a.db).drafts(a.status)
    table = Table(box=box.SIMPLE_HEAD, expand=True)
    for c in ("Draft", "Tier", "Lead", "Status", "Subject"):
        table.add_column(c)
    for r in rows:
        table.add_row(f"#{r['draft_id']}", badge(r["tier"], bool(r["needs_review"])),
                      escape(r["name"] or "Unknown"), r["status"], escape(r["subject"]))
    console.print(table)
    return 0


def cmd_show(a) -> int:
    r = Store(a.db).get_draft(a.id)
    if r is None:
        console.print(f"[red]No draft #{a.id}[/]")
        return 1
    console.print(_draft_panel(r))
    return 0


def _set(a, status: DraftStatus) -> int:
    try:
        Store(a.db).set_status(a.id, status, getattr(a, "note", None))
    except (KeyError, ValueError) as e:
        console.print(f"[red]{escape(str(e))}[/]")
        return 1
    console.print(f"Draft #{a.id} → [bold]{status.value}[/]")
    return 0


def cmd_send(a) -> int:
    store = Store(a.db)
    ids = [r["draft_id"] for r in store.drafts(DraftStatus.APPROVED.value)] if a.approved else [a.id]
    if not ids or ids == [None]:
        console.print("Nothing approved to send.")
        return 0
    code = 0
    for i in ids:
        try:
            to = send_draft(store, i)
            console.print(f"[green]📤 SIMULATED send[/] draft #{i} → {escape(mask_email(to))}  [dim](v1 has no real outbound)[/]")
        except PermissionError as e:
            console.print(f"[red]⛔ {escape(str(e))}[/]")
            code = 1
        except KeyError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            code = 1
    return code


def cmd_audit(a) -> int:
    rows = Store(a.db).audit(a.limit)
    table = Table(box=box.SIMPLE_HEAD, expand=True)
    for c in ("Time (UTC)", "Event", "Lead", "Draft", "Detail"):
        table.add_column(c, overflow="fold")
    for r in rows:
        table.add_row(r["ts"][11:19], r["event"], r["lead_id"] or "", str(r["draft_id"] or ""), escape((r["detail"] or "")[:90]))
    console.print(table)
    return 0


def cmd_purge(a) -> int:
    n = Store(a.db).purge_older_than(a.days)
    console.print(f"Deleted {n} lead(s) older than {a.days} days (with their triage, drafts and audit rows).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="leadtriage", description="Inbound lead triage with human approval.")
    p.add_argument("--db", default=DB_PATH, help="SQLite path (default: leads.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="ingest a JSON/CSV file, triage, draft")
    r.add_argument("path")
    r.add_argument("--mock", action="store_true", help="force offline mock mode")
    r.add_argument("--reset", action="store_true", help="wipe the DB first (clean demo)")
    r.set_defaults(fn=cmd_run)

    sub.add_parser("review", help="interactive approve/reject").set_defaults(fn=cmd_review)

    q = sub.add_parser("queue", help="list drafts")
    q.add_argument("--status", choices=[s.value for s in DraftStatus])
    q.set_defaults(fn=cmd_queue)

    s = sub.add_parser("show", help="show one draft"); s.add_argument("id", type=int); s.set_defaults(fn=cmd_show)
    ap = sub.add_parser("approve", help="approve a draft"); ap.add_argument("id", type=int)
    ap.set_defaults(fn=lambda a: _set(a, DraftStatus.APPROVED))
    rj = sub.add_parser("reject", help="reject a draft"); rj.add_argument("id", type=int); rj.add_argument("--note")
    rj.set_defaults(fn=lambda a: _set(a, DraftStatus.REJECTED))

    sd = sub.add_parser("send", help="SIMULATED send; refuses unapproved drafts")
    sd.add_argument("id", type=int, nargs="?"); sd.add_argument("--approved", action="store_true")
    sd.set_defaults(fn=cmd_send)

    au = sub.add_parser("audit", help="show the audit log"); au.add_argument("--limit", type=int, default=12)
    au.set_defaults(fn=cmd_audit)

    pg = sub.add_parser("purge", help="delete leads older than N days")
    pg.add_argument("--days", type=int, required=True); pg.set_defaults(fn=cmd_purge)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.cmd == "send" and not args.approved and args.id is None:
        console.print("[red]Give a draft id or use --approved[/]")
        sys.exit(2)
    sys.exit(args.fn(args))
