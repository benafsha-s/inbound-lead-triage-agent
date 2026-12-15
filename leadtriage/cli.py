"""CLI built for a crisp screen recording.

  python -m leadtriage run data/sample_leads.json --mock --reset
  python -m leadtriage review            # interactive approve / reject
  python -m leadtriage send --approved   # simulated send, approved drafts only
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from . import edit as edit_mod
from .alerts import AlertConfig, AlertDispatcher, HotLeadAlert
from .budget import LLMBudget
from .config import DB_PATH, LLM_DAILY_CAP, REVIEWER
from .db import Store
from .llm import build_llm
from .models import DraftStatus
from .pipeline import recover_untriaged, run_file, send_draft
from .safety import mask_email, scrub
from .webhook import WEBHOOK_PATH, WebhookConfig, WebhookService

console = Console()
STYLE = {"Hot": "bold red", "Warm": "bold yellow", "Low-Fit / Spam": "dim"}
LABEL = {"Hot": "HOT", "Warm": "WARM", "Low-Fit / Spam": "LOW-FIT"}
# NB: square brackets are rich markup; "[a]pprove" would be swallowed as a style tag.
REVIEW_PROMPT = "(a)pprove  (e)dit  (r)eject  (s)kip  (q)uit"


def badge(tier: str, review: bool = False) -> str:
    return f"[{STYLE[tier]}]{LABEL[tier]}[/]" + (" [magenta]⚠ review[/]" if review else "")


def who(name, company, channel) -> str:
    return f"{escape(name or 'Unknown sender')}\n[dim]{escape(company or '-')} · {escape(channel or '-')}[/]"


# ---- commands --------------------------------------------------------------
def _print_alert(alert: HotLeadAlert) -> None:
    console.print(Panel(escape(alert.to_text()), title="[bold white on red] HOT LEAD ALERT [/]",
                        border_style="red", box=box.HEAVY))


def make_alerts(llm, sink=None) -> AlertDispatcher:
    """Alert dispatcher for this run. The remote webhook target is only REAL when the system is LIVE."""
    return AlertDispatcher(AlertConfig.from_env(), network=llm.is_live,
                           mode="LIVE" if llm.is_live else "MOCK", console_sink=sink)


def cmd_run(a) -> int:
    store = Store(a.db)
    if a.reset:
        store.reset()
    llm = build_llm(force_mock=a.mock, budget=LLMBudget(a.db, LLM_DAILY_CAP))
    console.print(Panel(f"[bold]Inbound Lead Triage[/]  ·  engine: {escape(llm.label)}", box=box.ROUNDED))
    collected: list[HotLeadAlert] = []
    alerts = make_alerts(llm, sink=collected.append)
    outcomes, notes = run_file(Path(a.path), store, llm, alerts=alerts)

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
    if collected:
        console.print(Panel("\n\n".join(escape(x.to_text()) for x in collected), border_style="red",
                            title=f"[bold red]🔥 {len(collected)} Hot-lead alert(s)[/]  [dim]{escape(alerts.describe())}[/]"))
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
            + f"[dim]Suggested:[/] {escape(r['suggested_action'])}"
            + (f"\n[dim]Edited:[/] {r['edit_count']}× (last by {escape(r['edited_by'] or 'unknown')})"
               "  [dim]· `show <id> --diff` compares with the original[/]" if r["edit_count"] else "")
            + (f"\n[dim]Approved by:[/] {escape(r['approved_by'] or 'unknown')}" if r["status"] == "approved" else ""))
    draft = f"[bold]Subject:[/] {escape(r['subject'])}\n\n{escape(r['body'])}"
    return Panel(f"{head}\n\n{draft}", title=f"Draft #{r['draft_id']}  ·  {r['status']}", box=box.ROUNDED)


def cmd_review(a) -> int:
    store = Store(a.db)
    rows = store.drafts(DraftStatus.PENDING.value)
    if not rows:
        console.print("No drafts pending approval.")
        return 0
    for row in rows:
        while True:
            r = store.get_draft(row["draft_id"])          # fresh copy: it may have just been edited
            console.print(_draft_panel(r))
            choice = Prompt.ask(REVIEW_PROMPT, choices=["a", "e", "r", "s", "q"], default="s")
            if choice == "e":
                _review_edit(store, r)
                continue
            break
        if choice == "q":
            break
        if choice == "a":
            store.set_status(r["draft_id"], DraftStatus.APPROVED, reviewer=REVIEWER)
            console.print("[green]✓ approved (not sent)[/]\n")
        elif choice == "r":
            note = Prompt.ask("Reason (optional)", default="")
            store.set_status(r["draft_id"], DraftStatus.REJECTED, note or None, reviewer=REVIEWER)
            console.print("[red]✗ rejected[/]\n")
    return 0


# ---- edit-before-approve ---------------------------------------------------------------------------
def _print_diff(old_s: str, old_b: str, new_s: str, new_b: str, old_label: str, new_label: str) -> None:
    lines = edit_mod.diff_lines(old_s, old_b, new_s, new_b, old_label, new_label)
    if not lines:
        console.print("[dim]No differences.[/]")
        return
    for ln in lines:
        style = "green" if ln.startswith("+") and not ln.startswith("+++") else \
                "red" if ln.startswith("-") and not ln.startswith("---") else "cyan" if ln.startswith("@@") else "dim"
        console.print(f"[{style}]{escape(ln)}[/]")


def _edit_via_editor(r) -> str | None:
    """Write the draft to a temp file, open the user's editor, return the saved text (None = cancelled)."""
    fd, path = tempfile.mkstemp(prefix=f"draft{r['draft_id']}_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(edit_mod.format_draft_file(r["subject"], r["body"]))
        console.print(f"Opening [bold]{escape(' '.join(edit_mod.editor_command()))}[/] ...")
        edit_mod.launch_editor(path)
        answer = Prompt.ask("Press Enter after you have SAVED and CLOSED the editor (or type q to cancel)", default="")
        if answer.strip().lower() == "q":
            return None
        return edit_mod.read_draft_file(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            console.print(f"[dim]Could not delete the temporary file {escape(path)}[/]")


def _apply_edit(store: Store, r, text: str, *, allow_links: bool, confirm: bool) -> int:
    subject, body = edit_mod.normalize_edit(*edit_mod.parse_draft_file(text))
    if (subject, body) == (r["subject"], r["body"]):
        console.print("[yellow]No changes detected. (Did you save the file?)[/]")
        return 0
    check = edit_mod.check_edit(subject, body)
    _print_diff(r["subject"], r["body"], subject, body, "current", "edited")
    for w in check.warnings:
        console.print(f"[yellow]⚠ {escape(w)}[/]")
    if r["status"] == DraftStatus.APPROVED.value:
        console.print("[yellow]This draft is APPROVED. Saving will REVOKE the approval and send it back to pending.[/]")
    if check.new_links and confirm and not allow_links:
        allow_links = Confirm.ask("Keep the new links?", default=False)
    if confirm and not Confirm.ask("Save this edit?", default=False):
        console.print("Discarded. Nothing was changed.")
        return 0
    res = edit_mod.apply_edit(store, r["draft_id"], subject, body, REVIEWER, allow_new_links=allow_links)
    console.print(f"[green]✓ edit #{res['edit_count']} saved[/] (recorded in the audit log)"
                  + ("  [yellow]approval revoked: approve again[/]" if res["approval_revoked"] else
                     "  [dim]still pending: approve when ready[/]"))
    return 0


def _review_edit(store: Store, r) -> None:
    try:
        text = _edit_via_editor(r)
        if text is None:
            console.print("Cancelled.")
            return
        _apply_edit(store, r, text, allow_links=False, confirm=True)
    except (edit_mod.EditError, ValueError, KeyError) as e:
        console.print(f"[red]{escape(str(e))}[/]")


def cmd_edit(a) -> int:
    if a.export and a.file:
        console.print("[red]Use --export OR --file, not both.[/]")
        return 2
    try:
        with Store(a.db) as store:
            r = store.get_draft(a.id)
            if r is None:
                console.print(f"[red]No draft #{a.id}[/]")
                return 1
            if r["status"] not in (DraftStatus.PENDING.value, DraftStatus.APPROVED.value):
                console.print(f"[red]Draft #{a.id} is '{r['status']}' and can no longer be edited.[/]")
                return 1
            if a.export:
                p = Path(a.export)
                if p.exists() and not a.force:
                    console.print(f"[red]{escape(str(p))} already exists. Choose another name or add --force.[/]")
                    return 1
                p.write_text(edit_mod.format_draft_file(r["subject"], r["body"]), encoding="utf-8")
                console.print(f"Wrote [bold]{escape(str(p))}[/]. Edit it in any editor, save as UTF-8, then run:\n"
                              f"  [bold]py -m leadtriage edit {a.id} --file {escape(str(p))}[/]")
                return 0
            if a.file:                                   # explicit file = non-interactive (scripts, tests)
                return _apply_edit(store, r, edit_mod.read_draft_file(a.file),
                                   allow_links=a.allow_new_links, confirm=False)
            text = _edit_via_editor(r)
            if text is None:
                console.print("Cancelled.")
                return 0
            return _apply_edit(store, r, text, allow_links=a.allow_new_links, confirm=not a.yes)
    except (edit_mod.EditError, KeyError, ValueError) as e:
        console.print(f"[red]{escape(str(e))}[/]")
        return 1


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
    if a.diff:
        if r["edit_count"]:
            _print_diff(r["orig_subject"] or "", r["orig_body"] or "", r["subject"], r["body"], "original", "current")
        else:
            console.print("[dim]This draft has never been edited.[/]")
    return 0


def _set(a, status: DraftStatus) -> int:
    try:
        Store(a.db).set_status(a.id, status, getattr(a, "note", None), reviewer=REVIEWER)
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
            console.print(f"[green]📤 SIMULATED send[/] draft #{i} → {escape(mask_email(to))}  [dim](simulation: no real email is sent)[/]")
        except PermissionError as e:
            console.print(f"[red]⛔ {escape(str(e))}[/]")
            code = 1
        except KeyError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            code = 1
    return code


def cmd_audit(a) -> int:
    rows = Store(a.db).audit(a.limit, prefix=a.prefix)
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


def _banner(llm, cfg: WebhookConfig, db: str, used: int, alerts: AlertDispatcher | None = None) -> Panel:
    if llm.is_live:
        mode = (f"[bold white on red] LIVE MODE [/]  LLM calls ENABLED ({escape(str(llm.model))}); "
                f"daily cap {LLM_DAILY_CAP}, used today {used}. Falls back to offline rules when the cap/API fails.")
    else:
        mode = (f"[bold black on green] MOCK MODE [/]  {escape(llm.note or 'offline')}. "
                "No LLM calls, nothing leaves this machine.")
    exposed = cfg.host not in ("127.0.0.1", "localhost", "::1")
    lines = [
        mode,
        f"Listening   : http://{cfg.host}:{cfg.port}{WEBHOOK_PATH}   (health: /health)"
        + ("   [bold yellow]⚠ not loopback: put HTTPS in front[/]" if exposed else "   [dim](loopback only)[/]"),
        f"Auth        : X-Webhook-Secret or X-Signature-256 (HMAC-SHA256), secret from env/.env ({len(cfg.secret)} chars)",
        f"Limits      : {cfg.rate_limit_per_min} req/min/IP · body ≤ {cfg.max_body_bytes // 1024} KB · "
        f"message ≤ {cfg.max_message_chars} chars · {cfg.max_concurrent} concurrent",
        f"Database    : {escape(db)}  (audit_log is append-only)",
    ]
    if alerts is not None:
        lines.append(f"Hot alerts  : {escape(alerts.describe())}")
        lines += [f"[yellow]⚠ alerts: {escape(p)}[/]" for p in alerts.cfg.problems()]
        if alerts.cfg.effective_pii == "full":
            lines.append("[bold yellow]⚠ ALERT_PII=full: alerts contain real names/emails/companies[/]")
    lines.append("[green]Approval gate: webhook leads only ever create pending_approval drafts. Nothing is sent.[/]")
    return Panel("\n".join(lines), title="Lead Triage Webhook", box=box.ROUNDED)


def cmd_serve(a) -> int:
    from .server import make_server, setup_logging

    cfg = WebhookConfig.from_env()
    if a.host:
        cfg = WebhookConfig(**{**cfg.__dict__, "host": a.host})
    if a.port:
        cfg = WebhookConfig(**{**cfg.__dict__, "port": a.port})
    if (problem := cfg.problem()):                       # fail closed: no secret, no server
        console.print(f"[bold red]Refusing to start:[/] {escape(problem)}")
        return 2

    Store(a.db).close()                                  # create/upgrade the schema once
    budget = LLMBudget(a.db, LLM_DAILY_CAP)
    llm = build_llm(force_mock=a.mock, budget=budget)
    alerts = make_alerts(llm, sink=_print_alert)
    setup_logging("LIVE" if llm.is_live else "MOCK", secrets=(cfg.secret, alerts.cfg.webhook_url))
    service = WebhookService(cfg, a.db, llm, alerts=alerts)

    with Store(a.db, init_schema=False) as s:            # crash recovery: nothing saved may stay unscored
        recovered = recover_untriaged(s, llm, alerts=alerts)
    console.print(_banner(llm, cfg, a.db, budget.used_today() if llm.is_live else 0, alerts))
    if recovered:
        console.print(f"[yellow]Recovered {recovered} lead(s) that were saved but never scored.[/]")

    try:
        server = make_server(service, cfg.host, cfg.port)
    except OSError as e:
        console.print(f"[bold red]Cannot listen on {cfg.host}:{cfg.port}:[/] {escape(scrub(str(e)))}  "
                      "(is another copy already running? try --port)")
        return 1
    console.print("[dim]Ctrl+C to stop.[/]\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[dim]Stopped.[/]")
    finally:
        server.server_close()
    return 0


def cmd_recover(a) -> int:
    llm = build_llm(force_mock=a.mock, budget=LLMBudget(a.db, LLM_DAILY_CAP))
    with Store(a.db) as s:
        n = recover_untriaged(s, llm, alerts=make_alerts(llm, sink=_print_alert))
    console.print(f"Recovered {n} saved-but-unscored lead(s).")
    return 0


def cmd_alert_test(a) -> int:
    """Send a clearly-labelled TEST alert through the configured targets. No lead data is involved.
    Without --network the webhook target is only simulated, so nothing leaves this machine."""
    cfg = AlertConfig.from_env()
    d = AlertDispatcher(cfg, network=a.network, mode="LIVE" if a.network else "MOCK", console_sink=_print_alert)
    console.print(f"Alert targets: {escape(d.describe())}")
    for p in cfg.problems():
        console.print(f"[yellow]⚠ {escape(p)}[/]")
    with Store(a.db) as s:
        out = d.send_test(s)
    table = Table(box=box.SIMPLE_HEAD)
    table.add_column("Target"); table.add_column("Result"); table.add_column("Detail", overflow="fold")
    for t, res in out["results"].items():
        colour = "green" if res in ("ok", "simulated", "fallback") else "red"
        table.add_row(t, f"[{colour}]{res}[/]", escape(out["errors"].get(t, "")))
    console.print(table)
    if not a.network and "webhook" in out["results"]:
        console.print("[dim]Webhook was SIMULATED. Add --network to really POST the test alert.[/]")
    return 1 if out["errors"] else 0


def cmd_post(a) -> int:
    """Test client. Reads the JSON payload from a FILE, so there is no cmd.exe quoting or code-page trouble."""
    cfg = WebhookConfig.from_env()
    secret = a.secret if a.secret is not None else cfg.secret
    if not secret:
        console.print("[red]No secret. Set WEBHOOK_SECRET (env or .env) or pass --secret.[/]")
        return 2
    data = Path(a.file).read_bytes()
    url = a.url or f"http://{cfg.host}:{cfg.port}{WEBHOOK_PATH}"
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if a.hmac:
        headers["X-Signature-256"] = "sha256=" + hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()
    else:
        headers["X-Webhook-Secret"] = secret
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # never route loopback via a proxy
    try:
        with opener.open(urllib.request.Request(url, data=data, headers=headers, method="POST"), timeout=20) as r:
            status, body = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read()
    except (urllib.error.URLError, OSError) as e:
        console.print(f"[red]Cannot reach {escape(url)}:[/] {escape(scrub(str(e)))}  (is `serve` running?)")
        return 1
    try:
        pretty = json.dumps(json.loads(body), indent=2, ensure_ascii=False)
    except ValueError:
        pretty = body.decode("utf-8", "replace")[:500]
    colour = "green" if status < 300 else "yellow" if status < 500 else "red"
    console.print(f"[{colour}]HTTP {status}[/]")
    console.print(escape(pretty))
    return 0 if status < 300 else 1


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

    s = sub.add_parser("show", help="show one draft"); s.add_argument("id", type=int)
    s.add_argument("--diff", action="store_true", help="compare with the original draft if it was edited")
    s.set_defaults(fn=cmd_show)

    ed = sub.add_parser("edit", help="edit a draft before approving (opens your editor; or --export / --file)")
    ed.add_argument("id", type=int)
    ed.add_argument("--export", metavar="FILE", help="write the draft to a text file and exit")
    ed.add_argument("--file", metavar="FILE", help="apply an edited text file (non-interactive)")
    ed.add_argument("--force", action="store_true", help="with --export: overwrite an existing file")
    ed.add_argument("--yes", action="store_true", help="skip the 'Save this edit?' question (editor mode)")
    ed.add_argument("--allow-new-links", action="store_true", help="permit links outside your approved URLs")
    ed.set_defaults(fn=cmd_edit)
    ap = sub.add_parser("approve", help="approve a draft"); ap.add_argument("id", type=int)
    ap.set_defaults(fn=lambda a: _set(a, DraftStatus.APPROVED))
    rj = sub.add_parser("reject", help="reject a draft"); rj.add_argument("id", type=int); rj.add_argument("--note")
    rj.set_defaults(fn=lambda a: _set(a, DraftStatus.REJECTED))

    sd = sub.add_parser("send", help="SIMULATED send; refuses unapproved drafts")
    sd.add_argument("id", type=int, nargs="?"); sd.add_argument("--approved", action="store_true")
    sd.set_defaults(fn=cmd_send)

    au = sub.add_parser("audit", help="show the audit log"); au.add_argument("--limit", type=int, default=12)
    au.add_argument("--prefix", help="only events starting with this, e.g. draft_ or alert_")
    au.set_defaults(fn=cmd_audit)

    pg = sub.add_parser("purge", help="delete leads older than N days")
    pg.add_argument("--days", type=int, required=True); pg.set_defaults(fn=cmd_purge)

    sv = sub.add_parser("serve", help="start the inbound webhook server")
    sv.add_argument("--mock", action="store_true", help="force offline mock mode (no LLM calls)")
    sv.add_argument("--host", help="bind address (default 127.0.0.1)")
    sv.add_argument("--port", type=int, help="port (default 8787)")
    sv.set_defaults(fn=cmd_serve)

    rc = sub.add_parser("recover", help="triage leads that were saved but never scored")
    rc.add_argument("--mock", action="store_true"); rc.set_defaults(fn=cmd_recover)

    at = sub.add_parser("alert-test", help="send a TEST Hot-lead alert through the configured targets")
    at.add_argument("--network", action="store_true", help="really POST to ALERT_WEBHOOK_URL (default: simulated)")
    at.set_defaults(fn=cmd_alert_test)

    po = sub.add_parser("post", help="send a JSON file to the webhook (test client)")
    po.add_argument("file"); po.add_argument("--url"); po.add_argument("--secret", help="override the secret (e.g. to demo a 401)")
    po.add_argument("--hmac", action="store_true", help="sign with X-Signature-256 instead of X-Webhook-Secret")
    po.set_defaults(fn=cmd_post)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.cmd == "send" and not args.approved and args.id is None:
        console.print("[red]Give a draft id or use --approved[/]")
        sys.exit(2)
    sys.exit(args.fn(args))
