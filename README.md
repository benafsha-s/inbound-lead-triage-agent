# Inbound Lead Triage Agent (v3: edit-before-approve + Hot-lead alerts)

Turns messy inbound leads into **Hot / Warm / Low-Fit** decisions with a plain-English reason, drafts a reply for each,
lets a human **edit** the draft, and **never sends anything without human approval of the exact text**.
Rules + LLM, SQLite with an append-only audit log, fully offline in mock mode.
Python 3.10+ (this step was tested on 3.12; Steps 1-2 were verified on 3.15 / Windows). **No new dependencies**: only Pydantic and Rich
(`anthropic` is needed only for live LLM mode, `python-dotenv` is optional). On Windows use `py -m leadtriage ...`.

## What's new in Step 3

| Feature | In one line |
|---|---|
| `edit <id>` | Edit a draft in Notepad (or any editor), or export/import a UTF-8 text file. No `cmd` quoting problems. |
| Content-bound approval | Approving records a SHA-256 of the exact subject+body. `send` refuses if the text differs. Editing an approved draft **revokes** the approval. |
| Edit audit | `draft_edited` / `draft_approved` / `draft_approval_revoked` events with reviewer, hashes and character counts, **never the text**. |
| Hot-lead alerts | Structured alert when the final tier is Hot: console panel, local JSON-lines file, and an optional Slack/Discord/generic webhook. |
| Alert safety | Masked by default, no free text from the lead, MOCK mode simulates the remote target, failures never touch the pipeline. |

## Demo: exact Windows `cmd` steps (about 3 minutes, MOCK mode, no API key)

Use a throw-away database (`demo.db`) so draft ids start at #1.

**Terminal 1 (server):**
```bat
cd /d C:\Users\91916\Downloads\lead-triage-agent
set WEBHOOK_SECRET=demo-secret-change-me-0123456789
set ALERT_FILE=demo_alerts.jsonl
py -m leadtriage --db demo.db serve --mock
```
Look for the green **MOCK MODE** banner and the `Hot alerts :` line (webhook target shows as `SIMULATED` if you set one).

**Terminal 2 (you):**
```bat
cd /d C:\Users\91916\Downloads\lead-triage-agent
set WEBHOOK_SECRET=demo-secret-change-me-0123456789

py -m leadtriage --db demo.db post data\webhook\hot_lead.json
```
**Terminal 1 now shows a red `HOT LEAD ALERT` panel** (masked name `Ishaan M.`, masked company, budget, scope, `Review: ... show 1`).

```bat
type demo_alerts.jsonl
py -m leadtriage --db demo.db post data\webhook\warm_lead.json
py -m leadtriage --db demo.db queue
```
The Warm lead produces **no** alert. `demo_alerts.jsonl` has exactly one JSON line.

**Edit the draft.** Pick *one* of these three ways:

```bat
REM A) Notepad opens with the draft. Edit, SAVE, close Notepad, press Enter in the terminal, answer y.
py -m leadtriage --db demo.db edit 1

REM B) Export to a file, edit it anywhere, import it
py -m leadtriage --db demo.db edit 1 --export my_edit.txt
notepad my_edit.txt
py -m leadtriage --db demo.db edit 1 --file my_edit.txt

REM C) Ready-made example edit (fastest for a demo)
py -m leadtriage --db demo.db edit 1 --file data\edits\hot_lead_edit.txt
```
You get a colored diff and `✓ edit #1 saved (recorded in the audit log)  still pending`.

```bat
py -m leadtriage --db demo.db show 1 --diff
py -m leadtriage --db demo.db send 1
```
`send` is **blocked** (not approved yet). Now approve, then prove approval is bound to the text:

```bat
py -m leadtriage --db demo.db approve 1
py -m leadtriage --db demo.db edit 1 --file data\edits\hot_lead_edit_v2.txt
```
It warns **"This draft is APPROVED. Saving will REVOKE the approval"**.

```bat
py -m leadtriage --db demo.db send 1
py -m leadtriage --db demo.db approve 1
py -m leadtriage --db demo.db send 1
py -m leadtriage --db demo.db audit --prefix draft_ --limit 10
py -m leadtriage --db demo.db audit --prefix alert_ --limit 3
```
The first `send` is blocked again (approval revoked by the edit); after re-approval it is a **SIMULATED** send. The audit
shows `draft_edited`, `draft_approval_revoked`, `draft_approved` (with `edited: true`) and `draft_sent`, in order, with reviewer and hashes.

Interactive alternative: `py -m leadtriage --db demo.db review` now offers **(a)pprove (e)dit (r)eject (s)kip (q)uit**.
Test the alert targets any time: `py -m leadtriage --db demo.db alert-test` (simulated in MOCK; nothing leaves your machine).

## Edit-before-approve

| Command | What it does |
|---|---|
| `edit <id>` | Opens your editor (Notepad on Windows; `set EDITOR=code --wait` to change), then asks you to press Enter, shows a diff, asks "Save this edit?" |
| `edit <id> --export file.txt` | Writes the draft to a UTF-8 file (refuses to overwrite unless `--force`) |
| `edit <id> --file file.txt` | Applies an edited file non-interactively (scripts, tests, demos) |
| `show <id> --diff` | Diff of the original generated draft vs the current text |
| `audit --prefix draft_` | Only draft events (edits, approvals, revocations, sends) |

**Why files, not arguments:** `cmd.exe` mangles quotes, `%`, `^`, `&` and non-ASCII (`₹`) in arguments. A UTF-8 file has none of these problems.
File format: optional `#` comment lines, then `Subject: ...`, a blank line, the body. CRLF (Notepad), BOM and a missing blank line are all handled.
Some editors return before you close them (VS Code without `--wait`, and possibly newer Notepad builds), so the CLI never assumes the editor blocks: it always waits for you to press Enter.

**Rules for edited text**

| Level | Rule |
|---|---|
| Error (blocked) | empty or too long subject (>120) / body (>1500), multi-line subject (email-header injection), control characters, unfilled placeholders like `{{name}}` or `[Name]` |
| Warning | literal `None` / `null` / `undefined` / `NaN` |
| Needs confirmation | links outside your approved booking/resources URLs (`--allow-new-links`, or answer the prompt) |

**Approval is bound to content.** `approve` stores `SHA-256(subject + body)` on the draft. `send` recomputes it and refuses with
`send_blocked (content_changed_after_approval)` if anything differs, whether from an edit or from someone touching the database directly.
Editing an *approved* draft sends it back to `pending_approval` automatically. Rejected and sent drafts cannot be edited.
Edit + revoke happen in one transaction (all or nothing).

**What the audit log records** (append-only; the database refuses UPDATE/DELETE):

```
draft_edited            {edit_no, reviewer, before_sha256, after_sha256, subject_changed, body_changed, chars_added, chars_removed, approval_revoked}
draft_approval_revoked  {reason, reviewer}
draft_approved          {reviewer, content_sha256, edit_count, edited}
```
The hashes chain: an edit's `before_sha256` equals the previous approval's `content_sha256`. No draft text is stored in the audit log,
so it can outlive `purge`. Reviewer = `REVIEWER_NAME` or your OS username.

**The webhook still cannot approve, edit or send.** No such routes exist (404/405), and `webhook.py`/`server.py` never reference
the edit/approve/send functions (a test scans the source).

Existing databases are upgraded in place on first open (new columns; any previously approved draft is bound to its current text).

## Hot-lead alerts

Fired when the **final** tier is Hot (after reconciliation), for webhook leads, file imports and crash-recovered leads, never twice for the same lead.

* **After the commit.** The lead, triage, draft and audit rows are saved first; the alert comes last. `dispatch()` never raises, and the pipeline wraps it again.
* **Structured and masked.** Built only from structured fields (score, budget, timeline bucket, scope tags from a fixed vocabulary, signal keys). Nothing the lead typed is copied in.

| `ALERT_PII` | Contact block | Free-text `reason` |
|---|---|---|
| `none` | omitted | omitted |
| `masked` (default) | `Ishaan M.`, `i***@n***.in`, `N*** L***` | omitted |
| `full` (explicit opt-in, banner warns) | real name, email, company, role | included |

Masked mode shows **first name + last initial**, the same policy as the model (which sees first names only). Use `none` to show no contact info at all.
An unknown value fails safe to `masked`.

* **Targets** (`ALERT_TARGETS`, default `console,file`; `webhook` is added automatically when `ALERT_WEBHOOK_URL` is set):
  `console` (red panel), `file` (`hot_alerts.jsonl`, one JSON object per line, UTF-8), `webhook` (`slack` | `discord` | `generic`).
* **MOCK vs LIVE.** In MOCK mode (`--mock` or no API key) **nothing leaves the machine**: console and file still work, the webhook target is recorded as
  `simulated`. In LIVE mode it really POSTs. `alert-test --network` sends one clearly labelled TEST alert for real, to verify your URL.
* **Failure never touches the pipeline.** Targets fail independently. If the webhook errors, times out (3 s), or is paused, the alert is still written to the
  local file as `delivery: "fallback"`, and the audit log gets `alert_target_failed` (+ `alert_sent`/`alert_failed`).
  Circuit breaker: 2 failures pause the webhook for 60 s. Redirects are never followed.
* **Alert storms.** More than `ALERT_MAX_PER_MIN` (20) alerts per minute are written to the file only (`alert_suppressed`).
* **The webhook URL is a secret** (Slack URLs embed a token): never logged, never audited, scrubbed from error text and log lines; only its host is shown.
  `https://` is required (plain `http://` only for localhost, for testing).

Audit events: `alert_sent`, `alert_target_failed`, `alert_suppressed`, `alert_failed`, `alert_test`.
Example alert line: `{"event":"hot_lead","lead_id":"414e138ae8df","draft_id":1,"score":9,"budget_usd":8400.0,"timeline":"urgent","scope":["automation","CRM"],"decision_maker":true,"pii":"masked","contact":{"name":"Ishaan M.",...},"delivery":"normal"}`.

## Guardrails -> where enforced -> test

| Requirement | Enforced in | Tests |
|---|---|---|
| Edit text safely (no cmd quoting, CRLF/BOM, validation) | `edit.py` | `test_edit.py`: file format, `test_invalid_edits_*`, `test_cli_*` |
| Audit of edits/approvals without personal data | `Store.edit_draft`, `Store.set_status` | `test_edit_audit_records_hashes_*`, `test_alert_audit_rows_contain_no_personal_data` |
| Audit immutability across edits | SQLite triggers | `test_audit_rows_stay_immutable_through_edit_approve_revoke_cycles` |
| Approval bound to exact text | `approved_hash`, `send_draft` | `test_send_refuses_text_that_changed_after_approval` |
| Edit of approved draft revokes approval | `Store.edit_draft` | `test_editing_an_approved_draft_revokes_the_approval` |
| Edit + revoke are atomic | `BEGIN IMMEDIATE` + rollback | `test_edit_and_approval_are_atomic` |
| Webhook can't edit/approve/send | no routes, no references | `test_webhook_cannot_edit_approve_or_send` |
| Old databases upgrade in place | `Store._migrate` | `test_old_database_is_upgraded_in_place_*` |
| Alert only for Hot, once, after commit | `pipeline.judge` | `test_only_hot_leads_alert`, `test_duplicate_*`, `test_alert_fires_only_after_*` |
| PII masked by default, no free text | `alerts.build_alert` | `test_default_alert_is_masked_*`, `test_pii_none_*`, `test_unknown_pii_*` |
| MOCK mode simulates the remote target | `AlertDispatcher._webhook` | `test_mock_mode_simulates_*`, `test_cli_alert_test_*` |
| Real delivery + formats | `_post`, `format_payload` | `test_live_mode_posts_*` (real local HTTP receiver) |
| Failure isolation + fallback + breaker | `_deliver`, `_notify_if_hot` | `test_webhook_failure_never_breaks_intake_*` (500/refused/timeout/redirect), `test_circuit_breaker_*`, `test_dispatch_itself_never_raises_*` |
| Secret URL never leaks | `scrub`, error handling | `test_webhook_failure_*` (token absent from log, audit, file), `test_banner_*` |

Steps 1 and 2 guardrails (secret/HMAC, rate limit, 413, idempotency, daily LLM cap, save-first, append-only audit, MOCK/LIVE banner) are unchanged; see `tests/test_webhook.py`.
The suite also passed a hand-run **mutation check**: 16 deliberate breakages of these properties (e.g. send ignoring the hash, masked mode leaking contact, MOCK mode POSTing, redirects followed) were each caught by a test.

## Webhook endpoint (unchanged from Step 2)

`POST /webhook/lead`, `Content-Type: application/json`, header `X-Webhook-Secret: <secret>` or `X-Signature-256: sha256=<hmac>`.
`201` accepted, `200` duplicate (existing ids), `401`, `413`, `429`, `400/415/422`, `500/503`. `GET /health`. The response never includes tier or score.
Quick check: `py -m leadtriage post data\webhook\hot_lead.json` (add `--secret wrong` to see a 401, `--hmac` for signed).

## Pipeline

```
HTTP POST -> rate limit -> size -> secret/HMAC -> JSON -> plain-text sanitise
  -> SAVE (lead + `ingested` audit row, one transaction; duplicates stop here)
  -> rules firewall (spam / injection ...)  -- hard hit: no LLM call at all
  -> LLM triage + draft, or offline rules (cap / timeout / down)    -> one transaction: triage + draft(pending) + audit
  -> if Hot: alert (console / file / webhook-or-simulated)           -- after commit, failure-isolated
  -> human: show / edit / approve (hash-bound)  ->  send (simulated)
```

## Configuration (`.env`, see `.env.example`)

| Variable | Default | Purpose |
|---|---|---|
| `WEBHOOK_SECRET` | none, **required** for `serve` | min 16 chars |
| `LLM_DAILY_CAP` / `LLM_TIMEOUT_S` | 200 / 15 | cost and latency guards |
| `ALERTS_ENABLED` | 1 | master switch |
| `ALERT_TARGETS` | `console,file` (+`webhook` if URL set) | |
| `ALERT_FILE` | `hot_alerts.jsonl` | empty disables the file target and the fallback copy |
| `ALERT_PII` | `masked` | `none` / `masked` / `full` |
| `ALERT_WEBHOOK_URL` / `ALERT_WEBHOOK_FORMAT` | empty / `slack` | secret; `slack` / `discord` / `generic` |
| `ALERT_TIMEOUT_S` / `ALERT_MAX_PER_MIN` | 3 / 20 | |
| `REVIEWER_NAME` | OS username | recorded with edits and approvals |
| `EDITOR` / `VISUAL` | `notepad` on Windows | editor for `edit <id>` |

## Known limits (be upfront about these)

* Alerts are **at-most-once**: if the process dies between the commit and the alert, that alert is not replayed (the lead is safe and shows first in `queue`). The local file is the durable record when the webhook fails; there is no automatic retry yet.
* The webhook alert is sent synchronously with a 3 s timeout (a dead target adds up to 3 s to one request, then the breaker skips it for 60 s).
* Real webhook delivery requires LIVE mode, or `alert-test --network` for a one-off test. A no-LLM-key setup that wants real Slack alerts is not supported yet.
* Email-based alerts are not implemented (they would need SMTP credentials).
* Editing is single-reviewer: concurrent edits of one draft serialize on a database lock (last writer wins, each audited), there is no merge UI.
* Rate limiting, plain HTTP, JSON-only bodies: see Step 2 notes (terminate TLS in front of anything public).

## Roadmap

4. Real send (Gmail/SMTP) behind an explicit `ENABLE_SEND=1`, re-verifying the approved hash at send time
5. Small web approval UI; alert retry/outbox
