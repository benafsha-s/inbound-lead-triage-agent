# Inbound Lead Triage Agent (v5: client-ready security, scoped intake, deployment hardening)

Turns messy inbound leads into **Hot / Warm / Low-Fit** decisions with a plain-English reason, drafts a reply for each,
lets a human **edit** the draft, and **never sends anything without human approval of the exact text**.
Rules + LLM, SQLite with an append-only audit log, fully offline in mock mode.
Python 3.10+. **Zero new dependencies in Step 4**: only Pydantic and Rich (`anthropic` is needed only for live LLM mode,
`python-dotenv` is optional). On Windows use `py -m leadtriage ...`.

> **Test status, stated plainly.** Steps 1-3 were verified by you on Windows / Python 3.15. Step 4 was built and tested on
> **Python 3.12 / Linux** (`599` test cases, all passing, repeated runs stable). It has **not** been run on Windows or 3.15 by the
> author: the verification script below is how you confirm it there. The IMAP and Gmail-API code paths were tested against
> protocol-level fakes, **not** a live mailbox: do a `poll-email --live --dry-run` against a test mailbox before go-live.

## What's new in Step 4 (v5)

| Area | What you get |
|---|---|
| **Scoped intake** (`leadtriage/connectors/`) | Website-form adapter with a strict field allowlist, **and a hard refusal (422) of any payload that tries to set `approved`, `tier`, `status`, `score`, `draft_id`, `auto_send` ...** at any nesting depth. Read-only mailbox connector (IMAP or Gmail API) for ONE designated folder/label. |
| **No mailbox write paths** | The mailbox code contains no delete / move / copy / flag / label / send operation. IMAP uses `EXAMINE` (read-only) + `BODY.PEEK`; Gmail uses GET requests with the read-only scope. Source scans in the tests keep it that way. |
| **Approval stays human and separate** | No webhook or connector can approve, edit, send or export. `export-approved` (new, operator-only) and `send` both re-check that the stored text still matches what a human approved. |
| **Client isolation** | `--client NAME`: one process per client with its own secret, database and mailbox credentials. A named client never falls back to another client's variables. `check-config` flags shared secrets/databases. |
| **`--live` profile** | `serve --live` refuses demo/default/weak secrets (`demo-secret-change-me`, `changeme`, short, low-variety, repeated blocks). |
| **Signed requests with replay protection** | `X-Timestamp` + `X-Signature-256` = HMAC-SHA256 over `"<timestamp>." + body`. Stale timestamps and re-sent signatures are refused; the replay cache survives restarts. Secret rotation without downtime. |
| **Persistent rate limiting** | Counters live in SQLite: they survive restarts and are shared by all workers on the database. Forwarded-IP headers are believed **only** from `WEBHOOK_TRUSTED_PROXIES`. |
| **Route separation** | Public API is exactly `POST /webhook/lead` (write-only) and `GET /health` (status-only). Pinned by a test; queue/audit/edit/approve/send exist only as local CLI commands. |
| **Accountable audit** | Every audit row records `actor` (`cli_operator:<name>`, `webhook_form`, `email_connector`, `system`) and `source_channel` (`cli`/`webhook`/`email`/`system`), stamped by the code, never by request data. Append-only triggers unchanged. |
| **`verify-audit`** | Checks triggers (exist, canonical, and *actually block* a probe), schema, SQLite integrity, audit-id continuity (detects deleted rows, even from the end), actor tagging, and that every approved/sent draft still matches its approval hash **and** the audit trail. |
| **Deployment guide** | TLS reverse proxy, narrow Gmail OAuth/IMAP scopes, secret rotation, retention/purge, checklist: see [Production Deployment & Client Security Guide](#production-deployment--client-security-guide). |

New commands: `poll-email`, `verify-audit`, `export-approved`, `check-config`; new flags: `--client`, `serve --live`, `post --timestamp`.

## What's new in Step 3 (unchanged)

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

## Step 4 verification: exact Windows `cmd` steps (about 10 minutes, no API key, nothing leaves your machine)

Everything below was executed (translated to bash) against a real server while writing this guide; the "Expect" lines are
observed behaviour. Use throw-away files (`v5demo.db`, `v5mail.db`) so ids start at #1. In a `.bat` file double the `%` in
`%i` to `%%i`.

**0. Run the test suite**
```bat
cd /d C:\Users\91916\Downloads\lead-triage-agent
py -m pip install pydantic rich pytest
py -m pytest -q
```
Expect: `599 passed`.

**1. Weak/default secrets are refused in `--live` mode** (no server needed)
```bat
set WEBHOOK_SECRET=demo-secret-change-me-0123456789
py -m leadtriage --db v5demo.db serve --live
echo %ERRORLEVEL%
if exist v5demo.db (echo BAD: a refused start created a database) else (echo OK: nothing created)
```
Expect: red `Refusing to start: WEBHOOK_SECRET looks like a demo/default value and is refused in --live mode`, `2`, `OK: nothing created`.
`serve --live --mock` is also refused (mock = demo, live = production).

**2. A strong secret passes the pre-flight**
```bat
for /f %i in ('py -c "import secrets; print(secrets.token_urlsafe(32))"') do set LIVE_SECRET=%i
set WEBHOOK_SECRET=%LIVE_SECRET%
py -m leadtriage --db v5demo.db check-config --live
```
Expect: `CONFIG OK  (--live rules)` plus a yellow note that `WEBHOOK_AUTH_MODE` is not `hmac` (see the guide), and a dim note that the mailbox is not configured.

**3. Start the server (Terminal 1) and keep it running**
```bat
set WEBHOOK_SECRET=demo-secret-change-me-0123456789
set ALERT_FILE=demo_alerts.jsonl
py -m leadtriage --db v5demo.db serve --mock
```
Expect the banner lines `Public API : POST /webhook/lead (write-only) and GET /health (status-only). Nothing else is routed.`,
`Replay : signed requests older than 300s or already seen are refused (persistent)` and `Proxy : no trusted proxies: forwarded headers are ignored`.

**Terminal 2 for everything below:**
```bat
cd /d C:\Users\91916\Downloads\lead-triage-agent
set WEBHOOK_SECRET=demo-secret-change-me-0123456789
```

**4. A payload that tries to set internal flags is rejected, and nothing is saved**
```bat
type data\webhook\field_injection.json
py -m leadtriage --db v5demo.db post data\webhook\field_injection.json
py -m leadtriage --db v5demo.db queue
py -m leadtriage --db v5demo.db audit --prefix webhook_ --limit 3 --full
```
Expect: the file contains `"tier": "Hot"`, `"approved": true`, `"status": "approved"`, `"auto_send": true`; `HTTP 422` with `"error": "forbidden_field"`;
an **empty** queue; a `webhook_rejected` row whose actor is `webhook_form` and whose detail lists our labels (`approved`, `auto_send`, `status`, `tier`), never your raw strings.

**5. Replay and stale-timestamp attacks fail**
```bat
for /f %i in ('py -c "import time; print(int(time.time()))"') do set TS=%i
py -m leadtriage --db v5demo.db post data\webhook\hot_lead.json --hmac --timestamp %TS%
py -m leadtriage --db v5demo.db post data\webhook\hot_lead.json --hmac --timestamp %TS%
py -m leadtriage --db v5demo.db post data\webhook\hot_lead.json --hmac --timestamp 1000
py -m leadtriage --db v5demo.db audit --prefix webhook_ --limit 6
```
Expect: `HTTP 201`, then `HTTP 401` (the identical signed request again = replay), then `HTTP 401` (timestamp 1000 = stale). The audit shows two
`webhook_blocked` rows with `reason: replayed` and `reason: stale_timestamp`. The queue has exactly one Hot lead (#1).

**6. Public vs admin routes** (`curl.exe` ships with Windows 10/11)
```bat
curl -s -i http://127.0.0.1:8787/health
curl -s -i http://127.0.0.1:8787/queue | findstr "HTTP/"
curl -s -i -X POST -H "X-Webhook-Secret: %WEBHOOK_SECRET%" http://127.0.0.1:8787/approve/1 | findstr "HTTP/"
curl -s -i -X POST -H "X-Webhook-Secret: %WEBHOOK_SECRET%" http://127.0.0.1:8787/send/1 | findstr "HTTP/"
curl -s -i http://127.0.0.1:8787/webhook/lead | findstr "HTTP/"
```
Expect: `/health` returns `{"status": "ok", "mode": "MOCK", ...}` and nothing else (no counts); `/queue`, `/approve/1`, `/send/1` -> `404` **even with the valid secret**; `GET /webhook/lead` -> `405`.

**7. The rate limit survives a restart.** Wait for the one-minute window from steps 4-5 to pass, then in Terminal 1: Ctrl+C, and
```bat
timeout /t 65
set WEBHOOK_RATE_LIMIT_PER_MIN=3
py -m leadtriage --db v5demo.db serve --mock
```
Terminal 2:
```bat
for /l %i in (1,1,4) do py -m leadtriage --db v5demo.db post data\webhook\warm_lead.json
```
Expect `HTTP 201`, `200` (duplicate), `200`, then **`429`**. Now Ctrl+C the server, start it again with the same two lines and immediately:
```bat
py -m leadtriage --db v5demo.db post data\webhook\warm_lead.json
```
Expect `HTTP 429` again, from a brand-new process: the limiter lives in the database, not in memory. Stop the server (Ctrl+C) when done.

**8. Email connector, mock mailbox (read-only; dry run writes nothing)**
```bat
py -m leadtriage --db v5mail.db poll-email --mock --dry-run
if exist v5mail.db (echo BAD: dry run wrote a database) else (echo OK: dry run wrote nothing)
py -m leadtriage --db v5mail.db poll-email --mock
py -m leadtriage --db v5mail.db poll-email --mock
py -m leadtriage --db v5mail.db queue
```
Expect: five rows, sender shown **masked** (`m***@b***.in`, `Meera K.`) with only character counts for subject and body; three `would_ingest`, one `skipped:bulk` (newsletter), one
`skipped:automated` (bounce); `OK: dry run wrote nothing`. The real run ingests 3 (Meera = **Hot** #1, Dana = **Warm** #2, the injection spam = **Low-Fit** #3).
The second poll fetches **0** (local cursor; the mailbox is never marked read or changed). `poll-email` with neither `--mock` nor `--live` is refused.

**9. Approval, then a separate export step; the hash gate**
```bat
py -m leadtriage --db v5mail.db export-approved --out outbox 1
echo %ERRORLEVEL%
py -m leadtriage --db v5mail.db approve 1
py -m leadtriage --db v5mail.db export-approved --out outbox
dir outbox
type outbox\*.eml
py -m leadtriage --db v5mail.db show 1
```
Expect: `⛔ draft #1 not exported: Draft 1 is 'pending_approval'. Human approval is required before sending.` and `1`; after `approve`, `✓ exported draft #1 -> outbox\draft_1_<hash>.eml`
(a standard .eml with `X-Lead-Triage-Status: approved-by-human; not-sent`); `show 1` still says **approved**: exporting is not sending.

**10. `verify-audit`, then tampering with a copy**
```bat
py -m leadtriage --db v5mail.db verify-audit
py tools\tamper_demo.py v5mail.db tampered.db
py -m leadtriage --db tampered.db verify-audit
echo %ERRORLEVEL%
py -m leadtriage --db tampered.db export-approved --out outbox2 1
```
Expect: `AUDIT OK  11 checks` for the real database. The tampered copy (draft text edited directly in SQL, the delete-guard trigger dropped, the newest audit row deleted) fails with
`✗ triggers_present`, `✗ triggers_probe  ... DELETE=ALLOWED`, `✗ audit_sequence  1 row(s) were removed from the end`, `✗ approvals  #1 is approved but its text no longer matches what was approved`,
`AUDIT FAILED`, exit code `1`; and `export-approved` refuses: `Draft 1 changed after it was approved. Review and approve it again.` and writes no file.

**11. Client isolation**
```bat
set CLIENT_ACME_WEBHOOK_SECRET=%LIVE_SECRET%
set WEBHOOK_SECRET=demo-secret-change-me-0123456789
py -m leadtriage --client acme check-config --live --also default
```
Expect: `client acme  db=leads_acme.db` passes; `client default` fails (`✗ ... demo/default value`); exit `1`. A client with no `CLIENT_<NAME>_WEBHOOK_SECRET` does **not** inherit the plain
`WEBHOOK_SECRET`: `py -m leadtriage --client other check-config --live` reports `CLIENT_OTHER_WEBHOOK_SECRET is missing`.

**12. Clean up**
```bat
del v5demo.db* v5mail.db* tampered.db* demo_alerts.jsonl
rmdir /s /q outbox
```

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
| **v5** Internal flags in a payload (`approved`, `tier`, `status`, `score`, `draft_*`, `auto_*` ...) at any depth | `connectors/form.py` (refused 422 + audit), allowlist drops the rest | `test_payload_trying_to_set_internal_flags_*` (19 shapes), `test_padding_cannot_hide_*`, `test_over_complex_payloads_*` |
| **v5** Channel/actor cannot be chosen by the caller | `form.CHANNEL_VALUE`, Store stamps actor | `test_channel_is_server_controlled`, `test_a_caller_cannot_choose_the_actor_*` |
| **v5** Weak/default secrets refused with `--live` | `clients.secret_problem`, `WebhookConfig.problems` | `test_live_mode_refuses_weak_or_default_secrets` (12 values), `test_cli_serve_live_refuses_*`, `test_valid_secrets_with_a_small_alphabet_*` |
| **v5** Per-client secret/db isolation | `clients.ClientSettings` | `test_named_client_never_falls_back_*`, `test_isolation_check_flags_*` |
| **v5** Secret rotation without downtime | `previous_secret` | `test_secret_rotation_accepts_old_and_new_then_only_new` |
| **v5** Replay / stale / malformed-timestamp refusal, persistent | `replay.py`, `WebhookService._authorized` | `test_signed_request_is_accepted_once_*`, `test_replay_is_refused_even_after_a_server_restart`, `test_stale_and_future_*`, `test_missing_or_malformed_timestamps_*`, `test_v4_style_body_only_signature_*` |
| **v5** Rate limit survives restarts, shared by workers, bounded, fails closed | `SqliteRateLimiter` | `test_rate_limit_survives_a_restart`, `test_two_workers_*`, `test_sqlite_limiter_table_stays_bounded_*`, `test_limiter_failure_fails_closed_*` |
| **v5** Forwarded-IP headers trusted only from configured proxies | `netutil.resolve_client_ip` | `test_forwarded_headers_are_ignored_by_default_*`, `test_spoofed_leftmost_*`, `test_netutil_edge_cases` |
| **v5** Public API is exactly two routes | `PUBLIC_ROUTES`, `_route` | `test_the_public_api_is_exactly_two_routes`, `test_no_queue_audit_edit_approve_or_send_route_exists_*` (189 method/path pairs, valid credentials) |
| **v5** Mailbox: read-only, one folder, no delete/modify/send code | `connectors/email_scoped.py` | `test_imap_session_uses_only_examine_search_and_peek_fetch`, `test_connectors_contain_no_delete_move_copy_flag_or_write_operations`, `test_every_imap_uid_command_is_*`, `test_the_only_http_requests_*_are_get`, `test_live_mode_refuses_catch_all_folders` |
| **v5** Intake can never approve/edit/send/export | module boundaries | `test_no_intake_module_can_approve_edit_send_or_export`, `test_no_webhook_or_connector_flow_leaves_an_approved_or_sent_draft_behind` |
| **v5** Email PII masked in output, logs, audit | `ParsedEmail.masked`, `safety` | `test_masked_view_never_contains_*`, `test_poll_output_and_logs_contain_no_personal_data` |
| **v5** Hash-bound approval before export or send | `pipeline.require_sendable`, `outbox.py` | `test_require_sendable_blocks_pending_and_tampered_drafts_*`, `test_export_refuses_unapproved_and_tampered_*`, `test_export_rejects_header_injection_*` |
| **v5** Audit: actor + channel on every row, triggers hold, migration | `Store`, triggers | `test_every_row_written_by_the_webhook_is_stamped_*`, `test_triggers_block_rewriting_*`, `test_opening_a_v4_database_*` |
| **v5** `verify-audit` detects removed/neutered triggers, deleted rows, forged or altered approvals | `verify.py` | `test_removed_*_trigger_*`, `test_a_neutered_trigger_*`, `test_deleted_audit_rows_*`, `test_a_forged_approval_*`, `test_rewriting_text_and_hash_together_*`, `test_readme_tamper_demo_tool_*` |

Steps 1 and 2 guardrails (secret, rate limit, 413, idempotency, daily LLM cap, save-first, append-only audit, MOCK/LIVE banner) are unchanged apart from the v5 hardening above; see `tests/test_webhook.py`.
One v4 test changed: `test_hmac_signature_accepted_and_tampering_rejected` now signs `"<timestamp>." + body` with an `X-Timestamp` header, because a body-only signature cannot be replay-protected (a v4-style signature is now refused, and that refusal is itself tested).
The Step 3 suite also passed a hand-run **mutation check** (16 deliberate breakages, each caught by a test). For Step 4 the source-scan guards were checked the same way: a snippet with an IMAP `STORE`/`EXPUNGE` and a Gmail `/trash` call is flagged by each scan.

## Webhook endpoint

`POST /webhook/lead`, `Content-Type: application/json`, and **one** of: `X-Webhook-Secret: <secret>`, or `X-Timestamp: <unix seconds>` + `X-Signature-256: sha256=<hmac of "<timestamp>." + body>` (see the signing recipe in the guide).
`201` accepted, `200` duplicate (existing ids), `401` (always the same body, whatever the reason; reasons are in the audit log), `413`, `422` (`forbidden_field`, `message_required`, `payload_too_complex`, `unknown_field`), `429`, `400/415`, `500/503` (the limiter or replay cache is unavailable: fails closed).
`GET /health` returns status only. Nothing else is routed. The response never includes tier or score. `post` is the test client: `--hmac`, `--timestamp N`, `--secret`.

## Pipeline

```
HTTP POST -> client IP (trusted proxy only) -> persistent rate limit -> size
  -> secret, or HMAC + fresh timestamp + not-replayed -> JSON -> form adapter (forbidden fields refused, allowlist, plain text)
  -> SAVE (lead + `ingested` audit row, one transaction; duplicates stop here)
  -> rules firewall (spam / injection ...)  -- hard hit: no LLM call at all
  -> LLM triage + draft, or offline rules (cap / timeout / down)    -> one transaction: triage + draft(pending) + audit
  -> if Hot: alert (console / file / webhook-or-simulated)           -- after commit, failure-isolated

poll-email (scheduled, read-only)  -> same SAVE -> JUDGE path, actor=email_connector

human (CLI only): show / edit / approve (hash-bound)  ->  export-approved (.eml, not sent)  |  send (simulated)
```

## Configuration (`.env`, see `.env.example`)

| Variable | Default | Purpose |
|---|---|---|
| `WEBHOOK_SECRET` | none, **required** for `serve` | min 16 chars; **32+ random, no demo phrases with `--live`** |
| `WEBHOOK_SECRET_PREVIOUS` | empty | rotation overlap: accepted until you delete it |
| `WEBHOOK_AUTH_MODE` | `both` | `hmac` (signed only; recommended in production) / `secret` / `both` |
| `WEBHOOK_REPLAY_WINDOW_S` | 300 | allowed clock skew and replay-cache lifetime (30-3600) |
| `WEBHOOK_TRUSTED_PROXIES` / `WEBHOOK_CLIENT_IP_HEADER` | empty / `x-forwarded-for` | IPs/CIDRs of your reverse proxy; forwarded header ignored unless the peer is one of them |
| `WEBHOOK_STRICT_FIELDS` | 0 | 1 = refuse fields outside the allowlist instead of dropping them |
| `WEBHOOK_HOST` / `WEBHOOK_PORT` | `127.0.0.1` / 8787 | keep loopback behind a proxy |
| `WEBHOOK_RATE_LIMIT_PER_MIN` | 30 | per client IP, persistent |
| `LEADTRIAGE_CLIENT` | `default` | same as `--client`; a named client reads only `CLIENT_<NAME>_*` |
| `MAIL_PROVIDER` / `MAIL_FOLDER` | `imap` / **required** | `imap` or `gmail_api`; the one inquiry folder/label (never the inbox with `--live`) |
| `IMAP_HOST` / `IMAP_PORT` / `IMAP_USER` / `IMAP_PASSWORD` | / 993 / / | TLS only; use an app password for a dedicated mailbox |
| `MAIL_OAUTH_TOKEN` / `MAIL_OAUTH_TOKEN_FILE` | empty | access token; the file is re-read on every poll |
| `MAIL_OWN_ADDRESSES` / `MAIL_MAX_PER_POLL` | empty / 25 | skip our own sent mail / backlog drain rate |
| `LLM_DAILY_CAP` / `LLM_TIMEOUT_S` | 200 / 15 | cost and latency guards |
| `ALERTS_ENABLED` | 1 | master switch |
| `ALERT_TARGETS` | `console,file` (+`webhook` if URL set) | |
| `ALERT_FILE` | `hot_alerts.jsonl` | empty disables the file target and the fallback copy |
| `ALERT_PII` | `masked` | `none` / `masked` / `full` |
| `ALERT_WEBHOOK_URL` / `ALERT_WEBHOOK_FORMAT` | empty / `slack` | secret; `slack` / `discord` / `generic` |
| `ALERT_TIMEOUT_S` / `ALERT_MAX_PER_MIN` | 3 / 20 | |
| `REVIEWER_NAME` | OS username | recorded with edits and approvals (audit actor `cli_operator:<name>`) |
| `EDITOR` / `VISUAL` | `notepad` on Windows | editor for `edit <id>` |

## Production Deployment & Client Security Guide

This is the checklist for putting the backend in front of a **real client's** website form and/or inquiry mailbox.
It describes what the code enforces, what it cannot enforce (so you can tell the client honestly), and what you must set up around it.

### 1. What is protected, and what is not

| Threat | Control | Where |
|---|---|---|
| Stranger POSTs junk / floods | persistent per-IP rate limit, 10 KB body cap, secret or signature required, rate limit applied before auth | `webhook.py`, `ratelimit.py` |
| Stranger tries to set `tier`/`approved`/`status` | refused (422) + audited; allowlist drops everything else | `connectors/form.py` |
| Captured signed request is re-sent | timestamp window + one-time signature cache (persistent) | `replay.py` |
| Spam text tries to manipulate the scorer | rules firewall runs **before** any LLM; hard hits never reach a model | `triage.py` (Steps 1-2) |
| Anything auto-approves or auto-sends | impossible by construction: intake can only create `pending_approval`; `send`/`export` re-verify the approval hash | `pipeline.require_sendable` |
| Someone reaches queue/approve/send over HTTP | those routes do not exist; the public API is two routes | `PUBLIC_ROUTES` + tests |
| Mailbox connector damages the client's inbox | no write operation exists in the code; one folder only; `INBOX`/`All Mail` refused in `--live` | `connectors/email_scoped.py` + source-scan tests |
| Client A's secret/data reaches client B | one process + one database + prefixed env vars per client; `check-config` detects sharing | `clients.py` |
| Audit history rewritten | append-only triggers; `verify-audit` detects removed triggers, deleted rows, approvals that don't match the log | `verify.py` |

**Not protected (say so in the contract):** a person with write access to the database *file* or the server account can drop triggers and edit rows in place
(`verify-audit` catches removed triggers, deleted rows and drafts that no longer match approvals, but not a rewritten audit row); a leaked mailbox credential is only as narrow as the provider made it (section 4);
sender addresses in email are unauthenticated claims (this is why every reply needs human approval of the exact text); the operator name in the audit log is an attestation, not authentication (section 6).

### 2. One process per client

Recommended layout (**Model A**): one folder, one `.env`, one database, one OS service account per client.

```
C:\leadtriage\acme\      .env  leads.db  outbox\  hot_alerts.jsonl      <- readable only by acme's service account
C:\leadtriage\beta\      .env  leads.db  ...                            <- readable only by beta's account
```
Each folder runs the normal single-client commands (client name `default` inside its own folder). Lock the folder down:
```bat
icacls C:\leadtriage\acme /inheritance:r /grant:r "ACME-SVC:(OI)(CI)F" "Administrators:(OI)(CI)F"
```
Keep databases on a **local disk**, not on a network share and not inside a OneDrive/Dropbox-synced folder (file sync can corrupt SQLite WAL files).

**Model B** (convenient, weaker): several clients share one machine environment and are selected with `--client acme`. A named client reads **only** `CLIENT_ACME_*` variables:

| Plain (default client) | `--client acme` |
|---|---|
| `WEBHOOK_SECRET`, `WEBHOOK_SECRET_PREVIOUS` | `CLIENT_ACME_WEBHOOK_SECRET`, `CLIENT_ACME_WEBHOOK_SECRET_PREVIOUS` |
| `DB_PATH` | `CLIENT_ACME_DB_PATH` (default `leads_acme.db`) |
| `WEBHOOK_PORT`, `WEBHOOK_AUTH_MODE`, ... | `CLIENT_ACME_WEBHOOK_PORT`, `CLIENT_ACME_WEBHOOK_AUTH_MODE`, ... |
| `IMAP_HOST/USER/PASSWORD`, `MAIL_FOLDER`, `MAIL_OAUTH_TOKEN_FILE` | `CLIENT_ACME_IMAP_HOST`, `CLIENT_ACME_MAIL_FOLDER`, ... |

It cannot silently pick up another client's secret or database. It does **not** stop a compromised process from reading the shared environment block: prefer Model A for anything sensitive.
Give each client its own `WEBHOOK_PORT`. Run `py -m leadtriage --client acme check-config --live --also beta` before every deploy: it fails on a demo secret, a missing secret, a shared secret or a shared database file.

### 3. Secrets

* Generate: `py -c "import secrets; print(secrets.token_urlsafe(32))"`. `--live` accepts 32+ characters with real variety and refuses anything containing a demo/default phrase.
  (`token_hex(16)` is accepted too: 128 bits of entropy.)
* Store in real environment variables or in a `.env` next to the code (requires the optional `python-dotenv`; without it `.env` is **not** read). Restrict the file with `icacls`. Never commit it (`.gitignore` already excludes `.env`, `*.db`, `outbox/` and `.mail_token*`: name token files accordingly).
* **Never put the webhook secret in browser JavaScript.** The visitor's browser posts to the *client's own server* (or serverless function), which signs and forwards. Anything in page source is public.
* Prefer **signed requests** for production: set `WEBHOOK_AUTH_MODE=hmac`. The plain `X-Webhook-Secret` header is fine over TLS but is not replay-protected, so `--live` prints a warning until you switch.
* Logs scrub secrets and webhook URLs; the audit log contains ids, tiers and counts, never names, emails or message text.

**Signing recipe** (give this to the client's developer). Signature = `HMAC-SHA256(secret, "<unix seconds>." + exact request body bytes)`, hex, sent as `sha256=<hex>`; send `X-Timestamp: <unix seconds>`.
Sign the **exact bytes** you send. Re-sign with a fresh timestamp on every attempt, including retries (re-sending an identical signed request is, by design, refused as a replay; the duplicate-lead logic makes a re-signed retry safe).
Clock skew over 5 minutes (`WEBHOOK_REPLAY_WINDOW_S`) is rejected: keep the client's server on NTP. Timestamps are **seconds**, not milliseconds.

```js
// Node 18+ (server-side only)
const crypto = require("crypto");
const body = JSON.stringify({ name, email, message });
const ts = Math.floor(Date.now() / 1000).toString();
const sig = "sha256=" + crypto.createHmac("sha256", process.env.LEAD_WEBHOOK_SECRET).update(ts + ".").update(body).digest("hex");
await fetch("https://leads.client.example/webhook/lead", {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-Timestamp": ts, "X-Signature-256": sig },
  body,                                   // the same string that was signed
});
```
```php
<?php // PHP (e.g. a WordPress form plugin hook). Formula is identical; not executed in the build environment.
$body = json_encode(["name" => $name, "email" => $email, "message" => $message]);
$ts   = (string) time();
$sig  = "sha256=" . hash_hmac("sha256", $ts . "." . $body, getenv("LEAD_WEBHOOK_SECRET"));
// POST $body with headers: Content-Type: application/json, X-Timestamp: $ts, X-Signature-256: $sig
```
```bash
# curl + openssl, handy for testing
TS=$(date +%s); BODY='{"name":"Ada","email":"ada@example.com","message":"Need a CRM, budget $5k, ASAP"}'
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$LEAD_WEBHOOK_SECRET" | awk '{print $NF}')
curl -X POST https://leads.client.example/webhook/lead -H "Content-Type: application/json" \
     -H "X-Timestamp: $TS" -H "X-Signature-256: sha256=$SIG" --data-binary "$BODY"
```
The Node, OpenSSL and Python (`leadtriage.replay.sign`) outputs were compared and are byte-identical. Allowed form fields: `name, email, company, role, message, budget, timeline` (and the aliases listed in `normalize.py`, e.g. `your_name`, `project_details`).
Other fields (utm tags, captcha tokens) are dropped; set `WEBHOOK_STRICT_FIELDS=1` to refuse them instead. Any field resembling `approved`, `status`, `tier`, `score`, `draft*`, `auto_*`, `force_*`, `skip_*`, `lead_id` is always refused.

### 4. Reading the client's mailbox with the narrowest possible access

`poll-email` reads **one designated folder/label**, read-only, on a schedule. What the *code* guarantees is above; what the *credential* allows depends on the provider. Verified against Google's documentation while writing this (policies change: re-check before go-live):

| Option | Credential scope | What a leaked credential can do | Use when |
|---|---|---|---|
| **Dedicated inquiry mailbox** (e.g. `inquiries@client.com`) that only receives enquiry mail, read by IMAP app password or token | whole *that* mailbox | read/delete that mailbox only: nothing else of the client's | **Best boundary. Recommended for everyone.** |
| **Gmail API**, `MAIL_PROVIDER=gmail_api` | `https://www.googleapis.com/auth/gmail.readonly` | read the whole Gmail account; cannot send, delete or modify | Gmail/Workspace where a dedicated mailbox is not possible |
| **Gmail over IMAP + OAuth** | `https://mail.google.com/` (Google: the scope for IMAP/POP/SMTP is this one; there is no narrower IMAP scope) | **read, delete and send** as the user | Avoid. Google itself says to migrate to the Gmail API if you don't need the full scope |
| IMAP + app password (non-Gmail, Workspace/M365 without OAuth) | whole mailbox | read/delete the mailbox | Only on a dedicated mailbox, with a rotated app password |

Rules of thumb:
1. **Make the designated folder do the narrowing server-side.** In Gmail create a label `Inquiries` and a filter ("To: inquiries@client.com" or the form-notification sender -> apply label). For IMAP providers use a server rule that files enquiry mail into a folder. Then set `MAIL_FOLDER=Inquiries`. With `--live` the connector refuses `INBOX`, `All Mail`, `Sent`, `Trash`, `Spam`, `Drafts`, `Important`, `Starred` and, for Gmail API, any *system* label.
   This narrows what **our code** reads. It does not narrow a leaked token: only a dedicated mailbox does that.
2. **Never request** `gmail.modify`, `gmail.send`, `gmail.compose`, `https://mail.google.com/` or Microsoft's `IMAP.AccessAsUser.All` for this connector. It needs none of them. Use a read-only API scope (Gmail: `gmail.readonly`; Microsoft Graph has an equivalent read-only mail permission, not implemented here).
3. **Google OAuth admin notes:** `gmail.readonly` is a *restricted* scope; apps serving external users need Google's verification and a security assessment. An app left in *Testing* status gets refresh tokens that **expire after 7 days**; publishing to *In production* removes that expiry, but an unverified app is capped at 100 users. For a single client authorizing their own account this is usually fine; if the client is on Google Workspace ask their admin about an *Internal* app type. See Google's pages on [XOAUTH2 scopes](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol) and [restricted-scope verification](https://support.google.com/cloud/answer/13463817).
4. **Token handling.** The connector never refreshes tokens itself (no secret client-id handling, no write to the token store). Point `MAIL_OAUTH_TOKEN_FILE` at a file that your refresher (a scheduled job, `gcloud`, a secrets agent) keeps current: it is **re-read on every poll**, so rotation needs no restart. ACL the file like the `.env`.
5. **Test before go-live:** `py -m leadtriage poll-email --live --dry-run` against a test mailbox shows masked senders and what *would* be ingested, writes nothing, and changes nothing in the mailbox. (The live IMAP/Gmail paths were tested with protocol fakes only.)
6. Schedule it: `schtasks /Create /TN "LeadTriage poll-email" /SC MINUTE /MO 5 /TR "cmd /c cd /d C:\leadtriage\acme && py -m leadtriage poll-email --live"` (each run is one short, idempotent poll; a lost cursor causes duplicates to be skipped, never re-created).

What the connector skips on purpose: newsletters/bulk mail, auto-replies, bounces, mail from the mailbox's own address, empty bodies, oversized messages (256 KB), and everything except the first plain-text/HTML body (attachments are counted, never opened). Quoted reply history is stripped.

### 5. TLS / HTTPS reverse proxy

The Python server speaks plain HTTP and binds to `127.0.0.1` by default. **Never expose it directly.** Put a TLS terminator in front and let only the proxy reach it.

1. Keep `WEBHOOK_HOST=127.0.0.1`; the proxy is the only thing that connects.
2. Set `WEBHOOK_TRUSTED_PROXIES=127.0.0.1` (the proxy's address). Only then is the forwarded header believed, and it is read right-to-left past trusted hops, so a spoofed left-most entry is useless. Without this, every visitor shares the proxy's IP and one noisy sender can lock out everyone.
3. Expose only the two routes at the proxy as well (defence in depth), cap bodies, add a coarse rate limit, force HTTPS, and keep the proxy's request logs free of bodies.

Templates (not executed in the build environment: validate with your proxy version).

**Caddy** (automatic Let's Encrypt certificates; a single exe on Windows):
```
leads.client.example {
    request_body {
        max_size 16KB
    }
    @public path /webhook/lead /health
    handle @public {
        reverse_proxy 127.0.0.1:8787
    }
    handle {
        respond 404
    }
}
```
**nginx**:
```nginx
limit_req_zone $binary_remote_addr zone=leads:10m rate=30r/m;      # http{} context

server { listen 80; server_name leads.client.example; return 301 https://$host$request_uri; }

server {
    listen 443 ssl;
    server_name leads.client.example;
    ssl_certificate     /etc/letsencrypt/live/leads.client.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/leads.client.example/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 16k;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location = /webhook/lead {
        limit_req zone=leads burst=10 nodelay;
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;     # overwrite, never append client-supplied values
        proxy_read_timeout 30s;
    }
    location = /health { proxy_pass http://127.0.0.1:8787; }
    location / { return 404; }
}
```
Check from outside after deploying: `curl -i https://leads.client.example/health` -> 200; `curl -i https://leads.client.example/queue` -> 404; `curl -i http://leads.client.example/health` -> redirect to HTTPS.
Run the server as a service under the client's service account (Task Scheduler "at startup", or a service manager of your choice) with `py -m leadtriage serve --live` and `WEBHOOK_AUTH_MODE=hmac`.

### 6. Operator accountability

Every command that changes state is stamped `actor=cli_operator:<REVIEWER_NAME>`, `source_channel=cli`. `REVIEWER_NAME` defaults to the **OS username**: leave it unset and give each human their own OS account, so the audit actor matches an authenticated identity.
If operators can set `REVIEWER_NAME` freely it is an attestation only. The server process (`webhook_form`) and the poller (`email_connector`) have fixed identities that request data cannot change. See `py -m leadtriage audit --full`.

### 7. Secret and credential rotation

**Webhook secret, with zero downtime** (every 90 days, when staff leave, or on any suspicion):
1. Generate the new secret (section 3).
2. On the server set `WEBHOOK_SECRET=<new>` and `WEBHOOK_SECRET_PREVIOUS=<old>`; restart. Both are accepted. `check-config --live` confirms both are strong and different.
3. Update the client's site to sign with the new secret. Watch `py -m leadtriage audit --prefix webhook_blocked --limit 20` until no `bad_signature` rows appear from your own sender.
4. Delete `WEBHOOK_SECRET_PREVIOUS`; restart. The old secret is now dead.

If the old secret **leaked**, skip the overlap: set only the new one and accept a short outage. **Mailbox:** create a new app password / re-authorize, update the variable or token file, then revoke the old one at the provider (Google: the account's security settings, under third-party apps & services). **After any rotation** run `verify-audit` and `check-config --live`.
The replay cache needs no cleanup: entries age out on their own and `purge` prunes expired rows.

### 8. Data retention and purge rules

| Data | Where | Suggested rule (confirm with the client / counsel) | How |
|---|---|---|---|
| Leads, triage, draft text (personal data) | SQLite | delete after **90 days** unless converted | `py -m leadtriage purge --days 90` weekly |
| Audit log | SQLite | keep: ids, tiers, counts, actors only: no names/emails/text | not purged |
| Replay cache / rate-limit rows | SQLite | minutes; auto-expire | pruned by `purge` and while running |
| Hot-lead alert file | `ALERT_FILE` | masked by default; delete or rotate monthly | file ops |
| Exported `.eml` files | `outbox\` | contain names/addresses/reply text: delete once sent | file ops |
| Server logs | stderr/redirect | masked IPs, no bodies; keep 30 days | log rotation |
| Backups | wherever | must age out with the same rule; encrypt them | backup tool |

* `purge` deletes the lead and (by cascade) its triage and drafts, and writes a `purge` audit row with counts only. It does **not** shrink the file: SQLite keeps deleted pages until `VACUUM`. After a purge, with the server stopped:
  `py -c "import sqlite3; c=sqlite3.connect('leads.db'); c.execute('PRAGMA wal_checkpoint(TRUNCATE)'); c.execute('VACUUM')"`
* Schedule: `schtasks /Create /TN "LeadTriage purge" /SC WEEKLY /D SUN /ST 03:00 /TR "cmd /c cd /d C:\leadtriage\acme && py -m leadtriage purge --days 90"`.
* There is no per-person erasure command yet (see Known limits); until there is, an erasure request means `DELETE FROM leads WHERE email = ?` run by an operator, followed by the vacuum above and a note in your own records.

### 9. Monitoring

* `GET /health` for uptime checks (status only).
* Daily: `py -m leadtriage verify-audit` (exit code 1 = alert someone). `--json` for tooling; `--no-record` if you don't want the run itself logged.
* Weekly: `py -m leadtriage audit --prefix webhook_blocked --limit 50 --full` (bad secrets, replays, stale timestamps) and `--prefix webhook_rate_limited`.
* A burst of `webhook_blocked reason=stale_timestamp` from your own sender means its clock drifted; `bad_signature` after a rotation means it still signs with the old secret.

### 10. Pre-go-live checklist

- [ ] `py -m pytest -q` passes on the deployment machine and Python version.
- [ ] The Step 4 verification script above passes on Windows.
- [ ] One process, one folder, one database, one service account **per client**; folder ACL'd; DB on a local, unsynced disk.
- [ ] `py -m leadtriage --client <name> check-config --live --also <other clients>` -> `CONFIG OK`.
- [ ] Secret is random, 32+ chars, unique to this client, stored outside the repo, never in browser code. `WEBHOOK_AUTH_MODE=hmac`.
- [ ] Client's site signs on the **server side**, with fresh timestamps; clock on NTP.
- [ ] TLS reverse proxy in front; server bound to `127.0.0.1`; `WEBHOOK_TRUSTED_PROXIES` set; only `/webhook/lead` and `/health` proxied; HTTPS redirect; `curl` checks from section 5 pass.
- [ ] Mailbox (if used): dedicated inquiry mailbox or label; read-only scope or dedicated credential; `MAIL_FOLDER` is not the inbox; `poll-email --live --dry-run` reviewed; token file ACL'd.
- [ ] `serve --live` starts without warnings you cannot explain.
- [ ] Hot-lead alerts: `ALERT_PII=masked` (default); any Slack/Discord URL treated as a secret.
- [ ] Scheduled tasks created: `poll-email` (if used), `purge`, `verify-audit`.
- [ ] Operators have their own OS accounts; `REVIEWER_NAME` unset.
- [ ] Backups configured, encrypted, and covered by the retention rule.
- [ ] The client has been told: replies are drafted, **never auto-sent**; a human approves the exact text; `send` is still a simulation (use `export-approved` or your own sender).
- [ ] Rotation date and owner written down.

**If something looks wrong:** stop `serve`; copy the database file (with its `-wal`/`-shm` files) somewhere safe; run `verify-audit` on the **copy**; rotate the webhook secret and mailbox credential; review `audit --full`. Do not "fix" rows by hand.

## Known limits (be upfront about these)

**Step 4 (v5)**
* **Not tested on Windows / Python 3.15 by the author, and the live IMAP / Gmail API paths were tested against fakes only.** Use the verification script and `poll-email --live --dry-run`.
* The audit log is **tamper-evident, not tamper-proof**: `verify-audit` detects removed triggers, deleted/missing rows and approvals that don't match the log, but someone with file access who drops the triggers can still rewrite a row in place undetected. There is no hash chain or external anchor yet. Protect the file (ACLs, encrypted backups) and consider shipping the log to an append-only store.
* The operator name is an attestation (`REVIEWER_NAME`), not authentication. Use separate OS accounts.
* The plain `X-Webhook-Secret` mode is not replay-protected (TLS is what protects it). Signed mode is; use `WEBHOOK_AUTH_MODE=hmac` in production.
* Rate limiting is per client IP. Behind a proxy it is only meaningful once `WEBHOOK_TRUSTED_PROXIES` is set; the `Forwarded` (RFC 7239) header is not parsed, only a single `X-Forwarded-For`-style header.
* One process serves one client (deliberately: no tenant routing code that could leak). SQLite needs a local disk.
* `send` is still a **simulation**. `export-approved` produces `.eml` files for your own sender. Real SMTP/Gmail-send is not implemented, and would need the same `require_sendable` gate.
* Email sender addresses are unauthenticated (SPF/DKIM/DMARC results are not checked), so a spoofed `From` can produce a lead whose draft addresses someone else: human approval of the recipient and text is the control.
* Mailbox intake polls (no push). The Gmail API path sees at most the newest ~300 messages of the label on its first poll. A mailbox credential is as broad as the provider makes it (see the guide, section 4).
* No per-person erasure command yet; `purge` is age-based and does not `VACUUM` (see the guide, section 8).
* Proxy configuration snippets and the PHP example are templates that were not executed in the build environment.

**Steps 1-3**
* Alerts are **at-most-once**: if the process dies between the commit and the alert, that alert is not replayed (the lead is safe and shows first in `queue`). The local file is the durable record when the webhook fails; there is no automatic retry yet.
* The webhook alert is sent synchronously with a 3 s timeout (a dead target adds up to 3 s to one request, then the breaker skips it for 60 s).
* Real webhook delivery requires LIVE mode, or `alert-test --network` for a one-off test. A no-LLM-key setup that wants real Slack alerts is not supported yet.
* Email-based alerts are not implemented (they would need SMTP credentials).
* Editing is single-reviewer: concurrent edits of one draft serialize on a database lock (last writer wins, each audited), there is no merge UI.

## Roadmap

5. Real send (Gmail API `gmail.send` or SMTP) behind an explicit `ENABLE_SEND=1`, re-verifying the approved hash at send time (the gate already exists)
6. Hash-chained audit log + optional external anchor, per-person erasure command, SPF/DKIM result capture for email leads
7. Small web approval UI (authenticated, separate from the intake listener); alert retry/outbox
