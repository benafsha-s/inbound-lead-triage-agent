# Inbound Lead Triage Agent (v2: webhook)

Turns messy inbound leads into **Hot / Warm / Low-Fit** decisions with a plain-English reason, drafts a reply for each,
and **never sends anything without human approval**. Rules + LLM, SQLite audit log, runs fully offline in mock mode.
Python 3.10+. On Windows use `py -m leadtriage ...`. No web framework needed: the webhook uses only the standard library.

## Quickstart: batch files (Step 1)

```bat
py -m pip install -r requirements.txt
py -m leadtriage run data\sample_leads.json --mock --reset
py -m leadtriage review
py -m pytest -q
```

## Quickstart: webhook in MOCK mode (Step 2), Windows `cmd`

**Terminal 1 (server):**
```bat
cd /d C:\Users\91916\Downloads\lead-triage-agent
set WEBHOOK_SECRET=demo-secret-change-me-0123456789
py -m leadtriage serve --mock
```
You should see a green **MOCK MODE** banner. The server refuses to start if `WEBHOOK_SECRET` is missing or shorter than 16 characters.

**Terminal 2 (send leads).** `set` the same secret again (each `cmd` window has its own variables), or put it in `.env`:
```bat
cd /d C:\Users\91916\Downloads\lead-triage-agent
set WEBHOOK_SECRET=demo-secret-change-me-0123456789

py -m leadtriage post data\webhook\hot_lead.json
py -m leadtriage post data\webhook\hot_lead.json
py -m leadtriage post data\webhook\hot_lead.json --secret wrong-secret-value-123
py -m leadtriage post data\webhook\messy_minimal.json
py -m leadtriage post data\webhook\spam_injection.json
py -m leadtriage post data\webhook\warm_lead.json --hmac

py -m leadtriage queue
py -m leadtriage audit --limit 15
py -m leadtriage review
```
Expected: `201 accepted`, then `200 duplicate` (same ids, no second draft), then `401`, `201`, `201`, `201 (HMAC)`.

Prefer `curl`? Windows ships `curl.exe`. Always send the payload from a **file** (cmd quoting and non-ASCII such as `₹` break inline JSON):
```bat
curl.exe -i -X POST http://127.0.0.1:8787/webhook/lead -H "X-Webhook-Secret: %WEBHOOK_SECRET%" -H "Content-Type: application/json" --data-binary "@data\webhook\hot_lead.json"
```

Generate a real secret for anything beyond a local demo: `py -c "import secrets; print(secrets.token_urlsafe(32))"`.

## Endpoint

`POST /webhook/lead` with `Content-Type: application/json` and **either** header:
`X-Webhook-Secret: <secret>` **or** `X-Signature-256: sha256=<hex HMAC-SHA256 of the raw body>`.
Body: one JSON object. Known fields (aliases accepted): name, email, company, role, channel/source, message, budget, timeline.

| Status | Meaning |
|---|---|
| 201 | Accepted. `{lead_id, draft_id, draft_status: "pending_approval", mode}` |
| 200 | Duplicate: same sender + same message. Returns the **existing** `lead_id` / `draft_id` |
| 400 / 415 / 422 | Invalid JSON or shape / not `application/json` / no message |
| 401 | Missing or wrong secret/signature (logged in the audit trail) |
| 413 | Body over 10 KB, or message over 4,000 chars |
| 429 | More than 30 requests/min from one IP (`Retry-After` header) |
| 500 / 503 | Generic error with a `request_id` (never internals) / server busy |

`GET /health` returns `{"status":"ok","mode":"MOCK"}`. There is deliberately **no** approve or send route.
Responses do not include the tier or score, so a spammer cannot tune payloads against the scorer.

## Guardrails -> where enforced -> test

| Requirement | Enforced in | Test (tests/test_webhook.py) |
|---|---|---|
| Secret/HMAC, constant-time compare, `401` + audit | `webhook._authorized` | `test_missing_or_wrong_secret_*`, `test_hmac_*` |
| Fail closed without a strong secret | `WebhookConfig.problem`, `cmd_serve` | `test_server_fails_closed_*` |
| Plain-text handling | `normalize._pick/clean_text`, `webhook._sanitize` | `test_hostile_text_is_stored_as_plain_text` |
| Injection firewall before any LLM call (all text fields) | `rules.evaluate` + `SKIP_LLM_KINDS` | `test_injection_firewall_runs_before_any_llm_call` |
| No stack traces / keys / PII in HTTP errors or logs | `handle`, `safety.RedactingFormatter`, `scrub` | `test_errors_never_leak_internals`, `test_log_formatter_*` |
| Rate limit per IP, `429` | `webhook.RateLimiter` (before auth) | `test_rate_limit_*`, `test_failed_auth_attempts_*` |
| Size limits, `413` | `webhook._route`, `server._dispatch` | `test_payload_size_limits_return_413` |
| Duplicate protection (race-free) | `Store.try_save_lead` (PK + INSERT OR IGNORE) | `test_duplicate_double_click_*`, `test_concurrent_*` |
| Daily LLM cap + safe fallback + warning in audit | `LLMBudget`, `SafeLLM`, `pipeline._log_fallback` | `test_daily_llm_cap_*`, `test_api_failure_or_timeout_*` |
| Save first, judge second | `pipeline.ingest` then `judge` | `test_valid_lead_is_saved_then_judged_*`, `test_lead_survives_a_scoring_crash` |
| Crash recovery (nothing saved stays unscored) | `recover_untriaged` (runs at `serve` start) | `test_crash_recovery_*` |
| Append-only audit trail | SQLite triggers in `db.py` | `test_audit_log_is_append_only` |
| Messy input / regional currency, never `None`/`null` in drafts | `normalize`, `drafts.validate_draft` | `test_missing_blank_and_junk_*`, `test_regional_currency_*`, `test_ambiguous_budget_*` |
| Webhook can never send | no send code/route in `webhook.py`/`server.py` | `test_webhook_can_only_create_pending_*` |
| MOCK vs LIVE unmistakable | banner, `[MOCK]`/`[LIVE]` on every log line, `X-Lead-Agent-Mode` header | `test_mode_is_unmistakable`, `test_logging_setup_*` |

## Pipeline

```
HTTP POST -> rate limit -> size -> secret/HMAC -> content-type -> JSON -> plain-text sanitise
  -> SAVE (lead + `ingested` audit row, one transaction; duplicates stop here)
  -> rules firewall (spam / injection / vendor / free work...)   -- hard hit: no LLM call at all
  -> LLM triage + draft, or offline rules if capped / timed out / down  (logged as llm_fallback)
  -> reconcile -> one transaction: triage + draft(pending_approval) + audit events
  -> human review -> approve -> (simulated) send
```

## Triage rubric (unchanged)

| Signal | Points |
|---|---|
| Budget >= minimum (`MIN_BUDGET_USD`, default $2,000) | +3 |
| Budget 50-100% / 15-50% of minimum | -1 / -3 |
| Timeline urgent (ASAP, <= ~6 weeks) / defined / "no rush", "not urgent" | +2 / +1 / -1 |
| Scope specific (>= 2 service areas) / partial (1) | +2 / +1 |
| Decision-maker role, identifiable company | +1 each |
| ALL CAPS, "Dear Sir/Madam" | -1 each |

Hard disqualifiers (Low-Fit regardless of score): spam/SEO, prompt injection, vendor pitch, free work, job seeker,
student project, disposable email, 3+ links, budget under 15% of minimum.
Hot = score >= 5 **and** (budget in range **or** urgent timeline). Low-Fit = hard flag or score <= -1. Otherwise Warm.
Rules vs LLM disagreement -> Warm + `needs_review`. Hot with low LLM confidence -> Warm.

**Currency:** `₹`, `Rs`, `INR`, `lakh`, `crore`, `$`, `€`, `£`, `k`, `M`, Indian digit grouping (`5,00,000`) and ranges are parsed.
A bare `10k` with no currency is **not guessed** (Rs 10k vs $10k is an 80x difference): it is stored as "unclear" and the Warm draft asks for the budget.

## Configuration (`.env`, see `.env.example`)

| Variable | Default | Purpose |
|---|---|---|
| `WEBHOOK_SECRET` | none, **required** | Shared secret / HMAC key, min 16 chars |
| `WEBHOOK_HOST` / `WEBHOOK_PORT` | `127.0.0.1` / `8787` | Loopback by default |
| `WEBHOOK_RATE_LIMIT_PER_MIN` | 30 | Per client IP |
| `WEBHOOK_MAX_BODY_BYTES` / `WEBHOOK_MAX_MESSAGE_CHARS` | 10240 / 4000 | `413` above these |
| `LLM_DAILY_CAP` | 200 | Model operations per UTC day (one lead is about 2). Persisted in SQLite, survives restarts |
| `LLM_TIMEOUT_S` | 15 | Per API call; timeout -> offline rules |
| `ANTHROPIC_API_KEY` | empty | Empty or `--mock` = MOCK mode, no LLM calls |

## Privacy and data handling

- The model never sees emails, phone numbers or last names. Server logs and stored error strings are scrubbed of emails, phones, API keys and the webhook secret; IPs are masked (`203.0.113.x`).
- Messages are HTML-stripped and truncated to 4,000 chars; the raw payload is never stored. Unknown JSON fields are discarded.
- The audit trail holds hashed lead ids, tiers, counts and masked IPs, never names, emails or message text, so `purge --days N` deletes personal data (lead, triage, drafts) and **keeps** the audit rows.
- `run --reset` is a local demo convenience that wipes everything including the audit trail. The webhook server cannot do this, and it never clears the LLM cost counter.

## Known limits (be upfront about these in demos)

- Rate limiting is in-memory and per process/IP. Behind a reverse proxy every request shares the proxy's IP unless you rate-limit at the proxy; `X-Forwarded-For` is deliberately not trusted.
- Plain HTTP. For anything public, terminate TLS in front (Caddy, nginx, a cloud load balancer): the secret travels in a header.
- JSON bodies only (no form-encoded). One lead per request.
- The stdlib server is for local/MVP use. The core (`WebhookService.handle`) is framework-agnostic and can be mounted in FastAPI/ASGI later without changing any guardrail.
- Replayed signed requests are neutralised by idempotency (identical sender + message = same lead), not by timestamps.

## Roadmap

3. Edit-before-approve, Slack/email notification of Hot leads
4. Real send (Gmail/SMTP) behind an explicit `ENABLE_SEND=1` flag
5. Small web approval UI for screen recordings
