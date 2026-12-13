# Inbound Lead Triage Agent (v1)

Turns messy inbound leads into **Hot / Warm / Low-Fit** decisions with a plain-English reason, drafts a reply for each,
and **never sends anything without human approval**. Rules + LLM, SQLite audit log, runs offline in mock mode.

## Quickstart (Python 3.10+; on Windows use `py -m leadtriage ...`)

```bash
pip install -r requirements.txt
python -m leadtriage run data/sample_leads.json --mock --reset   # offline, no API key needed
python -m leadtriage review                                      # approve / reject drafts (interactive)
python -m leadtriage send --approved                             # SIMULATED send, approved drafts only
python -m leadtriage audit                                       # who/what/when
python -m pytest -q                                              # unit + guardrail tests
```

Live LLM mode: copy `.env.example` to `.env`, set `ANTHROPIC_API_KEY` (and check `LEAD_AGENT_MODEL`), drop `--mock`.
Any API or validation failure falls back to the mock engine for that lead and is recorded as `mock-fallback`.

## Pipeline

```
JSON/CSV/webhook dict
  -> normalize.py   alias mapping, HTML stripping, budget/timeline/role extraction, dedupe id, data_gaps
  -> rules.py       explainable points + hard disqualifiers      (source of truth)
  -> llm.py         independent second opinion, structured output (Pydantic-validated, mock fallback)
  -> triage.py      reconcile -> final tier + reason + needs_review
  -> drafts.py/llm  tier-specific reply draft, link-guardrail validated
  -> db.py          SQLite: leads, triage, drafts (pending_approval), audit_log
  -> cli.py         review -> approve -> (simulated) send
```

## Rubric

| Signal | Points |
|---|---|
| Budget >= minimum (`MIN_BUDGET_USD`, default $2,000) | +3 |
| Budget 50-100% of minimum | -1 |
| Budget 15-50% of minimum | -3 |
| Timeline urgent (ASAP / <= ~6 weeks) | +2 |
| Timeline defined (quarter, month) | +1 |
| Only exploring / "no rush" / "not urgent" | -1 |
| Scope specific (>= 2 service areas) / partial (1) | +2 / +1 |
| Decision-maker role | +1 |
| Identifiable company | +1 |
| ALL CAPS / "Dear Sir/Madam" | -1 each |

**Hard disqualifiers -> Low-Fit regardless of score:** spam/SEO/scam, prompt injection, vendor pitch, free/unpaid work,
job seeker, student project, disposable email, 3+ links, budget under 15% of minimum.

**Tiers:** Hot = score >= 5 **and** (budget in range **or** urgent timeline). Low-Fit = hard flag or score <= -1. Otherwise Warm.

**Reconciliation with the LLM:** hard rules cannot be overruled; if rules and LLM disagree the lead goes to
Warm + `needs_review`; Hot with low LLM confidence is downgraded to Warm.

## Guardrails and privacy

- No outbound capability exists in v1. `send` is a simulation and refuses anything not `approved` (logged as `send_blocked`).
- Draft status machine enforced in the DB layer: `pending_approval -> approved -> sent`, `-> rejected`.
- LLM drafts may only contain the booking/resource links from your config; anything else falls back to the template.
- Lead text is wrapped as untrusted data in prompts; spam/injection leads never reach the model at all.
- LLM-extracted name/company/role are cosmetic and never change the score.
- The model never sees email addresses, phone numbers or last names. CLI output masks emails.
- Messages are HTML-stripped and truncated to 2,000 chars; the raw payload is not stored.
- `python -m leadtriage purge --days 30` deletes old leads with their triage, drafts and audit rows.

## 45-second demo script

1. `python -m leadtriage run data/sample_leads.json --mock --reset` (the table: Hot / Warm / Low-Fit with reasons) - 15s
2. Point at the prompt-injection row and the "AI disagreed" style `⚠ review` flag - 5s
3. `python -m leadtriage review` -> approve the Hot draft, reject the spam one - 15s
4. `python -m leadtriage send 5` (blocked) then `send --approved` (simulated) -> `audit` - 10s

## Roadmap

2. Webhook endpoint (FastAPI `POST /leads`) + `.env` business profile per client
3. Edit-before-approve, Slack/email notification of Hot leads
4. Real send via Gmail/SMTP behind an explicit `ENABLE_SEND=1` flag
5. Small web UI (approval queue) for screen recordings
