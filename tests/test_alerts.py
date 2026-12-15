"""Step 3b: Hot-lead alerts. Triggering, PII masking, MOCK-mode simulation, real delivery to a local receiver,
and failure isolation (a broken target must never break the save-first pipeline)."""
import io
import json
import logging
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from rich.console import Console
from tsupport import SPAM, WARM, Clock, events, lead, make_service, names, post, rows

from leadtriage import alerts as alerts_mod
from leadtriage import cli
from leadtriage.alerts import AlertConfig, AlertDispatcher, HotLeadAlert, build_alert, format_payload
from leadtriage.db import Store
from leadtriage.llm import SafeLLM
from leadtriage.pipeline import ingest, process, recover_untriaged

TOKEN = "TOPSECRETTOKEN123456"
SLACK_URL = f"https://hooks.slack.com/services/T000/B000/{TOKEN}"


# ---- a real HTTP receiver on localhost -----------------------------------------------------------
class Receiver:
    def __init__(self, status=200, delay=0.0, redirect_to=None):
        self.status, self.delay, self.redirect_to, self.hits = status, delay, redirect_to, []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                outer.hits.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                if outer.delay:
                    time.sleep(outer.delay)
                try:
                    if outer.redirect_to:
                        self.send_response(302)
                        self.send_header("Location", outer.redirect_to)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        self.send_response(outer.status)
                        self.send_header("Content-Length", "2")
                        self.end_headers()
                        self.wfile.write(b"ok")
                except OSError:
                    pass

            do_GET = do_POST          # a followed redirect arrives as a GET: record it too

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self, path=f"/hook/{TOKEN}"):
        return f"http://127.0.0.1:{self.server.server_address[1]}{path}"

    def body(self, i=0):
        return json.loads(self.hits[i][2])

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def receiver():
    made = []

    def make(**kw):
        r = Receiver(**kw)
        made.append(r)
        return r

    yield make
    for r in made:
        r.close()


def dispatcher(tmp_path, *, network=False, clock=None, sink=None, **cfg):
    cfg.setdefault("file_path", str(tmp_path / "alerts.jsonl"))
    return AlertDispatcher(AlertConfig(**cfg), network=network, mode="LIVE" if network else "MOCK",
                           console_sink=sink, clock=clock or Clock())


def alert_lines(d):
    p = d.cfg.file_path
    try:
        return [json.loads(l) for l in open(p, encoding="utf-8").read().splitlines()]
    except FileNotFoundError:
        return []


# =========================================================================
# Triggering
# =========================================================================
def test_hot_lead_from_webhook_triggers_a_structured_alert_after_commit(tmp_path):
    seen = []
    d = dispatcher(tmp_path, sink=seen.append)
    svc, db = make_service(tmp_path, alerts=d)
    r = post(svc, lead(1))
    assert r.status == 201 and r.payload["draft_status"] == "pending_approval"
    assert len(seen) == 1 and isinstance(seen[0], HotLeadAlert)
    line = alert_lines(d)[0]
    parsed = HotLeadAlert.model_validate(line)                                  # the JSON contract validates
    assert parsed.event == "hot_lead" and parsed.draft_id == r.payload["draft_id"] and parsed.lead_id == r.payload["lead_id"]
    assert parsed.score >= 5 and parsed.budget_usd == 5000 and parsed.timeline == "urgent" and parsed.decision_maker
    assert {"automation", "CRM", "website"} <= set(parsed.scope) and parsed.mode == "MOCK" and line["delivery"] == "normal"
    ev = names(db)
    assert ev.index("draft_created") < ev.index("alert_sent")                   # alert AFTER everything is committed
    sent = [e for e in events(db) if e[0] == "alert_sent"][0]
    assert sent[2]["results"] == {"console": "ok", "file": "ok"} and sent[2]["pii"] == "masked"


def test_only_hot_leads_alert(tmp_path):
    d = dispatcher(tmp_path)
    svc, db = make_service(tmp_path, alerts=d)
    for payload in (WARM, SPAM, {"message": "hi, do you do chatbots?"}):
        assert post(svc, payload).status == 201
    assert alert_lines(d) == [] and not any(n.startswith("alert_") for n in names(db))
    post(svc, lead(1))
    assert len(alert_lines(d)) == 1


def test_duplicate_submissions_do_not_alert_twice(tmp_path):
    d = dispatcher(tmp_path)
    svc, _ = make_service(tmp_path, alerts=d)
    post(svc, lead(1))
    assert post(svc, lead(1)).payload["status"] == "duplicate"
    assert len(alert_lines(d)) == 1


def test_batch_import_and_recovery_also_alert(tmp_path):
    d = dispatcher(tmp_path)
    with Store(str(tmp_path / "b.db")) as s:
        process(lead(1), "file:x", s, SafeLLM(None), alerts=d)
        ingest(lead(2), "webhook", s)                                           # saved, then "the process died"
        assert recover_untriaged(s, SafeLLM(None), alerts=d) == 1
        assert recover_untriaged(s, SafeLLM(None), alerts=d) == 0
    assert len(alert_lines(d)) == 2


def test_disabled_alerts_do_nothing(tmp_path):
    d = dispatcher(tmp_path, enabled=False)
    svc, db = make_service(tmp_path, alerts=d)
    assert post(svc, lead(1)).status == 201
    assert alert_lines(d) == [] and not any(n.startswith("alert_") for n in names(db))


# =========================================================================
# PII: masked by default, configurable, never free text
# =========================================================================
HOT_PII = {"name": "Zebulon Quackenbush", "email": "zq@quackrockets.io", "company": "Quackenbush Rockets",
           "role": "Founder", "message": "Need CRM automation and a website, budget $9k, ASAP. XYZZY-UNIQUE-TEXT"}
# Masked mode shows first name + last initial ("Zebulon Q.") by design, so the first name is not in this list.
LEAKY = ("Quackenbush", "quackrockets", "XYZZY", "zq@", "Rockets")


def test_default_alert_is_masked_and_copies_no_free_text(tmp_path, caplog):
    caplog.set_level(logging.DEBUG, logger="leadtriage")
    seen = []
    d = dispatcher(tmp_path, sink=seen.append)
    svc, db = make_service(tmp_path, alerts=d)
    assert post(svc, HOT_PII).status == 201
    shown = open(d.cfg.file_path, encoding="utf-8").read() + json.dumps(events(db)) + caplog.text + \
        "".join(a.to_text() + json.dumps(a.model_dump()) for a in seen)
    for needle in LEAKY:
        assert needle not in shown, needle
    c = seen[0].contact
    assert c["name"] == "Zebulon Q." and c["email"] == "z***@q***.io" and c["company"] == "Q*** R***"
    assert seen[0].reason is None and all(set(s) == {"key", "points"} for s in seen[0].signals)


def test_pii_none_omits_contact_and_full_is_an_explicit_opt_in(tmp_path):
    none = dispatcher(tmp_path / "n" if (tmp_path / "n").mkdir() is None else tmp_path, pii="none")
    full = dispatcher(tmp_path, pii="full", file_path=str(tmp_path / "full.jsonl"))
    for d in (none, full):
        svc, _ = make_service(tmp_path, alerts=d) if d is full else make_service(tmp_path / "n", alerts=d)
        post(svc, HOT_PII)
    n, f = alert_lines(none)[0], alert_lines(full)[0]
    assert n["contact"] is None and n["reason"] is None and "Zebulon" not in json.dumps(n)
    assert f["contact"]["email"] == "zq@quackrockets.io" and f["contact"]["name"] == "Zebulon Quackenbush"
    assert f["reason"] and "Founder" in json.dumps(f)


def test_unknown_pii_setting_fails_safe_to_masked(tmp_path):
    cfg = AlertConfig(pii="banana", file_path=str(tmp_path / "a.jsonl"))
    assert cfg.effective_pii == "masked" and any("masked" in p for p in cfg.problems())
    d = AlertDispatcher(cfg, network=False, mode="MOCK")
    svc, _ = make_service(tmp_path, alerts=d)
    post(svc, HOT_PII)
    assert "Zebulon Quackenbush" not in open(cfg.file_path, encoding="utf-8").read()


# =========================================================================
# MOCK mode: nothing leaves the machine; secrets never leak
# =========================================================================
def test_mock_mode_simulates_the_webhook_and_never_touches_the_network(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG, logger="leadtriage")
    monkeypatch.setattr(AlertDispatcher, "_post", lambda *a, **k: pytest.fail("network call in MOCK mode"))
    d = dispatcher(tmp_path, targets=("console", "file", "webhook"), webhook_url=SLACK_URL, network=False)
    svc, db = make_service(tmp_path, alerts=d)
    assert post(svc, lead(1)).status == 201
    sent = [e for e in events(db) if e[0] == "alert_sent"][0][2]
    assert sent["results"]["webhook"] == "simulated" and sent["network"] is False and sent["mode"] == "MOCK"
    shown = open(d.cfg.file_path, encoding="utf-8").read() + json.dumps(events(db)) + caplog.text + d.describe()
    assert TOKEN not in shown and "SIMULATED" in d.describe()


# =========================================================================
# LIVE mode: real delivery to a local receiver
# =========================================================================
@pytest.mark.parametrize("fmt, key", [("slack", "text"), ("discord", "content"), ("generic", "event")])
def test_live_mode_posts_the_alert_in_each_format(tmp_path, receiver, fmt, key):
    rx = receiver()
    d = dispatcher(tmp_path, network=True, targets=("file", "webhook"), webhook_url=rx.url(), webhook_format=fmt)
    svc, db = make_service(tmp_path, alerts=d)
    assert post(svc, HOT_PII).status == 201
    assert len(rx.hits) == 1
    path, headers, _ = rx.hits[0]
    assert path.endswith(TOKEN) and headers["content-type"].startswith("application/json")
    body = rx.body()
    assert key in body
    sent_text = json.dumps(body)
    assert "Zebulon Q." in sent_text
    for needle in LEAKY:
        assert needle not in sent_text                                          # masked on the wire too
    if fmt == "slack":
        assert set(body) == {"text"} and "HOT LEAD" in body["text"]
    sent = [e for e in events(db) if e[0] == "alert_sent"][0][2]
    assert sent["results"]["webhook"] == "ok" and sent["network"] is True


@pytest.mark.parametrize("kind", ["http500", "refused", "timeout", "redirect"])
def test_webhook_failure_never_breaks_intake_and_falls_back_to_file(tmp_path, receiver, caplog, kind):
    caplog.set_level(logging.DEBUG, logger="leadtriage")
    other = receiver()
    if kind == "http500":
        url = receiver(status=500).url()
    elif kind == "timeout":
        url = receiver(delay=1.5).url()
    elif kind == "redirect":
        url = receiver(redirect_to=other.url("/stolen")).url()
    else:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{s.getsockname()[1]}/hook/{TOKEN}"
        s.close()
    d = dispatcher(tmp_path, network=True, targets=("console", "webhook"), webhook_url=url, timeout_s=0.4)
    svc, db = make_service(tmp_path, alerts=d)
    t0 = time.perf_counter()
    r = post(svc, lead(1))
    assert time.perf_counter() - t0 < 3                                          # a dead target cannot stall intake
    assert r.status == 201 and r.payload["draft_status"] == "pending_approval"
    assert rows(db, "SELECT COUNT(*) c FROM leads")[0]["c"] == 1 and rows(db, "SELECT COUNT(*) c FROM drafts")[0]["c"] == 1
    assert other.hits == []                                                      # redirects are never followed
    line = alert_lines(d)[0]                                                     # durable local fallback copy
    assert line["delivery"] == "fallback" and line["lead_id"] == r.payload["lead_id"]
    failed = [e for e in events(db) if e[0] == "alert_target_failed"][0][2]
    assert failed["target"] == "webhook" and failed["fallback_file"] is True
    assert [e for e in events(db) if e[0] == "alert_sent"][0][2]["results"]["file"] == "fallback"
    shown = json.dumps(events(db)) + caplog.text + open(d.cfg.file_path, encoding="utf-8").read()
    assert TOKEN not in shown and "/hook/" not in shown                          # the secret URL never leaks


def test_circuit_breaker_pauses_the_webhook_then_recovers(tmp_path, receiver):
    rx, clock = receiver(status=500), Clock()
    d = dispatcher(tmp_path, network=True, clock=clock, targets=("webhook",), webhook_url=rx.url())
    svc, db = make_service(tmp_path, alerts=d, clock=clock)
    for i in (1, 2, 3):
        assert post(svc, lead(i)).status == 201
    assert len(rx.hits) == 2                                                     # 3rd alert never hit the dead target
    errs = [e[2]["error"] for e in events(db) if e[0] == "alert_target_failed"]
    assert len(errs) == 3 and "paused" in errs[2]
    assert [l["delivery"] for l in alert_lines(d)] == ["fallback"] * 3           # nothing was lost
    rx.status = 200
    clock.advance(61)
    post(svc, lead(4))
    assert len(rx.hits) == 3 and [e for e in events(db) if e[0] == "alert_sent"][-1][2]["results"]["webhook"] == "ok"


def test_alert_rate_cap_suppresses_to_file_only(tmp_path):
    seen = []
    d = dispatcher(tmp_path, max_per_min=2, sink=seen.append, targets=("console", "file", "webhook"), webhook_url=SLACK_URL)
    svc, db = make_service(tmp_path, alerts=d)
    for i in (1, 2, 3, 4):
        post(svc, lead(i))
    assert len(seen) == 2                                                        # console only for the first two
    assert [l["delivery"] for l in alert_lines(d)] == ["normal", "normal", "suppressed", "suppressed"]
    ev = names(db)
    assert ev.count("alert_sent") == 2 and ev.count("alert_suppressed") == 2


# =========================================================================
# Isolation: nothing in alerting may break the save-first pipeline
# =========================================================================
def test_one_broken_target_does_not_affect_the_others(tmp_path):
    def bad_sink(alert):
        raise RuntimeError("terminal exploded")

    d = dispatcher(tmp_path, sink=bad_sink)
    svc, db = make_service(tmp_path, alerts=d)
    assert post(svc, lead(1)).status == 201
    assert len(alert_lines(d)) == 1                                              # the file target still worked
    sent = [e for e in events(db) if e[0] == "alert_sent"][0][2]["results"]
    assert sent == {"console": "failed", "file": "ok"}


def test_every_target_failing_is_recorded_as_alert_failed(tmp_path):
    d = dispatcher(tmp_path, sink=lambda a: 1 / 0, file_path=str(tmp_path))      # path is a directory: write fails
    svc, db = make_service(tmp_path, alerts=d)
    assert post(svc, lead(1)).status == 201
    assert "alert_failed" in names(db) and names(db).count("alert_target_failed") == 2
    assert rows(db, "SELECT COUNT(*) c FROM drafts")[0]["c"] == 1


def test_alert_builder_crash_is_contained(tmp_path, monkeypatch):
    monkeypatch.setattr(alerts_mod, "build_alert", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug")))
    svc, db = make_service(tmp_path, alerts=dispatcher(tmp_path))
    r = post(svc, lead(1))
    assert r.status == 201 and r.payload["draft_status"] == "pending_approval"
    failed = [e for e in events(db) if e[0] == "alert_failed"][0][2]
    assert failed["stage"] == "dispatch" and failed["error"] == "RuntimeError"


def test_dispatch_itself_never_raises_even_without_the_pipeline_safety_net(tmp_path, monkeypatch):
    """Each layer must honour its own contract: dispatch() is called directly here, bypassing pipeline.judge."""
    d = dispatcher(tmp_path)
    with Store(str(tmp_path / "direct.db")) as s:
        out = process(lead(1), "t", s, SafeLLM(None))                           # a genuine Hot outcome, no alerts attached
        assert d.dispatch(object(), s) is None                                  # malformed input
        monkeypatch.setattr(alerts_mod, "build_alert", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug")))
        assert d.dispatch(out, s) is None                                       # builder crash
        failed = [r for r in s.conn.execute("SELECT detail FROM audit_log WHERE event = 'alert_failed'")]
        assert len(failed) == 2 and json.loads(failed[1]["detail"])["error"] == "RuntimeError"


def test_a_dispatcher_that_raises_is_still_contained_by_the_pipeline(tmp_path):
    class Exploding:
        def dispatch(self, outcome, store):
            raise MemoryError("worst case")

    svc, db = make_service(tmp_path, alerts=Exploding())
    r = post(svc, lead(1))
    assert r.status == 201 and "alert_failed" in names(db)


def test_alert_fires_only_after_triage_and_draft_are_committed(tmp_path):
    observed = {}

    class Spy:
        def dispatch(self, outcome, store):
            with Store(store.path, init_schema=False) as fresh:               # a DIFFERENT connection sees only committed data
                observed["triage"] = fresh.conn.execute("SELECT COUNT(*) FROM triage").fetchone()[0]
                observed["drafts"] = fresh.conn.execute("SELECT COUNT(*) FROM drafts").fetchone()[0]
                observed["events"] = [r["event"] for r in fresh.audit(10)]

    svc, _ = make_service(tmp_path, alerts=Spy())
    post(svc, lead(1))
    assert observed["triage"] == 1 and observed["drafts"] == 1 and "draft_created" in observed["events"]


def test_alert_audit_rows_contain_no_personal_data(tmp_path):
    svc, db = make_service(tmp_path, alerts=dispatcher(tmp_path))
    post(svc, HOT_PII)
    trail = json.dumps([e for e in events(db) if e[0].startswith("alert_")]).lower()
    assert "zebulon" not in trail and "@" not in trail and "quack" not in trail


# =========================================================================
# Config, CLI, banner
# =========================================================================
@pytest.mark.parametrize("url, ok", [
    (SLACK_URL, True), ("http://127.0.0.1:9000/x", True), ("http://localhost/x", True),
    ("http://hooks.example.com/x", False), ("ftp://x.com/y", False), ("not a url", False), ("", False),
])
def test_webhook_url_must_be_https_unless_loopback(url, ok):
    cfg = AlertConfig(targets=("webhook",), webhook_url=url)
    assert ("webhook" in cfg.effective_targets) is ok
    assert bool(cfg.problems()) is (not ok)


def test_config_from_env(monkeypatch):
    for k in ("ALERT_TARGETS", "ALERT_WEBHOOK_URL", "ALERT_FILE", "ALERT_PII", "ALERTS_ENABLED", "ALERT_WEBHOOK_FORMAT"):
        monkeypatch.delenv(k, raising=False)
    base = AlertConfig.from_env()
    assert base.effective_targets == ("console", "file") and base.effective_pii == "masked" and base.enabled
    monkeypatch.setenv("ALERT_WEBHOOK_URL", SLACK_URL)
    assert AlertConfig.from_env().effective_targets == ("console", "file", "webhook")     # URL set -> webhook auto-added
    monkeypatch.setenv("ALERT_TARGETS", "console, bogus")
    cfg = AlertConfig.from_env()
    assert cfg.effective_targets == ("console",) and any("bogus" in p for p in cfg.problems())
    monkeypatch.setenv("ALERT_FILE", "")
    monkeypatch.setenv("ALERTS_ENABLED", "off")
    cfg = AlertConfig.from_env()
    assert cfg.file_path == "" and cfg.enabled is False and "file" not in cfg.effective_targets


def test_payload_formats():
    from leadtriage.alerts import build_test_alert
    a = build_test_alert("masked", "MOCK")
    assert set(format_payload(a, "slack")) == {"text"} and set(format_payload(a, "discord")) == {"content"}
    assert format_payload(a, "generic")["test"] is True and "TEST ALERT" in a.to_text() and "Review:" not in a.to_text()


@pytest.fixture
def run_cli(tmp_path, monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(cli, "console", Console(file=out, width=220, force_terminal=False, color_system=None))
    for k in ("ALERT_TARGETS", "ALERT_WEBHOOK_URL", "ALERT_PII", "ALERTS_ENABLED", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ALERT_FILE", str(tmp_path / "cli_alerts.jsonl"))

    def run(*argv):
        out.truncate(0)
        out.seek(0)
        try:
            cli.main(["--db", str(tmp_path / "cli.db"), *argv])
            code = 0
        except SystemExit as e:
            code = e.code
        return code, out.getvalue()

    run.alert_file = tmp_path / "cli_alerts.jsonl"
    return run


def test_cli_run_prints_alerts_and_writes_the_file(run_cli):
    code, out = run_cli("run", "data/sample_leads.json", "--mock", "--reset")
    assert code == 0 and "3 Hot-lead alert(s)" in out and "HOT LEAD" in out
    assert len(run_cli.alert_file.read_text(encoding="utf-8").splitlines()) == 3
    for real in ("nair", "webb", "brightcrate", "latticefreight", "oakandivy", "lattice freight", "oak & ivy"):   # surnames, domains, companies
        assert real.lower() not in run_cli.alert_file.read_text(encoding="utf-8").lower()


def test_cli_alert_test_is_simulated_in_mock_and_labelled_as_a_test(run_cli, monkeypatch):
    monkeypatch.setattr(AlertDispatcher, "_post", lambda *a, **k: pytest.fail("network call without --network"))
    monkeypatch.setenv("ALERT_WEBHOOK_URL", SLACK_URL)
    code, out = run_cli("alert-test")
    assert code == 0 and "simulated" in out and "TEST ALERT" in out and "SIMULATED" in out and TOKEN not in out
    assert json.loads(run_cli.alert_file.read_text(encoding="utf-8").splitlines()[0])["test"] is True


def test_cli_alert_test_network_failure_is_reported_without_leaking_the_url(run_cli, monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    monkeypatch.setenv("ALERT_WEBHOOK_URL", f"http://127.0.0.1:{port}/hook/{TOKEN}")
    monkeypatch.setenv("ALERT_TIMEOUT_S", "0.5")
    code, out = run_cli("alert-test", "--network")
    assert code == 1 and "failed" in out and TOKEN not in out
    code, out = run_cli("audit", "--prefix", "alert_")
    assert "alert_test" in out and TOKEN not in out


def test_banner_states_alert_mode_and_warns_about_full_pii(tmp_path):
    from leadtriage.webhook import WebhookConfig
    from tsupport import SECRET
    mock = AlertDispatcher(AlertConfig(targets=("console", "file", "webhook"), webhook_url=SLACK_URL,
                                       pii="full", file_path="x.jsonl"), network=False, mode="MOCK")
    out = io.StringIO()
    Console(file=out, width=200, force_terminal=False).print(
        cli._banner(SafeLLM(None, "forced with --mock"), WebhookConfig(secret=SECRET), "leads.db", 0, mock))
    text = out.getvalue()
    assert "Hot alerts" in text and "SIMULATED" in text and "hooks.slack.com" in text and TOKEN not in text
    assert "ALERT_PII=full" in text and "MOCK MODE" in text


def test_hot_alert_flow_end_to_end_with_edit_and_approval(tmp_path):
    """The whole Step 3 story: webhook lead -> Hot alert -> human edits -> approves -> (simulated) send."""
    from leadtriage.edit import apply_edit
    from leadtriage.models import DraftStatus
    from leadtriage.pipeline import send_draft
    d = dispatcher(tmp_path)
    svc, db = make_service(tmp_path, alerts=d)
    r = post(svc, lead(1))
    draft_id = r.payload["draft_id"]
    assert alert_lines(d)[0]["draft_id"] == draft_id                              # the alert points at the draft to review
    with Store(db) as s:
        apply_edit(s, draft_id, "Re: ref 1", "Hi Person,\n\nLet's talk Tuesday.\n\nAlex", "ravi")
        with pytest.raises(PermissionError):
            send_draft(s, draft_id)
        s.set_status(draft_id, DraftStatus.APPROVED, reviewer="ravi")
        assert send_draft(s, draft_id)
    ev = names(db)
    order = ["ingested", "triaged", "draft_created", "alert_sent", "draft_edited", "send_blocked", "draft_approved", "draft_sent"]
    assert [ev.index(e) for e in order] == sorted(ev.index(e) for e in order)
