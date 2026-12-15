"""Shared helpers for the Step 3 test modules (imported as `tsupport`)."""
import json

from leadtriage.db import Store
from leadtriage.llm import SafeLLM
from leadtriage.webhook import WEBHOOK_PATH, Request, WebhookConfig, WebhookService

SECRET = "test-secret-0123456789abcdef"
IP = "203.0.113.7"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def lead(i, **extra):
    """A lead that scores HOT under the default rubric (budget ok + urgent + specific scope + founder + company)."""
    return {"name": f"Person {i}", "email": f"p{i}@acme{i}.com", "company": f"Acme{i}", "role": "Founder",
            "message": f"Need CRM automation and a website, budget $5k, ASAP, ref {i}", **extra}


WARM = {"name": "Dana", "email": "dana@gmail.com", "message": "Hi! Might want a new website for my bakery someday."}
SPAM = {"name": "Seo Guy", "email": "info@seo-rankfast.biz", "message": "Cheap backlinks and guest post packages! Click here"}


def make_service(tmp_path, *, alerts=None, llm=None, clock=None, **cfg):
    db = str(tmp_path / "w.db")
    svc = WebhookService(WebhookConfig(secret=SECRET, rate_limit_per_min=1000, **cfg), db, llm or SafeLLM(None),
                         clock=clock or Clock(), alerts=alerts)
    return svc, db


def post(svc, payload=None, *, ip=IP, path=WEBHOOK_PATH, method="POST", raw=None):
    body = raw if raw is not None else json.dumps(payload).encode()
    return svc.handle(Request(method, path, {"Content-Type": "application/json", "X-Webhook-Secret": SECRET},
                              body, ip))


def rows(db, sql, args=()):
    with Store(db, init_schema=False) as s:
        return s.conn.execute(sql, args).fetchall()


def events(db):
    return [(r["event"], r["lead_id"], json.loads(r["detail"] or "{}"))
            for r in rows(db, "SELECT * FROM audit_log ORDER BY id")]


def names(db):
    return [e[0] for e in events(db)]
