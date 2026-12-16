"""Per-client configuration and secret isolation (v5).

One deployed process serves ONE client: its own secret, its own SQLite file, its own mailbox credentials.
That is the strongest isolation boundary there is, and it needs no tenant-routing code that could leak between clients.

Selecting a client
    --client acme            (or LEADTRIAGE_CLIENT=acme)

Where its settings come from (environment variables only, never from a request or from the repo)
    client "default"  ->  the plain names:      WEBHOOK_SECRET, DB_PATH, IMAP_HOST, ...
    client "acme"     ->  prefixed names ONLY:  CLIENT_ACME_WEBHOOK_SECRET, CLIENT_ACME_DB_PATH, CLIENT_ACME_IMAP_HOST, ...

A non-default client never falls back to the plain names, so starting `--client acme` on a machine that also holds
another client's variables cannot silently pick up the wrong secret or database.

Secret rotation: set CLIENT_ACME_WEBHOOK_SECRET_PREVIOUS to the old value, deploy, move the sender to the new one,
then delete the _PREVIOUS variable. Both are accepted in between.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Mapping

DEFAULT_CLIENT = "default"
CLIENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

MIN_SECRET_LEN = 16            # absolute floor (also in dev / mock mode)
LIVE_MIN_SECRET_LEN = 32       # --live: 32+ chars, i.e. secrets.token_urlsafe(24) or longer
LIVE_MIN_DISTINCT_CHARS = 6    # rejects "aaaa...", "abab..."; low on purpose: 32 random hex chars (128 bits) use only ~14 symbols

# Phrases that mean "somebody copied the example". Matched case-insensitively as substrings, so
# "demo-secret-change-me-0123456789" (the README demo value) is caught as well as the bare default.
_WEAK_PHRASES = (
    "demo-secret", "demo_secret", "change-me", "change_me", "changeme", "your-secret", "your_secret",
    "yoursecret", "example", "placeholder", "test-secret", "test_secret", "default-secret", "password",
    "letmein", "qwerty", "123456789", "0123456789", "abcdef0123", "abcdefghij", "qwertyuiop", "1234567890",
)
WEAK_EXACT = frozenset({"demo-secret-change-me", "secret", "changeme", "password", "webhook-secret", "webhook_secret"})


def secret_problem(secret: str, *, live: bool, label: str = "WEBHOOK_SECRET") -> str | None:
    """Why this secret must be refused, or None. Dev/mock only enforces the length floor; --live is strict."""
    if len(secret or "") < MIN_SECRET_LEN:
        return (f"{label} is missing or shorter than {MIN_SECRET_LEN} characters. "
                "Generate one with:  py -c \"import secrets; print(secrets.token_urlsafe(32))\"")
    if not live:
        return None
    low = secret.strip().lower()
    if low in WEAK_EXACT or any(p in low for p in _WEAK_PHRASES):
        return (f"{label} looks like a demo/default value and is refused in --live mode. "
                "Generate a fresh one:  py -c \"import secrets; print(secrets.token_urlsafe(32))\"")
    if len(secret) < LIVE_MIN_SECRET_LEN:
        return f"{label} must be at least {LIVE_MIN_SECRET_LEN} characters in --live mode (got {len(secret)})."
    if len(set(secret)) < LIVE_MIN_DISTINCT_CHARS or _is_repeated_block(secret):
        return f"{label} has too little variety to be a real secret (--live mode). Use secrets.token_urlsafe(32)."
    return None


def _is_repeated_block(secret: str) -> bool:
    """True when the whole secret is some shorter block repeated (at least twice), e.g. 'abcabcabc...' or a pasted-twice value.
    A genuinely random secret is never a repetition, so this cannot reject one."""
    n = len(secret)
    return any(secret == (secret[:k] * (n // k + 1))[:n] for k in range(1, n // 2 + 1))


def normalize_client_id(raw: str | None) -> str:
    cid = (raw or DEFAULT_CLIENT).strip().lower()
    if not CLIENT_ID_RE.match(cid):
        raise ValueError("client id must be 1-32 chars of a-z, 0-9, '-' or '_' and start with a letter or digit")
    return cid


def env_prefix(client_id: str) -> str:
    return "" if client_id == DEFAULT_CLIENT else "CLIENT_" + client_id.upper().replace("-", "_") + "_"


@dataclass(frozen=True)
class ClientSettings:
    client_id: str
    environ: Mapping[str, str]

    @classmethod
    def from_env(cls, client_id: str | None = None, environ: Mapping[str, str] | None = None) -> "ClientSettings":
        env = os.environ if environ is None else environ
        cid = normalize_client_id(client_id or env.get("LEADTRIAGE_CLIENT"))
        return cls(cid, dict(env))

    # ---- lookups: scoped to this client only --------------------------------------------------------------
    def key(self, name: str) -> str:
        return env_prefix(self.client_id) + name

    def get(self, name: str, default: str = "") -> str:
        return (self.environ.get(self.key(name)) or default).strip()

    def get_int(self, name: str, default: int) -> int:
        try:
            return int(self.get(name, str(default)))
        except ValueError:
            return default

    @property
    def secret(self) -> str:
        return self.get("WEBHOOK_SECRET")

    @property
    def previous_secret(self) -> str:
        return self.get("WEBHOOK_SECRET_PREVIOUS")

    @property
    def db_path(self) -> str:
        explicit = self.get("DB_PATH")
        if explicit:
            return explicit
        return self.environ.get("DB_PATH", "leads.db") if self.client_id == DEFAULT_CLIENT else f"leads_{self.client_id}.db"

    def problems(self, *, live: bool) -> list[str]:
        """Everything wrong with this client's secrets. Empty list = fine."""
        out: list[str] = []
        if (p := secret_problem(self.secret, live=live, label=self.key("WEBHOOK_SECRET"))):
            out.append(p)
        if self.previous_secret:
            if (p := secret_problem(self.previous_secret, live=live, label=self.key("WEBHOOK_SECRET_PREVIOUS"))):
                out.append(p)
            if self.previous_secret == self.secret:
                out.append("the PREVIOUS secret equals the current one; remove it or rotate properly")
        return out


def isolation_problems(clients: list[ClientSettings]) -> list[str]:
    """Cross-client checks for hosts that run several clients: no shared secret, no shared database file."""
    out: list[str] = []
    seen_secret: dict[str, str] = {}
    seen_db: dict[str, str] = {}
    for c in clients:
        for s in filter(None, (c.secret, c.previous_secret)):
            if s in seen_secret and seen_secret[s] != c.client_id:
                out.append(f"clients '{seen_secret[s]}' and '{c.client_id}' share a secret")
            seen_secret.setdefault(s, c.client_id)
        db = os.path.normcase(os.path.abspath(c.db_path))
        if db in seen_db and seen_db[db] != c.client_id:
            out.append(f"clients '{seen_db[db]}' and '{c.client_id}' share the database file {c.db_path}")
        seen_db.setdefault(db, c.client_id)
    return out
