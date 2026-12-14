"""Small, dependency-free helpers that keep personal data and secrets out of logs, errors and the audit trail."""
from __future__ import annotations

import ipaddress
import logging
import re

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# 9-15 digits, optionally separated by up to 2 spaces/dots/dashes/brackets, e.g. +1 (415) 555-0100. Masked IPs (203.0.113.x) and
# 8-char lead ids never reach 9 digits, so they survive; real phone numbers and full IPv4s do not.
_PHONE = re.compile(r"(?<![\w.])\+?\d(?:[\s().-]{0,2}\d){8,14}(?![\w.]?\d)")
_KEYS = re.compile(r"sk-[A-Za-z0-9_-]{16,}|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{12,}")


def scrub(text: str, secrets: tuple[str, ...] | list[str] = ()) -> str:
    """Remove secrets, API keys, emails and phone numbers from free text (logs, error strings)."""
    out = str(text)
    for s in secrets:
        if s and len(s) >= 6:
            out = out.replace(s, "[secret]")
    out = _KEYS.sub("[api-key]", out)
    out = _EMAIL.sub("[email]", out)
    return _PHONE.sub("[phone]", out)


def mask_email(email: str | None) -> str:
    if not email:
        return "(no email)"
    user, _, domain = email.partition("@")
    return f"{user[:1]}***@{domain}"


def mask_ip(ip: str | None) -> str:
    """203.0.113.45 -> 203.0.113.x ; IPv6 keeps only the first 3 groups."""
    try:
        addr = ipaddress.ip_address((ip or "").split("%")[0])
    except ValueError:
        return "unknown"
    if addr.version == 4:
        return ".".join(str(addr).split(".")[:3]) + ".x"
    return ":".join(addr.exploded.split(":")[:3]) + "::x"


class RedactingFormatter(logging.Formatter):
    """Scrubs the *message and traceback* (not the timestamp) of every log record."""

    def __init__(self, fmt: str, secrets: tuple[str, ...] = ()):
        super().__init__(fmt)
        self.secrets = tuple(secrets)

    def format(self, record: logging.LogRecord) -> str:
        record.msg = scrub(record.getMessage(), self.secrets)
        record.args = ()
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = scrub(record.exc_text, self.secrets)
        return super().format(record)
