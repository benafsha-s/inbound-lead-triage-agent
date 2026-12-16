"""Shared bits for intake connectors."""
from __future__ import annotations

from ..db import (ACTOR_EMAIL, ACTOR_WEBHOOK, CHANNEL_EMAIL, CHANNEL_WEBHOOK)

SOURCE_FORM = "webhook"            # value stored in leads.source for website-form submissions (unchanged from v4)
SOURCE_EMAIL = "email"             # value stored in leads.source for mailbox-polled enquiries

FORM_IDENTITY = (ACTOR_WEBHOOK, CHANNEL_WEBHOOK)
EMAIL_IDENTITY = (ACTOR_EMAIL, CHANNEL_EMAIL)


class IntakeRejected(Exception):
    """An intake request that must be refused. `code` is a stable machine-readable reason (never echoes input)."""

    def __init__(self, status: int, code: str, **detail):
        super().__init__(code)
        self.status, self.code, self.detail = status, code, detail
