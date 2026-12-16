"""Queue/export step: write APPROVED drafts to an outbox folder as RFC 5322 (.eml) files.

This is the explicit, separate step between "a human approved it" and "it leaves the building". It is an operator
command (`export-approved`) and is not reachable from any HTTP route or mailbox connector.

  * Every draft passes `require_sendable`: status must be `approved` AND the stored text must still hash to the
    approved_hash. Edited-after-approval or tampered drafts are refused (and a `send_blocked` audit row is written).
  * The file is a standard message you can import into any mail client / ticketing tool, or hand to your own sender.
  * Exporting does NOT mark the draft sent. You mark it sent with `send` once it has really gone out (today `send`
    is a simulation; plug your SMTP / Gmail-API call in at that seam).
  * Filenames contain only the draft id and a hash prefix, never names or addresses. Existing files are not overwritten.
  * Header values are built with email.message.EmailMessage, so CR/LF header injection is rejected by the library.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

from .db import Store, draft_hash
from .models import DraftStatus
from .pipeline import require_sendable

_ADDR = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")


@dataclass
class ExportResult:
    exported: list[tuple[int, Path]]
    refused: list[tuple[int, str]]


def build_message(subject: str, body: str, to_addr: str, from_addr: str | None = None) -> EmailMessage:
    msg = EmailMessage(policy=SMTP)
    msg["To"] = to_addr
    if from_addr:
        msg["From"] = from_addr
    msg["Subject"] = subject
    msg["X-Lead-Triage-Status"] = "approved-by-human; not-sent"
    msg.set_content(body)
    return msg


def export_approved(store: Store, out_dir: str | Path, from_addr: str | None = None,
                    draft_ids: list[int] | None = None) -> ExportResult:
    out = Path(out_dir)
    ids = draft_ids if draft_ids is not None else [r["draft_id"] for r in store.drafts(DraftStatus.APPROVED.value)]
    res = ExportResult([], [])
    for i in ids:
        try:
            row = require_sendable(store, i)
            to = (row["email"] or "").strip()
            if not _ADDR.match(to):
                raise ValueError("lead has no usable email address")
            h = draft_hash(row["subject"], row["body"])
            path = out / f"draft_{i}_{h[:12]}.eml"
            msg = build_message(row["subject"], row["body"], to, from_addr)
            out.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as f:                       # "x": never overwrite an existing file
                f.write(bytes(msg))
            store.log("draft_exported", row["lead_id"], i, content_sha256=h[:16], file=path.name)
            res.exported.append((i, path))
        except (PermissionError, KeyError, ValueError, FileExistsError) as e:
            res.refused.append((i, str(e)))
    return res
