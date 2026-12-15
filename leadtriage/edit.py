"""Edit-before-approve: let a human change a draft safely.

Why a FILE and not a command-line argument: Windows `cmd` mangles quotes, `%`, `^`, `&` and non-ASCII text
(think `₹`) in arguments. A UTF-8 text file has none of those problems and works with Notepad, VS Code, anything.

File format (the CLI writes it for you with `edit <id> --export file.txt`):

    # comment lines before the Subject line are ignored
    Subject: Re: your inquiry - let's set up a quick call

    Hi Ishaan,
    ...body...

Safety rules for edited text (a human is trusted, but mistakes and copy/paste accidents are not):
  * errors   : empty/too long text, a multi-line subject (email header injection), control characters,
               unfilled placeholders such as {{name}} or [Name]
  * warnings : literal None/null/undefined/NaN, and links outside your approved booking/resources URLs
               (blocked unless you pass --allow-new-links)
The edit itself is applied by Store.edit_draft, which writes a hash-only audit record and revokes any approval.
"""
from __future__ import annotations

import difflib
import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .config import PROFILE, Profile
from .db import Store

MAX_SUBJECT = 120
MAX_BODY = 1500

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{[a-z_ ]+\}|\[(?:first ?name|name|company|your name)\]", re.I)
_LITERAL_NULL = re.compile(r"\b(?:None|null|undefined|NaN)\b")
_URL = re.compile(r"https?://[^\s)>\]]+", re.I)

INSTRUCTIONS = ("# Edit the Subject line and the body below, then SAVE (as UTF-8) and close the editor.\n"
                "# Lines starting with '#' above the Subject line are ignored.\n")


class EditError(ValueError):
    """The edit cannot be applied (message is safe to show to the user)."""


@dataclass
class Check:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    new_links: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# File format
# --------------------------------------------------------------------------
def format_draft_file(subject: str, body: str) -> str:
    return f"{INSTRUCTIONS}Subject: {subject}\n\n{body}\n"


def parse_draft_file(text: str) -> tuple[str, str]:
    """Parse the file format above. Tolerates a BOM, CRLF line endings (Notepad) and a missing blank separator."""
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    i = 0
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
        i += 1
    if i >= len(lines) or not lines[i].lower().startswith("subject:"):
        raise EditError("the first line (after any # comments) must start with 'Subject:'")
    subject = lines[i].split(":", 1)[1].strip()
    rest = lines[i + 1:]
    if rest and not rest[0].strip():
        rest = rest[1:]
    return subject, "\n".join(rest).strip()


def read_draft_file(path: str | Path) -> str:
    try:
        return Path(path).read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise EditError("that file is not UTF-8. In Notepad choose File > Save As > Encoding: UTF-8, then retry")
    except OSError as e:
        raise EditError(f"cannot read the file ({type(e).__name__})")


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------
def check_edit(subject: str, body: str, profile: Profile = PROFILE) -> Check:
    c = Check()
    if not subject.strip():
        c.errors.append("the subject is empty")
    if "\n" in subject or "\r" in subject:
        c.errors.append("the subject must be a single line")
    if len(subject) > MAX_SUBJECT:
        c.errors.append(f"the subject is {len(subject)} characters (max {MAX_SUBJECT})")
    if not body.strip():
        c.errors.append("the body is empty")
    if len(body) > MAX_BODY:
        c.errors.append(f"the body is {len(body)} characters (max {MAX_BODY})")
    if _CTRL.search(subject) or _CTRL.search(body):
        c.errors.append("the text contains control characters")
    if _PLACEHOLDER.search(subject) or _PLACEHOLDER.search(body):
        c.errors.append("the text contains an unfilled placeholder such as {{name}} or [Name]")
    if _LITERAL_NULL.search(subject) or _LITERAL_NULL.search(body):
        c.warnings.append("the text contains a literal None/null/undefined/NaN. Intended?")
    allowed = (profile.booking_link, profile.resources_link)
    for url in _URL.findall(f"{subject}\n{body}"):
        url = url.rstrip(".,;:!?")
        if not any(url.startswith(a) for a in allowed):
            c.new_links.append(url)
    if c.new_links:
        c.warnings.append(f"{len(c.new_links)} link(s) outside your approved booking/resources URLs")
    return c


def normalize_edit(subject: str, body: str) -> tuple[str, str]:
    """Subject: one line, collapsed whitespace. Body: LF newlines, no leading/trailing blank space."""
    return " ".join(subject.split()), body.replace("\r\n", "\n").replace("\r", "\n").strip()


def apply_edit(store: Store, draft_id: int, subject: str, body: str, reviewer: str | None,
               profile: Profile = PROFILE, allow_new_links: bool = False) -> dict:
    """Validate, then apply through the single audited write path. Raises EditError / KeyError / ValueError."""
    subject, body = normalize_edit(subject, body)
    check = check_edit(subject, body, profile)
    if check.errors:
        raise EditError("; ".join(check.errors))
    if check.new_links and not allow_new_links:
        raise EditError("the edit adds links that are not in your approved list "
                        f"({', '.join(u[:50] for u in check.new_links[:3])}). "
                        "If that is intended, repeat with --allow-new-links")
    result = store.edit_draft(draft_id, subject, body, reviewer)
    result["warnings"] = check.warnings
    return result


# --------------------------------------------------------------------------
# Diff + editor
# --------------------------------------------------------------------------
def diff_lines(old_subject: str, old_body: str, new_subject: str, new_body: str,
               old_label: str = "current", new_label: str = "edited") -> list[str]:
    old = [f"Subject: {old_subject}", "", *old_body.split("\n")]
    new = [f"Subject: {new_subject}", "", *new_body.split("\n")]
    return list(difflib.unified_diff(old, new, old_label, new_label, lineterm="", n=2))


def editor_command() -> list[str]:
    env = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if env:
        return shlex.split(env, posix=(os.name != "nt"))
    return ["notepad"] if os.name == "nt" else ["nano"]


def launch_editor(path: str) -> None:
    """Open the file in the user's editor. We deliberately do NOT trust the editor to block until closed
    (the new Windows 11 Notepad can return immediately), so the CLI asks the user to confirm afterwards."""
    try:
        subprocess.run(editor_command() + [path], check=False)
    except (OSError, ValueError) as e:
        raise EditError(f"could not start an editor ({type(e).__name__}). "
                        "Use `edit <id> --export file.txt`, edit it anywhere, then `edit <id> --file file.txt`")
