"""Intake connectors (v5): the ONLY doors through which outside data enters the system.

Design contract, enforced by tests/test_connectors.py (source scan + runtime checks):

  * A connector can CREATE a lead and a pending_approval draft. Nothing else.
  * No connector imports or calls approve / edit / send / export, so no intake route can approve or send anything.
  * Mailbox connectors are READ-ONLY: no delete, move, copy, flag, label or append capability exists in the code.
  * Every audit row written on behalf of a connector is stamped with the connector's fixed `actor` and `source_channel`.

Add a new intake source by writing a connector that produces plain-text dicts for `pipeline.ingest(...)`; do not give it
a Store method that changes drafts.
"""
from .base import IntakeRejected, SOURCE_EMAIL, SOURCE_FORM
from .form import FormSubmission, sanitize_form

__all__ = ["IntakeRejected", "SOURCE_EMAIL", "SOURCE_FORM", "FormSubmission", "sanitize_form"]
