"""Inbound Lead Qualification & Follow-Up Triage Agent."""
import logging

__version__ = "0.3.0"

# Library best practice: stay silent unless the application (e.g. `serve`) configures logging.
logging.getLogger("leadtriage").addHandler(logging.NullHandler())
