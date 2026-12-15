"""Operational Data Integration & Audit Workflow.

Collects operational findings from heterogeneous sources, normalizes and
validates them, redacts sensitive data, persists them to SQLite with a full
audit trail, and synchronizes them to a downstream ticketing system (Jira)
with retry-safe, duplicate-proof processing.
"""

__version__ = "1.0.0"
