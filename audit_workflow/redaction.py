"""Sensitive-data redaction.

Operational findings routinely embed emails, tokens, phone numbers, and IP
addresses in free-text messages and attributes. Everything is scrubbed here
*before* persistence or downstream synchronization, so secrets never land in
SQLite or in a Jira issue.

Redaction is deliberately conservative: it over-redacts rather than risk
leaking a credential into a ticket that a whole team can read.
"""

from __future__ import annotations

import re
from typing import Any

# Order matters: structured secrets first, then generic patterns.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # JWTs (three base64url segments)
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    # Authorization: Bearer <token>
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    # Well-known API key shapes
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("api_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("api_key", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    # key=value / key: value secrets
    (
        "secret",
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|"
            r"secret|client[_-]?secret)\b\s*[:=]\s*[^\s,;\"']+"
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    # IPv4 addresses
    (
        "ip_address",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    ),
    # Phone numbers: +1 (728) 880-9966, 728-880-9966, 728.880.9966, etc.
    (
        "phone",
        re.compile(
            r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
        ),
    ),
]

# Attribute keys whose values are always fully redacted, whatever they hold.
_SENSITIVE_KEYS = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|credential)"
)


def redact_text(text: str) -> str:
    """Return ``text`` with sensitive substrings replaced by markers."""
    if not text:
        return text
    result = text
    for label, pattern in _PATTERNS:
        result = pattern.sub(f"[REDACTED:{label}]", result)
    return result


def redact_value(value: Any, key: str = "") -> Any:
    """Recursively redact strings inside dicts/lists.

    Values under sensitive-looking keys are replaced wholesale.
    """
    if key and _SENSITIVE_KEYS.search(key):
        return "[REDACTED:secret]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_value(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    return value
