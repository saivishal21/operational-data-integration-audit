"""Canonical finding model shared by every source."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


@dataclass
class Finding:
    """One normalized operational finding, regardless of origin source."""

    source: str
    environment: str
    category: str
    severity: str
    title: str
    description: str = ""
    occurrence_count: int = 1
    first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    attributes: dict = field(default_factory=dict)
    # Filled in by the rules engine during validation.
    priority_score: float = 0.0
    priority: str = "P4"

    @property
    def idempotency_key(self) -> str:
        """Stable identity for dedupe, locally and downstream.

        Derived only from fields that identify *the same underlying issue*,
        never from volatile data (counts, timestamps, free-text details), so
        re-ingesting the same finding always maps to the same key.
        """
        identity = "|".join(
            [
                self.source,
                self.environment,
                self.category,
                _slug(self.title),
            ]
        )
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()

    @property
    def downstream_label(self) -> str:
        """Label stamped on the Jira issue so sync can find it again."""
        return f"odia-{self.idempotency_key[:24]}"

    def attributes_json(self) -> str:
        return json.dumps(self.attributes, sort_keys=True, default=str)
