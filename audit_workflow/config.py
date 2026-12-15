"""Business rules and runtime configuration.

Severity/priority scoring lives here (not scattered through the code) so the
rules can be reviewed and tuned in one place:

    priority_score = severity_weight
                     * category_multiplier
                     * environment_multiplier
                     * occurrence_factor

The score is then bucketed into P1..P4 using ``PRIORITY_THRESHOLDS``.
"""

from __future__ import annotations

# Canonical severities, most to least severe.
SEVERITIES = ("critical", "high", "medium", "low", "info")

SEVERITY_WEIGHTS = {
    "critical": 100,
    "high": 60,
    "medium": 30,
    "low": 10,
    "info": 2,
}

# How much a category amplifies (or dampens) the base severity.
CATEGORY_MULTIPLIERS = {
    "security": 1.6,
    "availability": 1.5,
    "data_quality": 1.3,
    "performance": 1.1,
    "capacity": 1.0,
    "compliance": 1.4,
    "other": 0.8,
}

ENVIRONMENT_MULTIPLIERS = {
    "production": 1.5,
    "staging": 1.0,
    "development": 0.6,
    "unknown": 0.8,
}

# Repeated occurrences raise priority, but with diminishing returns:
# factor = 1 + min(occurrence_count, cap) / cap * max_boost
OCCURRENCE_CAP = 50
OCCURRENCE_MAX_BOOST = 0.5

# (minimum score, label), checked top-down.
PRIORITY_THRESHOLDS = (
    (180, "P1"),
    (90, "P2"),
    (35, "P3"),
    (0, "P4"),
)

# Retry policy for downstream synchronization.
RETRY_MAX_ATTEMPTS = 4
RETRY_BASE_DELAY_SECONDS = 0.5
RETRY_MAX_DELAY_SECONDS = 30.0
RETRY_BACKOFF_FACTOR = 2.0

# Jira priority names mapped from our P-labels (used by the real client).
JIRA_PRIORITY_MAP = {
    "P1": "Highest",
    "P2": "High",
    "P3": "Medium",
    "P4": "Low",
}
