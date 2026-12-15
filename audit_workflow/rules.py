"""Severity normalization and priority scoring (rules from config.py)."""

from __future__ import annotations

from . import config
from .models import Finding

# Heterogeneous sources name severities differently; map them all onto the
# canonical scale.
_SEVERITY_ALIASES = {
    "critical": "critical",
    "crit": "critical",
    "fatal": "critical",
    "sev1": "critical",
    "p1": "critical",
    "high": "high",
    "error": "high",
    "err": "high",
    "major": "high",
    "sev2": "high",
    "urgent": "high",
    "medium": "medium",
    "warn": "medium",
    "warning": "medium",
    "minor": "medium",
    "sev3": "medium",
    "low": "low",
    "notice": "low",
    "sev4": "low",
    "info": "info",
    "information": "info",
    "debug": "info",
}

_CATEGORY_ALIASES = {
    "security": "security",
    "auth": "security",
    "authentication": "security",
    "availability": "availability",
    "uptime": "availability",
    "outage": "availability",
    "data_quality": "data_quality",
    "data-quality": "data_quality",
    "data quality": "data_quality",
    "etl": "data_quality",
    "performance": "performance",
    "latency": "performance",
    "capacity": "capacity",
    "compliance": "compliance",
    "audit": "compliance",
}

_ENVIRONMENT_ALIASES = {
    "prod": "production",
    "production": "production",
    "prd": "production",
    "stage": "staging",
    "staging": "staging",
    "stg": "staging",
    "dev": "development",
    "development": "development",
    "test": "development",
}


def normalize_severity(raw: str) -> str | None:
    return _SEVERITY_ALIASES.get(str(raw).strip().lower())


def normalize_category(raw: str) -> str:
    return _CATEGORY_ALIASES.get(str(raw).strip().lower(), "other")


def normalize_environment(raw: str) -> str:
    return _ENVIRONMENT_ALIASES.get(str(raw).strip().lower(), "unknown")


def priority_score(finding: Finding) -> float:
    severity_weight = config.SEVERITY_WEIGHTS[finding.severity]
    category_mult = config.CATEGORY_MULTIPLIERS.get(finding.category, 0.8)
    env_mult = config.ENVIRONMENT_MULTIPLIERS.get(finding.environment, 0.8)
    capped = min(finding.occurrence_count, config.OCCURRENCE_CAP)
    occurrence_factor = 1 + (capped / config.OCCURRENCE_CAP) * config.OCCURRENCE_MAX_BOOST
    return round(severity_weight * category_mult * env_mult * occurrence_factor, 2)


def priority_label(score: float) -> str:
    for threshold, label in config.PRIORITY_THRESHOLDS:
        if score >= threshold:
            return label
    return "P4"


def apply_rules(finding: Finding) -> Finding:
    finding.priority_score = priority_score(finding)
    finding.priority = priority_label(finding.priority_score)
    return finding
