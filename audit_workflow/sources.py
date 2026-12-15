"""Collectors + normalization for heterogeneous operational sources.

Each collector yields raw records; each normalizer maps one source's shape
onto the canonical :class:`~audit_workflow.models.Finding` schema and raises
:class:`ValidationError` for records that fail data-quality checks. The
pipeline isolates those failures so one bad record never blocks the rest.

Sources demonstrated:
  * ``json_log``  -- structured application log export (JSON lines/array)
  * ``csv_export``-- monitoring/alerting CSV export
  * ``mock_api``  -- paginated REST-style payload (incident-management API)
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from . import rules
from .models import Finding
from .redaction import redact_text, redact_value


class ValidationError(ValueError):
    """A record failed data-quality validation and must not be persisted."""


def _parse_timestamp(raw: object) -> datetime:
    if isinstance(raw, (int, float)):
        return datetime.fromtimestamp(raw, tz=timezone.utc)
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"unparseable timestamp: {raw!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _require(record: dict, field_name: str, source: str) -> object:
    value = record.get(field_name)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValidationError(f"{source}: missing required field {field_name!r}")
    return value


def _finish(finding: Finding) -> Finding:
    """Shared validation + redaction + scoring for every source."""
    if not finding.title.strip():
        raise ValidationError(f"{finding.source}: empty title")
    if finding.severity not in rules.config.SEVERITIES:
        raise ValidationError(
            f"{finding.source}: unknown severity {finding.severity!r}"
        )
    if finding.occurrence_count < 1:
        raise ValidationError(
            f"{finding.source}: occurrence_count must be >= 1, "
            f"got {finding.occurrence_count}"
        )
    if finding.last_seen < finding.first_seen:
        finding.first_seen, finding.last_seen = finding.last_seen, finding.first_seen
    # Redact before anything is persisted or synchronized.
    finding.title = redact_text(finding.title)
    finding.description = redact_text(finding.description)
    finding.attributes = redact_value(finding.attributes)
    return rules.apply_rules(finding)


# --------------------------------------------------------------------------
# Source 1: JSON application log export
# --------------------------------------------------------------------------

def collect_json_log(path: str | Path) -> Iterator[dict]:
    text = Path(path).read_text(encoding="utf-8").strip()
    if text.startswith("["):
        yield from json.loads(text)
    else:  # JSON lines
        for line in text.splitlines():
            if line.strip():
                yield json.loads(line)


def normalize_json_log(record: dict) -> Finding:
    severity = rules.normalize_severity(_require(record, "level", "json_log"))
    if severity is None:
        raise ValidationError(f"json_log: unknown level {record.get('level')!r}")
    ts = _parse_timestamp(_require(record, "ts", "json_log"))
    return _finish(
        Finding(
            source="json_log",
            environment=rules.normalize_environment(record.get("env", "")),
            category=rules.normalize_category(record.get("category", "")),
            severity=severity,
            title=str(_require(record, "msg", "json_log")),
            description=str(record.get("detail", "")),
            occurrence_count=int(record.get("count", 1)),
            first_seen=ts,
            last_seen=ts,
            attributes={
                "service": record.get("service"),
                "host": record.get("host"),
                **(record.get("attrs") or {}),
            },
        )
    )


# --------------------------------------------------------------------------
# Source 2: CSV monitoring export
# --------------------------------------------------------------------------

def collect_csv_export(path: str | Path) -> Iterator[dict]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        yield from csv.DictReader(handle)


def collect_csv_text(text: str) -> Iterator[dict]:
    yield from csv.DictReader(io.StringIO(text))


def normalize_csv_export(record: dict) -> Finding:
    severity = rules.normalize_severity(
        _require(record, "severity_label", "csv_export")
    )
    if severity is None:
        raise ValidationError(
            f"csv_export: unknown severity_label {record.get('severity_label')!r}"
        )
    first = _parse_timestamp(_require(record, "first_seen", "csv_export"))
    last = _parse_timestamp(record.get("last_seen") or record["first_seen"])
    try:
        count = int(record.get("occurrences") or 1)
    except (TypeError, ValueError) as exc:
        raise ValidationError(
            f"csv_export: occurrences not an integer: {record.get('occurrences')!r}"
        ) from exc
    return _finish(
        Finding(
            source="csv_export",
            environment=rules.normalize_environment(record.get("environment", "")),
            category=rules.normalize_category(record.get("alert_type", "")),
            severity=severity,
            title=str(_require(record, "summary", "csv_export")),
            description=str(record.get("notes", "")),
            occurrence_count=count,
            first_seen=first,
            last_seen=last,
            attributes={
                "host": record.get("host"),
                "owner": record.get("owner_email"),
                "check": record.get("check_name"),
            },
        )
    )


# --------------------------------------------------------------------------
# Source 3: mock incident-management API payload
# --------------------------------------------------------------------------

def mock_api_payload() -> dict:
    """A realistic paginated REST response, as an incident API would return."""
    return {
        "incidents": [
            {
                "id": "INC-9041",
                "title": "Checkout API elevated 5xx rate",
                "urgency": "high",
                "status": "triggered",
                "service": {"name": "checkout-api", "environment": "production"},
                "category": "availability",
                "created_at": "2026-12-14T09:12:00Z",
                "updated_at": "2026-12-14T10:03:00Z",
                "occurrence_count": 37,
                "details": "Upstream timeouts from 10.4.18.22; on-call paged at "
                "oncall@example.com. Debug header Authorization: Bearer "
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payloadpart.signaturepart",
            },
            {
                "id": "INC-9042",
                "title": "Nightly ETL row-count drift above threshold",
                "urgency": "low",
                "status": "acknowledged",
                "service": {"name": "warehouse-etl", "environment": "production"},
                "category": "data_quality",
                "created_at": "2026-12-14T02:00:00Z",
                "updated_at": "2026-12-14T02:45:00Z",
                "occurrence_count": 3,
                "details": "orders_fact drift 2.1% vs source; api_key=sk-live-"
                "9f8e7d6c5b4a3210fedcba98 seen in job log.",
            },
            {
                "id": "INC-9043",
                "title": "Staging disk usage above 85%",
                "urgency": "low",
                "status": "triggered",
                "service": {"name": "staging-app", "environment": "staging"},
                "category": "capacity",
                "created_at": "2026-12-13T18:20:00Z",
                "updated_at": "2026-12-14T08:00:00Z",
                "occurrence_count": 12,
                "details": "Log rotation not keeping up on staging volume.",
            },
            {
                # Deliberately malformed: no title. Must be isolated, audited,
                # and must not block the other incidents.
                "id": "INC-9044",
                "urgency": "high",
                "service": {"name": "broken-exporter", "environment": "production"},
                "created_at": "2026-12-14T11:00:00Z",
            },
        ],
        "more": False,
        "limit": 25,
        "offset": 0,
    }


def collect_mock_api(payload: dict | None = None) -> Iterator[dict]:
    payload = payload if payload is not None else mock_api_payload()
    yield from payload.get("incidents", [])


def normalize_mock_api(record: dict) -> Finding:
    severity = rules.normalize_severity(_require(record, "urgency", "mock_api"))
    if severity is None:
        raise ValidationError(f"mock_api: unknown urgency {record.get('urgency')!r}")
    service = record.get("service") or {}
    first = _parse_timestamp(_require(record, "created_at", "mock_api"))
    last = _parse_timestamp(record.get("updated_at") or record["created_at"])
    return _finish(
        Finding(
            source="mock_api",
            environment=rules.normalize_environment(service.get("environment", "")),
            category=rules.normalize_category(record.get("category", "")),
            severity=severity,
            title=str(_require(record, "title", "mock_api")),
            description=str(record.get("details", "")),
            occurrence_count=int(record.get("occurrence_count", 1)),
            first_seen=first,
            last_seen=last,
            attributes={
                "external_id": record.get("id"),
                "service": service.get("name"),
                "status": record.get("status"),
            },
        )
    )


NORMALIZERS = {
    "json_log": normalize_json_log,
    "csv_export": normalize_csv_export,
    "mock_api": normalize_mock_api,
}


def normalize(source: str, record: dict) -> Finding:
    try:
        normalizer = NORMALIZERS[source]
    except KeyError as exc:
        raise ValidationError(f"unknown source {source!r}") from exc
    return normalizer(record)


def collect_all(sample_dir: str | Path) -> Iterable[tuple[str, dict]]:
    """Yield (source, raw_record) from every sample source in a directory."""
    sample_dir = Path(sample_dir)
    json_path = sample_dir / "app_logs.json"
    if json_path.exists():
        for record in collect_json_log(json_path):
            yield "json_log", record
    csv_path = sample_dir / "alerts_export.csv"
    if csv_path.exists():
        for record in collect_csv_export(csv_path):
            yield "csv_export", record
    for record in collect_mock_api():
        yield "mock_api", record
