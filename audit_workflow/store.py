"""SQLite persistence: findings + full audit trail.

Two tables:

``findings``
    One row per distinct operational issue, keyed by idempotency key.
    Re-ingesting the same issue updates occurrence count / last_seen
    instead of inserting a duplicate. Carries the downstream (Jira) link
    and the sync retry state.

``audit_events``
    Append-only record of *every* ingestion attempt, validation outcome,
    persistence decision, sync attempt, failure, retry, and downstream
    record id. This is the governance trail: any finding can be traced
    from raw source record to Jira issue (or to the exact failure).
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    idempotency_key TEXT PRIMARY KEY,
    source          TEXT NOT NULL,
    environment     TEXT NOT NULL,
    category        TEXT NOT NULL,
    severity        TEXT NOT NULL,
    priority        TEXT NOT NULL,
    priority_score  REAL NOT NULL,
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    attributes      TEXT NOT NULL DEFAULT '{}',
    downstream_id   TEXT,
    sync_status     TEXT NOT NULL DEFAULT 'pending',
    retry_count     INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          TEXT NOT NULL,
    idempotency_key TEXT,
    source          TEXT,
    stage           TEXT NOT NULL,   -- ingest | validate | persist | sync
    attempt         INTEGER NOT NULL DEFAULT 1,
    outcome         TEXT NOT NULL,   -- success | failure | duplicate | retry_scheduled | skipped
    detail          TEXT,
    downstream_id   TEXT,
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_key ON audit_events (idempotency_key);
CREATE INDEX IF NOT EXISTS idx_audit_run ON audit_events (run_id);
CREATE INDEX IF NOT EXISTS idx_findings_sync ON findings (sync_status);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


class Store:
    def __init__(self, db_path: str | Path = ":memory:"):
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ---------------------------------------------------------------- audit
    def audit(
        self,
        run_id: str,
        stage: str,
        outcome: str,
        *,
        idempotency_key: str | None = None,
        source: str | None = None,
        attempt: int = 1,
        detail: str | None = None,
        downstream_id: str | None = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO audit_events (run_id, idempotency_key, source, stage,"
            " attempt, outcome, detail, downstream_id, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id,
                idempotency_key,
                source,
                stage,
                attempt,
                outcome,
                detail,
                downstream_id,
                _now(),
            ),
        )
        self.conn.commit()

    # ------------------------------------------------------------- findings
    def upsert_finding(self, finding: Finding) -> str:
        """Insert or merge a finding. Returns 'inserted' or 'duplicate'."""
        key = finding.idempotency_key
        existing = self.conn.execute(
            "SELECT occurrence_count, first_seen FROM findings"
            " WHERE idempotency_key = ?",
            (key,),
        ).fetchone()
        now = _now()
        if existing is None:
            self.conn.execute(
                "INSERT INTO findings (idempotency_key, source, environment,"
                " category, severity, priority, priority_score, title,"
                " description, occurrence_count, first_seen, last_seen,"
                " attributes, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    key,
                    finding.source,
                    finding.environment,
                    finding.category,
                    finding.severity,
                    finding.priority,
                    finding.priority_score,
                    finding.title,
                    finding.description,
                    finding.occurrence_count,
                    finding.first_seen.isoformat(),
                    finding.last_seen.isoformat(),
                    finding.attributes_json(),
                    now,
                    now,
                ),
            )
            self.conn.commit()
            return "inserted"

        # Same issue seen again: accumulate occurrences, widen the time
        # window, refresh scoring inputs. Never a second row.
        merged_count = existing["occurrence_count"] + finding.occurrence_count
        first_seen = min(existing["first_seen"], finding.first_seen.isoformat())
        self.conn.execute(
            "UPDATE findings SET occurrence_count = ?, first_seen = ?,"
            " last_seen = MAX(last_seen, ?), severity = ?, priority = ?,"
            " priority_score = ?, attributes = ?, updated_at = ?"
            " WHERE idempotency_key = ?",
            (
                merged_count,
                first_seen,
                finding.last_seen.isoformat(),
                finding.severity,
                finding.priority,
                finding.priority_score,
                finding.attributes_json(),
                now,
                key,
            ),
        )
        self.conn.commit()
        return "duplicate"

    def pending_sync(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM findings WHERE sync_status IN ('pending', 'failed')"
            " ORDER BY priority_score DESC"
        ).fetchall()

    def all_findings(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM findings ORDER BY priority_score DESC"
        ).fetchall()

    def mark_synced(self, key: str, downstream_id: str) -> None:
        self.conn.execute(
            "UPDATE findings SET downstream_id = ?, sync_status = 'synced',"
            " last_error = NULL, updated_at = ? WHERE idempotency_key = ?",
            (downstream_id, _now(), key),
        )
        self.conn.commit()

    def record_sync_failure(self, key: str, error: str, retry_count: int) -> None:
        self.conn.execute(
            "UPDATE findings SET sync_status = 'failed', retry_count = ?,"
            " last_error = ?, updated_at = ? WHERE idempotency_key = ?",
            (retry_count, error, _now(), key),
        )
        self.conn.commit()

    # -------------------------------------------------------------- summary
    def audit_summary(self) -> dict:
        def count(sql: str, params: tuple = ()) -> int:
            return self.conn.execute(sql, params).fetchone()[0]

        by_outcome = {
            row["outcome"]: row["n"]
            for row in self.conn.execute(
                "SELECT outcome, COUNT(*) AS n FROM audit_events GROUP BY outcome"
            )
        }
        by_stage = {
            row["stage"]: row["n"]
            for row in self.conn.execute(
                "SELECT stage, COUNT(*) AS n FROM audit_events GROUP BY stage"
            )
        }
        return {
            "findings_total": count("SELECT COUNT(*) FROM findings"),
            "findings_synced": count(
                "SELECT COUNT(*) FROM findings WHERE sync_status = 'synced'"
            ),
            "findings_failed": count(
                "SELECT COUNT(*) FROM findings WHERE sync_status = 'failed'"
            ),
            "findings_pending": count(
                "SELECT COUNT(*) FROM findings WHERE sync_status = 'pending'"
            ),
            "audit_events_total": count("SELECT COUNT(*) FROM audit_events"),
            "audit_by_stage": by_stage,
            "audit_by_outcome": by_outcome,
            "downstream_ids": [
                row["downstream_id"]
                for row in self.conn.execute(
                    "SELECT downstream_id FROM findings"
                    " WHERE downstream_id IS NOT NULL ORDER BY downstream_id"
                )
            ],
        }

    def audit_trail(self, idempotency_key: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM audit_events WHERE idempotency_key = ? ORDER BY id",
            (idempotency_key,),
        ).fetchall()
        return [dict(row) for row in rows]


def row_to_finding(row: sqlite3.Row) -> Finding:
    """Rebuild a Finding from a stored row (for downstream sync)."""
    finding = Finding(
        source=row["source"],
        environment=row["environment"],
        category=row["category"],
        severity=row["severity"],
        title=row["title"],
        description=row["description"],
        occurrence_count=row["occurrence_count"],
        first_seen=datetime.fromisoformat(row["first_seen"]),
        last_seen=datetime.fromisoformat(row["last_seen"]),
        attributes=json.loads(row["attributes"]),
    )
    finding.priority = row["priority"]
    finding.priority_score = row["priority_score"]
    return finding
