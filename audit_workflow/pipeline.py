"""Pipeline orchestration: collect -> normalize/validate -> persist -> sync.

Failure isolation is structural: each record is processed in its own
try/except, each source's records are independent, and every outcome --
including rejected records -- lands in the audit trail.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterable

from . import sources
from .store import Store, new_run_id
from .sync import sync_findings


def ingest_records(
    store: Store, records: Iterable[tuple[str, dict]], run_id: str
) -> dict:
    """Normalize, validate, redact, and persist records with full auditing."""
    stats = {"received": 0, "inserted": 0, "duplicates": 0, "rejected": 0}

    for source, raw in records:
        stats["received"] += 1
        store.audit(run_id, "ingest", "success", source=source,
                    detail="record received")
        try:
            finding = sources.normalize(source, raw)
        except sources.ValidationError as exc:
            stats["rejected"] += 1
            store.audit(run_id, "validate", "failure", source=source,
                        detail=str(exc))
            continue
        except Exception as exc:  # malformed record shapes, bad types, ...
            stats["rejected"] += 1
            store.audit(run_id, "validate", "failure", source=source,
                        detail=f"unexpected normalization error: {exc}")
            continue

        store.audit(run_id, "validate", "success",
                    idempotency_key=finding.idempotency_key, source=source,
                    detail=f"severity={finding.severity} priority={finding.priority}")
        outcome = store.upsert_finding(finding)
        if outcome == "inserted":
            stats["inserted"] += 1
            store.audit(run_id, "persist", "success",
                        idempotency_key=finding.idempotency_key, source=source,
                        detail="new finding persisted")
        else:
            stats["duplicates"] += 1
            store.audit(run_id, "persist", "duplicate",
                        idempotency_key=finding.idempotency_key, source=source,
                        detail="known finding; occurrence count merged")

    return stats


def run_pipeline(
    store: Store,
    client,
    sample_dir: str | Path,
    *,
    sleep: Callable[[float], None] | None = None,
) -> dict:
    """Full flow over the sample sources, then one downstream sync pass."""
    run_id = new_run_id()
    ingest_stats = ingest_records(store, sources.collect_all(sample_dir), run_id)
    sync_kwargs = {} if sleep is None else {"sleep": sleep}
    sync_stats = sync_findings(store, client, run_id, **sync_kwargs)
    return {"run_id": run_id, "ingest": ingest_stats, "sync": sync_stats}
