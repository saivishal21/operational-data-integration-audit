"""Retry-safe downstream synchronization.

Guarantees:
  * **No duplicates** -- before creating, search downstream by the
    idempotency label; an existing issue is linked, not recreated. Safe to
    re-run after a crash at any point.
  * **Retry with exponential backoff** -- transient failures (429/5xx/
    network) retry up to ``RETRY_MAX_ATTEMPTS`` with doubling delays.
  * **Failure isolation** -- one finding failing (even permanently) never
    blocks the others; its retry state and error are persisted and audited.
  * **Full audit** -- every attempt, retry, skip, and outcome is recorded.
"""

from __future__ import annotations

import time
from typing import Callable

from . import config
from .jira_client import JiraError
from .store import Store, row_to_finding


def backoff_delay(attempt: int) -> float:
    """Delay before retry ``attempt`` (1-based): base * factor^(attempt-1)."""
    delay = config.RETRY_BASE_DELAY_SECONDS * (
        config.RETRY_BACKOFF_FACTOR ** (attempt - 1)
    )
    return min(delay, config.RETRY_MAX_DELAY_SECONDS)


def sync_findings(
    store: Store,
    client,
    run_id: str,
    *,
    sleep: Callable[[float], None] = time.sleep,
    max_attempts: int = config.RETRY_MAX_ATTEMPTS,
) -> dict:
    """Sync every pending/failed finding downstream. Returns outcome counts."""
    results = {"created": 0, "linked_existing": 0, "failed": 0, "retries": 0}

    for row in store.pending_sync():
        finding = row_to_finding(row)
        key = finding.idempotency_key
        try:
            outcome = _sync_one(store, client, run_id, finding, sleep, max_attempts)
        except Exception as exc:  # isolation: never let one record kill the run
            store.record_sync_failure(key, f"unexpected: {exc}", max_attempts)
            store.audit(
                run_id, "sync", "failure",
                idempotency_key=key, source=finding.source,
                detail=f"unexpected error: {exc}",
            )
            outcome = ("failed", 0)
        status, retries = outcome
        results[status] += 1
        results["retries"] += retries

    return results


def _sync_one(store, client, run_id, finding, sleep, max_attempts) -> tuple[str, int]:
    key = finding.idempotency_key
    retries = 0

    for attempt in range(1, max_attempts + 1):
        try:
            # Dedupe check first -- this is what makes re-runs safe even if
            # a previous run created the issue but died before recording it.
            existing = client.find_issue_by_label(finding.downstream_label)
            if existing:
                store.mark_synced(key, existing)
                store.audit(
                    run_id, "sync", "duplicate",
                    idempotency_key=key, source=finding.source, attempt=attempt,
                    detail="downstream issue already exists; linked, not recreated",
                    downstream_id=existing,
                )
                return "linked_existing", retries

            downstream_id = client.create_issue(finding)
            store.mark_synced(key, downstream_id)
            store.audit(
                run_id, "sync", "success",
                idempotency_key=key, source=finding.source, attempt=attempt,
                detail="downstream issue created",
                downstream_id=downstream_id,
            )
            return "created", retries

        except JiraError as exc:
            if exc.transient and attempt < max_attempts:
                delay = backoff_delay(attempt)
                retries += 1
                store.audit(
                    run_id, "sync", "retry_scheduled",
                    idempotency_key=key, source=finding.source, attempt=attempt,
                    detail=f"transient failure: {exc}; retrying in {delay:.2f}s",
                )
                sleep(delay)
                continue
            # Permanent failure, or retries exhausted: persist state so a
            # later run can pick it up, and move on to the next finding.
            store.record_sync_failure(key, str(exc), attempt)
            store.audit(
                run_id, "sync", "failure",
                idempotency_key=key, source=finding.source, attempt=attempt,
                detail=str(exc),
            )
            return "failed", retries

    return "failed", retries  # unreachable; loop always returns
