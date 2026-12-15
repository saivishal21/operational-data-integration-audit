"""Command-line interface.

    python -m audit_workflow demo            # offline end-to-end demo
    python -m audit_workflow run --db ops.db # ingest + sync (mock Jira)
    python -m audit_workflow run --db ops.db --jira real
    python -m audit_workflow summary --db ops.db
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .jira_client import JiraClient, MockJiraClient
from .pipeline import ingest_records
from . import sources
from .store import Store, new_run_id
from .sync import sync_findings

DEFAULT_SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_data"


def _print_findings(store: Store) -> None:
    print("\nFindings (by priority score):")
    print(f"  {'PRI':<4} {'SCORE':>6}  {'SEVERITY':<9} {'SOURCE':<11} "
          f"{'COUNT':>5}  {'JIRA':<9} TITLE")
    for row in store.all_findings():
        print(
            f"  {row['priority']:<4} {row['priority_score']:>6}  "
            f"{row['severity']:<9} {row['source']:<11} "
            f"{row['occurrence_count']:>5}  "
            f"{(row['downstream_id'] or '-'):<9} {row['title']}"
        )


def _print_summary(store: Store) -> None:
    summary = store.audit_summary()
    print("\nAudit summary:")
    print(f"  findings: {summary['findings_total']} total, "
          f"{summary['findings_synced']} synced, "
          f"{summary['findings_failed']} failed, "
          f"{summary['findings_pending']} pending")
    print(f"  downstream issues: {', '.join(summary['downstream_ids']) or 'none'}")
    print(f"  audit events: {summary['audit_events_total']} "
          f"by stage {summary['audit_by_stage']}")
    print(f"                by outcome {summary['audit_by_outcome']}")


def cmd_demo(_args: argparse.Namespace) -> int:
    print("=== Operational Data Integration & Audit Workflow: demo ===")
    print("Sources: JSON log export + CSV alert export + mock incident API")
    print("Downstream: mock Jira (first create attempt per issue fails "
          "transiently, to prove retry behavior)\n")

    store = Store(":memory:")
    # Every issue's first create attempt returns a simulated HTTP 503.
    client = MockJiraClient(fail_first_attempts={"*": 1})

    run_id = new_run_id()
    ingest = ingest_records(store, sources.collect_all(DEFAULT_SAMPLE_DIR), run_id)
    print(f"Ingest: {ingest['received']} received, {ingest['inserted']} new, "
          f"{ingest['duplicates']} duplicate(s) merged, "
          f"{ingest['rejected']} rejected by validation (audited, isolated)")

    # Short real sleeps keep the demo honest about backoff without dragging.
    sync1 = sync_findings(store, client, run_id, sleep=lambda s: time.sleep(min(s, 0.05)))
    print(f"Sync pass 1: {sync1['created']} created, "
          f"{sync1['linked_existing']} linked existing, "
          f"{sync1['failed']} failed, {sync1['retries']} retries after "
          f"transient failures")

    # Re-run ingestion + sync, as a scheduler or a crash-recovery would.
    # Idempotency keys + downstream label search must prevent duplicates.
    run2 = new_run_id()
    ingest2 = ingest_records(store, sources.collect_all(DEFAULT_SAMPLE_DIR), run2)
    sync2 = sync_findings(store, client, run2, sleep=lambda s: None)
    print(f"Re-run: {ingest2['inserted']} new findings, "
          f"{ingest2['duplicates']} duplicates merged; sync created "
          f"{sync2['created']} new downstream issues "
          f"(idempotent -- no duplicates)")

    _print_findings(store)
    _print_summary(store)

    # Show redaction actually happened before persistence.
    print("\nRedaction check (stored text, secrets already scrubbed):")
    for row in store.all_findings():
        if "[REDACTED:" in row["description"]:
            print(f"  {row['downstream_id']}: {row['description'][:110]}...")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    store = Store(args.db)
    client = JiraClient.from_env() if args.jira == "real" else MockJiraClient()
    run_id = new_run_id()
    ingest = ingest_records(
        store, sources.collect_all(args.sample_dir), run_id
    )
    sync = sync_findings(store, client, run_id)
    print(json.dumps({"run_id": run_id, "ingest": ingest, "sync": sync}, indent=2))
    _print_summary(store)
    store.close()
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    store = Store(args.db)
    _print_findings(store)
    _print_summary(store)
    store.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="audit_workflow",
        description="Operational data integration & audit workflow",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="offline end-to-end demo with mock Jira")

    run = sub.add_parser("run", help="ingest sample sources and sync downstream")
    run.add_argument("--db", default="operational_audit.db")
    run.add_argument("--sample-dir", default=str(DEFAULT_SAMPLE_DIR))
    run.add_argument("--jira", choices=["mock", "real"], default="mock",
                     help="mock (default, offline) or real Jira via env vars")

    summary = sub.add_parser("summary", help="print findings + audit summary")
    summary.add_argument("--db", default="operational_audit.db")

    args = parser.parse_args(argv)
    handler = {"demo": cmd_demo, "run": cmd_run, "summary": cmd_summary}[args.command]
    return handler(args)
