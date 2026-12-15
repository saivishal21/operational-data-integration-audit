import unittest
from pathlib import Path

from audit_workflow import sources
from audit_workflow.jira_client import MockJiraClient, build_create_payload
from audit_workflow.pipeline import ingest_records, run_pipeline
from audit_workflow.store import Store, new_run_id
from audit_workflow.sync import backoff_delay, sync_findings

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_data"
NO_SLEEP = lambda _seconds: None


class TestBackoff(unittest.TestCase):
    def test_exponential_growth_and_cap(self):
        self.assertEqual(backoff_delay(1), 0.5)
        self.assertEqual(backoff_delay(2), 1.0)
        self.assertEqual(backoff_delay(3), 2.0)
        self.assertEqual(backoff_delay(4), 4.0)
        self.assertEqual(backoff_delay(20), 30.0)  # capped


class TestSyncRetry(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        ingest_records(self.store, sources.collect_all(SAMPLE_DIR), new_run_id())
        self.finding_count = self.store.audit_summary()["findings_total"]

    def tearDown(self):
        self.store.close()

    def test_transient_failures_retry_then_succeed(self):
        client = MockJiraClient(fail_first_attempts={"*": 2})
        delays = []
        result = sync_findings(
            self.store, client, new_run_id(), sleep=delays.append
        )
        self.assertEqual(result["created"], self.finding_count)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["retries"], self.finding_count * 2)
        # Backoff schedule per finding: 0.5s then 1.0s.
        self.assertEqual(sorted(set(delays)), [0.5, 1.0])
        self.assertEqual(
            self.store.audit_summary()["findings_synced"], self.finding_count
        )

    def test_second_sync_creates_no_duplicates(self):
        client = MockJiraClient()
        first = sync_findings(self.store, client, new_run_id(), sleep=NO_SLEEP)
        issues_after_first = len(client.issues)

        # Simulate a re-run: findings are already synced, so nothing pending.
        second = sync_findings(self.store, client, new_run_id(), sleep=NO_SLEEP)
        self.assertEqual(first["created"], self.finding_count)
        self.assertEqual(second["created"], 0)
        self.assertEqual(len(client.issues), issues_after_first)

    def test_crash_recovery_links_existing_issue(self):
        """Issue created downstream but local state lost -> link, don't dupe."""
        client = MockJiraClient()
        sync_findings(self.store, client, new_run_id(), sleep=NO_SLEEP)
        issues_before = len(client.issues)

        # Simulate the crash: forget local sync state, keep downstream.
        self.store.conn.execute(
            "UPDATE findings SET sync_status = 'pending', downstream_id = NULL"
        )
        self.store.conn.commit()

        result = sync_findings(self.store, client, new_run_id(), sleep=NO_SLEEP)
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["linked_existing"], self.finding_count)
        self.assertEqual(len(client.issues), issues_before)

    def test_permanent_failure_isolated_from_others(self):
        rows = self.store.all_findings()
        bad_label = "odia-" + rows[0]["idempotency_key"][:24]
        client = MockJiraClient(permanent_failures={bad_label})

        result = sync_findings(self.store, client, new_run_id(), sleep=NO_SLEEP)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["created"], self.finding_count - 1)

        summary = self.store.audit_summary()
        self.assertEqual(summary["findings_failed"], 1)
        # The failure is in the audit trail with its error.
        trail = self.store.audit_trail(rows[0]["idempotency_key"])
        failures = [e for e in trail
                    if e["stage"] == "sync" and e["outcome"] == "failure"]
        self.assertEqual(len(failures), 1)
        self.assertIn("validation failed", failures[0]["detail"])

    def test_retries_exhausted_marks_failed_with_state(self):
        client = MockJiraClient(fail_first_attempts={"*": 99})
        result = sync_findings(
            self.store, client, new_run_id(), sleep=NO_SLEEP, max_attempts=3
        )
        self.assertEqual(result["failed"], self.finding_count)
        row = self.store.all_findings()[0]
        self.assertEqual(row["sync_status"], "failed")
        self.assertEqual(row["retry_count"], 3)
        self.assertIn("503", row["last_error"])


class TestPipelineEndToEnd(unittest.TestCase):
    def test_run_twice_no_duplicate_downstream_records(self):
        store = Store(":memory:")
        client = MockJiraClient(fail_first_attempts={"*": 1})
        first = run_pipeline(store, client, SAMPLE_DIR, sleep=NO_SLEEP)
        second = run_pipeline(store, client, SAMPLE_DIR, sleep=NO_SLEEP)

        self.assertGreater(first["sync"]["created"], 0)
        self.assertEqual(second["ingest"]["inserted"], 0)
        self.assertEqual(second["sync"]["created"], 0)
        self.assertEqual(len(client.issues), first["sync"]["created"])
        store.close()


class TestJiraPayload(unittest.TestCase):
    def test_payload_shape_and_label(self):
        finding = sources.normalize_json_log(
            {
                "ts": "2026-12-14T08:41:12Z", "env": "prod", "level": "ERROR",
                "category": "availability", "msg": "Pool exhausted", "count": 3,
            }
        )
        payload = build_create_payload(finding, "OPS")
        fields = payload["fields"]
        self.assertEqual(fields["project"], {"key": "OPS"})
        self.assertIn(finding.downstream_label, fields["labels"])
        self.assertEqual(fields["description"]["type"], "doc")  # ADF
        self.assertIn(finding.priority, fields["summary"])


if __name__ == "__main__":
    unittest.main()
