import unittest
from pathlib import Path

from audit_workflow import sources
from audit_workflow.pipeline import ingest_records
from audit_workflow.store import Store, new_run_id

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_data"

RECORD = {
    "ts": "2026-12-14T08:41:12Z",
    "env": "prod",
    "level": "ERROR",
    "category": "availability",
    "service": "payments-api",
    "msg": "Database connection pool exhausted",
    "count": 14,
}


class TestIdempotencyKey(unittest.TestCase):
    def test_same_issue_same_key_despite_volatile_fields(self):
        a = sources.normalize_json_log(RECORD)
        b = sources.normalize_json_log(
            {**RECORD, "ts": "2026-12-14T09:02:47Z", "count": 9,
             "detail": "different free text"}
        )
        self.assertEqual(a.idempotency_key, b.idempotency_key)
        self.assertEqual(a.downstream_label, b.downstream_label)

    def test_different_issue_different_key(self):
        a = sources.normalize_json_log(RECORD)
        b = sources.normalize_json_log({**RECORD, "msg": "Cache eviction storm"})
        self.assertNotEqual(a.idempotency_key, b.idempotency_key)


class TestIngestDedupe(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")

    def tearDown(self):
        self.store.close()

    def test_reingest_merges_instead_of_duplicating(self):
        first = ingest_records(
            self.store, [("json_log", RECORD)], new_run_id()
        )
        second = ingest_records(
            self.store,
            [("json_log", {**RECORD, "count": 9, "ts": "2026-12-14T09:02:47Z"})],
            new_run_id(),
        )
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(second["duplicates"], 1)

        rows = self.store.all_findings()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["occurrence_count"], 23)  # 14 + 9 merged

    def test_bad_record_isolated_and_audited(self):
        stats = ingest_records(
            self.store,
            [
                ("json_log", {"ts": "2026-12-14T08:41:12Z",
                              "level": "LOUD", "msg": "bad"}),
                ("json_log", RECORD),
            ],
            new_run_id(),
        )
        self.assertEqual(stats["rejected"], 1)
        self.assertEqual(stats["inserted"], 1)  # good record still landed

        summary = self.store.audit_summary()
        self.assertEqual(summary["audit_by_outcome"].get("failure"), 1)

    def test_full_sample_ingest_is_idempotent(self):
        run1 = ingest_records(
            self.store, sources.collect_all(SAMPLE_DIR), new_run_id()
        )
        total_after_first = self.store.audit_summary()["findings_total"]
        run2 = ingest_records(
            self.store, sources.collect_all(SAMPLE_DIR), new_run_id()
        )
        self.assertEqual(run2["inserted"], 0)
        self.assertEqual(
            self.store.audit_summary()["findings_total"], total_after_first
        )
        self.assertGreater(run1["inserted"], 0)
        self.assertEqual(run1["rejected"], 3)  # one malformed record per source


if __name__ == "__main__":
    unittest.main()
