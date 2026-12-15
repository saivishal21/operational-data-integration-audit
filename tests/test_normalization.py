import unittest

from audit_workflow import sources
from audit_workflow.sources import ValidationError


class TestJsonLogNormalization(unittest.TestCase):
    def test_maps_to_canonical_schema(self):
        finding = sources.normalize_json_log(
            {
                "ts": "2026-12-14T08:41:12Z",
                "env": "prod",
                "level": "ERROR",
                "category": "availability",
                "service": "payments-api",
                "msg": "Database connection pool exhausted",
                "detail": "contact dba@example.com",
                "count": 14,
                "attrs": {"pool_size": 50},
            }
        )
        self.assertEqual(finding.source, "json_log")
        self.assertEqual(finding.environment, "production")
        self.assertEqual(finding.severity, "high")  # ERROR -> high
        self.assertEqual(finding.occurrence_count, 14)
        self.assertEqual(finding.attributes["service"], "payments-api")
        self.assertIn("[REDACTED:email]", finding.description)
        self.assertIn(finding.priority, ("P1", "P2", "P3", "P4"))

    def test_unknown_level_rejected(self):
        with self.assertRaises(ValidationError):
            sources.normalize_json_log(
                {"ts": "2026-12-14T08:41:12Z", "level": "LOUD", "msg": "x"}
            )

    def test_missing_title_rejected(self):
        with self.assertRaises(ValidationError):
            sources.normalize_json_log(
                {"ts": "2026-12-14T08:41:12Z", "level": "ERROR"}
            )

    def test_bad_timestamp_rejected(self):
        with self.assertRaises(ValidationError):
            sources.normalize_json_log(
                {"ts": "not-a-date", "level": "ERROR", "msg": "x"}
            )


class TestCsvNormalization(unittest.TestCase):
    def test_maps_to_canonical_schema(self):
        finding = sources.normalize_csv_export(
            {
                "first_seen": "2026-12-14T03:00:00Z",
                "last_seen": "2026-12-14T09:30:00Z",
                "environment": "production",
                "alert_type": "data_quality",
                "severity_label": "high",
                "summary": "Customer dimension duplicate keys detected",
                "occurrences": "5",
                "host": "warehouse-01",
                "owner_email": "data-team@example.com",
                "check_name": "dim_customer_uniqueness",
                "notes": "ask jane.doe@example.com",
            }
        )
        self.assertEqual(finding.category, "data_quality")
        self.assertEqual(finding.occurrence_count, 5)
        self.assertLess(finding.first_seen, finding.last_seen)
        # Owner email attribute and notes are redacted before persistence.
        self.assertEqual(finding.attributes["owner"], "[REDACTED:email]")
        self.assertIn("[REDACTED:email]", finding.description)

    def test_unknown_severity_rejected(self):
        with self.assertRaises(ValidationError):
            sources.normalize_csv_export(
                {
                    "first_seen": "2026-12-14T03:00:00Z",
                    "severity_label": "unknown-severity",
                    "summary": "x",
                }
            )

    def test_non_integer_occurrences_rejected(self):
        with self.assertRaises(ValidationError):
            sources.normalize_csv_export(
                {
                    "first_seen": "2026-12-14T03:00:00Z",
                    "severity_label": "high",
                    "summary": "x",
                    "occurrences": "many",
                }
            )


class TestMockApiNormalization(unittest.TestCase):
    def test_maps_to_canonical_schema(self):
        payload = sources.mock_api_payload()
        finding = sources.normalize_mock_api(payload["incidents"][0])
        self.assertEqual(finding.source, "mock_api")
        self.assertEqual(finding.severity, "high")  # urgency high
        self.assertEqual(finding.environment, "production")
        self.assertEqual(finding.attributes["external_id"], "INC-9041")
        # IP, email, and bearer token in details are all scrubbed.
        self.assertNotIn("10.4.18.22", finding.description)
        self.assertNotIn("oncall@example.com", finding.description)
        self.assertNotIn("eyJhbGci", finding.description)

    def test_malformed_incident_rejected(self):
        payload = sources.mock_api_payload()
        malformed = payload["incidents"][-1]  # no title
        with self.assertRaises(ValidationError):
            sources.normalize_mock_api(malformed)


class TestPriorityRules(unittest.TestCase):
    def test_critical_production_security_is_p1(self):
        finding = sources.normalize_json_log(
            {
                "ts": "2026-12-14T07:15:00Z",
                "env": "prod",
                "level": "CRITICAL",
                "category": "security",
                "msg": "Repeated failed admin logins",
                "count": 412,
            }
        )
        self.assertEqual(finding.priority, "P1")

    def test_low_staging_is_p4(self):
        finding = sources.normalize_mock_api(
            {
                "id": "INC-1",
                "title": "Staging disk usage above 85%",
                "urgency": "low",
                "service": {"name": "staging-app", "environment": "staging"},
                "category": "capacity",
                "created_at": "2026-12-13T18:20:00Z",
                "occurrence_count": 1,
            }
        )
        self.assertEqual(finding.priority, "P4")


if __name__ == "__main__":
    unittest.main()
