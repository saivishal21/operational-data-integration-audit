import unittest

from audit_workflow.redaction import redact_text, redact_value


class TestRedactText(unittest.TestCase):
    def test_email(self):
        self.assertEqual(
            redact_text("paged dba-oncall@example.com urgently"),
            "paged [REDACTED:email] urgently",
        )

    def test_phone_formats(self):
        for raw in ("+1 (728) 880-9966", "728-880-9966", "728.880.9966"):
            with self.subTest(raw=raw):
                self.assertIn("[REDACTED:phone]", redact_text(f"call {raw} now"))
                self.assertNotIn("880", redact_text(f"call {raw} now"))

    def test_ip_address(self):
        self.assertEqual(
            redact_text("upstream 10.4.18.22 timed out"),
            "upstream [REDACTED:ip_address] timed out",
        )

    def test_bearer_and_jwt(self):
        text = (
            "Authorization: Bearer "
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payloadpart.signaturepart"
        )
        result = redact_text(text)
        self.assertNotIn("eyJhbGci", result)
        self.assertIn("[REDACTED:", result)

    def test_api_keys(self):
        for secret in (
            "sk-live-9f8e7d6c5b4a3210fedcba98",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_1234567890abcdefghijklmnopqrstuv",
        ):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, redact_text(f"key {secret} leaked"))

    def test_key_value_secrets(self):
        result = redact_text("api_key=abc123 password: hunter2 done")
        self.assertNotIn("abc123", result)
        self.assertNotIn("hunter2", result)

    def test_clean_text_unchanged(self):
        text = "p95 latency above 800ms on search-api"
        self.assertEqual(redact_text(text), text)

    def test_empty(self):
        self.assertEqual(redact_text(""), "")


class TestRedactValue(unittest.TestCase):
    def test_sensitive_keys_fully_redacted(self):
        result = redact_value({"api_token": "anything-at-all", "host": "web-01"})
        self.assertEqual(result["api_token"], "[REDACTED:secret]")
        self.assertEqual(result["host"], "web-01")

    def test_nested_structures(self):
        result = redact_value(
            {"contacts": ["a@example.com"], "meta": {"ip": "192.168.1.10"}}
        )
        self.assertEqual(result["contacts"], ["[REDACTED:email]"])
        self.assertEqual(result["meta"]["ip"], "[REDACTED:ip_address]")

    def test_non_strings_pass_through(self):
        self.assertEqual(redact_value({"count": 42, "ok": True}),
                         {"count": 42, "ok": True})


if __name__ == "__main__":
    unittest.main()
