"""Downstream ticketing synchronization: Jira Cloud client + offline mock.

Both clients expose the same two operations the sync engine needs:

``find_issue_by_label(label)``
    Dedupe check. Every issue we create is stamped with a label derived
    from the finding's idempotency key, so before creating anything we
    search JQL ``labels = "<label>"``. If a previous (possibly crashed)
    run already created the issue, we link to it instead of duplicating.

``create_issue(finding)``
    Creates the issue and returns its key (e.g. ``OPS-101``).

The real client builds genuine Jira Cloud REST v3 requests with stdlib
``urllib``. The mock simulates the same contract in memory, including
transient failures, so the whole workflow runs and is tested offline.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from . import config
from .models import Finding


class JiraError(Exception):
    """Downstream failure. ``transient`` failures are safe to retry."""

    def __init__(self, message: str, transient: bool = False):
        super().__init__(message)
        self.transient = transient


def _adf_description(finding: Finding) -> dict:
    """Build an Atlassian Document Format description body."""
    lines = [
        f"Source: {finding.source} | Environment: {finding.environment} | "
        f"Category: {finding.category}",
        f"Severity: {finding.severity} | Priority: {finding.priority} "
        f"(score {finding.priority_score}) | Occurrences: {finding.occurrence_count}",
        f"First seen: {finding.first_seen.isoformat()} | "
        f"Last seen: {finding.last_seen.isoformat()}",
        "",
        finding.description or "(no description)",
        "",
        f"Idempotency key: {finding.idempotency_key}",
        "Attributes: " + json.dumps(finding.attributes, sort_keys=True, default=str),
    ]
    return {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "paragraph",
                "content": [{"type": "text", "text": line}],
            }
            for line in lines
        ],
    }


def build_create_payload(finding: Finding, project_key: str) -> dict:
    return {
        "fields": {
            "project": {"key": project_key},
            "summary": f"[{finding.priority}] {finding.title}"[:255],
            "description": _adf_description(finding),
            "issuetype": {"name": "Task"},
            "priority": {"name": config.JIRA_PRIORITY_MAP[finding.priority]},
            "labels": [
                finding.downstream_label,
                f"source-{finding.source}",
                f"env-{finding.environment}",
                f"category-{finding.category}",
            ],
        }
    }


class JiraClient:
    """Real Jira Cloud REST API v3 client (stdlib urllib only).

    Configure via environment:
        JIRA_BASE_URL   e.g. https://your-domain.atlassian.net
        JIRA_EMAIL      Atlassian account email
        JIRA_API_TOKEN  API token from id.atlassian.com
        JIRA_PROJECT_KEY e.g. OPS
    """

    def __init__(
        self,
        base_url: str,
        email: str,
        api_token: str,
        project_key: str,
        timeout: float = 30.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.project_key = project_key
        self.timeout = timeout
        credentials = base64.b64encode(f"{email}:{api_token}".encode()).decode()
        self._headers = {
            "Authorization": f"Basic {credentials}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    @classmethod
    def from_env(cls) -> "JiraClient":
        missing = [
            name
            for name in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY")
            if not os.environ.get(name)
        ]
        if missing:
            raise JiraError(
                "Missing Jira configuration: " + ", ".join(missing)
            )
        return cls(
            base_url=os.environ["JIRA_BASE_URL"],
            email=os.environ["JIRA_EMAIL"],
            api_token=os.environ["JIRA_API_TOKEN"],
            project_key=os.environ["JIRA_PROJECT_KEY"],
        )

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            url, data=data, headers=self._headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:500]
            # 429 / 5xx are worth retrying; 4xx validation errors are not.
            transient = exc.code == 429 or exc.code >= 500
            raise JiraError(
                f"Jira {method} {path} failed: HTTP {exc.code} {detail}",
                transient=transient,
            ) from exc
        except urllib.error.URLError as exc:
            raise JiraError(f"Jira unreachable: {exc.reason}", transient=True) from exc

    def find_issue_by_label(self, label: str) -> str | None:
        jql = f'project = {self.project_key} AND labels = "{label}"'
        query = urllib.parse.urlencode({"jql": jql, "fields": "key", "maxResults": 1})
        result = self._request("GET", f"/rest/api/3/search?{query}")
        issues = result.get("issues") or []
        return issues[0]["key"] if issues else None

    def create_issue(self, finding: Finding) -> str:
        payload = build_create_payload(finding, self.project_key)
        result = self._request("POST", "/rest/api/3/issue", payload)
        key = result.get("key")
        if not key:
            raise JiraError(f"Jira create returned no issue key: {result!r}")
        return key


class MockJiraClient:
    """In-memory Jira stand-in with simulated transient failures.

    ``fail_first_attempts`` maps a downstream label (or ``"*"``) to how many
    initial create attempts should fail transiently before succeeding --
    enough to prove retry behavior deterministically in demo and tests.
    ``permanent_failures`` holds labels that always fail (non-transiently).
    """

    def __init__(
        self,
        project_key: str = "OPS",
        fail_first_attempts: dict[str, int] | None = None,
        permanent_failures: set[str] | None = None,
    ):
        self.project_key = project_key
        self.issues: dict[str, dict] = {}  # issue key -> payload
        self._by_label: dict[str, str] = {}
        self._counter = 100
        self._fail_first = dict(fail_first_attempts or {})
        self._permanent = set(permanent_failures or set())
        self.create_attempts: dict[str, int] = {}

    def find_issue_by_label(self, label: str) -> str | None:
        return self._by_label.get(label)

    def create_issue(self, finding: Finding) -> str:
        label = finding.downstream_label
        self.create_attempts[label] = self.create_attempts.get(label, 0) + 1

        if label in self._permanent:
            raise JiraError(
                f"Mock Jira: validation failed for {label}", transient=False
            )
        # "*" means: fail the first N attempts of *every* issue.
        if label in self._fail_first:
            should_fail = self._fail_first[label] > 0
            if should_fail:
                self._fail_first[label] -= 1
        elif "*" in self._fail_first:
            should_fail = self.create_attempts[label] <= self._fail_first["*"]
        else:
            should_fail = False
        if should_fail:
            raise JiraError(
                "Mock Jira: HTTP 503 Service Unavailable (simulated)",
                transient=True,
            )

        self._counter += 1
        key = f"{self.project_key}-{self._counter}"
        self.issues[key] = build_create_payload(finding, self.project_key)
        self._by_label[label] = key
        return key
