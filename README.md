# Operational Data Integration & Audit Workflow

A multi-source operational data workflow that **collects, normalizes,
validates, persists, and synchronizes** operational findings (log events,
alerts, incidents) to a downstream ticketing system (Jira), with audit
structures tracking every integration attempt, failure, and downstream
record. Data-quality validation, failure isolation, retry-safe processing,
and sensitive-data redaction keep the pipeline reliable and governable.

Pure Python 3.10+ standard library — no dependencies.

## Quick start

```bash
# Offline end-to-end demo (mock Jira with simulated transient failures)
python -m audit_workflow demo

# Ingest the sample sources into SQLite and sync (mock Jira by default)
python -m audit_workflow run --db operational_audit.db

# Inspect findings + audit summary
python -m audit_workflow summary --db operational_audit.db

# Tests
python -m unittest discover -s tests -v
```

Demo output (abridged):

```
Ingest: 13 received, 9 new, 1 duplicate(s) merged, 3 rejected by validation
Sync pass 1: 9 created, 0 linked existing, 0 failed, 9 retries after transient failures
Re-run: 0 new findings, 10 duplicates merged; sync created 0 new downstream issues
```

The demo deliberately includes one malformed record per source (rejected and
audited without blocking the rest), secrets embedded in free text (redacted
before persistence), a duplicate finding (merged, not duplicated), and a
mock Jira that fails every first create attempt with a simulated HTTP 503
(retried with exponential backoff). It then re-runs the whole pipeline to
prove idempotency: zero new findings, zero new downstream issues.

## Architecture

```
 sample sources                    audit_workflow
┌──────────────────┐   collect    ┌─────────────────────────────────────────┐
│ app_logs.json    │ ───────────▶ │ sources.py   normalize + validate       │
│ alerts_export.csv│              │ redaction.py scrub secrets              │
│ mock incident API│              │ rules.py     severity/priority scoring  │
└──────────────────┘              │ store.py     SQLite findings + audit    │
                                  │ sync.py      retry-safe Jira sync       │
                                  │ jira_client.py real REST v3 + mock      │
                                  └──────────────┬──────────────────────────┘
                                                 ▼
                                          Jira Cloud (or mock)
```

| Module | Responsibility |
|---|---|
| `sources.py` | Collectors + per-source normalizers onto one canonical schema (`source, environment, category, severity, priority, occurrence_count, first/last_seen, attributes`); raises `ValidationError` for bad records |
| `redaction.py` | Scrubs emails, phone numbers, IPs, JWTs, bearer tokens, API keys, and `key=value` secrets from text and nested attributes |
| `rules.py` + `config.py` | Severity/category/environment alias mapping; priority score = severity weight × category multiplier × environment multiplier × occurrence factor, bucketed P1–P4 |
| `store.py` | SQLite persistence: `findings` (keyed by idempotency key) + append-only `audit_events` |
| `jira_client.py` | Real Jira Cloud REST v3 client (urllib) and an offline mock with simulated transient/permanent failures |
| `sync.py` | Downstream synchronization with dedupe check, exponential backoff, failure isolation |
| `pipeline.py` | Orchestration with per-record failure isolation |
| `cli.py` | `demo` / `run` / `summary` commands |

## Audit model

Every step writes to the append-only `audit_events` table:

| Column | Meaning |
|---|---|
| `run_id` | Pipeline run that produced the event |
| `idempotency_key` | Finding the event belongs to (null for rejected records) |
| `source` | Origin system (`json_log`, `csv_export`, `mock_api`) |
| `stage` | `ingest` · `validate` · `persist` · `sync` |
| `attempt` | Attempt number (sync retries increment this) |
| `outcome` | `success` · `failure` · `duplicate` · `retry_scheduled` |
| `detail` | Human-readable reason (validation error, backoff delay, …) |
| `downstream_id` | Linked Jira issue key, when one exists |

The `findings` table carries the current state per issue: normalized fields,
merged occurrence count, first/last seen window, searchable JSON attributes,
`downstream_id`, `sync_status` (`pending`/`synced`/`failed`), `retry_count`,
and `last_error`. Any finding can be traced from raw source record to Jira
issue — or to the exact failure that stopped it.

## Retry & idempotency design

- **Idempotency key** — SHA-256 over `source|environment|category|title-slug`:
  only fields that identify the *same underlying issue*, never volatile data
  (counts, timestamps, free text). Re-ingesting merges occurrence counts and
  widens the seen-window instead of inserting a duplicate row.
- **Downstream dedupe** — each Jira issue is stamped with a label
  `odia-<key-prefix>`. Before creating, sync searches JQL
  `project = X AND labels = "odia-…"`. If a previous run created the issue
  but crashed before recording it locally, the existing issue is **linked**,
  not recreated. Re-running sync is always safe.
- **Retries** — transient failures (HTTP 429/5xx, network errors) retry up
  to 4 attempts with exponential backoff (0.5s → 1s → 2s → …, capped 30s).
  Permanent failures (validation 4xx) stop immediately. Either way, retry
  state and the last error are persisted so a later run can resume.
- **Failure isolation** — records, sources, and findings are processed
  independently. One malformed record or one permanently failing issue never
  blocks the others; it is audited and the run continues.
- **Redaction before persistence** — secrets are scrubbed during
  normalization, so they never reach SQLite or a Jira ticket.

## Pointing it at real Jira

The mock is the default so everything runs offline. For Jira Cloud:

```bash
export JIRA_BASE_URL="https://your-domain.atlassian.net"
export JIRA_EMAIL="you@example.com"
export JIRA_API_TOKEN="…"          # create at id.atlassian.com → API tokens
export JIRA_PROJECT_KEY="OPS"
python -m audit_workflow run --db operational_audit.db --jira real
```

The real client (`jira_client.JiraClient`) builds genuine REST v3 requests:
`GET /rest/api/3/search` with the label JQL for dedupe, and
`POST /rest/api/3/issue` with an Atlassian Document Format description,
mapped priority (P1→Highest … P4→Low), and labels for source, environment,
and category. HTTP 429/5xx and network errors are treated as transient and
retried; other 4xx responses fail permanently and are audited.

## Adding a source

1. Write a collector yielding raw `dict` records.
2. Write a normalizer mapping them onto `models.Finding`, raising
   `sources.ValidationError` for records that fail data-quality checks.
   End with the shared `_finish()` step (validation + redaction + scoring).
3. Register it in `sources.NORMALIZERS` and yield `(source, record)` pairs
   into `pipeline.ingest_records`.

## Project layout

```
audit_workflow/     package (config, models, sources, redaction, rules,
                    store, jira_client, sync, pipeline, cli)
sample_data/        app_logs.json, alerts_export.csv (mock API payload is in sources.py)
tests/              unittest suite: redaction, normalization, dedupe, sync/retry
```

## License

MIT — see [LICENSE](LICENSE).
