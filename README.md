# langgraph-ops-triage

A FastAPI service hosting two LangGraph triage workflows behind deterministic HTTP endpoints: a synchronous Datadog/Splunk alert triage graph backed by read-only Qdrant runbook search, and a batch Tenable vulnerability triage graph that computes cross-scan deltas, enriches new CVEs in parallel via `Send`, records per-CVE external errors without dropping the batch, and emits JIRA ticket drafts including auto-close drafts for resolved findings.

## Architecture

```mermaid
flowchart LR
    DD["Datadog / Splunk"] -->|POST /api/v1/alerts/{source}| API["FastAPI"]
    TN["Tenable Scan Diff"] -->|POST /api/v1/scans/tenable/triage| API

    API --> AG["Alert Triage Graph"]
    AG -->|read-only query| QDRANT["Qdrant (sre_runbooks)"]
    AG -->|grade passed| REM["200 OK Grounded Remediation JSON"]
    AG -->|no match| FB["200 OK Fallback JSON (confidence <= 49)"]

    API --> VG["Vulnerability Triage Graph"]
    VG --> DELTA["Cross-scan Delta"]
    DELTA -->|Send fan-out| CVE["Parallel CVE Workers"]
    CVE --> JIRA["200 OK JIRA Ticket Drafts"]
    DELTA -->|resolved only| JIRA
```

## Key Engineering Decisions

- **Read-only retrieval, separate ingestion:** Runbook chunking and Qdrant upserts live outside this repository so the serving API only needs read access to Qdrant and stays decoupled from document ingestion lifecycles. Both sides share `QDRANT_COLLECTION`, `OPENAI_EMBEDDING_MODEL`, and the `langchain_qdrant` payload layout.
- **Deterministic HTTP routing over an LLM supervisor:** Alert webhooks and Tenable scan diffs have distinct schemas and payloads. Separate endpoints dispatch directly to two independent `StateGraph` instances to avoid unnecessary token cost and misrouting.
- **Synchronous `200 OK` alert endpoint for simplicity:** `POST /api/v1/alerts/{source}` runs as a plain `def` handler so FastAPI executes blocking LLM/Qdrant calls in its threadpool and returns the triage JSON directly (`503` on upstream LLM/HTTP failure). High-volume production webhook integrations should sit behind an async `202 Accepted` queue to avoid webhook timeouts and retry storms.
- **Graded retrieval with deterministic confidence cap:** Retrieved Qdrant runbook chunks must pass a structured relevance check before generating remediation steps. Empty retrieval skips the grading call, and the fallback node caps `confidence_score` at `49` in Python rather than relying on prompt wording alone.
- **Fixed delta routing, bounded `Send` fan-out, and partial failure isolation:** Tenable diffs route straight to ticket generation when zero new CVEs exist alongside resolved CVEs (so auto-close drafts are not skipped). Parallel `Send` workers are capped by `MAX_CVE_CONCURRENCY` and `MAX_NEW_FINDINGS`, and external LLM/HTTP failures produce `status: "error"` entries per CVE instead of failing the whole batch.

## Quickstart

Run linting and mocked unit/API tests locally without API keys or external services:

```bash
uv sync --frozen --extra dev
uv run ruff check .
uv run pytest -v
```

Start the API and Qdrant locally with Docker Compose:

```bash
cp .env.example .env
# set OPENAI_API_KEY in .env
docker compose up --build -d
```

Populate `QDRANT_COLLECTION` (default `sre_runbooks`) via your separate ingestion pipeline using the same `OPENAI_EMBEDDING_MODEL` before expecting grounded matches; if the collection is empty or absent, alerts route cleanly to the low-confidence fallback path.

Send requests to both workflows:

```bash
curl -X POST http://localhost:8000/api/v1/alerts/datadog \
  -H "Content-Type: application/json" \
  -d '{
    "id": "1948271948271",
    "title": "[Triggered] [P1] Pod CrashLoopBackOff",
    "alert": {"priority": "P1"},
    "body": "Pod payment-gateway is in CrashLoopBackOff. Reason: OOMKilled (Exit Code 137).",
    "tags": ["env:prod", "service:payment-gateway"]
  }'

curl -X POST http://localhost:8000/api/v1/scans/tenable/triage \
  -H "Content-Type: application/json" \
  -d '{
    "previous_scan": {"scan_id": "prev", "timestamp": "2026-10-15T08:00:00Z", "findings": []},
    "current_scan": {"scan_id": "curr", "timestamp": "2026-10-22T08:00:00Z", "findings": []}
  }'
```

## Evaluation / Limitations

- No LLM accuracy benchmark dataset is included yet; `pytest` verifies adapters, graph routing, fallback confidence capping, delta math, partial batch error isolation, and FastAPI contracts using mocked dependencies.
- Runbook ingestion is intentionally external to this repo; without a populated `QDRANT_COLLECTION` sharing the configured embedding model, alerts always return `fallback_remediation`.
- `POST /api/v1/alerts/{source}` blocks until Qdrant and LLM calls finish; production webhook callers with short timeouts require an async queue (`202 Accepted`) and deduplication layer.
- Output stops at HTTP responses and standard logs; live Slack, PagerDuty, JIRA, Kubernetes cluster enrichment, and Tenable polling connectors are not implemented.
- Docker was not available in the development environment where this repo was generated; container builds are configured for verification in `.github/workflows/ci.yml`.
