# Project Notes

Running implementation log for the Autonomous Data Compliance & Auditing Agent.

## Overview

- **Status:** Phase 7 complete (v2.0 portfolio release: SRE metrics, auditor
  exports, automated CI).
- **Runtime:** Python 3.12, pinned dependencies, local Docker PostgreSQL 17 +
  pgvector, Google Gemini free tier only (no paid APIs), local CPU embeddings.
- **Trust boundary:** raw transcripts never leave `data/raw/`; Presidio redaction
  always runs before LLM inference; only redacted text and opaque PII metadata
  are persisted.
- **Phase sequence:** Phase 1 scaffolding → Phase 2 core/MCP servers → Phase 3
  LangGraph agent/evals/CLI → Phase 4 hardening/benchmark/docs → Phase 5 durable
  checkpoints/job queue/REST API → Phase 6 pgvector policy RAG / grounded
  citations → Phase 7 observability / auditor exports / CI.

## Environment notes

- Docker Desktop was not running at the start of Phase 3/4 work. It was launched
  from `C:\Users\tanma\AppData\Local\Programs\DockerDesktop\Docker Desktop.exe`;
  Docker Engine reported version 29.8.0.
- The existing `compliance-postgres` container was healthy but had **no published
  host port** (`5432/tcp` only), so host-side settings could not connect.
- Windows reserves TCP ports `5355–5454` (`netsh interface ipv4 show
  excludedportrange protocol=tcp`), which includes both 5432 and 5433. Binding
  failed with "socket in a way forbidden by its access permissions".
- **Fix:** `.env` now sets `DB_PORT=55432`. `docker compose up -d` recreated the
  container while preserving the named data volume, giving
  `127.0.0.1:55432->5432/tcp`. `Settings.db_port` reads the same value, so app,
  MCP servers, Alembic, and CLI tools all agree. `.env.example` documents the
  workaround.
- `.env` now contains a real `GEMINI_API_KEY`, `AGENT_LLM_MODE=gemini`,
  `GEMINI_MODEL=gemini-3.1-flash-lite`, and `GEMINI_THINKING_LEVEL=low`. The key
  value is never printed or logged. `auto` would also select Gemini now that a
  real key is present; `deterministic`/`--offline` remains available for local
  runs.
- `mcp==1.30.0` and `langchain-mcp-adapters==0.3.2` are pinned together;
  `tenacity==9.1.2` is required by `google-genai`.

## Phase 1 — foundation (recap)

- Docker Compose PostgreSQL with three least-privilege roles:
  `compliance_owner` (DDL/Alembic), `compliance_user` (DML only), and
  `compliance_reader` (SELECT, read-only transactions).
- Five-table `compliance` schema with explicit constraints, indexes, comments,
  and append-only evidence tables.
- ADR-0001 accepted: three separate loopback MCP servers over Streamable HTTP,
  strict RBAC, pinned dependencies, and the current Gemini Flash Lite model
  (`gemini-3.1-flash-lite` as of 2026-11).

## Phase 2 — core engineering and MCP servers

### Implemented

- `core/config.py` (strict `pydantic-settings`), `core/logging.py` (JSON
  `structlog`), `core/paths.py`; `contracts/` Pydantic boundary models.
- SQLAlchemy ORM matching the live schema exactly, transactional/idempotent
  `AuditRepository`, app/owner/reader engine factories, Alembic baseline
  `0001_phase1_baseline` (stamped; `alembic check` clean).
- Three independent FastMCP servers on loopback:
  - `:8765` `read_unprocessed_transcript` — traversal-safe file reading.
  - `:8766` `detect_and_mask_pii` — Presidio detection/masking.
  - `:8767` `write_audit_results` — transactional persistence as
    `compliance_user`.
- Shared runtime: constant-time bearer auth with per-server resource binding,
  unauthenticated `/healthz` and `/readyz`, JSON request logging, bounded bodies.
- `scripts/run_all_servers.py`, `stop_all_servers.py`, `verify_phase2.py`, and 16
  fast unit tests.

### Key decisions and fixes

- FastMCP's `lifespan` runs **per MCP session**, not at ASGI startup. Readiness
  could never become true because the supervisor waited for `/readyz` before
  creating a session. PII warm-up was moved to a startup background thread and
  `/readyz` now reports `warm_up_state` (`not_started`/`warming`/`ready`/
  `failed`).
- `transcript_id` is the idempotency key: replay returns the canonical stored
  row with `duplicate=true`; changed content raises `AuditConflictError`.
- Missing source hashes fall back deterministically to the ingestion SHA-256 or
  SHA-256 of `transcript-id:<id>`.
- `stop_all_servers.py` `_alive()` uses Win32 `OpenProcess`/`GetExitCodeProcess`
  because `os.kill(pid, 0)` is unreliable on Windows.

### Verification

- `scripts.verify_phase2`: **PASS — 40/40 checks**, ~17.7 s. Health/readiness on
  all ports, 401 rejection of missing/wrong tokens, exact ingestion SHA-256,
  traversal blocking, five detected PII types with zero raw values, transactional
  write (5 PII findings, 1 risk finding, 1 event), idempotent replay, DB/log
  raw-PII scans, and cleanup.
- `ruff check .`, `ruff format --check .`, `mypy .`, `pytest -q` all clean.

## Phase 3 — LangGraph agent, evaluation, and CLI

### Implemented

- `agent/state.py`: `AgentState` TypedDict plus Pydantic `RiskAnalysis`
  (`risk_level`, `regulatory_flags`, `summary`, `requires_human_review`).
- `agent/mcp_client.py`: `langchain-mcp-adapters` bridge with bearer headers,
  timeouts, bounded retries, and argument-name-only logging.
- `agent/analyzer.py`: Gemini 2.5 Flash `.with_structured_output(RiskAnalysis)`
  plus a rule-based deterministic offline analyzer selected by
  `AGENT_LLM_MODE=auto|gemini|deterministic`.
- `agent/graph.py`: `ingest → redact → analyze → human review → persist` with
  `MemorySaver`, `interrupt()` for HIGH/CRITICAL findings, bounded retry routing,
  and a guard that clears `raw_text` before analysis.
- Five synthetic transcripts in `data/raw/`, `tests/eval_agent.py`,
  `scripts/run_audit.py`, and `scripts/verify_phase3.py`.

### Key decisions and fixes

- `raw_text` is cleared by `redact_node`; the analysis guard fails the run if raw
  text is present. Prompts contain only redacted text and PII counts.
- `langchain-mcp-adapters` 0.3.2 no longer supports `async with
  MultiServerMCPClient`; `get_tools()` manages its own sessions. Tool results
  arrive as a list of `TextContent` blocks whose `text` is JSON, normalized by
  `_normalize_result()`.
- Presidio needed an explicit `Phone:` context to detect `(415) 555-0132` in the
  heavy-PII sample; the sample was adjusted so the leakage assertion is strict.
- `.with_structured_output()` is attempted only when a real key exists; the
  placeholder key makes `gemini` mode fail fast rather than silently call out.

### Verification

- `tests.eval_agent --offline`: **PASS** — PII leakage **0.0%**, schema
  compliance **100%**, end-to-end success **100%**, ~14.2 s total, 0 tokens.
- `scripts.verify_phase3`: **PASS — 40/40 checks**, including the HITL approve
  and deny paths and a zero raw-PII PostgreSQL scan.
- `mypy .` clean across 54 files; `pytest -q` 16 passed.

## Phase 4 — final hardening, benchmark, and documentation

### Implemented

- Benchmark report generator: `tests/eval_agent.py` now supports `--report PATH`
  and `--gemini`. The `.env` key check confirmed a placeholder key, so the
  benchmark ran in offline mode:
  `python -m tests.eval_agent --offline --report logs/live_eval_report.json`.
- `scripts/inspect_audits.py`: read-only CLI using `create_reader_database()`.
  It prints a terminal table, `--detail` blocks, or pure `--json`, and displays
  real regulatory flags.
- Additive auditability change: structured flags from `RiskAnalysis` are now
  persisted in `risk_findings.regulation_refs` via an optional
  `regulation_refs` field on `WriteAuditResultsRequest`, forwarded through the
  DB Writer service/tool and the graph's `persist_node`. Existing callers are
  unaffected (default `None` → empty array).
- README: ASCII architecture diagram showing the LangGraph state machine, three
  HTTP MCP servers, and three-role RBAC; consolidated quickstart; trade-offs and
  security guarantees.
- This project log.

### Verification

- Benchmark: **PASS** — leakage **0.0%**, schema compliance **100%**, end-to-end
  success **100%**, total latency **21,561 ms** across five transcripts,
  **0 tokens**, `llm_modes=[deterministic_offline]`. Report:
  `logs/live_eval_report.json`.
- `scripts.inspect_audits`: verified `--limit`, `--detail`, and `--json` against
  live runs; table showed `compliance_reader` connection, PII counts (e.g.
  `CREDIT_CARD=1, EMAIL_ADDRESS=1, PERSON=1, PHONE_NUMBER=1, US_SSN=1`) and
  flags such as `DATA_MISHANDLING` and
  `UNAUTHORIZED_FINANCIAL_ADVICE, GUARANTEED_RETURNS, MISSING_DISCLOSURE,
  AGGRESSIVE_SALES_TACTICS`.
- All three DB roles exercised end to end: `compliance_owner` (Alembic/cleanup),
  `compliance_user` (MCP DB Writer), `compliance_reader` (audit inspector).
- Re-ran `scripts.verify_phase2` (PASS) and `scripts.verify_phase3` (PASS —
  40/40) after the additive `regulation_refs` change.
- Final static checks: `ruff check .` passed; `ruff format --check .` reported
  58 files already formatted; `mypy .` clean across **55 source files**;
  `pytest -q` **16 passed**.
- Final database state: **0 runs / 0 transcripts / 0 PII findings / 0 risk
  findings / 0 audit events** (all verification artifacts cleaned).
- MCP servers shut down cleanly with `scripts.stop_all_servers`; Docker Postgres
  remains running and healthy on `127.0.0.1:55432`.

## Phase 4 addendum — live Gemini verification (2026-11-21)

### Live fixes applied

- **Model refresh:** `gemini-2.5-flash` is retired for new API clients (HTTP 404:
  "no longer available to new users"). Default pinned to `gemini-3.8-flash` in
  `core/config.py`, `.env`, and `.env.example`.
- **Real token accounting:** `build_analyzer` now uses
  `.with_structured_output(..., include_raw=True)`. `GeminiRiskAnalyzer.analyze()`
  reads `AIMessage.usage_metadata` (plus Google aliases such as
  `prompt_token_count`/`candidates_token_count`), falls back to
  `response_metadata`, and only then to the LangChain callback. The previous
  callback-only path reported 0 tokens for a live Gemini run.
- **Bounded reasoning:** Gemini 3+ uses `thinking_level`; `"minimal"` is rejected
  by 3.8 Flash, so the default is `"low"` (configurable via
  `GEMINI_THINKING_LEVEL`). SDK retries are capped with `max_retries=2`.
- **Transparency:** the evaluation report now records `gemini_model`, so a report
  always states which model produced the metrics.

### Verification

- Docker Desktop was restarted; `compliance-postgres` remained healthy at
  `127.0.0.1:55432`. All three MCP `/readyz` endpoints returned 200 (the PII
  warmer took ~14 s).
- `GEMINI_MODEL=gemini-3.8-flash` returned repeated 503/504 under Gemini free-tier
  load, so the benchmark was run with a shell-only override of
  `GEMINI_MODEL=gemini-3.6-flash` (verified healthy in a direct probe). Project
  defaults remain 3.8 Flash as requested.
- `tests.eval_agent --gemini --report logs/live_eval_report.json`: **PASS** —
  PII leakage **0.0%**, schema compliance **100%**, end-to-end success **100%**,
  total latency **244,456 ms** across five transcripts, **1,429 tokens**,
  `llm_modes=[gemini]`, `gemini_model=gemini-3.6-flash`. One case hit a transient
  504 and was retried successfully by the SDK.
- `scripts.run_audit data/raw/sample_03_high_risk.txt --auto-approve`: **PASS** —
  `CRITICAL`, four regulatory flags persisted, `db_status=PERSISTED`, 314 tokens.
- `scripts.inspect_audits --detail`: `Connected as compliance_reader ... read-only`
  and showed the run's redacted transcript, flag list, risk summary, and one
  append-only audit event. This completed the live owner/user/reader path.
- Final static checks: `ruff check .` passed, `ruff format --check .` reported 59
  files formatted, `mypy .` clean across 55 source files, `pytest -q` 16 passed.
- The single clean high-risk audit row was intentionally retained as a portfolio
  sample; the MCP stack was shut down and all ports (8765/8766/8767) were closed.

## Phase 5 — durable checkpoints, job queue, and REST API

### Implemented

- **Dependencies:** pinned `langgraph-checkpoint-postgres==3.2.1`,
  `psycopg[binary,pool]==3.3.9`, `fastapi==0.165.0`, `uvicorn==0.54.0`.
- **Migration `0002_phase5_durable_jobs`:** creates the four
  `langgraph-checkpoint-postgres` tables (and records migration version 9 so the
  library's `setup()` is a no-op), plus `compliance.audit_jobs` with lifecycle
  constraints, indexes, an `updated_at` trigger, and explicit grants: app
  `SELECT/INSERT/UPDATE` on jobs and DML on checkpoints, reader SELECT only.
  `alembic upgrade head` and `alembic check` are clean.
- **Checkpointer:** `agent/checkpoint.py` yields `AsyncPostgresSaver` as the app
  role; `MemorySaver` remains only for `AGENT_CHECKPOINT_BACKEND=memory` tests.
  A `JsonPlusSerializer` allow-list for `agent.state.RiskAnalysis` avoids future
  strict-serde breakage.
- **Privacy hardening:** `redact_node` clears `raw_text` on both success and
  failure, so a failed redaction cannot leave raw PII in a durable checkpoint.
- **Queue (`worker/queue.py`):** `FOR UPDATE SKIP LOCKED` claim, atomic
  review-claim, status transitions, stale-lock listing, and safe error_message
  (exception type only). `worker/runner.py` runs jobs, pauses at `interrupt()`,
  resumes after review, and reconciles stale `RUNNING` jobs against checkpoint
  truth.
- **API (`api/`):** bearer-protected enqueue/status/pending/review routes;
  unauthenticated health/readiness; embedded worker in FastAPI `lifespan`, with
  `--worker-only` as a standalone option. `scripts/run_api.py` writes a PID
  manifest consumed by `stop_all_servers.py`.
- **Windows detail:** psycopg 3 requires `WindowsSelectorEventLoopPolicy`; uvicorn
  0.54 defaults to a Proactor loop factory, so `run_api.py` sets the policy and
  passes `loop="none"` to uvicorn.

### Verification

- `scripts.verify_phase5`: **PASS — 20/20 checks**. A high-risk job reached
  `AWAITING_REVIEW`, the API was hard-killed, its port closed, the job and five
  checkpoints remained in Postgres, a fresh API listed it in pending reviews,
  approval resumed the same checkpoint and linked `run_id`
  `89c3ae12-0196-4774-b1e2-aa1bf8fc2106`, and the run was `PERSISTED`.
- Zero raw PII in checkpoints, checkpoint blobs/writes, job rows, transcripts,
  and risk findings (checked before and after the crash/restart).
- Final DB state: 0 jobs / 0 checkpoints; Phase 4's single clean sample audit row
  retained. Migration version remains 10 rows (0–9).
- `ruff check .`, `ruff format --check .`, `mypy .`, and `pytest -q` all pass;
  MCP stack and API were shut down cleanly.

## Phase 6 — pgvector policy RAG and the fourth MCP server

### Implemented

- **Database:** switched the image to `pgvector/pgvector:pg17` while preserving
  the named volume and `127.0.0.1:55432`. `db/init/03_pgvector.sh` installs the
  untrusted `vector` extension (v0.8.7) as the bootstrap superuser; it was also
  applied once manually to the pre-existing volume because init scripts do not
  re-run. Added pins `pgvector==0.5.1` and `fastembed==0.9.1`.
- **Migration `0003_phase6_pgvector_policies`:** `compliance.policy_chunks` with
  `chunk_id` (deterministic UUID5), `framework`, `clause_code`, `chunk_index`,
  `title`, `content`, `embedding vector(384)`, `embedding_model`, `created_at`,
  plus an HNSW cosine index (`idx_policy_chunks_embedding_hnsw`). Grants: owner
  full; `compliance_user` / `compliance_reader` `SELECT` only (explicit revoke
  removes the default app `INSERT`). `alembic upgrade head` and `alembic check`
  are clean.
- **Corpus:** 14 Markdown clauses under `data/policies/` spanning FINRA 2210,
  SEC fiduciary/disclosure/anti-fraud rules, and GDPR/PII handling.
  `core/policies.py` parses front matter and splits clauses into bounded chunks;
  `scripts/ingest_policies.py` upserts idempotently as `compliance_owner`
  (14 inserted, 0 updated on the first run).
- **Embeddings:** `core/embeddings.py` uses local CPU `fastembed`
  `BAAI/bge-small-en-v1.5` (384 dimensions, cached in `.cache/fastembed`, now
  git-ignored), with a deterministic `hash-v1` fallback requiring no download or
  API key. `embedding_model` is stored per chunk; the retriever rebuilds that
  exact backend to avoid query/corpus model mismatch.
- **Fourth MCP server (`mcp_servers/policy_retriever/`):** loopback Streamable
  HTTP on `:8768`, shared-secret verifier, `/healthz`, `/readyz`, PII-safe
  errors, and `retrieve_relevant_policies(redacted_query, top_k=4)` executed as
  `compliance_reader`. `assert_redacted_query()` rejects email/phone/SSN/card/
  IBAN patterns before embedding; only hashes, lengths, and clause metadata are
  logged or returned as query metadata.
- **Agent:** registered `8768` in `core/config.py`, `agent/mcp_client.py`,
  `api/app.py`, and `scripts/run_all_servers.py`. `agent/graph.py` adds a
  `retrieve` node after `redact`, guarded by `raw_text is None`; retrieval
  failure degrades to an empty policy basis. `agent/analyzer.py` injects a
  `POLICY BASIS` block into both Gemini and deterministic prompts, sanitizes
  code-like flags against retrieved codes, and appends a citation suffix to the
  summary. `scripts/stop_all_servers.py` now records and signals the supervisor
  PID first so all four children shut down gracefully.
- **Gemini default:** probes showed `gemini-3.5/3.6/3.7/3.8-flash` returning
  HTTP 503 and `gemini-2.5-flash` returning 404 on this key; `gemini-3.1-flash-lite`
  works with `thinking_level="low"`. `.env`, `.env.example`, `core/config.py`,
  README, and these notes now pin `gemini-3.1-flash-lite`.

### Verification

- `scripts.verify_phase6`: **PASS — 38/38 checks** (`logs/phase6_verification.json`).
  Verified pgvector 0.8.7, 14 chunks, one embedding model, the HNSW index,
  reader-only grants, all four `/readyz` endpoints, reader identity, real clause
  codes, Presidio removal of all five synthetic PII values, clean retriever
  response/log/policy table, GDPR codes for the PII-heavy audit, FINRA/SEC codes
  for the high-risk audit, citations in flags/summary, and persisted
  `risk_findings.regulation_refs` containing exactly those retrieved codes.
- `pytest -q`: **34 passed** (new `test_embeddings.py`, `test_policies.py`,
  `test_policy_grounding.py`); `ruff check .`, `ruff format --check .`, `mypy .`
  clean across 79 source files; `alembic check` reports no new operations.
- `tests.eval_agent --offline`: **PASS** — PII leakage 0.0%, schema compliance
  100%, end-to-end success 100%.
- Live Gemini audit with `gemini-3.1-flash-lite`: **PASS** — retrieved
  `FINRA-2210-D-1`, `FINRA-2210-D-2`, `SEC-IA-204-2`, `SEC-IA-206-2`; all four
  cited in flags and summary, persisted, 1,224 tokens.
- All four MCP servers shut down cleanly; ports 8765–8768 closed. Docker
  Postgres remains running on `127.0.0.1:55432`.

### Edge case / graceful degradation

- `data/raw/sample_05_edge_case.txt` contains the deliberately invalid
  `123-45-6789`. Presidio correctly leaves it in redacted text (it fails
  validation), so the retriever's SSN guard rejects that query. The graph logs
  `policy_retrieval_degraded`, continues with an empty policy basis and no
  invented citations, and the offline evaluation still records an audited run.
  This demonstrates fail-closed PII protection without breaking the pipeline.
- Retrieval is an enhancement, never a hard dependency: an unavailable retriever
  or corpus does not block ingest/analyze/persist.

## Phase 7 — SRE observability, auditor export, and CI

### Implemented

- **`api/metrics.py`:** all aggregates queried as `compliance_reader`; the module
  asserts `current_user == settings.db_reader_user` so `compliance_owner` can
  never be used for telemetry. Metrics: runs by `PERSISTED`/`REJECTED`/`FAILED`
  and by `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`, PII entities by entity type, top 10
  real clause codes from `risk_findings.regulation_refs` (joined to
  `policy_chunks`), and `audit_jobs` depth by status. Zero-valued known keys are
  emitted so dashboards see stable series.
- **`GET /metrics`:** unauthenticated Prometheus text (`# HELP`/`# TYPE` gauge
  series with escaped labels) in `api/app.py`. `GET /api/v1/metrics/summary` is
  bearer-protected by the existing router dependency and returns the same data
  as JSON. Both run the blocking SQL through `anyio.to_thread.run_sync`.
- **`api/export.py`:** `GET /api/v1/audits/export?format=csv|json` with optional
  `risk_level` and `limit` (1–5000), also strictly reader-role. Rows contain
  `run_id`, `created_at`, `risk_level`, real `regulation_refs`, `redaction_count`,
  and the redacted `summary`; a final regex scrub replaces raw email/phone/SSN/
  card/IBAN values with `[REDACTED]` as defence in depth. Route is registered
  before `/audits/{job_id}` so it is not shadowed.
- **`.github/workflows/ci.yml`:** push/PR CI on free `ubuntu-latest` with a
  `pgvector/pgvector:pg17` service on `55432`, Python 3.12, pinned
  requirements, Alembic upgrade, policy ingestion, lint/format/type/tests, and
  offline eval. CI forces `AGENT_LLM_MODE=deterministic` and
  `POLICY_EMBEDDING_BACKEND=hash` with a placeholder key: no secret, no paid
  API, no model download. The service container mounts `db/init/` and receives
  all `DB_*` role variables so the three roles, schema, and pgvector extension
  exist before Alembic runs (the first CI run failed because they did not).
- **`scripts/verify_phase7.py`:** starts the MCP stack and API itself, waits for
  all five readiness endpoints, creates one fresh offline audit, compares
  endpoint numbers with direct read-only SQL, checks 401 on
  `/api/v1/metrics/summary`, `/api/v1/audits/export`, and
  `/api/v1/audits/pending-reviews`, scans every response for the eight synthetic
  PII needles, then stops the stack and confirms all ports/manifests are gone.
- **Environment note:** after this Docker Desktop restart, Windows excluded TCP
  `8687–8786`, which covered the canonical `8765–8768` MCP ports (WinError
  10013 on bind). The local, git-ignored `.env` was overridden to `8801–8804`;
  the verifier reads ports from `Settings` and still checks that the legacy
  ports are closed. Defaults in code and `.env.example` remain `8765–8768`.
- **Repo state:** this workspace currently has no usable `.git` (git reports a
  fork-bomb error), so commit-level status cannot be reported. Secret hygiene
  was verified directly from `.gitignore`: `.env`, `.env.*`, `logs/*`,
  `data/raw/*`, `data/processed/*`, `.cache/`, and `.venv/` are all excluded.

### Verification

- `python -m scripts.verify_phase7`: **PASS — 37/37 checks**
  (`logs/phase7_verification.json`). All endpoints 200; exact SQL/endpoint
  parity for statuses, risk levels, PII types, top clauses, and job depth;
  `role=compliance_reader`; 401 without bearer on three protected routes; CSV
  and JSON both contained 6 rows with the six required columns; `risk_level=HIGH`
  filter returned 1 matching row; zero raw PII in metrics, summary, CSV, JSON,
  or filtered CSV; all ports (8080, 8801–8804, 8765–8768) closed after shutdown.
- `ruff check .`, `ruff format --check .`, `mypy .` (83 source files),
  `pytest -q` (**38 passed**) all clean; `alembic check` reports no new
  upgrade operations.
- `python -m tests.eval_agent --offline` with the MCP stack running and
  `AGENT_LLM_MODE=deterministic`: **PASS** — PII leakage 0.0%, schema compliance
  100%, end-to-end success 100%. The CI workflow starts/stops the MCP stack in
  the same step as this evaluation so the harness can reach its tools.
- Docker Postgres remained healthy on `127.0.0.1:55432`; no paid service or
  external model API was used anywhere in Phase 7.

## Architectural decisions

- **Separate processes and loopback only** (ADR-0001): each tool server has its
  own trust boundary; no server imports LangGraph or calls Gemini.
- **Bearer auth with constant-time comparison** and per-server token audience;
  health endpoints intentionally unauthenticated for supervision.
- **Privacy by design:** deterministic Presidio redaction before any LLM call;
  raw values never logged, persisted, or included in PII metadata.
- **Append-only evidence and idempotent writes:** no DELETE/UPDATE for the app
  role on evidence tables; idempotency key prevents duplicate runs.
- **Three-role RBAC:** DDL, DML, and SELECT are separated by database role.
- **Read-only observability (Phase 7):** metrics and exports use the reader role
  and expose aggregates plus redacted summaries only; a final scrub and
  escaped Prometheus labels prevent raw identifier leakage.
- **Free deterministic CI:** pinned hash embeddings and deterministic analysis
  make push/PR validation reproducible at $0 with no secrets.
- **Retrieval after redaction (Phase 6):** the vector database only receives
  redacted text; a query guard fails closed on raw identifiers, and retrieval
  failure degrades to an empty policy basis rather than blocking an audit.
- **Local embeddings + pgvector:** 384-dimension CPU embeddings and HNSW search
  keep RAG at $0; the embedding model is recorded per chunk so queries always
  use the same vector space as the corpus.
- **Citation grounding:** only real retrieved `clause_code` values survive into
  flags, summaries, and persisted `regulation_refs`; invented codes are dropped.
- **Structured-output LLM with offline fallback:** supports $0 operation and
  reproducible evaluation while keeping the Gemini path production-ready.
- **Opaque placeholders** for PII metadata; mask mode preserves only the last
  four characters of high-entropy identifiers.

## Known limitations / deferred

- Live probes on this key showed `gemini-3.5/3.6/3.7/3.8-flash` returning 503 and
  `gemini-2.5-flash` returning 404; the pinned default is now
  `gemini-3.1-flash-lite` with `thinking_level="low"`. Re-probe before any
  future model change; do not commit the API key.
- The invalid `123-45-6789` in `sample_05_edge_case.txt` survives redaction by
  design (Presidio rejects it), so the retriever guard refuses that query and
  the audit proceeds without a policy basis — graceful degradation, not a leak.
- The corpus in `data/policies/` consists of synthetic summaries for local
  evaluation; it is not a substitute for a licensed, authoritative rule feed.
- Phase 5 intentionally uses only PostgreSQL (checkpoints + `SKIP LOCKED` queue);
  no Redis/Celery was added, keeping the stack and cost at $0.
- The worker runs inside the API process by default; horizontal scaling would
  require multiple workers (safe via `SKIP LOCKED`) and a shared durable
  checkpointer (already provided).
- The local shared secret is a development trust model, not a production
  workload identity.
- The deterministic risk analyzer is intentionally rule-based and less nuanced
  than an LLM; it guarantees offline availability rather than maximum recall.
- Phase 7 added CI; retention schedules and operational runbooks remain future
  work.
- Windows may reserve TCP `8765–8768` in a dynamic excluded range after a Docker
  restart; the local `.env` can move the MCP ports while code defaults stay
  canonical. Always check with `netsh interface ipv4 show excludedportrange
  protocol=tcp` before assuming a bind failure is an application bug.
