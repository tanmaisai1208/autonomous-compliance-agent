# Autonomous Data Compliance & Auditing Agent

An agentic system that ingests messy customer call transcripts, deterministically
detects and redacts PII with Microsoft Presidio, asks Gemini to analyze the
**redacted** document for regulatory risk, and persists a structured audit trail
in local PostgreSQL.

- **Cost:** $0 (Gemini free tier + local Docker + local CPU embeddings)
- **LLM:** Google Gemini via `langchain-google-genai`
- **Orchestration:** LangGraph
- **Tool boundary:** four Model Context Protocol (MCP) servers
- **Compliance control:** deterministic Presidio redaction, not LLM judgement
- **Grounding:** pgvector RAG over a local FINRA/SEC/GDPR policy corpus
- **SRE:** Prometheus metrics, JSON metrics summary, regulator-ready CSV/JSON exports
- **CI:** free GitHub-hosted runners, deterministic and API-key-free

> **Status: Phase 7 complete (v2.0 portfolio release).** The service now exposes
> read-only operational metrics and auditor exports, is covered by an automated
> zero-cost GitHub Actions pipeline, and passes every pre-deployment gate:
> **0.0% PII leakage, 100% schema compliance, 96.0% risk-detection F1, and 100%
> durable checkpoint recovery** across 250 scenarios and 50 crash-recovery trials.

---

## Live workflow demo

![Live Workflow Demo](demo/demo.gif)

[Watch the full 1280x720 MP4](demo/compliance_agent_demo.mp4) (53s, silent).

The recording is generated programmatically, not screen-captured, from a real
local run:

```powershell
.\.venv\Scripts\python.exe -m scripts.record_demo
```

It enqueues a synthetic transcript through the FastAPI queue, shows live Presidio
redaction and pgvector retrieval, kills and restarts the API at the HITL gate,
approves the recovered job, verifies the persisted rows as `compliance_reader`,
and runs the quick evaluation scorecard. No paid API, bearer token, database
password, or raw PII value is rendered.

## Benchmark scorecard

Measured by `python -m evals.run_eval` with `AGENT_LLM_MODE=deterministic` and
local `fastembed:BAAI/bge-small-en-v1.5` embeddings:

| Gate | Result | Threshold | Status |
|---|---:|---:|---|
| Risk-detection F1 (macro) | **96.0%** | >= 85.0% | PASS |
| Policy retrieval precision@5 | **95.5%** | >= 80.0% | PASS |
| PII leakage rate | **0.0%** | = 0.0% | PASS |
| Pydantic schema compliance | **100.0%** | = 100.0% | PASS |
| Citation grounding rate | **100.0%** | = 100.0% | PASS |
| Durable job-recovery rate | **100.0%** | >= 98.0% | PASS |
| End-to-end audit success | **100.0%** | = 100.0% | PASS |

Supporting measurements: PII detection recall **100.0%**, policy recall@5
**71.7%**, risk accuracy **96.4%**. The run covers **250 synthetic scenarios**
(50 LOW, 100 MEDIUM, 70 HIGH, 30 CRITICAL), **5 full MCP/PostgreSQL audits**, and
**50 HITL checkpoint crash-recovery trials** in 278.7s.

Reproduce it locally:

```powershell
# 250 scenarios + 50 recovery trials (starts/cleans up the MCP stack)
.\.venv\Scripts\python.exe -m evals.run_eval

# Fast stratified subset for a pre-push check
.\.venv\Scripts\python.exe -m evals.run_eval --quick

# Reuse an already-running MCP stack and write a JSON report
.\.venv\Scripts\python.exe -m evals.run_eval --quick --no-start --report logs/eval.json
```

The suite is offline and deterministic: Presidio runs locally, the analyzer is
forced to its deterministic mode, embeddings are local CPU vectors, and no
`GEMINI_API_KEY` or paid service is read.

---

## Architecture

```mermaid
flowchart TD
    CLI["CLI<br/>scripts.run_audit"] --> INGEST
    API["FastAPI :8080<br/>POST /api/v1/audits"] --> QUEUE[("audit_jobs<br/>SKIP LOCKED queue")]
    QUEUE --> WORKER["Durable worker<br/>atomic claim + stale-lock recovery"]
    WORKER --> INGEST

    subgraph GRAPH["LangGraph audit state machine"]
        direction LR
        INGEST["ingest"] --> REDACT["redact<br/>raw_text cleared"]
        REDACT --> RETRIEVE["retrieve<br/>policy RAG"]
        RETRIEVE --> ANALYZE["analyze<br/>validated JSON"]
        ANALYZE --> RISK{"HIGH / CRITICAL?"}
        RISK -- "no" --> PERSIST["persist"]
        RISK -- "yes" --> HITL["human review<br/>interrupt + checkpoint"]
        HITL -- "approve" --> PERSIST
        HITL -- "reject" --> REJECT["reject"]
    end

    INGEST <--> INGEST_MCP["File Ingestion MCP :8765<br/>read-only data/raw"]
    REDACT <--> PII_MCP["PII Redactor MCP :8766<br/>Presidio + spaCy"]
    RETRIEVE <--> POLICY_MCP["Policy Retriever MCP :8768<br/>pgvector + compliance_reader"]
    PERSIST <--> DB_MCP["DB Writer MCP :8767<br/>compliance_user DML"]
    PERSIST --> PG[("PostgreSQL 17 + pgvector<br/>redacted transcripts, findings,<br/>audit events, checkpoints")]
    REJECT --> PG
    HITL -. checkpoint .-> PG
    PG --> READ_API["Read-only API<br/>metrics + CSV/JSON exports"]
    READ_API --> AUDITOR["Auditor / dashboard"]
```

Gemini is invoked by a LangGraph node, never by an MCP server. Tool execution is
deterministic and isolated; the LLM cannot read files, run SQL, or see raw PII.
Policy retrieval runs only after redaction, and the retrieved clauses are passed
to Gemini as a citation basis.

### Quickstart (all phases)

```powershell
docker compose up -d                                              # PostgreSQL + pgvector
.\.venv\Scripts\alembic.exe upgrade head                           # schema + queue + policy tables
.\.venv\Scripts\python.exe -m scripts.ingest_policies              # 14-clause policy corpus
.\.venv\Scripts\python.exe -m scripts.run_all_servers              # four MCP servers
.\.venv\Scripts\python.exe -m scripts.run_audit data/raw --auto-approve
.\.venv\Scripts\python.exe -m scripts.inspect_audits --limit 5 --detail
.\.venv\Scripts\python.exe -m tests.eval_agent --offline
.\.venv\Scripts\python.exe -m evals.run_eval --no-start          # pre-deployment scorecard
.\.venv\Scripts\python.exe -m scripts.run_api                      # REST API + worker
.\.venv\Scripts\python.exe -m scripts.verify_phase6                # live RAG verification
.\.venv\Scripts\python.exe -m scripts.verify_phase7                # live SRE/export verification
.\.venv\Scripts\python.exe -m scripts.stop_all_servers
```

### Engineering trade-offs & security guarantees

- **Privacy by design:** Presidio redaction always runs before policy retrieval
  and Gemini. `raw_text` is cleared from graph state immediately after redaction,
  so no raw PII reaches the vector database, the LLM prompt, PostgreSQL, or JSON
  logs.
- **Deterministic control:** Presidio is authoritative for PII; the LLM only
  classifies already-redacted text into a validated risk schema.
- **Grounded citations:** a fourth read-only MCP server searches `policy_chunks`
  as `compliance_reader`; only retrieved `clause_code` values survive grounding,
  so persisted `regulation_refs` are traceable to real corpus rows.
- **Append-only evidence:** `transcripts`, `pii_findings`, `risk_findings`, and
  `audit_events` are insert-only for the app role. `transcript_id` is an
  idempotency key; replay returns the stored row, and changed content conflicts.
- **Least privilege:** `compliance_owner` (DDL), `compliance_user` (DML), and
  `compliance_reader` (SELECT/read-only transactions) are separate roles. The
  app and reader roles can only `SELECT` `policy_chunks`.
- **Local trust boundary:** all MCP traffic is bearer-authenticated on loopback;
  `/healthz` and `/readyz` expose no transcript or database contents.
- **Cost and continuity:** Gemini free tier only, local CPU embeddings
  (`BAAI/bge-small-en-v1.5` via fastembed) with a deterministic `hash-v1`
  fallback, plus an offline deterministic analyzer when no key is configured; no
  paid API is ever required.
- **Trade-offs:** four processes need supervision/health checks; the local
  shared secret is not a production identity system; rule-based offline risk
  analysis is less nuanced than an LLM; a failed retrieval degrades to an empty
  policy basis instead of blocking the audit.

### Project layout

```text
autonomous-compliance-agent/
├── agent/                            # LangGraph audit agent
│   ├── state.py                      # typed state + Pydantic RiskAnalysis
│   ├── mcp_client.py                 # bearer-auth MCP bridge with retries
│   ├── analyzer.py                   # Gemini structured output + offline fallback
│   ├── graph.py                      # state machine + human-review gate
│   └── checkpoint.py                 # AsyncPostgresSaver durable checkpoints
├── agent/clients/, prompts/, schemas/ # reserved for future expansion
├── api/                              # FastAPI REST service (Phase 5/7)
│   ├── app.py                        # app factory, lifespan, /metrics
│   ├── auth.py                       # shared-secret bearer authentication
│   ├── export.py                     # read-only CSV/JSON auditor reports
│   ├── metrics.py                    # reader-role aggregates + Prometheus text
│   ├── routes.py                     # /api/v1/audits, metrics, export endpoints
│   └── schemas.py                    # request/response models
├── contracts/                        # Pydantic tool contracts + enums
├── core/                             # typed settings, JSON logging, paths
│   ├── embeddings.py                 # fastembed CPU + deterministic hash fallback
│   └── policies.py                   # policy corpus parser + chunking
├── mcp_servers/
│   ├── common/                       # FastMCP runtime, auth, health, errors
│   ├── file_ingestion/               # service.py + server.py
│   ├── pii_redactor/                 # Presidio service + server
│   ├── db_writer/                    # transactional service + server
│   └── policy_retriever/             # read-only pgvector service + server :8768
├── worker/                           # durable SKIP LOCKED job queue (Phase 5)
│   ├── queue.py                      # atomic claim + stale-lock recovery
│   └── runner.py                     # audit job execution + review lifecycle
├── db/
│   ├── init/
│   │   ├── 01_roles.sh               # least-privilege roles + grants
│   │   ├── 02_schema.sh              # runs the baseline schema as owner
│   │   ├── 03_pgvector.sh            # CREATE EXTENSION vector (superuser)
│   │   └── sql/02_schema.sql         # tables, constraints, comments, indexes
│   ├── migrations/                   # Alembic (0001 baseline, 0002 jobs, 0003 policies)
│   ├── models/                       # SQLAlchemy ORM models (incl. policy_chunks)
│   ├── repositories/                 # transactional audit repository
│   ├── base.py
│   ├── session.py
│   └── errors.py
├── data/
│   ├── policies/                     # committed FINRA/SEC/GDPR corpus (14 clauses)
│   ├── raw/                          # untrusted input (git-ignored; may contain PII)
│   ├── processed/                    # redacted outputs (git-ignored)
│   └── quarantine/                   # rejected/unparseable files
├── tests/
│   ├── unit/                         # fast boundary/contract tests
│   ├── integration/
│   └── eval_agent.py                 # synthetic-transcript evaluation harness
├── evals/
│   ├── scenarios.json                # 22 templates expanded to 250 scenarios
│   └── run_eval.py                   # offline scorecard + crash-recovery trials
├── demo/
│   ├── fixtures/demo_call.txt        # synthetic transcript with known PII
│   ├── compliance_agent_demo.mp4     # generated 1280x720 workflow recording
│   └── demo.gif                      # README-embedded 960px preview
├── docs/adr/                         # architecture decision records
├── .github/workflows/ci.yml           # free GitHub Actions CI pipeline
├── scripts/                          # start/stop/run/verify the stack
│   └── record_demo.py                # programmatic live output -> MP4/GIF
├── logs/                             # structured JSON logs (git-ignored)
├── alembic.ini
├── requirements.txt
├── requirements-dev.txt
├── docker-compose.yml
├── pyproject.toml
├── .env.example
└── README.md
```

---

## Quick start

### Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Docker Desktop | Compose v2+ | PostgreSQL 17 container |
| Python | **3.12.x** | Presidio declares `<3.15`; 3.12 has the best wheel coverage |
| Google AI Studio key | free tier | `GEMINI_API_KEY` |
| Disk | ~2 GB | Postgres image, spaCy `en_core_web_lg` (~400 MB), venv |

### 1. Configure environment

PowerShell:

```powershell
Copy-Item .env.example .env
```

bash:

```bash
cp .env.example .env
```

The values in `.env.example` are **development-only**. Replace every `dev_*`
password and add your Gemini key. `.env` is git-ignored.

### 2. Start PostgreSQL

```bash
docker compose up -d
docker compose ps
docker compose logs -f postgres
```

The container is healthy when `pg_isready` succeeds. On first boot only, the
scripts in `db/init/` create the roles, schema, tables, and grants.

`docker compose exec` connects through the container's local Unix socket, which
the official image configures as `trust` (container-internal only). Connections
from the host/app go through TCP and are authenticated with SCRAM-SHA-256. The
TCP check is included in step 3.

### 3. Verify the database and RBAC

Verify password authentication over TCP (expected: `compliance_user`, client
address on the Docker network, not `127.0.0.1`):

```bash
docker compose exec -e PGPASSWORD=dev_compliance_user_pw postgres \
  psql -h postgres -U compliance_user -d compliance_db -c "SELECT current_user, inet_client_addr();"
```

List roles:

```bash
docker compose exec postgres psql -U postgres -d compliance_db -c "\du"
```

List tables (as the read-only role):

```bash
docker compose exec postgres psql -U compliance_reader -d compliance_db -c "\dt compliance.*"
```

Prove the app role cannot run DDL (expected: `permission denied for schema compliance`):

```bash
docker compose exec postgres psql -U compliance_user -d compliance_db -c "CREATE TABLE compliance.should_fail (id int);"
```

Prove the app role can write its allowed columns (transaction is rolled back):

```bash
docker compose exec postgres psql -U compliance_user -d compliance_db -c "BEGIN; INSERT INTO compliance.audit_runs (idempotency_key, source_path, source_sha256) VALUES ('smoke-0001', 'data/raw/smoke.txt', repeat('a', 64)); UPDATE compliance.audit_runs SET status = 'INGESTED' WHERE idempotency_key = 'smoke-0001'; ROLLBACK;"
```

### 4. Prepare the Python environment

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

If activation is blocked by execution policy:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

bash/macOS:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

`requirements.txt` installs the spaCy model wheel directly, so no separate
`spacy download` step is required.

---

## Phase 2: MCP tool servers

Phase 2 adds the deterministic tool boundary. The three original servers run as
separate, loopback-only processes over MCP Streamable HTTP (SSE is selectable in
config); Phase 6 adds a fourth read-only server on `8768`.

| Server | Port | Tool | Privilege |
|---|---|---|---|
| File Ingestion | 8765 | `read_unprocessed_transcript` | read-only, confined to `data/raw/` |
| PII Redactor | 8766 | `detect_and_mask_pii` | local Presidio/spaCy, no network |
| DB Writer | 8767 | `write_audit_results` | `compliance_user`, transactional DML only |

### Run and verify

PowerShell (from the repository root):

```powershell
# Terminal 1 - start all four servers, wait for /readyz, then supervise them
.\.venv\Scripts\python.exe -m scripts.run_all_servers

# Terminal 2 - live end-to-end verification (health, auth, redaction, DB, cleanup)
.\.venv\Scripts\python.exe -m scripts.verify_phase2

# Stop the stack (uses logs/mcp_servers.pid.json)
.\.venv\Scripts\python.exe -m scripts.stop_all_servers
```

`verify_phase2` writes `logs/phase2_verification.json` and exits non-zero on any
failed check. The Phase 2 acceptance run passed **40/40 checks** in ~18 seconds:

- all `/healthz` and `/readyz` endpoints returned 200;
- missing and wrong bearer tokens returned 401 on every `/mcp` endpoint;
- ingestion preserved exact bytes/SHA-256 and blocked path traversal;
- Presidio found and removed `PERSON`, `PHONE_NUMBER`, `EMAIL_ADDRESS`,
  `CREDIT_CARD`, and `US_SSN`, with no raw values in metadata;
- the DB Writer committed one run, 5 PII findings, 1 risk finding, and 1 event
  as `compliance_user`; replay returned the same row with `duplicate=true`;
- stored text, hashes, and character counts matched; no raw PII appeared in the
  database or logs; verification rows and the synthetic raw file were removed.

Fast unit tests (no Docker or live servers required):

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### Auth and health

- `/mcp` requires `Authorization: Bearer $MCP_SHARED_SECRET`. The comparison is
  constant-time, and each server validates the token audience against its own
  loopback URL (`MCP_REQUIRED_SCOPE`, `MCP_CLIENT_ID`).
- `/healthz` (liveness) and `/readyz` (dependencies) are intentionally
  unauthenticated and expose no transcript data, credentials, or DB contents.
- File Ingestion readiness checks `data/raw/`; DB Writer readiness probes
  PostgreSQL as `compliance_user`; PII Redactor readiness reports
  `warm_up_state`. Presidio/spaCy loads in a startup background thread because
  FastMCP's `lifespan` runs per MCP session, not at ASGI startup.
- `MCP_HOST` is validated as loopback (`127.0.0.1`, `localhost`, or `::1`); the
  servers never bind `0.0.0.0`.

### Alembic

The live database is stamped at the Phase 1 baseline:

```powershell
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\alembic.exe check
```

`alembic check` must report "No new upgrade operations detected." Future schema
changes belong in `db/migrations/versions/` and run as `compliance_owner`.

---

## Phase 3: LangGraph agent, evaluation, and CLI

The agent orchestrates the four MCP servers through a typed LangGraph state
machine: `ingest → redact → retrieve → analyze → human review → persist`. `raw_text` lives
only in memory and is cleared by the redaction node before any LLM call or
database write. HIGH/CRITICAL findings interrupt the graph (MemorySaver
checkpointer) unless `--auto-approve` is supplied.

```powershell
# Audit one file or a directory; omit --auto-approve to get an interactive gate
.\.venv\Scripts\python.exe -m scripts.run_audit data/raw/sample_01_clean.txt --auto-approve
.\.venv\Scripts\python.exe -m scripts.run_audit data/raw --auto-approve --output logs/audit.json

# Evaluation suite (five synthetic transcripts; --offline forces no LLM calls)
.\.venv\Scripts\python.exe -m tests.eval_agent --offline

# Full live verification (requires the MCP stack from Phase 2)
.\.venv\Scripts\python.exe -m scripts.verify_phase3
```

Acceptance results:

- `tests.eval_agent --offline`: **PASS** — PII leakage **0.0%**, schema
  compliance **100%**, end-to-end success **100%**, ~14.2 s total across five
  transcripts, 0 external tokens (deterministic analyzer).
- `scripts.verify_phase3`: **PASS — 40/40 checks**, including Docker/Postgres,
  all three health/readiness endpoints, both evaluation gates, the CLI runner,
  human-review approve and deny paths, and zero raw PII in PostgreSQL.

`agent/analyzer.py` uses the current Gemini Flash model (pinned to
`gemini-3.1-flash-lite` in `.env`/`.env.example`) via `.with_structured_output(...)`
when a real `GEMINI_API_KEY` is configured. The 3.5/3.6/3.7/3.8 Flash family has
returned HTTP 503 on the free tier, and 2.5 Flash is retired (404); Flash Lite
3.1 is the verified working default. Live token counts are read from
`AIMessage.usage_metadata` with a `response_metadata` fallback, and Gemini 3+
reasoning is bounded with `thinking_level="low"` so classification stays fast.
`AGENT_LLM_MODE=gemini` forces this path, `auto` uses it whenever a real key is
present, and `deterministic`/`--offline` remains fully local and free.

Five synthetic transcripts live in `data/raw/` (`sample_01` … `sample_05`):
clean call, heavy PII, high-risk regulatory violations, JSON messages, and an
invalid-SSN edge case. Because `data/raw/` is git-ignored, identical copies are
committed under `tests/fixtures/transcripts/`; CI copies them into `data/raw/`
before running the evaluation (File Ingestion only reads inside `data/raw/`).

---

## Database access model

Three roles plus a container-admin superuser:

| Role | Purpose | DDL | SELECT | INSERT | UPDATE | DELETE |
|---|---|:---:|:---:|:---:|:---:|:---:|
| `compliance_owner` | Alembic migrations / schema owner | yes | yes | yes | yes | yes |
| `compliance_user` | DB Writer MCP only | no | yes | yes | lifecycle columns only | no |
| `compliance_reader` | audits, dashboards, verification | no | yes | no | no | no |
| `postgres` | container administration only | yes | yes | yes | yes | yes |

The app role's `UPDATE` is column-scoped to run lifecycle fields (`status`,
`risk_level`, `risk_score`, `redaction_count`, `llm_model`, `error_message`,
`completed_at`, `updated_at`). Evidence tables (`transcripts`, `pii_findings`,
`risk_findings`, `audit_events`) are append-only to the app. The reader role
also has `default_transaction_read_only = on`; grants are the hard boundary.

### Baseline schema

| Table | Contents |
|---|---|
| `compliance.audit_runs` | One row per attempt: status, source hash, risk level/score, model, timings |
| `compliance.transcripts` | The **redacted** transcript, one per run, with SHA-256 |
| `compliance.pii_findings` | Entity type, offsets, placeholder, confidence - never raw values |
| `compliance.risk_findings` | Regulatory findings derived only from redacted text |
| `compliance.audit_events` | Append-only operational event log |
| `compliance.policy_chunks` | Public policy corpus: clause code, text, `vector(384)` embedding, HNSW cosine index |

`db/init/` is a **one-time bootstrap** for a fresh volume. From Phase 2 onward,
every schema change is an Alembic migration in `db/migrations/`; do not edit
`02_schema.sql` after the initial rollout.

---

## Data-handling invariants

1. Raw transcripts stay in `data/raw/` and never enter PostgreSQL, logs, the
   vector database, or a Gemini prompt.
2. Presidio redaction runs before policy retrieval and any LLM call. Gemini
   receives redacted text only.
3. `pii_findings` stores locations and placeholders, never matched values.
4. `audit_events` is append-only; the app role has no `UPDATE`/`DELETE`.
5. Paths are validated and confined to `data/raw/` (no traversal, no symlink
   escapes) in the File Ingestion MCP.
6. Input size/extension allow-lists and JSON schema checks run at the boundary.
7. The Policy Retriever refuses obviously unredacted queries (email, phone, SSN,
   card, IBAN) before embedding, and never logs query text.
8. Secrets come from `.env`; nothing is hard-coded in Python. `.env` and the
   contents of `data/` are git-ignored.

---

## Operational commands

| Task | Command |
|---|---|
| Start DB | `docker compose up -d` |
| Status / health | `docker compose ps` |
| Logs | `docker compose logs -f postgres` |
| Open psql as owner | `docker compose exec postgres psql -U compliance_owner -d compliance_db` |
| Stop (keep data) | `docker compose down` |
| Destructive reset | `docker compose down -v` |
| Start MCP stack | `python -m scripts.run_all_servers` |
| Stop MCP stack | `python -m scripts.stop_all_servers` |
| Ingest policy corpus | `python -m scripts.ingest_policies` |
| Verify Phase 2 live | `python -m scripts.verify_phase2` |
| Verify Phase 3 live | `python -m scripts.verify_phase3` |
| Verify Phase 6 live | `python -m scripts.verify_phase6` |
| Verify Phase 7 live | `python -m scripts.verify_phase7` |
| Audit one transcript | `python -m scripts.run_audit <path> [--auto-approve]` |
| Evaluate agent | `python -m tests.eval_agent --offline` |
| Run unit tests | `pytest -q` |
| Lint / format / type-check | `ruff check .` / `ruff format --check .` / `mypy .` |
| Alembic status | `alembic current` / `alembic check` |

> `docker compose down -v` permanently deletes the audit database and re-runs
> the init scripts on the next start. Never use it against data you need.

### Troubleshooting

- **Port 5432 already in use:** set `DB_PORT=5433` in `.env` (and update
  `DATABASE_URL` if you use the override). The app reads `DB_PORT`.
- **Changed DB credentials after first boot:** init scripts do not re-run with
  an existing volume. Use `docker compose down -v`, or `ALTER ROLE` as the
  superuser.
- **Presidio install fails:** you are probably on Python 3.15. Use Python 3.12
  (`py -3.12`).
- **`docker compose` cannot find variables:** verify `.env` exists at the repo
  root and every required `POSTGRES_*`/`DB_*` variable is set.

---

## Phase 5 — durable checkpoints, job queue, and REST API

- **Durable LangGraph state:** `agent/checkpoint.py` uses `AsyncPostgresSaver`
  against `compliance.checkpoints*`. The app role has DML only; the reader has
  SELECT; Alembic owns the DDL. `MemorySaver` is retained solely for isolated
  tests via `AGENT_CHECKPOINT_BACKEND=memory`.
- **Raw-PII hardening:** `redact_node` now clears `raw_text` on *both* success
  and failure, so no raw transcript can be serialized into a Postgres checkpoint.
- **Durable queue:** `worker/queue.py` uses `FOR UPDATE SKIP LOCKED` to claim one
  `QUEUED` job atomically, with `RUNNING → AWAITING_REVIEW → COMPLETED/REJECTED`
  lifecycle and stale-lock recovery from the checkpoint as source of truth.
- **Crash-safe HITL:** a high-risk job pauses with `interrupt()` and returns to
  `AWAITING_REVIEW`. Killing the API and starting a fresh process resumes the
  same `thread_id` from Postgres on approval.
- **REST API:** `POST /api/v1/audits` (202 + job IDs), `GET /api/v1/audits/{id}`,
  `GET /api/v1/audits/pending-reviews`, `POST /api/v1/audits/{id}/review`, plus
  unauthenticated `/healthz`/`/readyz`. All `/api/v1/*` routes use the shared
  bearer secret. Run with `python -m scripts.run_api` or `--worker-only`.

Live verification (`python -m scripts.verify_phase5`): **PASS — 20/20 checks**,
including hard-kill/restart of the API while a job was paused, resumption from
the Postgres checkpoint, persisted `audit_runs` row, and zero raw PII in any
checkpoint or job table.

---

## Phase 6: pgvector policy RAG & Policy Retriever MCP

Risk findings are now grounded in real retrieved regulatory clauses instead of
generic labels. Phase 6 adds retrieval *after* redaction and before analysis, so
the vector database only ever sees redacted text.

### Implemented

- **pgvector in the existing container:** `pgvector/pgvector:pg17` on the same
  loopback port `127.0.0.1:55432`, preserving the named data volume.
  `db/init/03_pgvector.sh` runs `CREATE EXTENSION vector` as the bootstrap
  superuser (the extension is untrusted, so there is no `ALTER EXTENSION ...
  OWNER`); it was also applied once manually to the existing volume.
- **Migration `0003_phase6_pgvector_policies`:** creates
  `compliance.policy_chunks` (`chunk_id` UUID5, `framework`, `clause_code`,
  `chunk_index`, `title`, `content`, `embedding vector(384)`, `embedding_model`,
  `created_at`), an HNSW cosine index, and least-privilege grants — app and
  reader roles have `SELECT` only; the owner performs ingestion.
- **Corpus and embedding:** 14 clauses in `data/policies/` covering FINRA 2210,
  SEC fiduciary/disclosure rules, and GDPR/PII handling. `core/policies.py`
  parses Markdown front matter and chunks deterministically. `core/embeddings.py`
  uses local CPU `fastembed` `BAAI/bge-small-en-v1.5` (cached under
  `.cache/fastembed`) with a deterministic `hash-v1` fallback; the exact model
  is persisted per chunk and recreated by the retriever, so query and corpus
  vectors cannot diverge.
- **Idempotent ingestion:** `python -m scripts.ingest_policies` upserts by
  deterministic `(clause_code, chunk_index)` IDs; re-runs update in place with
  no duplicates.
- **Fourth MCP server:** `mcp_servers/policy_retriever/` listens on loopback
  `:8768` over Streamable HTTP with the shared bearer secret and `/healthz` /
  `/readyz`. Its `retrieve_relevant_policies(redacted_query, top_k=4)` tool
  searches with `compliance_reader`, returns ranked `clause_code`, `framework`,
  `title`, `content`, and `similarity_score`, rejects obvious raw PII before
  embedding, and emits safe errors only.
- **Grounded analysis:** `agent/graph.py` adds a `retrieve` node between
  `redact` and `analyze` (with a hard raw-text guard). `agent/analyzer.py` passes
  clauses to Gemini (and to the deterministic analyzer), drops invented
  code-like flags, and cites only retrieved `clause_code` values in
  `regulatory_flags` and the summary. Retrieval failure degrades to an empty
  policy basis instead of breaking an audit.
- **Lifecycle:** `8768` is registered in `core/config.py`, `agent/mcp_client.py`,
  `api/app.py`, `scripts/run_all_servers.py`, and `stop_all_servers.py` (which
  now terminates the supervisor first for graceful child shutdown).

### Run and verify

```powershell
.\.venv\Scripts\python.exe -m scripts.ingest_policies
.\.venv\Scripts\python.exe -m scripts.run_all_servers
.\.venv\Scripts\python.exe -m scripts.verify_phase6
.\.venv\Scripts\python.exe -m scripts.stop_all_servers
```

`python -m scripts.verify_phase6` writes `logs/phase6_verification.json`:
**PASS — 38/38 checks**, including pgvector/HNSW/grants, all four ready
endpoints, reader-role identity, 14 chunks and a single embedding model,
Presidio removal of every synthetic PII value, GDPR codes for the PII-heavy
audit and real FINRA/SEC codes for the high-risk audit, code citations in
flags/summary and in persisted `risk_findings.regulation_refs`, and zero raw PII
in `policy_chunks` or retriever logs.

Additional results: `pytest -q` **34 passed**; `tests.eval_agent --offline`
**PASS** (PII leakage 0.0%, schema compliance 100%, end-to-end success 100%);
a live `gemini-3.1-flash-lite` audit returned four retrieved codes, all cited in
flags and summary, 1,224 tokens, `db_status=PERSISTED`.

> **Edge case:** `data/raw/sample_05_edge_case.txt` retains the deliberately
> invalid `123-45-6789` after redaction (Presidio does not treat it as valid
> PII). The retriever's guard rejects that query, the graph degrades gracefully
> with no policy basis, and the audit still completes successfully.

---

## Phase 7: SRE observability, auditor exports, and CI

### Implemented

- **Metrics (`api/metrics.py`):** `GET /metrics` renders standard Prometheus text
  (unauthenticated scrape; aggregate counters and real clause codes only), and
  bearer-protected `GET /api/v1/metrics/summary` returns the same data as JSON.
  Every query runs as **`compliance_reader`** (the module asserts the connected
  role); `compliance_owner` is never used. Exposed gauges: audit runs by terminal
  status and risk level, PII entities masked by entity type, top cited real
  `clause_code` values (joined against `policy_chunks`), and job queue depth by
  `audit_jobs.status`. Prometheus label values are escaped; no transcript text or
  PII value can reach a metric.
- **Auditor export (`api/export.py`):** bearer-protected
  `GET /api/v1/audits/export?format=csv|json` with optional
  `?risk_level=HIGH` and `?limit=` (1–5000). Rows contain `run_id`, `created_at`,
  `risk_level`, real `regulation_refs`, `redaction_count`, and the already
  redacted risk `summary`. A final pattern scrub replaces any raw email, phone,
  SSN, card, or IBAN that might appear in a summary with `[REDACTED]`.
  Responses are streamed as downloadable `text/csv` or `application/json`.
- **CI (`.github/workflows/ci.yml`):** free `ubuntu-latest` runner with a
  `pgvector/pgvector:pg17` Postgres service on `55432`; Python 3.12; then
  `alembic upgrade head`, `python -m scripts.ingest_policies`, `ruff check .`,
  `ruff format --check .`, `mypy .`, `pytest -q`, and
  `python -m tests.eval_agent --offline`. `AGENT_LLM_MODE=deterministic` and
  `POLICY_EMBEDDING_BACKEND=hash` mean **no API key, no network model call, and
  $0 cost**; only throwaway CI database passwords are used.
- **Live verification (`scripts/verify_phase7.py`):** starts the four MCP servers
  and the FastAPI service, runs one fresh offline audit, compares every endpoint
  to direct read-only SQL, checks 401 on unauthenticated `/api/v1/*`, scans all
  endpoint bodies for raw PII, then stops everything and confirms ports closed.

### Run and verify

```powershell
.\.venv\Scripts\python.exe -m scripts.run_all_servers
.\.venv\Scripts\python.exe -m scripts.run_api
.\.venv\Scripts\python.exe -m scripts.verify_phase7
```

`python -m scripts.verify_phase7` writes `logs/phase7_verification.json`:
**PASS — 37/37 checks**, including all five readiness endpoints, exact SQL-vs-
endpoint count parity, reader-role identity, Prometheus series, CSV/JSON row
counts and risk filtering, 401 enforcement on three protected routes, zero raw
PII in every response, and clean shutdown of ports 8080 and all MCP ports.

> **Windows port note:** Windows occasionally reserves a TCP range that includes
> `8765–8768` (`netsh interface ipv4 show excludedportrange protocol=tcp`). In
> that case set `FILE_INGESTION_MCP_PORT`, `PII_REDACTOR_MCP_PORT`,
> `DB_WRITER_MCP_PORT`, and `POLICY_RETRIEVER_MCP_PORT` in the local `.env` to
> free ports (e.g. `8801–8804`); all code and verification read these from
> settings. The documented defaults remain `8765–8768`.

---

## Deliberate deviations from the brief

| Brief | Implemented | Why |
|---|---|---|
| `gemini-1.5-flash` | `gemini-3.1-flash-lite` (env-overridable) | 1.5/2.5 Flash are retired for new API clients (404), and the 3.5–3.8 Flash family returned 503 on the free tier. Flash Lite 3.1 is the verified working default. |
| `mcp` 2.x (latest) | `mcp==1.30.0` | `langchain-mcp-adapters==0.3.2` requires `mcp<2.0`; pinned for a working dependency set. |
| unspecified | Python 3.12 | Presidio requires `<3.15`; 3.12 is the most compatible target. |
| "strict read/write roles" | 3 roles + column-scoped grants | Separates DDL (migrations), DML (writer), and read-only auditing/policy search. |
| unspecified | `pydantic-settings`, `structlog`, `tenacity`, Alembic | Typed settings, structured logs, retry policy, and versioned migrations are required for the enterprise constraints. |
| unspecified | pgvector + fastembed CPU embeddings | Keeps Phase 6 at $0: no embedding API, no paid vector service, fully local. |
| unspecified | GitHub Actions + hash embeddings in CI | Free hosted runners, deterministic offline evaluation, and no secrets in CI. |

## Phase roadmap

- **Phase 1 (complete):** structure, dependency pins, Docker Postgres,
  roles/grants, baseline schema, environment template, ADR.
- **Phase 2 (complete):** typed settings, structured logging, SQLAlchemy models,
  Alembic baseline, the three MCP servers, shared MCP runtime, unit tests, live
  verification.
- **Phase 3 (complete):** LangGraph state machine, MCP client bridge, structured
  risk analysis with offline fallback, human review gate, CLI runner, five
  synthetic transcripts, evaluation harness, live verification.
- **Phase 4 (complete):** live Gemini benchmark, read-only audit inspector,
  architecture/README polish, consolidated project notes.
- **Phase 5 (complete):** Postgres checkpoints, `SKIP LOCKED` durable queue,
  FastAPI REST service, hard-crash recovery verification.
- **Phase 6 (complete):** pgvector policy RAG, local CPU embeddings, fourth
  read-only MCP server, grounded clause citations, live verification.
- **Phase 7 (complete):** Prometheus/JSON metrics, CSV/JSON auditor exports,
  free GitHub Actions CI, and 37/37 live verification.
- **Future:** retention/export schedules and operational runbooks.
