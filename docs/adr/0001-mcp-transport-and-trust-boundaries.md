# ADR-0001: Isolate MCP tool servers behind loopback Streamable HTTP

- **Status:** Accepted (implemented and live-verified in Phase 2)
- **Date:** 2026-11-17
- **Deciders:** Project owner, Staff Engineering
- **Related:** Phase 1 scaffolding, `docker-compose.yml`, `.env.example`

## Context

The agent must reason with an LLM but must not be trusted to read files, run
Presidio, or execute SQL directly. Compliance requires deterministic redaction
and a narrow, auditable write path. The Model Context Protocol (MCP) is the
boundary between the LangGraph reasoning loop and tool execution.

The three tools have different risk profiles:

- File ingestion: reads untrusted local input and must prevent path traversal.
- PII redaction: deterministic, CPU-bound, and must never send raw PII to an LLM.
- Database writer: holds credentials and performs state-changing SQL.

## Decision

1. **Separate processes.** File ingestion, PII redaction, and database writing
   are three independent MCP servers. No MCP server imports LangGraph or calls
   Gemini. The agent never opens a file or a database connection directly.
2. **Streamable HTTP on loopback.** Each server exposes MCP over HTTP at
   `127.0.0.1:<port>/mcp` (8765/8766/8767), with a shared bearer token for
   local calls. A stdio mode may remain available for unit/integration tests,
   but it is not the deployed path.
3. **Official Python SDK, pinned to MCP 1.x.** Use `mcp==1.30.0` with
   `langchain-mcp-adapters==0.3.2`. The adapter currently requires
   `mcp>=1.24,<2.0`; MCP 2.x will be adopted only when the adapter is upgraded
   and the contract tests pass.
4. **Schemas at the boundary.** Every tool has Pydantic request/response models
   in `contracts/`, mirrored and re-validated inside the MCP server. The server
   does not trust the agent's payloads.
5. **Least privilege.** The DB Writer MCP connects as `compliance_user`
   (DML only). Alembic connects as `compliance_owner` (DDL). The bootstrap
   superuser is used only to initialize the container. Dashboard/audit access
   uses `compliance_reader` (SELECT only).

## Consequences

**Positive**

- A prompt injection or hallucinated tool call cannot bypass Presidio's
  deterministic redaction: the LLM only sees redacted text.
- Tool crashes are isolated; the agent can retry a node without restarting the
  reasoning loop.
- Each MCP server can be unit-tested as a plain Python service, independent of
  LangGraph or Gemini.
- SQL credentials never enter the LLM prompt or agent state.

**Negative**

- Three processes plus the agent must be started and health-checked.
- Local bearer-token auth and port management add operational overhead.
- HTTP MCP is slower than in-process tool calls; acceptable for batch audits.
- Pinning MCP 1.x delays access to MCP 2.x features.

## Rejected alternatives

- **Single monolithic MCP server:** smaller footprint, but collapses trust
  boundaries and makes least-privilege DB credentials harder to isolate.
- **stdio-only transport:** simplest local setup, but couples tool lifetimes to
  the agent process and makes independent health checks/deployment awkward.
- **LLM-based PII detection:** non-deterministic and unsuitable as the primary
  compliance control. Presidio remains authoritative.
- **Reusing the superuser for application writes:** violates least privilege
  and makes audit guarantees unenforceable.

## Implementation status (Phase 2)

- Constant-time bearer verification and per-server token audiences are
  implemented in `mcp_servers/common/auth.py`.
- All servers bind `127.0.0.1` only, and `MCP_HOST` rejects non-loopback values.
- Unauthenticated `/healthz` and `/readyz` routes support process supervision;
  `/mcp` requires the bearer token.
- `scripts/verify_phase2.py` checks health, 401 rejection, tools, redaction,
  transactional persistence, idempotent replay, and raw-PII absence.
- Unit tests cover ingestion boundaries, PII planning, and warm-up readiness.

## Follow-up work

- Revisit MCP 2.x once `langchain-mcp-adapters` supports it.
- Replace the shared local secret with workload identity before any shared
  deployment.
- Add authenticated contract tests for malformed/unknown fields and oversized
  payloads at the MCP transport level.
