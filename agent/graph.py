"""LangGraph state machine orchestrating the four local MCP servers.

Guarantees:
* Raw text is cleared by ``redact_node`` before any policy or LLM call.
* Policy retrieval runs only after that guard, so the vector database can
  never receive raw transcript text.
* Analysis and persistence receive only redacted text plus PII metadata.
* HIGH/CRITICAL findings pause at a human-review gate unless auto-approved.
* Transient failures are retried with a bounded attempt count; policy
  retrieval degrades to an empty corpus rather than breaking an audit.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from core.config import Settings, get_settings
from core.logging import get_logger
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from agent.analyzer import RiskAnalyzer, build_analyzer
from agent.checkpoint import checkpointer_for
from agent.mcp_client import McpToolBridge
from agent.state import AgentState

LOGGER = get_logger(__name__)

ApprovalResolver = Callable[[dict[str, Any]], Awaitable[bool]]
_RISK_SCORES: dict[str, float] = {
    "LOW": 10.0,
    "MEDIUM": 40.0,
    "HIGH": 75.0,
    "CRITICAL": 95.0,
}


class AnalysisGuardError(RuntimeError):
    """Raised if raw text ever reaches the LLM analysis stage."""


def _fail(state: AgentState, node: str, exc: BaseException) -> dict[str, Any]:
    """Record a safe failure without copying exception text (may contain PII)."""
    errors = list(state.get("error_log") or [])
    errors.append(f"{node}: {type(exc).__name__}")
    return {
        "failed_node": node,
        "retry_count": int(state.get("retry_count", 0)) + 1,
        "error_log": errors,
    }


def _route_after(state: AgentState, node: str, next_node: str, max_attempts: int) -> str:
    if state.get("failed_node") != node:
        return "next"
    if int(state.get("retry_count", 0)) < max_attempts:
        LOGGER.warning(
            "graph_node_retry",
            node=node,
            retry_count=state.get("retry_count", 0),
            max_attempts=max_attempts,
        )
        return "retry"
    return "error"


def _extract_approval(decision: Any) -> bool:
    if isinstance(decision, dict):
        return bool(decision.get("approved", False))
    return bool(decision)


def build_graph(
    settings: Settings,
    bridge: McpToolBridge,
    analyzer: RiskAnalyzer,
    checkpointer: Any | None = None,
) -> Any:
    """Compile the audit graph; callers inject the durable checkpointer."""
    max_attempts = settings.agent_max_attempts
    # MemorySaver is only a fallback for isolated unit tests; production and
    # live verification inject AsyncPostgresSaver via checkpointer_for().
    checkpointer = checkpointer or MemorySaver()

    async def ingest_node(state: AgentState) -> dict[str, Any]:
        try:
            result = await bridge.call(
                "read_unprocessed_transcript", {"file_path": state["file_path"]}
            )
            return {
                "raw_text": str(result["content"]),
                "transcript_id": str(result["transcript_id"]),
                "source_path": str(result["source_path"]),
                "source_sha256": str(result["sha256"]),
                "failed_node": None,
            }
        except Exception as exc:
            return _fail(state, "ingest", exc)

    async def redact_node(state: AgentState) -> dict[str, Any]:
        raw_text = state.get("raw_text")
        if not raw_text:
            return {**_fail(state, "redact", ValueError("missing raw text")), "raw_text": None}
        try:
            result = await bridge.call("detect_and_mask_pii", {"text": raw_text})
            return {
                "redacted_text": str(result["redacted_text"]),
                "pii_metadata": dict(result.get("pii_metadata") or {}),
                "entities_found": dict(result.get("entities_found") or {}),
                # Drop raw PII from state before any LLM or persistence call.
                "raw_text": None,
                "failed_node": None,
            }
        except Exception as exc:
            # Even a failed redaction must not leave raw PII in the state that
            # LangGraph serializes into the durable checkpoint.
            return {**_fail(state, "redact", exc), "raw_text": None}

    async def retrieve_policies_node(state: AgentState) -> dict[str, Any]:
        # Defense in depth: never embed or query with unredacted text.
        if state.get("raw_text") is not None:
            return _fail(state, "retrieve", AnalysisGuardError("raw text present"))
        redacted_text = state.get("redacted_text")
        if not redacted_text:
            return _fail(state, "retrieve", ValueError("missing redacted text"))
        try:
            result = await bridge.call(
                "retrieve_relevant_policies",
                {
                    "redacted_query": redacted_text,
                    "top_k": settings.policy_top_k,
                },
            )
            policies = [
                dict(item)
                for item in result.get("results") or []
                if isinstance(item, dict) and item.get("clause_code")
            ]
            LOGGER.info(
                "policy_retrieval_grounded",
                policy_count=len(policies),
                clause_codes=[str(item.get("clause_code")) for item in policies],
            )
            return {
                "retrieved_policies": policies,
                "policy_query": redacted_text,
                "failed_node": None,
            }
        except Exception as exc:
            # RAG is an enhancement, not a hard dependency: an unavailable
            # retriever must not block the compliance audit itself.
            LOGGER.warning(
                "policy_retrieval_degraded",
                error_type=type(exc).__name__,
                redacted_chars=len(redacted_text),
            )
            return {
                "retrieved_policies": [],
                "policy_query": redacted_text,
                "failed_node": None,
            }

    async def analyze_risk_node(state: AgentState) -> dict[str, Any]:
        if state.get("raw_text") is not None:
            return _fail(state, "analyze", AnalysisGuardError("raw text present"))
        redacted_text = state.get("redacted_text")
        if not redacted_text:
            return _fail(state, "analyze", ValueError("missing redacted text"))
        try:
            result = await analyzer.analyze(
                redacted_text,
                dict(state.get("pii_metadata") or {}),
                policies=list(state.get("retrieved_policies") or []),
            )
            return {
                "risk_analysis": result.analysis,
                "analysis_prompt": result.prompt,
                "llm_mode": result.mode,
                "token_usage": dict(result.token_usage),
                "failed_node": None,
            }
        except Exception as exc:
            return _fail(state, "analyze", exc)

    async def human_review_gate(state: AgentState) -> dict[str, Any]:
        analysis = state.get("risk_analysis")
        if analysis is None:
            return _fail(state, "review", ValueError("missing risk analysis"))
        requires = analysis.requires_human_review or analysis.risk_level in {"HIGH", "CRITICAL"}
        payload: dict[str, Any] = {
            "kind": "human_approval",
            "risk_level": analysis.risk_level,
            "regulatory_flags": list(analysis.regulatory_flags),
            "summary": analysis.summary,
            "redacted_text": state.get("redacted_text", ""),
        }
        if requires and not bool(state.get("auto_approve", False)):
            LOGGER.info(
                "human_review_interrupt",
                risk_level=analysis.risk_level,
                flag_count=len(analysis.regulatory_flags),
            )
            approved = _extract_approval(interrupt(payload))
        else:
            approved = True
        return {
            "approval_decision": approved,
            "approval_prompt": payload,
            "failed_node": None,
        }

    async def persist_node(state: AgentState) -> dict[str, Any]:
        analysis = state.get("risk_analysis")
        transcript_id = state.get("transcript_id")
        redacted_text = state.get("redacted_text")
        if analysis is None or not transcript_id or not redacted_text:
            return _fail(state, "persist", ValueError("missing persistence input"))
        try:
            result = await bridge.call(
                "write_audit_results",
                {
                    "transcript_id": transcript_id,
                    "redacted_text": redacted_text,
                    "risk_summary": analysis.summary,
                    "pii_metadata": dict(state.get("pii_metadata") or {}),
                    "source_path": state.get("source_path"),
                    "source_sha256": state.get("source_sha256"),
                    "risk_level": analysis.risk_level,
                    "risk_score": _RISK_SCORES[analysis.risk_level],
                    "regulation_refs": list(analysis.regulatory_flags),
                    "risk_category": "REGULATORY_RISK",
                },
            )
            return {
                "db_status": result,
                "run_id": str(result.get("audit_run_id", "")),
                "failed_node": None,
            }
        except Exception as exc:
            return _fail(state, "persist", exc)

    async def rejected_node(state: AgentState) -> dict[str, Any]:
        LOGGER.info("audit_rejected_by_operator", risk_level=state["risk_analysis"].risk_level)
        return {
            "db_status": {
                "status": "NOT_PERSISTED",
                "reason": "human_review_rejected",
            },
            "failed_node": None,
        }

    async def error_node(state: AgentState) -> dict[str, Any]:
        LOGGER.error(
            "graph_terminal_error",
            failed_node=state.get("failed_node"),
            error_log=state.get("error_log", []),
        )
        return {
            "db_status": {
                "status": "FAILED",
                "failed_node": state.get("failed_node"),
                "errors": list(state.get("error_log") or []),
            },
            "failed_node": None,
        }

    builder = StateGraph(AgentState)
    for name, node in (
        ("ingest", ingest_node),
        ("redact", redact_node),
        ("retrieve", retrieve_policies_node),
        ("analyze", analyze_risk_node),
        ("review", human_review_gate),
        ("persist", persist_node),
        ("rejected", rejected_node),
        ("error", error_node),
    ):
        builder.add_node(name, node)

    builder.add_edge(START, "ingest")
    builder.add_conditional_edges(
        "ingest",
        lambda state: _route_after(state, "ingest", "redact", max_attempts),
        {"retry": "ingest", "next": "redact", "error": "error"},
    )
    builder.add_conditional_edges(
        "redact",
        lambda state: _route_after(state, "redact", "retrieve", max_attempts),
        {"retry": "redact", "next": "retrieve", "error": "error"},
    )
    builder.add_conditional_edges(
        "retrieve",
        lambda state: _route_after(state, "retrieve", "analyze", max_attempts),
        {"retry": "retrieve", "next": "analyze", "error": "error"},
    )
    builder.add_conditional_edges(
        "analyze",
        lambda state: _route_after(state, "analyze", "review", max_attempts),
        {"retry": "analyze", "next": "review", "error": "error"},
    )
    builder.add_conditional_edges(
        "review",
        lambda state: "persist" if bool(state.get("approval_decision", False)) else "rejected",
        {"persist": "persist", "rejected": "rejected"},
    )
    builder.add_conditional_edges(
        "persist",
        lambda state: _route_after(state, "persist", "done", max_attempts),
        {"retry": "persist", "next": END, "error": "error"},
    )
    builder.add_edge("rejected", END)
    builder.add_edge("error", END)

    return builder.compile(checkpointer=checkpointer)


async def _execute(
    *,
    graph: Any,
    initial: AgentState,
    settings: Settings,
    thread_id: str,
    approval_resolver: ApprovalResolver | None,
    stop_at_review: bool = False,
) -> dict[str, Any]:
    config: dict[str, Any] = {
        "configurable": {"thread_id": thread_id},
        "recursion_limit": settings.agent_recursion_limit,
    }
    payload: Any = initial
    while True:
        result = await graph.ainvoke(payload, config=config)
        if not isinstance(result, dict):
            raise RuntimeError("Graph returned a non-dict result.")
        interruptions = result.get("__interrupt__") or ()
        if not interruptions:
            return result
        if stop_at_review:
            # Leave the interruption in the durable checkpoint so a different
            # process (the API) can resume it after an operator decision.
            LOGGER.info("graph_paused_for_review", thread_id=thread_id)
            return result
        value = getattr(interruptions[0], "value", interruptions[0])
        approved = await approval_resolver(value) if approval_resolver else False
        payload = Command(resume={"approved": approved})


async def run_audit(
    file_path: str,
    *,
    settings: Settings | None = None,
    auto_approve: bool = False,
    thread_id: str | None = None,
    bridge: McpToolBridge | None = None,
    analyzer: RiskAnalyzer | None = None,
    approval_resolver: ApprovalResolver | None = None,
    checkpointer: Any | None = None,
    stop_at_review: bool = False,
) -> dict[str, Any]:
    """Run one transcript through the full audit graph and return final state."""
    settings = settings or get_settings()
    analyzer = analyzer or build_analyzer(settings)
    thread = thread_id or uuid.uuid4().hex
    initial: AgentState = {
        "file_path": file_path,
        "thread_id": thread,
        "retry_count": 0,
        "error_log": [],
        "auto_approve": auto_approve,
    }

    async def execute_with(active_bridge: McpToolBridge, active_cp: Any) -> dict[str, Any]:
        return await _execute(
            graph=build_graph(settings, active_bridge, analyzer, active_cp),
            initial=initial,
            settings=settings,
            thread_id=thread,
            approval_resolver=approval_resolver,
            stop_at_review=stop_at_review,
        )

    if checkpointer is not None:
        if bridge is not None:
            return await execute_with(bridge, checkpointer)
        async with McpToolBridge(settings, max_retries=1) as owned:
            return await execute_with(owned, checkpointer)

    async with checkpointer_for(settings) as owned_cp:
        if bridge is not None:
            return await execute_with(bridge, owned_cp)
        async with McpToolBridge(settings, max_retries=1) as owned:
            return await execute_with(owned, owned_cp)


async def resume_audit(
    thread_id: str,
    *,
    approved: bool,
    settings: Settings | None = None,
    bridge: McpToolBridge | None = None,
    analyzer: RiskAnalyzer | None = None,
    checkpointer: Any | None = None,
) -> dict[str, Any]:
    """Resume a paused LangGraph checkpoint with an operator decision."""
    settings = settings or get_settings()
    analyzer = analyzer or build_analyzer(settings)
    config: dict[str, Any] = {
        "configurable": {"thread_id": thread_id},
        "recursion_limit": settings.agent_recursion_limit,
    }

    async def resume_with(active_bridge: McpToolBridge, active_cp: Any) -> dict[str, Any]:
        graph = build_graph(settings, active_bridge, analyzer, active_cp)
        result = await graph.ainvoke(Command(resume={"approved": bool(approved)}), config=config)
        if not isinstance(result, dict):
            raise RuntimeError("Graph returned a non-dict result.")
        return result

    if checkpointer is not None:
        if bridge is not None:
            return await resume_with(bridge, checkpointer)
        async with McpToolBridge(settings, max_retries=1) as owned:
            return await resume_with(owned, checkpointer)

    async with checkpointer_for(settings) as owned_cp:
        if bridge is not None:
            return await resume_with(bridge, owned_cp)
        async with McpToolBridge(settings, max_retries=1) as owned:
            return await resume_with(owned, owned_cp)
