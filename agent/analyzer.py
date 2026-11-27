"""Risk analysis: Gemini structured output with an offline deterministic fallback.

Only already-redacted text and PII *counts* are ever passed to either analyzer.
When no real Gemini key is configured, ``auto`` mode selects the deterministic
analyzer so the pipeline remains fully runnable at $0 cost.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Protocol

from core.config import Settings
from core.logging import get_logger
from langchain_core.callbacks import UsageMetadataCallbackHandler
from langchain_google_genai import ChatGoogleGenerativeAI

from agent.state import RiskAnalysis

LOGGER = get_logger(__name__)

_FLAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "UNAUTHORIZED_FINANCIAL_ADVICE",
        re.compile(
            r"\b(not licensed|without a license|unlicensed|not a fiduciary|"
            r"unauthorized advice)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "GUARANTEED_RETURNS",
        re.compile(r"\b(guaranteed returns?|guarantee[sd]? (a|the) return)\b", re.IGNORECASE),
    ),
    (
        "MISSING_DISCLOSURE",
        re.compile(
            r"\b(do not tell|don't tell|hide (the|this)|omit (the|this)|"
            r"off the record)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AGGRESSIVE_SALES_TACTICS",
        re.compile(
            r"\b(act now|limited time|pressure|aggressive|must decide today)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DATA_MISHANDLING",
        re.compile(
            r"\b(password|account number|wire transfer|share your (card|account)|"
            r"give me your)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    analysis: RiskAnalysis
    prompt: str
    mode: str
    token_usage: dict[str, int]


class RiskAnalyzer(Protocol):
    async def analyze(
        self,
        redacted_text: str,
        pii_metadata: dict[str, Any],
    ) -> AnalysisResult: ...


def build_prompt(redacted_text: str, pii_metadata: dict[str, Any]) -> str:
    """Build the only payload sent to Gemini; it contains no raw text."""
    counts = pii_metadata.get("entities_found", {})
    safe_counts = {
        str(entity_type).upper(): int(count)
        for entity_type, count in counts.items()
        if isinstance(count, int) and count > 0
    }
    return (
        "You are a compliance reviewer analyzing a REDACTED customer call "
        "transcript. Identify regulatory risks such as unauthorized financial "
        "advice, missing disclosures, aggressive sales tactics, and data "
        "mishandling. Only use the redacted text and entity counts below; never "
        "invent personal data.\n\n"
        f"REDACTED TRANSCRIPT:\n{redacted_text}\n\n"
        f"DETECTED PII ENTITY COUNTS: {json.dumps(safe_counts, sort_keys=True)}\n"
    )


def _usage_dict(callback: UsageMetadataCallbackHandler) -> dict[str, int]:
    usage = callback.usage_metadata or {}
    totals = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
    for value in usage.values():
        totals["input_tokens"] += int(getattr(value, "input_tokens", 0) or 0)
        totals["output_tokens"] += int(getattr(value, "output_tokens", 0) or 0)
        totals["total_tokens"] += int(getattr(value, "total_tokens", 0) or 0)
    return totals


def _coerce_usage(source: dict[str, Any]) -> dict[str, int]:
    """Normalize LangChain and Google token-count field names."""
    input_tokens = int(source.get("input_tokens", source.get("prompt_token_count", 0)) or 0)
    output_tokens = int(source.get("output_tokens", source.get("candidates_token_count", 0)) or 0)
    total_tokens = int(source.get("total_tokens", source.get("total_token_count", 0)) or 0)
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens or input_tokens + output_tokens,
    }


def _usage_from_message(raw_message: Any) -> dict[str, int]:
    """Read token counts from the raw AIMessage, with response_metadata fallback."""
    usage = getattr(raw_message, "usage_metadata", None) or {}
    if isinstance(usage, dict):
        totals = _coerce_usage(usage)
        if totals["total_tokens"]:
            return totals
    metadata = getattr(raw_message, "response_metadata", None) or {}
    if isinstance(metadata, dict):
        nested = metadata.get("usage_metadata") or metadata.get("usage") or {}
        if isinstance(nested, dict):
            return _coerce_usage(nested)
    return {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}


class GeminiRiskAnalyzer:
    """Gemini 2.5 Flash structured-output analyzer (free tier only)."""

    def __init__(self, settings: Settings) -> None:
        key = settings.gemini_api_key.get_secret_value() if settings.gemini_api_key else ""
        self._settings = settings
        self._llm = ChatGoogleGenerativeAI(
            model=settings.gemini_model,
            google_api_key=key,
            temperature=settings.gemini_temperature,
            max_output_tokens=settings.gemini_max_output_tokens,
            timeout=settings.gemini_timeout_seconds,
            # Gemini 3+ exposes bounded reasoning via thinking_level. "low" is
            # supported by the current Flash model; "minimal" is not.
            thinking_level=settings.gemini_thinking_level,
            # Bound SDK-side retries so a busy free tier cannot stall a run.
            max_retries=2,
        )
        # include_raw keeps the AIMessage (and therefore usage_metadata) so the
        # benchmark can report real token counts instead of zeros.
        self._structured = self._llm.with_structured_output(
            RiskAnalysis, method="json_schema", include_raw=True
        )

    async def analyze(self, redacted_text: str, pii_metadata: dict[str, Any]) -> AnalysisResult:
        prompt = build_prompt(redacted_text, pii_metadata)
        callback = UsageMetadataCallbackHandler()
        result = await self._structured.ainvoke(prompt, config={"callbacks": [callback]})
        raw_message: Any = result
        if isinstance(result, dict):
            parsing_error = result.get("parsing_error")
            if parsing_error is not None:
                if isinstance(parsing_error, BaseException):
                    raise parsing_error
                raise RuntimeError("Structured output parsing failed")
            raw_message = result.get("raw")
            parsed = result.get("parsed")
            analysis = (
                parsed if isinstance(parsed, RiskAnalysis) else RiskAnalysis.model_validate(parsed)
            )
        else:
            analysis = (
                result if isinstance(result, RiskAnalysis) else RiskAnalysis.model_validate(result)
            )
        token_usage = _usage_from_message(raw_message)
        if token_usage["total_tokens"] == 0:
            token_usage = _usage_dict(callback)
        LOGGER.info(
            "gemini_analysis_completed",
            risk_level=analysis.risk_level,
            flag_count=len(analysis.regulatory_flags),
            redacted_chars=len(redacted_text),
            total_tokens=token_usage["total_tokens"],
        )
        return AnalysisResult(
            analysis=analysis,
            prompt=prompt,
            mode="gemini",
            token_usage=token_usage,
        )


class DeterministicRiskAnalyzer:
    """Rule-based offline analyzer used when Gemini is unavailable.

    Produces the same validated schema without any network call or cost. Rules
    operate on redacted text only, so no raw PII can influence the result.
    """

    async def analyze(self, redacted_text: str, pii_metadata: dict[str, Any]) -> AnalysisResult:
        prompt = build_prompt(redacted_text, pii_metadata)
        flags = [name for name, pattern in _FLAG_PATTERNS if pattern.search(redacted_text)]
        counts = pii_metadata.get("entities_found", {})
        sensitive = sum(
            int(count)
            for entity_type, count in counts.items()
            if str(entity_type).upper() in {"CREDIT_CARD", "US_SSN"} and isinstance(count, int)
        )
        total_pii = sum(int(count) for count in counts.values() if isinstance(count, int))

        if len(flags) >= 3 or {"UNAUTHORIZED_FINANCIAL_ADVICE", "DATA_MISHANDLING"} <= set(flags):
            level = "CRITICAL"
        elif flags or sensitive >= 2:
            level = "HIGH"
        elif total_pii > 0:
            level = "MEDIUM"
        else:
            level = "LOW"

        summary = (
            f"Offline deterministic review of the redacted transcript found "
            f"{len(flags)} regulatory flag(s) and {total_pii} redacted PII "
            f"entity occurrence(s)."
        )
        analysis = RiskAnalysis(
            risk_level=level,
            regulatory_flags=flags,
            summary=summary,
            requires_human_review=level in {"HIGH", "CRITICAL"},
        )
        LOGGER.info(
            "deterministic_analysis_completed",
            risk_level=level,
            flag_count=len(flags),
            redacted_chars=len(redacted_text),
        )
        return AnalysisResult(
            analysis=analysis,
            prompt=prompt,
            mode="deterministic_offline",
            token_usage={"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
        )


class AnalysisConfigurationError(RuntimeError):
    """Raised when Gemini is explicitly requested without a usable key."""


def _has_real_key(settings: Settings) -> bool:
    key = settings.gemini_api_key.get_secret_value() if settings.gemini_api_key else ""
    return bool(key) and not key.startswith("replace-with") and len(key) >= 20


def build_analyzer(settings: Settings) -> RiskAnalyzer:
    """Select the analyzer according to ``AGENT_LLM_MODE``."""
    mode = settings.agent_llm_mode
    available = _has_real_key(settings)
    if mode == "gemini" and not available:
        raise AnalysisConfigurationError(
            "AGENT_LLM_MODE=gemini requires a real GEMINI_API_KEY; "
            "use 'auto' or 'deterministic' for offline runs."
        )
    if mode == "deterministic" or (mode == "auto" and not available):
        LOGGER.info("analyzer_selected", mode="deterministic_offline")
        return DeterministicRiskAnalyzer()
    LOGGER.info("analyzer_selected", mode="gemini", model=settings.gemini_model)
    return GeminiRiskAnalyzer(settings)
