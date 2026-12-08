"""Presidio-backed deterministic detection and redaction.

Design invariants:
* Only accepted, non-overlapping spans are replaced, in source order.
* Response metadata contains entity types, counts, offsets, scores and opaque
  placeholder tokens; it never contains the matched values.
* A single lock serializes analyzer/anonymizer use so placeholder numbering is
  deterministic under concurrent MCP calls.
"""

from __future__ import annotations

import re
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from contracts.enums import RedactionStyle
from contracts.pii import (
    DetectPiiRequest,
    DetectPiiResponse,
    PiiFinding,
    PiiMetadata,
)
from core.config import Settings
from core.logging import get_logger
from presidio_analyzer import (
    AnalyzerEngine,
    EntityRecognizer,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from presidio_anonymizer.entities import (
    RecognizerResult as AnonymizerRecognizerResult,
)
from pydantic import ValidationError

from mcp_servers.common.errors import InvalidToolInputError, describe_validation_error

LOGGER = get_logger(__name__)
_LAST_FOUR_ENTITIES = frozenset({"CREDIT_CARD", "US_SSN", "PHONE_NUMBER"})
_MAX_PLACEHOLDER_LENGTH = 256

# Presidio's phone recognizer scores context-free NANP numbers below the
# configured threshold. A supplementary pattern keeps common US/international
# formats covered even when the transcript omits words like "phone" or "call".
_PHONE_PATTERN = Pattern(
    name="phone_number_without_context",
    regex=(
        r"(?<!\d)(?:\+?1[\s.-]?)?"
        r"(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"
    ),
    score=0.75,
)

# spaCy's small English model occasionally labels a two-token introduction
# ("This is Morgan Ellis") as ORGANIZATION. A context-anchored recognizer
# covers introductions without turning every capitalised pair into PII.
_NAME_WORD = r"[A-Z][A-Za-z]*(?:[-'\u2019][A-Z][a-z]+)*"
_INTRO_NAME_RE = re.compile(
    rf"\b(?:[Tt]his is|[Mm]y name is|[Ii] am|[Ii]'m|[Cc]all me)\s+"
    rf"(?P<name>{_NAME_WORD}(?:\s+{_NAME_WORD}){{0,2}})"
)
_NON_NAME_HEADS = frozenset(
    {
        "a",
        "agent",
        "an",
        "advisor",
        "adviser",
        "billing",
        "compliance",
        "customer",
        "department",
        "his",
        "her",
        "my",
        "not",
        "office",
        "our",
        "representative",
        "sales",
        "service",
        "services",
        "support",
        "team",
        "that",
        "the",
        "their",
        "this",
        "your",
    }
)
_ORGANIZATION_TAILS = frozenset(
    {
        "agency",
        "advisors",
        "advisers",
        "association",
        "bank",
        "capital",
        "center",
        "centre",
        "company",
        "corp",
        "corporation",
        "department",
        "division",
        "fund",
        "group",
        "inc",
        "investments",
        "llc",
        "office",
        "partners",
        "securities",
        "service",
        "services",
        "support",
        "team",
    }
)


class _IntroNameRecognizer(EntityRecognizer):
    """Detect self-introductions that the NER model labels as organizations."""

    def __init__(self, language: str) -> None:
        super().__init__(
            supported_entities=["PERSON"],
            name="IntroNameRecognizer",
            supported_language=language,
        )

    def load(self) -> None:
        """No model assets are required for the regex-backed recognizer."""

    def analyze(
        self, text: str, entities: list[str], nlp_artifacts: object = None
    ) -> list[RecognizerResult]:
        if "PERSON" not in entities:
            return []
        results: list[RecognizerResult] = []
        for match in _INTRO_NAME_RE.finditer(text):
            name = match.group("name")
            words = name.split()
            if not words:
                continue
            if words[0].lower() in _NON_NAME_HEADS:
                continue
            if words[-1].lower() in _ORGANIZATION_TAILS:
                continue
            start, end = match.span("name")
            # A fourth capitalised token means the full span is more likely an
            # organisation or product name, so leave it to the NER model.
            if re.match(r"\s+[A-Z][a-z]", text[end:]):
                continue
            results.append(
                RecognizerResult(
                    entity_type="PERSON",
                    start=start,
                    end=end,
                    score=0.95,
                )
            )
        return results


@dataclass(slots=True)
class _Engines:
    analyzer: AnalyzerEngine
    anonymizer: AnonymizerEngine


@dataclass(slots=True)
class _RedactionPlan:
    findings: list[PiiFinding] = field(default_factory=list)
    replacements: dict[str, list[str]] = field(default_factory=dict)
    counts: Counter[str] = field(default_factory=Counter)


class PiiRedactorService:
    """Lazily initializes the spaCy/Presidio stack, then reuses it."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._lock = threading.Lock()
        self._engines: _Engines | None = None
        self._ready = False
        self._warm_up_thread: threading.Thread | None = None
        self._warm_up_error: str | None = None

    @property
    def is_ready(self) -> bool:
        return self._ready

    @property
    def warm_up_state(self) -> str:
        """Readiness detail; deliberately lock-free so /readyz never blocks."""
        if self._ready:
            return "ready"
        if self._warm_up_error is not None:
            return "failed"
        if self._warm_up_thread is None:
            return "not_started"
        return "warming"

    @property
    def warm_up_error(self) -> str | None:
        """Exception type from a failed warm-up, never a message or input."""
        return self._warm_up_error

    def start_warm_up(self) -> None:
        """Load Presidio/spaCy in the background during process startup.

        FastMCP's ``lifespan`` callback runs once per MCP session, not when the
        ASGI app starts, so readiness cannot depend on it. A daemon thread lets
        uvicorn bind immediately while /readyz reports progress until the model
        is usable.
        """
        with self._lock:
            if self._warm_up_thread is not None:
                return
            thread = threading.Thread(
                target=self._warm_up_worker,
                name="pii-warm-up",
                daemon=True,
            )
            self._warm_up_thread = thread
        thread.start()

    def _warm_up_worker(self) -> None:
        try:
            self.warm_up()
        except Exception as exc:
            self._warm_up_error = type(exc).__name__
            LOGGER.error(
                "pii_engine_warm_up_failed",
                error_type=type(exc).__name__,
                model=self._settings.spacy_model,
            )
            return
        LOGGER.info(
            "pii_engine_warmed",
            model=self._settings.spacy_model,
            entity_types=self._settings.pii_entity_list,
            redaction_style=self._settings.pii_redaction_style,
        )

    def warm_up(self) -> None:
        with self._lock:
            engines = self._ensure_engines()
            # Force model inference once so the first real call is not penalized
            # and a broken model fails readiness instead of a customer request.
            engines.analyzer.analyze(
                text="Synthetic warm-up sentence with no real personal data.",
                language=self._settings.pii_language,
                entities=self._settings.pii_entity_list,
                score_threshold=self._settings.pii_score_threshold,
            )
            self._warm_up_error = None
            self._ready = True

    def detect_and_mask(self, text: str) -> DetectPiiResponse:
        try:
            request = DetectPiiRequest(text=text)
        except ValidationError as exc:
            raise InvalidToolInputError(f"Invalid text: {describe_validation_error(exc)}") from exc

        with self._lock:
            engines = self._ensure_engines()
            analyzer_results = engines.analyzer.analyze(
                text=request.text,
                language=self._settings.pii_language,
                entities=self._settings.pii_entity_list,
                score_threshold=self._settings.pii_score_threshold,
            )
            selected = self._resolve_overlaps(analyzer_results, len(request.text))
            plan = self._build_plan(selected, request.text)
            operators = self._build_operators(plan)
            anonymizer_results = [
                AnonymizerRecognizerResult(
                    entity_type=item.entity_type,
                    start=item.start,
                    end=item.end,
                    score=item.score,
                )
                for item in selected
            ]
            result = engines.anonymizer.anonymize(
                text=request.text,
                analyzer_results=anonymizer_results,
                operators=operators,
                merge_entities_with_spaces=False,
            )
            # A successful live call proves the engine is usable even if the
            # background warm-up previously failed transiently.
            self._warm_up_error = None
            self._ready = True

        style = RedactionStyle(self._settings.pii_redaction_style)
        metadata = PiiMetadata(
            entities_found=dict(plan.counts),
            findings=plan.findings,
            redaction_style=style,
        )
        return DetectPiiResponse(
            redacted_text=result.text,
            entities_found=metadata.entities_found,
            pii_metadata=metadata,
            language=self._settings.pii_language,
            redaction_style=style,
            analyzer_engine="presidio",
        )

    def _ensure_engines(self) -> _Engines:
        if self._engines is not None:
            return self._engines
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [
                    {
                        "lang_code": self._settings.pii_language,
                        "model_name": self._settings.spacy_model,
                    }
                ],
            }
        )
        nlp_engine = provider.create_engine()
        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(
            languages=[self._settings.pii_language],
            nlp_engine=nlp_engine,
        )
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="PHONE_NUMBER",
                name="UsPhonePatternRecognizer",
                supported_language=self._settings.pii_language,
                patterns=[_PHONE_PATTERN],
            )
        )
        registry.add_recognizer(_IntroNameRecognizer(self._settings.pii_language))
        analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            registry=registry,
            supported_languages=[self._settings.pii_language],
            default_score_threshold=self._settings.pii_score_threshold,
        )
        self._engines = _Engines(
            analyzer=analyzer,
            anonymizer=AnonymizerEngine(),  # type: ignore[no-untyped-call]
        )
        return self._engines

    def _resolve_overlaps(
        self, results: list[RecognizerResult], text_length: int
    ) -> list[RecognizerResult]:
        """Deduplicate analyzers and keep a deterministic non-overlapping set."""
        allowed = set(self._settings.pii_entity_list)
        deduped: dict[tuple[str, int, int], RecognizerResult] = {}
        for result in results:
            if result.entity_type not in allowed:
                continue
            if result.start < 0 or result.end > text_length or result.end <= result.start:
                continue
            key = (result.entity_type, result.start, result.end)
            current = deduped.get(key)
            if current is None or result.score > current.score:
                deduped[key] = result

        ordered = sorted(
            deduped.values(),
            key=lambda item: (
                item.start,
                -(item.end - item.start),
                -item.score,
                item.entity_type,
            ),
        )
        selected: list[RecognizerResult] = []
        last_end = -1
        for result in ordered:
            if result.start < last_end:
                continue
            selected.append(result)
            last_end = result.end
        return selected

    def _build_plan(self, selected: list[RecognizerResult], text: str) -> _RedactionPlan:
        style = RedactionStyle(self._settings.pii_redaction_style)
        plan = _RedactionPlan()
        counters: defaultdict[str, int] = defaultdict(int)
        for result in selected:
            counters[result.entity_type] += 1
            token = f"<{result.entity_type}_{counters[result.entity_type]}>"
            plan.counts[result.entity_type] += 1
            replacement = (
                self._masked_value(result, text) if style is RedactionStyle.MASK else token
            )
            plan.replacements.setdefault(result.entity_type, []).append(replacement)
            metadata = result.recognition_metadata or {}
            recognizer_name = str(metadata.get("recognizer_name", "unknown"))
            plan.findings.append(
                PiiFinding(
                    entity_type=result.entity_type,
                    placeholder=token[:_MAX_PLACEHOLDER_LENGTH],
                    start_offset=result.start,
                    end_offset=result.end,
                    score=round(float(result.score), 3),
                    recognizer_name=recognizer_name[:256],
                )
            )
        return plan

    def _masked_value(self, result: RecognizerResult, text: str) -> str:
        # The span is read only to preserve the conventional last four
        # characters for high-entropy identifiers; it is never logged.
        length = max(1, result.end - result.start)
        if result.entity_type in _LAST_FOUR_ENTITIES and length > 4:
            return ("*" * (length - 4)) + text[result.start : result.end][-4:]
        return "*" * length

    @staticmethod
    def _build_operators(plan: _RedactionPlan) -> dict[str, OperatorConfig]:
        operators: dict[str, OperatorConfig] = {}
        for entity_type, replacements in plan.replacements.items():
            iterator = iter(replacements)

            def replace(
                _value: str,
                _iterator: Any = iterator,
                _entity: str = entity_type,
            ) -> str:
                try:
                    return str(next(_iterator))
                except StopIteration:
                    # Presidio may merge adjacent spans; never crash or echo the
                    # matched value if it asks for one more replacement.
                    return f"<{_entity}>"

            operators[entity_type] = OperatorConfig("custom", {"lambda": replace})
        return operators
