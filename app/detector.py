from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider


class PIIDetectionError(RuntimeError):
    """Raised when local PII detection fails; callers must fail closed."""


DEFAULT_ENTITIES: tuple[str, ...] = (
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "IN_PHONE",
    "PERSON",
    "LOCATION",
    "STREET_ADDRESS",
    "CREDIT_CARD",
    "IBAN_CODE",
    "US_BANK_NUMBER",
    "US_SSN",
    "IN_PAN",
    "IN_AADHAAR",
    "IN_IFSC",
    "IN_UPI",
)


@dataclass(frozen=True)
class DetectedSpan:
    entity_type: str
    start: int
    end: int
    score: float
    text: str


def _build_street_address_recognizer() -> PatternRecognizer:
    """Custom recognizer for US/international street addresses that spaCy NER often misses."""
    patterns = [
        Pattern(
            name="street_address_pattern",
            regex=(
                r"\b\d{1,6}\s+(?:[A-Z][a-zA-Z0-9.'-]+\s+){1,4}"
                r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|"
                r"Court|Ct|Way|Place|Pl|Terrace|Ter|Parkway|Pkwy)\.?"
                r"(?:,?\s*(?:Apt|Suite|Ste|Unit|#)\s*[A-Za-z0-9-]+)?"
                r"(?:,\s*[A-Z][a-zA-Z\s]+,\s*[A-Z]{2}\s*\d{5}(?:-\d{4})?)?\b"
            ),
            score=0.75,
        ),
        Pattern(
            name="po_box_pattern",
            regex=r"\bP\.?O\.?\s*Box\s+\d{1,6}\b",
            score=0.75,
        ),
    ]
    return PatternRecognizer(
        supported_entity="STREET_ADDRESS",
        patterns=patterns,
        context=["address", "live", "lives", "ship", "shipping", "billing", "street", "residence"],
    )


def _build_indian_recognizers() -> list[PatternRecognizer]:
    """Custom recognizers for Indian PII formats (PAN, Aadhaar, IFSC, UPI, +91 mobile)."""
    pan = PatternRecognizer(
        supported_entity="IN_PAN",
        patterns=[
            Pattern(
                name="in_pan_pattern",
                regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
                score=0.85,
            )
        ],
        context=["pan", "permanent account", "tax", "income tax"],
    )
    aadhaar = PatternRecognizer(
        supported_entity="IN_AADHAAR",
        patterns=[
            Pattern(
                name="in_aadhaar_pattern",
                regex=r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b",
                score=0.5,
            )
        ],
        context=["aadhaar", "aadhar", "uidai", "uid", "kyc"],
    )
    ifsc = PatternRecognizer(
        supported_entity="IN_IFSC",
        patterns=[
            Pattern(
                name="in_ifsc_pattern",
                regex=r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
                score=0.85,
            )
        ],
        context=["ifsc", "bank", "branch", "neft", "rtgs", "imps"],
    )
    upi = PatternRecognizer(
        supported_entity="IN_UPI",
        patterns=[
            Pattern(
                name="in_upi_pattern",
                regex=(
                    r"\b[a-zA-Z0-9._-]{2,}@(?:okicici|okhdfcbank|okaxis|oksbi|"
                    r"ybl|ibl|axl|paytm|upi|apl|icici|hdfcbank|sbi|axisbank)\b"
                ),
                score=0.9,
            )
        ],
        context=["upi", "vpa", "pay", "payment", "gpay", "phonepe", "paytm"],
    )
    in_phone = PatternRecognizer(
        supported_entity="IN_PHONE",
        patterns=[
            Pattern(
                name="in_mobile_pattern",
                regex=r"(?<![0-9A-Za-z])(?:\+91[\s-]?|0)?[6-9][0-9]{4}[\s-]?[0-9]{5}\b",
                score=0.7,
            )
        ],
        context=["phone", "mobile", "call", "whatsapp", "contact", "tel"],
    )
    return [pan, aadhaar, ifsc, upi, in_phone]


def _resolve_overlaps(results: Iterable[RecognizerResult]) -> list[RecognizerResult]:
    """Select non-overlapping spans, preferring higher score, then longer span."""
    ordered = sorted(
        results,
        key=lambda r: (-r.score, -(r.end - r.start), r.start),
    )
    kept: list[RecognizerResult] = []
    for candidate in ordered:
        overlaps = any(
            not (candidate.end <= existing.start or candidate.start >= existing.end)
            for existing in kept
        )
        if not overlaps:
            kept.append(candidate)
    return sorted(kept, key=lambda r: r.start)


class PIIDetector:
    """Local-first PII detector backed by Microsoft Presidio and spaCy."""

    def __init__(
        self,
        model_name: str = "en_core_web_sm",
        entities: tuple[str, ...] = DEFAULT_ENTITIES,
        score_threshold: float = 0.35,
    ) -> None:
        self.model_name = model_name
        self.entities = list(entities)
        self.score_threshold = score_threshold
        self._analyzer: AnalyzerEngine | None = None

    def _get_analyzer(self) -> AnalyzerEngine:
        if self._analyzer is None:
            try:
                configuration = {
                    "nlp_engine_name": "spacy",
                    "models": [{"lang_code": "en", "model_name": self.model_name}],
                }
                provider = NlpEngineProvider(nlp_configuration=configuration)
                nlp_engine = provider.create_engine()
                analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
                analyzer.registry.add_recognizer(_build_street_address_recognizer())
                for recognizer in _build_indian_recognizers():
                    analyzer.registry.add_recognizer(recognizer)
                self._analyzer = analyzer
            except (Exception, SystemExit) as exc:
                raise PIIDetectionError(f"Failed to initialize Presidio analyzer: {exc}") from exc
        return self._analyzer

    def detect(
        self,
        text: str,
        score_threshold: float | None = None,
        entities: list[str] | None = None,
    ) -> list[DetectedSpan]:
        if not text:
            return []
        threshold = self.score_threshold if score_threshold is None else score_threshold
        target_entities = self.entities if entities is None else entities
        try:
            analyzer = self._get_analyzer()
            raw_results = analyzer.analyze(
                text=text,
                language="en",
                entities=target_entities,
                score_threshold=threshold,
            )
            resolved = _resolve_overlaps(raw_results)
            return [
                DetectedSpan(
                    entity_type=r.entity_type,
                    start=r.start,
                    end=r.end,
                    score=round(float(r.score), 4),
                    text=text[r.start : r.end],
                )
                for r in resolved
            ]
        except PIIDetectionError:
            raise
        except Exception as exc:
            raise PIIDetectionError(f"PII detection failed: {exc}") from exc
