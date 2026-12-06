from __future__ import annotations

from dataclasses import dataclass, field

from app.detector import DetectedSpan

ENTITY_PREFIX_MAP: dict[str, str] = {
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "IN_PHONE": "PHONE",
    "PERSON": "PERSON",
    "LOCATION": "ADDRESS",
    "STREET_ADDRESS": "ADDRESS",
    "CREDIT_CARD": "CREDIT_CARD",
    "IBAN_CODE": "IBAN",
    "US_BANK_NUMBER": "BANK_ACCOUNT",
    "US_SSN": "SSN",
    "IN_PAN": "PAN",
    "IN_AADHAAR": "AADHAAR",
    "IN_IFSC": "IFSC",
    "IN_UPI": "UPI",
}


@dataclass(frozen=True)
class RedactedEntity:
    entity_type: str
    placeholder: str
    start: int
    end: int
    score: float


@dataclass(frozen=True)
class RedactionResult:
    sanitized_text: str
    entities: list[RedactedEntity] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)

    @property
    def entity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for entity in self.entities:
            counts[entity.entity_type] = counts.get(entity.entity_type, 0) + 1
        return counts


class RedactionEngine:
    """Replaces detected PII spans with deterministic placeholders like [EMAIL_1]."""

    def redact(self, text: str, spans: list[DetectedSpan]) -> RedactionResult:
        if not text or not spans:
            return RedactionResult(sanitized_text=text, entities=[], mapping={})

        ordered = sorted(spans, key=lambda s: s.start)
        counters: dict[str, int] = {}
        value_to_placeholder: dict[tuple[str, str], str] = {}
        placeholder_to_value: dict[str, str] = {}
        redacted_entities: list[RedactedEntity] = []

        chunks: list[str] = []
        cursor = 0

        for span in ordered:
            if span.start < cursor:
                continue
            prefix = ENTITY_PREFIX_MAP.get(span.entity_type, span.entity_type)
            cache_key = (prefix, span.text)
            if cache_key in value_to_placeholder:
                placeholder = value_to_placeholder[cache_key]
            else:
                while True:
                    counters[prefix] = counters.get(prefix, 0) + 1
                    candidate = f"[{prefix}_{counters[prefix]}]"
                    if candidate not in text:
                        placeholder = candidate
                        break
                value_to_placeholder[cache_key] = placeholder
                placeholder_to_value[placeholder] = span.text

            chunks.append(text[cursor : span.start])
            chunks.append(placeholder)
            cursor = span.end

            redacted_entities.append(
                RedactedEntity(
                    entity_type=span.entity_type,
                    placeholder=placeholder,
                    start=span.start,
                    end=span.end,
                    score=span.score,
                )
            )

        chunks.append(text[cursor:])
        return RedactionResult(
            sanitized_text="".join(chunks),
            entities=redacted_entities,
            mapping=placeholder_to_value,
        )

    @staticmethod
    def restore(text: str, mapping: dict[str, str]) -> str:
        """Restore placeholders in an LLM response using the local-only mapping."""
        if not text or not mapping:
            return text
        restored = text
        # Replace longer placeholders first to avoid partial prefix collisions (e.g. [EMAIL_1] vs [EMAIL_10]).
        for placeholder in sorted(mapping.keys(), key=len, reverse=True):
            restored = restored.replace(placeholder, mapping[placeholder])
        return restored
