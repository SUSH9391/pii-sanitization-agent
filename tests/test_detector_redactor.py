from __future__ import annotations

import pytest

from app.detector import DetectedSpan, PIIDetector
from app.redactor import RedactionEngine


@pytest.fixture(scope="module")
def detector() -> PIIDetector:
    return PIIDetector()


@pytest.fixture
def redactor() -> RedactionEngine:
    return RedactionEngine()


def test_detects_email_phone_person_address_and_financial(detector: PIIDetector, redactor: RedactionEngine) -> None:
    text = (
        "Contact Alice Johnson at alice.johnson@example.com or (415) 555-0192. "
        "Ship to 742 Evergreen Terrace, Springfield, IL 62704. "
        "Card: 4532-0151-1283-0366."
    )
    spans = detector.detect(text)
    result = redactor.redact(text, spans)

    assert "alice.johnson@example.com" not in result.sanitized_text
    assert "415" not in result.sanitized_text
    assert "555-0192" not in result.sanitized_text
    assert "Alice Johnson" not in result.sanitized_text
    assert "742 Evergreen Terrace" not in result.sanitized_text
    assert "4532-0151-1283-0366" not in result.sanitized_text

    assert "[EMAIL_1]" in result.sanitized_text
    assert "[PHONE_1]" in result.sanitized_text
    assert "[PERSON_1]" in result.sanitized_text
    assert "[ADDRESS_1]" in result.sanitized_text
    assert "[CREDIT_CARD_1]" in result.sanitized_text


def test_duplicate_entities_share_same_placeholder(redactor: RedactionEngine) -> None:
    text = "Email bob@acme.org first, then cc bob@acme.org and jane@acme.org."
    spans = [
        DetectedSpan("EMAIL_ADDRESS", 6, 18, 1.0, "bob@acme.org"),
        DetectedSpan("EMAIL_ADDRESS", 34, 46, 1.0, "bob@acme.org"),
        DetectedSpan("EMAIL_ADDRESS", 51, 64, 1.0, "jane@acme.org"),
    ]
    result = redactor.redact(text, spans)

    assert result.sanitized_text == "Email [EMAIL_1] first, then cc [EMAIL_1] and [EMAIL_2]."
    assert result.mapping == {
        "[EMAIL_1]": "bob@acme.org",
        "[EMAIL_2]": "jane@acme.org",
    }


def test_restore_handles_double_digit_placeholders(redactor: RedactionEngine) -> None:
    mapping = {f"[EMAIL_{i}]": f"user{i}@example.com" for i in range(1, 12)}
    llm_reply = "Sent to [EMAIL_1] and [EMAIL_10] and [EMAIL_11]."
    restored = redactor.restore(llm_reply, mapping)

    assert restored == "Sent to user1@example.com and user10@example.com and user11@example.com."
