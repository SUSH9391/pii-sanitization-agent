from __future__ import annotations

from dataclasses import dataclass

from fastapi.testclient import TestClient

from app.detector import PIIDetectionError, PIIDetector
from app.llm import PIIGuardMiddleware
from app.main import create_app
from app.redactor import RedactionEngine


@dataclass
class RecordingLLMClient:
    calls: list[tuple[str, str | None]]

    def __init__(self) -> None:
        self.calls = []

    def generate(self, prompt: str, system_prompt: str | None = None) -> str:
        self.calls.append((prompt, system_prompt))
        return f"Acknowledged: {prompt}"


class FailingDetector(PIIDetector):
    def detect(self, text: str, score_threshold=None, entities=None):
        raise PIIDetectionError("Simulated spaCy model crash")


def test_health_endpoint() -> None:
    app = create_app(
        PIIGuardMiddleware(
            detector=PIIDetector(),
            redactor=RedactionEngine(),
            llm_client=RecordingLLMClient(),
        )
    )
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "detector_ready": True}


def test_redact_milestone_1_without_llm() -> None:
    llm = RecordingLLMClient()
    app = create_app(
        PIIGuardMiddleware(
            detector=PIIDetector(),
            redactor=RedactionEngine(),
            llm_client=llm,
        )
    )
    client = TestClient(app)
    resp = client.post(
        "/redact",
        json={"text": "Reach Maria Garcia at maria@company.io or +1-202-555-0147."},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "maria@company.io" not in body["sanitized_text"]
    assert "202-555-0147" not in body["sanitized_text"]
    assert "Maria Garcia" not in body["sanitized_text"]
    assert "[EMAIL_1]" in body["sanitized_text"]
    assert "[PHONE_1]" in body["sanitized_text"]
    assert "[PERSON_1]" in body["sanitized_text"]
    assert llm.calls == []  # Never calls LLM on /redact


def test_chat_sends_only_sanitized_text_to_llm() -> None:
    llm = RecordingLLMClient()
    app = create_app(
        PIIGuardMiddleware(
            detector=PIIDetector(),
            redactor=RedactionEngine(),
            llm_client=llm,
        )
    )
    client = TestClient(app)
    raw_prompt = "Please draft a follow-up to John Miller at john.miller@acme.com."
    resp = client.post("/chat", json={"prompt": raw_prompt, "restore_pii": False})

    assert resp.status_code == 200
    body = resp.json()
    assert len(llm.calls) == 1
    sent_prompt, _ = llm.calls[0]
    assert "John Miller" not in sent_prompt
    assert "john.miller@acme.com" not in sent_prompt
    assert "[PERSON_1]" in sent_prompt
    assert "[EMAIL_1]" in sent_prompt
    assert body["restored"] is False
    assert "john.miller@acme.com" not in body["response"]


def test_chat_restores_placeholders_when_requested() -> None:
    llm = RecordingLLMClient()
    app = create_app(
        PIIGuardMiddleware(
            detector=PIIDetector(),
            redactor=RedactionEngine(),
            llm_client=llm,
        )
    )
    client = TestClient(app)
    resp = client.post(
        "/chat",
        json={
            "prompt": "Send invoice to claire@studio.dev.",
            "restore_pii": True,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "claire@studio.dev" not in body["llm_response"]
    assert "claire@studio.dev" in body["response"]
    assert body["restored"] is True


def test_fail_closed_blocks_llm_when_detection_fails() -> None:
    llm = RecordingLLMClient()
    app = create_app(
        PIIGuardMiddleware(
            detector=FailingDetector(),
            redactor=RedactionEngine(),
            llm_client=llm,
        )
    )
    client = TestClient(app)
    resp = client.post(
        "/chat",
        json={"prompt": "My SSN is 123-45-6789."},
    )
    assert resp.status_code == 503
    assert "fail-closed" in resp.json()["detail"].lower()
    assert llm.calls == []  # Critical: raw text never reached the LLM
