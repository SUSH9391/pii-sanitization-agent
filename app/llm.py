from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol

import httpx

from app.detector import PIIDetectionError, PIIDetector
from app.redactor import RedactedEntity, RedactionEngine, RedactionResult


class LLMClientError(RuntimeError):
    """Raised when the upstream LLM API fails or is misconfigured."""


class LLMClient(Protocol):
    def generate(self, prompt: str, system_prompt: str | None = None) -> str:
        ...


class OpenAICompatibleLLMClient:
    """HTTP client for Groq or any OpenAI-compatible chat completions endpoint."""

    def __init__(
        self,
        api_key: str | None = None,
        api_base: str | None = None,
        model: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.api_key = api_key or os.getenv("GROQ_API_KEY") or os.getenv("LLM_API_KEY")
        self.api_base = (
            api_base
            or os.getenv("LLM_API_BASE")
            or "https://api.groq.com/openai/v1"
        ).rstrip("/")
        self.model = model or os.getenv("LLM_MODEL") or "llama-3.1-8b-instant"
        self.timeout = timeout

    def generate(self, prompt: str, system_prompt: str | None = None) -> str:
        if not self.api_key:
            raise LLMClientError(
                "LLM API key is not configured. Set GROQ_API_KEY or LLM_API_KEY."
            )

        messages: list[dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        url = f"{self.api_base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
        }

        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
        except httpx.HTTPError as exc:
            raise LLMClientError(f"Upstream LLM request failed: {exc}") from exc

        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMClientError(f"Unexpected LLM response format: {data}") from exc


@dataclass(frozen=True)
class GuardChatResult:
    sanitized_prompt: str
    llm_response: str
    response: str
    restored: bool
    entities: list[RedactedEntity]
    entity_counts: dict[str, int]


class PIIGuardMiddleware:
    """
    Fail-closed middleware ensuring raw user text never leaves the application
    before local PII detection and redaction.
    """

    def __init__(
        self,
        detector: PIIDetector,
        redactor: RedactionEngine,
        llm_client: LLMClient | None = None,
    ) -> None:
        self.detector = detector
        self.redactor = redactor
        self.llm_client = llm_client

    def sanitize(
        self,
        text: str,
        score_threshold: float | None = None,
        entities: list[str] | None = None,
    ) -> RedactionResult:
        try:
            spans = self.detector.detect(
                text=text,
                score_threshold=score_threshold,
                entities=entities,
            )
            return self.redactor.redact(text=text, spans=spans)
        except PIIDetectionError:
            raise
        except Exception as exc:
            raise PIIDetectionError(f"Redaction failed closed: {exc}") from exc

    def chat(
        self,
        prompt: str,
        system_prompt: str | None = None,
        restore_pii: bool = False,
        score_threshold: float | None = None,
    ) -> GuardChatResult:
        # Step 1 & 2: Detect and redact locally. Any failure raises PIIDetectionError
        # before the LLM client is ever touched (fail-closed).
        prompt_redaction = self.sanitize(prompt, score_threshold=score_threshold)

        sanitized_system: str | None = None
        if system_prompt:
            system_redaction = self.sanitize(system_prompt, score_threshold=score_threshold)
            sanitized_system = system_redaction.sanitized_text

        if self.llm_client is None:
            raise LLMClientError("No LLM client configured.")

        # Step 3: Only sanitized text leaves the application.
        llm_response = self.llm_client.generate(
            prompt=prompt_redaction.sanitized_text,
            system_prompt=sanitized_system,
        )

        # Step 4: Optional local restoration of placeholders.
        final_response = (
            self.redactor.restore(llm_response, prompt_redaction.mapping)
            if restore_pii
            else llm_response
        )

        return GuardChatResult(
            sanitized_prompt=prompt_redaction.sanitized_text,
            llm_response=llm_response,
            response=final_response,
            restored=restore_pii,
            entities=prompt_redaction.entities,
            entity_counts=prompt_redaction.entity_counts,
        )
