from __future__ import annotations

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status

from app.detector import PIIDetectionError, PIIDetector
from app.llm import LLMClientError, OpenAICompatibleLLMClient, PIIGuardMiddleware
from app.models import (
    ChatRequest,
    ChatResponse,
    EntityOut,
    HealthResponse,
    RedactRequest,
    RedactResponse,
)
from app.redactor import RedactionEngine

load_dotenv()


def create_app(middleware: PIIGuardMiddleware | None = None) -> FastAPI:
    app = FastAPI(
        title="Local-First PII Guard",
        description=(
            "Sanitizes PII locally with Microsoft Presidio + spaCy before any prompt "
            "reaches an external LLM. Fails closed if detection fails."
        ),
        version="0.1.0",
    )

    if middleware is None:
        detector = PIIDetector()
        redactor = RedactionEngine()
        llm_client = OpenAICompatibleLLMClient()
        middleware = PIIGuardMiddleware(
            detector=detector,
            redactor=redactor,
            llm_client=llm_client,
        )

    app.state.middleware = middleware

    def get_middleware() -> PIIGuardMiddleware:
        return app.state.middleware

    @app.get("/health", response_model=HealthResponse)
    def health(mw: PIIGuardMiddleware = Depends(get_middleware)) -> HealthResponse:
        try:
            mw.detector.detect("health check", score_threshold=0.9)
            return HealthResponse(status="ok", detector_ready=True)
        except PIIDetectionError:
            return HealthResponse(status="degraded", detector_ready=False)

    @app.post("/redact", response_model=RedactResponse)
    def redact(
        payload: RedactRequest,
        mw: PIIGuardMiddleware = Depends(get_middleware),
    ) -> RedactResponse:
        try:
            result = mw.sanitize(
                text=payload.text,
                score_threshold=payload.score_threshold,
                entities=payload.entities,
            )
        except PIIDetectionError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"PII detection failed (fail-closed): {exc}",
            ) from exc

        return RedactResponse(
            sanitized_text=result.sanitized_text,
            entities=[
                EntityOut(
                    entity_type=e.entity_type,
                    placeholder=e.placeholder,
                    start=e.start,
                    end=e.end,
                    score=e.score,
                )
                for e in result.entities
            ],
            entity_counts=result.entity_counts,
        )

    @app.post("/chat", response_model=ChatResponse)
    def chat(
        payload: ChatRequest,
        mw: PIIGuardMiddleware = Depends(get_middleware),
    ) -> ChatResponse:
        try:
            result = mw.chat(
                prompt=payload.prompt,
                system_prompt=payload.system_prompt,
                restore_pii=payload.restore_pii,
                score_threshold=payload.score_threshold,
            )
        except PIIDetectionError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"PII detection failed; LLM request blocked (fail-closed): {exc}",
            ) from exc
        except LLMClientError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=str(exc),
            ) from exc

        return ChatResponse(
            sanitized_prompt=result.sanitized_prompt,
            llm_response=result.llm_response,
            response=result.response,
            restored=result.restored,
            entities=[
                EntityOut(
                    entity_type=e.entity_type,
                    placeholder=e.placeholder,
                    start=e.start,
                    end=e.end,
                    score=e.score,
                )
                for e in result.entities
            ],
            entity_counts=result.entity_counts,
        )

    return app


app = create_app()
