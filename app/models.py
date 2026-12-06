from __future__ import annotations

from pydantic import BaseModel, Field


class RedactRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Raw text to inspect and redact locally.")
    score_threshold: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Optional Presidio confidence threshold override (0.0 to 1.0).",
    )
    entities: list[str] | None = Field(
        default=None,
        description="Optional list of Presidio entity types to detect.",
    )


class EntityOut(BaseModel):
    entity_type: str
    placeholder: str
    start: int
    end: int
    score: float


class RedactResponse(BaseModel):
    sanitized_text: str
    entities: list[EntityOut]
    entity_counts: dict[str, int]


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, description="User prompt to sanitize before LLM call.")
    system_prompt: str | None = Field(
        default=None,
        description="Optional system prompt (also sanitized locally before sending).",
    )
    restore_pii: bool = Field(
        default=False,
        description="If true, restore placeholders in the LLM response locally.",
    )
    score_threshold: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Optional Presidio confidence threshold override (0.0 to 1.0).",
    )


class ChatResponse(BaseModel):
    sanitized_prompt: str
    llm_response: str
    response: str
    restored: bool
    entities: list[EntityOut]
    entity_counts: dict[str, int]


class HealthResponse(BaseModel):
    status: str
    detector_ready: bool
