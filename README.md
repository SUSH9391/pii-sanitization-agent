# Local-First PII Guard

## Demo Video

<video src="https://github.com/user-attachments/assets/a659d2f7-a210-4f71-867f-c545dfa4beb6" controls width="100%"></video>

> **Watch:** [Swagger Docs Tutorial Video](https://github.com/user-attachments/assets/a659d2f7-a210-4f71-867f-c545dfa4beb6) · **Preview:** [Dashboard Image (`portfolio-dashboard.jpg`)](portfolio-dashboard.jpg)

A local-first PII detection and redaction gateway built with **FastAPI**, **Microsoft Presidio**, and **spaCy**.

**Core guarantee:** Raw user text never leaves the application before local PII detection and redaction. If PII detection fails for any reason, the middleware **fails closed** (blocks the LLM request with HTTP `503`) rather than forwarding unprocessed text.

## Architecture

```text
Client
  |
  v
FastAPI (/redact, /chat)
  |
  v
PII Detection (Presidio + spaCy en_core_web_sm + Street Address Recognizer)
  |
  v
Redaction Engine ([EMAIL_1], [PERSON_1], [PHONE_1], [ADDRESS_1], [CREDIT_CARD_1], ...)
  |
  v
Sanitized Prompt
  |
  v
External LLM API (Groq / OpenAI-compatible)
  |
  v
Optional Local Placeholder Restoration -> Response
```

## Project Structure

- `app/detector.py` — `PIIDetector` using Presidio `AnalyzerEngine` + `en_core_web_sm` + custom street/P.O. Box recognizer, with overlap resolution and `PIIDetectionError` for fail-closed handling.
- `app/redactor.py` — `RedactionEngine` replacing detected spans with deterministic placeholders (`[EMAIL_1]`, `[PHONE_1]`, etc.) and supporting local `restore()`.
- `app/llm.py` — `OpenAICompatibleLLMClient` (Groq default) and `PIIGuardMiddleware` enforcing sanitize-before-send and fail-closed behavior.
- `app/main.py` & `app/models.py` — FastAPI application exposing `GET /health`, `POST /redact`, and `POST /chat`.
- `tests/` — Pytest suite verifying detection, redaction, restoration, `/redact` isolation, `/chat` outbound payload sanitization, and fail-closed blocking.
- `eval/` — Labelled test dataset (`eval/dataset.json`) and precision/recall/F1 evaluator (`eval/evaluate.py`).

## Quickstart (Local)

```bash
uv sync
uv run python -m spacy download en_core_web_sm
uv run uvicorn app.main:app --reload
```

### Milestone 1: Redact Without Calling an LLM

```bash
curl -X POST http://127.0.0.1:8000/redact \
  -H "Content-Type: application/json" \
  -d '{"text": "Contact Alice Johnson at alice@example.com or (415) 555-0192."}'
```

### Chat With Sanitized Prompt (+ Optional Restoration)

Set `GROQ_API_KEY` (or `LLM_API_KEY` + `LLM_API_BASE` + `LLM_MODEL`) in `.env`, then:

```bash
curl -X POST http://127.0.0.1:8000/chat \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Draft a reply to Alice Johnson at alice@example.com.", "restore_pii": true}'
```

## Testing

```bash
uv run pytest -v
```

## Evaluation & Known Limitations

Run the labelled evaluation suite:

```bash
uv run python -m eval.evaluate
```

On the 15-sample benchmark (`eval/dataset.json`):
- **Overall:** Precision `0.952`, Recall `0.800`, F1 `0.870` (`TP=20, FP=1, FN=5`)
- **Limitations demonstrated:** Presidio + `en_core_web_sm` does not guarantee complete PII protection. For example, city names like `Austin` can be misclassified as `PERSON`, short/local phone numbers like `555-0199` or non-standard lowercase addresses/names can be missed, and placeholder SSNs (`123-45-6789`) are filtered by Presidio's SSN validation rules.

## Docker

```bash
docker build -t local-pii-guard .
docker run -p 8000:8000 --env-file .env local-pii-guard
```
