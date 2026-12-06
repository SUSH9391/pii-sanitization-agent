# Swagger Docs Tutorial Video — Local-First PII Guard (60s, 1920×1080)

1. **0–8s — Start Server & Open `/docs`:** Launch `uvicorn app.main:app --reload` and open Swagger UI (`GET /health`, `POST /redact`, `POST /chat`).
2. **8–22s — `POST /redact` Request & Real `200 OK` Response:** Paste Indian PII body (`+91 98765 43210`, `ABCDE1234F`, `rahul@okicici`), click **Execute**, inspect `sanitized_text` + `entities` + honest NER miss on `Rahul Sharma`.
3. **22–34s — Edge Case 1 (Placeholder Collision):** Paste `[EMAIL_1]` injection + duplicate `alice@example.com`; show `[EMAIL_1]` untouched and real email mapped to `[EMAIL_2]`.
4. **34–48s — `POST /chat` (`restore_pii: true`):** Compare `sanitized_prompt` (sent to AI), `llm_response` (placeholders only), and `response` (restored locally).
5. **48–60s — Edge Case 2 (Fail-Closed `503` & Validation `422`):** Show `503 Service Unavailable` blocking the AI call on detector failure, plus `422` on empty input.
