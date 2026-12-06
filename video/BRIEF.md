---
workflow: faceless-explainer
flow: automation
storyboard: yes
message: "Raw user text never leaves your app before local PII redaction—and if detection fails, it fails closed."
angle: deep-dive
destination: youtube
aspect: 16:9
length: 60s
language: en
audience: developers-and-security-engineers
---

# Local-First PII Guard — Deep-Dive Security & Evaluation Breakdown

## Intent
A 60-second, 1920x1080 technical explainer breaking down the Local-First PII Guard architecture:
1. Why raw prompts must never leave the machine before local Presidio + spaCy redaction.
2. Live `/redact` & `/chat` flow with deterministic, collision-safe placeholders (`[EMAIL_1]`, `[PAN_1]`, `[UPI_1]`) and optional local restoration.
3. Fail-closed security guarantee: proving 0 outbound HTTP calls (`503 Service Unavailable`) when detection or initialization fails.
4. Honest evaluation on 30 labelled samples: Exact Match (Precision 83.3%, Recall 78.9%, F1 81.1%) vs. Relaxed Match (Precision 96.3%, Recall 91.2%, F1 93.7%), plus real-world limitations and latency (21ms p50 short, 77ms p50 long).

## Customizations
- Dark security-terminal aesthetic (`#090D16` background, `#10B981` emerald for sanitized/safe, `#EF4444` crimson for raw PII & fail-closed blocks, `#38BDF8` sky for architecture & metrics).
- System-safe font stack (`Inter` / `Segoe UI` / `JetBrains Mono` / `monospace`) or local `@font-face` if needed—note `hyperframes lint` rule on `font_family_without_font_face`!
