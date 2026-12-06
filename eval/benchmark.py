from __future__ import annotations

import statistics
import time

from app.detector import PIIDetector
from app.redactor import RedactionEngine

SAMPLE_PROMPTS = {
    "short": "Contact Alice Johnson at alice@example.com or +91 98765 43210.",
    "medium": (
        "KYC for Rohan Sharma: PAN ABCDE1234F, Aadhaar 2345 6789 0123, "
        "UPI rohan@okicici, IFSC HDFC0001234. Ship card 4532-0151-1283-0366 "
        "receipt to 742 Evergreen Terrace, Springfield, IL 62704."
    ),
    "long": (
        "Customer Elena Rostova (elena.r@example.net, +1-312-555-0188) lives at "
        "1600 Amphitheatre Parkway. "
    )
    * 6,
}


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


def run_benchmark(iterations: int = 20) -> None:
    detector = PIIDetector()
    redactor = RedactionEngine()

    t0 = time.perf_counter()
    detector.detect("warmup alice@example.com")
    cold_start_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Cold-start (spaCy + Presidio init): {cold_start_ms:.1f} ms\n")

    for label, text in SAMPLE_PROMPTS.items():
        latencies_ms: list[float] = []
        for _ in range(iterations):
            start = time.perf_counter()
            spans = detector.detect(text)
            redactor.redact(text, spans)
            latencies_ms.append((time.perf_counter() - start) * 1000.0)

        mean_ms = statistics.mean(latencies_ms)
        p50_ms = percentile(latencies_ms, 50)
        p95_ms = percentile(latencies_ms, 95)
        print(
            f"{label:<7} ({len(text):>3} chars, {iterations} runs) | "
            f"mean={mean_ms:.2f} ms | p50={p50_ms:.2f} ms | p95={p95_ms:.2f} ms"
        )


if __name__ == "__main__":
    run_benchmark()
