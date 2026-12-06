from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from app.detector import PIIDetector

CATEGORY_MAP: dict[str, str] = {
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "IN_PHONE": "PHONE",
    "PERSON": "PERSON",
    "LOCATION": "ADDRESS",
    "STREET_ADDRESS": "ADDRESS",
    "CREDIT_CARD": "FINANCIAL",
    "IBAN_CODE": "FINANCIAL",
    "US_BANK_NUMBER": "FINANCIAL",
    "US_SSN": "FINANCIAL",
    "IN_PAN": "FINANCIAL",
    "IN_AADHAAR": "FINANCIAL",
    "IN_IFSC": "FINANCIAL",
    "IN_UPI": "FINANCIAL",
}


@dataclass
class CategoryMetrics:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0


def _normalize(text: str) -> str:
    return " ".join(text.lower().split())


def _exact_match(pred_cat: str, pred_text: str, gold_cat: str, gold_text: str) -> bool:
    return pred_cat == gold_cat and _normalize(pred_text) == _normalize(gold_text)


def _relaxed_match(pred_cat: str, pred_text: str, gold_cat: str, gold_text: str) -> bool:
    if pred_cat != gold_cat:
        return False
    p = _normalize(pred_text)
    g = _normalize(gold_text)
    return p == g or p in g or g in p


def _score_dataset(
    dataset: list[dict],
    detector: PIIDetector,
    match_fn,
) -> tuple[CategoryMetrics, dict[str, CategoryMetrics], list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    overall = CategoryMetrics()
    per_cat: dict[str, CategoryMetrics] = {}
    false_positives: list[tuple[str, str, str]] = []
    false_negatives: list[tuple[str, str, str]] = []

    for item in dataset:
        sample_id = item["id"]
        text = item["text"]
        gold_entities = [(e["category"], e["text"]) for e in item["entities"]]

        detected = detector.detect(text)
        pred_entities = [
            (CATEGORY_MAP.get(d.entity_type, d.entity_type), d.text)
            for d in detected
        ]

        matched_gold: set[int] = set()
        matched_pred: set[int] = set()

        for pi, (p_cat, p_text) in enumerate(pred_entities):
            for gi, (g_cat, g_text) in enumerate(gold_entities):
                if gi in matched_gold:
                    continue
                if match_fn(p_cat, p_text, g_cat, g_text):
                    matched_gold.add(gi)
                    matched_pred.add(pi)
                    overall.tp += 1
                    per_cat.setdefault(g_cat, CategoryMetrics()).tp += 1
                    break

        for pi, (p_cat, p_text) in enumerate(pred_entities):
            if pi not in matched_pred:
                overall.fp += 1
                per_cat.setdefault(p_cat, CategoryMetrics()).fp += 1
                false_positives.append((sample_id, p_cat, p_text))

        for gi, (g_cat, g_text) in enumerate(gold_entities):
            if gi not in matched_gold:
                overall.fn += 1
                per_cat.setdefault(g_cat, CategoryMetrics()).fn += 1
                false_negatives.append((sample_id, g_cat, g_text))

    return overall, per_cat, false_positives, false_negatives


def _print_report(
    title: str,
    overall: CategoryMetrics,
    per_cat: dict[str, CategoryMetrics],
    false_positives: list[tuple[str, str, str]],
    false_negatives: list[tuple[str, str, str]],
) -> None:
    print(f"\n=== {title} ===")
    print(
        f"OVERALL  | TP={overall.tp} FP={overall.fp} FN={overall.fn} | "
        f"Precision={overall.precision:.3f} Recall={overall.recall:.3f} F1={overall.f1:.3f}"
    )
    print("-" * 68)
    for cat in sorted(per_cat):
        m = per_cat[cat]
        print(
            f"{cat:<9}| TP={m.tp} FP={m.fp} FN={m.fn} | "
            f"Precision={m.precision:.3f} Recall={m.recall:.3f} F1={m.f1:.3f}"
        )

    if false_positives:
        print("\nFalse Positives:")
        for sid, cat, txt in false_positives:
            print(f"  - [{sid}] {cat}: {txt!r}")

    if false_negatives:
        print("\nFalse Negatives:")
        for sid, cat, txt in false_negatives:
            print(f"  - [{sid}] {cat}: {txt!r}")


def run_evaluation(dataset_path: Path) -> None:
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    detector = PIIDetector()

    print(f"Evaluated {len(dataset)} samples")
    exact = _score_dataset(dataset, detector, _exact_match)
    _print_report("EXACT ENTITY-LEVEL MATCH", *exact)

    relaxed = _score_dataset(dataset, detector, _relaxed_match)
    _print_report("RELAXED / PARTIAL SPAN MATCH", *relaxed)


if __name__ == "__main__":
    run_evaluation(Path(__file__).parent / "dataset.json")
