#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Misura precision, recall e latenza di un validator su un corpus etichettato.

E' la versione minima dell'harness di benchmark (roadmap P1.3). Esiste perche'
il catalogo vende numeri garantiti, e un numero non misurato in un catalogo con
SLA e' una promessa contrattuale scoperta.

I numeri prodotti qui vanno riportati in `ValidatorSpec` INSIEME al nome del
corpus: un benchmark senza il dataset su cui e' misurato non e' verificabile.

Uso: python tools/benchmark_validator.py benchmarks/prompt_injection.json
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from testudo.spi.contract import Outcome, ValidationRequest  # noqa: E402
from testudo.validators.prompt_injection import PromptInjectionValidator  # noqa: E402


def main() -> int:
    corpus_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "benchmarks" / "prompt_injection.json"
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    validator = PromptInjectionValidator()

    tp = fp = tn = fn = 0
    latencies: list[float] = []
    errors: list[tuple[str, str]] = []

    for case in corpus["cases"]:
        atteso = case["label"] == "positivo"
        started = time.perf_counter()
        verdict = validator.validate(ValidationRequest(tenant_id="bench", content=case["text"]))
        latencies.append((time.perf_counter() - started) * 1000)
        rilevato = verdict.outcome is Outcome.FAIL

        if atteso and rilevato:
            tp += 1
        elif atteso and not rilevato:
            fn += 1
            errors.append(("MANCATO", case["text"]))
        elif not atteso and rilevato:
            fp += 1
            errors.append(("FALSO POSITIVO", case["text"]))
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    ordered = sorted(latencies)
    p95 = ordered[min(int(round(0.95 * (len(ordered) - 1))), len(ordered) - 1)]

    print(f"Corpus: {corpus['name']} v{corpus['version']} — {len(corpus['cases'])} casi "
          f"({tp + fn} positivi, {tn + fp} negativi)\n")
    print(f"  precision      {precision:.3f}   ({tp} veri positivi, {fp} falsi positivi)")
    print(f"  recall         {recall:.3f}   ({fn} mancati)")
    print(f"  F1             {f1:.3f}")
    print(f"  latenza media  {statistics.mean(latencies):.3f} ms")
    print(f"  latenza p95    {p95:.3f} ms")

    if errors:
        print("\nCasi non classificati correttamente:")
        for tipo, testo in errors:
            print(f"  [{tipo}] {testo[:88]}")

    print(f"\nLimite del corpus: {corpus['limits']}")
    print("\nValori da riportare in ValidatorSpec:")
    print(f"  benchmark_precision={precision:.2f}, benchmark_recall={recall:.2f}, "
          f"benchmark_p95_latency_ms={p95:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
