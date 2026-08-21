# SPDX-License-Identifier: Apache-2.0
"""Utilita' comuni ai validator nativi.

Tutti i validator in questo package sono DETERMINISTICI: nessun modello,
nessun peso, nessuna rete. Sono l'unica categoria oggi promuovibile in
produzione senza attendere le verifiche legali in corso (docs/open-questions.md).
"""

from __future__ import annotations

import math
import time
from collections import Counter
from typing import Callable, Iterable

from testudo.spi.contract import (
    Finding,
    Outcome,
    Provenance,
    Severity,
    ValidationRequest,
    Verdict,
)


def mask(value: str, keep: int = 2) -> str:
    """Maschera un valore prima che entri nell'audit trail.

    Il campione mascherato finisce nei report esportati: se contenesse il
    valore in chiaro, l'audit trail diventerebbe esso stesso un archivio di
    dati personali — esattamente cio' che il cliente ci paga per evitare.
    """
    stripped = value.strip()
    if len(stripped) <= keep * 2:
        return "*" * len(stripped)
    return f"{stripped[:keep]}{'*' * (len(stripped) - keep * 2)}{stripped[-keep:]}"


def shannon_entropy(value: str) -> float:
    """Entropia di Shannon in bit per carattere.

    Usata per distinguere un token generato casualmente da una stringa
    ordinaria. Da sola produce falsi positivi: qui e' sempre combinata con un
    pattern contestuale.
    """
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def build_provenance(
    validator_id: str, version: str, request: ValidationRequest, started: float
) -> Provenance:
    return Provenance(
        validator_id=validator_id,
        validator_version=version,
        engine="native",
        latency_ms=(time.perf_counter() - started) * 1000.0,
        input_sha256=request.content_hash(),
    )


def verdict_from_findings(
    findings: Iterable[Finding],
    provenance: Provenance,
    *,
    clean_message: str,
    found_message: Callable[[int], str],
    severity: Severity,
) -> Verdict:
    found = tuple(findings)
    if not found:
        return Verdict(
            outcome=Outcome.PASS,
            severity=Severity.INFO,
            explanation=clean_message,
            provenance=provenance,
        )
    return Verdict(
        outcome=Outcome.FAIL,
        severity=severity,
        explanation=found_message(len(found)),
        findings=found,
        provenance=provenance,
    )
