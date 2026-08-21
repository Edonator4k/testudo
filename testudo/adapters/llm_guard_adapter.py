# SPDX-License-Identifier: Apache-2.0
"""Adapter verso LLM Guard — scanner di input/output.

Licenza verificata il 2026-08-19: MIT (codice). La piu' pulita del campo:
nessun obbligo di NOTICE, nessuna clausola anti-SaaS.

Licenze dei PESI dei modelli usati dagli scanner (verificate via HF API):
  - protectai/deberta-v3-base-prompt-injection-v2 : Apache-2.0  OK
  - unitary/unbiased-toxic-roberta                : Apache-2.0  OK
  - papluca/xlm-roberta-base-language-detection   : MIT         OK
  - philomath-1209/programming-language-id        : WTFPL       ESCLUSO
    (permissiva ma priva di clausole di garanzia e brevetto: rifiutata da molte
     allowlist enterprise in due diligence — non vale il rischio per una
     funzione marginale)

RISCHIO DI MANUTENZIONE (component-analysis.md §7): Protect AI e' stata
acquisita; lo stato di manutenzione del progetto e' DA VERIFICARE. Su un
prodotto venduto con SLA di sicurezza, l'assenza di patch upstream e' un rischio
contrattuale. Questo adapter e' la ragione per cui il rischio e' gestibile: la
sostituzione costa un file, non una riscrittura.

Vincolo di marchio: "LLM Guard" e "Protect AI" non compaiono nella UI.
"""

from __future__ import annotations

import os
import time

from testudo.spi.contract import (
    Direction,
    Finding,
    Outcome,
    Provenance,
    Severity,
    ValidationRequest,
    Validator,
    ValidatorSpec,
    Verdict,
)
from testudo.spi.models import ModelRegistry

ADAPTER_VERSION = "1.0.0"
UPSTREAM_PIN = "llm-guard==0.3.16"


class PromptInjectionAdapter(Validator):
    """Rilevamento di prompt injection tramite classificatore locale.

    Pesi: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, verificato),
    base microsoft/deberta-v3-base (MIT). Catena di licenze pulita su entrambi i
    livelli — codice di inferenza e pesi.

    TODO(V1): collegare lo scanner upstream. Lo scaffold fissa il contratto,
    la provenance e il comportamento in caso di guasto.
    """

    def __init__(self, model_registry: ModelRegistry, model_id: str, model_version: str) -> None:
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
        self._registry = model_registry
        self._card = model_registry.get_card(model_id, model_version)
        self._scanner = None  # TODO(V1)
        self._threshold = 0.5

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id="testudo.security.prompt_injection",
            version=ADAPTER_VERSION,
            display_name="Tentativo di manipolazione del modello (prompt injection)",
            description=(
                "Rileva tentativi di alterare le istruzioni del modello tramite "
                "il contenuto della richiesta."
            ),
            supported_directions=frozenset({Direction.INPUT}),
            languages=frozenset({"en"}),
            requires_network=False,
            model_ref=f"{self._card.model_id}@{self._card.version}",
            # TODO(V1): benchmark misurati con garak sul corpus interno prima di
            # dichiarare qualunque numero. Un numero non misurato in un catalogo
            # con SLA e' una promessa contrattuale scoperta.
            benchmark_precision=None,
            benchmark_recall=None,
            benchmark_p95_latency_ms=None,
            benchmark_dataset=None,
        )

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        provenance = lambda: Provenance(  # noqa: E731
            validator_id=self.spec.validator_id,
            validator_version=ADAPTER_VERSION,
            engine="llm_guard",
            engine_version=UPSTREAM_PIN.split("==")[-1],
            model_id=self._card.model_id,
            model_version=self._card.version,
            model_weights_sha256=self._card.weights_sha256,
            model_license=self._card.weights_license,
            latency_ms=(time.perf_counter() - started) * 1000.0,
            input_sha256=request.content_hash(),
        )

        if self._scanner is None:
            return Verdict(
                outcome=Outcome.ERROR,
                severity=Severity.INFO,
                explanation=(
                    "Il controllo sui tentativi di manipolazione non ha potuto "
                    "essere eseguito. Il contenuto non e' stato verificato."
                ),
                provenance=provenance(),
            )

        score = 0.0  # TODO(V1): self._scanner.scan(...)
        if score < self._threshold:
            return Verdict(
                outcome=Outcome.PASS,
                severity=Severity.INFO,
                explanation="Nessun tentativo di manipolazione rilevato.",
                provenance=provenance(),
            )
        return Verdict(
            outcome=Outcome.FAIL,
            severity=Severity.HIGH,
            explanation=(
                "Il contenuto presenta caratteristiche riconducibili a un tentativo "
                "di alterare le istruzioni del modello."
            ),
            findings=(Finding(kind="PROMPT_INJECTION", score=score),),
            provenance=provenance(),
        )

    def health(self) -> bool:
        return self._scanner is not None
