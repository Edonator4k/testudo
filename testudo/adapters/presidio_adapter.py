# SPDX-License-Identifier: Apache-2.0
"""Adapter verso Presidio (Microsoft) — rilevamento PII.

Licenza upstream verificata il 2026-08-19: MIT (codice). Il caso piu' pulito
dell'intera analisi di Fase 1.

ATTENZIONE — licenza dei PESI, distinta da quella del codice:
Presidio e' MIT, ma i modelli NLP che carica hanno licenze proprie. Il modello
NER multilingue piu' naturale per il mercato italiano
(Babelscape/wikineural-multilingual-ner) e' CC-BY-NC-SA-4.0: clausola NON
COMMERCIALE, quindi invendibile. Vedi component-analysis.md §1 blocker B10.

Questo adapter accetta SOLO modelli risolti dal ModelRegistry interno, che
rifiuta per costruzione le licenze non commerciali.

Vincolo di marchio (Apache-2.0 §6 / MIT): "Presidio" e "Microsoft" non
compaiono nella UI, nel materiale commerciale, ne' nei nomi dei nostri
validator. L'attribuzione dovuta vive in THIRD-PARTY-NOTICES.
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
from testudo.spi.models import ModelNotAvailableError, ModelRegistry

ADAPTER_VERSION = "1.0.0"
UPSTREAM_PIN = "presidio-analyzer==2.2.364"  # pin esatto: vedi adapters/README.md regola 5


def _enforce_offline_mode() -> None:
    """Impedisce ogni download di pesi a runtime.

    Requisito non negoziabile #3 e prerequisito air-gap. Impostato QUI, a
    codice, prima di qualsiasi import di transformers o spaCy: affidarsi a
    variabili d'ambiente del deployment significa affidarsi al fatto che
    qualcuno le abbia impostate nel container del cliente.
    """
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")


class PresidioPiiAdapter(Validator):
    """Espone il motore PII upstream attraverso il contratto SPI.

    TODO(V1): collegare AnalyzerEngine con un NlpEngine costruito su un modello
    risolto dal ModelRegistry. Lo scaffold definisce il contratto e il
    comportamento di errore, che sono le parti costose da sbagliare.
    """

    def __init__(self, model_registry: ModelRegistry, model_id: str, model_version: str) -> None:
        _enforce_offline_mode()
        self._registry = model_registry
        self._model_id = model_id
        self._model_version = model_version
        self._engine = None  # TODO(V1): AnalyzerEngine upstream

        card = self._registry.get_card(model_id, model_version)
        if not card.is_commercially_usable():
            # Difesa ridondante rispetto al registry: e' l'errore piu' costoso
            # dell'intero prodotto, e vale una seconda barriera vicino all'uso.
            raise ValueError(
                f"Licenza dei pesi non commerciale per {model_id}: {card.weights_license}"
            )
        self._card = card

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id="testudo.pii.generic",
            version=ADAPTER_VERSION,
            display_name="Dati personali (rilevamento generico)",
            description=(
                "Rileva dati personali comuni: nomi, indirizzi, email, telefoni, "
                "IBAN, carte di credito."
            ),
            supported_directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
            languages=frozenset({"it", "en"}),
            requires_network=False,  # garantito da _enforce_offline_mode + registry locale
            model_ref=f"{self._model_id}@{self._model_version}",
        )

    def _provenance(self, request: ValidationRequest, latency_ms: float) -> Provenance:
        return Provenance(
            validator_id=self.spec.validator_id,
            validator_version=ADAPTER_VERSION,
            engine="presidio",
            engine_version=UPSTREAM_PIN.split("==")[-1],
            model_id=self._card.model_id,
            model_version=self._card.version,
            model_weights_sha256=self._card.weights_sha256,
            model_license=self._card.weights_license,
            latency_ms=latency_ms,
            input_sha256=request.content_hash(),
        )

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        try:
            if self._engine is None:
                raise ModelNotAvailableError("Motore PII non inizializzato (scaffold)")
            results = []  # TODO(V1): self._engine.analyze(...)
        except Exception as exc:  # noqa: BLE001
            # Regola 2 di adapters/README.md: un guasto non e' una violazione.
            return Verdict(
                outcome=Outcome.ERROR,
                severity=Severity.INFO,
                explanation=(
                    "Il controllo sui dati personali non ha potuto essere eseguito. "
                    "Il contenuto non e' stato verificato."
                ),
                provenance=self._provenance(request, (time.perf_counter() - started) * 1000.0),
            )

        latency_ms = (time.perf_counter() - started) * 1000.0
        findings = tuple(
            Finding(kind=r.entity_type, start=r.start, end=r.end, score=r.score) for r in results
        )
        if not findings:
            return Verdict(
                outcome=Outcome.PASS,
                severity=Severity.INFO,
                explanation="Nessun dato personale rilevato nel contenuto.",
                provenance=self._provenance(request, latency_ms),
            )
        return Verdict(
            outcome=Outcome.FAIL,
            severity=Severity.MEDIUM,
            explanation=f"Rilevati {len(findings)} elementi riconducibili a dati personali.",
            findings=findings,
            provenance=self._provenance(request, latency_ms),
        )

    def health(self) -> bool:
        try:
            self._registry.resolve(self._model_id, self._model_version)
        except Exception:  # noqa: BLE001
            return False
        return self._engine is not None
