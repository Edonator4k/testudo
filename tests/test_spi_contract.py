# SPDX-License-Identifier: Apache-2.0
"""Contract test dell'SPI.

Questi test sono il presupposto della sostituibilita' dei motori: quando
sostituiremo un adapter, e' questa suite a dire se il rimpiazzo rispetta il
contratto. Vanno eseguiti contro OGNI implementazione di Validator.
"""

from __future__ import annotations

import pytest

from testudo.spi.contract import (
    Direction,
    Outcome,
    Provenance,
    Severity,
    ValidationRequest,
    Verdict,
)


def _provenance(**overrides) -> Provenance:
    base = dict(
        validator_id="testudo.test",
        validator_version="1.0.0",
        engine="native",
        latency_ms=1.0,
        input_sha256="a" * 64,
    )
    base.update(overrides)
    return Provenance(**base)


def test_provenance_e_immutabile():
    """Una provenance mutabile non e' una prova."""
    prov = _provenance()
    with pytest.raises(Exception):
        prov.latency_ms = 999.0


def test_verdetto_da_modello_senza_hash_non_e_auditabile():
    """Regola di prodotto: un verdetto da modello senza hash e licenza dei pesi
    non e' difendibile in audit, quindi non e' promuovibile in produzione."""
    incompleto = _provenance(model_id="qualche/modello", model_version="1.0")
    assert not incompleto.is_auditable()

    completo = _provenance(
        model_id="qualche/modello",
        model_version="1.0",
        model_weights_sha256="b" * 64,
        model_license="Apache-2.0",
    )
    assert completo.is_auditable()


def test_validator_deterministico_e_sempre_auditabile():
    assert _provenance().is_auditable()


def test_outcome_error_non_e_bloccante():
    """Un validator rotto non e' una violazione di policy.

    Se ERROR bloccasse, un guasto infrastrutturale nostro bloccherebbe traffico
    legittimo del cliente — e i falsi positivi sono una metrica su cui abbiamo SLA.
    """
    verdict = Verdict(
        outcome=Outcome.ERROR,
        severity=Severity.INFO,
        explanation="Il controllo non ha potuto essere eseguito.",
        provenance=_provenance(),
    )
    assert not verdict.is_blocking()


def test_richiesta_calcola_hash_stabile():
    req = ValidationRequest(tenant_id="t1", content="ciao", direction=Direction.INPUT)
    assert req.content_hash() == req.content_hash()
    assert len(req.content_hash()) == 64
