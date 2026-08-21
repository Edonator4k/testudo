# SPDX-License-Identifier: Apache-2.0
"""Il prodotto non deve chiamare la rete a runtime.

Verifiche di Fase 1 (docs/component-analysis.md §2): guardrails-ai ha la
telemetria ATTIVA DI DEFAULT verso un endpoint AWS in us-east-1 e un'opzione di
inferenza remota che invierebbe i prompt del cliente a terzi.

Un default upstream puo' cambiare a ogni minor release. Senza questo test, lo
scopriremmo dal cliente — nel migliore dei casi.
"""

from __future__ import annotations

import os

import pytest

from testudo.adapters.guardrails_adapter import (
    TELEMETRY_ENDPOINT_BLOCKLIST,
    assert_no_egress_configured,
    enforce_no_egress,
)


def test_kill_switch_attivati():
    enforce_no_egress()
    assert_no_egress_configured()
    assert os.environ["GUARDRAILS_ENABLE_METRICS"] == "false"
    assert os.environ["GUARDRAILS_USE_REMOTE_INFERENCING"] == "false"
    assert os.environ["HF_HUB_OFFLINE"] == "1"


def test_hub_non_puntato_a_internet():
    enforce_no_egress()
    hub = os.environ["GR_VALIDATOR_HUB_SERVICE"]
    assert "guardrailsai.com" not in hub
    assert hub.startswith("http://localhost")


def test_assert_fallisce_se_telemetria_riattivata():
    """Usato dal readiness probe: un pod che potrebbe esfiltrare prompt verso
    gli USA non deve entrare nel load balancer."""
    enforce_no_egress()
    os.environ["GUARDRAILS_ENABLE_METRICS"] = "true"
    try:
        with pytest.raises(RuntimeError):
            assert_no_egress_configured()
    finally:
        enforce_no_egress()


def test_composition_root_attiva_i_kill_switch_all_import():
    import testudo.api.composition  # noqa: F401

    assert_no_egress_configured()


def test_endpoint_noti_censiti():
    """Gli host verificati nel codice upstream alimentano anche la NetworkPolicy
    del chart: la difesa e' a due livelli perche' la configurazione applicativa
    e' revocabile per errore, la policy di rete del cluster molto meno."""
    assert "hty0gc1ok3.execute-api.us-east-1.amazonaws.com" in TELEMETRY_ENDPOINT_BLOCKLIST
    assert "hub.api.guardrailsai.com" in TELEMETRY_ENDPOINT_BLOCKLIST
