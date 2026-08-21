# SPDX-License-Identifier: Apache-2.0
"""Adapter verso Guardrails AI — con i kill-switch di rete obbligatori.

Licenze verificate il 2026-08-19:
  - `guardrails-ai` (libreria core): Apache-2.0  -> utilizzabile
  - `guardrails-api` (server):       Elastic-derived -> BLOCKER, non usato
    Testo verificato: "You may not provide the software to third parties as a
    hosted or managed service". Vieta esattamente il nostro SaaS.
    Vedi component-analysis.md §1 blocker B1.

COMPORTAMENTI DI RETE ATTIVI DI DEFAULT NELL'UPSTREAM — verificati nel codice:

  1. Telemetria attiva di default
     guardrails/classes/rc.py:  enable_metrics = True
     Endpoint (guardrails/utils/hub_telemetry_utils.py):
       https://hty0gc1ok3.execute-api.us-east-1.amazonaws.com/v1/traces
     -> Traffico verso us-east-1 da un'installazione bancaria italiana:
        problema GDPR di trasferimento extra-UE, oltre che rottura in air-gap.

  2. Inferenza remota
     guardrails/validator_base.py costruisce
       {VALIDATOR_HUB_SERVICE}/validator/{id}/inference
     -> Se attiva, I PROMPT DEL CLIENTE ESCONO verso un endpoint di terzi.
        Su una piattaforma che vende compliance, il rischio reputazionale e'
        sproporzionato rispetto a qualunque beneficio.

  3. Hub autenticato per l'installazione dei validator
     guardrails/hub_token/token.py: https://hub.api.guardrailsai.com + token
     -> Sostituito dal nostro model/validator registry interno.

Questo modulo e' l'UNICO posto dove questi comportamenti possono essere
disattivati, e lo fa a codice. Il test tests/test_no_egress.py asserisce che
restino disattivati: un default upstream puo' cambiare a ogni minor release, e
noi lo scopriremmo dal cliente.

Nota Apache-2.0 §4(b): se vendorizziamo e modifichiamo file upstream, le
modifiche vanno dichiarate in vendor/MODIFICATIONS.md.
Nota Apache-2.0 §6: "Guardrails AI" non compare nella UI ne' nel materiale
commerciale.
"""

from __future__ import annotations

import os

ADAPTER_VERSION = "1.0.0"
UPSTREAM_PIN = "guardrails-ai==0.11.0"  # pin esatto: API pre-1.0, rompe a ogni minor

TELEMETRY_ENDPOINT_BLOCKLIST = (
    "hty0gc1ok3.execute-api.us-east-1.amazonaws.com",
    "hub.api.guardrailsai.com",
)
"""Host verificati nel codice upstream il 2026-08-19.

Usati dal test di non-egress e dalla NetworkPolicy del chart: la difesa e'
a due livelli perche' la configurazione applicativa e' revocabile per errore,
la policy di rete del cluster molto meno.
"""


def enforce_no_egress() -> None:
    """Disattiva telemetria, hub e inferenza remota. Da chiamare PRIMA di importare guardrails.

    Non ci si affida a ~/.guardrailsrc: nell'immagine del cliente potrebbe non
    esistere, e il default upstream in sua assenza e' `enable_metrics = True`.
    """
    os.environ["GUARDRAILS_DISABLE_TRACING"] = "true"
    os.environ["GUARDRAILS_ENABLE_METRICS"] = "false"
    os.environ["GUARDRAILS_USE_REMOTE_INFERENCING"] = "false"
    # Puntare l'hub a un host non risolvibile: se un percorso di codice tentasse
    # comunque la chiamata, fallisce subito invece di uscire dalla rete.
    os.environ["GR_VALIDATOR_HUB_SERVICE"] = "http://localhost:9/disabled-by-testudo"
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"


def assert_no_egress_configured() -> None:
    """Asserzione usata dal readiness probe e dai test.

    Un pod che serve verdetti mentre potrebbe esfiltrare prompt verso gli USA
    non deve entrare nel load balancer.
    """
    expected = {
        "GUARDRAILS_DISABLE_TRACING": "true",
        "GUARDRAILS_ENABLE_METRICS": "false",
        "GUARDRAILS_USE_REMOTE_INFERENCING": "false",
    }
    for key, value in expected.items():
        actual = os.environ.get(key)
        if actual != value:
            raise RuntimeError(
                f"Kill-switch di rete non attivo: {key}={actual!r}, atteso {value!r}. "
                "Il processo non deve servire traffico in questo stato."
            )


# TODO(V2): GuardrailsValidatorAdapter.
# Rinviato deliberatamente: i validator che ci servono per la V1 (PII italiano,
# prompt injection, tossicita', segreti) sono coperti da validator nativi e
# dall'adapter LLM Guard, con meno superficie di rete e una licenza piu' pulita
# (MIT contro Apache-2.0 + hub). Guardrails rientra se e quando servira'
# l'ecosistema di validator del suo hub — e a quel punto ogni validator andra'
# valutato singolarmente, perche' l'hub e' un aggregatore di licenze eterogenee.
