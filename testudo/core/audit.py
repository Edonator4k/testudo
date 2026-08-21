# SPDX-License-Identifier: Apache-2.0
"""Audit trail append-only con provenance completa.

Requisito non negoziabile #5 e punto di vendita #4. E' il componente che
risponde alla domanda di un ispettore: "perche' il sistema ha bloccato questa
richiesta il 3 marzo, e con quale modello?".

Proprieta' (docs/architecture.md §6):
  - append-only per costruzione: nessun metodo di update o delete
  - catena di hash: manomissione RILEVABILE (non impossibile — vedi sotto)
  - retention configurabile per tenant
  - nessun payload in chiaro di default
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Sequence

from pydantic import BaseModel, ConfigDict, Field

from testudo.core.tenancy import TenantId, TenantScoped
from testudo.spi.contract import Outcome, Provenance, Severity

GENESIS_HASH = "0" * 64


class AuditEventType(str, Enum):
    VALIDATION_DECISION = "validation_decision"
    POLICY_CREATED = "policy_created"
    POLICY_PROMOTED = "policy_promoted"
    POLICY_ROLLED_BACK = "policy_rolled_back"
    MODEL_REGISTERED = "model_registered"
    POLICY_VERSION_CREATED = "policy_version_created"
    VALIDATOR_DEFINED = "validator_defined"
    ENDPOINT_CONFIGURED = "endpoint_configured"
    """Una regola dichiarativa creata o modificata dal cliente. Registrata
    nell'audit trail con l'hash della definizione: e' l'unico modo per
    ricostruire, a distanza di anni, quale testo della regola fosse in vigore."""
    RETENTION_PURGE = "retention_purge"
    """La cancellazione per scadenza e' l'unica operazione non-append ammessa,
    ed e' a sua volta registrata come evento. Un audit trail che cancella in
    silenzio non e' un audit trail."""


class AuditEvent(TenantScoped):
    """Evento immutabile della catena.

    `prev_hash` lega ogni evento al precedente dello stesso tenant: la catena e'
    verificabile end-to-end. Da dichiarare onestamente al cliente: questo rende
    una manomissione RILEVABILE, non impossibile. L'immutabilita' forte
    richiederebbe WORM storage o notarizzazione esterna — vedi open-questions.md Q7.
    """

    model_config = ConfigDict(frozen=True)

    event_id: str
    event_type: AuditEventType
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    actor: str = Field(description="Utente o service account. Mai vuoto.")
    subject: str = Field(description="Oggetto dell'evento: policy_id, validator_id, ...")

    # --- Presenti solo per VALIDATION_DECISION ---
    outcome: Outcome | None = None
    severity: Severity | None = None
    provenance: Provenance | None = None
    policy_id: str | None = None
    policy_version: int | None = None
    rule_id: str | None = None
    explanation: str | None = None

    endpoint_id: str | None = Field(
        default=None,
        description=(
            "Endpoint protetto da cui proviene la decisione. Senza, un cliente con "
            "sei applicazioni non puo' sapere QUALE ha generato una violazione, ed e' "
            "la prima domanda che pone guardando un report."
        ),
    )
    direction: str | None = Field(default=None, description="input, output, tool_call, tool_result")

    findings: list[dict[str, Any]] = Field(
        default_factory=list,
        description=(
            "Rilevamenti, con tipologia e campione GIA' MASCHERATO dal validator. "
            "Conservarli e' cio' che rende il registro analizzabile per tipo di "
            "rilevazione invece che solo per regola: un compliance officer chiede "
            "'quanti IBAN sono usciti', non 'quante volte e' scattata r-iban'."
        ),
    )

    payload_sha256: str | None = Field(
        default=None, description="Hash del contenuto. Il contenuto NON e' qui."
    )
    payload: str | None = Field(
        default=None,
        description=(
            "Popolato solo se il tenant ha attivato store_payloads. "
            "Default disattivato: vedi Tenant.store_payloads."
        ),
    )

    details: dict[str, str] = Field(default_factory=dict)

    prev_hash: str = GENESIS_HASH
    event_hash: str = ""

    def compute_hash(self) -> str:
        """Hash canonico dell'evento, escluso event_hash stesso.

        Serializzazione deterministica (chiavi ordinate, ISO 8601): la verifica
        della catena deve dare lo stesso risultato fra versioni del prodotto e
        fra linguaggi diversi, altrimenti la prova non e' opponibile.
        """
        payload = self.model_dump(mode="json", exclude={"event_hash"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def sealed(self) -> "AuditEvent":
        return self.model_copy(update={"event_hash": self.compute_hash()})


class AuditSink(ABC):
    """Destinazione degli eventi. Punto di estensione per il SIEM del cliente.

    Un cliente bancario vuole gli eventi nel proprio Splunk/QRadar, non solo
    nella nostra UI: e' un requisito ricorrente in gara.
    """

    @abstractmethod
    def append(self, event: AuditEvent) -> AuditEvent: ...

    @abstractmethod
    def last_hash(self, tenant_id: TenantId) -> str: ...


class ChainVerificationError(RuntimeError):
    pass


class AuditTrail:
    """Servizio di append e verifica. Nessun metodo di modifica: e' il punto."""

    def __init__(self, sink: AuditSink) -> None:
        self._sink = sink

    def record(self, event: AuditEvent) -> AuditEvent:
        linked = event.model_copy(update={"prev_hash": self._sink.last_hash(event.tenant_id)})
        return self._sink.append(linked.sealed())

    @staticmethod
    def verify_chain(events: Sequence[AuditEvent]) -> None:
        """Verifica la catena. Solleva alla prima incoerenza.

        Eseguita on-demand per l'export di audit e periodicamente da un job.
        """
        expected_prev = GENESIS_HASH
        for idx, event in enumerate(events):
            if event.prev_hash != expected_prev:
                raise ChainVerificationError(
                    f"Catena interrotta all'evento {idx} ({event.event_id}): "
                    f"prev_hash {event.prev_hash[:12]}..., atteso {expected_prev[:12]}..."
                )
            if event.event_hash != event.compute_hash():
                raise ChainVerificationError(
                    f"Evento manomesso: {event.event_id} — l'hash non corrisponde al contenuto"
                )
            expected_prev = event.event_hash

    @staticmethod
    def is_expired(event: AuditEvent, retention_days: int, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return event.occurred_at < now - timedelta(days=retention_days)


class InMemoryAuditSink(AuditSink):
    """Sink per scaffold e test.

    TODO(V1): PostgreSQL append-only. La tabella revoca UPDATE e DELETE a
    livello di GRANT per il ruolo applicativo: il divieto va imposto dal
    database, non solo dal codice, perche' il codice cambia sotto pressione.
    Storico ad alto volume su ClickHouse (Apache-2.0, verificato in Fase 1).
    """

    def __init__(self) -> None:
        self._events: dict[TenantId, list[AuditEvent]] = {}

    def append(self, event: AuditEvent) -> AuditEvent:
        self._events.setdefault(event.tenant_id, []).append(event)
        return event

    def last_hash(self, tenant_id: TenantId) -> str:
        events = self._events.get(tenant_id)
        return events[-1].event_hash if events else GENESIS_HASH

    def read(self, tenant_id: TenantId) -> list[AuditEvent]:
        """Lettura scoped per tenant. Non esiste un metodo di lettura globale."""
        return list(self._events.get(tenant_id, []))
