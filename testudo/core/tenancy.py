# SPDX-License-Identifier: Apache-2.0
"""Multi-tenancy — applicata al data access, non ai controller.

Requisito non negoziabile #4. La motivazione della scelta e' empirica: i
controller si dimenticano di filtrare, un repository che non funziona senza
tenant no. L'isolamento va imposto dove i dati vengono letti.

Tre livelli di difesa (docs/architecture.md §5):
  1. tipi        — TenantScoped: non esiste un'entita' senza tenant
  2. data access — TenantScopedRepository: il predicato e' iniettato sempre
  3. PostgreSQL RLS — rete di sicurezza contro un bug nel livello 2
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from enum import Enum
from typing import Iterator, NewType

from pydantic import BaseModel, ConfigDict, Field

TenantId = NewType("TenantId", str)
WorkspaceId = NewType("WorkspaceId", str)


class TenantIsolationError(RuntimeError):
    """Tentativo di accesso ai dati senza un tenant nel contesto.

    Il fallimento e' CHIUSO: in assenza di scope si solleva, non si restituisce
    un risultato globale. La modalita' di fallimento opposta e' una fuga di dati
    fra clienti — su una piattaforma di compliance, un evento terminale per il
    prodotto.
    """


_current_tenant: ContextVar[TenantId | None] = ContextVar("testudo_current_tenant", default=None)


def current_tenant() -> TenantId:
    tenant = _current_tenant.get()
    if tenant is None:
        raise TenantIsolationError(
            "Nessun tenant nel contesto. Ogni accesso ai dati deve avvenire "
            "dentro tenant_scope()."
        )
    return tenant


@contextmanager
def tenant_scope(tenant_id: TenantId) -> Iterator[TenantId]:
    """Stabilisce il tenant corrente.

    Impostato dal middleware dell'API dopo l'autenticazione, e dai job in
    background prima di ogni unita' di lavoro. I job sono il punto debole
    classico: girano fuori dal ciclo di richiesta e sfuggono a RLS quando la
    connessione e' privilegiata.
    """
    token = _current_tenant.set(tenant_id)
    try:
        yield tenant_id
    finally:
        _current_tenant.reset(token)


class TenantScoped(BaseModel):
    """Base di ogni entita' di dominio. Il tenant non e' opzionale."""

    model_config = ConfigDict(frozen=True)

    tenant_id: TenantId


class DeploymentMode(str, Enum):
    """Modalita' di deployment del tenant.

    Determina quali validator sono promuovibili: un tenant AIR_GAPPED non puo'
    promuovere in produzione un validator con `requires_network=True`.
    """

    SAAS = "saas"
    ON_PREMISE = "on_premise"
    AIR_GAPPED = "air_gapped"


class Tenant(BaseModel):
    model_config = ConfigDict(frozen=True)

    tenant_id: TenantId
    display_name: str
    deployment_mode: DeploymentMode = DeploymentMode.SAAS
    audit_retention_days: int = Field(
        default=730,
        ge=1,
        description=(
            "Configurabile per tenant: l'obbligo GDPR di limitazione della "
            "conservazione confligge con l'obbligo settoriale di conservare i "
            "registri. Il conflitto lo risolve il cliente, non noi. "
            "Default 24 mesi — vedi open-questions.md Q6."
        ),
    )
    store_payloads: bool = Field(
        default=False,
        description=(
            "Se False (default) l'audit trail conserva solo input_sha256. "
            "Default chiuso: un cliente bancario non accetta che duplichiamo i "
            "dati dei suoi clienti in un secondo datastore."
        ),
    )
