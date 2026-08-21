# SPDX-License-Identifier: Apache-2.0
"""Data access layer con isolamento tenant imposto per costruzione.

Requisito non negoziabile #4: l'isolamento sta QUI, non nei controller.

Il punto non e' stilistico. Un controller che dimentica un filtro produce una
fuga di dati fra clienti; un repository che non ha un metodo per interrogare
senza scope non puo' dimenticarselo. La differenza e' fra una regola che va
ricordata e una che non puo' essere infranta.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Generic, Sequence, TypeVar

from testudo.core.tenancy import TenantId, TenantIsolationError, TenantScoped, current_tenant

E = TypeVar("E", bound=TenantScoped)


class TenantScopedRepository(ABC, Generic[E]):
    """Base di ogni repository. Non espone alcun accesso non scoped.

    NOTA per chi estende: non aggiungere un `find_all()` senza tenant "solo per
    il job notturno". I job in background sono precisamente il punto in cui
    l'isolamento salta, perche' girano fuori dal ciclo di richiesta e spesso su
    una connessione privilegiata che aggira anche RLS. Un job usa
    `tenant_scope()` per ogni tenant, in sequenza.
    """

    def _scope(self) -> TenantId:
        return current_tenant()

    def _assert_owned(self, entity: E) -> None:
        scoped = self._scope()
        if entity.tenant_id != scoped:
            raise TenantIsolationError(
                f"Entita' del tenant {entity.tenant_id} non accessibile nel contesto {scoped}"
            )

    @abstractmethod
    def get(self, entity_id: str) -> E | None: ...

    @abstractmethod
    def list(self) -> Sequence[E]: ...

    @abstractmethod
    def add(self, entity: E) -> E: ...


class InMemoryRepository(TenantScopedRepository[E]):
    """Implementazione per scaffold e test, con la STESSA interfaccia della definitiva.

    TODO(V1): SQLAlchemy + Alembic. La query base include sempre
    `WHERE tenant_id = :scope`, e in aggiunta PostgreSQL RLS come rete di
    sicurezza (architecture.md §5, livello 3). RLS non sostituisce questo
    livello: non protegge dai job che girano come superuser.
    """

    def __init__(self, id_field: str = "policy_id") -> None:
        self._rows: dict[tuple[TenantId, str], E] = {}
        self._id_field = id_field

    def _key(self, entity: E) -> tuple[TenantId, str]:
        return (entity.tenant_id, getattr(entity, self._id_field))

    def get(self, entity_id: str) -> E | None:
        return self._rows.get((self._scope(), entity_id))

    def list(self) -> Sequence[E]:
        scope = self._scope()
        return [e for (tenant, _), e in self._rows.items() if tenant == scope]

    def add(self, entity: E) -> E:
        self._assert_owned(entity)
        self._rows[self._key(entity)] = entity
        return entity
