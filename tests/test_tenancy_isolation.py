# SPDX-License-Identifier: Apache-2.0
"""Test dell'isolamento multi-tenant.

Un fallimento in questa suite e' un incidente di sicurezza, non un test rosso:
su una piattaforma di compliance multi-cliente, una fuga di dati fra tenant e'
un evento terminale per il prodotto.
"""

from __future__ import annotations

import pytest

from testudo.core.dataaccess import InMemoryRepository
from testudo.core.policy import PolicyVersion, Rule
from testudo.core.tenancy import TenantId, TenantIsolationError, current_tenant, tenant_scope


def _policy(tenant: str, policy_id: str) -> PolicyVersion:
    return PolicyVersion(
        tenant_id=TenantId(tenant),
        policy_id=policy_id,
        version=1,
        workspace_id="ws-1",
        display_name="Policy di test",
        created_by="tester",
        rules=[Rule(rule_id="r1", display_name="CF", validator_id="testudo.pii.it_fiscal_id")],
    )


def test_accesso_senza_scope_solleva():
    """Il fallimento e' CHIUSO: senza tenant si solleva, non si restituisce tutto."""
    repo: InMemoryRepository[PolicyVersion] = InMemoryRepository()
    with pytest.raises(TenantIsolationError):
        repo.list()
    with pytest.raises(TenantIsolationError):
        current_tenant()


def test_un_tenant_non_vede_i_dati_di_un_altro():
    repo: InMemoryRepository[PolicyVersion] = InMemoryRepository()

    with tenant_scope(TenantId("banca-a")):
        repo.add(_policy("banca-a", "p1"))
        assert len(repo.list()) == 1

    with tenant_scope(TenantId("assicurazione-b")):
        assert repo.list() == []
        assert repo.get("p1") is None  # stesso id, tenant diverso


def test_scrittura_cross_tenant_respinta():
    repo: InMemoryRepository[PolicyVersion] = InMemoryRepository()
    with tenant_scope(TenantId("banca-a")):
        with pytest.raises(TenantIsolationError):
            repo.add(_policy("assicurazione-b", "p2"))


def test_scope_ripristinato_dopo_uscita():
    with tenant_scope(TenantId("banca-a")):
        assert current_tenant() == "banca-a"
    with pytest.raises(TenantIsolationError):
        current_tenant()
