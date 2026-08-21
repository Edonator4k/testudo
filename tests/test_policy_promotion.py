# SPDX-License-Identifier: Apache-2.0
"""Test delle regole di promozione — sono requisiti di audit del cliente."""

from __future__ import annotations

import pytest

from testudo.core.policy import (
    Environment,
    PolicyBinding,
    PolicyPromotionService,
    PolicyVersion,
    PromotionError,
    Rule,
)
from testudo.core.tenancy import TenantId


def _binding(env: Environment, version: int = 3) -> PolicyBinding:
    return PolicyBinding(
        tenant_id=TenantId("banca-a"),
        policy_id="p1",
        environment=env,
        version=version,
        bound_by="dev",
    )


def _policy(validator_ids: list[str]) -> PolicyVersion:
    return PolicyVersion(
        tenant_id=TenantId("banca-a"),
        policy_id="p1",
        version=3,
        workspace_id="ws",
        display_name="p",
        created_by="dev",
        rules=[
            Rule(rule_id=f"r{i}", display_name=f"r{i}", validator_id=vid)
            for i, vid in enumerate(validator_ids)
        ],
    )


def test_non_si_salta_staging():
    svc = PolicyPromotionService()
    with pytest.raises(PromotionError, match="non consentita"):
        svc.promote(_binding(Environment.DEV), Environment.PROD, actor="dev", approver="capo")


def test_prod_richiede_approvatore():
    svc = PolicyPromotionService()
    with pytest.raises(PromotionError, match="approvatore"):
        svc.promote(_binding(Environment.STAGING), Environment.PROD, actor="dev")


def test_separazione_dei_compiti():
    """ISO 27001 A.5.3: chi promuove non puo' approvare."""
    svc = PolicyPromotionService()
    with pytest.raises(PromotionError, match="Separazione dei compiti"):
        svc.promote(_binding(Environment.STAGING), Environment.PROD, actor="dev", approver="dev")


def test_promozione_valida():
    svc = PolicyPromotionService()
    result = svc.promote(_binding(Environment.STAGING), Environment.PROD, actor="dev", approver="risk")
    assert result.environment is Environment.PROD
    assert result.approved_by == "risk"


def test_air_gap_blocca_validator_con_rete():
    """Un tenant air-gapped non puo' promuovere validator che chiamano la rete."""
    svc = PolicyPromotionService()
    with pytest.raises(PromotionError, match="air-gapped"):
        svc.promote(
            _binding(Environment.STAGING),
            Environment.PROD,
            actor="dev",
            approver="risk",
            air_gapped_validator_ids=frozenset({"testudo.pii.it_fiscal_id"}),
            policy=_policy(["testudo.pii.it_fiscal_id", "testudo.remote.qualcosa"]),
        )


def test_rollback_non_richiede_approvatore():
    """In un incidente, una seconda firma allunga il tempo di ripristino.
    Il rollback resta comunque registrato nell'audit trail."""
    svc = PolicyPromotionService()
    result = svc.rollback(_binding(Environment.PROD, version=5), to_version=4, actor="oncall")
    assert result.version == 4
