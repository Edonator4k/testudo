# SPDX-License-Identifier: Apache-2.0
"""Test del motore di valutazione parallela.

La politica di scheduling deriva da una misura, non da un'intuizione: i
validator deterministici restano in sequenza perche' parallelizzarli peggiora
la latenza; solo quelli costosi vengono distribuiti.
"""

from __future__ import annotations

import time

import pytest

from testudo.core.audit import AuditTrail, InMemoryAuditSink
from testudo.core.engine import PolicyEngine
from testudo.core.policy import Environment, PolicyVersion, Rule, RuleAction
from testudo.core.tenancy import Tenant, TenantId, tenant_scope
from testudo.spi.contract import (
    CostClass,
    Direction,
    Outcome,
    Provenance,
    Severity,
    ValidationRequest,
    Validator,
    ValidatorSpec,
    Verdict,
)
from testudo.spi.registry import ValidatorRegistry
from testudo.validators.it_fiscal import ItalianFiscalIdValidator

TENANT = TenantId("banca-a")
SLOW_MS = 40


class SlowValidator(Validator):
    """Simula un classificatore su modello: lento e con rilascio del GIL."""

    def __init__(self, name: str, cost: CostClass = CostClass.OFFLOAD) -> None:
        self._name = name
        self._cost = cost

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id=self._name, version="1.0.0", display_name=self._name,
            description="finto classificatore",
            supported_directions=frozenset({Direction.INPUT}),
            cost_class=self._cost,
        )

    def validate(self, request: ValidationRequest) -> Verdict:
        time.sleep(SLOW_MS / 1000)  # come un'estensione C: rilascia il GIL
        return Verdict(
            outcome=Outcome.PASS, severity=Severity.INFO, explanation="ok",
            provenance=Provenance(
                validator_id=self._name, validator_version="1.0.0", engine="test",
                latency_ms=SLOW_MS, input_sha256=request.content_hash(),
            ),
        )


def _setup(n_slow: int, cost: CostClass = CostClass.OFFLOAD):
    registry = ValidatorRegistry()
    registry.register(ItalianFiscalIdValidator())
    for i in range(n_slow):
        registry.register(SlowValidator(f"test.slow{i}", cost))
    engine = PolicyEngine(registry, AuditTrail(InMemoryAuditSink()))
    rules = [Rule(rule_id="r-cf", display_name="cf", validator_id="testudo.pii.it_fiscal_id",
                  directions=frozenset({Direction.INPUT}), action=RuleAction.WARN)]
    rules += [Rule(rule_id=f"r{i}", display_name=f"r{i}", validator_id=f"test.slow{i}",
                   directions=frozenset({Direction.INPUT}), action=RuleAction.WARN)
              for i in range(n_slow)]
    policy = PolicyVersion(tenant_id=TENANT, policy_id="p", version=1, workspace_id="w",
                           display_name="p", created_by="t", rules=rules)
    return engine, policy


@pytest.mark.asyncio
async def test_i_validator_costosi_girano_in_parallelo():
    """Cinque classificatori da 40 ms: in sequenza ~200 ms, in parallelo ~40 ms."""
    engine, policy = _setup(5)
    tenant = Tenant(tenant_id=TENANT, display_name="A")
    req = ValidationRequest(tenant_id=TENANT, content="testo")

    with tenant_scope(TENANT):
        started = time.perf_counter()
        decision = await engine.evaluate_async(req, policy, Environment.PROD, tenant)
        elapsed = (time.perf_counter() - started) * 1000

    serial_estimate = 5 * SLOW_MS
    assert elapsed < serial_estimate * 0.6, f"atteso ben sotto {serial_estimate} ms, ottenuto {elapsed:.0f}"
    assert len(decision.rule_outcomes) == 6  # nessun risultato perso


@pytest.mark.asyncio
async def test_ordine_delle_regole_preservato():
    """Il report deve seguire l'ordine della policy, non quello di completamento:
    un compliance officer legge le regole nell'ordine in cui le ha scritte."""
    engine, policy = _setup(4)
    tenant = Tenant(tenant_id=TENANT, display_name="A")
    with tenant_scope(TENANT):
        decision = await engine.evaluate_async(
            ValidationRequest(tenant_id=TENANT, content="x"), policy, Environment.PROD, tenant)
    assert [o.rule_id for o in decision.rule_outcomes] == ["r-cf", "r0", "r1", "r2", "r3"]


@pytest.mark.asyncio
async def test_stesso_esito_del_percorso_sincrono():
    """Il parallelismo non deve cambiare le decisioni, solo il tempo."""
    engine, policy = _setup(2)
    tenant = Tenant(tenant_id=TENANT, display_name="A")
    req = ValidationRequest(tenant_id=TENANT, content="CF MRTMTT25D09F205Z")
    with tenant_scope(TENANT):
        sync = engine.evaluate(req, policy, Environment.PROD, tenant)
        async_ = await engine.evaluate_async(req, policy, Environment.PROD, tenant)
    assert sync.blocked == async_.blocked
    assert [o.verdict.outcome for o in sync.rule_outcomes] == [o.verdict.outcome for o in async_.rule_outcomes]


@pytest.mark.asyncio
async def test_solo_inline_non_usa_thread():
    """Con soli validator deterministici non si paga il dispatch: misurato,
    parallelizzarli renderebbe 0,2x."""
    engine, policy = _setup(0)
    tenant = Tenant(tenant_id=TENANT, display_name="A")
    with tenant_scope(TENANT):
        decision = await engine.evaluate_async(
            ValidationRequest(tenant_id=TENANT, content="x"), policy, Environment.PROD, tenant)
    assert decision.total_latency_ms < 5


@pytest.mark.asyncio
async def test_isolamento_tenant_rispettato_anche_in_asincrono():
    engine, policy = _setup(1)
    tenant = Tenant(tenant_id=TENANT, display_name="A")
    with tenant_scope(TenantId("altro")):
        with pytest.raises(PermissionError):
            await engine.evaluate_async(
                ValidationRequest(tenant_id=TENANT, content="x"), policy, Environment.PROD, tenant)
