# SPDX-License-Identifier: Apache-2.0
"""Test di integrazione del policy engine.

E' il punto in cui SPI, policy, tenancy e audit si incontrano: se il contratto
e' sbagliato, si vede qui.
"""

from __future__ import annotations

import pytest

from testudo.core.audit import AuditEventType, AuditTrail, InMemoryAuditSink
from testudo.core.engine import PolicyEngine
from testudo.core.policy import Environment, PolicyVersion, Rule, RuleAction
from testudo.core.tenancy import Tenant, TenantId, tenant_scope
from testudo.spi.contract import Direction, Outcome, Severity, ValidationRequest
from testudo.spi.registry import ValidatorRegistry
from testudo.validators.it_fiscal import ItalianFiscalIdValidator

TENANT = TenantId("banca-a")


def _setup(action: RuleAction = RuleAction.BLOCK, validator_id: str = "testudo.pii.it_fiscal_id"):
    registry = ValidatorRegistry()
    registry.register(ItalianFiscalIdValidator())
    sink = InMemoryAuditSink()
    engine = PolicyEngine(registry, AuditTrail(sink))
    policy = PolicyVersion(
        tenant_id=TENANT,
        policy_id="p1",
        version=2,
        workspace_id="ws",
        display_name="Protezione dati personali",
        created_by="risk.manager",
        rules=[
            Rule(
                rule_id="r-cf",
                display_name="Nessun identificativo fiscale nei prompt",
                validator_id=validator_id,
                directions=frozenset({Direction.INPUT}),
                action=action,
                severity=Severity.CRITICAL,
                rationale="Art. 9 GDPR — dati personali",
            )
        ],
    )
    return engine, policy, sink


def test_decisione_bloccante_e_tracciata():
    engine, policy, sink = _setup()
    tenant = Tenant(tenant_id=TENANT, display_name="Banca A")

    with tenant_scope(TENANT):
        decision = engine.evaluate(
            ValidationRequest(tenant_id=TENANT, content="CF MRTMTT25D09F205Z"),
            policy,
            Environment.PROD,
            tenant,
            actor="gateway",
        )

    assert decision.blocked
    assert decision.action is RuleAction.BLOCK
    # La severita' viene dalla policy del tenant, non dal validator.
    assert decision.rule_outcomes[0].applied_severity is Severity.CRITICAL

    events = sink.read(TENANT)
    assert len(events) == 1
    assert events[0].event_type is AuditEventType.VALIDATION_DECISION
    assert events[0].policy_version == 2
    assert events[0].provenance.is_auditable()
    AuditTrail.verify_chain(events)


def test_payload_non_conservato_per_default():
    engine, policy, sink = _setup()
    tenant = Tenant(tenant_id=TENANT, display_name="Banca A")  # store_payloads=False

    with tenant_scope(TENANT):
        engine.evaluate(
            ValidationRequest(tenant_id=TENANT, content="CF MRTMTT25D09F205Z"),
            policy, Environment.PROD, tenant,
        )

    event = sink.read(TENANT)[0]
    assert event.payload is None
    assert event.payload_sha256 is not None


def test_validator_mancante_non_blocca():
    """Un validator assente e' un guasto nostro, non una violazione del cliente."""
    engine, policy, _ = _setup(validator_id="testudo.inesistente")
    tenant = Tenant(tenant_id=TENANT, display_name="Banca A")

    with tenant_scope(TENANT):
        decision = engine.evaluate(
            ValidationRequest(tenant_id=TENANT, content="CF MRTMTT25D09F205Z"),
            policy, Environment.PROD, tenant,
        )

    assert not decision.blocked
    assert decision.rule_outcomes[0].verdict.outcome is Outcome.ERROR


def test_tenant_incoerente_respinto():
    engine, policy, _ = _setup()
    tenant = Tenant(tenant_id=TENANT, display_name="Banca A")

    with tenant_scope(TenantId("assicurazione-b")):
        with pytest.raises(PermissionError):
            engine.evaluate(
                ValidationRequest(tenant_id=TENANT, content="x"),
                policy, Environment.PROD, tenant,
            )


def test_modalita_shadow_non_blocca():
    """LOG_ONLY: nessun cliente attiva un blocco in produzione senza aver prima
    misurato i falsi positivi sul proprio traffico."""
    engine, policy, sink = _setup(action=RuleAction.LOG_ONLY)
    tenant = Tenant(tenant_id=TENANT, display_name="Banca A")

    with tenant_scope(TENANT):
        decision = engine.evaluate(
            ValidationRequest(tenant_id=TENANT, content="CF MRTMTT25D09F205Z"),
            policy, Environment.PROD, tenant,
        )

    assert not decision.blocked
    assert decision.rule_outcomes[0].verdict.outcome is Outcome.FAIL  # rilevato
    assert len(sink.read(TENANT)) == 1  # ma tracciato
