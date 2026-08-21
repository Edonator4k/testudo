# SPDX-License-Identifier: Apache-2.0
"""Test di redazione e reportistica."""

from __future__ import annotations

from testudo.core.audit import AuditTrail, InMemoryAuditSink
from testudo.core.engine import PolicyEngine
from testudo.core.policy import Environment, PolicyVersion, Rule, RuleAction
from testudo.core.redaction import redact, redact_decision
from testudo.core.reporting import build_report
from testudo.core.tenancy import Tenant, TenantId, tenant_scope
from testudo.spi.contract import Direction, Finding, Severity, ValidationRequest
from testudo.spi.registry import ValidatorRegistry
from testudo.validators.financial import IbanValidator
from testudo.validators.it_fiscal import ItalianFiscalIdValidator

TENANT = TenantId("banca-a")


def test_redazione_offset_corretti():
    content = "CF MRTMTT25D09F205Z e IBAN IT60X0542811101000000123456 fine"
    findings = [
        Finding(kind="IT_CODICE_FISCALE", start=3, end=19),
        Finding(kind="IBAN", start=27, end=54),
    ]
    result = redact(content, findings)
    assert result.content.startswith("CF [IT_CODICE_FISCALE] e IBAN [IBAN]")
    assert result.content.endswith("fine")
    assert result.redaction_count == 2


def test_sovrapposizioni_non_corrompono_gli_offset():
    """Piu' validator possono segnalare lo stesso intervallo: redigerlo due
    volte corromperebbe le posizioni successive."""
    content = "valore ABCDEFGHIJ fine"
    findings = [
        Finding(kind="A", start=7, end=17),
        Finding(kind="B", start=9, end=14),  # contenuto nel precedente
    ]
    result = redact(content, findings)
    assert result.redaction_count == 1
    assert result.content == "valore [A] fine"


def test_redazione_senza_offset_e_ignorata():
    result = redact("qualcosa", [Finding(kind="X", score=0.9)])
    assert not result.modified


def _platform(action_cf: RuleAction):
    registry = ValidatorRegistry()
    registry.register(ItalianFiscalIdValidator())
    registry.register(IbanValidator())
    sink = InMemoryAuditSink()
    engine = PolicyEngine(registry, AuditTrail(sink))
    policy = PolicyVersion(
        tenant_id=TENANT, policy_id="p", version=1, workspace_id="w",
        display_name="p", created_by="t",
        rules=[
            Rule(rule_id="r-cf", display_name="cf", validator_id="testudo.pii.it_fiscal_id",
                 directions=frozenset({Direction.INPUT}), action=action_cf, severity=Severity.HIGH),
            Rule(rule_id="r-iban", display_name="iban", validator_id="testudo.pii.iban",
                 directions=frozenset({Direction.INPUT}), action=RuleAction.LOG_ONLY,
                 severity=Severity.LOW),
        ],
    )
    return engine, policy, sink


def test_solo_le_regole_redact_modificano_il_contenuto():
    engine, policy, _ = _platform(RuleAction.REDACT)
    content = "CF MRTMTT25D09F205Z conto IT60X0542811101000000123456"
    with tenant_scope(TENANT):
        decision = engine.evaluate(
            ValidationRequest(tenant_id=TENANT, content=content), policy,
            Environment.PROD, Tenant(tenant_id=TENANT, display_name="A"),
        )
        result = redact_decision(content, decision.rule_outcomes)

    assert "MRTMTT25D09F205Z" not in result.content       # regola REDACT
    assert "IT60X0542811101000000123456" in result.content  # regola LOG_ONLY: osserva, non interviene


def test_report_aggregato_dall_audit_trail():
    engine, policy, sink = _platform(RuleAction.REDACT)
    tenant = Tenant(tenant_id=TENANT, display_name="A")
    with tenant_scope(TENANT):
        for _ in range(3):
            engine.evaluate(
                ValidationRequest(tenant_id=TENANT, content="CF MRTMTT25D09F205Z"),
                policy, Environment.PROD, tenant,
            )

    events = sink.read(TENANT)
    AuditTrail.verify_chain(events)
    report = build_report(TENANT, events, chain_verified=True)

    assert report.total_decisions == len(events)  # nessun contatore parallelo
    assert report.total_violations == 3
    assert report.by_rule["r-cf"] == 3
    cf_stats = next(v for v in report.validators if v.validator_id == "testudo.pii.it_fiscal_id")
    assert cf_stats.evaluations == 3
    assert cf_stats.violation_rate == 1.0
    assert cf_stats.p95_latency_ms >= 0


# --- Traduzione degli offset fra testo unito e segmenti ---------------------


def _outcomes_for(segments: list[str], separator: str = "\n"):
    """Esegue i validator sul testo UNITO, come fa il gateway."""
    from testudo.core.engine import RuleOutcome
    from testudo.spi.contract import Severity as _Sev
    from testudo.validators.it_fiscal import ItalianFiscalIdValidator

    joined = separator.join(segments)
    verdict = ItalianFiscalIdValidator().validate(
        ValidationRequest(tenant_id=TENANT, content=joined)
    )
    return [RuleOutcome(rule_id="r", action=RuleAction.REDACT, verdict=verdict, applied_severity=_Sev.HIGH)]


def test_offset_tradotti_correttamente_fra_segmenti():
    """Difetto reale trovato in fase di test del gateway: gli offset sono
    relativi al testo unito, applicarli ai singoli segmenti corrompe il
    contenuto — la posizione 15 del testo unito cade a meta' di una parola del
    secondo segmento. Silenzioso: non solleva eccezioni, altera il testo."""
    from testudo.core.redaction import redact_segments

    segments = ["pratica di MRTMTT25D09F205Z", "documento senza dati", "altro MRTMTT25D09F205Z qui"]
    results = redact_segments(segments, _outcomes_for(segments))

    assert "MRTMTT25D09F205Z" not in results[0].content
    assert results[0].content == "pratica di [IT_CODICE_FISCALE]"
    assert results[1].content == "documento senza dati"  # non toccato
    assert not results[1].modified
    assert results[2].content == "altro [IT_CODICE_FISCALE] qui"


def test_segmento_senza_rilevamenti_resta_identico():
    from testudo.core.redaction import redact_segments

    segments = ["nessun dato", "neanche qui"]
    results = redact_segments(segments, _outcomes_for(segments))
    assert [r.content for r in results] == segments
    assert not any(r.modified for r in results)


def test_solo_le_regole_redact_agiscono_sui_segmenti():
    from testudo.core.engine import RuleOutcome
    from testudo.core.redaction import redact_segments
    from testudo.spi.contract import Severity as _Sev
    from testudo.validators.it_fiscal import ItalianFiscalIdValidator

    segments = ["pratica di MRTMTT25D09F205Z"]
    verdict = ItalianFiscalIdValidator().validate(
        ValidationRequest(tenant_id=TENANT, content=segments[0]))
    outcomes = [RuleOutcome(rule_id="r", action=RuleAction.WARN, verdict=verdict, applied_severity=_Sev.HIGH)]
    assert redact_segments(segments, outcomes)[0].content == segments[0]
