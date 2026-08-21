# SPDX-License-Identifier: Apache-2.0
"""Policy engine — orchestra i validator secondo la policy in vigore.

Importa SOLO da testudo.spi e testudo.core. Non sa quali motori esistano
dietro il registry: e' esattamente la proprieta' che consente di sostituire
LLM Guard o Guardrails senza toccare questo file.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Sequence

from pydantic import BaseModel, ConfigDict, Field

from testudo.core.audit import AuditEvent, AuditEventType, AuditTrail
from testudo.core.policy import Environment, PolicyVersion, Rule, RuleAction
from testudo.core.tenancy import Tenant, TenantId, current_tenant
from testudo.spi.contract import (
    CostClass,
    Direction,
    Outcome,
    Provenance,
    Severity,
    ValidationRequest,
    Verdict,
)
from testudo.spi.registry import ValidatorNotFoundError, ValidatorRegistry


class RuleOutcome(BaseModel):
    """Esito di una singola regola: il verdetto tecnico piu' la decisione di policy."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    action: RuleAction
    verdict: Verdict
    applied_severity: Severity = Field(
        description="Severita' dalla policy del tenant, non dal validator"
    )


class Decision(BaseModel):
    """Decisione complessiva restituita al chiamante e registrata nell'audit."""

    model_config = ConfigDict(frozen=True)

    decision_id: str
    tenant_id: TenantId
    policy_id: str
    policy_version: int
    environment: Environment
    direction: Direction

    blocked: bool
    action: RuleAction
    rule_outcomes: Sequence[RuleOutcome]
    total_latency_ms: float
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def blocking_rules(self) -> list[RuleOutcome]:
        return [o for o in self.rule_outcomes if o.action is RuleAction.BLOCK and o.verdict.is_blocking()]


class PolicyEngine:
    """Valuta una richiesta contro la policy in vigore e registra tutto.

    Nota di design: le regole sono valutate in sequenza e NON si interrompe al
    primo blocco. Costa latenza, ma un report che elenca una sola violazione
    quando ce ne sono quattro e' inutile per un compliance officer — e la
    completezza del report e' cio' che vendiamo. Il fail-fast e' una
    ottimizzazione futura, attivabile per tenant. Vedi open-questions.md Q8.
    """

    def __init__(self, registry: ValidatorRegistry, audit: AuditTrail) -> None:
        self._registry = registry
        self._audit = audit

    def evaluate(
        self,
        request: ValidationRequest,
        policy: PolicyVersion,
        environment: Environment,
        tenant: Tenant,
        actor: str = "system",
    ) -> Decision:
        # Difesa in profondita': il tenant del contesto deve coincidere con
        # quello della richiesta. Una discrepanza qui e' un bug di routing e
        # non deve mai degradare in una lettura cross-tenant.
        scoped = current_tenant()
        if scoped != request.tenant_id or scoped != policy.tenant_id:
            raise PermissionError(
                "Tenant del contesto incoerente con la richiesta o con la policy"
            )

        started = time.perf_counter()
        outcomes: list[RuleOutcome] = []

        for rule in policy.enabled_rules(request.direction):
            outcomes.append(self._apply_rule(rule, request))

        total_latency = (time.perf_counter() - started) * 1000.0
        decision = self._build_decision(request, policy, environment, outcomes, total_latency)
        self._record(decision, request, tenant, actor)
        return decision

    async def evaluate_async(
        self,
        request: ValidationRequest,
        policy: PolicyVersion,
        environment: Environment,
        tenant: Tenant,
        actor: str = "system",
        executor: ThreadPoolExecutor | None = None,
    ) -> Decision:
        """Come `evaluate`, ma esegue in parallelo i validator costosi.

        Politica di scheduling, derivata da una MISURA e non da un'intuizione
        (docs/roadmap-priorities.md §2.5):

          - CostClass.INLINE  -> in sequenza. Parallelizzare i validator
            deterministici PEGGIORA la latenza (misurato 0,2x): il dispatch dei
            thread costa piu' del lavoro, che e' sub-millisecondo.
          - CostClass.OFFLOAD -> in parallelo su thread pool. Misurato 4,8x su
            cinque classificatori da 40 ms.

        Non si interrompe al primo blocco: il parallelismo rende la completezza
        del report GRATUITA, perche' il costo e' quello del validator piu' lento
        e non della somma. E' il report completo che vende, non il millisecondo
        risparmiato.
        """
        scoped = current_tenant()
        if scoped != request.tenant_id or scoped != policy.tenant_id:
            raise PermissionError("Tenant del contesto incoerente con la richiesta o con la policy")

        started = time.perf_counter()
        rules = policy.enabled_rules(request.direction)

        inline: list[tuple[int, Rule]] = []
        offload: list[tuple[int, Rule]] = []
        for idx, rule in enumerate(rules):
            try:
                spec = self._registry.get(rule.validator_id).spec
                cost = spec.cost_class
            except Exception:  # noqa: BLE001 — validator mancante: gestito da _apply_rule
                cost = CostClass.INLINE
            (offload if cost is CostClass.OFFLOAD else inline).append((idx, rule))

        results: dict[int, RuleOutcome] = {}

        # I costosi partono per primi, cosi' girano mentre gli inline sono in corso.
        pending = []
        if offload:
            loop = asyncio.get_running_loop()
            own_executor = executor is None
            pool = executor or ThreadPoolExecutor(max_workers=min(8, len(offload)))
            try:
                pending = [
                    (idx, loop.run_in_executor(pool, self._apply_rule, rule, request))
                    for idx, rule in offload
                ]
                for idx, rule in inline:
                    results[idx] = self._apply_rule(rule, request)
                for idx, future in pending:
                    results[idx] = await future
            finally:
                if own_executor:
                    pool.shutdown(wait=False)
        else:
            for idx, rule in inline:
                results[idx] = self._apply_rule(rule, request)

        outcomes = [results[i] for i in sorted(results)]
        total_latency = (time.perf_counter() - started) * 1000.0
        decision = self._build_decision(request, policy, environment, outcomes, total_latency)
        self._record(decision, request, tenant, actor)
        return decision

    def _build_decision(
        self,
        request: ValidationRequest,
        policy: PolicyVersion,
        environment: Environment,
        outcomes: list[RuleOutcome],
        total_latency: float,
    ) -> Decision:
        blocking = [o for o in outcomes if o.action is RuleAction.BLOCK and o.verdict.is_blocking()]
        return Decision(
            decision_id=str(uuid.uuid4()),
            tenant_id=request.tenant_id,
            policy_id=policy.policy_id,
            policy_version=policy.version,
            environment=environment,
            direction=request.direction,
            blocked=bool(blocking),
            action=RuleAction.BLOCK if blocking else self._strongest_action(outcomes),
            rule_outcomes=outcomes,
            total_latency_ms=total_latency,
        )

    def _apply_rule(self, rule: Rule, request: ValidationRequest) -> RuleOutcome:
        try:
            validator = self._registry.get(rule.validator_id)
        except ValidatorNotFoundError:
            # Un validator mancante non e' una violazione di policy: e' un
            # guasto. Restituirlo come FAIL bloccherebbe traffico legittimo
            # del cliente per un nostro errore di configurazione.
            return RuleOutcome(
                rule_id=rule.rule_id,
                action=RuleAction.LOG_ONLY,
                applied_severity=rule.severity,
                verdict=self._error_verdict(
                    rule, request, f"Validator non disponibile: {rule.validator_id}"
                ),
            )

        started = time.perf_counter()
        try:
            verdict = validator.validate(request)
        except Exception as exc:  # noqa: BLE001 — il contratto SPI vieta le eccezioni; ci difendiamo comunque
            elapsed = (time.perf_counter() - started) * 1000.0
            verdict = self._error_verdict(
                rule, request, f"Errore del validator: {type(exc).__name__}", latency_ms=elapsed
            )
            return RuleOutcome(
                rule_id=rule.rule_id,
                action=RuleAction.LOG_ONLY,
                applied_severity=rule.severity,
                verdict=verdict,
            )

        # La severita' del verdetto tecnico e' sovrascritta da quella di policy:
        # e' il cliente a decidere quanto grave sia un rilevamento nel suo contesto.
        applied = rule.severity
        action = rule.action if verdict.outcome is not Outcome.PASS else RuleAction.LOG_ONLY

        if rule.threshold is not None and verdict.findings:
            top = max((f.score or 0.0) for f in verdict.findings)
            if top < rule.threshold:
                action = RuleAction.LOG_ONLY

        return RuleOutcome(
            rule_id=rule.rule_id, action=action, applied_severity=applied, verdict=verdict
        )

    @staticmethod
    def _error_verdict(
        rule: Rule, request: ValidationRequest, message: str, latency_ms: float = 0.0
    ) -> Verdict:
        return Verdict(
            outcome=Outcome.ERROR,
            severity=Severity.INFO,
            explanation=(
                "Il controllo non ha potuto essere eseguito. Non e' stata "
                "rilevata alcuna violazione: il contenuto non e' stato verificato."
            ),
            provenance=Provenance(
                validator_id=rule.validator_id,
                validator_version="unknown",
                engine="core",
                latency_ms=latency_ms,
                input_sha256=request.content_hash(),
            ),
        )

    @staticmethod
    def _strongest_action(outcomes: Sequence[RuleOutcome]) -> RuleAction:
        order = [RuleAction.LOG_ONLY, RuleAction.WARN, RuleAction.REDACT, RuleAction.BLOCK]
        strongest = RuleAction.LOG_ONLY
        for o in outcomes:
            if o.verdict.outcome in (Outcome.PASS, Outcome.ERROR):
                continue
            if order.index(o.action) > order.index(strongest):
                strongest = o.action
        return strongest

    def _record(
        self, decision: Decision, request: ValidationRequest, tenant: Tenant, actor: str
    ) -> None:
        for outcome in decision.rule_outcomes:
            self._audit.record(
                AuditEvent(
                    tenant_id=decision.tenant_id,
                    event_id=str(uuid.uuid4()),
                    event_type=AuditEventType.VALIDATION_DECISION,
                    actor=actor,
                    subject=decision.decision_id,
                    outcome=outcome.verdict.outcome,
                    severity=outcome.applied_severity,
                    provenance=outcome.verdict.provenance,
                    policy_id=decision.policy_id,
                    policy_version=decision.policy_version,
                    rule_id=outcome.rule_id,
                    explanation=outcome.verdict.explanation,
                    endpoint_id=request.metadata.get("endpoint_id") if request.metadata else None,
                    direction=decision.direction.value,
                    findings=[
                        f.model_dump(exclude_none=True) for f in outcome.verdict.findings
                    ],
                    payload_sha256=request.content_hash(),
                    payload=request.content if tenant.store_payloads else None,
                    details={
                        "action": outcome.action.value,
                        "environment": decision.environment.value,
                        "direction": decision.direction.value,
                    },
                )
            )
