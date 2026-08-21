# SPDX-License-Identifier: Apache-2.0
"""Reportistica e osservabilita' — punto di vendita #2.

Aggrega gli eventi di audit in metriche utili a un compliance officer, non a un
SRE: violazioni per regola, distribuzione delle severita', latenza per
validator, tasso di falsi positivi segnalati.

Nota di design: le metriche si calcolano SEMPRE dall'audit trail, mai da un
contatore separato. Un contatore che diverge dal registro produce due verita' —
e in un audit la domanda successiva e' quale delle due sia quella vera.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Sequence

from pydantic import BaseModel, ConfigDict

from testudo.core.audit import AuditEvent, AuditEventType
from testudo.spi.contract import Outcome, Severity


class ValidatorStats(BaseModel):
    model_config = ConfigDict(frozen=True)

    validator_id: str
    evaluations: int
    violations: int
    errors: int
    avg_latency_ms: float
    p95_latency_ms: float
    false_positives: int

    @property
    def violation_rate(self) -> float:
        return self.violations / self.evaluations if self.evaluations else 0.0

    @property
    def false_positive_rate(self) -> float:
        """Tasso di falsi positivi SEGNALATI, non reali.

        E' un limite da dichiarare al cliente: misura solo cio' che qualcuno ha
        contestato. Un falso positivo che nessuno segnala resta invisibile a
        questa metrica — motivo per cui la modalita' shadow (LOG_ONLY) resta
        indispensabile per una misura non distorta.
        """
        return self.false_positives / self.violations if self.violations else 0.0


class ComplianceReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    tenant_id: str
    period_start: datetime | None
    period_end: datetime | None
    total_decisions: int
    total_violations: int
    blocked: int
    by_severity: dict[str, int]
    by_rule: dict[str, int]
    validators: Sequence[ValidatorStats]
    chain_verified: bool

    def summary_line(self) -> str:
        return (
            f"{self.total_decisions} valutazioni, {self.total_violations} violazioni, "
            f"{self.blocked} bloccate. Catena di audit "
            f"{'verificata' if self.chain_verified else 'NON VERIFICATA'}."
        )


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(int(round(pct * (len(ordered) - 1))), len(ordered) - 1)
    return ordered[idx]


def build_report(
    tenant_id: str, events: Sequence[AuditEvent], chain_verified: bool = False
) -> ComplianceReport:
    decisions = [e for e in events if e.event_type is AuditEventType.VALIDATION_DECISION]

    by_severity: Counter[str] = Counter()
    by_rule: Counter[str] = Counter()
    latencies: dict[str, list[float]] = defaultdict(list)
    counts: dict[str, Counter[str]] = defaultdict(Counter)

    violations = 0
    for event in decisions:
        vid = event.provenance.validator_id if event.provenance else "sconosciuto"
        counts[vid]["evaluations"] += 1
        if event.provenance:
            latencies[vid].append(event.provenance.latency_ms)

        if event.outcome is Outcome.ERROR:
            counts[vid]["errors"] += 1
        elif event.outcome in (Outcome.FAIL, Outcome.WARN):
            violations += 1
            counts[vid]["violations"] += 1
            by_severity[(event.severity or Severity.INFO).value] += 1
            if event.rule_id:
                by_rule[event.rule_id] += 1

        if event.details.get("false_positive") == "true":
            counts[vid]["false_positives"] += 1

    stats = [
        ValidatorStats(
            validator_id=vid,
            evaluations=c["evaluations"],
            violations=c["violations"],
            errors=c["errors"],
            avg_latency_ms=round(sum(latencies[vid]) / len(latencies[vid]), 3) if latencies[vid] else 0.0,
            p95_latency_ms=round(_percentile(latencies[vid], 0.95), 3),
            false_positives=c["false_positives"],
        )
        for vid, c in sorted(counts.items())
    ]

    blocked = sum(1 for e in decisions if e.details.get("action") == "block")
    timestamps = [e.occurred_at for e in decisions]

    return ComplianceReport(
        tenant_id=tenant_id,
        period_start=min(timestamps) if timestamps else None,
        period_end=max(timestamps) if timestamps else None,
        total_decisions=len(decisions),
        total_violations=violations,
        blocked=blocked,
        by_severity=dict(by_severity),
        by_rule=dict(by_rule),
        validators=stats,
        chain_verified=chain_verified,
    )
