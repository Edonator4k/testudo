# SPDX-License-Identifier: Apache-2.0
"""Implementazioni degli store su SQLAlchemy."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from sqlalchemy import delete, func, select

from testudo.core.audit import GENESIS_HASH, AuditEvent, AuditSink
from testudo.core.endpoints import ProtectedEndpoint
from testudo.core.policy import PolicyBinding, PolicyVersion
from testudo.core.tenancy import Tenant, TenantId
logger = logging.getLogger("testudo.persistence")

from testudo.persistence.models import (
    AuditEventRow,
    DeclarativeRuleRow,
    EndpointRow,
    PolicyBindingRow,
    PolicyVersionRow,
    TenantRow,
)


class SqlAuditSink(AuditSink):
    """Registro append-only su database.

    Nessun metodo di update o delete oltre alla purga per scadenza, che e' a sua
    volta tracciata. La catena di hash sopravvive ai riavvii: `last_hash` la
    ricostruisce dall'ultimo evento persistito, che e' la ragione per cui il
    registro resta verificabile end-to-end anche dopo un restart.
    """

    def __init__(self, session_factory) -> None:
        self._sf = session_factory

    def append(self, event: AuditEvent) -> AuditEvent:
        kinds = sorted({f.get("kind", "") for f in event.findings if f.get("kind")})
        with self._sf() as session:
            session.add(
                AuditEventRow(
                    tenant_id=event.tenant_id,
                    event_id=event.event_id,
                    event_type=event.event_type.value,
                    occurred_at=event.occurred_at,
                    actor=event.actor,
                    subject=event.subject,
                    outcome=event.outcome.value if event.outcome else None,
                    severity=event.severity.value if event.severity else None,
                    direction=event.direction,
                    endpoint_id=event.endpoint_id,
                    policy_id=event.policy_id,
                    policy_version=event.policy_version,
                    rule_id=event.rule_id,
                    validator_id=event.provenance.validator_id if event.provenance else None,
                    latency_ms=event.provenance.latency_ms if event.provenance else None,
                    finding_kinds=",".join(kinds) or None,
                    prev_hash=event.prev_hash,
                    event_hash=event.event_hash,
                    payload=event.model_dump(mode="json"),
                )
            )
            session.commit()
        return event

    def last_hash(self, tenant_id: TenantId) -> str:
        with self._sf() as session:
            row = session.execute(
                select(AuditEventRow.event_hash)
                .where(AuditEventRow.tenant_id == tenant_id)
                .order_by(AuditEventRow.seq.desc())
                .limit(1)
            ).scalar_one_or_none()
        return row or GENESIS_HASH

    def read(self, tenant_id: TenantId, limit: int | None = None) -> list[AuditEvent]:
        with self._sf() as session:
            stmt = (
                select(AuditEventRow.payload)
                .where(AuditEventRow.tenant_id == tenant_id)
                .order_by(AuditEventRow.seq)
            )
            rows = session.execute(stmt).scalars().all()
        events = [AuditEvent(**payload) for payload in rows]
        return events[-limit:] if limit else events

    # --- Interrogazioni per la GUI ------------------------------------------

    def query(
        self,
        tenant_id: str,
        *,
        finding_kind: str | None = None,
        rule_id: str | None = None,
        validator_id: str | None = None,
        endpoint_id: str | None = None,
        severity: str | None = None,
        outcome: str | None = None,
        direction: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Interrogazione filtrata. Restituisce (righe, totale corrispondente).

        Il totale e' separato dalla pagina perche' un report che mostra "50
        risultati" quando ce ne sono 4.000 induce in errore chi lo legge.
        """
        conditions = [AuditEventRow.tenant_id == tenant_id]
        if finding_kind:
            conditions.append(AuditEventRow.finding_kinds.contains(finding_kind))
        if rule_id:
            conditions.append(AuditEventRow.rule_id == rule_id)
        if validator_id:
            conditions.append(AuditEventRow.validator_id == validator_id)
        if endpoint_id:
            conditions.append(AuditEventRow.endpoint_id == endpoint_id)
        if severity:
            conditions.append(AuditEventRow.severity == severity)
        if outcome:
            conditions.append(AuditEventRow.outcome == outcome)
        if direction:
            conditions.append(AuditEventRow.direction == direction)
        if event_type:
            conditions.append(AuditEventRow.event_type == event_type)
        if since:
            conditions.append(AuditEventRow.occurred_at >= since)

        with self._sf() as session:
            total = session.execute(
                select(func.count()).select_from(AuditEventRow).where(*conditions)
            ).scalar_one()
            rows = session.execute(
                select(AuditEventRow)
                .where(*conditions)
                .order_by(AuditEventRow.occurred_at.desc(), AuditEventRow.seq.desc())
                .limit(limit)
                .offset(offset)
            ).scalars().all()
            out = [
                {
                    "seq": r.seq,
                    "event_id": r.event_id,
                    "event_type": r.event_type,
                    "occurred_at": r.occurred_at.isoformat(),
                    "actor": r.actor,
                    "subject": r.subject,
                    "outcome": r.outcome,
                    "severity": r.severity,
                    "direction": r.direction,
                    "endpoint_id": r.endpoint_id,
                    "policy_id": r.policy_id,
                    "policy_version": r.policy_version,
                    "rule_id": r.rule_id,
                    "validator_id": r.validator_id,
                    "latency_ms": r.latency_ms,
                    "finding_kinds": (r.finding_kinds or "").split(",") if r.finding_kinds else [],
                    "event_hash": r.event_hash,
                    "payload": r.payload,
                }
                for r in rows
            ]
        return out, total

    def facets(self, tenant_id: str, since: datetime | None = None) -> dict[str, Any]:
        """Conteggi per dimensione, per la vista di sintesi cliccabile."""
        conditions = [AuditEventRow.tenant_id == tenant_id]
        if since:
            conditions.append(AuditEventRow.occurred_at >= since)

        def _count_by(column):
            with self._sf() as session:
                rows = session.execute(
                    select(column, func.count())
                    .where(*conditions, column.is_not(None))
                    .group_by(column)
                    .order_by(func.count().desc())
                ).all()
            return [{"value": v, "count": c} for v, c in rows]

        # Le tipologie stanno in una colonna testuale multi-valore: si espandono
        # in Python. Su PostgreSQL diventera' una tabella di associazione.
        kinds: dict[str, int] = {}
        with self._sf() as session:
            for (raw,) in session.execute(
                select(AuditEventRow.finding_kinds).where(*conditions, AuditEventRow.finding_kinds.is_not(None))
            ).all():
                for kind in raw.split(","):
                    if kind:
                        kinds[kind] = kinds.get(kind, 0) + 1

        return {
            "finding_kinds": sorted(
                ({"value": k, "count": c} for k, c in kinds.items()),
                key=lambda x: -x["count"],
            ),
            "rules": _count_by(AuditEventRow.rule_id),
            "validators": _count_by(AuditEventRow.validator_id),
            "endpoints": _count_by(AuditEventRow.endpoint_id),
            "severities": _count_by(AuditEventRow.severity),
            "directions": _count_by(AuditEventRow.direction),
            "event_types": _count_by(AuditEventRow.event_type),
        }

    def purge_expired(self, tenant_id: str, retention_days: int) -> int:
        """Unica operazione non-append ammessa. Tracciata dal chiamante."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        with self._sf() as session:
            result = session.execute(
                delete(AuditEventRow).where(
                    AuditEventRow.tenant_id == tenant_id, AuditEventRow.occurred_at < cutoff
                )
            )
            session.commit()
        return result.rowcount or 0


class SqlStateStore:
    """Persistenza della configurazione: tenant, policy, binding, regole, endpoint.

    Serializzata come JSON del modello di dominio. La scelta e' deliberata per il
    prototipo: il dominio evolve ancora, e normalizzare ora significherebbe una
    migrazione a ogni campo aggiunto. Le colonne indicizzate estratte sono quelle
    su cui si interroga davvero.
    """

    def __init__(self, session_factory) -> None:
        self._sf = session_factory

    # --- Tenant ---
    def save_tenant(self, tenant: Tenant) -> None:
        with self._sf() as session:
            row = session.get(TenantRow, tenant.tenant_id)
            if row is None:
                row = TenantRow(tenant_id=tenant.tenant_id)
                session.add(row)
            row.display_name = tenant.display_name
            row.deployment_mode = tenant.deployment_mode.value
            row.audit_retention_days = tenant.audit_retention_days
            row.store_payloads = tenant.store_payloads
            session.commit()

    def load_tenants(self) -> list[Tenant]:
        with self._sf() as session:
            rows = session.execute(select(TenantRow)).scalars().all()
            return [
                Tenant(
                    tenant_id=TenantId(r.tenant_id),
                    display_name=r.display_name,
                    deployment_mode=r.deployment_mode,
                    audit_retention_days=r.audit_retention_days,
                    store_payloads=r.store_payloads,
                )
                for r in rows
            ]

    # --- Policy ---
    def save_policy(self, policy: PolicyVersion) -> None:
        with self._sf() as session:
            existing = session.execute(
                select(PolicyVersionRow).where(
                    PolicyVersionRow.tenant_id == policy.tenant_id,
                    PolicyVersionRow.policy_id == policy.policy_id,
                    PolicyVersionRow.version == policy.version,
                )
            ).scalar_one_or_none()
            payload = policy.model_dump(mode="json")
            if existing:
                existing.payload = payload
            else:
                session.add(PolicyVersionRow(
                    tenant_id=policy.tenant_id, policy_id=policy.policy_id,
                    version=policy.version, payload=payload))
            session.commit()

    def load_policies(self) -> list[PolicyVersion]:
        with self._sf() as session:
            rows = session.execute(select(PolicyVersionRow.payload)).scalars().all()
        return [PolicyVersion(**p) for p in rows]

    def save_binding(self, binding: PolicyBinding) -> None:
        with self._sf() as session:
            existing = session.execute(
                select(PolicyBindingRow).where(
                    PolicyBindingRow.tenant_id == binding.tenant_id,
                    PolicyBindingRow.policy_id == binding.policy_id,
                    PolicyBindingRow.environment == binding.environment.value,
                )
            ).scalar_one_or_none()
            payload = binding.model_dump(mode="json")
            if existing:
                existing.payload = payload
            else:
                session.add(PolicyBindingRow(
                    tenant_id=binding.tenant_id, policy_id=binding.policy_id,
                    environment=binding.environment.value, payload=payload))
            session.commit()

    def load_bindings(self) -> list[PolicyBinding]:
        with self._sf() as session:
            rows = session.execute(select(PolicyBindingRow.payload)).scalars().all()
        return [PolicyBinding(**p) for p in rows]

    # --- Regole dichiarative ---
    def save_declarative(self, tenant_id: str, rule_id: str, definition_hash: str, payload: dict) -> None:
        with self._sf() as session:
            existing = session.execute(
                select(DeclarativeRuleRow).where(
                    DeclarativeRuleRow.tenant_id == tenant_id, DeclarativeRuleRow.rule_id == rule_id
                )
            ).scalar_one_or_none()
            if existing:
                existing.payload = payload
                existing.definition_sha256 = definition_hash
            else:
                session.add(DeclarativeRuleRow(
                    tenant_id=tenant_id, rule_id=rule_id,
                    definition_sha256=definition_hash, payload=payload))
            session.commit()

    def delete_declarative(self, tenant_id: str, rule_id: str) -> None:
        with self._sf() as session:
            session.execute(delete(DeclarativeRuleRow).where(
                DeclarativeRuleRow.tenant_id == tenant_id, DeclarativeRuleRow.rule_id == rule_id))
            session.commit()

    def load_declarative(self) -> list[dict]:
        with self._sf() as session:
            return list(session.execute(select(DeclarativeRuleRow.payload)).scalars().all())

    # --- Endpoint ---
    def save_endpoint(self, endpoint: ProtectedEndpoint) -> None:
        with self._sf() as session:
            existing = session.execute(
                select(EndpointRow).where(EndpointRow.endpoint_id == endpoint.endpoint_id)
            ).scalar_one_or_none()
            payload = endpoint.model_dump(mode="json")
            if existing:
                existing.payload = payload
                existing.tenant_id = endpoint.tenant_id
            else:
                session.add(EndpointRow(
                    tenant_id=endpoint.tenant_id, endpoint_id=endpoint.endpoint_id, payload=payload))
            session.commit()

    def delete_endpoint(self, endpoint_id: str) -> None:
        with self._sf() as session:
            session.execute(delete(EndpointRow).where(EndpointRow.endpoint_id == endpoint_id))
            session.commit()

    # Rinomine di campo fra versioni. Senza questa mappa pydantic scarterebbe il
    # campo vecchio e il nuovo tornerebbe al default: una funzionalita' attiva si
    # spegnerebbe in silenzio al primo aggiornamento del prodotto. E' il tipo di
    # regressione che si scopre in produzione, dal comportamento e non da un errore.
    _RINOMINE = {"fail_closed_session": "fail_closed_turn"}

    def load_endpoints(self) -> list[ProtectedEndpoint]:
        with self._sf() as session:
            rows = session.execute(select(EndpointRow.payload)).scalars().all()

        endpoints: list[ProtectedEndpoint] = []
        migrati: list[str] = []
        for payload in rows:
            aggiornato = dict(payload)
            for vecchio, nuovo in self._RINOMINE.items():
                if vecchio in aggiornato:
                    aggiornato.setdefault(nuovo, aggiornato.pop(vecchio))
                    migrati.append(aggiornato.get("endpoint_id", "?"))
            endpoints.append(ProtectedEndpoint(**aggiornato))

        if migrati:
            logger.info(
                "migrati campi rinominati su %d endpoint: %s", len(migrati), sorted(set(migrati))
            )
            # Riscrittura durevole: la migrazione avviene una volta sola.
            for endpoint in endpoints:
                if endpoint.endpoint_id in migrati:
                    self.save_endpoint(endpoint)
        return endpoints

    def is_empty(self) -> bool:
        with self._sf() as session:
            return session.execute(select(func.count()).select_from(TenantRow)).scalar_one() == 0
