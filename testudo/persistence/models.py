# SPDX-License-Identifier: Apache-2.0
"""Tabelle.

Nota di progetto sull'audit: la tabella e' append-only per contratto. Il codice
non espone update ne' delete, e in PostgreSQL il divieto va imposto anche via
GRANT sul ruolo applicativo — il codice cambia sotto pressione, i permessi del
database no.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from testudo.persistence.db import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class TenantRow(Base):
    __tablename__ = "tenants"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(255))
    deployment_mode: Mapped[str] = mapped_column(String(32), default="saas")
    audit_retention_days: Mapped[int] = mapped_column(Integer, default=730)
    store_payloads: Mapped[bool] = mapped_column(Boolean, default=False)


class PolicyVersionRow(Base):
    __tablename__ = "policy_versions"
    __table_args__ = (UniqueConstraint("tenant_id", "policy_id", "version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True)
    policy_id: Mapped[str] = mapped_column(String(128), index=True)
    version: Mapped[int] = mapped_column(Integer)
    payload: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class PolicyBindingRow(Base):
    __tablename__ = "policy_bindings"
    __table_args__ = (UniqueConstraint("tenant_id", "policy_id", "environment"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True)
    policy_id: Mapped[str] = mapped_column(String(128))
    environment: Mapped[str] = mapped_column(String(16))
    payload: Mapped[dict] = mapped_column(JSON)


class DeclarativeRuleRow(Base):
    __tablename__ = "declarative_rules"
    __table_args__ = (UniqueConstraint("tenant_id", "rule_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_id: Mapped[str] = mapped_column(String(128))
    definition_sha256: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class EndpointRow(Base):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("tenant_id", "endpoint_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True)
    endpoint_id: Mapped[str] = mapped_column(String(128), unique=True)
    payload: Mapped[dict] = mapped_column(JSON)


class AuditEventRow(Base):
    """Registro append-only. Le colonne estratte servono ai filtri della GUI.

    I campi duplicati rispetto a `payload` non sono ridondanza inutile: senza
    colonne indicizzate, filtrare per tipologia di rilevazione su milioni di
    righe significherebbe leggere e deserializzare ogni JSON.
    """

    __tablename__ = "audit_events"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True)
    event_type: Mapped[str] = mapped_column(String(48), index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    actor: Mapped[str] = mapped_column(String(255))
    subject: Mapped[str] = mapped_column(String(255))

    outcome: Mapped[str | None] = mapped_column(String(16), index=True, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(16), index=True, nullable=True)
    direction: Mapped[str | None] = mapped_column(String(16), index=True, nullable=True)
    endpoint_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    policy_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    policy_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    validator_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)

    finding_kinds: Mapped[str | None] = mapped_column(Text, nullable=True)
    """Tipologie rilevate, separate da virgola. Consente il filtro per tipo di
    rilevazione — la domanda che pone davvero un compliance officer."""

    prev_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON)


Index("ix_audit_tenant_time", AuditEventRow.tenant_id, AuditEventRow.occurred_at.desc())
Index("ix_audit_tenant_kind", AuditEventRow.tenant_id, AuditEventRow.finding_kinds)
