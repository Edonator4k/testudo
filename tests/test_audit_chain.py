# SPDX-License-Identifier: Apache-2.0
"""Test della catena di audit."""

from __future__ import annotations

import pytest

from testudo.core.audit import (
    AuditEvent,
    AuditEventType,
    AuditTrail,
    ChainVerificationError,
    InMemoryAuditSink,
)
from testudo.core.tenancy import TenantId


def _event(subject: str) -> AuditEvent:
    return AuditEvent(
        tenant_id=TenantId("banca-a"),
        event_id=f"evt-{subject}",
        event_type=AuditEventType.POLICY_PROMOTED,
        actor="risk.manager",
        subject=subject,
    )


def test_catena_valida():
    trail = AuditTrail(sink := InMemoryAuditSink())
    for i in range(3):
        trail.record(_event(str(i)))
    AuditTrail.verify_chain(sink.read(TenantId("banca-a")))


def test_manomissione_rilevata():
    """La catena rende una manomissione RILEVABILE, non impossibile.

    Va dichiarato onestamente al cliente in questi termini: l'immutabilita'
    forte richiederebbe WORM storage o notarizzazione esterna (open-questions.md Q7).
    """
    trail = AuditTrail(sink := InMemoryAuditSink())
    for i in range(3):
        trail.record(_event(str(i)))

    events = sink.read(TenantId("banca-a"))
    events[1] = events[1].model_copy(update={"actor": "attaccante"})

    with pytest.raises(ChainVerificationError):
        AuditTrail.verify_chain(events)


def test_catene_separate_per_tenant():
    trail = AuditTrail(sink := InMemoryAuditSink())
    trail.record(_event("a"))
    trail.record(
        AuditEvent(
            tenant_id=TenantId("assicurazione-b"),
            event_id="evt-b",
            event_type=AuditEventType.POLICY_CREATED,
            actor="x",
            subject="b",
        )
    )
    AuditTrail.verify_chain(sink.read(TenantId("banca-a")))
    AuditTrail.verify_chain(sink.read(TenantId("assicurazione-b")))
