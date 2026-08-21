# SPDX-License-Identifier: Apache-2.0
"""Persistenza: la configurazione e il registro sopravvivono al riavvio.

E' il requisito che rende il prototipo dimostrabile: un endpoint configurato
davanti a un cliente non puo' sparire al primo restart.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from testudo.api.composition import Platform
from testudo.core.audit import AuditEvent, AuditEventType, AuditTrail
from testudo.core.endpoints import ProtectedEndpoint
from testudo.core.tenancy import TenantId, tenant_scope
from testudo.validators.declarative import DeclarativeRule, MatchKind


@pytest.fixture()
def db_url() -> str:
    return f"sqlite:///{Path(tempfile.mkdtemp(prefix='testudo-persist-')) / 'p.db'}"


def test_seeding_una_sola_volta(db_url):
    """Il seeding su database gia' popolato sovrascriverebbe le modifiche del
    cliente: il difetto peggiore per un prodotto di configurazione."""
    first = Platform(db_url)
    first.drop_endpoint("geo-insight")
    assert first.endpoints.get("geo-insight") is None

    second = Platform(db_url)  # riavvio
    assert second.endpoints.get("geo-insight") is None  # non ricompare


def test_endpoint_sopravvive_al_riavvio(db_url):
    platform = Platform(db_url)
    platform.put_endpoint(ProtectedEndpoint(
        tenant_id=TenantId("banca-demo"), endpoint_id="prova-persistenza",
        display_name="Prova", workspace_id="ws",
        upstream_base_url="https://api.openai.com/v1", policy_id="pol-dati-personali"))

    riavviato = Platform(db_url)
    ripreso = riavviato.endpoints.get("prova-persistenza")
    assert ripreso is not None
    assert ripreso.upstream_base_url == "https://api.openai.com/v1"


def test_regola_dichiarativa_sopravvive_al_riavvio(db_url):
    platform = Platform(db_url)
    platform.put_declarative(DeclarativeRule(
        rule_id="banca-demo.persistente", tenant_id="banca-demo", display_name="Persistente",
        kind=MatchKind.TERMS, terms=["Termine Persistente"],
        should_match=["contiene Termine Persistente"], should_not_match=["altro"]))

    riavviato = Platform(db_url)
    spec = next((s for s in riavviato.validators.specs()
                 if s.validator_id == "banca-demo.persistente"), None)
    assert spec is not None


def test_catena_di_audit_continua_dopo_il_riavvio(db_url):
    """La catena deve restare verificabile end-to-end attraverso un restart:
    altrimenti ogni riavvio produrrebbe una discontinuita' indistinguibile da
    una manomissione."""
    platform = Platform(db_url)
    tenant = TenantId("banca-demo")
    with tenant_scope(tenant):
        for i in range(3):
            platform.audit.record(AuditEvent(
                tenant_id=tenant, event_id=f"pre-{i}",
                event_type=AuditEventType.POLICY_PROMOTED, actor="a", subject=str(i)))

    riavviato = Platform(db_url)
    with tenant_scope(tenant):
        for i in range(2):
            riavviato.audit.record(AuditEvent(
                tenant_id=tenant, event_id=f"post-{i}",
                event_type=AuditEventType.POLICY_PROMOTED, actor="a", subject=str(i)))

    eventi = riavviato.audit_sink.read(tenant)
    assert len(eventi) == 5
    AuditTrail.verify_chain(eventi)  # nessuna discontinuita' al riavvio


def test_nuova_versione_di_policy_persistita(db_url):
    platform = Platform(db_url)
    base = platform.policies[("banca-demo", "pol-dati-personali", 1)]
    nuova = base.model_copy(update={"version": 2, "change_note": "prova"})
    platform.put_policy(nuova)

    riavviato = Platform(db_url)
    assert ("banca-demo", "pol-dati-personali", 2) in riavviato.policies


def test_database_separato_non_condivide_stato(db_url):
    """Presupposto dell'isolamento nei test e nelle installazioni multiple."""
    a = Platform(db_url)
    a.put_endpoint(ProtectedEndpoint(
        tenant_id=TenantId("banca-demo"), endpoint_id="solo-in-a", display_name="A",
        workspace_id="ws", upstream_base_url="https://x.it/v1", policy_id="pol-dati-personali"))

    altro = f"sqlite:///{Path(tempfile.mkdtemp(prefix='testudo-altro-')) / 'b.db'}"
    b = Platform(altro)
    assert b.endpoints.get("solo-in-a") is None


def test_configurazione_incoerente_impedisce_l_avvio(db_url):
    """Un binding che punta a una versione inesistente produrrebbe altrimenti un
    errore 500 alla prima richiesta di traffico reale — davanti al cliente.
    Meglio non partire: e' un difetto di configurazione, non un guasto."""
    from testudo.core.policy import Environment, PolicyBinding

    platform = Platform(db_url)
    platform.store.save_binding(PolicyBinding(
        tenant_id=TenantId("banca-demo"), policy_id="pol-dati-personali",
        environment=Environment.DEV, version=99, bound_by="errore"))

    with pytest.raises(RuntimeError, match="Configurazione incoerente"):
        Platform(db_url)


# --- Risoluzione del percorso del database ----------------------------------


def test_percorso_non_dipende_dalla_directory_di_avvio(monkeypatch, tmp_path):
    """La regressione che ha motivato il lavoro: avviare il server da un'altra
    cartella creava silenziosamente un database vuoto, poi ripopolato con i dati
    dimostrativi. La configurazione sembrava svanita, senza alcun errore."""
    import os

    from testudo.persistence.db import resolved_database_path

    monkeypatch.delenv("TESTUDO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TESTUDO_DATA_DIR", raising=False)

    dalla_radice = resolved_database_path()
    monkeypatch.chdir(tmp_path)
    da_altrove = resolved_database_path()

    assert dalla_radice == da_altrove
    assert dalla_radice.is_absolute()
    assert os.fspath(tmp_path) not in os.fspath(da_altrove)


def test_precedenza_delle_variabili(monkeypatch, tmp_path):
    from testudo.persistence.db import resolve_database_url, resolved_database_path

    monkeypatch.setenv("TESTUDO_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("TESTUDO_DATABASE_URL", raising=False)
    assert resolved_database_path() == tmp_path / "testudo.db"

    # TESTUDO_DATABASE_URL vince su TESTUDO_DATA_DIR ed e' l'unico modo per PostgreSQL.
    monkeypatch.setenv("TESTUDO_DATABASE_URL", "postgresql://host/db")
    assert resolve_database_url() == "postgresql://host/db"
    assert resolved_database_path() is None


def test_pacchetto_installato_non_scrive_dentro_l_installazione(monkeypatch):
    """Senza radice di progetto il database va nella directory dati dell'utente,
    non dentro site-packages."""
    from testudo.persistence import db

    monkeypatch.delenv("TESTUDO_DATABASE_URL", raising=False)
    monkeypatch.delenv("TESTUDO_DATA_DIR", raising=False)
    monkeypatch.setattr(db, "project_root", lambda: None)
    assert db.resolved_database_path() == db.user_data_dir() / "testudo.db"


# --- Seeding su richiesta esplicita -----------------------------------------


def test_database_vuoto_resta_vuoto_senza_richiesta(db_url):
    """In un'installazione reale i dati dimostrativi non devono comparire, e un
    database vuoto non deve sembrare popolato: mascherava il database sbagliato."""
    platform = Platform(db_url, seed=False)
    assert platform.tenants == {}
    assert platform.policies == {}
    assert platform.endpoints.list_for_tenant("banca-demo") == []


def test_seeding_esplicito_popola(db_url):
    platform = Platform(db_url, seed=True)
    assert platform.endpoints.get("geo-insight") is not None


def test_seeding_letto_dall_ambiente(db_url, monkeypatch):
    monkeypatch.setenv("TESTUDO_SEED_DEMO", "0")
    assert Platform(db_url).endpoints.get("geo-insight") is None

    monkeypatch.setenv("TESTUDO_SEED_DEMO", "true")
    assert Platform(db_url).endpoints.get("geo-insight") is not None


def test_gateway_su_istanza_vuota_non_esplode(db_url):
    """Zero endpoint e' uno stato legittimo di un'installazione nuova."""
    platform = Platform(db_url, seed=False)
    assert platform.endpoints.get("qualsiasi") is None


def test_campo_rinominato_migrato_dal_database(db_url):
    """Senza migrazione pydantic scarterebbe il campo vecchio e il nuovo
    tornerebbe al default: una funzionalita' attiva si spegnerebbe in silenzio
    al primo aggiornamento del prodotto."""
    import json

    from sqlalchemy import select, update

    from testudo.persistence.models import EndpointRow

    platform = Platform(db_url, seed=True)
    with platform.session_factory() as session:
        riga = session.execute(
            select(EndpointRow).where(EndpointRow.endpoint_id == "geo-insight-multiagente")
        ).scalar_one()
        vecchio = dict(riga.payload)
        vecchio.pop("fail_closed_turn", None)
        vecchio["fail_closed_session"] = True  # forma precedente
        session.execute(update(EndpointRow).where(EndpointRow.id == riga.id).values(payload=vecchio))
        session.commit()

    riavviato = Platform(db_url, seed=False)
    assert riavviato.endpoints.get("geo-insight-multiagente").fail_closed_turn is True


def test_avviso_se_il_turno_non_puo_riaprirsi(db_url, caplog):
    """Interruzione del turno senza un agente che lo apra significa endpoint
    chiuso per sempre dopo il primo blocco: peggio della sessione che sostituiva."""
    import logging

    from testudo.core.endpoints import ProtectedEndpoint

    platform = Platform(db_url, seed=True)
    platform.put_endpoint(ProtectedEndpoint(
        tenant_id=TenantId("banca-demo"), endpoint_id="senza-apertura", display_name="X",
        workspace_id="ws", upstream_base_url="https://api.openai.com/v1",
        policy_id="pol-dati-personali", fail_closed_turn=True))

    with caplog.at_level(logging.WARNING, logger="testudo.platform"):
        Platform(db_url, seed=False)
    assert any("restera' chiuso" in r.getMessage() for r in caplog.records)
