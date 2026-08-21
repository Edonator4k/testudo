# SPDX-License-Identifier: Apache-2.0
"""Analisi del registro dalla GUI: sintesi, ricerca filtrata, dettaglio."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from testudo.api.app import app

AUTH = {"Authorization": "Bearer demo-token"}


@pytest.fixture(scope="module")
def client() -> TestClient:
    c = TestClient(app)
    for testo in [
        "Il cliente MRTMTT25D09F205Z con IBAN IT60X0542811101000000123456",
        "carta 4111 1111 1111 1111",
        "scrivi a mario.rossi@banca.it",
    ]:
        c.post("/v1/validate", headers=AUTH, json={"content": testo})
    return c


def test_sintesi_per_tipologia_di_rilevazione(client):
    """La domanda vera di un compliance officer e' «quanti IBAN sono usciti»,
    non «quante volte e' scattata r-iban»."""
    facets = client.get("/v1/audit/facets", headers=AUTH).json()
    kinds = {f["value"] for f in facets["finding_kinds"]}
    assert {"IBAN", "IT_CODICE_FISCALE", "CREDIT_CARD", "EMAIL"} <= kinds


def test_sintesi_per_dimensioni(client):
    facets = client.get("/v1/audit/facets", headers=AUTH).json()
    for group in ("rules", "validators", "severities", "directions", "event_types"):
        assert facets[group], group


def test_ricerca_per_tipologia(client):
    data = client.get("/v1/audit/search?finding_kind=IBAN", headers=AUTH).json()
    assert data["total"] >= 1
    assert all("IBAN" in e["finding_kinds"] for e in data["events"])
    assert data["filters"]["finding_kind"] == "IBAN"


def test_evento_contiene_i_campi_richiesti_dall_analisi(client):
    """Orario, endpoint, policy e regola: e' cio' che serve per ricostruire una
    decisione senza aprire il payload."""
    evento = client.get("/v1/audit/search?finding_kind=IBAN", headers=AUTH).json()["events"][0]
    for campo in ("occurred_at", "policy", "rule_id", "validator_id", "severity", "action", "direction"):
        assert evento[campo] is not None, campo


def test_ricerca_per_severita_e_regola(client):
    assert client.get("/v1/audit/search?severity=critical", headers=AUTH).json()["total"] >= 1
    data = client.get("/v1/audit/search?rule_id=r-iban", headers=AUTH).json()
    assert all(e["rule_id"] == "r-iban" for e in data["events"])


def test_totale_separato_dalla_pagina(client):
    """Un report che mostra «5 risultati» quando ce ne sono 4.000 induce in
    errore chi lo legge."""
    data = client.get("/v1/audit/search?limit=2", headers=AUTH).json()
    assert len(data["events"]) <= 2
    assert data["total"] >= len(data["events"])


def test_paginazione(client):
    prima = client.get("/v1/audit/search?limit=2&offset=0", headers=AUTH).json()
    seconda = client.get("/v1/audit/search?limit=2&offset=2", headers=AUTH).json()
    assert {e["event_id"] for e in prima["events"]} & {e["event_id"] for e in seconda["events"]} == set()


def test_dettaglio_con_provenance_leggibile(client):
    evento = client.get("/v1/audit/search?finding_kind=IBAN", headers=AUTH).json()["events"][0]
    d = client.get(f"/v1/audit/events/{evento['event_id']}", headers=AUTH).json()
    p = d["provenance_readable"]
    assert p["validator"] == "testudo.pii.iban"
    assert p["engine"] == "native"
    assert "nessun modello" in p["model"]
    assert d["integrity"]["event_hash"] and d["integrity"]["prev_hash"]


def test_campioni_sempre_mascherati_nel_registro(client):
    """Il registro non deve mai contenere il valore in chiaro: e' consultabile
    da piu' ruoli di quelli autorizzati al dato."""
    data = client.get("/v1/audit/search", headers=AUTH).json()
    testo = str(data)
    assert "IT60X0542811101000000123456" not in testo
    assert "4111111111111111" not in testo
    assert "MRTMTT25D09F205Z" not in testo


def test_evento_inesistente(client):
    assert client.get("/v1/audit/events/non-esiste", headers=AUTH).status_code == 404


def test_analisi_protetta_da_autenticazione(client):
    assert client.get("/v1/audit/facets").status_code == 401
    assert client.get("/v1/audit/search").status_code == 401
