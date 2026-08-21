# SPDX-License-Identifier: Apache-2.0
"""Test degli endpoint di gestione policy e validator dalla GUI."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from testudo.api.app import app

AUTH = {"Authorization": "Bearer demo-token"}
POLICY = "pol-dati-personali"


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def _rule(**kw) -> dict:
    base = dict(rule_id="banca-demo.prova", display_name="Prova", kind="terms",
                terms=["Termine Riservato"], should_match=["contiene Termine Riservato"],
                should_not_match=["testo innocuo"])
    base.update(kw)
    return base


# --- Versioni di policy -----------------------------------------------------


def test_versioni_elencate_con_ambienti(client: TestClient):
    data = client.get(f"/v1/policies/{POLICY}/versions", headers=AUTH).json()
    assert data["versions"][0]["version"] == 1
    assert "prod" in data["versions"][0]["environments"]


def test_modifica_crea_una_nuova_versione_non_modifica_quella_esistente(client: TestClient):
    """Le versioni sono immutabili: e' il presupposto del rollback e
    dell'auditabilita'. Senza, non potremmo dimostrare quale testo fosse in
    vigore al momento di una decisione passata."""
    before = client.get(f"/v1/policies/{POLICY}/versions/1", headers=AUTH).json()
    rules = [dict(r) for r in before["rules"]]
    rules[0]["action"] = "block"

    r = client.post(f"/v1/policies/{POLICY}/versions", headers=AUTH,
                    json={"rules": rules, "change_note": "Inasprita la prima regola"})
    assert r.status_code == 201
    new_version = r.json()["version"]
    assert new_version > 1
    assert r.json()["status"] == "draft"
    assert r.json()["environment"] == "dev"

    after = client.get(f"/v1/policies/{POLICY}/versions/1", headers=AUTH).json()
    assert after["rules"][0]["action"] == before["rules"][0]["action"]


def test_nuova_versione_registrata_nell_audit(client: TestClient):
    before = len(client.get("/v1/audit/events?limit=10000", headers=AUTH).json()["events"])
    rules = client.get(f"/v1/policies/{POLICY}/versions/1", headers=AUTH).json()["rules"]
    client.post(f"/v1/policies/{POLICY}/versions", headers=AUTH,
                json={"rules": rules, "change_note": "Nessuna modifica sostanziale"})
    events = client.get("/v1/audit/events?limit=10000", headers=AUTH).json()
    assert len(events["events"]) > before
    assert any(e["event_type"] == "policy_version_created" for e in events["events"])
    assert events["chain_verified"] is True


def test_regola_su_validator_inesistente_respinta(client: TestClient):
    """Produrrebbe verdetti ERROR su ogni richiesta in produzione."""
    r = client.post(f"/v1/policies/{POLICY}/versions", headers=AUTH, json={
        "rules": [{"rule_id": "x", "display_name": "X", "validator_id": "non.esiste"}],
        "change_note": "test"})
    assert r.status_code == 422
    assert "non.esiste" in r.json()["detail"]


def test_rule_id_duplicati_respinti(client: TestClient):
    r = client.post(f"/v1/policies/{POLICY}/versions", headers=AUTH, json={
        "rules": [
            {"rule_id": "dup", "display_name": "A", "validator_id": "testudo.pii.iban"},
            {"rule_id": "dup", "display_name": "B", "validator_id": "testudo.pii.email"},
        ], "change_note": "test"})
    assert r.status_code == 422


# --- Validator dichiarativi -------------------------------------------------


def test_anteprima_con_prova_su_testo_libero(client: TestClient):
    r = client.post("/v1/validators/declarative/preview?sample=qui c'e' Termine Riservato",
                    headers=AUTH, json=_rule())
    assert r.status_code == 200
    body = r.json()
    assert body["self_test"]["passed"] is True
    assert body["trial"]["outcome"] == "fail"
    assert len(body["definition_sha256"]) == 64


def test_regola_che_non_supera_i_propri_esempi_non_viene_salvata(client: TestClient):
    """Difesa contrattuale: una regola attiva senza esempi verdi e' una regola
    di cui il cliente non puo' incolpare noi."""
    r = client.put("/v1/validators/declarative", headers=AUTH, json=_rule(
        rule_id="banca-demo.errata", terms=["Cerbero"],
        should_match=["Progetto Cerbero"], should_not_match=["cerbero mitologico"]))
    assert r.status_code == 422
    assert "esempi" in r.json()["detail"]


def test_prefisso_riservato_al_catalogo_curato(client: TestClient):
    r = client.put("/v1/validators/declarative", headers=AUTH, json=_rule(rule_id="testudo.abusivo"))
    assert r.status_code == 422
    assert "riservato" in r.json()["detail"]


@pytest.mark.parametrize("patterns,atteso", [
    (["(?<=a)b"], "lookbehind"),
    (["(?!x)y"], "lookahead"),
    (["a" * 1500], "troppo lungo"),
])
def test_pattern_non_ammessi_con_messaggio_leggibile(client: TestClient, patterns, atteso):
    """Il compliance officer deve leggere PERCHE' la regola e' rifiutata, non un
    link alla documentazione di una libreria."""
    r = client.put("/v1/validators/declarative", headers=AUTH,
                   json=_rule(rule_id="banca-demo.p", kind="pattern", patterns=patterns,
                              terms=[], should_match=[], should_not_match=[]))
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert atteso in detail
    assert "pydantic" not in detail and "[type=" not in detail


def test_creazione_e_aggiornamento_cambiano_l_hash(client: TestClient):
    created = client.put("/v1/validators/declarative", headers=AUTH,
                         json=_rule(rule_id="banca-demo.ciclo")).json()
    assert created["saved"] is True and created["updated"] is False

    updated = client.put("/v1/validators/declarative", headers=AUTH,
                         json=_rule(rule_id="banca-demo.ciclo", terms=["Termine Riservato", "Altro Termine"],
                                    should_match=["contiene Termine Riservato"])).json()
    assert updated["updated"] is True
    assert updated["definition_sha256"] != created["definition_sha256"]
    assert updated["definition_sha256"][:12] in updated["version"]


def test_creazione_registrata_nell_audit(client: TestClient):
    client.put("/v1/validators/declarative", headers=AUTH, json=_rule(rule_id="banca-demo.tracciata"))
    events = client.get("/v1/audit/events?limit=10000", headers=AUTH).json()["events"]
    defined = [e for e in events if e["event_type"] == "validator_defined"]
    assert defined
    assert "definition_sha256" in defined[-1]["details"]


def test_regola_in_uso_non_eliminabile(client: TestClient):
    """Eliminarla mentre una policy la referenzia produrrebbe verdetti ERROR."""
    r = client.delete("/v1/validators/declarative/banca-demo.nomi_progetto_riservati", headers=AUTH)
    assert r.status_code == 409
    assert "referenziata" in r.json()["detail"]


def test_regola_non_in_uso_eliminabile(client: TestClient):
    client.put("/v1/validators/declarative", headers=AUTH, json=_rule(rule_id="banca-demo.temporanea"))
    assert client.delete("/v1/validators/declarative/banca-demo.temporanea", headers=AUTH).status_code == 200
    assert client.delete("/v1/validators/declarative/banca-demo.temporanea", headers=AUTH).status_code == 404


def test_elenco_dichiarativi_scoped_per_tenant(client: TestClient):
    data = client.get("/v1/validators/declarative", headers=AUTH).json()
    assert data["total"] >= 3
    assert all(r["tenant_id"] == "banca-demo" for r in data["rules"])


def test_endpoint_protetti_da_autenticazione(client: TestClient):
    assert client.get("/v1/validators/declarative").status_code == 401
    assert client.post(f"/v1/policies/{POLICY}/versions", json={"rules": [], "change_note": "x"}).status_code == 401


# --- Catalogo delle opzioni configurabili -----------------------------------


def test_opzioni_fornite_dal_server(client: TestClient):
    """La GUI non deve contenere elenchi di valori scritti a mano: un elenco
    duplicato nel front-end diverge dal dominio alla prima aggiunta, e diverge
    in silenzio."""
    o = client.get("/v1/catalog/options", headers=AUTH).json()
    assert {"actions", "severities", "directions", "environments",
            "providers", "upstream_auth", "on_block"} <= set(o)
    assert {d["value"] for d in o["directions"]} == {
        "input", "output", "system_context", "tool_call", "tool_result"}
    assert {a["value"] for a in o["actions"]} == {"log_only", "warn", "redact", "block"}


def test_tutti_i_campi_della_regola_sono_modificabili(client: TestClient):
    base = client.get(f"/v1/policies/{POLICY}/versions/1", headers=AUTH).json()
    rules = [dict(r) for r in base["rules"]]
    rules[0].update({
        "display_name": "Nome cambiato",
        "directions": ["input", "output", "system_context"],
        "action": "warn",
        "severity": "low",
        "enabled": False,
        "threshold": 0.75,
        "rationale": "Nuova motivazione normativa",
    })
    r = client.post(f"/v1/policies/{POLICY}/versions", headers=AUTH,
                    json={"rules": rules, "change_note": "modifica completa"})
    assert r.status_code == 201

    salvata = client.get(f"/v1/policies/{POLICY}/versions/{r.json()['version']}", headers=AUTH).json()
    regola = salvata["rules"][0]
    assert regola["display_name"] == "Nome cambiato"
    assert set(regola["directions"]) == {"input", "output", "system_context"}
    assert regola["threshold"] == 0.75
    assert regola["enabled"] is False
    assert regola["rationale"] == "Nuova motivazione normativa"


def test_soglia_fuori_intervallo_respinta(client: TestClient):
    base = client.get(f"/v1/policies/{POLICY}/versions/1", headers=AUTH).json()
    rules = [dict(r) for r in base["rules"]]
    rules[0]["threshold"] = 1.5
    assert client.post(f"/v1/policies/{POLICY}/versions", headers=AUTH,
                       json={"rules": rules, "change_note": "x"}).status_code == 422


def test_metadati_della_policy_modificabili(client: TestClient):
    base = client.get(f"/v1/policies/{POLICY}/versions/1", headers=AUTH).json()
    r = client.post(f"/v1/policies/{POLICY}/versions", headers=AUTH, json={
        "rules": base["rules"], "change_note": "rinomina",
        "display_name": "Policy rinominata", "description": "Nuova descrizione"})
    salvata = client.get(f"/v1/policies/{POLICY}/versions/{r.json()['version']}", headers=AUTH).json()
    assert salvata["display_name"] == "Policy rinominata"
    assert salvata["description"] == "Nuova descrizione"


# --- Sottoagenti configurabili dalla GUI ------------------------------------


def _endpoint(**kw) -> dict:
    base = dict(endpoint_id="ep-prova", display_name="Prova",
                upstream_base_url="https://api.openai.com/v1", policy_id="pol-dati-personali")
    base.update(kw)
    return base


def test_sottoagenti_configurabili_e_associabili(client: TestClient):
    r = client.put("/v1/endpoints", headers=AUTH, json=_endpoint(subagents=[
        {"name": "router", "policy_id": "pol-dati-personali",
         "system_prompt_contains": ["Sei il ROUTER"], "starts_turn": True},
        {"name": "analista", "policy_id": "pol-agente-interno",
         "system_prompt_contains": ["DATA ANALYST"]},
    ]))
    assert r.status_code == 200
    salvato = r.json()
    assert [sa["name"] for sa in salvato["subagents"]] == ["router", "analista"]
    assert salvato["subagents"][0]["starts_turn"] is True
    assert salvato["subagents"][1]["policy_id"] == "pol-agente-interno"


def test_sottoagente_con_policy_inesistente_respinto(client: TestClient):
    r = client.put("/v1/endpoints", headers=AUTH, json=_endpoint(
        endpoint_id="ep-ko", subagents=[
            {"name": "x", "policy_id": "pol-che-non-esiste", "system_prompt_contains": ["X"]}]))
    assert r.status_code == 422
    assert "pol-che-non-esiste" in r.json()["detail"]


def test_sottoagente_senza_criterio_respinto(client: TestClient):
    """Non corrisponderebbe a nulla: la sua policy non verrebbe mai applicata,
    e il difetto sarebbe invisibile."""
    r = client.put("/v1/endpoints", headers=AUTH, json=_endpoint(
        endpoint_id="ep-ko2", subagents=[{"name": "vuoto", "policy_id": "pol-dati-personali"}]))
    assert r.status_code == 422
    assert "criterio" in r.json()["detail"]


def test_nomi_di_sottoagente_duplicati_respinti(client: TestClient):
    r = client.put("/v1/endpoints", headers=AUTH, json=_endpoint(
        endpoint_id="ep-ko3", subagents=[
            {"name": "a", "policy_id": "pol-dati-personali", "model": "gpt-4o"},
            {"name": "a", "policy_id": "pol-dati-personali", "model": "gpt-4o-mini"}]))
    assert r.status_code == 422
    assert "duplicati" in r.json()["detail"]


def test_tutti_i_campi_dell_endpoint_valorizzabili(client: TestClient):
    r = client.put("/v1/endpoints", headers=AUTH, json=_endpoint(
        endpoint_id="ep-completo", description="Descrizione", workspace_id="ws-x",
        provider="azure_openai", upstream_base_url="https://x.openai.azure.com",
        api_version="2024-10-21", upstream_auth="static_env", upstream_auth_env="CHIAVE",
        environment="prod", model_allowlist=["gpt-4o"], model_map={"gpt-4o": "deployment-x"},
        on_block="http_error", enabled=False, fail_closed_turn=True))
    assert r.status_code == 200
    e = r.json()
    assert e["description"] == "Descrizione"
    assert e["workspace_id"] == "ws-x"
    assert e["model_map"] == {"gpt-4o": "deployment-x"}
    assert e["on_block"] == "http_error"
    assert e["enabled"] is False
    assert e["fail_closed_turn"] is True
