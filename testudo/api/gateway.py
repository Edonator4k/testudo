# SPDX-License-Identifier: Apache-2.0
"""Gateway compatibile con l'API dei provider — il punto di integrazione.

Il principio commerciale: l'applicazione del cliente cambia SOLO l'indirizzo di
base. Nessun SDK nostro, nessuna riga di codice, nessuna dipendenza aggiuntiva.
Per un'applicazione Python che usa il client OpenAI, l'integrazione e' una
variabile d'ambiente — `OPENAI_BASE_URL` — perche' il client la legge gia' da
solo quando `base_url` non e' passato esplicitamente.

Percorso di una richiesta:

    applicazione -> /gw/{endpoint}/v1/chat/completions
                 -> guardrail INPUT   (redazione o blocco)
                 -> modello a monte
                 -> guardrail OUTPUT  (testo della risposta)
                 -> guardrail TOOL_CALL (strumenti richiesti dal modello)
                 -> applicazione

L'ultimo passaggio e' quello che le applicazioni agentiche ottengono senza
saperlo: se il modello chiede di invocare uno strumento, la policy agentica
interviene prima che l'applicazione lo esegua.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from testudo.adapters import llm_providers as wire
from testudo.core.endpoints import BlockBehaviour, ProtectedEndpoint, UpstreamAuth
from testudo.core.redaction import redact_segments
from testudo.core.tenancy import tenant_scope
from testudo.spi.contract import Direction, ToolInvocation, ValidationRequest

logger = logging.getLogger("testudo.gateway")

router = APIRouter(tags=["gateway"])

REQUEST_TIMEOUT = 120.0


def _platform():
    from testudo.api.app import platform

    return platform


# Turni interrotti da un blocco. Con `fail_closed_turn` attivo, gli agenti
# successivi dello stesso turno vengono rifiutati: l'utente non riceve una
# risposta composta a meta'.
#
# La chiave e' (tenant, sessione): il turno si chiude da solo quando arriva
# l'agente marcato `starts_turn`, quindi lo stato non e' permanente. E' la
# differenza rispetto al blocco di sessione precedente, che restava chiuso fino
# al riavvio e su un servizio multiutente avrebbe fermato tutti per il falso
# positivo di uno.
#
# TODO(V1): spostare su store con scadenza; in memoria non si propaga fra repliche.
_INTERRUPTED_TURNS: set[tuple[str, str]] = set()


def turn_is_interrupted(tenant_id: str, session_id: str | None) -> bool:
    return bool(session_id) and (tenant_id, session_id) in _INTERRUPTED_TURNS


def mark_turn_interrupted(tenant_id: str, session_id: str | None) -> None:
    if session_id:
        _INTERRUPTED_TURNS.add((tenant_id, session_id))


def begin_turn(tenant_id: str, session_id: str | None) -> None:
    """Un nuovo turno azzera lo stato di interruzione del precedente."""
    if session_id:
        _INTERRUPTED_TURNS.discard((tenant_id, session_id))


# Alias di compatibilita' per i test esistenti.
clear_session = begin_turn


def _decide(
    endpoint: ProtectedEndpoint,
    content: str,
    direction: Direction,
    policy_id: str | None = None,
    environment=None,
    metadata_extra: dict | None = None,
    **extra,
):
    """Valuta un contenuto contro la policy indicata, o quella dell'endpoint."""
    platform = _platform()
    tenant = platform.tenants[endpoint.tenant_id]
    policy = platform.active_policy(
        endpoint.tenant_id, policy_id or endpoint.policy_id, environment or endpoint.environment
    )
    request = ValidationRequest(
        tenant_id=endpoint.tenant_id,
        content=content,
        direction=direction,
        workspace_id=endpoint.workspace_id,
        metadata={"endpoint_id": endpoint.endpoint_id, **(metadata_extra or {})},
        **extra,
    )
    with tenant_scope(endpoint.tenant_id):
        decision = platform.engine.evaluate(
            request, policy, environment or endpoint.environment, tenant,
            actor=f"gateway:{endpoint.endpoint_id}",
        )
    return decision, request


def _block(endpoint: ProtectedEndpoint, model: str, reason: str, detail: dict[str, Any]) -> JSONResponse:
    if endpoint.on_block is BlockBehaviour.HTTP_ERROR:
        return JSONResponse(status_code=422, content={"error": {"message": reason, "type": "testudo_policy", **detail}})
    body = wire.blocked_response(endpoint, model, reason)
    # Intestazioni diagnostiche: consentono di correlare un blocco con l'audit
    # trail senza che l'applicazione debba interpretare il corpo della risposta.
    return JSONResponse(
        status_code=200,
        content=body,
        headers={
            "X-Testudo-Blocked": "true",
            "X-Testudo-Decision-Id": str(detail.get("decision_id", "")),
            "X-Testudo-Stage": str(detail.get("stage", "")),
            "X-Testudo-Subagent": str(detail.get("subagent") or "-"),
        },
    )


def _resolve_endpoint(endpoint_id: str) -> ProtectedEndpoint:
    platform = _platform()
    endpoint = platform.endpoints.get(endpoint_id)
    if endpoint is None:
        # Le rotte /gw/** non sono autenticate lato Testudo: le credenziali sono
        # in passthrough verso il modello. Elencare gli endpoint disponibili nel
        # corpo della risposta esporrebbe la configurazione a chiunque raggiunga
        # il gateway, quindi la diagnosi va nel log dell'operatore e la risposta
        # resta generica.
        disponibili = sorted(
            e.endpoint_id for t in platform.tenants for e in platform.endpoints.list_for_tenant(t)
        )
        logger.warning(
            "endpoint '%s' non configurato su questa istanza; disponibili: %s",
            endpoint_id, disponibili or "nessuno",
        )
        raise HTTPException(
            status_code=404,
            detail=(
                "Endpoint non configurato su questa istanza. "
                "Verificare la configurazione degli endpoint e i log del server."
            ),
        )
    if not endpoint.enabled:
        logger.warning("endpoint '%s' disattivato: richiesta rifiutata", endpoint_id)
        raise HTTPException(status_code=403, detail="Endpoint disattivato.")
    return endpoint


@router.get("/gw/{endpoint_id}/v1/models")
def list_models(endpoint_id: str) -> dict[str, Any]:
    """Elenco dei modelli, nel formato OpenAI.

    Molti SDK e strumenti interrogano questo percorso per verificare la
    connessione: risponderlo evita che l'integrazione sembri rotta prima ancora
    di iniziare.
    """
    endpoint = _resolve_endpoint(endpoint_id)
    models = endpoint.model_allowlist or ("passthrough",)
    return {
        "object": "list",
        "data": [{"id": m, "object": "model", "owned_by": "testudo"} for m in models],
    }


@router.post("/gw/{endpoint_id}/v1/chat/completions")
@router.post("/gw/{endpoint_id}/openai/deployments/{deployment}/chat/completions")
@router.post("/gw/{endpoint_id}/v1/messages")
async def chat_completions(
    endpoint_id: str, request: Request, deployment: str | None = None
) -> Any:
    """Punto di ingresso compatibile con OpenAI, Azure OpenAI e Anthropic.

    Le tre rotte esistono perche' i tre SDK costruiscono percorsi diversi: farle
    convivere significa che il cliente non deve sapere quale forma usa il proprio
    client, ne' modificarla.
    """
    endpoint = _resolve_endpoint(endpoint_id)
    body: dict[str, Any] = await request.json()
    incoming = {k.lower(): v for k, v in request.headers.items()}

    requested_model = body.get("model") or deployment or "sconosciuto"
    if not endpoint.model_allowed(requested_model):
        raise HTTPException(
            status_code=403,
            detail=(
                f"Modello '{requested_model}' non consentito su questo endpoint. "
                f"Ammessi: {sorted(endpoint.model_allowlist)}."
            ),
        )

    if body.get("stream"):
        # Onesta' sul limite: la validazione incrementale su stream non e'
        # ancora implementata (roadmap P1.7). Dichiararlo e' preferibile a
        # inoltrare senza controlli, che renderebbe il guardrail aggirabile
        # con un solo parametro.
        raise HTTPException(
            status_code=400,
            detail=(
                "Le risposte in streaming non sono ancora supportate da questo endpoint: "
                "la validazione incrementale e' in sviluppo. Impostare stream=false."
            ),
        )

    turns = wire.extract_turns(endpoint, body)
    groups = wire.partition_turns(turns)
    system_prompt = "\n".join(t.text for t in groups["application"])

    # Quale agente sta parlando? In un'applicazione multi-agente il prompt di
    # sistema identifica l'agente meglio del modello, che spesso e' lo stesso
    # per tutti. Nessuna modifica all'applicazione e' richiesta.
    policy_id, environment, subagent = endpoint.policy_for(system_prompt, requested_model)

    session_id = incoming.get("x-testudo-session") or body.get("user") or endpoint_id

    # L'agente che apre il turno azzera l'interruzione precedente: il blocco si
    # esaurisce con il turno, non richiede un intervento manuale.
    if subagent and subagent in endpoint.turn_entry_names():
        begin_turn(endpoint.tenant_id, session_id)
    elif endpoint.fail_closed_turn and turn_is_interrupted(endpoint.tenant_id, session_id):
        return _block(
            endpoint, requested_model,
            "Il turno e' stato interrotto: un controllo ha bloccato un passaggio precedente "
            "e nessun altro agente viene eseguito, per non produrre una risposta parziale. "
            "La richiesta successiva riparte normalmente.",
            {"decision_id": "", "stage": "turn", "subagent": subagent},
        )

    # ---------------- Guardrail di INPUT ----------------
    #
    # I turni si valutano SEPARATI per provenienza. Analizzare le istruzioni
    # dell'applicazione con un rilevatore di prompt injection produce falsi
    # positivi garantiti: un prompt di sistema legittimo contiene esattamente
    # cio' che il rilevatore cerca. Le regole PII e segreti restano invece
    # applicabili a entrambi, perche' un blocco di contesto costruito da
    # documenti recuperati puo' contenere dati personali.
    decisions = []
    redacted_any = False
    forwarded = dict(body)
    forwarded["messages"] = [dict(m) for m in (body.get("messages") or [])]

    for gruppo, direzione in (("untrusted", Direction.INPUT), ("application", Direction.SYSTEM_CONTEXT)):
        segmenti = groups[gruppo]
        if not segmenti:
            continue
        decisione, _ = _decide(
            endpoint, "\n".join(t.text for t in segmenti), direzione,
            policy_id=policy_id, environment=environment,
            metadata_extra={"subagent": subagent} if subagent else None,
        )
        decisions.append((gruppo, decisione))
        if decisione.blocked:
            if endpoint.fail_closed_turn:
                mark_turn_interrupted(endpoint.tenant_id, session_id)
            return _block(
                endpoint, requested_model,
                "La richiesta non e' stata inoltrata al modello: viola una regola della policy "
                "in vigore per questo endpoint. Nessun dato e' stato trasmesso.",
                {"decision_id": decisione.decision_id, "stage": direzione.value, "subagent": subagent},
            )
        # Gli offset sono relativi al testo unito DEL GRUPPO: la traduzione va
        # fatta sullo stesso insieme di segmenti usato per la valutazione.
        for turn, result in zip(segmenti, redact_segments([t.text for t in segmenti], decisione.rule_outcomes)):
            if result.modified:
                wire.rewrite_turn(forwarded, turn, result.content)
                redacted_any = True

    inbound = decisions[0][1] if decisions else None
    forwarded["model"] = endpoint.resolve_model(requested_model)

    # ---------------- Inoltro al modello ----------------
    secret = os.getenv(endpoint.upstream_auth_env or "") if endpoint.upstream_auth is UpstreamAuth.STATIC_ENV else None
    url = wire.upstream_url(endpoint, forwarded["model"])
    headers = wire.upstream_headers(endpoint, incoming, secret)

    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            upstream = await client.post(url, json=forwarded, headers=headers)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Modello a monte non raggiungibile: {exc}") from exc

    if upstream.status_code >= 400:
        # L'errore del provider viene restituito invariato: il gateway non deve
        # mascherare un problema di quota o di credenziali dietro un errore proprio.
        return JSONResponse(status_code=upstream.status_code, content=_safe_json(upstream))

    response = _safe_json(upstream)

    # ---------------- Guardrail di OUTPUT ----------------
    text = wire.completion_text(endpoint, response)
    outbound = None
    if text.strip():
        outbound, _ = _decide(endpoint, text, Direction.OUTPUT, policy_id=policy_id,
                              environment=environment,
                              metadata_extra={"subagent": subagent} if subagent else None)
        if outbound.blocked:
            if endpoint.fail_closed_turn:
                mark_turn_interrupted(endpoint.tenant_id, session_id)
            return _block(
                endpoint, requested_model,
                "La risposta del modello e' stata trattenuta: viola una regola della policy "
                "in vigore per questo endpoint.",
                {"decision_id": outbound.decision_id, "stage": "output", "subagent": subagent},
            )

    # ---------------- Guardrail sugli STRUMENTI ----------------
    # Le applicazioni agentiche ottengono questi controlli senza saperlo: il
    # modello ha CHIESTO di invocare uno strumento e questo e' l'ultimo momento
    # utile per fermarlo, perche' subito dopo l'applicazione lo esegue.
    for call in wire.tool_calls(endpoint, response):
        tool = ToolInvocation(tool_name=call["name"], arguments=call["arguments"])
        tool_decision, _ = _decide(
            endpoint, tool.arguments_as_text(), Direction.TOOL_CALL,
            policy_id=policy_id, environment=environment,
            metadata_extra={"subagent": subagent} if subagent else None,
            session_id=session_id, tool=tool,
        )
        if tool_decision.blocked:
            if endpoint.fail_closed_turn:
                mark_turn_interrupted(endpoint.tenant_id, session_id)
            return _block(
                endpoint, requested_model,
                f"Il modello ha richiesto l'invocazione dello strumento «{call['name']}», "
                "bloccata dalla policy agentica in vigore per questo endpoint.",
                {"decision_id": tool_decision.decision_id, "stage": "tool_call", "subagent": subagent},
            )

    return JSONResponse(
        status_code=200,
        content=response,
        headers={
            "X-Testudo-Endpoint": endpoint.endpoint_id,
            "X-Testudo-Policy": f"{policy_id}@{inbound.policy_version}" if inbound else policy_id,
            "X-Testudo-Subagent": subagent or "-",
            "X-Testudo-Decision-Id": inbound.decision_id if inbound else "",
            "X-Testudo-Redacted": "true" if redacted_any else "false",
        },
    )


def _safe_json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except Exception:  # noqa: BLE001
        return {"error": {"message": response.text[:500], "type": "upstream_non_json"}}


@router.post("/gw/{endpoint_id}/v1/embeddings")
@router.post("/gw/{endpoint_id}/openai/deployments/{deployment}/embeddings")
async def embeddings(endpoint_id: str, request: Request, deployment: str | None = None) -> Any:
    """Embeddings, con validazione del testo in ingresso.

    Non e' una funzione accessoria. Un'applicazione RAG indicizza documenti e
    interrogazioni: se un documento contiene dati personali, quei dati finiscono
    presso il fornitore di embeddings esattamente come finirebbero in un prompt.
    Coprire solo le chat lascerebbe scoperta meta' del traffico di
    un'applicazione RAG — e lascerebbe l'integrazione incompleta, perche' le
    chiamate a /embeddings tornerebbero 404 rompendo l'applicazione.
    """
    endpoint = _resolve_endpoint(endpoint_id)
    body: dict[str, Any] = await request.json()
    incoming = {k.lower(): v for k, v in request.headers.items()}

    raw = body.get("input")
    texts = [raw] if isinstance(raw, str) else [t for t in (raw or []) if isinstance(t, str)]

    decision, _ = _decide(endpoint, "\n".join(texts), Direction.INPUT)
    if decision.blocked:
        return _block(
            endpoint, body.get("model", "sconosciuto"),
            "Il testo non e' stato inviato al servizio di embeddings: viola una regola "
            "della policy in vigore per questo endpoint.",
            {"decision_id": decision.decision_id, "stage": "embeddings"},
        )

    forwarded = dict(body)
    if texts:
        redacted = redact_segments(texts, decision.rule_outcomes)
        if any(r.modified for r in redacted):
            new_texts = [r.content for r in redacted]
            forwarded["input"] = new_texts[0] if isinstance(raw, str) else new_texts

    model = endpoint.resolve_model(body.get("model") or deployment or "")
    if model:
        forwarded["model"] = model

    base = endpoint.upstream_base_url.rstrip("/")
    if endpoint.provider.value == "azure_openai":
        url = f"{base}/openai/deployments/{model}/embeddings?api-version={endpoint.api_version}"
    else:
        url = f"{base}/embeddings"

    secret = os.getenv(endpoint.upstream_auth_env or "") if endpoint.upstream_auth is UpstreamAuth.STATIC_ENV else None
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            upstream = await client.post(
                url, json=forwarded, headers=wire.upstream_headers(endpoint, incoming, secret)
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Servizio di embeddings non raggiungibile: {exc}") from exc

    return JSONResponse(status_code=upstream.status_code, content=_safe_json(upstream))
