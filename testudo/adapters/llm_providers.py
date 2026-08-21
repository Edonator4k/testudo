# SPDX-License-Identifier: Apache-2.0
"""Traduzione dei formati di protocollo dei provider LLM.

Sta in adapters/ perche' e' la frontiera verso sistemi di terzi. Nota pero' che
qui NON usiamo alcun SDK di provider: parliamo direttamente il protocollo HTTP.
La scelta e' deliberata e ha tre conseguenze pratiche:

  - nessuna dipendenza dagli SDK di OpenAI, Anthropic, Azure e dai loro
    aggiornamenti incompatibili;
  - nessuna licenza aggiuntiva nell'albero (l'unica dipendenza e' un client HTTP);
  - qualunque endpoint compatibile funziona senza codice nuovo, incluso un
    provider che non esiste ancora oggi.

Il gateway resta sottile per costruzione: inoltra, non reinterpreta. Se non
riconosce un campo, lo passa invariato.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Mapping, Sequence

from testudo.core.endpoints import ProtectedEndpoint, ProviderProfile


class ChatTurn:
    """Vista neutra di un messaggio, indipendente dal protocollo."""

    __slots__ = ("role", "text", "index", "path")

    def __init__(self, role: str, text: str, index: int, path: str) -> None:
        self.role = role
        self.text = text
        self.index = index
        self.path = path  # dove riscrivere il testo dopo la redazione


def _openai_turns(body: Mapping[str, Any]) -> list[ChatTurn]:
    turns: list[ChatTurn] = []
    for i, message in enumerate(body.get("messages") or []):
        content = message.get("content")
        if isinstance(content, str):
            turns.append(ChatTurn(message.get("role", "user"), content, i, "content"))
        elif isinstance(content, list):
            # Contenuto multimodale: si ispeziona solo la parte testuale.
            for j, part in enumerate(content):
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    turns.append(ChatTurn(message.get("role", "user"), part["text"], i, f"content.{j}.text"))
    return turns


def _anthropic_turns(body: Mapping[str, Any]) -> list[ChatTurn]:
    turns: list[ChatTurn] = []
    system = body.get("system")
    if isinstance(system, str):
        turns.append(ChatTurn("system", system, -1, "system"))
    for i, message in enumerate(body.get("messages") or []):
        content = message.get("content")
        if isinstance(content, str):
            turns.append(ChatTurn(message.get("role", "user"), content, i, "content"))
        elif isinstance(content, list):
            for j, part in enumerate(content):
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    turns.append(ChatTurn(message.get("role", "user"), part["text"], i, f"content.{j}.text"))
    return turns


def extract_turns(endpoint: ProtectedEndpoint, body: Mapping[str, Any]) -> list[ChatTurn]:
    if endpoint.provider is ProviderProfile.ANTHROPIC:
        return _anthropic_turns(body)
    return _openai_turns(body)


def rewrite_turn(body: dict[str, Any], turn: ChatTurn, new_text: str) -> None:
    """Riscrive il testo di un messaggio dopo la redazione.

    E' il punto in cui il valore della redazione diventa concreto: al modello
    arriva il testo oscurato, non l'originale.
    """
    if turn.index < 0:  # system di Anthropic
        body["system"] = new_text
        return
    message = body["messages"][turn.index]
    if turn.path == "content":
        message["content"] = new_text
        return
    _, idx, _ = turn.path.split(".")
    message["content"][int(idx)]["text"] = new_text


UNTRUSTED_ROLES = frozenset({"user", "tool", "function"})
"""Ruoli il cui contenuto NON e' scritto dall'applicazione."""


def inspected_text(turns: Sequence[ChatTurn]) -> str:
    """Testo sottoposto ai validator di input.

    Si ispezionano TUTTI i turni, non solo l'ultimo: un dato personale inserito
    tre messaggi prima resta nel contesto inviato al modello a ogni chiamata
    successiva, quindi ignorarlo significherebbe rilevarlo una volta sola.
    """
    return "\n".join(t.text for t in turns)


def partition_turns(turns: Sequence[ChatTurn]) -> dict[str, list[ChatTurn]]:
    """Separa i turni per provenienza: applicazione o utente.

    E' la distinzione che evita di trattare le istruzioni dell'applicazione come
    contenuto non fidato. Vedi Direction.SYSTEM_CONTEXT.
    """
    untrusted = [t for t in turns if t.role in UNTRUSTED_ROLES]
    application = [t for t in turns if t.role not in UNTRUSTED_ROLES]
    return {"untrusted": untrusted, "application": application}


def upstream_url(endpoint: ProtectedEndpoint, model: str) -> str:
    base = endpoint.upstream_base_url.rstrip("/")
    if endpoint.provider is ProviderProfile.AZURE_OPENAI:
        return f"{base}/openai/deployments/{model}/chat/completions?api-version={endpoint.api_version}"
    if endpoint.provider is ProviderProfile.ANTHROPIC:
        return f"{base}/v1/messages"
    return f"{base}/chat/completions"


def upstream_headers(
    endpoint: ProtectedEndpoint, incoming: Mapping[str, str], secret: str | None
) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    token = None
    if endpoint.upstream_auth.value == "passthrough":
        # Le credenziali del modello restano del cliente: non transitano dalla
        # nostra configurazione e non finiscono nel nostro database.
        for name in ("authorization", "api-key", "x-api-key"):
            if name in incoming:
                token = incoming[name]
                break
    elif endpoint.upstream_auth.value == "static_env":
        token = f"Bearer {secret}" if secret else None

    if token:
        if endpoint.provider is ProviderProfile.AZURE_OPENAI:
            headers["api-key"] = token.removeprefix("Bearer ").strip()
        elif endpoint.provider is ProviderProfile.ANTHROPIC:
            headers["x-api-key"] = token.removeprefix("Bearer ").strip()
            headers["anthropic-version"] = "2023-06-01"
        else:
            headers["Authorization"] = token if token.startswith("Bearer ") else f"Bearer {token}"
    return headers


def completion_text(endpoint: ProtectedEndpoint, response: Mapping[str, Any]) -> str:
    """Testo della risposta, per i validator di output."""
    if endpoint.provider is ProviderProfile.ANTHROPIC:
        return "\n".join(
            block.get("text", "")
            for block in response.get("content", [])
            if isinstance(block, dict) and block.get("type") == "text"
        )
    parts = []
    for choice in response.get("choices", []):
        message = choice.get("message") or {}
        if isinstance(message.get("content"), str):
            parts.append(message["content"])
    return "\n".join(parts)


def tool_calls(endpoint: ProtectedEndpoint, response: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Invocazioni di strumento richieste dal modello.

    E' il punto in cui il gateway abilita gratuitamente la policy agentica: le
    applicazioni che usano i tool ottengono i controlli su strumenti e MCP senza
    scrivere una riga. Il modello CHIEDE di invocare uno strumento; e' l'ultimo
    momento utile per intervenire, perche' subito dopo l'applicazione lo esegue.
    """
    out: list[dict[str, Any]] = []
    if endpoint.provider is ProviderProfile.ANTHROPIC:
        for block in response.get("content", []):
            if isinstance(block, dict) and block.get("type") == "tool_use":
                out.append({"name": block.get("name", ""), "arguments": block.get("input") or {}})
        return out
    for choice in response.get("choices", []):
        for call in (choice.get("message") or {}).get("tool_calls") or []:
            function = call.get("function") or {}
            args = function.get("arguments")
            if isinstance(args, str):
                import json

                try:
                    args = json.loads(args)
                except Exception:  # noqa: BLE001 — argomenti malformati: si ispeziona la stringa
                    args = {"_raw": args}
            out.append({"name": function.get("name", ""), "arguments": args or {}})
    return out


def blocked_response(
    endpoint: ProtectedEndpoint, model: str, message: str
) -> dict[str, Any]:
    """Risposta di blocco nel formato nativo del provider.

    Usa `finish_reason: "content_filter"` — la convenzione che OpenAI adotta
    gia' per i propri filtri. Le applicazioni esistenti la gestiscono senza
    modifiche: e' cio' che rende il blocco compatibile con codice che non sa
    nulla di Testudo.
    """
    if endpoint.provider is ProviderProfile.ANTHROPIC:
        return {
            "id": f"msg_{uuid.uuid4().hex[:24]}",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": message}],
            "stop_reason": "refusal",
            "usage": {"input_tokens": 0, "output_tokens": 0},
        }
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:24]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": message},
                "finish_reason": "content_filter",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
