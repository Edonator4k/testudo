# SPDX-License-Identifier: Apache-2.0
"""Endpoint protetti — un edge per ogni applicazione, con la sua policy.

Il modello commerciale che abilita: una sola piattaforma protegge molte
applicazioni esposte in aree diverse. L'assistente clienti, il copilota
interno e l'agente di analisi dati hanno rischi e policy diversi, ma non
richiedono tre installazioni.

Il modello tecnico: Testudo si interpone come endpoint compatibile con l'API
del provider. L'applicazione cambia solo l'indirizzo di base — nessuna
modifica al codice, nessun SDK nostro da adottare. E' la scelta che elimina
l'obiezione "dovremmo modificare l'applicazione", che in vendita pesa piu' di
qualunque funzionalita'.

Proprietario: questo modulo non importa nulla di upstream.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, model_validator

from testudo.core.policy import Environment
from testudo.core.tenancy import TenantScoped, WorkspaceId


class ProviderProfile(str, Enum):
    """Formato di protocollo dell'endpoint a monte.

    Non e' il nome commerciale del fornitore ma la forma del protocollo: la
    maggior parte del mercato parla il dialetto OpenAI, quindi un solo profilo
    copre OpenAI, Ollama, vLLM, Mistral, Groq e ogni endpoint compatibile.
    """

    OPENAI = "openai"
    AZURE_OPENAI = "azure_openai"
    """Stesso corpo, percorso diverso: /openai/deployments/{deployment}/... con api-version."""
    ANTHROPIC = "anthropic"
    """Corpo diverso: system separato dai messaggi, blocchi di contenuto tipizzati."""
    OPENAI_COMPATIBLE = "openai_compatible"
    """Ollama, vLLM, Mistral, Groq, LM Studio e simili."""


class UpstreamAuth(str, Enum):
    PASSTHROUGH = "passthrough"
    """L'intestazione di autorizzazione del chiamante viene inoltrata invariata.

    Default deliberato: **le credenziali del modello non entrano mai nella
    nostra configurazione.** In una trattativa con una banca, "non conserviamo
    le vostre chiavi" e' una risposta che chiude una discussione che altrimenti
    dura settimane.
    """

    STATIC_ENV = "static_env"
    """Chiave letta da una variabile d'ambiente del processo. Mai dal database:
    una chiave in chiaro in una tabella e' un rilievo garantito in audit."""

    NONE = "none"
    """Endpoint locale senza autenticazione (Ollama in rete interna)."""


class BlockBehaviour(str, Enum):
    """Cosa restituire al chiamante quando la policy blocca.

    La scelta ha conseguenze sull'attrito di integrazione, non solo estetiche.
    """

    CONTENT_FILTER = "content_filter"
    """Risposta valida nel formato del provider, con `finish_reason: content_filter`.

    E' la convenzione che OpenAI usa gia' per i propri filtri: le applicazioni
    esistenti la gestiscono senza modifiche. Default.
    """

    HTTP_ERROR = "http_error"
    """Errore HTTP 422. Piu' esplicito, ma richiede che l'applicazione lo gestisca."""


class SubagentProfile(BaseModel):
    """Policy differenziata per un singolo agente di un'applicazione multi-agente.

    Il problema che risolve: in un sistema a piu' agenti, il router, l'analista
    e il sintetizzatore hanno superfici di rischio diverse. Applicare la stessa
    policy a tutti significa o essere troppo permissivi con quello esposto
    all'utente, o bloccare quelli interni che scambiano dati strutturati.

    L'identificazione avviene SENZA modificare l'applicazione: il prompt di
    sistema e il nome del modello sono gia' nella richiesta. E' un requisito
    pratico, non un vezzo — nessun cliente riscrive la propria applicazione per
    adottare un guardrail, e chiederglielo significa perdere la trattativa.
    """

    model_config = ConfigDict(frozen=True, protected_namespaces=())

    name: str = Field(description="Es. 'data_analyst'. Compare nei report.")
    policy_id: str
    environment: "Environment | None" = Field(
        default=None, description="Se assente, eredita quello dell'endpoint"
    )

    system_prompt_contains: Sequence[str] = Field(
        default_factory=tuple,
        description=(
            "Sottostringhe da cercare nel prompt di sistema, senza distinzione "
            "fra maiuscole e minuscole. E' il criterio piu' robusto: il prompt "
            "identifica l'agente meglio del modello, che spesso e' lo stesso per tutti."
        ),
    )
    system_prompt_sha256: str | None = Field(
        default=None,
        description=(
            "Corrispondenza esatta sul prompt di sistema normalizzato. Piu' preciso "
            "ma fragile: si rompe alla prima modifica del prompt da parte del cliente."
        ),
    )
    model: str | None = Field(default=None, description="Corrispondenza sul modello richiesto")

    starts_turn: bool = Field(
        default=False,
        description=(
            "Marca l'agente che apre un turno — tipicamente il router o il primo "
            "della catena. Serve a delimitare il turno senza modificare "
            "l'applicazione: vedere questo agente significa che l'interazione "
            "precedente e' conclusa e ne inizia una nuova."
        ),
    )

    def matches(self, system_prompt: str, model: str) -> bool:
        if self.model and self.model != model:
            return False
        if self.system_prompt_sha256:
            digest = hashlib.sha256(" ".join(system_prompt.split()).encode("utf-8")).hexdigest()
            if digest != self.system_prompt_sha256:
                return False
        if self.system_prompt_contains:
            lowered = system_prompt.lower()
            if not any(token.lower() in lowered for token in self.system_prompt_contains):
                return False
        # Un profilo senza alcun criterio non deve corrispondere a tutto: sarebbe
        # un modo silenzioso di applicare la policy sbagliata all'intero traffico.
        return bool(self.model or self.system_prompt_sha256 or self.system_prompt_contains)


class ProtectedEndpoint(TenantScoped):
    """Un edge protetto: quale modello, con quale policy, per quale applicazione."""

    model_config = ConfigDict(frozen=True, protected_namespaces=())

    endpoint_id: str = Field(description="Segmento di URL: /gw/{endpoint_id}/v1/...")
    display_name: str
    description: str | None = None
    workspace_id: WorkspaceId

    provider: ProviderProfile = ProviderProfile.OPENAI
    upstream_base_url: str = Field(description="Endpoint del modello a monte")
    upstream_auth: UpstreamAuth = UpstreamAuth.PASSTHROUGH
    upstream_auth_env: str | None = Field(
        default=None, description="Nome della variabile d'ambiente, se upstream_auth e' static_env"
    )
    api_version: str | None = Field(default=None, description="Solo per Azure OpenAI")

    policy_id: str
    environment: Environment = Environment.PROD

    model_allowlist: Sequence[str] = Field(
        default_factory=tuple,
        description=(
            "Modelli invocabili attraverso questo endpoint. Vuoto significa "
            "nessun vincolo. Non e' una funzione di sicurezza marginale: impedisce "
            "che un'applicazione approvata per un modello ne usi silenziosamente "
            "un altro, con costi e profilo di rischio diversi."
        ),
    )
    model_map: Mapping[str, str] = Field(
        default_factory=dict,
        description=(
            "Riscrittura del nome del modello. Consente di far puntare "
            "un'applicazione che chiede 'gpt-4o-mini' a un deployment Azure o a un "
            "modello locale, senza toccarne il codice."
        ),
    )

    subagents: Sequence[SubagentProfile] = Field(
        default_factory=tuple,
        description=(
            "Profili per applicazioni multi-agente. Valutati in ordine, vince il "
            "primo che corrisponde; senza corrispondenza si usa `policy_id`."
        ),
    )

    fail_closed_turn: bool = Field(
        default=False,
        description=(
            "Se attivo, il blocco di un singolo agente interrompe l'INTERO TURNO: "
            "tutti gli agenti successivi vengono rifiutati, cosi' l'utente non "
            "riceve una risposta composta a meta'. Il turno successivo riparte "
            "pulito — riconosciuto dall'agente marcato `starts_turn` — quindi non "
            "serve alcun intervento manuale per sbloccare.\n\n"
            "Sostituisce il precedente blocco di sessione, che restava chiuso fino "
            "al riavvio: corretto sul piano della sicurezza, inutilizzabile su un "
            "servizio con piu' utenti, dove un falso positivo di uno fermava tutti."
        ),
    )

    on_block: BlockBehaviour = BlockBehaviour.CONTENT_FILTER
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    created_by: str = "sistema"

    @model_validator(mode="after")
    def _check_auth(self) -> "ProtectedEndpoint":
        if self.upstream_auth is UpstreamAuth.STATIC_ENV and not self.upstream_auth_env:
            raise ValueError("upstream_auth='static_env' richiede upstream_auth_env")
        if self.provider is ProviderProfile.AZURE_OPENAI and not self.api_version:
            raise ValueError("Il profilo Azure OpenAI richiede api_version")
        if not self.upstream_base_url.startswith(("http://", "https://")):
            raise ValueError("upstream_base_url deve essere un URL http o https")
        return self

    def turn_entry_names(self) -> frozenset[str]:
        return frozenset(p.name for p in self.subagents if p.starts_turn)

    def resolve_subagent(self, system_prompt: str, model: str) -> SubagentProfile | None:
        """Primo profilo corrispondente, o None per la policy predefinita."""
        for profile in self.subagents:
            if profile.matches(system_prompt, model):
                return profile
        return None

    def policy_for(self, system_prompt: str, model: str) -> tuple[str, Environment, str | None]:
        profile = self.resolve_subagent(system_prompt, model)
        if profile is None:
            return self.policy_id, self.environment, None
        return profile.policy_id, profile.environment or self.environment, profile.name

    def resolve_model(self, requested: str) -> str:
        return self.model_map.get(requested, requested)

    def model_allowed(self, requested: str) -> bool:
        return not self.model_allowlist or requested in self.model_allowlist

    def base_path(self) -> str:
        return f"/gw/{self.endpoint_id}"


class EndpointRegistry:
    """Registro degli endpoint protetti, con scope per tenant.

    TODO(V1): persistenza PostgreSQL. L'interfaccia e' gia' quella definitiva.
    """

    def __init__(self) -> None:
        self._by_id: dict[str, ProtectedEndpoint] = {}

    def register(self, endpoint: ProtectedEndpoint) -> ProtectedEndpoint:
        self._by_id[endpoint.endpoint_id] = endpoint
        return endpoint

    def get(self, endpoint_id: str) -> ProtectedEndpoint | None:
        return self._by_id.get(endpoint_id)

    def remove(self, endpoint_id: str) -> bool:
        return self._by_id.pop(endpoint_id, None) is not None

    def list_for_tenant(self, tenant_id: str) -> list[ProtectedEndpoint]:
        return [e for e in self._by_id.values() if e.tenant_id == tenant_id]
