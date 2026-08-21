# SPDX-License-Identifier: Apache-2.0
"""Contratto SPI dei validator — la frontiera architetturale centrale.

Questo modulo definisce il confine stabile fra il core di dominio e qualunque
motore di validazione, nativo o di terze parti.

REGOLA VINCOLANTE: questo package non importa NULLA oltre la stdlib e pydantic.
Nessun import di presidio, llm_guard, guardrails, transformers, torch. Il gate
`tools/import_gate.py` fa fallire la build se questa regola viene violata.

Motivazione: i motori di validazione disponibili a monte sono fragili in modi
concreti — telemetria attiva di default, hub di rete obbligatorio per installare
i validator, API ancora pre-1.0. Il progetto deve poterli sostituire senza
riscrivere il dominio. Vedi docs/architecture.md §1.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

SPI_VERSION = "1.3"
"""Versione del contratto. Un cambiamento incompatibile qui e' un evento di
prodotto: invalida i contract test di ogni adapter e va comunicato ai clienti
on-premise, che aggiornano su cicli propri."""


# --------------------------------------------------------------------------
# Assi del verdetto
# --------------------------------------------------------------------------


class Outcome(str, Enum):
    """Cosa e' successo. Deciso dal validator."""

    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    ERROR = "error"
    """Il validator non ha potuto decidere (modello assente, timeout).

    Deliberatamente distinto da FAIL: un validator rotto non e' una violazione
    di policy. Fonderli produrrebbe falsi positivi durante un incidente
    infrastrutturale — e i falsi positivi sono una metrica su cui abbiamo SLA.
    """


class Severity(str, Enum):
    """Quanto e' grave. Deciso dalla policy del tenant, non dal validator.

    La separazione da Outcome e' deliberata: il validator sa di aver trovato un
    IBAN, solo il cliente sa se in quel contesto sia CRITICAL o INFO. Fondere i
    due assi renderebbe il catalogo non riutilizzabile fra clienti diversi.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Direction(str, Enum):
    """Punto del percorso in cui il contenuto viene intercettato.

    INPUT/OUTPUT coprono l'applicazione conversazionale. TOOL_CALL/TOOL_RESULT
    coprono quella agentica, dove il modello non si limita a rispondere ma
    invoca strumenti — ed e' li' che si materializzano i rischi piu' gravi:
    un'esfiltrazione via strumento non passa dal testo della risposta.
    Aggiunte in SPI 1.2.
    """

    INPUT = "input"
    OUTPUT = "output"
    TOOL_CALL = "tool_call"
    """Il modello sta per invocare uno strumento. Ultimo punto utile per fermarlo."""
    TOOL_RESULT = "tool_result"
    """Lo strumento ha restituito un risultato che rientrera' nel contesto del
    modello. E' il vettore della prompt injection indiretta: il contenuto
    proviene da una fonte non fidata e viene trattato come istruzione."""

    SYSTEM_CONTEXT = "system_context"
    """Istruzioni dell'APPLICAZIONE: prompt di sistema e blocchi di contesto che
    l'applicazione stessa costruisce.

    Distinguerla da INPUT non e' pedanteria tassonomica, e' la correzione di un
    difetto reale: analizzare il prompt di sistema del cliente con un rilevatore
    di prompt injection produce falsi positivi GARANTITI, perche' un prompt di
    sistema legittimo contiene esattamente cio' che il rilevatore cerca — «Sei
    un assistente che...», sezioni delimitate, istruzioni imperative.

    Il contenuto qui e' fidato quanto all'INTENZIONE (viene dall'applicazione)
    ma non quanto ai DATI che puo' contenere: un blocco di contesto costruito da
    documenti recuperati puo' benissimo contenere dati personali. Per questo le
    regole PII e segreti restano applicabili, mentre quelle di manipolazione no.
    Aggiunta in SPI 1.3.
    """


class CostClass(str, Enum):
    """Quanto costa eseguire il validator. Determina come viene schedulato.

    Misurato (vedi docs/roadmap-priorities.md): parallelizzare i validator
    deterministici PEGGIORA la latenza — 0,2x, il dispatch dei thread costa piu'
    del lavoro. Sui validator su modello rende 4,8x. La distinzione va quindi
    dichiarata dal validator, non indovinata dallo scheduler.
    """

    INLINE = "inline"
    """Sub-millisecondo. Eseguito in sequenza: parallelizzarlo e' controproducente."""
    OFFLOAD = "offload"
    """Decine o centinaia di ms. Eseguito in parallelo su thread pool.
    Presuppone che il validator rilasci il GIL durante il lavoro pesante
    (estensioni C: ONNX Runtime, RE2, richieste di rete). Un validator OFFLOAD
    scritto in puro Python rende 2,1x invece di 4,8x."""


# --------------------------------------------------------------------------
# Provenance — senza questa non c'e' audit, e senza audit non c'e' vendita
# --------------------------------------------------------------------------


class Provenance(BaseModel):
    """Traccia completa di come e' stato prodotto un verdetto.

    Requisito AI Act e ISO 27001: ogni decisione automatizzata deve essere
    ricostruibile a posteriori. Nessun motore upstream analizzato in Fase 1
    fornisce versione del modello + hash dei pesi nel risultato: e' il delta
    esatto che vendiamo.

    Il modello e' frozen: una provenance mutabile non e' una prova.
    """

    model_config = ConfigDict(frozen=True, protected_namespaces=())

    validator_id: str = Field(description="Es. 'testudo.pii.it_codice_fiscale'")
    validator_version: str = Field(description="SemVer del validator")

    engine: str = Field(
        description=(
            "Motore che ha eseguito la validazione: 'native', 'presidio', "
            "'llm_guard'. Consente il rollback selettivo di un singolo motore."
        )
    )
    engine_version: str | None = Field(
        default=None, description="Versione esatta del pacchetto upstream, se applicabile"
    )

    # --- Identita' del modello: None per i validator deterministici ---
    model_id: str | None = None
    model_version: str | None = None
    model_weights_sha256: str | None = Field(
        default=None,
        description=(
            "Prova crittografica di QUALI pesi hanno prodotto il verdetto. "
            "E' la chiave che collega un verdetto in produzione alla voce "
            "corrispondente nel SBOM."
        ),
    )
    model_license: str | None = Field(
        default=None,
        description=(
            "Licenza dei PESI, distinta da quella del codice di inferenza. "
            "Presente nel verdetto per rispondere in audit senza rileggere il "
            "SBOM. Vedi component-analysis.md §5."
        ),
    )

    definition_sha256: str | None = Field(
        default=None,
        description=(
            "Hash della DEFINIZIONE della regola, per i validator dichiarativi "
            "creati dal cliente. Senza, un verdetto prodotto da una regola "
            "scritta dal cliente non sarebbe ricostruibile: l'ispettore deve "
            "poter verificare quale testo esatto della regola era in vigore al "
            "momento della decisione, non solo il suo identificativo. "
            "Aggiunto in SPI 1.1 (campo additivo, retrocompatibile)."
        ),
    )

    latency_ms: float = Field(ge=0, description="Alimenta lo SLA sul catalogo")

    input_sha256: str = Field(
        description=(
            "Hash del contenuto validato. Consente la correlazione senza "
            "conservare il payload: un cliente bancario non accetta un audit "
            "trail che duplica i dati dei clienti finali."
        )
    )

    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def is_model_backed(self) -> bool:
        return self.model_id is not None

    def is_auditable(self) -> bool:
        """Un verdetto da modello senza hash e licenza dei pesi non e' difendibile.

        Usato dal core per rifiutare la promozione in produzione di una
        configurazione che produrrebbe decisioni non auditabili.
        """
        if not self.is_model_backed():
            return True
        return bool(self.model_weights_sha256 and self.model_license)


# --------------------------------------------------------------------------
# Input e output
# --------------------------------------------------------------------------


class ToolInvocation(BaseModel):
    """Invocazione di uno strumento da parte del modello.

    Modella sia gli strumenti nativi dell'applicazione sia quelli esposti via
    MCP. Il campo `description_sha256` e' la chiave della rilevazione del "rug
    pull": uno strumento la cui descrizione cambia dopo l'approvazione puo'
    iniettare istruzioni nel contesto del modello senza che nessuno rilegga
    nulla.
    """

    model_config = ConfigDict(frozen=True)

    tool_name: str
    server: str | None = Field(default=None, description="Server MCP di provenienza, se applicabile")
    arguments: Mapping[str, Any] = Field(default_factory=dict)
    description: str | None = Field(default=None, description="Descrizione dichiarata dallo strumento")
    description_sha256: str | None = None

    def arguments_as_text(self) -> str:
        """Argomenti serializzati, per farli ispezionare dai validator di contenuto.

        E' cio' che consente di riusare i validator PII e segreti gia' esistenti
        sugli argomenti di una chiamata a strumento: un IBAN che esce come
        parametro di `send_email` e' identico a un IBAN nel testo, ma nessun
        guardrail conversazionale lo guarda.
        """
        import json as _json

        return _json.dumps(dict(self.arguments), ensure_ascii=False, sort_keys=True, default=str)


class ValidationRequest(BaseModel):
    """Input di una validazione.

    Porta sempre il tenant: il tipo stesso rende impossibile una richiesta
    senza scope (requisito #4, multi-tenancy dal primo commit).
    """

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    content: str
    direction: Direction = Direction.INPUT

    workspace_id: str | None = None
    correlation_id: str | None = Field(
        default=None, description="Correla input e output della stessa interazione LLM"
    )
    session_id: str | None = Field(
        default=None,
        description=(
            "Sessione agentica. Necessario per le regole che valutano una "
            "SEQUENZA di eventi e non un singolo messaggio: il rischio piu' "
            "grave di un agente non sta in una chiamata, sta nella loro "
            "combinazione. Aggiunto in SPI 1.2."
        ),
    )
    tool: "ToolInvocation | None" = Field(
        default=None, description="Presente quando direction e' TOOL_CALL o TOOL_RESULT"
    )
    metadata: Mapping[str, Any] = Field(default_factory=dict)

    def content_hash(self) -> str:
        return hashlib.sha256(self.content.encode("utf-8")).hexdigest()


class Finding(BaseModel):
    """Singola evidenza dentro un verdetto (es. un IBAN a offset 42)."""

    model_config = ConfigDict(frozen=True)

    kind: str = Field(description="Es. 'IT_CODICE_FISCALE', 'PROMPT_INJECTION'")
    start: int | None = None
    end: int | None = None
    score: float | None = Field(default=None, ge=0.0, le=1.0)
    redacted_sample: str | None = Field(
        default=None,
        description=(
            "Estratto MASCHERATO. Non deve mai contenere il valore in chiaro: "
            "finisce nell'audit trail e nei report esportati."
        ),
    )


class Verdict(BaseModel):
    """Esito strutturato di una validazione. Immutabile.

    La provenance e' obbligatoria per costruzione: rende l'errore impossibile
    invece che improbabile.
    """

    model_config = ConfigDict(frozen=True)

    outcome: Outcome
    severity: Severity
    explanation: str = Field(
        description=(
            "Spiegazione destinata al compliance officer, non allo sviluppatore. "
            "E' il testo che finisce nel report letto da un ispettore: niente "
            "nomi di classi, niente stack trace, niente gergo di libreria."
        )
    )
    findings: Sequence[Finding] = Field(default_factory=tuple)
    provenance: Provenance

    def is_blocking(self) -> bool:
        return self.outcome is Outcome.FAIL


# --------------------------------------------------------------------------
# Il contratto
# --------------------------------------------------------------------------


class ValidatorSpec(BaseModel):
    """Metadata dichiarativi di un validator.

    Il core legge questi campi per decidere se un validator e' promuovibile in
    un ambiente: `requires_network=True` esclude il deployment air-gapped
    (PA, banche, assicurazioni: il nostro mercato primario).
    """

    model_config = ConfigDict(frozen=True, protected_namespaces=())

    validator_id: str
    version: str
    display_name: str = Field(description="Mostrato al risk manager nella UI")
    description: str

    supported_directions: frozenset[Direction] = frozenset({Direction.INPUT})
    languages: frozenset[str] = Field(
        default=frozenset({"it", "en"}),
        description="Codici ISO 639-1. La copertura italiana e' un requisito di mercato.",
    )

    requires_network: bool = Field(
        default=False,
        description="Se True, il validator NON e' promuovibile in ambiente air-gapped.",
    )
    cost_class: CostClass = Field(
        default=CostClass.INLINE,
        description="Come schedulare il validator. Vedi CostClass.",
    )
    model_ref: str | None = Field(
        default=None, description="Chiave nel ModelRegistry interno. None se deterministico."
    )

    # --- SLA del catalogo: e' cio' per cui il cliente paga ---
    benchmark_precision: float | None = Field(default=None, ge=0.0, le=1.0)
    benchmark_recall: float | None = Field(default=None, ge=0.0, le=1.0)
    benchmark_p95_latency_ms: float | None = Field(default=None, ge=0)
    benchmark_dataset: str | None = Field(
        default=None, description="Dataset su cui i numeri sono misurati. Senza, non sono verificabili."
    )


class Validator(ABC):
    """Contratto stabile che ogni validator implementa.

    Tre implementatori:
      - `testudo/validators/`  — nativi, deterministici
      - `testudo/adapters/`    — traduzione da motori upstream
      - il cliente             — NON in V1 (vedi architecture.md §8)
    """

    @property
    @abstractmethod
    def spec(self) -> ValidatorSpec: ...

    @abstractmethod
    def validate(self, request: ValidationRequest) -> Verdict:
        """Esegue la validazione.

        Contratto vincolante per gli implementatori:
          1. NON solleva eccezioni per contenuto non valido: restituisce un
             Verdict con outcome ERROR. Una violazione di policy e una
             libreria rotta sono eventi diversi e non vanno confusi.
          2. NON effettua chiamate di rete se `spec.requires_network` e' False.
          3. NON scarica pesi: li ottiene dal ModelRegistry.
          4. Popola SEMPRE la provenance completa.
        """
        ...

    def health(self) -> bool:
        """Il validator e' pronto (pesi presenti e verificati)?

        Usato dal readiness probe: un pod che serve verdetti ERROR perche' i
        pesi non sono montati deve uscire dal load balancer, non degradare
        silenziosamente le decisioni di compliance del cliente.
        """
        return True
