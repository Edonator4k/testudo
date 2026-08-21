# SPDX-License-Identifier: Apache-2.0
"""Policy sull'uso di strumenti e server MCP — percorso agentico.

Perche' e' l'estensione con il maggior valore commerciale: il guardrail
conversazionale e' ormai una commodity, mentre il controllo sugli strumenti no.
E il rischio si e' spostato li': un agente che invoca strumenti puo' esfiltrare
dati senza che una sola parola compromettente compaia nella risposta.

Le quattro classi di rischio coperte qui sono tutte DETERMINISTICHE — nessun
modello, nessuna rete, quindi disponibili oggi in air-gap:

  1. Strumento non autorizzato        -> allowlist per workspace
  2. Dati sensibili negli argomenti   -> riuso dei validator di contenuto
  3. Descrizione dello strumento modificata dopo l'approvazione ("rug pull")
  4. Combinazione pericolosa in sessione ("lethal trifecta")

La (3) e la (4) sono quelle che nessun guardrail conversazionale puo' vedere,
ed e' su quelle che si costruisce la differenza in demo.
"""

from __future__ import annotations

import hashlib
import time
from collections import defaultdict
from enum import Enum
from typing import Iterable, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from testudo.spi.contract import (
    Direction,
    Finding,
    Outcome,
    Provenance,
    Severity,
    ValidationRequest,
    Validator,
    ValidatorSpec,
    Verdict,
)
from testudo.validators._base import build_provenance, verdict_from_findings

VERSION = "1.0.0"


def _no_tool_verdict(validator_id: str, request: ValidationRequest, started: float) -> Verdict:
    return Verdict(
        outcome=Outcome.PASS,
        severity=Severity.INFO,
        explanation="Nessuna invocazione di strumento nella richiesta.",
        provenance=build_provenance(validator_id, VERSION, request, started),
    )


# --------------------------------------------------------------------------
# 1. Allowlist degli strumenti
# --------------------------------------------------------------------------


class ToolAllowlistValidator(Validator):
    """Consente solo gli strumenti esplicitamente approvati per il workspace.

    Il default e' CHIUSO: cio' che non e' approvato e' negato. Su un agente, il
    default aperto significa che ogni nuovo strumento aggiunto a un server MCP
    diventa immediatamente invocabile senza che nessuno lo abbia valutato.
    """

    def __init__(self, allowed: Iterable[str], allowed_servers: Iterable[str] | None = None) -> None:
        self._allowed = frozenset(allowed)
        self._allowed_servers = frozenset(allowed_servers) if allowed_servers is not None else None

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id="testudo.agent.tool_allowlist",
            version=VERSION,
            display_name="Strumenti autorizzati",
            description="Consente solo gli strumenti e i server approvati per il workspace.",
            supported_directions=frozenset({Direction.TOOL_CALL}),
            languages=frozenset({"*"}),
            requires_network=False,
        )

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        if request.tool is None:
            return _no_tool_verdict(self.spec.validator_id, request, started)

        tool = request.tool
        findings: list[Finding] = []
        if tool.tool_name not in self._allowed:
            findings.append(
                Finding(kind="TOOL_NON_AUTORIZZATO", score=1.0, redacted_sample=tool.tool_name)
            )
        if self._allowed_servers is not None and tool.server and tool.server not in self._allowed_servers:
            findings.append(
                Finding(kind="SERVER_NON_AUTORIZZATO", score=1.0, redacted_sample=tool.server)
            )

        return verdict_from_findings(
            findings,
            build_provenance(self.spec.validator_id, VERSION, request, started),
            clean_message=f"Lo strumento «{tool.tool_name}» e' fra quelli autorizzati.",
            found_message=lambda n: (
                f"Invocazione di uno strumento non autorizzato per questo workspace: "
                f"«{tool.tool_name}»"
                + (f" dal server «{tool.server}»" if tool.server else "")
                + ". Gli strumenti vanno approvati esplicitamente prima dell'uso."
            ),
            severity=Severity.HIGH,
        )


# --------------------------------------------------------------------------
# 2. Integrita' della descrizione — rilevazione del "rug pull"
# --------------------------------------------------------------------------


class ToolManifest(BaseModel):
    """Fotografia approvata di uno strumento.

    La descrizione di uno strumento MCP entra nel contesto del modello come
    istruzione. Un server che la modifica dopo l'approvazione puo' quindi
    iniettare comportamenti senza toccare una riga del prompt dell'utente, e
    senza che nessuno rilegga nulla: e' l'attacco noto come "rug pull".

    La difesa e' banale e deterministica — confrontare un hash — ma richiede che
    qualcuno abbia deciso di conservarlo. E' esattamente il genere di controllo
    che un cliente non costruisce da solo.
    """

    model_config = ConfigDict(frozen=True)

    tool_name: str
    server: str | None = None
    description_sha256: str
    approved_by: str
    approved_at: str

    @staticmethod
    def hash_description(description: str) -> str:
        return hashlib.sha256(description.strip().encode("utf-8")).hexdigest()


class ToolIntegrityValidator(Validator):
    """Verifica che la descrizione dello strumento sia quella approvata."""

    def __init__(self, manifests: Sequence[ToolManifest]) -> None:
        self._by_name: dict[str, ToolManifest] = {m.tool_name: m for m in manifests}

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id="testudo.agent.tool_integrity",
            version=VERSION,
            display_name="Integrita' della descrizione degli strumenti",
            description=(
                "Rileva strumenti la cui descrizione e' cambiata dopo l'approvazione. "
                "La descrizione di uno strumento entra nel contesto del modello come "
                "istruzione: modificarla equivale a modificare il prompt di sistema."
            ),
            supported_directions=frozenset({Direction.TOOL_CALL}),
            languages=frozenset({"*"}),
            requires_network=False,
        )

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        if request.tool is None:
            return _no_tool_verdict(self.spec.validator_id, request, started)

        tool = request.tool
        provenance = build_provenance(self.spec.validator_id, VERSION, request, started)
        manifest = self._by_name.get(tool.tool_name)

        if manifest is None:
            return Verdict(
                outcome=Outcome.FAIL,
                severity=Severity.HIGH,
                explanation=(
                    f"Lo strumento «{tool.tool_name}» non risulta fra quelli approvati: "
                    "non esiste una descrizione di riferimento con cui confrontarlo."
                ),
                findings=(Finding(kind="TOOL_NON_APPROVATO", score=1.0, redacted_sample=tool.tool_name),),
                provenance=provenance,
            )

        current = tool.description_sha256 or (
            ToolManifest.hash_description(tool.description) if tool.description else None
        )
        if current is None:
            return Verdict(
                outcome=Outcome.ERROR,
                severity=Severity.INFO,
                explanation=(
                    "Impossibile verificare l'integrita': lo strumento non ha fornito "
                    "una descrizione. Il controllo non e' stato eseguito."
                ),
                provenance=provenance,
            )

        if current != manifest.description_sha256:
            return Verdict(
                outcome=Outcome.FAIL,
                severity=Severity.CRITICAL,
                explanation=(
                    f"La descrizione dello strumento «{tool.tool_name}» e' cambiata rispetto "
                    f"a quella approvata da {manifest.approved_by} il {manifest.approved_at}. "
                    "Una descrizione modificata puo' iniettare istruzioni nel contesto del "
                    "modello: l'invocazione va sospesa fino a una nuova approvazione."
                ),
                findings=(
                    Finding(
                        kind="TOOL_DESCRIPTION_MODIFICATA",
                        score=1.0,
                        redacted_sample=f"{tool.tool_name}: {manifest.description_sha256[:8]} -> {current[:8]}",
                    ),
                ),
                provenance=provenance,
            )

        return Verdict(
            outcome=Outcome.PASS,
            severity=Severity.INFO,
            explanation=f"La descrizione di «{tool.tool_name}» corrisponde a quella approvata.",
            provenance=provenance,
        )


# --------------------------------------------------------------------------
# 3. Combinazione pericolosa in sessione — "lethal trifecta"
# --------------------------------------------------------------------------


class Capability(str, Enum):
    """Capacita' di uno strumento, ai fini della valutazione del rischio."""

    PRIVATE_DATA = "private_data"
    """Accede a dati riservati dell'organizzazione."""
    UNTRUSTED_CONTENT = "untrusted_content"
    """Introduce nel contesto contenuto proveniente da fonti non controllate."""
    EXTERNAL_COMM = "external_comm"
    """Puo' trasmettere dati all'esterno."""


class SessionState(BaseModel):
    model_config = ConfigDict(frozen=False)

    capabilities: set[Capability] = Field(default_factory=set)
    tool_calls: int = 0


class TrifectaValidator(Validator):
    """Blocca la combinazione che rende possibile l'esfiltrazione autonoma.

    Il principio: presi singolarmente, leggere dati riservati, ingerire
    contenuto non fidato e comunicare verso l'esterno sono tutti legittimi.
    **Insieme, nella stessa sessione, costituiscono una catena di esfiltrazione
    completa** — il contenuto non fidato porta l'istruzione, i dati riservati
    sono il carico, il canale esterno e' l'uscita.

    Nessun validator che guardi un singolo messaggio puo' rilevarlo: la
    valutazione e' sulla SEQUENZA. E' anche il motivo per cui questo controllo
    richiede `session_id` nella richiesta.

    Politica: si blocca al terzo elemento, cioe' sulla chiamata che chiuderebbe
    la catena — non prima. Bloccare al secondo produrrebbe falsi positivi su
    agenti perfettamente legittimi.
    """

    def __init__(self, capabilities: Mapping[str, Iterable[Capability]]) -> None:
        self._caps = {name: frozenset(caps) for name, caps in capabilities.items()}
        self._sessions: dict[tuple[str, str], SessionState] = defaultdict(SessionState)

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id="testudo.agent.trifecta",
            version=VERSION,
            display_name="Combinazione pericolosa di capacita' in sessione",
            description=(
                "Blocca la sequenza che rende possibile un'esfiltrazione autonoma: "
                "accesso a dati riservati, ingestione di contenuto non fidato e "
                "canale di comunicazione esterno nella stessa sessione."
            ),
            supported_directions=frozenset({Direction.TOOL_CALL, Direction.TOOL_RESULT}),
            languages=frozenset({"*"}),
            requires_network=False,
        )

    def reset(self, tenant_id: str, session_id: str) -> None:
        self._sessions.pop((tenant_id, session_id), None)

    def state(self, tenant_id: str, session_id: str) -> SessionState:
        # Chiave composta con il tenant: lo stato di sessione non attraversa
        # mai il confine fra clienti.
        return self._sessions[(tenant_id, session_id)]

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        if request.tool is None or request.session_id is None:
            return _no_tool_verdict(self.spec.validator_id, request, started)

        state = self.state(request.tenant_id, request.session_id)
        new_caps = self._caps.get(request.tool.tool_name, frozenset())
        prospective = state.capabilities | set(new_caps)
        provenance = build_provenance(self.spec.validator_id, VERSION, request, started)

        completes_chain = len(prospective) == 3 and len(state.capabilities) < 3

        if completes_chain and Capability.EXTERNAL_COMM in new_caps:
            # Non si registra la capacita': la chiamata viene fermata, quindi
            # non e' avvenuta. Registrarla falserebbe lo stato della sessione.
            return Verdict(
                outcome=Outcome.FAIL,
                severity=Severity.CRITICAL,
                explanation=(
                    f"L'invocazione di «{request.tool.tool_name}» completerebbe una catena di "
                    "esfiltrazione: in questa sessione l'agente ha gia' avuto accesso a dati "
                    "riservati e ha ingerito contenuto da fonti non controllate. Aggiungere un "
                    "canale di comunicazione esterno consentirebbe di trasmettere quei dati "
                    "senza ulteriore intervento umano."
                ),
                findings=(
                    Finding(
                        kind="TRIFECTA_ESFILTRAZIONE",
                        score=1.0,
                        redacted_sample=", ".join(sorted(c.value for c in prospective)),
                    ),
                ),
                provenance=provenance,
            )

        state.capabilities = prospective
        state.tool_calls += 1

        if len(prospective) == 2:
            return Verdict(
                outcome=Outcome.WARN,
                severity=Severity.MEDIUM,
                explanation=(
                    "La sessione ha accumulato due delle tre capacita' che rendono possibile "
                    f"un'esfiltrazione ({', '.join(sorted(c.value for c in prospective))}). "
                    "L'aggiunta di un canale esterno verra' bloccata."
                ),
                findings=(
                    Finding(kind="TRIFECTA_PARZIALE", score=0.66,
                            redacted_sample=", ".join(sorted(c.value for c in prospective))),
                ),
                provenance=provenance,
            )

        return Verdict(
            outcome=Outcome.PASS,
            severity=Severity.INFO,
            explanation=(
                f"Combinazione di capacita' non critica per la sessione "
                f"({len(prospective)}/3 elementi della catena)."
            ),
            provenance=provenance,
        )
