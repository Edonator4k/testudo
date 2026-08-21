# SPDX-License-Identifier: Apache-2.0
"""Rilevamento di credenziali e segreti nei prompt.

Caso d'uso reale: uno sviluppatore incolla un file di configurazione in una
chat aziendale basata su LLM. Senza guardrail, la chiave finisce nel prompt,
nei log del provider e potenzialmente nei dati di addestramento di terzi.

Deterministico: pattern noti piu' verifica di entropia. Nessun modello, nessuna
rete. E' il validator ideale per l'air-gap — e uno dei piu' facili da vendere,
perche' il rischio e' immediatamente comprensibile a un CISO.
"""

from __future__ import annotations

import re
import time

from testudo.spi.contract import (
    Direction,
    Finding,
    Severity,
    ValidationRequest,
    Validator,
    ValidatorSpec,
    Verdict,
)
from testudo.validators._base import build_provenance, mask, shannon_entropy, verdict_from_findings

VERSION = "1.0.0"

# Pattern ad alta precisione: prefissi specifici del fornitore, con forma nota.
# Preferiti alle euristiche generiche perche' hanno praticamente zero falsi positivi.
HIGH_CONFIDENCE = {
    "AWS_ACCESS_KEY": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GITHUB_TOKEN": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "SLACK_TOKEN": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "PRIVATE_KEY_BLOCK": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
}

# Assegnazione generica: `api_key = "..."`. Da sola produrrebbe falsi positivi,
# quindi il valore deve superare anche una soglia di entropia.
_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|client[_-]?secret)
    \s*[:=]\s*
    ["']?(?P<value>[A-Za-z0-9/+=_\-.]{12,})["']?
    """
)
ENTROPY_THRESHOLD = 3.2
"""Bit per carattere. Sotto questa soglia una stringa e' plausibilmente una
parola comune, non un segreto reale."""

PLACEHOLDER_TOKENS = (
    "changeme", "placeholder", "example", "your-", "your_", "xxx", "todo",
    "dummy", "redacted", "insert", "replace", "sample", "<", ">",
)
"""L'entropia da sola non basta: misurata, la stringa 'your-api-key-here' ha
entropia 3.29 bit/carattere — sopra soglia. E' un falso positivo che comparirebbe
in ogni file di configurazione di esempio del cliente, cioe' esattamente il
materiale che uno sviluppatore incolla per primo in una chat aziendale.

Filtro combinato: entropia + assenza di token da segnaposto + forma non
"parole in minuscolo separate da trattini". Tre segnali deboli concordi valgono
piu' di uno forte, e qui la precisione conta piu' del richiamo."""

_WORDS_ONLY = re.compile(r"^[a-z]+(?:[-_][a-z]+)+$")


def looks_like_placeholder(value: str) -> bool:
    """True se il valore e' plausibilmente un segnaposto di documentazione."""
    lowered = value.lower()
    if any(token in lowered for token in PLACEHOLDER_TOKENS):
        return True
    # Parole minuscole separate da trattini o underscore, senza cifre ne'
    # maiuscole: e' prosa, non una credenziale generata.
    return bool(_WORDS_ONLY.match(value))


class SecretsValidator(Validator):
    _SPEC = ValidatorSpec(
        validator_id="testudo.security.secrets",
        version=VERSION,
        display_name="Credenziali e segreti",
        description=(
            "Rileva chiavi API, token e chiavi private nei contenuti inviati al "
            "modello. Combina pattern noti e analisi di entropia."
        ),
        supported_directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
        languages=frozenset({"*"}),
        requires_network=False,
    )

    @property
    def spec(self) -> ValidatorSpec:
        return self._SPEC

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        findings: list[Finding] = []
        claimed: list[tuple[int, int]] = []

        for kind, pattern in HIGH_CONFIDENCE.items():
            for m in pattern.finditer(request.content):
                findings.append(
                    Finding(
                        kind=kind,
                        start=m.start(),
                        end=m.end(),
                        score=1.0,
                        # Un segreto rilevato non viene MAI riportato in chiaro:
                        # l'audit trail e' consultabile da piu' ruoli di quelli
                        # autorizzati a conoscere la credenziale.
                        redacted_sample=mask(m.group(0), keep=3),
                    )
                )
                claimed.append((m.start(), m.end()))

        for m in _ASSIGNMENT.finditer(request.content):
            value = m.group("value")
            span = (m.start("value"), m.end("value"))
            if any(s <= span[0] < e for s, e in claimed):
                continue  # gia' coperto da un pattern ad alta confidenza
            if looks_like_placeholder(value):
                continue
            entropy = shannon_entropy(value)
            if entropy >= ENTROPY_THRESHOLD:
                findings.append(
                    Finding(
                        kind="GENERIC_SECRET",
                        start=m.start(),
                        end=m.end(),
                        score=round(min(entropy / 6.0, 1.0), 2),
                        redacted_sample=f"{m.group(1)}={mask(value, keep=2)} (entropia {entropy:.1f})",
                    )
                )

        return verdict_from_findings(
            findings,
            build_provenance(self._SPEC.validator_id, VERSION, request, started),
            clean_message="Nessuna credenziale rilevata nel contenuto.",
            found_message=lambda n: (
                f"Rilevate {n} possibili credenziali. L'invio di segreti a un modello "
                "esterno costituisce una divulgazione non autorizzata: le credenziali "
                "coinvolte vanno considerate compromesse e ruotate."
            ),
            severity=Severity.CRITICAL,
        )
