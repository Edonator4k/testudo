# SPDX-License-Identifier: Apache-2.0
"""Motore di validator dichiarativi — definibili dal cliente senza scrivere codice.

Perche' esiste (docs/roadmap-priorities.md): copre la maggior parte di cio' che
i clienti chiedono davvero — "blocca i nomi in codice dei nostri progetti", "il
nostro numero di pratica ha questo formato", "questi termini non devono mai
comparire in output" — senza che il cliente scriva codice e senza che noi
eseguiamo codice non fidato nel nostro processo.

E' anche cio' che rende l'editor di policy un prodotto invece di un pannello di
configurazione: e' il differenziale rispetto all'open source, che presuppone
sempre uno sviluppatore.

VINCOLI DI SICUREZZA:

1. ReDoS. Un pattern del cliente come `(a+)+$` blocca un worker. La difesa non
   e' il timeout ma un motore a tempo LINEARE: RE2 (BSD-3-Clause, verificato il
   2026-08-19, sia upstream google/re2 sia il binding google-re2).
   Misurato: RE2 risolve quel pattern in 0,02 ms; `re` della stdlib supera i
   3 secondi sullo stesso input.

2. Auditabilita'. La provenance registra l'hash della DEFINIZIONE, non solo
   l'id. Un ispettore deve poter verificare quale testo esatto della regola era
   in vigore al momento di una decisione di due anni prima.

3. Isolamento. Una definizione appartiene a un tenant. Non esiste un catalogo
   dichiarativo globale: sarebbe una fuga di informazioni commerciali fra
   clienti (i nomi in codice dei progetti di una banca sono riservati).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from enum import Enum
from typing import Any, Pattern, Sequence

from pydantic import BaseModel, ConfigDict, Field, model_validator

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

ENGINE_VERSION = "1.0.0"

try:  # pragma: no cover - dipende dall'ambiente
    import re2  # type: ignore

    _RE2_AVAILABLE = True
except ImportError:  # pragma: no cover
    re2 = None  # type: ignore
    _RE2_AVAILABLE = False


class UnsafePatternError(ValueError):
    """Il pattern non e' accettabile per l'esecuzione su input non fidato."""


# Costrutti che RE2 non supporta e che sono anche i vettori tipici di ReDoS.
# Rifiutarli in fase di DEFINIZIONE, non di esecuzione: il cliente riceve
# l'errore mentre scrive la regola nell'editor, non in produzione alle 3 di notte.
_UNSUPPORTED = (
    (r"\(\?=", "lookahead"),
    (r"\(\?!", "lookahead negativo"),
    (r"\(\?<=", "lookbehind"),
    (r"\(\?<!", "lookbehind negativo"),
    (r"\\\d", "backreference"),
)
MAX_PATTERN_LENGTH = 1000

# Quantificatore annidato: `(a+)+`, `(x*)*`. Sotto RE2 e' innocuo — misurato
# 0,023 ms su 60 caratteri, perche' il tempo e' lineare per costruzione. Sotto
# il motore della stdlib e' ReDoS: lo stesso pattern supera i 3 secondi.
# Il controllo si applica quindi SOLO in assenza di RE2. Rifiutarlo sempre
# significherebbe negare al cliente pattern legittimi per un rischio che nel
# nostro deployment di produzione non esiste.
_NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]")


def linear_time_engine_available() -> bool:
    """True se il motore a tempo lineare (RE2) e' disponibile.

    Verificato dal readiness probe: senza RE2 le regole del cliente girano su
    un motore backtracking, e un pattern maligno o semplicemente maldestro puo'
    bloccare un worker. In produzione RE2 non e' opzionale.
    """
    return _RE2_AVAILABLE


class MatchKind(str, Enum):
    PATTERN = "pattern"
    """Espressione regolare, eseguita su motore a tempo lineare."""

    TERMS = "terms"
    """Elenco di termini. La forma piu' usata: non richiede che il cliente
    conosca le espressioni regolari, ed e' cio' che un compliance officer sa
    davvero esprimere."""

    FORMAT = "format"
    """Formato posizionale semplice: A=lettera, 9=cifra, *=alfanumerico.
    Esempio: 'PR-9999-999999' per un numero di pratica."""


class DeclarativeRule(BaseModel):
    """Definizione di un validator scritta dal cliente. Nessun codice."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(description="Es. 'acme.nomi_progetto_riservati'")
    tenant_id: str = Field(description="Le definizioni non sono mai globali: vedi vincolo 3.")
    display_name: str
    description: str = ""

    kind: MatchKind = MatchKind.TERMS
    patterns: Sequence[str] = Field(default_factory=tuple)
    terms: Sequence[str] = Field(default_factory=tuple)
    format_mask: str | None = None

    case_sensitive: bool = False
    whole_word: bool = True
    """Per gli elenchi di termini. Disattivarlo trasforma 'ACME' in un match
    dentro 'pacmen': e' la prima causa di falsi positivi nelle regole scritte a
    mano, quindi il default e' quello prudente."""

    finding_kind: str = "CUSTOM_RULE"
    suggested_severity: Severity = Severity.MEDIUM
    directions: frozenset[Direction] = frozenset({Direction.INPUT, Direction.OUTPUT})

    # Auto-verifica: esempi che la regola DEVE e NON DEVE intercettare.
    should_match: Sequence[str] = Field(default_factory=tuple)
    should_not_match: Sequence[str] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def _validate_shape(self) -> "DeclarativeRule":
        if self.kind is MatchKind.PATTERN and not self.patterns:
            raise ValueError("kind='pattern' richiede almeno un pattern")
        if self.kind is MatchKind.TERMS and not self.terms:
            raise ValueError("kind='terms' richiede almeno un termine")
        if self.kind is MatchKind.FORMAT and not self.format_mask:
            raise ValueError("kind='format' richiede format_mask")
        for pattern in self.patterns:
            assert_pattern_safe(pattern)
        return self

    def definition_hash(self) -> str:
        """Hash canonico della definizione, per la provenance.

        Serializzazione deterministica: la verifica deve dare lo stesso
        risultato fra versioni del prodotto, altrimenti la prova non e'
        opponibile.
        """
        payload = self.model_dump(mode="json", exclude={"display_name", "description"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def assert_pattern_safe(pattern: str) -> None:
    """Rifiuta i pattern non eseguibili in sicurezza su input non fidato."""
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise UnsafePatternError(f"Pattern troppo lungo (max {MAX_PATTERN_LENGTH} caratteri)")
    for probe, label in _UNSUPPORTED:
        if re.search(probe, pattern):
            raise UnsafePatternError(
                f"Costrutto non ammesso: {label}. Non e' supportato dal motore a tempo "
                "lineare ed e' un vettore tipico di ReDoS. Riformulare la regola senza."
            )
    if not _RE2_AVAILABLE and _NESTED_QUANTIFIER.search(pattern):
        raise UnsafePatternError(
            "Quantificatore annidato non ammesso senza motore a tempo lineare (RE2). "
            "Il pattern e' accettabile in produzione, dove RE2 e' presente, ma non "
            "in questo ambiente: rifiutarlo e' preferibile a un worker bloccato."
        )
    try:
        _compile(pattern)
    except UnsafePatternError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise UnsafePatternError(f"Espressione non valida: {exc}") from exc


def compile_linear(pattern: str, case_sensitive: bool = False) -> Pattern[str]:
    """Compilazione su motore a tempo lineare, esposta agli altri validator.

    Ogni pattern che gira su input non fidato deve passare di qui: e' la stessa
    garanzia data alle regole del cliente, e non c'e' ragione per cui i nostri
    validator debbano averne una piu' debole.
    """
    return _compile(pattern, case_sensitive)


def _compile(pattern: str, case_sensitive: bool = False) -> Pattern[str]:
    """Compila con RE2 quando disponibile.

    RE2 non accetta i flag di `re`: la case-insensitivity si esprime con il
    prefisso inline `(?i)`, che e' anche piu' esplicito nella definizione
    salvata e quindi piu' leggibile in un audit.
    """
    if _RE2_AVAILABLE:
        source = pattern if case_sensitive else f"(?i){pattern}"
        return re2.compile(source)  # type: ignore[union-attr]
    # Fallback senza garanzia di tempo lineare. Accettabile solo in sviluppo:
    # in produzione RE2 e' obbligatorio e la sua assenza fa fallire il readiness.
    return re.compile(pattern, 0 if case_sensitive else re.IGNORECASE)


def format_mask_to_pattern(mask: str) -> str:
    """Converte 'PR-9999-999999' nell'espressione corrispondente.

    A = lettera, 9 = cifra, * = alfanumerico. Tutto il resto e' letterale.
    La maschera esiste perche' un compliance officer sa descrivere il formato
    di un numero di pratica, non sa scrivere `[A-Z]{2}-\\d{4}`.
    """
    out = []
    for ch in mask:
        if ch == "A":
            out.append("[A-Za-z]")
        elif ch == "9":
            out.append(r"\d")
        elif ch == "*":
            out.append("[A-Za-z0-9]")
        else:
            out.append(re.escape(ch))
    return r"\b" + "".join(out) + r"\b"


def _terms_to_pattern(terms: Sequence[str], whole_word: bool) -> str:
    escaped = sorted((re.escape(t.strip()) for t in terms if t.strip()), key=len, reverse=True)
    body = "|".join(escaped)
    return rf"\b(?:{body})\b" if whole_word else f"(?:{body})"


class DeclarativeValidator(Validator):
    """Validator generato da una definizione dichiarativa del cliente."""

    def __init__(self, rule: DeclarativeRule) -> None:
        self._rule = rule
        self._definition_hash = rule.definition_hash()

        if rule.kind is MatchKind.PATTERN:
            sources = list(rule.patterns)
        elif rule.kind is MatchKind.TERMS:
            sources = [_terms_to_pattern(rule.terms, rule.whole_word)]
        else:
            sources = [format_mask_to_pattern(rule.format_mask or "")]

        self._compiled = [_compile(src, rule.case_sensitive) for src in sources]

    @property
    def rule(self) -> DeclarativeRule:
        return self._rule

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id=self._rule.rule_id,
            version=f"{ENGINE_VERSION}+{self._definition_hash[:12]}",
            display_name=self._rule.display_name,
            description=self._rule.description or "Regola definita dal cliente.",
            supported_directions=self._rule.directions,
            languages=frozenset({"*"}),
            requires_network=False,
            model_ref=None,
            # I benchmark del catalogo NON si applicano alle regole del cliente:
            # l'accuratezza dipende da come le ha scritte lui. Dichiararlo evita
            # che il nostro SLA venga invocato su una regola che non abbiamo scritto.
            benchmark_precision=None,
            benchmark_recall=None,
        )

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        findings: list[Finding] = []
        for compiled in self._compiled:
            for match in compiled.finditer(request.content):
                findings.append(
                    Finding(
                        kind=self._rule.finding_kind,
                        start=match.start(),
                        end=match.end(),
                        score=1.0,
                        redacted_sample=f"<{self._rule.finding_kind}>",
                    )
                )

        provenance = Provenance(
            validator_id=self._rule.rule_id,
            validator_version=self.spec.version,
            engine="declarative",
            engine_version=ENGINE_VERSION,
            definition_sha256=self._definition_hash,
            latency_ms=(time.perf_counter() - started) * 1000.0,
            input_sha256=request.content_hash(),
        )

        if not findings:
            return Verdict(
                outcome=Outcome.PASS,
                severity=Severity.INFO,
                explanation=f"Nessuna corrispondenza per la regola «{self._rule.display_name}».",
                provenance=provenance,
            )
        return Verdict(
            outcome=Outcome.FAIL,
            severity=self._rule.suggested_severity,
            explanation=(
                f"Rilevate {len(findings)} corrispondenze per la regola «{self._rule.display_name}», "
                "definita dall'organizzazione."
            ),
            findings=tuple(findings),
            provenance=provenance,
        )


class SelfTestResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    passed: bool
    missed: Sequence[str]
    false_positives: Sequence[str]

    def summary(self) -> str:
        if self.passed:
            return "La regola si comporta come descritto negli esempi."
        parts = []
        if self.missed:
            parts.append(f"{len(self.missed)} esempi che dovevano essere intercettati non lo sono")
        if self.false_positives:
            parts.append(f"{len(self.false_positives)} esempi che non dovevano esserlo lo sono")
        return "; ".join(parts)


def self_test(rule: DeclarativeRule) -> SelfTestResult:
    """Verifica la regola contro gli esempi forniti dal cliente.

    E' il meccanismo che rende il livello dichiarativo utilizzabile da un non
    tecnico: si scrivono gli esempi, non si ragiona sul pattern. Ed e' anche la
    nostra difesa contrattuale — una regola promossa in produzione senza
    esempi verdi e' una regola di cui il cliente non puo' incolpare noi.
    """
    validator = DeclarativeValidator(rule)

    def matches(text: str) -> bool:
        req = ValidationRequest(tenant_id=rule.tenant_id, content=text)
        return validator.validate(req).outcome is Outcome.FAIL

    missed = [s for s in rule.should_match if not matches(s)]
    false_positives = [s for s in rule.should_not_match if matches(s)]
    return SelfTestResult(
        passed=not missed and not false_positives,
        missed=tuple(missed),
        false_positives=tuple(false_positives),
    )


def build_from_definitions(definitions: Sequence[dict[str, Any]]) -> list[DeclarativeValidator]:
    return [DeclarativeValidator(DeclarativeRule(**d)) for d in definitions]
