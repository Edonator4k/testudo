# SPDX-License-Identifier: Apache-2.0
"""Validator nativi per dati di contatto: email e numeri di telefono italiani."""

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
from testudo.validators._base import build_provenance, mask, verdict_from_findings
from testudo.validators.declarative import compile_linear

VERSION = "1.0.0"

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Numerazione italiana. Il pattern individua i CANDIDATI; la validazione vera
# avviene in `normalizza_numero`, in codice.
#
# La divisione non e' stilistica. La versione precedente usava lookaround
# (`(?<![\d.])` ... `(?![\d.])`) e aveva due difetti che solo un corpus con
# frasi reali poteva rivelare:
#
#   1. il lookahead escludeva il punto per non catturare i decimali, e con esso
#      escludeva OGNI numero a fine frase — cioe' la posizione in cui un numero
#      di telefono si trova quasi sempre. Misurato sul corpus pii_it: sei
#      mancati su otto, tutti per questa sola causa;
#   2. i lookaround non sono supportati da RE2, quindi il validator violava la
#      regola che imponiamo alle regole del cliente: i pattern che girano su
#      input non fidato devono usare un motore a tempo lineare.
#
# Spostare la logica in codice risolve entrambi e rende la condizione leggibile.
_PHONE_CANDIDATO = compile_linear(r"(?:\+|00)?\d[\d\s.\-/]{6,18}\d")

LUNGHEZZA_VALIDA = (9, 10)
"""Cifre significative di una numerazione italiana, prefisso internazionale
escluso. Sotto le nove si tratta quasi sempre di un progressivo interno."""


def normalizza_numero(grezzo: str) -> str | None:
    """Riduce un candidato a sole cifre, o None se non e' numerazione italiana.

    I criteri sono quelli che distinguono un telefono da un progressivo, ed
    escludono i falsi positivi misurati sul corpus: numeri di protocollo,
    matricole, codici ISIN e partite IVA non valide.
    """
    cifre = re.sub(r"[^\d]", "", grezzo)

    for prefisso in ("0039", "39"):
        if grezzo.lstrip().startswith(("+", "00")) and cifre.startswith(prefisso):
            cifre = cifre[len(prefisso):]
            break

    if not (LUNGHEZZA_VALIDA[0] <= len(cifre) <= LUNGHEZZA_VALIDA[1]):
        return None

    if cifre.startswith("3"):
        return cifre  # mobile

    if cifre.startswith("0"):
        # Nessun distretto italiano inizia per «00»: quella e' la sequenza di un
        # progressivo con zeri di riempimento, non di un numero telefonico.
        if cifre[1] == "0":
            return None
        return cifre

    return None


def _confini_ok(testo: str, inizio: int, fine: int) -> bool:
    """Il candidato non deve essere parte di una sequenza numerica piu' lunga.

    Sostituisce i lookaround: stessa condizione, verificata in codice e quindi
    compatibile con il motore a tempo lineare.
    """
    prima = testo[inizio - 1] if inizio > 0 else " "
    dopo = testo[fine] if fine < len(testo) else " "
    if prima.isdigit() or dopo.isdigit():
        return False
    # Un separatore decimale seguito da cifre indica un importo, non un numero.
    return not (dopo in ",." and fine + 1 < len(testo) and testo[fine + 1].isdigit())


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{mask(local, keep=1)}@{domain}"


class EmailValidator(Validator):
    _SPEC = ValidatorSpec(
        validator_id="testudo.pii.email",
        version=VERSION,
        display_name="Indirizzi email",
        description="Rileva indirizzi email nel contenuto.",
        supported_directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
        languages=frozenset({"*"}),
        requires_network=False,
        benchmark_precision=1.0,
        benchmark_recall=1.0,
        benchmark_p95_latency_ms=0.08,
        benchmark_dataset=(
            "benchmarks/pii_it v1 — 95 casi (45 positivi, 50 negativi difficili), "
            "corpus interno: misura la copertura sulle formulazioni previste, non "
            "l'accuratezza sul traffico di produzione"
        ),
    )

    @property
    def spec(self) -> ValidatorSpec:
        return self._SPEC

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        findings = [
            Finding(
                kind="EMAIL",
                start=m.start(),
                end=m.end(),
                score=1.0,
                # Il dominio resta in chiaro: e' utile al compliance officer
                # (distingue una fuga interna da una verso l'esterno) e da solo
                # non identifica una persona.
                redacted_sample=_mask_email(m.group(0)),
            )
            for m in _EMAIL.finditer(request.content)
        ]
        return verdict_from_findings(
            findings,
            build_provenance(self._SPEC.validator_id, VERSION, request, started),
            clean_message="Nessun indirizzo email rilevato.",
            found_message=lambda n: f"Rilevati {n} indirizzi email.",
            severity=Severity.MEDIUM,
        )


class ItalianPhoneValidator(Validator):
    _SPEC = ValidatorSpec(
        validator_id="testudo.pii.it_phone",
        version=VERSION,
        display_name="Numeri di telefono italiani",
        description="Rileva numerazioni mobili e fisse italiane, con o senza prefisso internazionale.",
        supported_directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
        languages=frozenset({"it"}),
        requires_network=False,
            benchmark_precision=1.0,
            benchmark_recall=1.0,
            benchmark_p95_latency_ms=0.08,
            benchmark_dataset=(
                "benchmarks/pii_it v1 — 8 numeri su 95 casi. ATTENZIONE: campione "
                "piccolo e metodo euristico (nessun checksum). Il numero misura la "
                "copertura dei formati previsti, non l'accuratezza in generale"
            ),
    )

    @property
    def spec(self) -> ValidatorSpec:
        return self._SPEC

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        findings: list[Finding] = []
        for m in _PHONE_CANDIDATO.finditer(request.content):
            grezzo = m.group(0).strip()
            inizio = m.start() + (len(m.group(0)) - len(m.group(0).lstrip()))
            fine = inizio + len(grezzo)
            if not _confini_ok(request.content, inizio, fine):
                continue
            if normalizza_numero(grezzo) is None:
                continue
            findings.append(
                Finding(
                    kind="IT_PHONE",
                    start=inizio,
                    end=fine,
                    # Euristico: il formato non e' verificabile da un checksum,
                    # a differenza di CF, IBAN e carte. Dichiararlo e' preferibile
                    # a esibire una certezza che il metodo non ha.
                    score=0.8,
                    redacted_sample=mask(grezzo),
                )
            )

        return verdict_from_findings(
            findings,
            build_provenance(self._SPEC.validator_id, VERSION, request, started),
            clean_message="Nessun numero di telefono italiano rilevato.",
            found_message=lambda n: (
                f"Rilevati {n} numeri di telefono italiani. Rilevamento basato sul "
                "formato: a differenza di CF, IBAN e carte, non e' verificabile "
                "tramite checksum."
            ),
            severity=Severity.MEDIUM,
        )
