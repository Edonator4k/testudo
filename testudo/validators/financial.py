# SPDX-License-Identifier: Apache-2.0
"""Validator nativi per identificativi finanziari.

Deterministici: checksum, non euristiche. Il checksum e' cio' che rende questi
validator vendibili con un SLA sui falsi positivi — una regex su 16 cifre
segnalerebbe qualunque numero d'ordine.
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
from testudo.validators._base import build_provenance, mask, verdict_from_findings

VERSION = "1.0.0"

# Lunghezze IBAN per i paesi del nostro mercato primario (ECBS/ISO 13616).
# Deliberatamente non esaustivo: un paese non in tabella viene validato solo
# con mod-97, che resta corretto ma leggermente meno selettivo.
IBAN_LENGTHS = {
    "IT": 27, "SM": 27, "FR": 27, "DE": 22, "ES": 24, "PT": 25, "NL": 18,
    "BE": 16, "AT": 20, "CH": 21, "GB": 22, "IE": 22, "LU": 20, "GR": 27,
}

_IBAN_PATTERN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", re.IGNORECASE)
_CARD_PATTERN = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def is_valid_iban(value: str) -> bool:
    """Validazione IBAN con checksum mod-97 (ISO 7064)."""
    code = re.sub(r"[\s-]", "", value).upper()
    if len(code) < 15 or len(code) > 34 or not code[:2].isalpha() or not code[2:4].isdigit():
        return False
    expected = IBAN_LENGTHS.get(code[:2])
    if expected is not None and len(code) != expected:
        return False
    rearranged = code[4:] + code[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


def luhn_ok(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        digit = int(ch)
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def card_brand(digits: str) -> str | None:
    """Circuito dedotto dal prefisso, o None se nessuno corrisponde.

    Non e' solo un'etichetta per la spiegazione: e' un CRITERIO DI VALIDITA'.
    L'algoritmo di Luhn da solo non basta, ed e' un errore misurato: il corpus
    pii_it contiene un codice di tracciatura di spedizione a 16 cifre che supera
    Luhn: molti codici logistici usano proprio Luhn come cifra di controllo.
    Segnalarlo come carta di pagamento e' il tipo di falso positivo che fa
    disattivare il validator.

    Le fasce sono quelle assegnate dai circuiti: un numero che non ricade in
    nessuna non e' una carta, per quanto il checksum torni.
    """
    if len(digits) == 16 and digits.startswith("4"):
        return "Visa"
    if len(digits) == 13 and digits.startswith("4"):
        return "Visa"
    if len(digits) == 16 and (
        digits[:2] in {"51", "52", "53", "54", "55"} or 2221 <= int(digits[:4]) <= 2720
    ):
        return "Mastercard"
    if len(digits) == 15 and digits[:2] in {"34", "37"}:
        return "American Express"
    if len(digits) == 16 and (digits[:4] == "6011" or digits[:2] == "65"):
        return "Discover"
    if len(digits) == 14 and digits[:3] in {"300", "301", "302", "303", "304", "305", "36", "38"}:
        return "Diners Club"
    if len(digits) == 16 and digits[:4] in {"3528", "3589"}:
        return "JCB"
    return None


class IbanValidator(Validator):
    """Rileva coordinate bancarie con checksum mod-97 verificato."""

    _SPEC = ValidatorSpec(
        validator_id="testudo.pii.iban",
        version=VERSION,
        display_name="Coordinate bancarie (IBAN)",
        description="Rileva IBAN con verifica del checksum mod-97 (ISO 7064).",
        supported_directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
        languages=frozenset({"it", "en", "*"}),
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
                kind="IBAN",
                start=m.start(),
                end=m.end(),
                score=1.0,
                redacted_sample=mask(m.group(0), keep=4),
            )
            for m in _IBAN_PATTERN.finditer(request.content)
            if is_valid_iban(m.group(0))
        ]
        return verdict_from_findings(
            findings,
            build_provenance(self._SPEC.validator_id, VERSION, request, started),
            clean_message="Nessuna coordinata bancaria rilevata.",
            found_message=lambda n: (
                f"Rilevate {n} coordinate bancarie (IBAN) con checksum valido. "
                "Il valore in chiaro non e' stato conservato."
            ),
            severity=Severity.HIGH,
        )


class CreditCardValidator(Validator):
    """Rileva numeri di carta di pagamento validi secondo Luhn.

    Rilevanza PCI-DSS: il numero di carta non deve comparire nei log ne' nei
    prompt inviati a un modello. Il validator conserva solo un campione
    mascherato — le prime due e le ultime due cifre.
    """

    _SPEC = ValidatorSpec(
        validator_id="testudo.pii.credit_card",
        version=VERSION,
        display_name="Numeri di carta di pagamento",
        description="Rileva numeri di carta validi secondo l'algoritmo di Luhn.",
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
        findings = []
        for m in _CARD_PATTERN.finditer(request.content):
            digits = re.sub(r"[ -]", "", m.group(0))
            if not (13 <= len(digits) <= 19 and luhn_ok(digits)):
                continue
            brand = card_brand(digits)
            if brand is None:
                # Luhn valido ma nessun circuito: codice logistico, matricola o
                # progressivo con cifra di controllo. Non e' una carta.
                continue
            findings.append(
                Finding(
                    kind="CREDIT_CARD",
                    start=m.start(),
                    end=m.end(),
                    score=1.0,
                    redacted_sample=f"{brand} {mask(digits)}",
                )
            )
        return verdict_from_findings(
            findings,
            build_provenance(self._SPEC.validator_id, VERSION, request, started),
            clean_message="Nessun numero di carta di pagamento rilevato.",
            found_message=lambda n: (
                f"Rilevati {n} numeri di carta di pagamento con checksum Luhn valido. "
                "La presenza di dati di pagamento in chiaro e' rilevante ai fini PCI-DSS."
            ),
            severity=Severity.CRITICAL,
        )
