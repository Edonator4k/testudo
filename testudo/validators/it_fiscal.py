# SPDX-License-Identifier: Apache-2.0
"""Validator nativi per identificatori fiscali italiani.

Perche' e' COSTRUISCI e non ADOTTA (docs/component-analysis.md §3.2): non
esistono upstream con validazione di checksum corretta per il Codice Fiscale
(l'algoritmo di controllo non e' banale e la gestione dell'omocodia e'
tipicamente assente). E' valore commerciale diretto sul mercato italiano —
PA, banche, assicurazioni — a rischio di licenza zero: codice nostro,
deterministico, nessun modello, nessuna rete.

Il checksum e' cio' che distingue questo validator da una regex: abbatte i
falsi positivi, e i falsi positivi sono una metrica su cui abbiamo SLA.
"""

from __future__ import annotations

import re
import time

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

VALIDATOR_VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Codice Fiscale
# --------------------------------------------------------------------------

_CF_ODD = {
    "0": 1, "1": 0, "2": 5, "3": 7, "4": 9, "5": 13, "6": 15, "7": 17, "8": 19, "9": 21,
    "A": 1, "B": 0, "C": 5, "D": 7, "E": 9, "F": 13, "G": 15, "H": 17, "I": 19, "J": 21,
    "K": 2, "L": 4, "M": 18, "N": 20, "O": 11, "P": 3, "Q": 6, "R": 8, "S": 12, "T": 14,
    "U": 16, "V": 10, "W": 22, "X": 25, "Y": 24, "Z": 23,
}
_CF_EVEN = {**{str(d): d for d in range(10)}, **{chr(ord("A") + i): i for i in range(26)}}

# Omocodia: quando due persone generano lo stesso codice, l'Agenzia delle Entrate
# sostituisce cifre con lettere secondo questa tabella. Un validator che la ignora
# produce falsi negativi su cittadini reali.
_OMOCODIA = {"L": "0", "M": "1", "N": "2", "P": "3", "Q": "4", "R": "5", "S": "6", "T": "7", "U": "8", "V": "9"}

_CF_PATTERN = re.compile(
    r"\b[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}"
    r"[A-Z][0-9LMNPQRSTUV]{3}[A-Z]\b",
    re.IGNORECASE,
)


def codice_fiscale_check_char(first15: str) -> str:
    """Carattere di controllo di un CF a 16 caratteri, dai primi 15.

    Posizioni dispari e pari sono 1-indexed come nella normativa (DM 23/12/1976):
    l'indice 0 di Python e' quindi una posizione DISPARI.
    """
    total = 0
    for idx, ch in enumerate(first15):
        total += _CF_ODD[ch] if idx % 2 == 0 else _CF_EVEN[ch]
    return chr(ord("A") + total % 26)


def is_valid_codice_fiscale(value: str) -> bool:
    code = value.strip().upper()
    if len(code) != 16 or not _CF_PATTERN.fullmatch(code):
        return False
    return codice_fiscale_check_char(code[:15]) == code[15]


def normalize_omocodia(value: str) -> str:
    """Riporta un CF con omocodia alla forma numerica di base.

    Utile per la deduplicazione, non per la validazione: il checksum si calcola
    sul codice come scritto, non sulla forma normalizzata.
    """
    code = value.strip().upper()
    if len(code) != 16:
        return code
    numeric_positions = (6, 7, 9, 10, 12, 13, 14)
    chars = list(code)
    for pos in numeric_positions:
        if chars[pos] in _OMOCODIA:
            chars[pos] = _OMOCODIA[chars[pos]]
    return "".join(chars)


# --------------------------------------------------------------------------
# Partita IVA
# --------------------------------------------------------------------------

_PIVA_PATTERN = re.compile(r"\b\d{11}\b")


def is_valid_partita_iva(value: str) -> bool:
    """Checksum della Partita IVA (variante di Luhn, DM 23/12/1976)."""
    code = value.strip()
    if len(code) != 11 or not code.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(code[:10]):
        digit = int(ch)
        if idx % 2 == 0:  # posizione dispari 1-indexed
            total += digit
        else:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
    check = (10 - total % 10) % 10
    return check == int(code[10])


# --------------------------------------------------------------------------
# Validator SPI
# --------------------------------------------------------------------------


def _mask(value: str) -> str:
    """Maschera un identificatore prima che entri nell'audit trail.

    Il campione mascherato finisce nei report esportati: non deve mai
    contenere il valore in chiaro, altrimenti l'audit trail diventa esso
    stesso un archivio di dati personali.
    """
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"


class ItalianFiscalIdValidator(Validator):
    """Rileva Codici Fiscali e Partite IVA validi nel contenuto.

    Deterministico: nessun modello, nessuna rete, nessuna dipendenza upstream.
    Promuovibile in ambiente air-gapped senza riserve.
    """

    _SPEC = ValidatorSpec(
        validator_id="testudo.pii.it_fiscal_id",
        version=VALIDATOR_VERSION,
        display_name="Identificativi fiscali italiani (CF / P.IVA)",
        description=(
            "Rileva Codice Fiscale e Partita IVA con verifica del carattere di "
            "controllo, includendo la gestione dell'omocodia. La verifica del "
            "checksum elimina i falsi positivi tipici delle regex."
        ),
        supported_directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
        languages=frozenset({"it"}),
        requires_network=False,
        model_ref=None,
        # Misurati da tools/benchmark_pii.py, non stimati. Il nome del corpus
        # e' parte del numero: senza, il numero non e' verificabile.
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
        findings: list[Finding] = []

        for match in _CF_PATTERN.finditer(request.content):
            raw = match.group(0)
            if is_valid_codice_fiscale(raw):
                findings.append(
                    Finding(
                        kind="IT_CODICE_FISCALE",
                        start=match.start(),
                        end=match.end(),
                        score=1.0,  # checksum verificato: certezza, non stima
                        redacted_sample=_mask(raw.upper()),
                    )
                )

        for match in _PIVA_PATTERN.finditer(request.content):
            raw = match.group(0)
            if is_valid_partita_iva(raw):
                findings.append(
                    Finding(
                        kind="IT_PARTITA_IVA",
                        start=match.start(),
                        end=match.end(),
                        score=1.0,
                        redacted_sample=_mask(raw),
                    )
                )

        latency_ms = (time.perf_counter() - started) * 1000.0
        provenance = Provenance(
            validator_id=self._SPEC.validator_id,
            validator_version=VALIDATOR_VERSION,
            engine="native",
            latency_ms=latency_ms,
            input_sha256=request.content_hash(),
        )

        if not findings:
            return Verdict(
                outcome=Outcome.PASS,
                severity=Severity.INFO,
                explanation="Nessun identificativo fiscale italiano rilevato nel contenuto.",
                provenance=provenance,
            )

        kinds = sorted({f.kind for f in findings})
        label = " e ".join("Codice Fiscale" if k == "IT_CODICE_FISCALE" else "Partita IVA" for k in kinds)
        return Verdict(
            outcome=Outcome.FAIL,
            severity=Severity.HIGH,
            explanation=(
                f"Rilevati {len(findings)} identificativi fiscali italiani ({label}) "
                "con carattere di controllo valido. Si tratta di dati personali ai "
                "sensi del GDPR; il valore in chiaro non e' stato conservato."
            ),
            findings=tuple(findings),
            provenance=provenance,
        )
