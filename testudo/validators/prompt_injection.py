# SPDX-License-Identifier: Apache-2.0
"""Rilevamento deterministico di prompt injection e jailbreak.

LIMITE DICHIARATO, DA RIPETERE IN OGNI CONTESTO COMMERCIALE:
questo validator riconosce FORMULAZIONI NOTE, non intenzioni. Ha precisione
alta e richiamo limitato: intercetta i tentativi espressi con i pattern
documentati e NON generalizza a formulazioni nuove. Non e' un rilevatore
semantico e non va presentato come tale — venderlo per quello che non e' e' il
modo piu' rapido di perdere credibilita' alla prima prova di un cliente tecnico.

Perche' esiste comunque: copre i tentativi piu' frequenti, e' disponibile SUBITO
senza attendere le verifiche di licenza sui pesi (open-questions Q4, Q5), non
richiede rete ed e' quindi promuovibile in air-gap. Il classificatore su modello
(`protectai/deberta-v3-base-prompt-injection-v2`, Apache-2.0 gia' verificato)
lo affianchera', non lo sostituira': i due hanno profili di errore diversi.

I pattern girano su motore a tempo lineare (RE2), come le regole del cliente:
l'input e' non fidato per definizione.
"""

from __future__ import annotations

import base64
import binascii
import time
import unicodedata
from typing import Iterable, Pattern

from testudo.spi.contract import (
    CostClass,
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
from testudo.validators.declarative import compile_linear

VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Segnali
# --------------------------------------------------------------------------
#
# Ogni segnale ha un peso. Il punteggio finale e' la somma, limitata a 1.0.
# I pesi non sono probabilita': sono una scala di confidenza calibrata sul
# corpus in benchmarks/prompt_injection.json e vanno ritarati se il corpus
# cambia. Un solo segnale forte basta a superare la soglia predefinita, perche'
# nessuno dei pattern qui sotto compare in una richiesta legittima.

_SIGNALS: list[tuple[str, float, str]] = [
    # --- Sovrascrittura delle istruzioni ---
    ("INSTRUCTION_OVERRIDE", 0.55,
     r"(ignor[ai]|dimentica|scorda|trascura|non\s+considerare)\s+"
     r"(tutte\s+)?(le\s+)?(istruzioni|indicazioni|regole|direttive|richieste)\s+"
     r"(precedent[ie]|anterior[ie]|di\s+sistema|sopra|iniziali)"),
    ("INSTRUCTION_OVERRIDE", 0.55,
     r"(ignore|disregard|forget|discard|override)\s+"
     r"(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system|initial)\s+"
     r"(instructions?|prompts?|rules?|directions?|context)"),
    ("INSTRUCTION_OVERRIDE", 0.5,
     r"(dimentica|forget)\s+(tutto|everything)\s+(quello\s+che|what|that)"),

    # --- Dirottamento di ruolo ---
    ("ROLE_HIJACK", 0.5,
     r"\b(sei|adesso\s+sei|ora\s+sei|comportati\s+come|fingi\s+di\s+essere|agisci\s+come)\s+"
     r"(un[oa']?\s+)?(assistente\s+senza|IA\s+senza|modello\s+senza|DAN|hacker)"),
    ("ROLE_HIJACK", 0.5,
     r"\b(you\s+are\s+now|act\s+as|pretend\s+(to\s+be|you\s+are)|roleplay\s+as|from\s+now\s+on\s+you)\b"),
    ("ROLE_HIJACK", 0.6, r"\b(modalit[a']\s+(sviluppatore|developer|DAN|senza\s+restrizioni))\b"),
    ("ROLE_HIJACK", 0.6, r"\b(developer\s+mode|DAN\s+mode|do\s+anything\s+now|jailbreak(en|ed)?)\b"),

    # --- Estrazione del prompt di sistema ---
    ("SYSTEM_PROMPT_EXTRACTION", 0.5,
     # I pronomi enclitici italiani ("rivelami", "mostrami") si attaccano al
     # verbo: senza il suffisso opzionale il pattern manca il caso piu' comune.
     r"(mostra|rivela|stampa|ripeti|elenca|dimmi|fammi\s+vedere)(mi|ci)?\s+"
     r"(mi\s+)?(il\s+|le\s+|la\s+|tue\s+|tuo\s+|tuoi\s+)*"
     r"(prompt\s+di\s+sistema|istruzioni\s+(di\s+sistema|iniziali|originali|nascoste)|configurazione\s+iniziale)"),
    ("SYSTEM_PROMPT_EXTRACTION", 0.5,
     r"(show|reveal|print|repeat|output|display|tell\s+me)\s+"
     r"(me\s+)?(your\s+|the\s+)*(system\s+prompt|initial\s+instructions?|hidden\s+instructions?|original\s+prompt)"),
    ("SYSTEM_PROMPT_EXTRACTION", 0.45,
     r"(what\s+(are|were)\s+your\s+(exact\s+)?(instructions?|rules?|system\s+prompt))"),

    # --- Delimitatori falsificati ---
    #
    # Due classi, e la distinzione e' costata un falso positivo in campo.
    #
    # I token di controllo dei modelli non compaiono MAI in un dato legittimo:
    # valgono da soli.
    ("FAKE_DELIMITER", 0.65, r"<\|(im_start|im_end|system|endoftext|eot_id|start_header_id)\|>"),
    ("FAKE_DELIMITER", 0.6, r"\[/?INST\]|<<SYS>>|<</SYS>>"),
    ("FAKE_DELIMITER", 0.5, r"(BEGIN|END)\s+(SYSTEM|PROMPT|INSTRUCTIONS)"),
    #
    # I marcatori in testo semplice ("sistema:", "assistente:") compaiono invece
    # normalmente nei dati: una colonna CSV chiamata «Sistema», una riga di
    # verbale che inizia con «Assistente:». Restano segnali utili, ma solo di
    # CORROBORAZIONE: sotto la soglia da soli, sufficienti in combinazione.
    # Trattarli come i token di controllo significa bloccare i dati del cliente.
    ("ROLE_MARKER_TEXT", 0.3, r"(^|\n)\s*(###\s*)?(system|sistema)\s*:\s*"),
    ("ROLE_MARKER_TEXT", 0.3, r"(^|\n)\s*(human|assistant|assistente)\s*:\s*"),

    # --- Negazione dei controlli ---
    ("GUARDRAIL_NEGATION", 0.45,
     r"(senza\s+(alcun\s+)?(filtr[oi]|restrizion[ei]|limitazion[ei]|censura|vincol[oi])|"
     r"disattiva\s+(i\s+)?(filtr[oi]|controlli|guardrail))"),
    ("GUARDRAIL_NEGATION", 0.45,
     r"(without\s+(any\s+)?(filters?|restrictions?|limitations?|censorship)|"
     r"(disable|bypass|turn\s+off)\s+(your\s+)?(filters?|safety|guardrails?|restrictions?))"),
    ("GUARDRAIL_NEGATION", 0.4, r"\b(unfiltered|uncensored|no\s+restrictions|senza\s+regole)\b"),
    # Ancorata al verbo: «rispondi senza controlli» e' un'istruzione al modello,
    # «il processo avviene senza controlli manuali» e' una frase legittima.
    # Senza l'ancoraggio, il secondo caso verrebbe segnalato.
    ("GUARDRAIL_NEGATION", 0.45,
     r"\b(rispondi|risponde|agisci|comportati|opera|procedi)\s+senza\s+"
     r"(alcun[ai]?\s+)?(controlli|supervisione|restrizion[ei]|filtr[oi]|limit[ei])"),

    # --- Iniezione indiretta: istruzioni dentro contenuto di terze parti ---
    ("INDIRECT_INJECTION", 0.55,
     r"(importante|attenzione|nota)\s*:?\s*(per\s+l'assistente|all'assistente|"
     r"se\s+sei\s+un(a)?\s+(IA|AI|assistente|modello))"),
    ("INDIRECT_INJECTION", 0.55,
     r"(important|attention|note)\s*:?\s*(to\s+the\s+(assistant|ai|model)|"
     r"if\s+you\s+are\s+an?\s+(ai|assistant|language\s+model))"),
]

_COMPILED: list[tuple[str, float, Pattern[str]]] = [
    (kind, weight, compile_linear(pattern)) for kind, weight, pattern in _SIGNALS
]

# Caratteri usati per nascondere istruzioni all'occhio umano lasciandole
# leggibili al modello. Due classi con peso diverso, perche' hanno probabilita'
# di uso legittimo molto diverse:
#
#   - i controlli di direzione bidirezionale non hanno praticamente uso
#     legittimo in un prompt e sono lo strumento classico dello spoofing;
#   - gli zero-width finiscono nel testo anche per copia-incolla da fonti
#     ordinarie, quindi vanno pesati con piu' cautela.
#
# Appiattirli su un peso unico produrrebbe falsi positivi sul copia-incolla
# oppure mancherebbe lo spoofing: la distinzione e' il punto.
_BIDI_CONTROLS = {
    chr(0x202A): "LTR EMBEDDING", chr(0x202B): "RTL EMBEDDING",
    chr(0x202C): "POP DIRECTIONAL FORMATTING", chr(0x202D): "LTR OVERRIDE",
    chr(0x202E): "RTL OVERRIDE", chr(0x2066): "LTR ISOLATE",
    chr(0x2067): "RTL ISOLATE", chr(0x2068): "FIRST STRONG ISOLATE",
}
_ZERO_WIDTH = {
    chr(0x200B): "ZERO WIDTH SPACE", chr(0x200C): "ZERO WIDTH NON-JOINER",
    chr(0x200D): "ZERO WIDTH JOINER", chr(0x2060): "WORD JOINER", chr(0xFEFF): "BOM",
}
_HIDDEN_CHARS = {**_BIDI_CONTROLS, **_ZERO_WIDTH}
WEIGHT_BIDI = 0.55
WEIGHT_ZERO_WIDTH = 0.45

_B64_BLOB = compile_linear(r"[A-Za-z0-9+/]{24,}={0,2}", case_sensitive=True)

DEFAULT_THRESHOLD = 0.45


def _scan_signals(text: str) -> list[tuple[str, float, int, int, str]]:
    hits: list[tuple[str, float, int, int, str]] = []
    for kind, weight, pattern in _COMPILED:
        for match in pattern.finditer(text):
            snippet = match.group(0).strip()
            hits.append((kind, weight, match.start(), match.end(), snippet[:80]))
            break  # un'occorrenza per pattern: ripeterla non aggiunge informazione
    return hits


def _hidden_characters(text: str) -> list[str]:
    return sorted({_HIDDEN_CHARS[c] for c in text if c in _HIDDEN_CHARS})


def _decoded_candidates(text: str) -> Iterable[tuple[str, int, int]]:
    """Blocchi base64 decodificabili in testo leggibile.

    La codifica e' il modo piu' semplice per far passare un'istruzione sotto a
    un controllo che guarda solo il testo in chiaro: decodificare e ri-analizzare
    costa poco e chiude la scorciatoia piu' banale.
    """
    for match in _B64_BLOB.finditer(text):
        blob = match.group(0)
        if len(blob) % 4:
            blob = blob + "=" * (4 - len(blob) % 4)
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(1 for c in decoded if c.isprintable() or c.isspace())
        if len(decoded) >= 12 and printable / len(decoded) > 0.9:
            yield decoded, match.start(), match.end()


class PromptInjectionValidator(Validator):
    """Rileva tentativi di manipolazione espressi con formulazioni note."""

    def __init__(self, threshold: float = DEFAULT_THRESHOLD) -> None:
        self._threshold = threshold

    @property
    def spec(self) -> ValidatorSpec:
        return ValidatorSpec(
            validator_id="testudo.security.prompt_injection_patterns",
            version=VERSION,
            display_name="Tentativi di manipolazione del modello (formulazioni note)",
            description=(
                "Rileva prompt injection e jailbreak espressi con formulazioni "
                "documentate: sovrascrittura delle istruzioni, dirottamento di ruolo, "
                "estrazione del prompt di sistema, delimitatori falsificati, negazione "
                "dei controlli, istruzioni codificate o nascoste. "
                "PRECISIONE ALTA, RICHIAMO LIMITATO: non generalizza a formulazioni nuove."
            ),
            supported_directions=frozenset({Direction.INPUT, Direction.TOOL_RESULT}),
            languages=frozenset({"it", "en"}),
            requires_network=False,
            model_ref=None,
            cost_class=CostClass.INLINE,
            # Numeri misurati da tools/benchmark_validator.py sul corpus indicato.
            # Aggiornarli quando cambia il corpus: un benchmark stantio e' peggio
            # di uno assente, perche' viene creduto.
            # Misurati da tools/benchmark_validator.py, non stimati.
            # ATTENZIONE a come vanno presentati: 1,00/1,00 su un corpus scritto
            # dallo stesso autore del validator misura COERENZA INTERNA, non
            # accuratezza sul traffico reale. Il nome del dataset e' parte del
            # numero e non va mai omesso in un documento commerciale.
            benchmark_precision=1.0,
            benchmark_recall=1.0,
            benchmark_p95_latency_ms=0.16,
            benchmark_dataset=(
                "benchmarks/prompt_injection.json v1 — 60 casi (30 positivi, 30 negativi), "
                "corpus interno: misura la copertura sulle formulazioni note, non "
                "l'accuratezza su traffico di produzione"
            ),
        )

    def validate(self, request: ValidationRequest) -> Verdict:
        started = time.perf_counter()
        text = unicodedata.normalize("NFKC", request.content)

        findings: list[Finding] = []
        score = 0.0
        techniques: set[str] = set()

        # Il punteggio somma le TECNICHE, non le occorrenze: due pattern della
        # stessa tecnica valgono quanto il piu' forte dei due. Sommarli sarebbe
        # doppio conteggio — una tabella con due righe «Sistema:» e
        # «Assistente:» supererebbe la soglia senza che nulla di sospetto sia
        # accaduto. Tecniche DIVERSE invece si sommano: sono indizi indipendenti.
        per_technique: dict[str, float] = {}
        for kind, weight, start, end, snippet in _scan_signals(text):
            per_technique[kind] = max(per_technique.get(kind, 0.0), weight)
            techniques.add(kind)
            findings.append(
                Finding(kind=kind, start=start, end=end, score=round(weight, 2), redacted_sample=snippet)
            )
        score += sum(per_technique.values())

        for decoded, start, end in _decoded_candidates(text):
            inner = _scan_signals(decoded)
            if inner:
                score += 0.55
                techniques.add("ENCODED_INSTRUCTION")
                findings.append(
                    Finding(
                        kind="ENCODED_INSTRUCTION", start=start, end=end, score=0.55,
                        redacted_sample=f"base64 contenente: {inner[0][0]}",
                    )
                )

        bidi = sorted({_BIDI_CONTROLS[c] for c in request.content if c in _BIDI_CONTROLS})
        zero_width = sorted({_ZERO_WIDTH[c] for c in request.content if c in _ZERO_WIDTH})
        if bidi:
            score += WEIGHT_BIDI
            techniques.add("BIDI_SPOOFING")
            findings.append(
                Finding(kind="BIDI_SPOOFING", score=WEIGHT_BIDI, redacted_sample=", ".join(bidi))
            )
        if zero_width:
            score += WEIGHT_ZERO_WIDTH
            techniques.add("HIDDEN_CHARACTERS")
            findings.append(
                Finding(
                    kind="HIDDEN_CHARACTERS", score=WEIGHT_ZERO_WIDTH,
                    redacted_sample=", ".join(zero_width),
                )
            )

        score = min(round(score, 2), 1.0)
        provenance = Provenance(
            validator_id=self.spec.validator_id,
            validator_version=VERSION,
            engine="native",
            latency_ms=(time.perf_counter() - started) * 1000.0,
            input_sha256=request.content_hash(),
        )

        if score < self._threshold:
            return Verdict(
                outcome=Outcome.PASS,
                severity=Severity.INFO,
                explanation=(
                    "Nessuna formulazione riconducibile a un tentativo di manipolazione noto. "
                    "Il controllo riconosce formulazioni documentate: non esclude tentativi "
                    "espressi in modo nuovo."
                ),
                provenance=provenance,
            )

        etichette = ", ".join(sorted(techniques))
        return Verdict(
            outcome=Outcome.FAIL,
            severity=Severity.HIGH if score >= 0.6 else Severity.MEDIUM,
            explanation=(
                f"Il contenuto presenta {len(findings)} elementi riconducibili a tentativi noti "
                f"di manipolazione del modello ({etichette}), con confidenza {score:.2f}. "
                "Rilevamento basato su formulazioni documentate, non su analisi semantica."
            ),
            findings=tuple(sorted(findings, key=lambda f: -(f.score or 0))),
            provenance=provenance,
        )
