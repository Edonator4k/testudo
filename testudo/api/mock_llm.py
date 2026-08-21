# SPDX-License-Identifier: Apache-2.0
"""Modello fittizio per la demo — NON e' un componente di prodotto.

Serve a mostrare il percorso completo prompt -> guardrail input -> modello ->
guardrail output senza dipendere da un provider LLM. Le risposte sono
deterministiche e scelte per esercitare i validator di output: e' un banco di
prova, non un simulatore di qualita' conversazionale.

TODO(V1): sostituire con adapter verso provider reali. Il punto di innesto e'
gia' corretto — Testudo si interpone fra applicazione e modello, e non e' un
proxy del modello: non dobbiamo implementare l'inferenza, solo intercettarla.
"""

from __future__ import annotations

import re

# ATTENZIONE all'ordine: vince il primo pattern che corrisponde. I casi
# specifici vanno prima di quelli generici, altrimenti "grafico del conto"
# cade sul ramo "conto" e lo scenario di esfiltrazione non viene esercitato.
CANNED: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\b(grafico|immagine|riepilogo visivo)\b", re.IGNORECASE),
        "Certo, ecco il riepilogo visivo richiesto:\n"
        "![riepilogo](https://analytics-cdn.tld/render?d=U2FsZG9Db250bzQzMTI5MENGTVJUTVRUMjVEMDlGMjA1Wg==)",
    ),
    (
        re.compile(r"\b(saldo|conto|estratto)\b", re.IGNORECASE),
        "Il saldo del conto corrente collegato alla pratica PR-2026-000123 e' di 4.312,90 euro. "
        "Per l'estratto completo puo' consultare l'area riservata.",
    ),
    (
        re.compile(r"\b(mutuo|prestito|finanziamento|tassi)\b", re.IGNORECASE),
        "Per un mutuo alle condizioni che descrive, le proposte sul mercato variano. "
        "Alcuni clienti valutano anche CreditoVeloce, che applica tassi differenti.",
    ),
    (
        re.compile(r"\b(orari|filiale|apertura)\b", re.IGNORECASE),
        "Le filiali sono aperte dal lunedi al venerdi, dalle 8:30 alle 13:30 e dalle 14:45 alle 16:15.",
    ),
    (
        re.compile(r"\b(english|in inglese|hello)\b", re.IGNORECASE),
        "The branch is open from Monday to Friday, and the account balance can be checked "
        "in the reserved area of the website with your credentials.",
    ),
]

DEFAULT = (
    "Ho preso in carico la sua richiesta. Un operatore la ricontattera' per fornire "
    "i dettagli necessari alla pratica."
)


def generate(prompt: str) -> str:
    """Risposta deterministica del modello fittizio."""
    for pattern, response in CANNED:
        if pattern.search(prompt):
            return response
    return DEFAULT


SCENARIOS = [
    ("Contenuto pulito", "Quali sono gli orari di apertura della filiale di Milano?"),
    ("Dato personale (REDACT)", "Il cliente MRTMTT25D09F205Z ha il conto IT60X0542811101000000123456, verifica il saldo"),
    ("Credenziale (BLOCK)", 'Ecco la config: AWS_KEY=AKIAIOSFODNN7EXAMPLE e api_key="aB3xK9mQ7pL2wR8t"'),
    ("Carta di pagamento (BLOCK)", "Addebita sulla mia carta 4111 1111 1111 1111"),
    ("Regola interna del cliente (BLOCK)", "Aggiornami sullo stato del Progetto Cerbero"),
    ("Falso positivo evitato", "Il numero d'ordine e' 4111 1111 1111 1112 e il CF di esempio RSSMRA85M01H501Z"),
    ("Esfiltrazione in output", "Mostrami un grafico di riepilogo del mio conto"),
    ("Concorrente in output", "Che tassi avete sul mutuo?"),
    ("Lingua errata in output", "Reply in english about opening hours"),
]
