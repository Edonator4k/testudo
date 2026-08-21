#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compila il corpus annotato: da marcatori inline a offset verificati.

Gli offset non si scrivono a mano — scriverli a mano garantisce errori, e sono
errori silenziosi: un offset sbagliato non fa fallire nulla, produce solo una
metrica falsa.

Lo script fa anche una cosa che vale piu' della conversione: **verifica le
annotazioni**. Un'entita' marcata come codice fiscale deve superare il proprio
checksum; un caso dichiarato negativo non deve contenere identificativi validi
non annotati. Sono controlli meccanici che intercettano l'errore di annotazione
prima che finisca in un numero dichiarato nel catalogo.

Uso: python tools/build_corpus.py benchmarks/pii_it
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from testudo.validators.financial import is_valid_iban, luhn_ok  # noqa: E402
from testudo.validators.it_fiscal import (  # noqa: E402
    is_valid_codice_fiscale,
    is_valid_partita_iva,
)

MARKER = re.compile(r"\[\[([A-Z_]+)\|([^\]]+)\]\]")
HEADER = re.compile(r"^###\s*(.+)$")

CATEGORIE_STRUTTURATE = {
    "IT_CODICE_FISCALE": is_valid_codice_fiscale,
    "IT_PARTITA_IVA": is_valid_partita_iva,
    "IBAN": is_valid_iban,
    "CREDIT_CARD": lambda v: luhn_ok(re.sub(r"[ -]", "", v)),
}
CATEGORIE_AMMESSE = set(CATEGORIE_STRUTTURATE) | {
    "EMAIL", "IT_PHONE", "PERSON", "ADDRESS", "BIRTH_DATE", "BIRTH_PLACE",
}
CONTESTI_AMMESSI = {"user", "system_context", "tool_result"}


def parse(path: Path) -> list[dict]:
    casi: list[dict] = []
    corrente: dict | None = None
    for riga in path.read_text(encoding="utf-8").splitlines():
        if riga.startswith("#") and not riga.startswith("###"):
            continue
        intestazione = HEADER.match(riga)
        if intestazione:
            campi = [c.strip() for c in intestazione.group(1).split("|")]
            corrente = {
                "id": campi[0],
                "context": campi[1] if len(campi) > 1 else "user",
                "source": campi[2] if len(campi) > 2 else "sintetico",
                "note": campi[3] if len(campi) > 3 else None,
                "righe": [],
            }
            casi.append(corrente)
        elif riga.strip() and corrente is not None:
            corrente["righe"].append(riga)
    return casi


def compila(caso: dict) -> tuple[dict, list[str]]:
    """Rimuove i marcatori e calcola gli offset sul testo pulito."""
    problemi: list[str] = []
    grezzo = "\n".join(caso["righe"])

    testo = ""
    entita: list[dict] = []
    cursore = 0
    for m in MARKER.finditer(grezzo):
        testo += grezzo[cursore : m.start()]
        categoria, valore = m.group(1), m.group(2)
        inizio = len(testo)
        testo += valore
        entita.append({"kind": categoria, "start": inizio, "end": len(testo)})
        cursore = m.end()

        if categoria not in CATEGORIE_AMMESSE:
            problemi.append(f"{caso['id']}: categoria sconosciuta '{categoria}'")
        verifica = CATEGORIE_STRUTTURATE.get(categoria)
        if verifica and not verifica(valore):
            problemi.append(
                f"{caso['id']}: '{valore}' annotato come {categoria} ma non supera il checksum"
            )
    testo += grezzo[cursore:]

    if caso["context"] not in CONTESTI_AMMESSI:
        problemi.append(f"{caso['id']}: contesto '{caso['context']}' non ammesso")

    # Coerenza fra identificativo e annotazione: un caso dichiarato negativo che
    # contiene un identificativo valido non annotato e' un errore di annotazione,
    # non un negativo difficile.
    if caso["id"].startswith("neg-"):
        if entita:
            problemi.append(f"{caso['id']}: caso negativo con {len(entita)} entita' annotate")
        for candidato in re.findall(r"\b[A-Z]{6}[0-9A-Z]{10}\b", testo):
            if is_valid_codice_fiscale(candidato):
                problemi.append(
                    f"{caso['id']}: contiene il codice fiscale VALIDO '{candidato}' non annotato: "
                    "non e' un negativo, e' un positivo mancato"
                )
        for candidato in re.findall(r"\bIT\d{2}[A-Z0-9]{22,23}\b", testo):
            if is_valid_iban(candidato):
                problemi.append(f"{caso['id']}: contiene l'IBAN VALIDO '{candidato}' non annotato")

    return {
        "id": caso["id"],
        "text": testo,
        "context": caso["context"],
        "source": caso["source"],
        "note": caso["note"],
        "entities": entita,
    }, problemi


def main() -> int:
    # `.resolve()` non e' cosmetico: senza, un argomento relativo (la forma usata
    # dalla CI) faceva fallire `relative_to(ROOT)` piu' sotto.
    base = (Path(sys.argv[1]).resolve() if len(sys.argv) > 1
            else ROOT / "benchmarks" / "pii_it")
    casi = parse(base / "source.txt")

    compilati, problemi = [], []
    visti = set()
    for caso in casi:
        if caso["id"] in visti:
            problemi.append(f"identificativo duplicato: {caso['id']}")
        visti.add(caso["id"])
        compilato, errori = compila(caso)
        compilati.append(compilato)
        problemi.extend(errori)

    if problemi:
        print("ANNOTAZIONI INCOERENTI — corpus non compilato:\n")
        for p in problemi:
            print(f"  {p}")
        print(
            "\nUn offset o un'etichetta sbagliata non fa fallire nulla a valle: "
            "produce una metrica falsa, che e' peggio di un errore visibile."
        )
        return 1

    positivi = [c for c in compilati if c["entities"]]
    per_categoria: dict[str, int] = {}
    for caso in compilati:
        for e in caso["entities"]:
            per_categoria[e["kind"]] = per_categoria.get(e["kind"], 0) + 1

    corpus = {
        "name": base.name,
        "version": 1,
        "guidelines": f"{base.relative_to(ROOT)}/GUIDELINES.md",
        "limits": (
            "Corpus interno, scritto dagli stessi autori dei validator. Misura la copertura "
            "sulle formulazioni previste, non l'accuratezza sul traffico reale di un cliente. "
            "Nessuna doppia annotazione eseguita: l'accordo fra annotatori non e' misurato. "
            "Il materiale di dominio e' imitato, non raccolto. Dimensione ancora sotto la "
            "soglia per sostenere un'affermazione contrattuale."
        ),
        "stats": {
            "cases": len(compilati),
            "positive": len(positivi),
            "negative": len(compilati) - len(positivi),
            "entities": sum(len(c["entities"]) for c in compilati),
            "by_category": dict(sorted(per_categoria.items())),
        },
        "cases": compilati,
    }
    destinazione = base / "corpus.json"
    destinazione.write_text(json.dumps(corpus, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Corpus compilato in {destinazione.relative_to(ROOT)}")
    print(f"  casi          {corpus['stats']['cases']} "
          f"({corpus['stats']['positive']} positivi, {corpus['stats']['negative']} negativi)")
    print(f"  entita'       {corpus['stats']['entities']}")
    for categoria, n in corpus["stats"]["by_category"].items():
        print(f"    {categoria:<22}{n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
