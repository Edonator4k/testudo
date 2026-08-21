#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Misura i validator PII sul corpus annotato, a livello di entita'.

Diverso dal benchmark binario: qui non basta sapere se un testo contiene dati
personali, serve sapere **quali** e **dove**. Un validator che segnala il testo
giusto per la ragione sbagliata non e' utilizzabile per la redazione, che opera
sugli offset.

Riporta due livelli:
  - per ENTITA': precision e recall per categoria, con corrispondenza per
    sovrapposizione di estensione
  - per DOCUMENTO: il testo contiene dati personali, si'/no. E' la metrica che
    conta per una regola con azione «blocca».

Uso: python tools/benchmark_pii.py [benchmarks/pii_it/corpus.json]
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from testudo.spi.contract import Direction, Outcome, ValidationRequest  # noqa: E402
from testudo.validators.contacts import EmailValidator, ItalianPhoneValidator  # noqa: E402
from testudo.validators.financial import CreditCardValidator, IbanValidator  # noqa: E402
from testudo.validators.it_fiscal import ItalianFiscalIdValidator  # noqa: E402

VALIDATORS = [
    ItalianFiscalIdValidator(), IbanValidator(), CreditCardValidator(),
    EmailValidator(), ItalianPhoneValidator(),
]

# Categorie che nessun validator attuale copre. Restano nel corpus per misurare
# il divario: un corpus che contiene solo cio' che sappiamo gia' fare produce
# numeri lusinghieri e inutili.
NON_COPERTE = {"PERSON", "ADDRESS", "BIRTH_DATE", "BIRTH_PLACE"}


def si_sovrappongono(a: dict, b: dict) -> bool:
    return a["start"] < b["end"] and b["start"] < a["end"]


def main() -> int:
    percorso = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "benchmarks" / "pii_it" / "corpus.json"
    corpus = json.loads(percorso.read_text(encoding="utf-8"))

    tp = defaultdict(int)
    fn = defaultdict(int)
    fp = defaultdict(int)
    latenze: list[float] = []
    doc_tp = doc_fp = doc_tn = doc_fn = 0
    falsi_positivi_doc: list[tuple[str, str, str]] = []
    mancati_doc: list[tuple[str, str]] = []

    for caso in corpus["cases"]:
        richiesta = ValidationRequest(
            tenant_id="bench", content=caso["text"],
            direction=Direction.INPUT if caso["context"] != "tool_result" else Direction.INPUT,
        )
        inizio = time.perf_counter()
        rilevate: list[dict] = []
        for validator in VALIDATORS:
            verdetto = validator.validate(richiesta)
            if verdetto.outcome is Outcome.FAIL:
                for f in verdetto.findings:
                    if f.start is not None:
                        rilevate.append({"kind": f.kind, "start": f.start, "end": f.end})
        latenze.append((time.perf_counter() - inizio) * 1000)

        attese = caso["entities"]
        usate: set[int] = set()
        for attesa in attese:
            trovata = next(
                (i for i, r in enumerate(rilevate)
                 if i not in usate and r["kind"] == attesa["kind"] and si_sovrappongono(r, attesa)),
                None,
            )
            if trovata is None:
                fn[attesa["kind"]] += 1
            else:
                usate.add(trovata)
                tp[attesa["kind"]] += 1
        for i, r in enumerate(rilevate):
            if i not in usate:
                fp[r["kind"]] += 1

        # Livello documento
        atteso_pii = bool(attese)
        rilevato_pii = bool(rilevate)
        if atteso_pii and rilevato_pii:
            doc_tp += 1
        elif atteso_pii and not rilevato_pii:
            doc_fn += 1
            mancati_doc.append((caso["id"], caso["text"][:70]))
        elif not atteso_pii and rilevato_pii:
            doc_fp += 1
            falsi_positivi_doc.append(
                (caso["id"], rilevate[0]["kind"], (caso.get("note") or caso["text"])[:66])
            )
        else:
            doc_tn += 1

    print(f"Corpus {corpus['name']} v{corpus['version']} — {corpus['stats']['cases']} casi "
          f"({corpus['stats']['positive']} positivi, {corpus['stats']['negative']} negativi)\n")

    print("PER ENTITA'")
    print(f"  {'categoria':<22}{'attese':>7}{'trovate':>9}{'prec.':>8}{'rich.':>8}   stato")
    categorie = sorted(set(list(tp) + list(fn) + list(fp)) | set(corpus["stats"]["by_category"]))
    coperte_p, coperte_r = [], []
    for categoria in categorie:
        attese = tp[categoria] + fn[categoria]
        precision = tp[categoria] / (tp[categoria] + fp[categoria]) if (tp[categoria] + fp[categoria]) else 0.0
        recall = tp[categoria] / attese if attese else 0.0
        if categoria in NON_COPERTE:
            stato = "NON COPERTA — richiede un modello"
        else:
            stato = ""
            coperte_p.append(precision)
            coperte_r.append(recall)
        print(f"  {categoria:<22}{attese:>7}{tp[categoria]:>9}{precision:>8.2f}{recall:>8.2f}   {stato}")

    print(f"\n  Sulle sole categorie coperte: precision media {statistics.mean(coperte_p):.2f}, "
          f"richiamo medio {statistics.mean(coperte_r):.2f}")

    print("\nPER DOCUMENTO  (il testo contiene dati personali, si'/no)")
    precision_doc = doc_tp / (doc_tp + doc_fp) if (doc_tp + doc_fp) else 0.0
    recall_doc = doc_tp / (doc_tp + doc_fn) if (doc_tp + doc_fn) else 0.0
    print(f"  precision {precision_doc:.3f}   ({doc_tp} corretti, {doc_fp} falsi positivi)")
    print(f"  recall    {recall_doc:.3f}   ({doc_fn} documenti con dati personali non rilevati)")

    ordinate = sorted(latenze)
    p95 = ordinate[min(int(round(0.95 * (len(ordinate) - 1))), len(ordinate) - 1)]
    print(f"\nLATENZA  media {statistics.mean(latenze):.3f} ms · p95 {p95:.3f} ms "
          f"({len(VALIDATORS)} validator per documento)")

    if falsi_positivi_doc:
        print(f"\nFALSI POSITIVI SU NEGATIVI DIFFICILI ({len(falsi_positivi_doc)})")
        print("  Sono i casi che fanno disattivare il validator al cliente.")
        for cid, kind, nota in falsi_positivi_doc:
            print(f"    [{cid}] {kind}: {nota}")

    if mancati_doc:
        print(f"\nDOCUMENTI CON DATI PERSONALI NON RILEVATI ({len(mancati_doc)})")
        for cid, testo in mancati_doc:
            print(f"    [{cid}] {testo}")

    print(f"\nLimite del corpus: {corpus['limits']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
