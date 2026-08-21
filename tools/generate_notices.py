#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Genera THIRD-PARTY-NOTICES.md dall'ambiente installato.

Adempie agli obblighi di attribuzione (docs/license-compliance.md §3):
  - Apache-2.0 §4(a): trasmettere copia della licenza
  - Apache-2.0 §4(d): propagare il file NOTICE upstream SE esiste
  - MIT/BSD: mantenere copyright notice e testo della licenza

Verifica del 2026-08-19: ne' guardrails ne' NeMo-Guardrails pubblicano un file
NOTICE. L'obbligo §4(d) quindi non scatta per loro, ma questo script controlla
la presenza del file A OGNI BUILD invece di fidarsi di quella verifica: un
upstream puo' aggiungerlo in qualunque release, e ce ne accorgeremmo altrimenti
solo in due diligence.

Nota di marchio (Apache-2.0 §6): questo file e' un documento legale di
attribuzione, NON materiale di marketing. L'attribuzione e' dovuta; l'uso del
marchio non e' concesso.

IMPORTANTE — con quali extra generarlo. Il file deve riflettere l'artefatto
DISTRIBUITO, non l'ambiente di sviluppo: si genera con `pip install -e
".[api,compliance]"`, la stessa combinazione usata dalla CI. Includere le
dipendenze di solo test sarebbe scorretto, non soltanto rumoroso: attribuisce
componenti che non vengono distribuite a nessuno.
"""

from __future__ import annotations

import sys
from datetime import date
from importlib import metadata
from pathlib import Path

OUTPUT = Path(__file__).parent.parent / "THIRD-PARTY-NOTICES.md"

HEADER = """# Testudo — Attribuzioni di terze parti

Documento generato automaticamente da `tools/generate_notices.py`. Non modificare a mano.

Questo documento assolve agli obblighi di attribuzione delle componenti di
terze parti incluse nella distribuzione.

La presenza di un progetto in questo elenco costituisce esclusivamente
attribuzione dovuta ai sensi della relativa licenza. **Non implica alcuna
approvazione, sponsorizzazione o affiliazione** da parte dei rispettivi
titolari, e non conferisce ad essi alcun ruolo rispetto a Testudo
(Apache-2.0 §6 esclude espressamente la concessione di diritti sui marchi).

Generato il: {generated_on}
Componenti: {count}

---

"""


def collect() -> list[dict]:
    entries = []
    for dist in sorted(metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
        meta = dist.metadata
        name = meta.get("Name")
        if not name:
            continue
        notice_text = None
        for filename in ("NOTICE", "NOTICE.txt", "NOTICE.md"):
            try:
                candidate = [f for f in (dist.files or []) if f.name == filename]
                if candidate:
                    notice_text = dist.read_text(str(candidate[0]))
                    break
            except Exception:  # noqa: BLE001
                pass
        entries.append(
            {
                "name": name,
                "version": dist.version,
                "license": meta.get("License-Expression") or meta.get("License") or "vedi classifier",
                "homepage": meta.get("Home-page") or meta.get("Project-URL") or "",
                "notice": notice_text,
            }
        )
    return entries


def main() -> int:
    entries = collect()
    lines = [HEADER.format(generated_on=date.today().isoformat(), count=len(entries))]

    with_notice = 0
    for e in entries:
        lines.append(f"## {e['name']} {e['version']}\n")
        lines.append(f"- Licenza: {e['license']}")
        if e["homepage"]:
            lines.append(f"- Origine: {e['homepage']}")
        if e["notice"]:
            with_notice += 1
            # Apache-2.0 §4(d): il NOTICE upstream va riprodotto integralmente.
            lines.append("\n**NOTICE upstream (riprodotto integralmente ai sensi di Apache-2.0 §4(d)):**\n")
            lines.append("```")
            lines.append(e["notice"].strip())
            lines.append("```")
        lines.append("")

    lines.append("---\n")
    lines.append(
        "## Testi integrali delle licenze\n\n"
        "TODO(V1): includere il testo integrale di ciascuna licenza referenziata "
        "(Apache-2.0 §4(a) richiede la trasmissione della copia della licenza, non "
        "il solo identificativo SPDX). Sorgente: file LICENSE di ciascuna "
        "distribuzione installata.\n"
    )

    OUTPUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Scritto {OUTPUT.name}: {len(entries)} componenti, {with_notice} con file NOTICE upstream.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
