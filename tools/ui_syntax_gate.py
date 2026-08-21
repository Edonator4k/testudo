#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate di sintassi per il JavaScript inline delle pagine UI.

Perche' esiste: un errore di sintassi in uno script inline non degrada la
pagina, la UCCIDE — il parser scarta l'intero blocco, nessun gestore di eventi
viene registrato e la pagina resta muta senza alcun messaggio visibile. Il
browser lo segnala solo in console, quindi il difetto arriva in demo.

Caso reale che ha motivato questo gate: in `prompt.html` la stringa
    '<p>Il modello non e' stato chiamato</p>'
chiudeva l'apice singolo sull'apostrofo italiano. La pagina «prova prompt»
risultava completamente inerte mentre «prova risposte», priva di apostrofi in
stringhe con apice singolo, funzionava. Un difetto invisibile ai test Python,
che verificano solo che la pagina venga servita con HTTP 200.

Uso: python tools/ui_syntax_gate.py
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI_DIR = ROOT / "testudo" / "web" / "static"

_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)


def check_with_node(source: str, label: str) -> str | None:
    """Verifica la sintassi con `node --check`. Restituisce l'errore, o None."""
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
        fh.write(source)
        path = fh.name
    try:
        result = subprocess.run(
            ["node", "--check", path], capture_output=True, text=True, timeout=20
        )
        if result.returncode != 0:
            lines = [ln for ln in result.stderr.splitlines() if ln.strip()]
            detail = " | ".join(lines[:4])
            return f"{label}: {detail}"
        return None
    finally:
        Path(path).unlink(missing_ok=True)


def main() -> int:
    if shutil.which("node") is None:
        # Non fallire la build dove Node non c'e', ma dirlo: un gate che si
        # disattiva in silenzio e' peggio di un gate assente.
        print("ATTENZIONE: node non disponibile, verifica della sintassi JS saltata.")
        return 0

    problems: list[str] = []
    checked = 0

    for path in sorted(UI_DIR.glob("*.js")):
        checked += 1
        if err := check_with_node(path.read_text(encoding="utf-8"), path.name):
            problems.append(err)

    for path in sorted(UI_DIR.glob("*.html")):
        html = path.read_text(encoding="utf-8")
        for idx, block in enumerate(_SCRIPT.findall(html)):
            if not block.strip():
                continue
            checked += 1
            # Gli script inline usano funzioni definite in testudo.js: si
            # verifica la sintassi, non la risoluzione dei simboli.
            if err := check_with_node(block, f"{path.name} (script inline #{idx + 1})"):
                problems.append(err)

    if problems:
        print("SINTASSI JAVASCRIPT NON VALIDA — build fallita:\n")
        for problem in problems:
            print(f"  {problem}")
        print(
            "\nUno script inline con errore di sintassi rende la pagina completamente "
            "inerte: nessun gestore di eventi viene registrato e non compare alcun "
            "messaggio all'utente.\nAttenzione agli apostrofi italiani dentro stringhe "
            "delimitate da apice singolo."
        )
        return 1

    print(f"Sintassi JavaScript valida: {checked} blocchi verificati.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
