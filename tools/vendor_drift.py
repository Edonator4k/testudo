#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Registro delle modifiche ai file upstream vendorizzati — obbligo Apache-2.0 §4(b).

    "You must cause any modified files to carry prominent notices stating that
     You changed the files."

E' l'obbligo Apache-2.0 che si viola piu' facilmente, perche' si viola con un
`sed` fatto in fretta durante un incidente in produzione — quando nessuno pensa
alla compliance. Per questo la verifica e' automatica e non procedurale.

Meccanismo: ogni file in vendor/ ha un hash in vendor/manifest.json. Se un hash
non corrisponde e non esiste una voce corrispondente in vendor/MODIFICATIONS.md,
la build fallisce.

Uso:
    python tools/vendor_drift.py            # verifica
    python tools/vendor_drift.py --update   # ricalcola gli hash (dopo aver
                                            # documentato la modifica)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR_DIR = ROOT / "vendor"
MANIFEST = VENDOR_DIR / "manifest.json"
MODIFICATIONS = VENDOR_DIR / "MODIFICATIONS.md"


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def vendored_files() -> list[Path]:
    if not VENDOR_DIR.exists():
        return []
    skip = {"manifest.json", "MODIFICATIONS.md", "README.md"}
    return sorted(p for p in VENDOR_DIR.rglob("*") if p.is_file() and p.name not in skip)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {"files": {}}
    files = vendored_files()

    if args.update:
        manifest["files"] = {p.relative_to(ROOT).as_posix(): sha256_of(p) for p in files}
        MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Manifest aggiornato: {len(files)} file.")
        print("RICORDA: la modifica va descritta in vendor/MODIFICATIONS.md (Apache-2.0 §4(b)).")
        return 0

    if not files:
        print("Nessun file vendorizzato. Nulla da verificare.")
        return 0

    declared = manifest.get("files", {})
    modifications = MODIFICATIONS.read_text(encoding="utf-8") if MODIFICATIONS.exists() else ""
    problems: list[str] = []

    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        actual = sha256_of(path)
        expected = declared.get(rel)
        if expected is None:
            problems.append(f"  {rel}: file vendorizzato non presente nel manifest")
        elif actual != expected:
            if rel not in modifications:
                problems.append(
                    f"  {rel}: modificato ma NON dichiarato in vendor/MODIFICATIONS.md "
                    "(violazione Apache-2.0 §4(b))"
                )

    for rel in declared:
        if not (ROOT / rel).exists():
            problems.append(f"  {rel}: presente nel manifest ma assente dal disco")

    if problems:
        print("REGISTRO DEI FILE VENDORIZZATI INCOERENTE — build fallita:\n")
        print("\n".join(problems))
        print(
            "\nApache-2.0 §4(b) impone di dichiarare le modifiche ai file upstream.\n"
            "1. descrivi la modifica in vendor/MODIFICATIONS.md\n"
            "2. aggiungi l'header di modifica in cima al file\n"
            "3. esegui: python tools/vendor_drift.py --update\n"
            "Riferimento: docs/license-compliance.md §3."
        )
        return 1

    print(f"Registro dei file vendorizzati coerente: {len(files)} file verificati.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
