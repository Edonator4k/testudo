#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate architetturale — impedisce che il core di dominio importi l'upstream.

Un principio architetturale che nessuno verifica e' un principio che decade al
terzo sprint, tipicamente durante un incidente. Questo gate lo rende
meccanico: `core/`, `spi/` e `validators/` non possono importare presidio,
llm_guard, guardrails, transformers o torch.

Motivazione concreta (docs/architecture.md §1 e §4): `guardrails-api` e' sotto
licenza Elastic e non e' utilizzabile come servizio, `llm-guard` ha un rischio di
manutenzione, `guardrails-ai` e' pre-1.0 e rompe a ogni minor. Il core deve
sopravvivere alla sostituzione di ognuno: se la dipendenza si insinua nel core,
la sostituzione diventa una riscrittura.

Uso: python tools/import_gate.py
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_UPSTREAM = {
    "presidio_analyzer", "presidio_anonymizer",
    "llm_guard", "guardrails", "guardrails_api", "nemoguardrails",
    "transformers", "torch", "spacy", "sentence_transformers", "optimum", "fastembed",
    "onnxruntime", "nltk", "detect_secrets",
    # Infrastruttura: il dominio non deve conoscere il motore di persistenza,
    # altrimenti sostituirlo diventa una riscrittura del core.
    "sqlalchemy", "alembic", "psycopg", "psycopg2", "httpx",
}

# modulo protetto -> package che PUO' importare
RULES: dict[str, set[str]] = {
    "testudo/spi": FORBIDDEN_UPSTREAM | {"testudo.core", "testudo.adapters", "testudo.api"},
    "testudo/core": FORBIDDEN_UPSTREAM | {"testudo.adapters", "testudo.api"},
    "testudo/validators": FORBIDDEN_UPSTREAM | {"testudo.adapters", "testudo.api"},
    "testudo/api": {"testudo.adapters.presidio_adapter", "testudo.adapters.llm_guard_adapter"},
    "testudo/persistence": {"testudo.adapters", "testudo.api"},
}
# Nota su testudo/api: puo' importare adapters/ SOLO tramite api/composition.py,
# il composition root. Vedi eccezione sotto.
EXEMPT_FILES = {"testudo/api/composition.py"}


def imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
    return found


def main() -> int:
    violations: list[str] = []

    for module_dir, forbidden in RULES.items():
        for py_file in sorted((ROOT / module_dir).rglob("*.py")):
            rel = py_file.relative_to(ROOT).as_posix()
            if rel in EXEMPT_FILES:
                continue
            for imported in sorted(imported_modules(py_file)):
                root_pkg = imported.split(".")[0]
                for banned in forbidden:
                    if imported == banned or imported.startswith(banned + ".") or root_pkg == banned:
                        violations.append(f"  {rel}: import vietato di '{imported}'")
                        break

    if violations:
        print("VIOLAZIONE DEL CONFINE ARCHITETTURALE — build fallita:\n")
        print("\n".join(violations))
        print(
            "\nIl core di dominio non deve dipendere dall'upstream. Se serve una "
            "funzionalita' upstream, esponila attraverso il contratto SPI e "
            "implementala in testudo/adapters/.\nRiferimento: docs/architecture.md §2."
        )
        return 1

    print("Confine architetturale rispettato: core/, spi/ e validators/ non importano upstream.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
