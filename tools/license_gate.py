#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate di licenza — fa fallire la build su licenze fuori allowlist.

Il progetto e' distribuito con licenza Apache-2.0: una dipendenza copyleft forte
nell'albero renderebbe la distribuzione incompatibile con la licenza dichiarata.
L'allowlist protegge quella coerenza.

Copre l'ALBERO TRANSITIVO, non solo le dipendenze dirette.

Come, e perche' cosi': il gate non legge pyproject.toml, legge i metadata dei
pacchetti EFFETTIVAMENTE INSTALLATI via importlib.metadata. pyproject dichiara
~15 dipendenze; l'ambiente installato ne contiene ~200, ed e' li' che vive il
rischio. Caso concreto da Fase 1: `python-Levenshtein` e' GPL-2.0-or-later ed
entra facilmente come dipendenza indiretta di librerie di fuzzy matching. Un
gate che legge solo le dipendenze dirette non lo vede mai.

Uso:
    python tools/license_gate.py            # fallisce con exit code 1
    python tools/license_gate.py --report   # elenca tutto senza fallire
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from importlib import metadata
from pathlib import Path

ALLOWLIST_PATH = Path(__file__).parent / "license_allowlist.toml"

# Normalizzazione delle stringhe free-form del campo `License`, notoriamente
# sporche su PyPI. Verificato in Fase 1: `fastembed` dichiara "Apache License"
# nel campo License mentre il classifier dice "Other/Proprietary License".
_NORMALIZE = {
    "apache": "Apache-2.0", "apache 2": "Apache-2.0", "apache-2": "Apache-2.0",
    "apache software license": "Apache-2.0", "asl 2": "Apache-2.0",
    "mit": "MIT", "mit license": "MIT", "the mit license": "MIT",
    "bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause", "bsd-3-clause": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause", "bsd-2-clause": "BSD-2-Clause",
    "isc": "ISC", "isc license": "ISC",
    "python software foundation license": "PSF-2.0", "psf": "PSF-2.0",
    "postgresql": "PostgreSQL", "the postgresql license": "PostgreSQL",
    "mozilla public license 2.0": "MPL-2.0", "mpl 2.0": "MPL-2.0",
    "gnu general public license": "GPL-3.0", "gpl": "GPL-3.0",
    "gnu affero general public license v3": "AGPL-3.0", "agpl": "AGPL-3.0",
    "gnu lesser general public license": "LGPL-3.0", "lgpl": "LGPL-3.0",
}

_CLASSIFIER_MAP = {
    "Apache Software License": "Apache-2.0",
    "MIT License": "MIT",
    "MIT No Attribution License (MIT-0)": "MIT",
    "BSD License": "BSD-3-Clause",
    "ISC License (ISCL)": "ISC",
    "Python Software Foundation License": "PSF-2.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "The Unlicense (Unlicense)": "Unlicense",
    "CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
    "zlib/libpng License": "Zlib",
    "Historical Permission Notice and Disclaimer (HPND)": "HPND",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0",
    "GNU Affero General Public License v3": "AGPL-3.0",
    "GNU Affero General Public License v3 or later (AGPLv3+)": "AGPL-3.0",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0",
    "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.1",
    "Other/Proprietary License": "NOASSERTION",
}

# Ordine di restrittivita': in caso di segnali in conflitto il gate sceglie il
# piu' restrittivo. La scelta opposta produce falsi negativi silenziosi, che e'
# esattamente cio' che questo gate deve impedire.
_RESTRICTIVENESS = {
    "NOASSERTION": 100, "AGPL-3.0": 90, "SSPL-1.0": 90, "GPL-3.0": 80,
    "GPL-2.0": 80, "LGPL-3.0": 60, "LGPL-2.1": 60, "MPL-2.0": 40,
}


def _normalize(raw: str) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().strip(".").lower()
    if len(cleaned) > 120:  # testo integrale della licenza incollato nel campo
        for key, spdx in _NORMALIZE.items():
            if key in cleaned[:400]:
                return spdx
        return None
    return _NORMALIZE.get(cleaned, raw.strip() if len(raw.strip()) < 40 else None)


def detect_license(dist: metadata.Distribution) -> tuple[str, list[str]]:
    """Restituisce (licenza scelta, segnali osservati).

    Ordine: License-Expression (PEP 639) > classifiers > campo License free-form.
    """
    meta = dist.metadata
    signals: list[str] = []

    expression = meta.get("License-Expression")
    if expression:
        return expression.strip(), [f"License-Expression={expression.strip()}"]

    candidates: list[str] = []
    for classifier in meta.get_all("Classifier") or []:
        if classifier.startswith("License ::"):
            leaf = classifier.split("::")[-1].strip()
            signals.append(f"classifier={leaf}")
            candidates.append(_CLASSIFIER_MAP.get(leaf, leaf))

    free_form = _normalize(meta.get("License") or "")
    if free_form:
        signals.append(f"License={free_form}")
        candidates.append(free_form)

    if not candidates:
        return "NOASSERTION", signals or ["nessun metadata di licenza"]

    # Segnali in conflitto -> il piu' restrittivo.
    return max(candidates, key=lambda c: _RESTRICTIVENESS.get(c, 0)), signals


def evaluate_expression(expr: str, allowed: set[str], denied: list[str]) -> tuple[bool, str, str]:
    """Valuta un'espressione SPDX composta (PEP 639). Ritorna (ammessa, id scelto, motivo).

    Semantica delle licenze, non della logica booleana generica:
      - OR  -> il licenziatario SCEGLIE. Ammessa se almeno un operando e' in
               allowlist; il gate registra quale ramo stiamo esercitando.
      - AND -> gli obblighi si CUMULANO. Ammessa solo se tutti gli operandi lo sono.

    Caso reale che ha motivato questa funzione: `packaging` dichiara
    "Apache-2.0 OR BSD-2-Clause". Trattare la stringa come un id opaco la
    classificava fuori allowlist — un falso positivo che, ripetuto su qualche
    decina di pacchetti, porta il team a disattivare il gate. Un gate che
    grida al lupo viene spento, e a quel punto non protegge piu' nulla.
    """
    normalized = expr.replace("(", " ( ").replace(")", " ) ").strip()

    def is_denied(token: str) -> str | None:
        return next((p for p in denied if p.lower() in token.lower()), None)

    def split_top_level(tokens: list[str], operator: str) -> list[list[str]]:
        parts: list[list[str]] = [[]]
        depth = 0
        for token in tokens:
            if token == "(":
                depth += 1
            elif token == ")":
                depth -= 1
            if depth == 0 and token.upper() == operator:
                parts.append([])
                continue
            parts[-1].append(token)
        return parts

    def evaluate(tokens: list[str]) -> tuple[bool, str, str]:
        tokens = [t for t in tokens if t]
        if tokens and tokens[0] == "(" and tokens[-1] == ")":
            tokens = tokens[1:-1]

        or_parts = split_top_level(tokens, "OR")
        if len(or_parts) > 1:
            for part in or_parts:
                ok, chosen, _ = evaluate(part)
                if ok:
                    return True, chosen, f"ramo OR selezionato: {chosen}"
            return False, " OR ".join(" ".join(p) for p in or_parts), "nessun ramo OR ammesso"

        and_parts = split_top_level(tokens, "AND")
        if len(and_parts) > 1:
            chosen_ids = []
            for part in and_parts:
                ok, chosen, reason = evaluate(part)
                if not ok:
                    return False, chosen, f"operando AND non ammesso: {chosen} ({reason})"
                chosen_ids.append(chosen)
            # AND cumula gli obblighi: vanno rispettati tutti.
            return True, " AND ".join(chosen_ids), "tutti gli operandi AND ammessi"

        # Licenza singola. "WITH <eccezione>" richiede analisi manuale.
        token = " ".join(tokens).strip()
        if " WITH " in token.upper():
            return False, token, "eccezione SPDX 'WITH': richiede analisi manuale"
        pattern = is_denied(token)
        if pattern:
            return False, token, f"pattern vietato '{pattern}'"
        if token in allowed:
            return True, token, "in allowlist"
        return False, token, "non in allowlist"

    return evaluate(normalized.split())


def load_policy() -> tuple[set[str], list[str], dict[tuple[str, str], dict]]:
    data = tomllib.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    allowed = set(data["allowed"]["ids"])
    denied = data["denied"]["patterns"]
    exceptions = {
        (e["package"].lower(), e["version"]): e for e in data["denied"].get("exceptions", []) or []
    }
    return allowed, denied, exceptions


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", action="store_true", help="elenca senza far fallire")
    args = parser.parse_args()

    allowed, denied, exceptions = load_policy()
    violations: list[str] = []
    unknown: list[str] = []
    rows: list[tuple[str, str, str]] = []

    for dist in sorted(metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
        name = dist.metadata.get("Name") or "?"
        version = dist.version or "?"
        license_id, signals = detect_license(dist)
        rows.append((name, version, license_id))

        if (name.lower(), version) in exceptions:
            continue

        ok, chosen, reason = evaluate_expression(license_id, allowed, denied)
        if ok:
            continue

        explicit_deny = next((p for p in denied if p.lower() in license_id.lower()), None)
        if explicit_deny:
            violations.append(
                f"  VIETATA  {name}=={version}: {license_id} (pattern '{explicit_deny}') [{', '.join(signals)}]"
            )
        elif license_id == "NOASSERTION":
            # Trattata come vietata, non come sconosciuta: in due diligence una
            # dipendenza di cui non sappiamo dire la licenza e' indistinguibile
            # da una con licenza incompatibile.
            unknown.append(f"  IGNOTA   {name}=={version} [{', '.join(signals)}]")
        else:
            unknown.append(
                f"  FUORI    {name}=={version}: {license_id} — {reason} [{', '.join(signals)}]"
            )

    if args.report:
        for name, version, lic in rows:
            print(f"{name:<40} {version:<15} {lic}")
        print(f"\nTotale pacchetti analizzati (albero transitivo): {len(rows)}")
        return 0

    print(f"Gate di licenza: {len(rows)} pacchetti analizzati (albero transitivo).")
    if violations:
        print("\nLICENZE VIETATE — build fallita:")
        print("\n".join(violations))
    if unknown:
        print("\nLICENZE NON IN ALLOWLIST o NON DETERMINABILI — build fallita:")
        print("\n".join(unknown))

    if violations or unknown:
        print(
            "\nRisoluzione: rimuovere la dipendenza, sostituirla, oppure registrare una "
            "deroga a termine in tools/license_allowlist.toml (con approvatore e scadenza).\n"
            "Riferimento: docs/license-compliance.md §1."
        )
        return 1

    print("Nessuna violazione.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
