#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inserisce i modelli ML nel SBOM CycloneDX.

E' il passo che distingue il nostro SBOM da quello dei concorrenti
(docs/license-compliance.md §4): un SBOM che elenca `transformers==4.51.3` ma
non i pesi che quella libreria carica descrive meta' del sistema — e per un
prodotto di AI governance e' la meta' sbagliata.

Ogni modello entra come componente CycloneDX di tipo `machine-learning-model`
con l'hash SHA-256 dei pesi: lo STESSO hash che compare nella provenance di
ogni verdetto. E' questa catena che si vende — un ispettore prende l'hash da
una decisione in produzione, lo cerca nel SBOM e ottiene licenza e provenienza
del modello che l'ha prodotta.

Uso:
    python tools/sbom_models.py --sbom sbom/base.json --out sbom/testudo.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "models" / "registry.json"

REQUIRED_FIELDS = (
    "model_id",
    "version",
    "weights_sha256",
    "weights_license",
    "inference_code_license",
    "training_data_provenance",
    "license_verified_at",
    "verified_by",
)


def to_component(model: dict) -> dict:
    return {
        "type": "machine-learning-model",
        "bom-ref": f"model/{model['model_id']}@{model['version']}",
        "name": model["model_id"],
        "version": model["version"],
        # purl verso il registry INTERNO, non verso Hugging Face: a runtime i
        # pesi non vengono mai scaricati da internet (requisito air-gap).
        "purl": f"pkg:oci/{model['model_id'].replace('/', '_')}@{model['version']}",
        "hashes": [{"alg": "SHA-256", "content": model["weights_sha256"]}],
        "licenses": [{"license": {"name": model["weights_license"]}}],
        "properties": [
            {"name": "testudo:weights_license", "value": model["weights_license"]},
            {"name": "testudo:inference_code_license", "value": model["inference_code_license"]},
            {"name": "testudo:training_data_provenance", "value": model["training_data_provenance"]},
            {"name": "testudo:license_verified_at", "value": model["license_verified_at"]},
            {"name": "testudo:verified_by", "value": model["verified_by"]},
            {"name": "testudo:verification_source", "value": model.get("verification_source", "")},
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sbom", type=Path, help="SBOM CycloneDX di partenza (da cyclonedx-py)")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    models = registry.get("models", [])

    problems = []
    for model in models:
        missing = [f for f in REQUIRED_FIELDS if not model.get(f)]
        if missing:
            problems.append(f"  {model.get('model_id', '?')}: campi obbligatori mancanti: {missing}")
        if str(model.get("verified_by", "")).startswith("TODO"):
            problems.append(
                f"  {model.get('model_id')}: 'verified_by' non compilato. "
                "Un'attestazione anonima non e' un'attestazione."
            )

    if problems:
        print("MODELLI NON PROMUOVIBILI — build fallita:\n")
        print("\n".join(problems))
        print(
            "\nOgni modello richiede i cinque attributi obbligatori "
            "(docs/component-analysis.md §5).\n"
            "NOTA: in questo scaffold i placeholder TODO sono attesi e il gate "
            "fallisce di proposito, per rendere visibile il lavoro residuo invece "
            "di lasciarlo implicito."
        )
        return 1

    if args.sbom and args.sbom.exists():
        sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    else:
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [],
        }

    sbom.setdefault("components", []).extend(to_component(m) for m in models)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    print(f"SBOM scritto in {args.out}: {len(models)} modelli ML aggiunti come componenti.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
