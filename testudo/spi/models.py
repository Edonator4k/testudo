# SPDX-License-Identifier: Apache-2.0
"""Model registry — astrazione sui pesi dei modelli ML.

Requisito non negoziabile #3: NESSUN download di modelli a runtime.

Motivazione (docs/component-analysis.md §2): transformers, sentence-transformers,
fastembed, spaCy e presidio scaricano tutti i pesi al primo utilizzo. In
un'installazione air-gapped presso una PA o una banca questo e' un difetto
bloccante, non un fastidio: il prodotto semplicemente non parte.

Il registry risolve un riferimento in un percorso locale VERIFICANDO l'hash.
Se il modello non c'e', solleva. Non scarica mai.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from datetime import date
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class ModelIntegrityError(RuntimeError):
    """L'hash dei pesi non corrisponde a quello atteso.

    Trattato come incidente di sicurezza, non come errore di configurazione:
    significa che i pesi sul disco non sono quelli che abbiamo certificato.
    """


class ModelNotAvailableError(RuntimeError):
    """Il modello non e' presente localmente. Il registry NON lo scarica."""


class ModelCard(BaseModel):
    """Metadata obbligatori di ogni modello nel registry.

    I cinque attributi stabiliti in component-analysis.md §5 sono campi
    richiesti dal tipo. Un modello che ne e' privo non e' costruibile, quindi
    non e' promuovibile in produzione: la regola e' applicata dal compilatore,
    non dalla disciplina.
    """

    model_config = ConfigDict(frozen=True, protected_namespaces=())

    model_id: str = Field(description="Es. 'testudo/prompt-injection-it'")
    version: str

    weights_sha256: str = Field(
        min_length=64, max_length=64, description="Stesso hash che compare nella provenance e nel SBOM"
    )
    weights_license: str = Field(
        description=(
            "Licenza dei PESI in formato SPDX quando possibile. Distinta dalla "
            "licenza del codice di inferenza: e' l'errore piu' costoso "
            "identificato in Fase 1 (Presidio MIT + modello NER CC-BY-NC-SA)."
        )
    )
    inference_code_license: str = Field(description="Licenza della libreria che carica i pesi")

    training_data_provenance: str = Field(
        description=(
            "Provenienza dei dati di addestramento. ATTENZIONE: questo valore e' "
            "DICHIARATO dall'upstream, non verificato da noi. La distinzione fra "
            "cio' che garantiamo e cio' che riportiamo determina la nostra "
            "esposizione a indennizzo — vedi open-questions.md Q4."
        )
    )
    license_verified_at: date = Field(description="Quando un umano ha letto la licenza")
    verified_by: str = Field(description="Chi l'ha letta. Un'attestazione anonima non e' un'attestazione.")

    size_bytes: int | None = None
    notes: str | None = None

    def is_commercially_usable(self) -> bool:
        """Screening rapido. NON sostituisce il parere legale.

        Deliberatamente conservativo: in caso di dubbio restituisce False.
        Un falso negativo costa una verifica; un falso positivo costa un contratto.
        """
        blocked = ("-nc", "noncommercial", "non-commercial", "cc-by-nc", "agpl", "gpl-", "sspl", "proprietary")
        lic = self.weights_license.lower()
        if any(token in lic for token in blocked):
            return False
        allowed = ("apache-2.0", "mit", "bsd-2", "bsd-3", "cc0", "isc")
        return any(token in lic for token in allowed)


class ModelRegistry(ABC):
    """Sorgente unica dei pesi. Interna, versionata, con hash verificato."""

    @abstractmethod
    def get_card(self, model_id: str, version: str) -> ModelCard: ...

    @abstractmethod
    def resolve(self, model_id: str, version: str) -> Path:
        """Percorso locale dei pesi, dopo verifica dell'integrita'.

        Solleva ModelNotAvailableError se assenti, ModelIntegrityError se
        l'hash non corrisponde. Non scarica in nessun caso.
        """

    @staticmethod
    def compute_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()


class InMemoryModelRegistry(ModelRegistry):
    """Implementazione mock per lo scaffold e per i test.

    TODO(V1): implementazione OCI via ORAS (Apache-2.0, verificato in Fase 1).
    I pesi sono materializzati a build time nell'immagine del container; a
    runtime il registry li verifica e basta. L'astrazione esiste dal primo
    commit perche' aggiungerla dopo significherebbe riscrivere ogni adapter.
    """

    def __init__(self, root: Path | None = None) -> None:
        self._root = root
        self._cards: dict[tuple[str, str], ModelCard] = {}
        self._paths: dict[tuple[str, str], Path] = {}

    def register(self, card: ModelCard, path: Path | None = None) -> None:
        if not card.is_commercially_usable():
            raise ValueError(
                f"Licenza dei pesi non ammessa per {card.model_id}: {card.weights_license}. "
                "Vedi docs/license-compliance.md §1."
            )
        key = (card.model_id, card.version)
        self._cards[key] = card
        if path is not None:
            self._paths[key] = path

    def get_card(self, model_id: str, version: str) -> ModelCard:
        try:
            return self._cards[(model_id, version)]
        except KeyError:
            raise ModelNotAvailableError(f"Modello sconosciuto: {model_id}@{version}") from None

    def resolve(self, model_id: str, version: str) -> Path:
        card = self.get_card(model_id, version)
        path = self._paths.get((model_id, version))
        if path is None or not path.exists():
            raise ModelNotAvailableError(
                f"Pesi non presenti localmente per {model_id}@{version}. "
                "Il registry non scarica a runtime (requisito air-gap)."
            )
        actual = self.compute_sha256(path)
        if actual != card.weights_sha256:
            raise ModelIntegrityError(
                f"Hash non corrispondente per {model_id}@{version}: "
                f"atteso {card.weights_sha256[:12]}..., trovato {actual[:12]}..."
            )
        return path
