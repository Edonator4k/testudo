# SPDX-License-Identifier: Apache-2.0
"""Registry dei validator — punto di iniezione delle implementazioni.

E' il meccanismo che tiene `core/` ignaro dell'esistenza degli adapter: il core
chiede un validator per id, non sa (e non deve sapere) se dietro ci sia un
validator nativo o una libreria upstream.
"""

from __future__ import annotations

from testudo.spi.contract import Validator, ValidatorSpec


class ValidatorNotFoundError(KeyError):
    pass


class ValidatorRegistry:
    """Mappa validator_id -> implementazione.

    Popolato all'avvio dal layer di composizione (`api/`), l'unico posto che
    puo' importare sia `core/` sia `adapters/`.
    """

    def __init__(self) -> None:
        self._validators: dict[str, Validator] = {}

    def register(self, validator: Validator) -> None:
        vid = validator.spec.validator_id
        if vid in self._validators:
            raise ValueError(f"Validator gia' registrato: {vid}")
        self._validators[vid] = validator

    def replace(self, validator: Validator) -> None:
        """Sostituisce un validator gia' registrato.

        Serve per le regole dichiarative modificate dal cliente: l'identificativo
        resta, la definizione (e quindi l'hash nella provenance) cambia. Le
        decisioni gia' registrate restano correttamente associate alla
        definizione precedente tramite il loro hash.
        """
        self._validators[validator.spec.validator_id] = validator

    def unregister(self, validator_id: str) -> None:
        self._validators.pop(validator_id, None)

    def get(self, validator_id: str) -> Validator:
        try:
            return self._validators[validator_id]
        except KeyError:
            raise ValidatorNotFoundError(validator_id) from None

    def specs(self) -> list[ValidatorSpec]:
        return [v.spec for v in self._validators.values()]

    def air_gap_safe_specs(self) -> list[ValidatorSpec]:
        """Validator promuovibili in ambiente air-gapped.

        Usato dal core per rifiutare la promozione in produzione di una policy
        che referenzia un validator con dipendenze di rete, presso un cliente
        che ha acquistato il deployment air-gapped.
        """
        return [s for s in self.specs() if not s.requires_network]

    def __len__(self) -> int:
        return len(self._validators)
