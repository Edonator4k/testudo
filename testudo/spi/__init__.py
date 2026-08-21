# SPDX-License-Identifier: Apache-2.0
"""SPI di Testudo — contratto stabile fra il core di dominio e i motori di validazione.

Zero dipendenze upstream. Verificato in CI da tools/import_gate.py.
"""

from testudo.spi.contract import (
    SPI_VERSION,
    CostClass,
    Direction,
    Finding,
    Outcome,
    Provenance,
    Severity,
    ValidationRequest,
    Validator,
    ValidatorSpec,
    Verdict,
    ToolInvocation,
)
from testudo.spi.models import (
    InMemoryModelRegistry,
    ModelCard,
    ModelIntegrityError,
    ModelNotAvailableError,
    ModelRegistry,
)
from testudo.spi.registry import ValidatorNotFoundError, ValidatorRegistry

__all__ = [
    "SPI_VERSION",
    "CostClass",
    "Direction",
    "Finding",
    "InMemoryModelRegistry",
    "ModelCard",
    "ModelIntegrityError",
    "ModelNotAvailableError",
    "ModelRegistry",
    "Outcome",
    "Provenance",
    "Severity",
    "ValidationRequest",
    "Validator",
    "ValidatorNotFoundError",
    "ValidatorRegistry",
    "ValidatorSpec",
    "ToolInvocation",
    "Verdict",
]
