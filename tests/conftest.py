# SPDX-License-Identifier: Apache-2.0
"""Isolamento del database nei test.

Ogni sessione di test usa un database temporaneo: senza, i test scriverebbero
nel database di sviluppo e si influenzerebbero a vicenda fra esecuzioni — il
difetto che avevo segnalato quando lo stato era ancora in memoria.

La variabile va impostata PRIMA che `testudo.api.app` venga importato, perche'
la Platform si costruisce all'import del modulo.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="testudo-test-"))
os.environ["TESTUDO_DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
# I test si appoggiano alla configurazione dimostrativa (endpoint, policy,
# regole del cliente): da quando il seeding e' su richiesta, va richiesto.
os.environ["TESTUDO_SEED_DEMO"] = "1"
