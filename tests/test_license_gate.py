# SPDX-License-Identifier: Apache-2.0
"""Test del gate di licenza — in particolare delle espressioni SPDX composte.

Il gate e' esso stesso un controllo di compliance: se sbaglia, sbaglia in modo
silenzioso. I falsi negativi lasciano passare una licenza incompatibile; i
falsi positivi portano il team a disattivarlo, che e' peggio.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from license_gate import evaluate_expression, load_policy  # noqa: E402

ALLOWED, DENIED, _ = load_policy()


def _ok(expr: str) -> bool:
    return evaluate_expression(expr, ALLOWED, DENIED)[0]


def test_licenza_semplice_ammessa():
    assert _ok("MIT")
    assert _ok("Apache-2.0")


def test_licenza_vietata():
    assert not _ok("AGPL-3.0")
    assert not _ok("GPL-2.0-or-later")
    assert not _ok("SSPL-1.0")


def test_or_il_licenziatario_sceglie():
    """Caso reale: `packaging` dichiara 'Apache-2.0 OR BSD-2-Clause'."""
    assert _ok("Apache-2.0 OR BSD-2-Clause")
    # Basta un ramo ammesso: e' una scelta che possiamo legittimamente esercitare.
    assert _ok("GPL-3.0 OR MIT")
    assert not _ok("GPL-3.0 OR AGPL-3.0")


def test_and_gli_obblighi_si_cumulano():
    assert _ok("Apache-2.0 AND MIT")
    # Caso reale: il pacchetto `regex` dichiara "Apache-2.0 AND CNRI-Python".
    # CNRI-Python non e' in allowlist -> respinto, correttamente.
    assert not _ok("Apache-2.0 AND CNRI-Python")
    assert not _ok("MIT AND GPL-3.0")


def test_licenza_non_determinabile_e_trattata_come_vietata():
    """In due diligence, una dipendenza di cui non sappiamo dire la licenza e'
    indistinguibile da una con licenza incompatibile."""
    assert not _ok("NOASSERTION")


def test_eccezione_with_richiede_analisi_manuale():
    ok, _, reason = evaluate_expression("GPL-3.0-only WITH Classpath-exception-2.0", ALLOWED, DENIED)
    assert not ok
    assert "manuale" in reason


def test_clausole_non_commerciali_respinte():
    """Blocker B10: il modello NER multilingue piu' utile per l'italiano e' NC."""
    assert not _ok("CC-BY-NC-SA-4.0")
    assert not _ok("CC-BY-SA-4.0")


def test_wtfpl_respinta():
    assert not _ok("WTFPL")
