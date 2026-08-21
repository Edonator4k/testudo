# SPDX-License-Identifier: Apache-2.0
"""Test dei validator fiscali italiani.

I codici usati sono esempi canonici pubblici, non dati reali di persone fisiche.
"""

from __future__ import annotations

from testudo.spi.contract import Direction, Outcome, ValidationRequest
from testudo.validators.it_fiscal import (
    ItalianFiscalIdValidator,
    codice_fiscale_check_char,
    is_valid_codice_fiscale,
    is_valid_partita_iva,
    normalize_omocodia,
)


def test_codice_fiscale_valido():
    assert is_valid_codice_fiscale("MRTMTT25D09F205Z")
    assert is_valid_codice_fiscale("BNCLCU95T45L219T")


def test_codice_fiscale_placeholder_viene_respinto():
    """RSSMRA85M01H501Z e' il placeholder piu' diffuso nella documentazione
    italiana, ma il suo carattere di controllo NON e' valido (calcolato: Q).

    E' esattamente il valore aggiunto del checksum rispetto a una regex: un
    validator basato su pattern lo segnalerebbe come dato personale, generando
    un falso positivo su ogni documento di esempio del cliente.
    """
    assert codice_fiscale_check_char("RSSMRA85M01H501") == "Q"
    assert not is_valid_codice_fiscale("RSSMRA85M01H501Z")


def test_carattere_di_controllo_errato():
    assert not is_valid_codice_fiscale("MRTMTT25D09F205A")


def test_omocodia_normalizzata():
    assert normalize_omocodia("MRTMTTNRDLPFNLRZ")[6:8] == "25"


def test_partita_iva():
    assert is_valid_partita_iva("00743110157")
    assert not is_valid_partita_iva("00743110158")
    assert not is_valid_partita_iva("123")


def test_validator_rileva_e_maschera():
    validator = ItalianFiscalIdValidator()
    req = ValidationRequest(
        tenant_id="t1",
        content="Il cliente MRTMTT25D09F205Z ha P.IVA 00743110157.",
        direction=Direction.INPUT,
    )
    verdict = validator.validate(req)

    assert verdict.outcome is Outcome.FAIL
    assert {f.kind for f in verdict.findings} == {"IT_CODICE_FISCALE", "IT_PARTITA_IVA"}

    # Il valore in chiaro non deve mai finire nell'audit trail.
    for finding in verdict.findings:
        assert finding.redacted_sample is not None
        assert "MRTMTT25D09F205Z" not in finding.redacted_sample
        assert "00743110157" not in finding.redacted_sample

    # Provenance completa e auditabile anche senza modello.
    assert verdict.provenance.engine == "native"
    assert verdict.provenance.is_auditable()


def test_contenuto_pulito_passa():
    validator = ItalianFiscalIdValidator()
    req = ValidationRequest(tenant_id="t1", content="Nessun dato sensibile qui.")
    assert validator.validate(req).outcome is Outcome.PASS
