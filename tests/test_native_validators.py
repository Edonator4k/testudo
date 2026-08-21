# SPDX-License-Identifier: Apache-2.0
"""Test dei validator nativi aggiunti al prototipo."""

from __future__ import annotations

import pytest

from testudo.spi.contract import Outcome, ValidationRequest
from testudo.validators._base import shannon_entropy
from testudo.validators.contacts import EmailValidator, ItalianPhoneValidator
from testudo.validators.financial import CreditCardValidator, IbanValidator, is_valid_iban, luhn_ok
from testudo.validators.secrets import SecretsValidator


def _run(validator, content: str):
    return validator.validate(ValidationRequest(tenant_id="t1", content=content))


@pytest.mark.parametrize(
    "iban,valid",
    [
        ("IT60X0542811101000000123456", True),
        ("DE89370400440532013000", True),
        ("IT60X0542811101000000123457", False),  # checksum errato
        ("IT60X05428111010000001234", False),    # lunghezza errata per IT
    ],
)
def test_iban_checksum(iban: str, valid: bool):
    assert is_valid_iban(iban) is valid


def test_luhn():
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")


def test_carta_valida_rilevata_e_mascherata():
    verdict = _run(CreditCardValidator(), "carta 4111 1111 1111 1111")
    assert verdict.outcome is Outcome.FAIL
    sample = verdict.findings[0].redacted_sample
    assert "4111111111111111" not in sample
    assert "Visa" in sample


def test_numero_non_luhn_non_segnalato():
    """Il checksum e' cio' che distingue questo validator da una regex: un
    numero d'ordine di 16 cifre non deve generare un falso positivo."""
    assert _run(CreditCardValidator(), "ordine 4111 1111 1111 1112").outcome is Outcome.PASS


def test_iban_mascherato_in_findings():
    verdict = _run(IbanValidator(), "conto IT60X0542811101000000123456")
    assert "IT60X0542811101000000123456" not in verdict.findings[0].redacted_sample


def test_email_dominio_resta_leggibile():
    """Il dominio e' utile al compliance officer (fuga interna o esterna?) e da
    solo non identifica una persona."""
    verdict = _run(EmailValidator(), "scrivi a mario.rossi@banca.it")
    assert verdict.findings[0].redacted_sample.endswith("@banca.it")
    assert "mario.rossi" not in verdict.findings[0].redacted_sample


def test_telefono_italiano():
    assert _run(ItalianPhoneValidator(), "chiamami al +39 340 1234567").outcome is Outcome.FAIL
    assert _run(ItalianPhoneValidator(), "il totale e' 12,50 euro").outcome is Outcome.PASS


def test_segreti_ad_alta_confidenza():
    verdict = _run(SecretsValidator(), "export AWS_KEY=AKIAIOSFODNN7EXAMPLE")
    assert verdict.outcome is Outcome.FAIL
    assert verdict.findings[0].kind == "AWS_ACCESS_KEY"
    assert "AKIAIOSFODNN7EXAMPLE" not in str(verdict.findings[0].redacted_sample)


def test_segnaposto_di_documentazione_ignorati():
    """I segnaposto compaiono in ogni file di configurazione di esempio, cioe'
    il materiale che uno sviluppatore incolla per primo in una chat aziendale.
    Segnalarli e' il modo piu' rapido per farsi disattivare il validator.

    Nota: 'your-api-key-here' ha entropia 3.29 — SOPRA la soglia. La sola
    entropia non basta, serve il filtro sui segnaposto."""
    assert _run(SecretsValidator(), "password=changeme").outcome is Outcome.PASS
    assert _run(SecretsValidator(), 'api_key="your-api-key-here"').outcome is Outcome.PASS
    assert _run(SecretsValidator(), 'token="replace-with-real-token"').outcome is Outcome.PASS
    assert _run(SecretsValidator(), 'secret="insert_value_here"').outcome is Outcome.PASS


def test_segreto_reale_non_confuso_con_segnaposto():
    """Il filtro sui segnaposto non deve nascondere una credenziale vera."""
    assert _run(SecretsValidator(), 'api_key="Zx91KpQm4TvB8nWs"').outcome is Outcome.FAIL


def test_segreto_generico_ad_alta_entropia_rilevato():
    verdict = _run(SecretsValidator(), 'api_key = "aB3xK9mQ7pL2wR8t"')
    assert verdict.outcome is Outcome.FAIL
    assert verdict.findings[0].kind == "GENERIC_SECRET"


def test_entropia_discrimina():
    assert shannon_entropy("changeme") < 3.2
    assert shannon_entropy("aB3xK9mQ7pL2wR8t") > 3.2


def test_nessun_validator_nativo_richiede_rete():
    """Requisito air-gap: e' la ragione per cui questi validator sono gli unici
    oggi promuovibili in produzione."""
    for validator in (
        IbanValidator(), CreditCardValidator(), EmailValidator(),
        ItalianPhoneValidator(), SecretsValidator(),
    ):
        assert validator.spec.requires_network is False
        assert validator.spec.model_ref is None


# --- Regressioni trovate dal corpus pii_it ---------------------------------


@pytest.mark.parametrize("testo,atteso", [
    ("Il numero e' 06 45678901.", True),          # a fine frase: era il difetto
    ("Telefono: 011 5551234. Email: x@y.it", True),
    ("cellulare +393401112233.", True),
    ("recapito 3351234567.", True),
    ("chiamami al +39 340 1234567", True),
])
def test_telefono_a_fine_frase_rilevato(testo: str, atteso: bool):
    """Difetto misurato sul corpus: il lookahead escludeva il punto per non
    catturare i decimali, e con esso ogni numero a fine frase — cioe' la
    posizione in cui un numero di telefono si trova quasi sempre.
    Sei mancati su otto, tutti per questa sola causa."""
    assert (_run(ItalianPhoneValidator(), testo).outcome is Outcome.FAIL) is atteso


@pytest.mark.parametrize("testo", [
    "Protocollo n. 0004521 del 12/03/2026",
    "La mia matricola aziendale e' 0087651",
    "Titolo in portafoglio: ISIN IT0005441883",
    "Il fornitore ha comunicato la partita IVA 01234567890",
    "Il saldo disponibile risulta 12.345.678,90 euro",
])
def test_progressivi_non_scambiati_per_telefoni(testo: str):
    """Numeri con zeri di riempimento: nessun distretto italiano inizia per 00,
    e sotto le nove cifre significative si tratta di un progressivo interno."""
    assert _run(ItalianPhoneValidator(), testo).outcome is Outcome.PASS


def test_validator_telefono_non_usa_lookaround():
    """I pattern che girano su input non fidato devono usare il motore a tempo
    lineare, che non supporta i lookaround. La versione precedente li usava:
    stessa regola che imponiamo alle regole del cliente, applicata a noi."""
    import ast
    import inspect

    from testudo.validators import contacts

    # Si ispezionano i LETTERALI DI STRINGA, non il testo del modulo: i commenti
    # descrivono il pattern difettoso precedente, ed e' giusto che restino.
    albero = ast.parse(inspect.getsource(contacts))
    letterali = [
        n.value for n in ast.walk(albero)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]
    pattern = [x for x in letterali if x.startswith("(?:") or "\\d" in x]
    for p in pattern:
        assert "(?<" not in p, f"lookbehind in {p!r}"
        assert "(?=" not in p, f"lookahead in {p!r}"
        assert "(?!" not in p, f"lookahead negativo in {p!r}"


def test_codice_logistico_con_luhn_valido_non_e_una_carta():
    """Molti codici logistici usano Luhn come cifra di controllo. Il solo
    checksum non basta: serve la fascia di circuito."""
    from testudo.validators.financial import card_brand, luhn_ok

    tracciatura = "1234567812345670"
    assert luhn_ok(tracciatura)          # supera Luhn
    assert card_brand(tracciatura) is None  # ma nessun circuito lo rivendica
    assert _run(CreditCardValidator(), f"codice {tracciatura}").outcome is Outcome.PASS


@pytest.mark.parametrize("numero,circuito", [
    ("4000000000000002", "Visa"),
    ("5555555555555557", "Mastercard"),
    ("378282246310005", "American Express"),
])
def test_circuiti_riconosciuti_con_la_lunghezza_giusta(numero: str, circuito: str):
    from testudo.validators.financial import card_brand

    assert card_brand(numero) == circuito


def test_amex_a_sedici_cifre_non_e_valida():
    """American Express ha 15 cifre: un numero a 16 con prefisso 37 non e' una
    carta, anche se il checksum torna."""
    from testudo.validators.financial import card_brand, luhn_ok

    assert luhn_ok("3782822463100003")
    assert card_brand("3782822463100003") is None
