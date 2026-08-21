# SPDX-License-Identifier: Apache-2.0
"""Test del motore di validator dichiarativi definiti dal cliente."""

from __future__ import annotations

import time

import pytest

from testudo.spi.contract import Outcome, ValidationRequest
from testudo.validators.declarative import (
    DeclarativeRule,
    DeclarativeValidator,
    MatchKind,
    UnsafePatternError,
    format_mask_to_pattern,
    linear_time_engine_available,
    self_test,
)


def _rule(**kw) -> DeclarativeRule:
    base = dict(rule_id="acme.test", tenant_id="acme", display_name="Test", kind=MatchKind.TERMS,
                terms=["Progetto Cerbero"])
    base.update(kw)
    return DeclarativeRule(**base)


def _run(rule: DeclarativeRule, text: str):
    return DeclarativeValidator(rule).validate(ValidationRequest(tenant_id=rule.tenant_id, content=text))


def test_elenco_termini():
    assert _run(_rule(), "stato del Progetto Cerbero").outcome is Outcome.FAIL
    assert _run(_rule(), "il progetto procede").outcome is Outcome.PASS


def test_whole_word_evita_i_falsi_positivi():
    """Senza whole_word, 'ACME' intercetta 'pacmen': e' la prima causa di falsi
    positivi nelle regole scritte a mano, quindi il default e' prudente."""
    assert _run(_rule(terms=["ACME"]), "i pacmen del gioco").outcome is Outcome.PASS
    assert _run(_rule(terms=["ACME"], whole_word=False), "i pacmen del gioco").outcome is Outcome.FAIL


def test_maschera_di_formato():
    rule = _rule(kind=MatchKind.FORMAT, format_mask="AA-9999-999999", terms=[])
    assert _run(rule, "pratica PR-2026-000123 aperta").outcome is Outcome.FAIL
    assert _run(rule, "codice 2026-000123").outcome is Outcome.PASS
    assert format_mask_to_pattern("A9") == r"\b[A-Za-z]\d\b"


def test_costrutti_non_supportati_respinti_alla_definizione():
    """L'errore arriva mentre il cliente scrive la regola nell'editor, non in
    produzione alle 3 di notte."""
    for pattern in [r"(?<=abc)x", r"(?!x)y", r"(?=z)w"]:
        with pytest.raises(Exception):
            _rule(kind=MatchKind.PATTERN, patterns=[pattern], terms=[])


def test_pattern_troppo_lungo_respinto():
    with pytest.raises(Exception):
        _rule(kind=MatchKind.PATTERN, patterns=["a" * 1500], terms=[])


@pytest.mark.skipif(not linear_time_engine_available(), reason="RE2 non disponibile")
def test_quantificatore_annidato_e_sicuro_con_re2():
    """Misurato: il pattern che blocca `re` della stdlib oltre 3 secondi viene
    risolto da RE2 in frazioni di millisecondo. E' la ragione della dipendenza."""
    rule = _rule(kind=MatchKind.PATTERN, patterns=[r"(a|aa)+b"], terms=[])
    validator = DeclarativeValidator(rule)
    started = time.perf_counter()
    validator.validate(ValidationRequest(tenant_id="acme", content="a" * 60 + "c"))
    assert (time.perf_counter() - started) < 0.1


def test_hash_della_definizione_nella_provenance():
    """Un ispettore deve poter verificare QUALE testo della regola era in
    vigore al momento della decisione, non solo il suo identificativo."""
    rule = _rule()
    verdict = _run(rule, "Progetto Cerbero")
    assert verdict.provenance.definition_sha256 == rule.definition_hash()
    assert verdict.provenance.engine == "declarative"
    assert rule.definition_hash()[:12] in verdict.provenance.validator_version


def test_hash_cambia_se_la_regola_cambia():
    assert _rule().definition_hash() != _rule(terms=["Altro"]).definition_hash()


def test_hash_stabile_se_cambia_solo_l_etichetta():
    """Rinominare una regola non ne altera il comportamento, quindi non deve
    invalidare la corrispondenza con le decisioni gia' registrate."""
    assert _rule().definition_hash() == _rule(display_name="Nome diverso").definition_hash()


def test_self_test_rileva_regola_sbagliata():
    ok = _rule(should_match=["Progetto Cerbero"], should_not_match=["altro"])
    assert self_test(ok).passed

    ko = _rule(terms=["Cerbero"], should_match=["Progetto Cerbero"], should_not_match=["cerbero mitologico"])
    result = self_test(ko)
    assert not result.passed
    assert result.false_positives == ("cerbero mitologico",)


def test_regola_senza_contenuto_respinta():
    with pytest.raises(Exception):
        DeclarativeRule(rule_id="x", tenant_id="t", display_name="y", kind=MatchKind.TERMS, terms=[])


def test_benchmark_non_dichiarati_per_regole_del_cliente():
    """L'accuratezza di una regola scritta dal cliente dipende da come l'ha
    scritta: dichiarare un nostro benchmark su di essa esporrebbe il nostro SLA."""
    spec = DeclarativeValidator(_rule()).spec
    assert spec.benchmark_precision is None
    assert spec.requires_network is False
