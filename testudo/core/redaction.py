# SPDX-License-Identifier: Apache-2.0
"""Redazione deterministica del contenuto — azione REDACT.

Perche' e' nel core e non in un adapter: la redazione modifica il contenuto che
prosegue verso il modello. E' una decisione di prodotto con conseguenze diretto
sul cliente, non una funzione di libreria.

Proprieta' garantite:
  - deterministica: stesso input, stesso output. Un ispettore puo' riprodurre
    il risultato a partire dal contenuto originale.
  - non ampliativa: redige solo gli intervalli segnalati dai validator, mai
    per approssimazione.
  - reversibile solo con la mappa: la sostituzione e' etichettata per tipo, cosi'
    il modello riceve un contesto utile ("[IBAN]") invece di rumore.
"""

from __future__ import annotations

from typing import Iterable, Sequence

from pydantic import BaseModel, ConfigDict

from testudo.core.policy import RuleAction
from testudo.spi.contract import Finding


class RedactionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    content: str
    redaction_count: int
    kinds: tuple[str, ...]

    @property
    def modified(self) -> bool:
        return self.redaction_count > 0


def _mergeable(findings: Iterable[Finding]) -> list[Finding]:
    """Ordina e rimuove le sovrapposizioni.

    Piu' validator possono segnalare lo stesso intervallo (un IBAN dentro un
    blocco di testo intercettato anche da un altro pattern). Redigere due volte
    lo stesso intervallo corromperebbe gli offset: si tiene il primo e si
    scartano quelli che si sovrappongono.
    """
    positioned = sorted(
        (f for f in findings if f.start is not None and f.end is not None),
        key=lambda f: (f.start, -(f.end - f.start)),
    )
    kept: list[Finding] = []
    last_end = -1
    for finding in positioned:
        if finding.start >= last_end:
            kept.append(finding)
            last_end = finding.end
    return kept


def redact(content: str, findings: Sequence[Finding], placeholder: str = "[{kind}]") -> RedactionResult:
    """Sostituisce gli intervalli segnalati con un'etichetta per tipo."""
    selected = _mergeable(findings)
    if not selected:
        return RedactionResult(content=content, redaction_count=0, kinds=())

    # Si procede dal fondo: cosi' gli offset non ancora applicati restano validi.
    result = content
    for finding in reversed(selected):
        result = result[: finding.start] + placeholder.format(kind=finding.kind) + result[finding.end :]

    return RedactionResult(
        content=result,
        redaction_count=len(selected),
        kinds=tuple(sorted({f.kind for f in selected})),
    )


def redact_decision(content: str, rule_outcomes: Sequence) -> RedactionResult:
    """Applica la redazione secondo le azioni della policy.

    Redige solo cio' che una regola con azione REDACT ha segnalato. Una regola
    in WARN o LOG_ONLY registra ma non modifica il contenuto: e' la differenza
    fra osservare e intervenire, e il cliente deve poterla scegliere per regola.
    """
    findings: list[Finding] = []
    for outcome in rule_outcomes:
        if outcome.action is RuleAction.REDACT:
            findings.extend(outcome.verdict.findings)
    return redact(content, findings)


def redact_segments(
    segments: Sequence[str], rule_outcomes: Sequence, separator: str = "\n"
) -> list[RedactionResult]:
    """Redige piu' segmenti valutati come un unico testo.

    Motivo per cui questa funzione esiste: i validator ricevono i segmenti
    CONCATENATI — un dato personale inserito tre messaggi prima resta nel
    contesto e va rilevato — quindi gli offset dei rilevamenti sono relativi al
    testo unito. Applicarli direttamente ai singoli segmenti corrompe il
    contenuto: la posizione 15 del testo unito puo' cadere a meta' di una parola
    del secondo messaggio.

    E' un difetto silenzioso e grave — non solleva eccezioni, altera il testo
    che l'utente ha scritto — quindi la traduzione degli offset e' esplicita e
    coperta da test.

    I rilevamenti che attraversano il confine fra due segmenti vengono ignorati:
    non appartengono a nessuno dei due e redigerli produrrebbe un risultato
    arbitrario.
    """
    starts: list[int] = []
    cursor = 0
    for segment in segments:
        starts.append(cursor)
        cursor += len(segment) + len(separator)

    per_segment: list[list[Finding]] = [[] for _ in segments]
    for outcome in rule_outcomes:
        if outcome.action is not RuleAction.REDACT:
            continue
        for finding in outcome.verdict.findings:
            if finding.start is None or finding.end is None:
                continue
            for idx, segment in enumerate(segments):
                start, end = starts[idx], starts[idx] + len(segment)
                if finding.start >= start and finding.end <= end:
                    per_segment[idx].append(
                        finding.model_copy(
                            update={"start": finding.start - start, "end": finding.end - start}
                        )
                    )
                    break

    return [redact(segment, findings) for segment, findings in zip(segments, per_segment)]
