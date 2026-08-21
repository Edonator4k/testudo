# Contribuire

Grazie per l'interesse. Questo documento dice come è organizzato il progetto e quali vincoli non sono negoziabili — non per rigidità, ma perché ognuno corrisponde a un difetto già visto.

## Licenza dei contributi

Contribuendo accetti che il tuo contributo sia distribuito con licenza **Apache-2.0**, la stessa del progetto.

Si usa il **DCO** (Developer Certificate of Origin), non un CLA: firma i commit con `-s`.

```bash
git commit -s -m "descrizione della modifica"
```

La firma attesta che hai il diritto di contribuire il codice che stai contribuendo. Il testo completo è su <https://developercertificate.org/>.

## Prima di aprire una pull request

```bash
pytest -q
python tools/import_gate.py
python tools/license_gate.py
python tools/ui_syntax_gate.py && node scripts/ui_check.mjs
python scripts/smoke.py
```

Tutti girano anche in CI. Se un gate blocca la tua modifica, il messaggio d'errore dice cosa fare: sono scritti per essere letti da chi non ha scritto il gate.

## Vincoli architetturali

Ognuno è verificato automaticamente. Non sono convenzioni: sono condizioni.

**1. `core/`, `spi/` e `validators/` non importano librerie di terze parti di validazione o infrastruttura.** Il dominio deve sopravvivere alla sostituzione del motore. Se serve una funzionalità esterna, la si espone attraverso il contratto SPI e la si implementa in `adapters/`. Verificato da `tools/import_gate.py`.

**2. Nessun download a runtime.** I pesi dei modelli arrivano dal registry interno con hash verificato. Tre librerie del settore scaricano al primo uso: in un'installazione isolata dalla rete questo significa che il prodotto non parte.

**3. Ogni entità di dominio nasce con un tenant.** L'isolamento è nel data access layer, non nei controller. Non aggiungere un metodo di lettura senza scope «solo per il job notturno»: i job in background sono precisamente il punto in cui l'isolamento salta.

**4. L'audit trail è append-only.** Nessun update, nessun delete. L'unica eccezione è la purga per scadenza, che è a sua volta registrata come evento.

**5. Ogni verdetto porta provenance completa.** Un verdetto senza provenance non è ricostruibile a posteriori.

**6. I pattern che girano su input non fidato usano il motore a tempo lineare.** `compile_linear()`, non `re.compile()`. Lookahead e lookbehind non sono supportati e non sono ammessi — una regola scritta male non deve poter bloccare un worker.

## Aggiungere un validator

1. Implementa `Validator` in `testudo/validators/`, con `spec` completa.
2. **Non dichiarare benchmark che non hai misurato.** Se `benchmark_precision` è valorizzato, `benchmark_dataset` deve indicare il corpus. Un campo vuoto è preferibile a una stima spacciata per misura.
3. Un guasto restituisce `Outcome.ERROR`, non `FAIL`: un validator rotto non è una violazione di policy, e confonderli blocca traffico legittimo durante un incidente.
4. Il campione nei `Finding` è **già mascherato**: finisce nel registro di audit, che è consultabile da più ruoli di quelli autorizzati al dato.
5. Aggiungi casi al corpus di valutazione pertinente, **compresi i negativi difficili**. Un caso che assomiglia a una violazione senza esserlo vale più di dieci positivi ovvi: è quello che determina se il validator verrà disattivato dall'utente.

## Stile

- Commenti e documentazione in italiano, coerentemente con il resto del progetto.
- I commenti spiegano **perché**, non cosa. Se un commento descrive ciò che il codice già dice, va togliuto o riscritto.
- Un difetto corretto merita una nota sulla causa: serve a chi lo incontrerà di nuovo.

## Cosa è dichiaratamente incompleto

Prima di proporre qualcosa di grande, vale la pena sapere cosa è già noto come mancante — è elencato nella sezione «Stato» del README. Contributi in quelle aree sono particolarmente utili, in particolare: migrazioni con Alembic, Row-Level Security su PostgreSQL, validazione in streaming, e la misura dei modelli NER italiani con licenza permissiva sul corpus `pii_it`.
