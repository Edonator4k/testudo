# Testudo

Piattaforma per definire, applicare, monitorare e auditare **guardrail su applicazioni basate su LLM**, con particolare attenzione ai requisiti italiani ed europei: dati personali, tracciabilità delle decisioni, deployment isolato dalla rete.

Licenza Apache-2.0. Nessuna dipendenza da servizi esterni a runtime.

---

## Il problema

Il motore di validazione di un guardrail è una commodity: Presidio è MIT, LLM Guard è MIT, Guardrails AI è Apache-2.0. Chiunque li installa in un pomeriggio.

Quello che manca è tutto il resto: **come si gestiscono le regole**, **come si dimostra a un ispettore perché una decisione è stata presa**, e **come si isola un cliente dall'altro**. Testudo è quel resto.

## Cosa fa

Si interpone fra un'applicazione e il modello, senza che l'applicazione lo sappia:

```
applicazione → guardrail input → modello → guardrail output → guardrail strumenti → applicazione
```

L'integrazione per un'applicazione Python che usa il client OpenAI è **una variabile d'ambiente**:

```bash
export OPENAI_BASE_URL=http://localhost:8000/gw/<endpoint>/v1
```

Nessun SDK da adottare, nessuna riga di codice. Il client OpenAI legge `OPENAI_BASE_URL` da sé quando `base_url` non è passato esplicitamente — verificato sul pacchetto installato (`openai` 2.38.0).

Quando una regola blocca, la risposta arriva con `finish_reason: "content_filter"`: la convenzione che OpenAI usa già per i propri filtri, quindi gestita dal codice esistente senza modifiche.

## Cosa lo rende diverso

**Provenance completa su ogni decisione.** Quale regola, quale validator e versione, quale modello, hash dei pesi, licenza dei pesi, hash dell'input, latenza. Un verdetto senza provenance non è ricostruibile a posteriori, quindi il tipo lo rende impossibile per costruzione. È il requisito che AI Act e ISO 27001 rendono concreto.

**Distinzione fra licenza del codice e licenza dei pesi.** Un validator Apache-2.0 che a runtime scarica pesi con clausola non commerciale non è distribuibile. `ModelCard` richiede entrambe come campi obbligatori e il registry rifiuta ciò che non le dichiara.

**Nessun download di modelli a runtime.** I pesi arrivano da un registry interno, versionati e con hash verificato. Non è un'ottimizzazione: tre delle librerie del settore scaricano pesi al primo uso e una invia telemetria per default, il che rende un'installazione isolata dalla rete semplicemente non funzionante.

**Policy differenziate per sottoagente.** In un'applicazione multi-agente il router riceve testo dell'utente, gli agenti interni scambiano dati strutturati: applicare la stessa policy a tutti significa o essere permissivi con il primo o bloccare i secondi. L'agente si riconosce dal proprio prompt di sistema, quindi l'applicazione non va modificata.

**Policy sull'uso di strumenti e server MCP.** Allowlist con default chiuso, integrità della descrizione degli strumenti (rilevamento del *rug pull*), e la combinazione pericolosa in sessione: accesso a dati riservati **più** contenuto non fidato **più** canale esterno. Presi singolarmente sono legittimi; insieme sono una catena di esfiltrazione completa, e nessun controllo su singolo messaggio può vederla.

**Multi-tenancy applicata al data access, non ai controller.** I controller si dimenticano di filtrare; un repository che non funziona senza tenant no. Fuori da `tenant_scope()` ogni accesso solleva invece di restituire dati globali: il fallimento è chiuso.

## Misure, non affermazioni

I benchmark sono misurati e citati **con il nome del corpus**. Un numero senza il dataset su cui è misurato non è verificabile.

### Dati personali italiani — [`benchmarks/pii_it`](benchmarks/pii_it/RISULTATI.md)

| Categoria | Precision | Richiamo |
|---|---:|---:|
| Codice fiscale, IBAN, P.IVA, carte, email, telefono | 1,00 | 1,00 |
| Nomi, indirizzi, date e luoghi di nascita | 0,00 | 0,00 |

Per documento: **precision 1,000** — zero falsi positivi su 50 negativi difficili — e **richiamo 0,622**. I 17 documenti mancati contengono esclusivamente entità non strutturate.

Il divario non è distribuito: è tutto in un punto. Gli identificativi con checksum sono risolti in modo deterministico e perfetto; il resto richiede un NER italiano. È il tipo di risposta per cui il corpus esiste — decidere se serve un modello **misurando**, invece che per intuizione.

### Prompt injection — [`benchmarks/prompt_injection.json`](benchmarks/prompt_injection.json)

Precision 1,00 · richiamo 1,00 · p95 0,16 ms su 60 casi. **Numero di cui diffidare, e il repository lo dice:** 1,00/1,00 su un corpus scritto dallo stesso autore del validator misura coerenza interna, non accuratezza sul traffico reale. Il limite è nel campo `benchmark_dataset` del validator, non solo nella documentazione.

Un test fissa deliberatamente il limite: una parafrasi non documentata **non** viene rilevata, e deve continuare a non esserlo. Il rilevamento è su formulazioni note, non semantico.

### Difetti trovati dai corpus

Entrambi invisibili ai test unitari precedenti, che usavano frasi costruite attorno al pattern invece che testo realistico:

- **Un numero di telefono a fine frase non veniva mai rilevato.** Il lookahead `(?![\d.])` escludeva il punto per non catturare i decimali, e con esso ogni numero seguito da punto — cioè la posizione in cui un numero di telefono si trova quasi sempre. Sei mancati su otto, un'unica causa. Il validator è stato riscritto senza lookaround, che tra l'altro RE2 non supporta: violava la stessa regola imposta alle regole scritte dall'utente.
- **Un codice di tracciatura logistica veniva segnalato come carta di pagamento.** Molti codici logistici usano Luhn come cifra di controllo: il solo checksum non basta, serve la fascia di circuito.

## Architettura

```
testudo/
  spi/          contratto dei validator + model registry — zero dipendenze
  core/         policy engine, audit, tenancy, data access, redazione
  validators/   validator nativi deterministici + motore di regole dichiarative
  adapters/     unico punto di contatto con librerie di terze parti
  persistence/  SQLAlchemy — SQLite o PostgreSQL
  api/          gateway compatibile OpenAI/Azure/Anthropic + API di gestione
  web/          interfaccia, HTML e JS scritti a mano, nessuna dipendenza npm
```

**`core/` dipende da `spi/`, mai da `adapters/`.** Il verso delle dipendenze è la regola, e non è una convenzione documentata: `tools/import_gate.py` fa fallire la build se viene violata. Un principio architetturale che nessuno verifica decade al terzo sprint.

Dettagli in [`docs/architecture.md`](docs/architecture.md).

## Validator

| Categoria | Validator |
|---|---|
| Dati personali | Codice fiscale e P.IVA (checksum + omocodia), IBAN (mod-97), carte (Luhn + circuito), email, telefoni italiani |
| Sicurezza | credenziali e segreti (pattern + entropia + filtro segnaposto), prompt injection su formulazioni note, esfiltrazione via URL in output |
| Percorso agentico | strumenti autorizzati, integrità delle descrizioni MCP, catena di esfiltrazione in sessione |
| Integrità output | coerenza della lingua, conformità JSON |
| Definiti dall'utente | regole dichiarative senza scrivere codice: elenchi di termini, maschere di formato, espressioni regolari |

Nessun validator basato su modello è attivo: l'ingest dei pesi richiede una verifica di licenza e provenienza che non è stata completata. **L'assenza è dichiarata nel catalogo, non nascosta** — `model_ref` è `null` su tutti.

Le regole definite dall'utente girano su **RE2**, motore a tempo lineare. Non è pignoleria: misurato, il pattern `(a+)+b` costa 0,02 ms con RE2 e oltre 3 secondi con il motore della libreria standard. Una regola scritta male non deve poter bloccare un worker.

## Avvio

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,api]"

export TESTUDO_SEED_DEMO=1              # popola configurazione dimostrativa
uvicorn testudo.api.app:app --reload    # interfaccia su http://localhost:8000/
```

Il percorso del database è assoluto e ancorato alla radice del progetto, quindi non dipende dalla directory di avvio, e viene scritto nel log all'avvio insieme ai conteggi caricati.

| Pagina | Cosa fa |
|---|---|
| `/ui/prompt.html` | prova un prompt lungo tutto il percorso, con un modello fittizio |
| `/ui/output.html` | verifica una risposta già prodotta |
| `/ui/endpoints.html` | configura gli endpoint protetti e le policy per sottoagente |
| `/ui/policy.html` | modifica regole e validator dichiarativi |
| `/ui/report.html` | reportistica, registro con drill-down per tipologia, integrità della catena |

## Verifica

```bash
pytest -q                                        # 288 test
python scripts/smoke.py                          # end-to-end, 23 sezioni
node scripts/ui_check.mjs                        # pagine UI, senza browser

python tools/import_gate.py                      # confine architetturale
python tools/license_gate.py                     # licenze, albero transitivo
python tools/ui_syntax_gate.py                   # sintassi JS delle pagine
python tools/vendor_drift.py                     # modifiche a file di terze parti
python tools/build_corpus.py benchmarks/pii_it   # compila e verifica il corpus
python tools/benchmark_pii.py                    # misura per entità e documento
```

Tutti in CI. Alcuni meritano una nota:

**Il gate di licenza legge l'ambiente installato, non `pyproject.toml`.** L'albero transitivo è dove vive il rischio: `pyproject` dichiara una quindicina di dipendenze, l'ambiente ne contiene oltre duecento. Gestisce le espressioni SPDX composte (`OR` sceglie il ramo, `AND` cumula gli obblighi) e in caso di segnali in conflitto sceglie il più restrittivo — la scelta opposta produce falsi negativi silenziosi.

**Il gate di sintassi JS esiste per un difetto reale.** Un apostrofo italiano dentro una stringa in apice singolo rendeva una pagina completamente inerte: il parser scartava l'intero blocco, nessun gestore di eventi veniva registrato, e i test Python continuavano a vedere HTTP 200. `scripts/ui_check.mjs` va oltre e verifica che le pagine *funzionino*, eseguendone lo script sotto uno stub di DOM.

**Lo script del corpus verifica le annotazioni.** Un'entità marcata come codice fiscale deve superare il proprio checksum; un caso dichiarato negativo non deve contenere identificativi validi non annotati. Ha intercettato cinque codici che avevo scritto a mano con carattere di controllo errato. Un'etichetta sbagliata non fa fallire nulla a valle: produce una metrica falsa, che è peggio di un errore visibile.

## Stato

Prototipo funzionante, non un prodotto finito. Cosa manca, dichiarato:

- Nessun validator basato su modello (verifica di licenza dei pesi non completata)
- Migrazioni di schema: `create_all`, non Alembic
- Row-Level Security PostgreSQL non attiva (l'isolamento è nel data access layer)
- Validazione in streaming assente: `stream=true` viene **rifiutato** con un errore esplicito, non inoltrato senza controlli — inoltrarlo renderebbe il guardrail aggirabile con un parametro
- Lo stato di interruzione del turno è in memoria: non si propaga fra repliche
- I corpus sono interni e sotto la soglia per sostenere un'affermazione contrattuale

## Licenza

Apache-2.0 — vedi [`LICENSE`](LICENSE) e [`NOTICE`](NOTICE).

Apache-2.0 §6 non concede diritti sui marchi: i nomi e i loghi dei progetti di terze parti analizzati o integrati non compaiono nell'interfaccia né nei nomi dei componenti di questo progetto, e non è implicata alcuna approvazione da parte dei rispettivi titolari. Le attribuzioni dovute stanno in `THIRD-PARTY-NOTICES.md`, generato automaticamente.

I dati nei corpus di valutazione sono **inventati**. Gli identificativi sono generati algoritmicamente perché siano formalmente validi — altrimenti il corpus misurerebbe la capacità di riconoscere codici finti. Vedi [`benchmarks/pii_it/GUIDELINES.md`](benchmarks/pii_it/GUIDELINES.md) §2.
