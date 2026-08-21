# Testudo — Compliance delle licenze

**Stato:** Fase 2. Base fattuale: `docs/component-analysis.md`, verifiche del 2026-08-19.
**Perché esiste:** il progetto è distribuito con licenza Apache-2.0 e include componenti di terze parti. Mantenere l'albero delle dipendenze compatibile con quella licenza, e assolvere agli obblighi di attribuzione, richiede controlli automatici — non buone intenzioni.

---

## 1. Allowlist

Sono ammesse **solo** queste licenze, per l'albero completo delle dipendenze (dirette e transitive). Fonte di verità eseguibile: `tools/license_allowlist.toml`.

| SPDX ID | Obblighi che ci restano | Note |
|---|---|---|
| `MIT` | copia della licenza + copyright notice | preferita |
| `BSD-2-Clause`, `BSD-3-Clause` | idem, + no-endorsement (3-Clause) | |
| `Apache-2.0` | licenza, copyright, **dichiarazione delle modifiche** (§4b), NOTICE se presente (§4d) | vedi §3 |
| `ISC` | copia della licenza | |
| `PostgreSQL` | copia della licenza | PostgreSQL, pgvector |
| `Python-2.0`, `PSF-2.0` | copia della licenza | stdlib e derivati |
| `Unlicense`, `CC0-1.0` | nessuno | ammesse ma segnalate: assenza di clausola brevetti |
| `MPL-2.0` | copyleft **per-file** | ⚠️ **ammessa solo se non modificata e usata non modificata.** Ogni uso richiede approvazione esplicita, registrata in `open-questions.md`. |

### Vietate — la build fallisce

`AGPL-*` · `GPL-*` · `LGPL-*` (se linkata staticamente) · `SSPL-*` · `BUSL-*` / `BSL-*` · `Elastic-2.0` e derivate · `FSL-*` · `CC-BY-NC-*` e ogni clausola non commerciale · `CC-BY-SA-*` sui pesi dei modelli · `WTFPL` (permissiva ma priva di clausole di garanzia e brevetto: rifiutata da molte allowlist enterprise) · `NOASSERTION` / licenza non determinabile.

**`NOASSERTION` è trattata come vietata, non come sconosciuta.** Una dipendenza di cui non sappiamo dire la licenza è, in due diligence, indistinguibile da una dipendenza con licenza incompatibile.

### Deroghe

Nessuna deroga automatica. Una deroga richiede una riga in `tools/license_allowlist.toml` sotto `[exceptions]` con: pacchetto, versione esatta, licenza, motivazione, **nome di chi l'ha approvata** e data di scadenza. Le deroghe scadono: alla data indicata il gate torna a fallire. Una deroga permanente è un blocker non affrontato.

---

## 2. Perché il gate guarda l'ambiente installato

`tools/license_gate.py` non legge `pyproject.toml`. Legge i metadata dei pacchetti **effettivamente installati** via `importlib.metadata`.

La ragione è che l'albero transitivo è il rischio reale. `pyproject.toml` dichiara ~15 dipendenze; l'ambiente installato ne contiene ~200. Il caso concreto identificato in Fase 1: `python-Levenshtein` è **GPL-2.0-or-later** ed entra facilmente come dipendenza indiretta di librerie di fuzzy matching. Un gate che legge solo le dipendenze dirette non lo vede mai.

Ordine di risoluzione della licenza per ciascun pacchetto:

1. `License-Expression` (PEP 639) — autorevole quando presente
2. classifier `License :: OSI Approved :: ...`
3. campo `License` free-form — normalizzato con euristiche
4. altrimenti → **`NOASSERTION` → build fallita**

Il punto 3 è euristico e va detto apertamente: i metadata PyPI sono notoriamente sporchi (esempio verificato in Fase 1: `fastembed` dichiara "Apache License" nel campo `License` ma il classifier dice `Other/Proprietary License`). Quando i segnali sono in conflitto, il gate **sceglie il più restrittivo** e segnala il conflitto. Non è pedanteria: la scelta opposta produce falsi negativi silenziosi, che è esattamente ciò che il gate deve impedire.

**Limite noto:** il gate copre l'ecosistema Python. Le dipendenze npm della UI richiedono un gate parallelo (`license-checker` o equivalente) e le immagini di base dei container sono coperte da Syft. Entrambi sono in `open-questions.md` come lavoro pianificato, non come copertura implicita.

---

## 3. Obblighi Apache-2.0 — cosa dobbiamo effettivamente fare

Apache-2.0 è la licenza più permissiva **con obblighi non banali** nel nostro perimetro. Quattro, in ordine di probabilità di essere violati:

**§4(b) — dichiarare le modifiche.** *"You must cause any modified files to carry prominent notices stating that You changed the files."* Riguarda ogni file upstream che vendorizziamo e tocchiamo. Adempimento: `vendor/MODIFICATIONS.md` più un header in ogni file modificato. Verifica in CI: `tools/vendor_drift.py` confronta l'hash di ogni file vendorizzato con `vendor/manifest.json`; se un file è cambiato senza una voce corrispondente in `MODIFICATIONS.md`, la build fallisce. **È l'obbligo che si viola più facilmente**, perché si viola con un `sed` fatto in fretta durante un incidente in produzione.

**§4(a) — trasmettere la licenza.** Copia integrale del testo in `THIRD-PARTY-NOTICES.md`, distribuito con ogni artefatto (container, tarball on-prem).

**§4(d) — propagare il NOTICE.** Si applica **solo se** l'upstream pubblica un file NOTICE. Verificato il 2026-08-19: né `guardrails` né `NeMo-Guardrails` ne hanno uno (HTTP 404 su entrambi). L'obbligo quindi non scatta per loro, ma va ri-verificato a ogni bump di versione — `tools/generate_notices.py` controlla la presenza del file a ogni build invece di fidarsi della verifica di oggi.

**§6 — nessun diritto sul marchio.** Vedi §5.

---

## 4. Procedura SBOM

Ad ogni build, non a ogni release. Una SBOM prodotta solo alle release non descrive l'artefatto che il cliente sta effettivamente eseguendo.

```
1. cyclonedx-py environment  →  sbom/base.json      (dipendenze Python, albero completo)
2. syft <immagine>           →  sbom/container.json (OS, binari di sistema, layer di base)
3. tools/sbom_models.py      →  sbom/testudo.json   (merge + inserimento dei modelli ML)
```

**Il passo 3 è quello che i concorrenti non fanno.** Un SBOM che elenca `transformers==4.51.3` ma non i pesi che quella libreria carica descrive metà del sistema — e per un prodotto di AI governance è la metà sbagliata. Ogni modello entra come componente CycloneDX di tipo `machine-learning-model` con:

- `purl` verso il registry interno, non verso Hugging Face
- `hashes`: SHA-256 dei pesi — la stessa prova crittografica che compare nella provenance del verdetto
- `licenses`: la licenza **dei pesi**, distinta da quella del codice di inferenza
- proprietà `testudo:training_data_provenance` e `testudo:license_verified_at`

Il collegamento fra SBOM e audit trail è deliberato: un ispettore può prendere l'hash da un verdetto in produzione, cercarlo nel SBOM e ottenere licenza e provenienza del modello che ha prodotto quella decisione. **È questa catena che si vende, non il singolo documento.**

Formato: **CycloneDX 1.6 JSON**. Motivazione: supporto nativo per i componenti ML, che SPDX ha aggiunto più tardi e con adozione minore fra i tool.

Conservazione: ogni SBOM è archiviata per versione rilasciata per tutta la durata del supporto contrattuale. Un cliente in due diligence chiede la SBOM della versione che ha installato, non dell'ultima.

---

## 5. Marchi — vincolo operativo

Apache-2.0 §6 esclude esplicitamente i diritti sui marchi; MIT tace, e il silenzio non è un permesso.

- Nella UI, nella documentazione e nei nomi dei componenti di questo progetto non compaiono "Guardrails AI", "NeMo", "NVIDIA", "LLM Guard", "Protect AI", "Presidio", "Microsoft", né i loro loghi.
- Nessun claim di endorsement, partnership o compatibilità ufficiale.
- I validator hanno nomi neutri e descrittivi: `testudo.pii.it_codice_fiscale`, mai `testudo.presidio_wrapper`.
- `THIRD-PARTY-NOTICES` e SBOM sono documenti legali di attribuzione, **non** materiale di marketing. L'attribuzione è dovuta; l'uso del marchio non è concesso. La distinzione va spiegata al marketing una volta, per iscritto.

---

## 6. Rischi aperti

| # | Rischio | Perché conta | Mitigazione in essere |
|---|---|---|---|
| R1 | **Re-licensing upstream** | Fra i componenti analizzati, Redis, Elasticsearch, Sentry e HashiCorp hanno tutti cambiato licenza *dopo* l'adozione di massa. Il prossimo lo scopriremo dal gate o dal cliente. | Gate su ogni build + revisione pianificata prima di ogni release maggiore |
| R2 | **Licenza dei pesi ≠ licenza del codice** | Il rischio più facile da non vedere: un validator Apache-2.0 che a runtime carica pesi con clausola non commerciale non è distribuibile. | Campo obbligatorio in `ModelCard`; il gate rifiuta i modelli senza licenza dichiarata |
| R3 | **Provenienza dei dati di training** | Livello ancora sotto R2: pesi MIT possono derivare da dati con DUA restrittivo (`obi/deid_roberta_i2b2`). Espone a indennizzo verso il cliente. | Campo obbligatorio, **ma il valore è dichiarato dall'upstream, non verificato da noi.** Distinzione da riflettere nel contratto → `open-questions.md` |
| R4 | **Metadata PyPI inaffidabili** | Il gate può classificare male una licenza per colpa di metadata sbagliati a monte. | Scelta del segnale più restrittivo in caso di conflitto + revisione manuale annuale del top-50 delle dipendenze |
| R5 | **Copertura non-Python** | npm e immagini di base non sono coperte dal gate Python. | Syft copre i container; gate npm pianificato → `open-questions.md` |
| R6 | **Deroghe che diventano permanenti** | Il modo normale in cui un'allowlist muore. | Le deroghe hanno data di scadenza, dopo la quale il gate torna a fallire |
| R7 | **Licenze duali e directory `ee/`** | Langfuse è MIT *eccetto* `ee/`. Un `git clone` completo in un'immagine che spediamo al cliente sarebbe una violazione, e il gate a livello di pacchetto non la vedrebbe. | Componenti a licenza mista esclusi dal perimetro (Fase 1 §1.1) |

---

## 7. Cosa NON è una difesa

Registrato qui perché la domanda si ripresenterà a ogni revisione di budget:

- **L'offuscamento del codice non protegge il Python.** Bytecode e offuscatori sono reversibili con sforzo modesto. Spendere in offuscamento compra la sensazione della protezione, non la protezione.
- Le difese reali sono: **SaaS** (il codice non lascia la nostra infrastruttura) e, per l'on-premise, **container da registry privato con licenze firmate crittograficamente** più tutele contrattuali.
- La licenza firmata va verificata **all'avvio e periodicamente**, con fallimento graduale (grace period, poi funzionalità ridotta) e non con un blocco immediato: un blocco secco in produzione presso una banca è un incidente di cui risponderemmo noi, non il cliente.
