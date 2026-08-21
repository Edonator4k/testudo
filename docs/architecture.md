# Testudo — Architettura

**Stato:** Fase 2. Input: `docs/component-analysis.md` (validato 2026-08-19).

---

## 1. Il principio che regge tutto

Un fatto scomodo, da cui parte tutto: **il motore di validazione è una commodity**. Presidio è MIT, LLM Guard è MIT, Guardrails è Apache-2.0. Chiunque può installarli in un pomeriggio.

Ma ha stabilito anche un secondo fatto, meno ovvio e più utile: **quel motore è fragile**. Guardrails invia telemetria negli USA di default, ha un hub obbligatorio per l'installazione dei validator, un server sotto licenza Elastic e un'API pre-1.0 che rompe a ogni minor. LLM Guard ha un rischio di manutenzione dopo l'acquisizione di Protect AI.

Da qui discende l'unica decisione architetturale che conta:

> **Il core di dominio non deve sapere che l'upstream esiste.**

Non è purismo da architetto. È la condizione per poter sostituire LLM Guard con altro — o rimuovere Guardrails se la loro licenza cambia ancora — senza toccare policy engine, audit trail e multi-tenancy.

---

## 2. Moduli

```mermaid
graph TB
    subgraph DOMINIO["DOMINIO — zero import upstream"]
        WEB["web/<br/>UI: policy editor, dashboard"]
        API["api/<br/>REST, authn/authz, tenant resolution"]
        CORE["core/<br/>policy engine · audit · tenancy · data access"]
        SPI["spi/<br/>contratto validator + model registry"]
        NATIVE["validators/<br/>validator nativi (CF, P.IVA, IBAN)"]
    end

    subgraph FRONTIERA["FRONTIERA — unico punto di contatto"]
        ADAPTERS["adapters/<br/>presidio · llm_guard · guardrails"]
    end

    subgraph UPSTREAM["UPSTREAM — vendored, pinned, sostituibile"]
        US1["presidio-analyzer (MIT)"]
        US2["llm-guard (MIT)"]
        US3["guardrails-ai (Apache-2.0)"]
    end

    WEB --> API --> CORE --> SPI
    NATIVE -.implementa.-> SPI
    ADAPTERS -.implementa.-> SPI
    ADAPTERS --> US1 & US2 & US3

    style DOMINIO fill:#0f2b46,stroke:#4a90d9,color:#e8f0f8
    style FRONTIERA fill:#4a3410,stroke:#d99a4a,color:#f8f0e8
    style UPSTREAM fill:#2b2b2b,stroke:#888,color:#e8e8e8
```

Il verso delle frecce è la regola: **`core/` dipende da `spi/`, mai da `adapters/`.** Il core conosce un'interfaccia, non un'implementazione. Gli adapter sono iniettati a runtime attraverso il registry.

| Modulo | Proprietà | Regola di dipendenza | Contenuto |
|---|---|---|---|
| `testudo/spi/` | dominio | **zero dipendenze**, solo stdlib + pydantic | Il contratto. Verdetto, provenance, `Validator`, `ModelRegistry`. |
| `testudo/core/` | dominio | può importare solo `spi/` | Policy, tenancy, audit, data access. **Il cuore del progetto.** |
| `testudo/validators/` | dominio | può importare solo `spi/` | Validator nativi. Nessun upstream, nessun modello, nessuna rete. |
| `testudo/adapters/` | frontiera | può importare `spi/` + upstream | Traduzione upstream → SPI. Contiene il debito tecnico. |
| `testudo/api/` | dominio | `core/` + `spi/`; **mai** `adapters/` | HTTP, authn, risoluzione tenant. |
| `testudo/web/` | dominio | consuma solo `api/` | UI. |

Il vincolo è verificato meccanicamente in CI (`tools/import_gate.py`): un import di un pacchetto upstream sotto `core/`, `spi/` o `validators/` **fa fallire la build**. Un principio architetturale che nessuno verifica è un principio che decade al terzo sprint.

---

## 3. L'SPI — l'asset architetturale

Il contratto è in `testudo/spi/contract.py`. Quattro parti:

**1. Input** (`ValidationRequest`) — trasporta il tenant. Non esiste una richiesta senza tenant: il tipo stesso lo impedisce.

**2. Verdetto strutturato** (`Verdict`) — `PASS` / `WARN` / `FAIL` più una severità ortogonale. La separazione è deliberata: *cosa è successo* e *quanto è grave* sono decisioni di due persone diverse. Il validator sa di aver trovato un IBAN; solo la policy del cliente sa se in quel contesto è `CRITICAL` o `INFO`. Fondere i due assi renderebbe il catalogo non riutilizzabile fra clienti.

**3. Spiegazione leggibile** (`explanation`) — destinata al compliance officer, non allo sviluppatore. È ciò che finisce nel report di audit letto da un ispettore.

**4. Provenance** (`Provenance`) — obbligatoria, non opzionale:

| Campo | Perché è nel contratto |
|---|---|
| `validator_id`, `validator_version` | quale regola ha deciso, in quale versione |
| `model_id`, `model_version`, `model_weights_sha256` | quale modello, e la prova crittografica di *quali pesi esatti* |
| `model_license` | risponde in fase di audit senza rileggere il SBOM |
| `latency_ms` | alimenta i benchmark dichiarati nel catalogo |
| `input_sha256` | correlazione senza conservare il payload — vedi §6 |
| `engine` | quale adapter upstream, per il rollback selettivo |

`Provenance` è un modello **frozen**. Un verdetto senza provenance non è ricostruibile a posteriori, quindi non è auditabile: il tipo rende l'errore impossibile, non improbabile.

**Perché è definito qui e non ereditato dall'upstream:** nessun progetto analizzato lega decisione → regola → validator → versione modello → hash dei pesi. Guardrails restituisce un `ValidationResult` senza versione del modello né hash. È il divario che questo contratto colma.

---

## 4. Motivazione della separazione core/adapters

Tre argomenti concreti, tutti emersi dall'analisi di Fase 1:

**Sostituibilità.** LLM Guard ha un rischio di manutenzione. Se la sostituzione richiedesse di toccare il policy engine, il costo sarebbe proibitivo e si resterebbe su una dipendenza non manutenuta — inaccettabile in uno strumento di sicurezza. Con l'adapter, il costo è un file.

**Contenimento del comportamento upstream.** Guardrails ha `enable_metrics = True` di default e un `use_remote_inferencing` che spedisce i prompt del cliente a un endpoint di terzi. L'adapter è l'unico posto dove questi flag possono essere disattivati **a codice** — non affidandosi a un file di configurazione che nessuno garantisce sia presente nel container del cliente. Un test in CI asserisce che restino disattivati.

**Igiene di licenza.** Il confine di modulo coincide col confine di licenza. `THIRD-PARTY-NOTICES` si genera guardando `adapters/` e l'albero delle dipendenze; `core/` non ha attribuzioni da dichiarare perché non tocca codice di terzi. Questo rende la due diligence del cliente una lettura di due directory, non un'archeologia.

---

## 5. Multi-tenancy — applicata al data access

Requisito #4: l'isolamento è nel layer di accesso ai dati, **non nei controller**. La ragione è che i controller si dimenticano; un repository che non compila senza tenant, no.

Tre livelli di difesa:

1. **Tipi** — ogni entità di dominio eredita da `TenantScoped`. Non esiste una `Policy` senza `tenant_id`.
2. **Data access** — `TenantScopedRepository` inietta il predicato di tenant in ogni query. L'API non espone un metodo per interrogare senza scope. Il `TenantContext` è un `ContextVar`: se assente, l'accesso solleva `TenantIsolationError` invece di restituire dati globali. **Il fallimento è chiuso, mai aperto.**
3. **PostgreSQL Row-Level Security** — rete di sicurezza contro un bug nel livello 2. Difesa in profondità: se il livello 2 sbaglia, il database rifiuta comunque.

Il livello 3 non sostituisce il 2: RLS da solo non protegge dai job in background che girano come superuser.

---

## 6. Audit trail append-only

`core/audit.py`. Proprietà:

- **Append-only per costruzione** — nessun metodo di update o delete nel repository. La tabella ha una revoca esplicita di `UPDATE`/`DELETE` a livello di grant PostgreSQL.
- **Catena di hash** — ogni evento include `prev_hash`; la catena è verificabile end-to-end. Rende una manomissione rilevabile, non impossibile: è il livello di garanzia difendibile senza hardware dedicato, e va dichiarato onestamente al cliente in questi termini.
- **Retention configurabile per tenant** — obbligo GDPR di limitazione della conservazione contro obbligo di conservazione dei registri. La cancellazione per scadenza è l'unica operazione non-append ammessa, tracciata a sua volta come evento di audit.
- **Nessun payload in chiaro** — si conserva `input_sha256`, non il prompt. Un cliente bancario non accetterà un audit trail che duplica i dati dei clienti finali in un secondo datastore. La conservazione opzionale del payload è una scelta del tenant, esplicita e disattivata di default.

---

## 7. Model registry — nessun download a runtime

Requisito #3. Tre dei componenti analizzati scaricano pesi al primo uso; in un'installazione air-gapped questo è un difetto bloccante.

`spi/models.py` definisce `ModelRegistry`: risolve un `ModelRef` in un percorso locale **verificando lo SHA-256** prima di restituirlo. Se l'hash non corrisponde, solleva. Se il modello non è presente localmente, solleva — non scarica.

L'implementazione iniziale è un mock (`InMemoryModelRegistry`); la produzione userà artefatti OCI via ORAS, materializzati a build time nell'immagine. L'astrazione esiste dal primo commit perché aggiungerla dopo significherebbe riscrivere ogni adapter.

Il registry porta i cinque attributi obbligatori stabiliti in Fase 1 §5 — `licenza_pesi`, `licenza_codice_inferenza`, `provenienza_dati_training`, `hash_pesi`, `data_verifica`. **Un modello senza questi campi non è promuovibile in produzione**, e il tipo `ModelCard` lo impone.

---

## 8. Punti di estensione

| Punto | Come si estende | Chi lo usa |
|---|---|---|
| Nuovo validator nativo | implementa `Validator`, registra in `ValidatorRegistry` | noi (roadmap italiana) |
| Nuovo motore upstream | nuovo adapter in `adapters/` | noi, in caso di sostituzione |
| Nuovo recognizer PII | `PiiRecognizer` in `validators/` | noi, e in V2 i clienti |
| Backend model registry | implementa `ModelRegistry` | on-prem cliente vs SaaS |
| Sink di audit | implementa `AuditSink` | export SIEM del cliente |
| Tipo di regola nella policy | nuovo `RuleKind` | roadmap prodotto |

Le estensioni esposte all'utilizzatore sono deliberatamente limitate a recognizer e sink. Un SDK di validator arbitrari significherebbe eseguire codice non fidato nello stesso processo: va affrontato con un modello di sandboxing, non concesso per comodità. Le regole dichiarative (`validators/declarative.py`) coprono la maggior parte dei casi senza quel rischio.

---

## 9. Cosa è deliberatamente rinviato

Marcato `TODO` nel codice, non implementato in silenzio:

- Persistenza reale (SQLAlchemy + Alembic + RLS) — lo scaffold usa repository in-memory con la **stessa** interfaccia.
- Model registry OCI — mock in-memory.
- Integrazione Keycloak — l'API usa un resolver di tenant fittizio con lo stesso contratto.
- Adapter LLM Guard e Guardrails — presenti come struttura con i kill-switch di rete già scritti, inferenza non collegata.
- UI web — solo il contratto API.

Il criterio: **i contratti sono reali, le implementazioni sono rinviate.** Un contratto sbagliato costa una riscrittura; un'implementazione rinviata costa uno sprint.
