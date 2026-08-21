# adapters/ — frontiera verso l'upstream

Unico punto del codebase autorizzato a importare librerie upstream di validazione.

**Regole vincolanti:**

1. Un adapter traduce da upstream verso SPI. Non contiene logica di dominio: policy, tenancy e audit stanno in `core/`.
2. Un adapter non solleva eccezioni verso il core: traduce i guasti in `Outcome.ERROR`. Un motore rotto non e' una violazione di policy.
3. Un adapter popola sempre la provenance completa, inclusa `engine_version` — serve per il rollback selettivo di un singolo motore.
4. Ogni adapter disattiva **a codice** i comportamenti di rete dell'upstream. Non si delega a file di configurazione: nell'immagine del cliente potrebbero non esserci.
5. Ogni dipendenza upstream e' pinnata a versione esatta. Un `>=` qui e' un incidente in attesa: `guardrails-ai` e' pre-1.0 e rompe a ogni minor.

**Perche' esiste questo confine** — `docs/architecture.md` §4. In breve: LLM Guard ha un rischio di manutenzione, Guardrails ha un'API pre-1.0 e un server sotto licenza Elastic. Il core deve sopravvivere alla sostituzione di entrambi.
