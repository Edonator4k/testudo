# vendor/ — codice upstream vendorizzato

Directory attualmente **vuota di codice**: nello scaffold nessun file upstream e' vendorizzato. La struttura esiste dal primo commit perche' il momento in cui serve vendorizzare e' tipicamente un incidente, e non e' il momento per inventare una procedura.

## Quando vendorizzare

Solo per i componenti classificati **ADATTA** in `docs/component-analysis.md`, e solo quando serve una patch che l'upstream non ha ancora rilasciato.

**Non forkiamo il catalogo di validator upstream.** Il costo di manutenzione supera il valore, e la perdita delle patch di sicurezza upstream e' un rischio inaccettabile su un prodotto venduto con SLA.

## Procedura obbligatoria (Apache-2.0 §4(b))

1. Copiare il file mantenendo intestazione di copyright e licenza originali.
2. Aggiungere in cima al file:
   ```
   # MODIFICATO DA TESTUDO S.R.L. IL <data>
   # Modifica: <descrizione in una riga>
   # File originale: <url> @ <commit>
   ```
3. Descrivere la modifica in `MODIFICATIONS.md`.
4. Eseguire `python tools/vendor_drift.py --update`.

Il passo 3 e' verificato in CI: un file modificato senza voce corrispondente fa fallire la build. E' l'obbligo Apache-2.0 che si viola piu' facilmente — con un `sed` fatto in fretta durante un incidente in produzione.
