# Segnalazione di vulnerabilità

Testudo è uno strumento di sicurezza: un difetto qui può rendere inefficaci i controlli di chi lo usa, senza che se ne accorga. Le segnalazioni sono benvenute e trattate con priorità.

## Come segnalare

**Non aprire una issue pubblica** per una vulnerabilità sfruttabile. Usa la funzione *Report a vulnerability* nella scheda Security della repository, che apre un canale privato.

Nella segnalazione è utile indicare: versione o commit, configurazione minima per riprodurre, e — se lo hai — l'impatto concreto piuttosto che la sola classe di difetto.

## Cosa consideriamo una vulnerabilità

| Classe | Esempio |
|---|---|
| **Aggiramento dei controlli** | un contenuto che raggiunge il modello nonostante una regola con azione `block` |
| **Fuga fra tenant** | dati o configurazione di un tenant visibili a un altro |
| **Esfiltrazione di dati** | traffico in uscita non previsto, telemetria non disattivata, credenziali in un log |
| **Registro di audit alterabile** | una decisione modificabile o cancellabile senza che la catena di hash lo riveli |
| **Denial of service tramite regola** | una regola definita dall'utente che consuma risorse senza limite |
| **Dati in chiaro dove non dovrebbero** | un valore sensibile non mascherato nel registro o nei report esportati |

## Cosa non è una vulnerabilità

Alcuni limiti sono **dichiarati e intenzionali**. Segnalarli è utile come contributo, non come vulnerabilità:

- **Il rilevamento di prompt injection non è semantico.** Riconosce formulazioni documentate e non generalizza: una parafrasi nuova non viene rilevata, e un test lo fissa deliberatamente. Vedi `benchmarks/prompt_injection.json`.
- **Il rilevamento di dati personali non copre le entità non strutturate.** Nomi, indirizzi, date e luoghi di nascita non sono riconosciuti: richiedono un modello NER che non è attivo. La misura è in `benchmarks/pii_it/RISULTATI.md`.
- **La catena di hash rende una manomissione rilevabile, non impossibile.** Chi controlla il database può ricalcolare l'intera catena. L'immutabilità forte richiede storage WORM o notarizzazione esterna.
- **Lo stato di interruzione del turno è in memoria** e non si propaga fra repliche.
- **Le risposte in streaming non sono supportate** e vengono rifiutate con un errore esplicito. Non sono inoltrate senza controlli.
- **Un endpoint configurato con `upstream_auth: none`** non autentica verso il modello: è previsto per reti interne e la responsabilità della segregazione è del deployment.

Se pensi che uno di questi limiti sia sfruttabile in un modo non descritto qui, è una segnalazione valida: la distinzione sta nel fatto che il limite sia noto, non nel fatto che sia scritto.

## Ambito

Riguarda il codice in questa repository. Le vulnerabilità nelle librerie di terze parti vanno segnalate ai rispettivi progetti; se una di esse ha impatto sull'uso che ne facciamo qui, la segnalazione è comunque utile.
