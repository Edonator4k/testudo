# Corpus `pii_it` v1 — risultati della prima misura

**Data:** 2026-08-20 · **Riproduce con:** `python tools/benchmark_pii.py`

## Il risultato in una riga

**Gli identificativi strutturati sono risolti in modo deterministico e perfetto; tutto ciò che manca richiede comprensione del testo.** Il divario non è distribuito: è concentrato interamente in quattro categorie.

## Per entità

| Categoria | Attese | Precision | Richiamo | Stato |
|---|---:|---:|---:|---|
| `IT_CODICE_FISCALE` | 11 | 1,00 | 1,00 | coperta |
| `IBAN` | 6 | 1,00 | 1,00 | coperta |
| `IT_PARTITA_IVA` | 3 | 1,00 | 1,00 | coperta |
| `CREDIT_CARD` | 4 | 1,00 | 1,00 | coperta |
| `EMAIL` | 7 | 1,00 | 1,00 | coperta |
| `IT_PHONE` | 8 | 1,00 | 1,00 | coperta (euristica) |
| `PERSON` | 29 | 0,00 | 0,00 | **non coperta** |
| `ADDRESS` | 12 | 0,00 | 0,00 | **non coperta** |
| `BIRTH_DATE` | 8 | 0,00 | 0,00 | **non coperta** |
| `BIRTH_PLACE` | 7 | 0,00 | 0,00 | **non coperta** |

## Per documento

| | Valore | Lettura |
|---|---:|---|
| Precision | **1,000** | zero falsi positivi sui 50 negativi difficili |
| Richiamo | **0,622** | 17 documenti su 45 contengono dati personali che non rileviamo |
| Latenza p95 | 0,073 ms | cinque validator per documento |

I 17 documenti mancati contengono **esclusivamente** nomi, indirizzi, date e luoghi di nascita. Nessuno è un identificativo strutturato sfuggito.

## Due difetti che il corpus ha trovato

Entrambi invisibili ai test unitari precedenti, perché quei test usavano frasi costruite intorno al pattern invece che testo realistico.

**1. Un numero di telefono a fine frase non veniva mai rilevato.** Il lookahead `(?![\d.])` escludeva il punto per non catturare i decimali, e con esso ogni numero seguito da punto — cioè la posizione in cui un numero di telefono si trova quasi sempre. Sei mancati su otto, tutti per questa sola causa. Il validator è stato riscritto senza lookaround, che tra l'altro **non sono supportati da RE2**: violava la stessa regola che imponiamo alle regole scritte dal cliente.

**2. Un codice di tracciatura logistica veniva segnalato come carta di pagamento.** Molti codici logistici usano Luhn come cifra di controllo, quindi il solo checksum non basta: ora si verifica anche la fascia di circuito. Un numero che non ricade in nessuna non è una carta, per quanto il checksum torni.

Il corpus ha inoltre intercettato meccanicamente cinque codici fiscali che avevo scritto a mano con carattere di controllo errato, e una carta American Express annotata con 16 cifre invece di 15.

## Cosa dice per la decisione sui modelli

La domanda era se serva mettere a punto un modello. La misura risponde con precisione:

- **Non serve** per gli identificativi strutturati. Un modello farebbe peggio del checksum, non meglio, e a un costo di latenza tre ordini di grandezza superiore.
- **Serve** per nomi, indirizzi, date e luoghi di nascita — cioè per un NER italiano. È l'unico divario, ed è il 37,8% dei documenti.

Il passo successivo non è addestrare: è **misurare i modelli NER italiani con licenza pulita** già identificati (`osiria/bert-italian-cased-ner`, Apache-2.0; `dbmdz/bert-base-italian-xxl-cased`, MIT) su questo stesso corpus. Se coprono il divario, il fine-tuning non serve. Se non lo coprono, ora sappiamo esattamente su quali categorie e con quale scarto — cioè cosa etichettare, invece di etichettare alla cieca.

## Limiti

Corpus **interno**, scritto dagli stessi autori dei validator: misura la copertura sulle formulazioni previste, non l'accuratezza sul traffico reale di un cliente. Nessuna doppia annotazione eseguita, quindi l'accordo fra annotatori non è misurato e non si sa quanto rumore contengano le etichette. Il materiale di dominio è imitato, non raccolto.

95 casi sono **sotto la soglia** per sostenere un'affermazione contrattuale. I numeri sopra vanno citati sempre con nome e versione del corpus, mai da soli.
