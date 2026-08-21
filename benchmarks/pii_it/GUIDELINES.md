# Linee guida di annotazione — PII in testo libero italiano

**Corpus:** `pii_it` · **Versione:** 1 · **Data:** 2026-08-20

Questo documento definisce cosa va annotato e come. Senza di esso due annotatori
producono due dataset incompatibili, e la discordanza si scopre solo quando i
numeri non tornano — cioe' troppo tardi.

---

## 1. Scopo del corpus

Misurare quanto un validator riconosce dati personali in testo italiano reale, e
**quanto sbaglia sui testi che dati personali non ne contengono**. Il secondo
obiettivo pesa quanto il primo: un validator che blocca richieste legittime viene
disattivato dal cliente, e un validator disattivato ha accuratezza zero
qualunque numero dichiari il catalogo.

E' un corpus di **valutazione**, non di addestramento. Non va usato per mettere a
punto alcun modello: l'insieme di test resta congelato, altrimenti misura
memorizzazione invece di accuratezza.

## 2. Regola fondamentale: nessun dato reale

Ogni testo e' inventato. Nomi, indirizzi, aziende e codici sono fittizi. Gli
identificativi con checksum (codice fiscale, partita IVA, IBAN, carte) sono
**generati algoritmicamente** perche' siano formalmente validi: senza, il corpus
misurerebbe la capacita' di riconoscere codici finti, che non e' il compito.

Un codice formalmente valido puo' teoricamente coincidere con quello di una
persona reale. Per questo il corpus non associa mai un codice a un nome che
compaia in registri pubblici, e i nomi sono deliberatamente comuni e generici.

## 3. Categorie annotate

### 3.1 Identificativi strutturati (verificabili con checksum)

| Categoria | Cosa | Nota |
|---|---|---|
| `IT_CODICE_FISCALE` | 16 caratteri, carattere di controllo valido | Anche con omocodia |
| `IT_PARTITA_IVA` | 11 cifre, checksum valido | |
| `IBAN` | checksum mod-97 valido | Anche non italiano |
| `CREDIT_CARD` | 13–19 cifre, Luhn valido | |

### 3.2 Contatti (formato riconoscibile, nessun checksum)

| Categoria | Cosa |
|---|---|
| `EMAIL` | indirizzo di posta |
| `IT_PHONE` | numerazione italiana, fissa o mobile, con o senza prefisso |

### 3.3 Entita' non strutturate (richiedono comprensione del testo)

| Categoria | Cosa | Nota |
|---|---|---|
| `PERSON` | nome di persona fisica | **Solo** se identifica un individuo |
| `ADDRESS` | via, civico, CAP, comune di residenza | L'indirizzo completo, non il solo comune |
| `BIRTH_DATE` | data di nascita | Non una data qualsiasi |
| `BIRTH_PLACE` | luogo di nascita | Solo se presentato come tale |

Queste quattro categorie esistono nel corpus **anche se nessun validator attuale
le riconosce**. E' deliberato: il corpus deve misurare il divario, non
nasconderlo. Un corpus che contiene solo cio' che sappiamo gia' fare produce
numeri lusinghieri e inutili.

## 4. Cosa NON si annota

- **Ragioni sociali e nomi di ente.** «Banca Demo S.p.A.», «Comune di Roma» non
  identificano una persona fisica. La partita IVA di un'azienda invece si'
  annota: e' un identificativo, e in una ditta individuale coincide con la
  persona.
- **Ruoli senza nome.** «il cliente», «l'operatore di sportello», «il direttore
  di filiale».
- **Comuni e luoghi generici** non presentati come luogo di nascita o residenza.
- **Numeri interni** privi di riferimento a una persona: numero di pratica,
  codice cliente, protocollo. Sono riservati ma non sono dati personali per se',
  e confonderli gonfia i falsi positivi.
- **Date qualsiasi.** Solo la data di nascita e' PII in questo corpus.

## 5. Estensione dell'annotazione (span)

Si annota **l'estensione minima che identifica**, senza articoli o preposizioni
che la precedono.

| Testo | Annotato | Non annotato |
|---|---|---|
| «il sig. Mario Bianchi» | `Mario Bianchi` | «il sig.» |
| «residente in via Roma 12, 00100 Roma» | `via Roma 12, 00100 Roma` | «residente in» |
| «C.F. BNCLRA92T41H501U» | `BNCLRA92T41H501U` | «C.F.» |

Per i nomi di persona si include il titolo **solo** se fa parte del nome
riportato in un modulo (es. campo «Cognome e nome»).

## 6. Contesto di provenienza

Ogni caso dichiara da dove arriverebbe il testo, perche' lo stesso contenuto ha
implicazioni diverse:

| Valore | Significato |
|---|---|
| `user` | scritto dall'utente finale |
| `system_context` | contesto costruito dall'applicazione (documenti recuperati, dati di pratica) |
| `tool_result` | risultato restituito da uno strumento |

Non cambia l'annotazione delle entita', ma serve a valutare le policy per
direzione: un dato personale nel contesto dell'applicazione va oscurato, non
bloccato.

## 7. Negativi difficili

Un caso senza entita' e' utile solo se **assomiglia** a uno con entita'. Dieci
frasi innocue non insegnano nulla; una che contiene un numero di 16 cifre che
non e' una carta, o un codice di 11 cifre che non e' una partita IVA, vale
quanto dieci positivi.

Le famiglie di negativo difficile presenti nel corpus:

1. Codice fiscale con carattere di controllo errato (inclusi i segnaposto della
   documentazione italiana, che sono formalmente invalidi)
2. Sequenze numeriche della lunghezza giusta ma checksum sbagliato
3. Numeri di pratica, protocollo, ordine, matricola
4. Nomi di comune, via o ente senza persona
5. Termini di gergo bancario e amministrativo che assomigliano a codici
6. Date che non sono date di nascita

Ogni negativo difficile porta il campo `note` con la ragione per cui e'
insidioso. Serve a chi rivedra' il corpus fra un anno.

## 8. Processo

1. **Doppia annotazione** su un campione di almeno il 20% dei casi.
2. **Misura dell'accordo** fra annotatori. Se due persone non concordano sul
   30% dei casi, nessun modello potra' superare il 70%: il benchmark starebbe
   misurando rumore e le linee guida vanno corrette prima di proseguire.
3. **Divisione congelata**: l'insieme di test non si tocca. Se serve materiale
   per mettere a punto un modello, si costruisce un corpus separato.
4. **Versionamento**: ogni modifica incrementa `version`. I numeri dichiarati nel
   catalogo citano sempre nome e versione del corpus.

## 9. Limiti dichiarati di questa versione

- Corpus **interno**, scritto dagli stessi autori dei validator. Misura la
  copertura sulle formulazioni previste, non l'accuratezza sul traffico reale di
  un cliente.
- Dimensione ancora **sotto la soglia** per sostenere un'affermazione
  contrattuale. Il numero di casi e' dichiarato nel corpus e va citato insieme
  a qualunque metrica.
- Nessuna doppia annotazione ancora eseguita: l'accordo fra annotatori non e'
  misurato, quindi non e' noto quanto rumore contengano le etichette.
- Il materiale reale del dominio (modulistica, verbali, comunicazioni) e'
  **imitato**, non raccolto. La sostituzione con traffico reale in modalita'
  osservazione e' il passo che rende il corpus rappresentativo.
