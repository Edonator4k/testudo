# web/ — interfaccia utente

**Non implementata in V1 dello scaffold.** Il contratto e' l'API in `testudo/api/`.

## Perche' e' rinviata e non abbozzata

L'utente di questa UI e' un risk manager o un compliance officer, non uno sviluppatore — ed e' questa la differenza che vendiamo rispetto all'open source (`docs/component-analysis.md` §3.4). Una UI abbozzata ora fisserebbe scelte di interazione prima di aver parlato con quell'utente, che e' esattamente il modo in cui si costruisce un editor di policy usabile solo da chi lo ha scritto.

## Vincoli gia' stabiliti

| Vincolo | Origine |
|---|---|
| Nessun componente sotto AGPL (Grafana, Metabase) | `component-analysis.md` blocker B3, B9 |
| Grafici: Apache ECharts (Apache-2.0) o Recharts (MIT) — entrambi verificati | `component-analysis.md` §3.5 |
| Tabelle: TanStack Table (MIT). AG Grid solo Community, mai Enterprise | idem |
| Componenti: MUI (MIT) | idem |
| Nomi e loghi upstream assenti dalla UI (Apache-2.0 §6 non concede diritti sul marchio) | `license-compliance.md` §5 |
| Gate di licenza npm parallelo a quello Python | `open-questions.md` Q9 |

## Schermate previste

1. **Editor di policy** — regole in linguaggio naturale, campo `rationale` per il riferimento normativo (es. "Art. 9 GDPR"), diff fra versioni, promozione con approvatore distinto.
2. **Dashboard violazioni** — trend, falsi positivi, latenza per validator, costi.
3. **Catalogo validator** — benchmark dichiarati con dataset di misura. Un numero senza dataset non e' verificabile e non va mostrato.
4. **Export di audit** — con verifica della catena di hash inclusa nel documento esportato.
