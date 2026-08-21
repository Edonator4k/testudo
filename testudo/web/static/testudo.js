/* Client API condiviso. Nessuna libreria: fetch e DOM. */

const TOKEN = "demo-token";

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      "Authorization": "Bearer " + TOKEN,
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  if (!res.ok) throw new Error(`${res.status} ${(await res.text()).slice(0, 200)}`);
  return res.json();
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function chip(text, kind) {
  return `<span class="chip ${kind}">${esc(text)}</span>`;
}

/* Tabella degli esiti per regola. E' la vista che serve al compliance officer:
   quale regola, quale esito, quale azione, e con quale spiegazione leggibile. */
function outcomesTable(outcomes) {
  if (!outcomes || !outcomes.length) return '<p class="empty">Nessuna regola applicabile a questa direzione.</p>';
  const rows = outcomes.map((o) => {
    const kind = o.outcome === "pass" ? "pass" : o.outcome === "error" ? "error"
      : (o.severity === "critical" ? "critical" : o.outcome === "warn" ? "warn" : "fail");
    const findings = (o.findings || [])
      .map((f) => `<code>${esc(f.kind)}</code>${f.redacted_sample ? " " + esc(f.redacted_sample) : ""}`)
      .join("<br>") || '<span class="note">—</span>';
    return `<tr>
      <td>${esc(o.rule_id)}<div class="note">${esc(o.validator_id)}</div></td>
      <td>${chip(o.outcome, kind)}</td>
      <td>${chip(o.action, "neutral")}</td>
      <td>${chip(o.severity, kind === "pass" ? "neutral" : kind)}</td>
      <td>${findings}</td>
      <td class="num">${o.latency_ms}</td>
    </tr>`;
  }).join("");
  return `<table>
    <thead><tr><th>Regola</th><th>Esito</th><th>Azione</th><th>Severita'</th><th>Rilevamenti</th><th>ms</th></tr></thead>
    <tbody>${rows}</tbody></table>`;
}

function provenanceBlock(outcomes) {
  const rows = (outcomes || []).map((o) => `<tr>
    <td class="mono">${esc(o.validator_id)}</td>
    <td class="mono">${esc(o.validator_version)}</td>
    <td class="mono">${esc(o.model_id || "—")}</td>
    <td class="mono">${esc(o.model_license || "—")}</td>
  </tr>`).join("");
  return `<table><thead><tr><th>Validator</th><th>Versione</th><th>Modello</th><th>Licenza pesi</th></tr></thead>
    <tbody>${rows}</tbody></table>
    <p class="note" style="margin-top:10px">La versione dei validator dichiarativi include l'hash della
    definizione della regola: consente di verificare quale testo esatto era in vigore al momento della decisione.</p>`;
}
