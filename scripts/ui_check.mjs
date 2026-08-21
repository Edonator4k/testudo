/* Verifica funzionale delle pagine UI senza browser.
 *
 * Il gate di sintassi (tools/ui_syntax_gate.py) dice che lo script si PARSA.
 * Questo dice che FUNZIONA: esegue lo script inline della pagina sotto uno stub
 * minimo di DOM e fetch, poi invoca il rendering con dati realistici e verifica
 * che produca il contenuto atteso.
 *
 * Serve perche' i test Python verificano solo che la pagina venga servita con
 * HTTP 200 — cosa che restava vera anche quando la pagina era completamente
 * inerte per un errore di sintassi.
 *
 * Uso: node scripts/ui_check.mjs
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import vm from "node:vm";

const UI = join(dirname(fileURLToPath(import.meta.url)), "..", "testudo", "web", "static");

let failures = 0;
const check = (label, ok, detail = "") => {
  console.log(`  [${ok ? "OK  " : "FAIL"}] ${label}${detail ? "  " + detail : ""}`);
  if (!ok) failures++;
};

/* --- stub minimo del DOM --- */
function makeElement(id) {
  return {
    id, innerHTML: "", textContent: "", value: "", disabled: undefined, checked: false,
    classList: { add() {}, remove() {} },
    style: {},
    _handlers: {},
    set onclick(fn) { this._handlers.click = fn; },
    get onclick() { return this._handlers.click; },
    addEventListener(evt, fn) { this._handlers[evt] = fn; },
    querySelectorAll() { return []; },
  };
}

function makeContext(fetchImpl) {
  const elements = new Map();
  const get = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const document = {
    getElementById: get,
    querySelector: () => makeElement("nav"),
    createElement: () => ({ click() {}, set href(v) {}, set download(v) {} }),
  };
  const ctx = {
    document, console,
    fetch: fetchImpl,
    URL: { createObjectURL: () => "blob:stub" },
    Blob: class {},
    setTimeout, Promise, JSON, Math, Object, Array, String, Number, Error,
    URLSearchParams, encodeURIComponent, Date,
    _elements: elements,
  };
  ctx.window = ctx;
  document.body = makeElement("body");
  ctx.scrollTo = () => {};
  ctx.alert = () => {};
  ctx.encodeURIComponent = encodeURIComponent;
  return vm.createContext(ctx);
}

const inlineScript = (file) => {
  const html = readFileSync(join(UI, file), "utf8");
  const blocks = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  return blocks.map((m) => m[1]).join("\n");
};

const shared = readFileSync(join(UI, "testudo.js"), "utf8");

const json = (data) => Promise.resolve({ ok: true, json: () => Promise.resolve(data), text: () => Promise.resolve("") });

/* --- fixture: risposta realistica di /v1/simulate/chat --- */
const CHAT_FIXTURE = {
  stage: "output", blocked_at: null, model_called: true,
  prompt_sent_to_model: "Il cliente [IT_CODICE_FISCALE] ha conto [IBAN]",
  completion: "Il saldo e' di 4.312,90 euro.",
  final_answer: "Il saldo e' di 4.312,90 euro.",
  inbound: {
    blocked: false, redacted: true, content: "Il cliente [IT_CODICE_FISCALE] ha conto [IBAN]",
    rule_outcomes: [{
      rule_id: "r-cf", action: "redact", outcome: "fail", severity: "high",
      explanation: "Rilevati identificativi fiscali.", findings: [{ kind: "IT_CODICE_FISCALE", redacted_sample: "MR************5Z" }],
      validator_id: "testudo.pii.it_fiscal_id", validator_version: "1.0.0", latency_ms: 0.03,
      model_id: null, model_license: null,
    }],
  },
  outbound: {
    blocked: false, redacted: false, content: "Il saldo e' di 4.312,90 euro.",
    rule_outcomes: [{
      rule_id: "r-lingua", action: "warn", outcome: "pass", severity: "low",
      explanation: "Risposta nella lingua attesa.", findings: [],
      validator_id: "testudo.output.language_consistency", validator_version: "1.0.0", latency_ms: 0.01,
      model_id: null, model_license: null,
    }],
  },
};

/* ====================================================================== */
console.log("\nprompt.html — pagina «prova prompt»");
/* ====================================================================== */
{
  const ctx = makeContext((url) => {
    if (url.includes("scenarios")) return json({ scenarios: [{ label: "Contenuto pulito", prompt: "Ciao" }] });
    return json(CHAT_FIXTURE);
  });
  try {
    vm.runInContext(shared, ctx);
    vm.runInContext(inlineScript("prompt.html"), ctx);
    check("lo script viene eseguito senza eccezioni", true);
  } catch (e) {
    check("lo script viene eseguito senza eccezioni", false, e.message);
  }

  const el = (id) => ctx._elements.get(id);
  check("gestore sul pulsante «Invia» registrato", typeof el("send")?.onclick === "function");
  check("gestore sul pulsante «Pulisci» registrato", typeof el("clear")?.onclick === "function");
  check("scorciatoia da tastiera registrata", typeof el("prompt")?._handlers.keydown === "function");

  el("prompt").value = "Il cliente MRTMTT25D09F205Z";
  await el("send").onclick();
  await new Promise((r) => setTimeout(r, 20));

  const chat = el("chat").innerHTML;
  check("la conversazione viene renderizzata", chat.length > 50, `${chat.length} caratteri`);
  check("mostra il prompt dell'utente", chat.includes("MRTMTT25D09F205Z"));
  check("mostra il prompt redatto inviato al modello", chat.includes("[IT_CODICE_FISCALE]"));
  check("mostra la risposta del modello", chat.includes("4.312,90"));
  check("tabella guardrail di input popolata", el("inbound").innerHTML.includes("r-cf"));
  check("tabella guardrail di output popolata", el("outbound").innerHTML.includes("r-lingua"));
  check("blocco provenance popolato", el("prov").innerHTML.includes("testudo.pii.it_fiscal_id"));
}

/* ====================================================================== */
console.log("\noutput.html — pagina «prova risposte»");
/* ====================================================================== */
{
  const ctx = makeContext(() => json({
    decision_id: "abcdef0123456789ab", blocked: false, redacted: false, action: "warn",
    policy_id: "pol-dati-personali", policy_version: 1, environment: "prod",
    total_latency_ms: 0.21, content: "Le filiali sono aperte dal lunedi al venerdi.",
    rule_outcomes: CHAT_FIXTURE.outbound.rule_outcomes,
  }));
  try {
    vm.runInContext(shared, ctx);
    vm.runInContext(inlineScript("output.html"), ctx);
    check("lo script viene eseguito senza eccezioni", true);
  } catch (e) {
    check("lo script viene eseguito senza eccezioni", false, e.message);
  }
  const el = (id) => ctx._elements.get(id);
  check("gestore sul pulsante «Verifica» registrato", typeof el("check")?.onclick === "function");
  el("content").value = "Le filiali sono aperte dal lunedi al venerdi.";
  await el("check").onclick();
  await new Promise((r) => setTimeout(r, 20));
  check("esito renderizzato", el("verdict").innerHTML.includes("pol-dati-personali"));
  check("regole valutate renderizzate", el("outcomes").innerHTML.includes("r-lingua"));
}

/* ====================================================================== */
console.log("\nreport.html — pagina «reportistica»");
/* ====================================================================== */
{
  const ctx = makeContext((url) => {
    if (url.includes("reports")) return json({
      tenant_id: "banca-demo", period_start: "2026-08-19T10:00:00", period_end: "2026-08-19T11:00:00",
      total_decisions: 42, total_violations: 5, blocked: 2, chain_verified: true,
      by_severity: { critical: 2, high: 2, low: 1 }, by_rule: { "r-cf": 2 },
      validators: [{ validator_id: "testudo.pii.it_fiscal_id", evaluations: 7, violations: 1, errors: 0,
        avg_latency_ms: 0.02, p95_latency_ms: 0.03, violation_rate: 0.14, false_positive_rate: 0 }],
    });
    if (url.includes("catalog")) return json({ total: 11, air_gap_ready: 11, validators: [
      { validator_id: "testudo.pii.iban", display_name: "IBAN", directions: ["input"], model_ref: null,
        air_gap_ready: true, benchmark: { precision: null, recall: null, dataset: null } }] });
    if (url.includes("/audit/facets")) return json({
      finding_kinds: [{ value: "IBAN", count: 4 }, { value: "IT_CODICE_FISCALE", count: 2 }],
      rules: [{ value: "r-iban", count: 4 }], validators: [{ value: "testudo.pii.iban", count: 4 }],
      endpoints: [{ value: "geo-insight", count: 4 }], severities: [{ value: "high", count: 4 }],
      directions: [{ value: "input", count: 4 }], event_types: [{ value: "validation_decision", count: 6 }] });
    if (url.includes("/audit/search")) return json({ total: 4, limit: 50, offset: 0, filters: {}, events: [{
      event_id: "evt-1", occurred_at: "2026-08-20T10:01:53+00:00", event_type: "validation_decision",
      endpoint_id: "geo-insight", policy: "pol-dati-personali@1", rule_id: "r-iban",
      validator_id: "testudo.pii.iban", direction: "input", outcome: "fail", severity: "high",
      action: "redact", latency_ms: 0.07, finding_kinds: ["IBAN"],
      findings: [{ kind: "IBAN", start: 3, end: 30, redacted_sample: "IT60***3456", score: 1.0 }],
      explanation: "Rilevata coordinata bancaria.", actor: "api", payload_sha256: "abc", event_hash: "def" }] });
    if (url.includes("/audit/events/")) return json({
      event_id: "evt-1", occurred_at: "2026-08-20T10:01:53+00:00", event_type: "validation_decision",
      endpoint_id: "geo-insight", direction: "input", policy_id: "pol-dati-personali", policy_version: 1,
      rule_id: "r-iban", outcome: "fail", severity: "high", actor: "api", payload_sha256: "abc",
      explanation: "Rilevata coordinata bancaria.",
      findings: [{ kind: "IBAN", start: 3, end: 30, redacted_sample: "IT60***3456", score: 1.0 }],
      integrity: { event_hash: "def456", prev_hash: "abc123" },
      provenance_readable: { validator: "testudo.pii.iban", validator_version: "1.0.0", engine: "native",
        model: "nessun modello (validator deterministico)", latency_ms: 0.07, input_sha256: "00f2" } });
    return json({ total: 42, chain_verified: true, chain_error: null, events: [] });
  });
  try {
    vm.runInContext(shared, ctx);
    vm.runInContext(inlineScript("report.html"), ctx);
    check("lo script viene eseguito senza eccezioni", true);
  } catch (e) {
    check("lo script viene eseguito senza eccezioni", false, e.message);
  }
  await new Promise((r) => setTimeout(r, 30));
  const el = (id) => ctx._elements.get(id);
  check("KPI popolati", el("kpi").innerHTML.includes("42"));
  check("stato della catena mostrato", el("chain").innerHTML.includes("catena verificata"));
  check("tabella validator popolata", el("validators").innerHTML.includes("testudo.pii.it_fiscal_id"));
  check("catalogo popolato", el("catalog").innerHTML.includes("testudo.pii.iban"));

  // Registro: sintesi cliccabile -> risultati -> dettaglio
  check("sintesi per tipologia di rilevazione", el("facets").innerHTML.includes("IT_CODICE_FISCALE"));
  check("sintesi per endpoint", el("facets").innerHTML.includes("geo-insight"));
  check("tabella eventi popolata", el("results").innerHTML.includes("r-iban"));
  check("orario mostrato negli eventi", el("results").innerHTML.includes("2026-08-20 10:01:53"));
  check("policy applicata mostrata", el("results").innerHTML.includes("pol-dati-personali@1"));
  check("gestore azzera filtri registrato", typeof el("f-reset")?.onclick === "function");
}

/* ====================================================================== */
console.log("\npolicy.html — pagina «policy e regole»");
/* ====================================================================== */
{
  const VERSIONS = { policy_id: "pol-dati-personali", bindings: { prod: 1, staging: 1 },
    versions: [{ version: 1, status: "active", display_name: "Protezione dati", created_at: "2026-08-19T10:00:00",
      created_by: "risk.manager", change_note: "Versione iniziale.", rules: 11, environments: ["prod", "staging"] }] };
  const VERSION_1 = { policy_id: "pol-dati-personali", version: 1, status: "active",
    display_name: "Protezione dati", description: "", created_by: "risk.manager", change_note: "iniziale",
    rules: [{ rule_id: "r-cf", display_name: "Identificativi fiscali oscurati",
      validator_id: "testudo.pii.it_fiscal_id", directions: ["input", "output"], action: "redact",
      severity: "high", enabled: true, threshold: null, rationale: "Art. 5(1)(c) GDPR" }] };

  const ctx = makeContext((url) => {
    if (url.includes("/catalog/options")) return json({
      actions: [{ value: "log_only", label: "Osserva soltanto" }, { value: "warn", label: "Avvisa" },
                { value: "redact", label: "Oscura" }, { value: "block", label: "Blocca" }],
      severities: [{ value: "low", label: "Bassa" }, { value: "medium", label: "Media" },
                   { value: "high", label: "Alta" }, { value: "critical", label: "Critica" }],
      directions: [{ value: "input", label: "Richiesta dell'utente", hint: "" },
                   { value: "output", label: "Risposta del modello", hint: "" },
                   { value: "system_context", label: "Istruzioni dell'applicazione", hint: "" },
                   { value: "tool_call", label: "Invocazione di strumento", hint: "" },
                   { value: "tool_result", label: "Risultato di strumento", hint: "" }],
      environments: [{ value: "dev", label: "DEV" }, { value: "staging", label: "STAGING" },
                     { value: "prod", label: "PROD" }],
      providers: [{ value: "openai", label: "OpenAI" }, { value: "azure_openai", label: "Azure OpenAI" },
                  { value: "anthropic", label: "Anthropic" },
                  { value: "openai_compatible", label: "Compatibile OpenAI" }],
      upstream_auth: [{ value: "passthrough", label: "Credenziali del chiamante" },
                      { value: "static_env", label: "Chiave da ambiente" },
                      { value: "none", label: "Nessuna" }],
      on_block: [{ value: "content_filter", label: "content_filter" },
                 { value: "http_error", label: "Errore HTTP 422" }],
    });
    if (url.includes("/versions/")) return json(VERSION_1);
    if (url.includes("/versions")) return json(VERSIONS);
    if (url.includes("catalog")) return json({ total: 1, air_gap_ready: 1, validators: [
      { validator_id: "testudo.pii.it_fiscal_id", display_name: "CF", directions: ["input", "output"],
        model_ref: null, air_gap_ready: true, benchmark: { precision: null, recall: null, dataset: null } },
      { validator_id: "testudo.pii.iban", display_name: "IBAN", directions: ["input"], model_ref: null,
        air_gap_ready: true, benchmark: { precision: null, recall: null, dataset: null } }] });
    if (url.includes("declarative")) return json({ total: 1, rules: [{
      rule_id: "banca-demo.progetti", display_name: "Nomi in codice", kind: "terms",
      terms: ["Progetto Cerbero"], patterns: [], format_mask: null, whole_word: true,
      finding_kind: "NOME_PROGETTO", suggested_severity: "high", should_match: [], should_not_match: [],
      definition_sha256: "abc123def456abc123def456", self_test: { passed: true, missed: [], false_positives: [] } }] });
    return json({});
  });
  try {
    vm.runInContext(shared, ctx);
    vm.runInContext(inlineScript("policy.html"), ctx);
    check("lo script viene eseguito senza eccezioni", true);
  } catch (e) {
    check("lo script viene eseguito senza eccezioni", false, e.message);
  }
  await new Promise((r) => setTimeout(r, 40));
  const el = (id) => ctx._elements.get(id);
  check("elenco versioni popolato", el("versions").innerHTML.includes("v1"));
  check("ambienti mostrati sulla versione", el("versions").innerHTML.includes("prod"));
  check("editor regole popolato", el("rules").innerHTML.includes("r-cf"));
  check("selettore azione presente sulla regola", el("rules").innerHTML.includes('data-f="action"'));
  check("selettore severita' presente", el("rules").innerHTML.includes('data-f="severity"'));
  check("motivazione normativa modificabile", el("rules").innerHTML.includes('data-f="rationale"'));
  check("nome della regola modificabile", el("rules").innerHTML.includes('data-f="display_name"'));
  check("soglia modificabile", el("rules").innerHTML.includes('data-f="threshold"'));
  check("direzioni selezionabili", el("rules").innerHTML.includes('data-dir="system_context"'));
  check("direzioni non supportate disattivate", el("rules").innerHTML.includes("disabled"),
        "proporle creerebbe regole che non scattano mai");
  check("metadati della policy modificabili", el("p-name").value === "Protezione dati");
  check("catalogo caricato nel selettore", el("add-validator").innerHTML.includes("testudo.pii.iban"));
  check("validator dell'organizzazione elencati", el("custom").innerHTML.includes("banca-demo.progetti"));
  check("hash della definizione mostrato", el("custom").innerHTML.includes("abc123def456"));
  check("gestore salvataggio versione registrato", typeof el("save")?.onclick === "function");
  check("gestore prova validator registrato", typeof el("v-preview")?.onclick === "function");
  check("salvataggio validator disabilitato prima della prova", el("v-save").disabled !== false);
}

/* ====================================================================== */
console.log("\nendpoints.html — pagina «endpoint protetti»");
/* ====================================================================== */
{
  const ctx = makeContext((url) => {
    if (url.includes("/catalog/options")) return json({
      actions: [{ value: "log_only", label: "Osserva soltanto" }, { value: "warn", label: "Avvisa" },
                { value: "redact", label: "Oscura" }, { value: "block", label: "Blocca" }],
      severities: [{ value: "low", label: "Bassa" }, { value: "medium", label: "Media" },
                   { value: "high", label: "Alta" }, { value: "critical", label: "Critica" }],
      directions: [{ value: "input", label: "Richiesta dell'utente", hint: "" },
                   { value: "output", label: "Risposta del modello", hint: "" },
                   { value: "system_context", label: "Istruzioni dell'applicazione", hint: "" },
                   { value: "tool_call", label: "Invocazione di strumento", hint: "" },
                   { value: "tool_result", label: "Risultato di strumento", hint: "" }],
      environments: [{ value: "dev", label: "DEV" }, { value: "staging", label: "STAGING" },
                     { value: "prod", label: "PROD" }],
      providers: [{ value: "openai", label: "OpenAI" }, { value: "azure_openai", label: "Azure OpenAI" },
                  { value: "anthropic", label: "Anthropic" },
                  { value: "openai_compatible", label: "Compatibile OpenAI" }],
      upstream_auth: [{ value: "passthrough", label: "Credenziali del chiamante" },
                      { value: "static_env", label: "Chiave da ambiente" },
                      { value: "none", label: "Nessuna" }],
      on_block: [{ value: "content_filter", label: "content_filter" },
                 { value: "http_error", label: "Errore HTTP 422" }],
    });
    if (url.includes("/v1/endpoints")) return json({ total: 1, endpoints: [{
      endpoint_id: "geo-insight", display_name: "Geo Insight", provider: "openai",
      upstream_base_url: "https://api.openai.com/v1", upstream_auth: "passthrough",
      upstream_auth_env: null, api_version: null, policy_id: "pol-dati-personali",
      environment: "prod", model_allowlist: ["gpt-4o-mini"], model_map: {},
      on_block: "content_filter", enabled: true, fail_closed_turn: true,
      subagents: [{ name: "data_analyst", policy_id: "pol-agente-interno",
                    system_prompt_contains: ["DATA ANALYST"] }],
      gateway_url: "http://localhost:8000/gw/geo-insight/v1",
      integration: { python_openai: "OPENAI_BASE_URL=http://localhost:8000/gw/geo-insight/v1", curl: "curl ..." },
    }] });
    if (url.includes("/v1/policies")) return json({ policies: [
      { policy_id: "pol-dati-personali", display_name: "Protezione dati", version: 1,
        status: "active", rules: 11, created_by: "x" }], bindings: [] });
    return json({});
  });
  try {
    vm.runInContext(shared, ctx);
    vm.runInContext(inlineScript("endpoints.html"), ctx);
    check("lo script viene eseguito senza eccezioni", true);
  } catch (e) {
    check("lo script viene eseguito senza eccezioni", false, e.message);
  }
  await new Promise((r) => setTimeout(r, 40));
  const el = (id) => ctx._elements.get(id);
  check("elenco endpoint popolato", el("list").innerHTML.includes("geo-insight"));
  check("modello a monte mostrato", el("list").innerHTML.includes("api.openai.com"));
  check("policy associata mostrata", el("list").innerHTML.includes("pol-dati-personali"));
  check("selettore policy popolato", el("e-policy").innerHTML.includes("pol-dati-personali"));
  check("gestore salvataggio registrato", typeof el("e-save")?.onclick === "function");
  check("sottoagenti mostrati nell'elenco", el("list").innerHTML.includes("data_analyst"));
  check("policy del sottoagente mostrata", el("list").innerHTML.includes("pol-agente-interno"));
  check("interruzione del turno segnalata", el("list").innerHTML.includes("fail-closed"));
  check("selettore provider popolato dal server", el("e-provider").innerHTML.includes("Azure OpenAI"));
  check("selettore autenticazione popolato", el("e-auth").innerHTML.includes("Credenziali del chiamante"));
  check("selettore ambiente popolato", el("e-env").innerHTML.includes("PROD"));
  check("comportamento al blocco selezionabile", el("e-onblock").innerHTML.includes("content_filter"));
  check("gestore aggiunta sottoagente registrato", typeof el("e-add-sub")?.onclick === "function");
}

console.log("");
if (failures) { console.log(`${failures} controlli falliti.`); process.exit(1); }
console.log("Tutte le pagine sono funzionanti.");
