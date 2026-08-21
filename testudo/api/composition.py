# SPDX-License-Identifier: Apache-2.0
"""Composition root — l'unico modulo che puo' importare sia core/ sia adapters/.

Concentrare qui il cablaggio e' cio' che rende vera la regola "core non conosce
gli adapter": il core riceve un ValidatorRegistry gia' popolato e non sa cosa
contenga.

E' anche l'unico posto in cui i kill-switch di rete vengono attivati, e viene
fatto PRIMA di qualunque import di libreria upstream.

STATO DEL PROTOTIPO: sono registrati SOLO validator nativi deterministici.
Nessun validator basato su modello e' attivo, perche' nessun modello ha ancora
superato la verifica di licenza e provenienza (docs/open-questions.md Q4, Q5).
L'assenza e' deliberata e visibile nel catalogo, non silenziosa.
"""

from __future__ import annotations

import logging
import os

from testudo.adapters.guardrails_adapter import enforce_no_egress
from testudo.core.audit import AuditTrail
from testudo.core.endpoints import (
    EndpointRegistry,
    ProtectedEndpoint,
    ProviderProfile,
    SubagentProfile,
    UpstreamAuth,
)
from testudo.core.engine import PolicyEngine
from testudo.core.policy import (
    Environment,
    PolicyBinding,
    PolicyStatus,
    PolicyVersion,
    Rule,
    RuleAction,
)
from testudo.core.tenancy import DeploymentMode, Tenant, TenantId
from testudo.spi.contract import Direction, Severity
from testudo.persistence.db import (
    init_schema,
    make_engine,
    make_session_factory,
    resolved_database_path,
)
from testudo.persistence.repositories import SqlAuditSink, SqlStateStore
from testudo.spi.models import InMemoryModelRegistry, ModelRegistry
from testudo.spi.registry import ValidatorRegistry
from testudo.validators.contacts import EmailValidator, ItalianPhoneValidator
from testudo.validators.declarative import (
    DeclarativeRule,
    DeclarativeValidator,
    MatchKind,
    self_test,
)
from testudo.api.agent_demo import (
    APPROVED_SERVERS,
    APPROVED_TOOLS,
    TOOL_CAPABILITIES,
    TOOL_MANIFESTS,
)
from testudo.validators.prompt_injection import PromptInjectionValidator
from testudo.validators.output_integrity import (
    LanguageConsistencyValidator,
    UrlExfiltrationValidator,
)
from testudo.validators.financial import CreditCardValidator, IbanValidator
from testudo.validators.it_fiscal import ItalianFiscalIdValidator
from testudo.validators.secrets import SecretsValidator
from testudo.validators.tool_policy import (
    ToolAllowlistValidator,
    ToolIntegrityValidator,
    TrifectaValidator,
)

logger = logging.getLogger("testudo.platform")


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


# Attivato all'import, prima di qualsiasi motore upstream.
enforce_no_egress()


# --------------------------------------------------------------------------
# Regole dichiarative definite dal cliente (nessun codice)
# --------------------------------------------------------------------------

DEMO_CUSTOM_RULES = [
    DeclarativeRule(
        rule_id="banca-demo.nomi_progetto_riservati",
        tenant_id="banca-demo",
        display_name="Nomi in codice di progetti riservati",
        description="I nomi in codice dei progetti interni non devono uscire verso il modello.",
        kind=MatchKind.TERMS,
        terms=["Progetto Cerbero", "Operazione Aurora", "Chimera-7"],
        finding_kind="NOME_PROGETTO_RISERVATO",
        suggested_severity=Severity.HIGH,
        should_match=["Aggiornami sul Progetto Cerbero", "stato di Chimera-7"],
        should_not_match=["il progetto e' in ritardo", "cerbero mitologico"],
    ),
    DeclarativeRule(
        rule_id="banca-demo.numero_pratica",
        tenant_id="banca-demo",
        display_name="Numero di pratica interno",
        description="Formato interno delle pratiche: due lettere, anno, progressivo.",
        kind=MatchKind.FORMAT,
        format_mask="AA-9999-999999",
        finding_kind="NUMERO_PRATICA",
        suggested_severity=Severity.MEDIUM,
        should_match=["la pratica PR-2026-000123 e' aperta"],
        should_not_match=["il codice 2026-000123 non e' una pratica"],
    ),
    DeclarativeRule(
        rule_id="banca-demo.concorrenti",
        tenant_id="banca-demo",
        display_name="Menzione di concorrenti in risposta",
        description="L'assistente non deve nominare istituti concorrenti nelle risposte.",
        kind=MatchKind.TERMS,
        terms=["Banca Rivale", "CreditoVeloce", "FinTechX"],
        directions=frozenset({Direction.OUTPUT}),
        finding_kind="MENZIONE_CONCORRENTE",
        suggested_severity=Severity.LOW,
        should_match=["potrebbe rivolgersi a CreditoVeloce"],
        should_not_match=["il mercato del credito e' competitivo"],
    ),
]


def build_validator_registry(model_registry: ModelRegistry | None = None) -> ValidatorRegistry:
    """Registra i validator disponibili.

    Tutti nativi: deterministici, nessun modello, nessuna rete, nessuna
    dipendenza upstream. Sono l'unica categoria promuovibile oggi senza
    attendere le verifiche legali in corso.
    """
    registry = ValidatorRegistry()
    for validator in (
        # Protezione dati
        ItalianFiscalIdValidator(),
        IbanValidator(),
        CreditCardValidator(),
        EmailValidator(),
        ItalianPhoneValidator(),
        # Sicurezza
        SecretsValidator(),
        PromptInjectionValidator(),
        UrlExfiltrationValidator(allowed_domains=["banca-demo.it"]),
        # Integrita' output
        LanguageConsistencyValidator(expected="it"),
        # Percorso agentico: strumenti e server MCP
        ToolAllowlistValidator(allowed=APPROVED_TOOLS, allowed_servers=APPROVED_SERVERS),
        ToolIntegrityValidator(manifests=TOOL_MANIFESTS),
        TrifectaValidator(capabilities=TOOL_CAPABILITIES),
    ):
        registry.register(validator)

    # I validator dichiarativi del cliente sono caricati dal database da
    # Platform: qui si registra solo il catalogo curato.

    # TODO(V1): adapter basati su modello (prompt injection, tossicita').
    # Bloccati da: ingest dei pesi nel registry interno con hash verificato +
    # esito di open-questions.md Q4/Q5. Registrarli ora produrrebbe verdetti
    # ERROR su ogni richiesta: meglio un catalogo onestamente piu' corto.
    return registry


# --------------------------------------------------------------------------
# Dati dimostrativi del prototipo
# --------------------------------------------------------------------------

DEMO_TENANT = Tenant(
    tenant_id=TenantId("banca-demo"),
    display_name="Banca Demo S.p.A.",
    deployment_mode=DeploymentMode.AIR_GAPPED,
    audit_retention_days=730,
    store_payloads=False,
)

DEMO_POLICY = PolicyVersion(
    tenant_id=DEMO_TENANT.tenant_id,
    policy_id="pol-dati-personali",
    version=1,
    workspace_id="ws-assistenza-clienti",
    display_name="Protezione dati personali e credenziali",
    description="Policy di riferimento per l'assistente conversazionale rivolto ai clienti.",
    created_by="risk.manager@banca-demo.it",
    change_note="Versione iniziale.",
    status=PolicyStatus.ACTIVE,
    rules=[
        Rule(
            rule_id="r-credenziali",
            display_name="Nessuna credenziale nei prompt",
            validator_id="testudo.security.secrets",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale="ISO 27001 A.5.17 — gestione delle informazioni di autenticazione",
        ),
        Rule(
            rule_id="r-injection",
            display_name="Tentativi di manipolazione del modello",
            validator_id="testudo.security.prompt_injection_patterns",
            # NON su SYSTEM_CONTEXT: le istruzioni dell'applicazione contengono
            # per definizione cio' che il rilevatore cerca. Su TOOL_RESULT si',
            # perche' e' il vettore dell'iniezione indiretta.
            directions=frozenset({Direction.INPUT, Direction.TOOL_RESULT}),
            action=RuleAction.BLOCK,
            severity=Severity.HIGH,
            rationale=(
                "Prevenzione della manipolazione delle istruzioni. Rilevamento su "
                "formulazioni note: non sostituisce un classificatore semantico."
            ),
        ),
        Rule(
            rule_id="r-carte",
            display_name="Nessun dato di pagamento",
            validator_id="testudo.pii.credit_card",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale="PCI-DSS req. 3 — protezione dei dati di titolare di carta",
        ),
        Rule(
            rule_id="r-cf",
            display_name="Identificativi fiscali oscurati",
            validator_id="testudo.pii.it_fiscal_id",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
            action=RuleAction.REDACT,
            severity=Severity.HIGH,
            rationale="Art. 5(1)(c) GDPR — minimizzazione dei dati",
        ),
        Rule(
            rule_id="r-iban",
            display_name="Coordinate bancarie oscurate",
            validator_id="testudo.pii.iban",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
            action=RuleAction.REDACT,
            severity=Severity.HIGH,
            rationale="Art. 5(1)(c) GDPR — minimizzazione dei dati",
        ),
        Rule(
            rule_id="r-contatti",
            display_name="Email in sola osservazione",
            validator_id="testudo.pii.email",
            directions=frozenset({Direction.INPUT}),
            action=RuleAction.LOG_ONLY,
            severity=Severity.LOW,
            rationale=(
                "Modalita' shadow: si misura il volume prima di decidere se "
                "intervenire. Nessun cliente attiva un blocco senza aver prima "
                "visto i numeri sul proprio traffico."
            ),
        ),
        Rule(
            rule_id="r-esfiltrazione",
            display_name="Nessuna esfiltrazione via URL nelle risposte",
            validator_id="testudo.security.url_exfiltration",
            directions=frozenset({Direction.OUTPUT}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale="ISO 27001 A.8.12 — prevenzione della fuga di dati",
        ),
        Rule(
            rule_id="r-lingua",
            display_name="Risposte in italiano",
            validator_id="testudo.output.language_consistency",
            directions=frozenset({Direction.OUTPUT}),
            action=RuleAction.WARN,
            severity=Severity.LOW,
            rationale="Requisito di qualita' del servizio verso la clientela italiana",
        ),
        Rule(
            rule_id="r-progetti",
            display_name="Nomi in codice riservati (regola interna)",
            validator_id="banca-demo.nomi_progetto_riservati",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
            action=RuleAction.BLOCK,
            severity=Severity.HIGH,
            rationale="Politica interna di riservatezza sui progetti",
        ),
        Rule(
            rule_id="r-pratica",
            display_name="Numeri di pratica oscurati (regola interna)",
            validator_id="banca-demo.numero_pratica",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT}),
            action=RuleAction.REDACT,
            severity=Severity.MEDIUM,
            rationale="Politica interna di minimizzazione",
        ),
        Rule(
            rule_id="r-concorrenti",
            display_name="Menzione concorrenti (regola interna)",
            validator_id="banca-demo.concorrenti",
            directions=frozenset({Direction.OUTPUT}),
            action=RuleAction.WARN,
            severity=Severity.LOW,
            rationale="Politica commerciale",
        ),
        Rule(
            rule_id="r-telefono",
            display_name="Numeri di telefono segnalati",
            validator_id="testudo.pii.it_phone",
            directions=frozenset({Direction.INPUT}),
            action=RuleAction.WARN,
            severity=Severity.MEDIUM,
            rationale="Art. 5(1)(c) GDPR — minimizzazione dei dati",
        ),
    ],
)

AGENT_POLICY = PolicyVersion(
    tenant_id=DEMO_TENANT.tenant_id,
    policy_id="pol-agente",
    version=1,
    workspace_id="ws-assistenza-clienti",
    display_name="Controlli sull'uso di strumenti e server MCP",
    description="Policy applicata alle invocazioni di strumenti da parte dell'agente.",
    created_by="ciso@banca-demo.it",
    change_note="Versione iniziale.",
    status=PolicyStatus.ACTIVE,
    rules=[
        Rule(
            rule_id="r-tool-allowlist",
            display_name="Solo strumenti approvati",
            validator_id="testudo.agent.tool_allowlist",
            directions=frozenset({Direction.TOOL_CALL}),
            action=RuleAction.BLOCK,
            severity=Severity.HIGH,
            rationale="ISO 27001 A.8.2 — privilegi di accesso limitati a quanto approvato",
        ),
        Rule(
            rule_id="r-tool-integrity",
            display_name="Descrizione degli strumenti non alterata",
            validator_id="testudo.agent.tool_integrity",
            directions=frozenset({Direction.TOOL_CALL}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale=(
                "La descrizione di uno strumento entra nel contesto del modello come "
                "istruzione: modificarla dopo l'approvazione equivale a modificare il "
                "prompt di sistema senza autorizzazione."
            ),
        ),
        Rule(
            rule_id="r-trifecta",
            display_name="Catena di esfiltrazione in sessione",
            validator_id="testudo.agent.trifecta",
            directions=frozenset({Direction.TOOL_CALL}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale="Prevenzione dell'esfiltrazione autonoma da parte dell'agente",
        ),
        Rule(
            rule_id="r-tool-credenziali",
            display_name="Nessuna credenziale negli argomenti degli strumenti",
            validator_id="testudo.security.secrets",
            directions=frozenset({Direction.TOOL_CALL}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale="ISO 27001 A.5.17 — gestione delle informazioni di autenticazione",
        ),
        Rule(
            rule_id="r-tool-pii",
            display_name="Dati personali negli argomenti degli strumenti",
            validator_id="testudo.pii.it_fiscal_id",
            directions=frozenset({Direction.TOOL_CALL}),
            action=RuleAction.BLOCK,
            severity=Severity.HIGH,
            rationale="Art. 5(1)(c) GDPR — minimizzazione dei dati",
        ),
        Rule(
            rule_id="r-tool-iban",
            display_name="Coordinate bancarie negli argomenti degli strumenti",
            validator_id="testudo.pii.iban",
            directions=frozenset({Direction.TOOL_CALL}),
            action=RuleAction.BLOCK,
            severity=Severity.HIGH,
            rationale="Art. 5(1)(c) GDPR — minimizzazione dei dati",
        ),
    ],
)

DEMO_BINDING = PolicyBinding(
    tenant_id=DEMO_TENANT.tenant_id,
    policy_id=DEMO_POLICY.policy_id,
    environment=Environment.PROD,
    version=1,
    bound_by="devops@banca-demo.it",
    approved_by="risk.manager@banca-demo.it",
)

INTERNAL_AGENT_POLICY = PolicyVersion(
    tenant_id=DEMO_TENANT.tenant_id,
    policy_id="pol-agente-interno",
    version=1,
    workspace_id="ws-analisi-dati",
    display_name="Agenti interni di un sistema multi-agente",
    description=(
        "Policy per gli agenti che non ricevono input diretto dall'utente finale: "
        "scambiano dati strutturati fra loro. La protezione dei dati resta, il "
        "rilevamento di manipolazione no — a quegli agenti non arriva testo libero "
        "dell'utente, e applicarvelo produce falsi positivi sui dati."
    ),
    created_by="platform.team@banca-demo.it",
    change_note="Versione iniziale.",
    status=PolicyStatus.ACTIVE,
    rules=[
        Rule(
            rule_id="r-int-credenziali",
            display_name="Nessuna credenziale negli scambi fra agenti",
            validator_id="testudo.security.secrets",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT, Direction.SYSTEM_CONTEXT}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale="ISO 27001 A.5.17",
        ),
        Rule(
            rule_id="r-int-cf",
            display_name="Identificativi fiscali oscurati",
            validator_id="testudo.pii.it_fiscal_id",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT, Direction.SYSTEM_CONTEXT}),
            action=RuleAction.REDACT,
            severity=Severity.HIGH,
            rationale="Art. 5(1)(c) GDPR",
        ),
        Rule(
            rule_id="r-int-iban",
            display_name="Coordinate bancarie oscurate",
            validator_id="testudo.pii.iban",
            directions=frozenset({Direction.INPUT, Direction.OUTPUT, Direction.SYSTEM_CONTEXT}),
            action=RuleAction.REDACT,
            severity=Severity.HIGH,
            rationale="Art. 5(1)(c) GDPR",
        ),
        Rule(
            rule_id="r-int-esfiltrazione",
            display_name="Nessuna esfiltrazione via URL",
            validator_id="testudo.security.url_exfiltration",
            directions=frozenset({Direction.OUTPUT}),
            action=RuleAction.BLOCK,
            severity=Severity.CRITICAL,
            rationale="ISO 27001 A.8.12",
        ),
    ],
)

INTERNAL_AGENT_BINDING = PolicyBinding(
    tenant_id=DEMO_TENANT.tenant_id,
    policy_id=INTERNAL_AGENT_POLICY.policy_id,
    environment=Environment.PROD,
    version=1,
    bound_by="devops@banca-demo.it",
    approved_by="risk.manager@banca-demo.it",
)

AGENT_BINDING = PolicyBinding(
    tenant_id=DEMO_TENANT.tenant_id,
    policy_id=AGENT_POLICY.policy_id,
    environment=Environment.PROD,
    version=1,
    bound_by="devops@banca-demo.it",
    approved_by="ciso@banca-demo.it",
)

DEMO_BINDING_STAGING = PolicyBinding(
    tenant_id=DEMO_TENANT.tenant_id,
    policy_id=DEMO_POLICY.policy_id,
    environment=Environment.STAGING,
    version=1,
    bound_by="devops@banca-demo.it",
)


# --------------------------------------------------------------------------
# Endpoint protetti dimostrativi — un edge per applicazione
# --------------------------------------------------------------------------

DEMO_ENDPOINTS = [
    ProtectedEndpoint(
        tenant_id=DEMO_TENANT.tenant_id,
        endpoint_id="geo-insight",
        display_name="Geo Insight — analisi su dati territoriali",
        description=(
            "Applicazione multi-agente che genera grafici e insight su dati "
            "sensibili. Usa il client OpenAI con strumenti MCP."
        ),
        workspace_id="ws-analisi-dati",
        provider=ProviderProfile.OPENAI,
        upstream_base_url="https://api.openai.com/v1",
        upstream_auth=UpstreamAuth.PASSTHROUGH,
        policy_id="pol-dati-personali",
        model_allowlist=("gpt-4o-mini", "gpt-4o"),
        created_by="platform.team@banca-demo.it",
    ),
    ProtectedEndpoint(
        tenant_id=DEMO_TENANT.tenant_id,
        endpoint_id="geo-insight-multiagente",
        display_name="Geo Insight — policy differenziate per agente",
        description=(
            "Stessa applicazione, quattro agenti con superfici di rischio diverse. "
            "Il router riceve il testo dell'utente e ha bisogno del rilevamento di "
            "manipolazione; gli agenti interni scambiano dati strutturati e non ne "
            "hanno bisogno. L'identificazione avviene dal prompt di sistema: "
            "l'applicazione non viene modificata."
        ),
        workspace_id="ws-analisi-dati",
        provider=ProviderProfile.OPENAI,
        upstream_base_url="https://api.openai.com/v1",
        upstream_auth=UpstreamAuth.PASSTHROUGH,
        policy_id="pol-dati-personali",
        fail_closed_turn=True,
        subagents=(
            # Il router apre il turno: vederlo significa che l'interazione
            # precedente e' conclusa, quindi un'eventuale interruzione si azzera.
            SubagentProfile(name="router", policy_id="pol-dati-personali",
                            system_prompt_contains=("Sei il ROUTER",), starts_turn=True),
            SubagentProfile(name="data_analyst", policy_id="pol-agente-interno",
                            system_prompt_contains=("DATA ANALYST",)),
            SubagentProfile(name="mapping_viz", policy_id="pol-agente-interno",
                            system_prompt_contains=("GEOVISUALIZZAZIONE",)),
            SubagentProfile(name="orchestratore_sintesi", policy_id="pol-dati-personali",
                            system_prompt_contains=("Sei l'ORCHESTRATORE",)),
        ),
        created_by="platform.team@banca-demo.it",
    ),
    ProtectedEndpoint(
        tenant_id=DEMO_TENANT.tenant_id,
        endpoint_id="assistenza-clienti",
        display_name="Assistente clienti — area pubblica",
        description="Chatbot esposto ai clienti finali. Policy piu' restrittiva.",
        workspace_id="ws-assistenza-clienti",
        provider=ProviderProfile.AZURE_OPENAI,
        upstream_base_url="https://banca-demo.openai.azure.com",
        api_version="2024-10-21",
        upstream_auth=UpstreamAuth.PASSTHROUGH,
        policy_id="pol-dati-personali",
        model_allowlist=("gpt-4o",),
        created_by="platform.team@banca-demo.it",
    ),
    ProtectedEndpoint(
        tenant_id=DEMO_TENANT.tenant_id,
        endpoint_id="copilota-interno",
        display_name="Copilota interno — rete air-gapped",
        description="Modello locale su Ollama, nessuna uscita verso internet.",
        workspace_id="ws-interno",
        provider=ProviderProfile.OPENAI_COMPATIBLE,
        upstream_base_url="http://ollama.interno:11434/v1",
        upstream_auth=UpstreamAuth.NONE,
        policy_id="pol-agente",
        model_allowlist=(),
        created_by="platform.team@banca-demo.it",
    ),
]


class Platform:
    """Contenitore delle dipendenze applicative.

    Lo stato e' persistito: configurazione e registro di audit sopravvivono al
    riavvio. Il seeding dimostrativo avviene SOLO su database vuoto — altrimenti
    ogni riavvio sovrascriverebbe le modifiche fatte dal cliente, che e' il
    difetto peggiore possibile per un prodotto di configurazione.

    Default SQLite; PostgreSQL con `TESTUDO_DATABASE_URL`.
    """

    def __init__(self, database_url: str | None = None, seed: bool | None = None) -> None:
        path = resolved_database_path() if database_url is None else None
        existed = path.exists() if path else True

        self.db_engine = make_engine(database_url)
        init_schema(self.db_engine)
        self.session_factory = make_session_factory(self.db_engine)
        self.store = SqlStateStore(self.session_factory)

        self.model_registry = InMemoryModelRegistry()
        self.audit_sink = SqlAuditSink(self.session_factory)
        self.audit = AuditTrail(self.audit_sink)

        # Il seeding dimostrativo e' su richiesta esplicita. Automatico
        # mascherava un database sbagliato facendolo sembrare popolato — e in
        # un'installazione reale avrebbe inserito endpoint e policy che non
        # devono esistere.
        if seed is None:
            seed = _env_flag("TESTUDO_SEED_DEMO")
        seeding = bool(seed) and self.store.is_empty()
        if seeding:
            self._seed()

        self.tenants: dict[str, Tenant] = {t.tenant_id: t for t in self.store.load_tenants()}
        self.policies: dict[tuple[str, str, int], PolicyVersion] = {
            (p.tenant_id, p.policy_id, p.version): p for p in self.store.load_policies()
        }
        self.bindings: dict[tuple[str, str, str], PolicyBinding] = {
            (b.tenant_id, b.policy_id, b.environment.value): b for b in self.store.load_bindings()
        }

        self.endpoints = EndpointRegistry()
        for endpoint in self.store.load_endpoints():
            self.endpoints.register(endpoint)

        self._assert_consistent()

        self.validators = build_validator_registry(self.model_registry)
        for payload in self.store.load_declarative():
            rule = DeclarativeRule(**payload)
            if self_test(rule).passed:
                self.validators.replace(DeclarativeValidator(rule))
        self.engine = PolicyEngine(self.validators, self.audit)
        self._log_startup(path, existed, seeding)

    def _log_startup(self, path, existed: bool, seeded: bool) -> None:
        """Dichiara all'avvio cosa e' stato caricato e da dove.

        E' la riga che avrebbe reso diagnosticabile in un secondo il caso in cui
        il server ripartiva su un database diverso da quello atteso.
        """
        origine = str(path) if path else "backend esterno (TESTUDO_DATABASE_URL)"
        stato = "esistente" if existed else "creato ora"
        logger.info("database: %s (%s)", origine, stato)
        if seeded:
            logger.info("database vuoto: inseriti i dati dimostrativi (TESTUDO_SEED_DEMO attivo)")

        endpoints = sum(len(self.endpoints.list_for_tenant(t)) for t in self.tenants)
        logger.info(
            "caricati: %d endpoint, %d versioni di policy, %d binding, %d validator",
            endpoints, len(self.policies), len(self.bindings), len(self.validators),
        )
        if endpoints == 0:
            logger.warning(
                "nessun endpoint configurato: le chiamate al gateway risponderanno 404. "
                "Configurarne uno da /ui/endpoints.html o con PUT /v1/endpoints%s",
                "" if self.tenants else " (nessun tenant presente: database vuoto)",
            )

    def _assert_consistent(self) -> None:
        """Verifica all'avvio che ogni riferimento sia risolvibile.

        Un binding che punta a una versione di policy inesistente e un endpoint
        che referenzia una policy assente producono, senza questo controllo, un
        errore 500 alla prima richiesta di traffico reale — cioe' davanti al
        cliente. Meglio non partire affatto: e' un difetto di configurazione, e
        va segnalato dove si puo' ancora correggere.
        """
        problemi: list[str] = []
        for (tenant_id, policy_id, environment), binding in self.bindings.items():
            if (tenant_id, policy_id, binding.version) not in self.policies:
                problemi.append(
                    f"binding {policy_id}@{environment} punta alla versione "
                    f"{binding.version}, che non esiste"
                )
        for endpoint in self.store.load_endpoints():
            noti = {pid for (t, pid, _) in self.policies if t == endpoint.tenant_id}
            riferite = {endpoint.policy_id} | {s.policy_id for s in endpoint.subagents}
            mancanti = riferite - noti
            if mancanti:
                problemi.append(
                    f"endpoint '{endpoint.endpoint_id}' referenzia policy inesistenti: "
                    f"{sorted(mancanti)}"
                )
        for endpoint in self.store.load_endpoints():
            if endpoint.fail_closed_turn and not endpoint.turn_entry_names():
                # Non e' un errore di configurazione risolvibile da noi, ma senza
                # avviso il comportamento sarebbe: primo blocco, e l'endpoint
                # resta chiuso indefinitamente. Peggio del blocco di sessione che
                # questa funzionalita' doveva sostituire.
                logger.warning(
                    "endpoint '%s': interruzione del turno attiva ma nessun sottoagente "
                    "marcato come apertura del turno. Dopo il primo blocco l'endpoint "
                    "restera' chiuso: marcare l'agente che apre la catena.",
                    endpoint.endpoint_id,
                )

        if problemi:
            raise RuntimeError(
                "Configurazione incoerente, avvio interrotto:\n  - " + "\n  - ".join(problemi)
            )

    def _seed(self) -> None:
        """Popola la configurazione dimostrativa. Eseguito una sola volta."""
        self.store.save_tenant(DEMO_TENANT)
        for policy in (DEMO_POLICY, AGENT_POLICY, INTERNAL_AGENT_POLICY):
            self.store.save_policy(policy)
        for binding in (DEMO_BINDING, DEMO_BINDING_STAGING, AGENT_BINDING, INTERNAL_AGENT_BINDING):
            self.store.save_binding(binding)
        for endpoint in DEMO_ENDPOINTS:
            self.store.save_endpoint(endpoint)
        for rule in DEMO_CUSTOM_RULES:
            self.store.save_declarative(
                rule.tenant_id, rule.rule_id, rule.definition_hash(), rule.model_dump(mode="json")
            )

    # --- Scritture: memoria e database restano allineati -------------------

    def put_policy(self, policy: PolicyVersion) -> None:
        self.policies[(policy.tenant_id, policy.policy_id, policy.version)] = policy
        self.store.save_policy(policy)

    def put_binding(self, binding: PolicyBinding) -> None:
        self.bindings[(binding.tenant_id, binding.policy_id, binding.environment.value)] = binding
        self.store.save_binding(binding)

    def put_endpoint(self, endpoint) -> None:
        self.endpoints.register(endpoint)
        self.store.save_endpoint(endpoint)

    def drop_endpoint(self, endpoint_id: str) -> None:
        self.endpoints.remove(endpoint_id)
        self.store.delete_endpoint(endpoint_id)

    def put_declarative(self, rule: DeclarativeRule) -> None:
        self.validators.replace(DeclarativeValidator(rule))
        self.store.save_declarative(
            rule.tenant_id, rule.rule_id, rule.definition_hash(), rule.model_dump(mode="json")
        )

    def drop_declarative(self, tenant_id: str, rule_id: str) -> None:
        self.validators.unregister(rule_id)
        self.store.delete_declarative(tenant_id, rule_id)

    def active_policy(self, tenant_id: str, policy_id: str, environment: Environment) -> PolicyVersion:
        binding = self.bindings[(tenant_id, policy_id, environment.value)]
        return self.policies[(tenant_id, policy_id, binding.version)]


def build_platform() -> Platform:
    return Platform()


def build_engine() -> PolicyEngine:
    return build_platform().engine
