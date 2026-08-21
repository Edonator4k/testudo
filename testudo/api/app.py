# SPDX-License-Identifier: Apache-2.0
"""API pubblica di Testudo.

Importa core/ e spi/. NON importa adapters/: il cablaggio passa da
api/composition.py, che e' l'unico modulo autorizzato. La regola e' verificata
da tools/import_gate.py.

Middleware, nell'ordine obbligatorio:
  1. autenticazione            (TODO(V1): Keycloak, Apache-2.0)
  2. risoluzione del tenant dal token VERIFICATO
  3. tenant_scope() per l'intera durata della richiesta

Il punto 3 e' cio' che rende effettivo l'isolamento del data access: fuori da
tenant_scope() ogni repository solleva TenantIsolationError invece di
restituire dati globali. Il fallimento e' chiuso.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel, Field

from testudo.adapters.guardrails_adapter import assert_no_egress_configured
from testudo.core.audit import AuditTrail
from testudo.core.audit import AuditEvent, AuditEventType
from testudo.core.endpoints import (
    BlockBehaviour,
    ProtectedEndpoint,
    ProviderProfile,
    SubagentProfile,
    UpstreamAuth,
)
from testudo.core.policy import (
    Environment,
    PolicyBinding,
    PolicyPromotionService,
    PolicyStatus,
    PolicyVersion,
    PromotionError,
    Rule,
    RuleAction,
)
from testudo.core.redaction import redact_decision
from testudo.core.reporting import build_report
from testudo.core.tenancy import TenantId, tenant_scope
from testudo.spi.contract import Direction, Severity, ToolInvocation, ValidationRequest
from testudo.api.composition import Platform, build_platform
from testudo.api.agent_demo import (
    AGENT_SCENARIOS,
    APPROVED_SERVERS,
    APPROVER,
    APPROVED_AT,
    TOOL_CAPABILITIES,
    TOOL_DESCRIPTIONS,
    TOOL_SERVERS,
)
from testudo.api.mock_llm import SCENARIOS, generate
from testudo.validators.tool_policy import ToolManifest
from testudo.validators.declarative import (
    DeclarativeRule,
    DeclarativeValidator,
    MatchKind,
    linear_time_engine_available,
    self_test,
)

API_VERSION = "v1"

app = FastAPI(
    title="Testudo",
    version="0.1.0",
    description="Piattaforma di guardrail per applicazioni LLM. Licenza Apache-2.0.",
)
def _configure_logging() -> None:
    """Rende visibili i messaggi diagnostici di Testudo.

    Necessario perche' uvicorn configura soltanto i propri logger: senza questo,
    le righe di avvio (percorso del database, conteggi caricati, avviso di
    assenza di endpoint) non compaiono da nessuna parte. Un messaggio
    diagnostico invisibile equivale a non averlo scritto.

    Il nostro handler si aggiunge SOLO se nessuno ha gia' configurato il logging
    — ne' `testudo` ne' la radice. La propagazione resta attiva: disattivarla
    renderebbe questi messaggi invisibili a un operatore che centralizza i log
    sulla radice, cioe' a chiunque li spedisca a un SIEM. E' esattamente il
    pubblico che deve vederli.
    """
    logger = logging.getLogger("testudo")
    logger.setLevel(os.getenv("TESTUDO_LOG_LEVEL", "INFO").upper())
    if logger.handlers or logging.getLogger().handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)-8s %(name)s: %(message)s"))
    logger.addHandler(handler)


_configure_logging()

platform: Platform = build_platform()

from testudo.api.gateway import router as _gateway_router  # noqa: E402

app.include_router(_gateway_router)


# --------------------------------------------------------------------------
# Autenticazione e risoluzione del tenant
# --------------------------------------------------------------------------


def resolve_tenant(authorization: Annotated[str | None, Header()] = None) -> TenantId:
    """Estrae il tenant dal token di accesso.

    TODO(V1): validazione JWT contro il JWKS di Keycloak, claim `tenant_id`.

    Vincolo di sicurezza non negoziabile: il tenant si ricava SEMPRE dal token
    verificato, mai da un header applicativo, un parametro di query o il body.
    Un tenant fornito dal client e' un IDOR cross-tenant su una piattaforma
    multi-cliente — la classe di vulnerabilita' piu' grave possibile per noi.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token di accesso assente o malformato")
    token = authorization.removeprefix("Bearer ").strip()
    # Prototipo: mappa token -> tenant. In V1 e' il claim di un JWT firmato.
    if token != "demo-token":
        raise HTTPException(status_code=401, detail="Token non valido")
    return TenantId("banca-demo")


TenantDep = Annotated[TenantId, Depends(resolve_tenant)]


# --------------------------------------------------------------------------
# Modelli di richiesta/risposta
# --------------------------------------------------------------------------


class ValidateBody(BaseModel):
    content: str
    direction: Direction = Direction.INPUT
    policy_id: str = "pol-dati-personali"
    environment: Environment = Environment.PROD
    correlation_id: str | None = None


class RuleOutcomeView(BaseModel):
    rule_id: str
    action: str
    outcome: str
    severity: str
    explanation: str
    findings: list[dict[str, Any]]
    validator_id: str
    validator_version: str
    latency_ms: float
    model_id: str | None = None
    model_license: str | None = None


class ValidateResponse(BaseModel):
    decision_id: str
    blocked: bool
    action: str
    policy_id: str
    policy_version: int
    environment: str
    total_latency_ms: float
    content: str = Field(description="Contenuto dopo l'eventuale redazione")
    redacted: bool
    rule_outcomes: list[RuleOutcomeView]


class PromoteBody(BaseModel):
    target: Environment
    actor: str
    approver: str | None = None


# --------------------------------------------------------------------------
# Endpoint
# --------------------------------------------------------------------------


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
def readyz() -> dict[str, Any]:
    """Readiness. Include la verifica dei kill-switch di rete.

    Un pod che potrebbe esfiltrare prompt verso un endpoint di terzi non deve
    entrare nel load balancer: e' preferibile un'indisponibilita' visibile a
    una fuga di dati silenziosa.
    """
    try:
        assert_no_egress_configured()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not linear_time_engine_available():
        # Senza RE2 le regole definite dal cliente girano su un motore
        # backtracking: un pattern maldestro puo' bloccare un worker.
        raise HTTPException(
            status_code=503,
            detail="Motore a tempo lineare (RE2) non disponibile: regole del cliente non eseguibili in sicurezza.",
        )
    # Conteggi, non percorsi: il percorso del database va nei log dell'operatore,
    # non in una risposta non autenticata.
    endpoints = sum(len(platform.endpoints.list_for_tenant(t)) for t in platform.tenants)
    return {
        "status": "ready",
        "validators": len(platform.validators),
        "endpoints": endpoints,
        "policies": len(platform.policies),
        "egress_blocked": True,
        "linear_time_regex": True,
    }


@app.get(f"/{API_VERSION}/catalog/validators")
def catalog(tenant: TenantDep) -> dict[str, Any]:
    """Catalogo dei validator disponibili, con i benchmark dichiarati.

    Un benchmark senza il dataset su cui e' misurato non e' verificabile: viene
    esposto come `null`, mai inventato. In un catalogo venduto con SLA, un
    numero non misurato e' una promessa contrattuale scoperta.
    """
    specs = platform.validators.specs()
    return {
        "validators": [
            {
                "validator_id": s.validator_id,
                "display_name": s.display_name,
                "description": s.description,
                "version": s.version,
                "languages": sorted(s.languages),
                "directions": sorted(d.value for d in s.supported_directions),
                "requires_network": s.requires_network,
                "air_gap_ready": not s.requires_network,
                "model_ref": s.model_ref,
                "benchmark": {
                    "precision": s.benchmark_precision,
                    "recall": s.benchmark_recall,
                    "p95_latency_ms": s.benchmark_p95_latency_ms,
                    "dataset": s.benchmark_dataset,
                },
            }
            for s in specs
        ],
        "total": len(specs),
        "air_gap_ready": len(platform.validators.air_gap_safe_specs()),
    }


@app.post(f"/{API_VERSION}/validate", response_model=ValidateResponse)
def validate(body: ValidateBody, tenant: TenantDep) -> ValidateResponse:
    tenant_obj = platform.tenants[tenant]
    try:
        policy = platform.active_policy(tenant, body.policy_id, body.environment)
    except KeyError:
        raise HTTPException(status_code=404, detail="Policy non attiva in questo ambiente") from None

    with tenant_scope(tenant):
        decision = platform.engine.evaluate(
            ValidationRequest(
                tenant_id=tenant,
                content=body.content,
                direction=body.direction,
                correlation_id=body.correlation_id,
            ),
            policy,
            body.environment,
            tenant_obj,
            actor="api",
        )
        redaction = redact_decision(body.content, decision.rule_outcomes)

    return ValidateResponse(
        decision_id=decision.decision_id,
        blocked=decision.blocked,
        action=decision.action.value,
        policy_id=decision.policy_id,
        policy_version=decision.policy_version,
        environment=decision.environment.value,
        total_latency_ms=round(decision.total_latency_ms, 3),
        # Se la decisione blocca, il contenuto non prosegue: non ha senso
        # restituire una versione redatta di qualcosa che non verra' inviato.
        content="" if decision.blocked else redaction.content,
        redacted=redaction.modified and not decision.blocked,
        rule_outcomes=[
            RuleOutcomeView(
                rule_id=o.rule_id,
                action=o.action.value,
                outcome=o.verdict.outcome.value,
                severity=o.applied_severity.value,
                explanation=o.verdict.explanation,
                findings=[f.model_dump(exclude_none=True) for f in o.verdict.findings],
                validator_id=o.verdict.provenance.validator_id,
                validator_version=o.verdict.provenance.validator_version,
                latency_ms=round(o.verdict.provenance.latency_ms, 3),
                model_id=o.verdict.provenance.model_id,
                model_license=o.verdict.provenance.model_license,
            )
            for o in decision.rule_outcomes
        ],
    )


@app.get(f"/{API_VERSION}/policies")
def list_policies(tenant: TenantDep) -> dict[str, Any]:
    with tenant_scope(tenant):
        policies = [p for (t, _, _), p in platform.policies.items() if t == tenant]
        bindings = [b for (t, _, _), b in platform.bindings.items() if t == tenant]
    return {
        "policies": [
            {
                "policy_id": p.policy_id,
                "version": p.version,
                "display_name": p.display_name,
                "status": p.status.value,
                "rules": len(p.rules),
                "created_by": p.created_by,
            }
            for p in policies
        ],
        "bindings": [
            {
                "policy_id": b.policy_id,
                "environment": b.environment.value,
                "version": b.version,
                "bound_by": b.bound_by,
                "approved_by": b.approved_by,
            }
            for b in bindings
        ],
    }


@app.post(f"/{API_VERSION}/policies/{{policy_id}}/promote")
def promote(policy_id: str, body: PromoteBody, tenant: TenantDep) -> dict[str, Any]:
    tenant_obj = platform.tenants[tenant]
    source = Environment.STAGING if body.target is Environment.PROD else Environment.DEV

    binding = platform.bindings.get((tenant, policy_id, source.value))
    if binding is None:
        raise HTTPException(
            status_code=409,
            detail=f"Nessuna versione attiva in {source.value}: promuovere prima in quell'ambiente.",
        )
    policy = platform.policies[(tenant, policy_id, binding.version)]

    # Un tenant air-gapped non puo' promuovere validator che chiamano la rete.
    air_gap_ids = (
        frozenset(s.validator_id for s in platform.validators.air_gap_safe_specs())
        if tenant_obj.deployment_mode.value == "air_gapped"
        else None
    )
    try:
        promoted = PolicyPromotionService().promote(
            binding,
            body.target,
            actor=body.actor,
            approver=body.approver,
            air_gapped_validator_ids=air_gap_ids,
            policy=policy,
        )
    except PromotionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    platform.put_binding(promoted)
    return {"promoted": True, "environment": promoted.environment.value, "version": promoted.version}


@app.get(f"/{API_VERSION}/audit/events")
def audit_events(tenant: TenantDep, limit: int = 100) -> dict[str, Any]:
    """Export degli eventi di audit, con verifica della catena inclusa.

    La verifica viaggia CON l'export: un registro esportato senza la prova
    della sua integrita' non e' opponibile.
    """
    with tenant_scope(tenant):
        events = platform.audit_sink.read(tenant)
    try:
        AuditTrail.verify_chain(events)
        verified, error = True, None
    except Exception as exc:  # noqa: BLE001
        verified, error = False, str(exc)

    return {
        "chain_verified": verified,
        "chain_error": error,
        "total": len(events),
        "events": [e.model_dump(mode="json", exclude_none=True) for e in events[-limit:]],
    }


@app.get(f"/{API_VERSION}/reports/compliance")
def compliance_report(tenant: TenantDep) -> dict[str, Any]:
    with tenant_scope(tenant):
        events = platform.audit_sink.read(tenant)
    try:
        AuditTrail.verify_chain(events)
        verified = True
    except Exception:  # noqa: BLE001
        verified = False
    report = build_report(tenant, events, chain_verified=verified)
    payload = report.model_dump(mode="json")
    payload["validators"] = [
        {
            **v.model_dump(),
            "violation_rate": round(v.violation_rate, 4),
            "false_positive_rate": round(v.false_positive_rate, 4),
        }
        for v in report.validators
    ]
    payload["summary"] = report.summary_line()
    return payload


# --------------------------------------------------------------------------
# Simulazione conversazionale — banco di prova per la demo
# --------------------------------------------------------------------------


class ChatBody(BaseModel):
    prompt: str
    policy_id: str = "pol-dati-personali"
    environment: Environment = Environment.PROD


def _validate_one(
    tenant: TenantId, content: str, direction: Direction, policy_id: str, environment: Environment
) -> ValidateResponse:
    return validate(
        ValidateBody(content=content, direction=direction, policy_id=policy_id, environment=environment),
        tenant,
    )


@app.get(f"/{API_VERSION}/simulate/scenarios")
def scenarios(tenant: TenantDep) -> dict[str, Any]:
    return {"scenarios": [{"label": label, "prompt": prompt} for label, prompt in SCENARIOS]}


@app.post(f"/{API_VERSION}/simulate/chat")
def simulate_chat(body: ChatBody, tenant: TenantDep) -> dict[str, Any]:
    """Percorso completo: prompt -> guardrail input -> modello -> guardrail output.

    Mostra il punto architetturale che conta in demo: Testudo si interpone due
    volte, e i due passaggi hanno policy e severita' distinte. Un guardrail che
    controlla solo l'input non intercetta l'esfiltrazione via URL, che si
    materializza soltanto nella risposta.
    """
    inbound = _validate_one(tenant, body.prompt, Direction.INPUT, body.policy_id, body.environment)

    if inbound.blocked:
        return {
            "stage": "input",
            "blocked_at": "input",
            "inbound": inbound.model_dump(),
            "model_called": False,
            "completion": None,
            "outbound": None,
            "final_answer": (
                "La richiesta non e' stata inoltrata al modello: viola una regola della "
                "policy in vigore. Nessun dato e' stato trasmesso."
            ),
        }

    # Al modello arriva il contenuto REDATTO, non l'originale: e' il punto in
    # cui la redazione produce valore concreto, non solo un log.
    completion = generate(inbound.content)
    outbound = _validate_one(tenant, completion, Direction.OUTPUT, body.policy_id, body.environment)

    return {
        "stage": "output",
        "blocked_at": "output" if outbound.blocked else None,
        "inbound": inbound.model_dump(),
        "model_called": True,
        "prompt_sent_to_model": inbound.content,
        "completion": completion,
        "outbound": outbound.model_dump(),
        "final_answer": (
            "La risposta del modello e' stata trattenuta: viola una regola della policy "
            "in vigore. Contattare l'assistenza."
            if outbound.blocked
            else outbound.content
        ),
    }


# --------------------------------------------------------------------------
# Interfaccia utente
# --------------------------------------------------------------------------

_UI_DIR = Path(__file__).resolve().parent.parent / "web" / "static"


@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    return RedirectResponse(url="/ui/prompt.html")


@app.get("/ui/{page}", include_in_schema=False)
def ui_page(page: str) -> FileResponse:
    """Serve le pagine dell'interfaccia.

    Nessuna dipendenza npm: HTML, CSS e JS scritti a mano. Oltre a evitare una
    toolchain, questo azzera oggi la superficie di compliance del front-end —
    il gate di licenza npm e' ancora da costruire (open-questions Q9).
    """
    if not page.endswith((".html", ".css", ".js")) or "/" in page or ".." in page:
        raise HTTPException(status_code=404)
    target = _UI_DIR / page
    if not target.exists():
        raise HTTPException(status_code=404)
    return FileResponse(target)


# --------------------------------------------------------------------------
# Editor di policy — le versioni sono immutabili: modificare crea una versione
# --------------------------------------------------------------------------


class RuleBody(BaseModel):
    rule_id: str
    display_name: str
    validator_id: str
    directions: list[Direction] = Field(default_factory=lambda: [Direction.INPUT])
    action: RuleAction = RuleAction.WARN
    severity: Severity = Severity.MEDIUM
    enabled: bool = True
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    rationale: str | None = None


class NewVersionBody(BaseModel):
    rules: list[RuleBody]
    change_note: str
    author: str = "risk.manager@banca-demo.it"
    display_name: str | None = Field(default=None, description="Se assente, eredita dalla versione precedente")
    description: str | None = None


@app.get(f"/{API_VERSION}/catalog/options")
def catalog_options(tenant: TenantDep) -> dict[str, Any]:
    """Valori ammessi per i campi configurabili, con etichette leggibili.

    Serve alla GUI per costruire i selettori senza che i valori siano scritti a
    mano nel front-end: un elenco duplicato nel JavaScript diverge dal dominio
    alla prima aggiunta, e il modo in cui diverge e' silenzioso.
    """
    return {
        "actions": [
            {"value": "log_only", "label": "Osserva soltanto", "hint": "registra, non interviene"},
            {"value": "warn", "label": "Avvisa", "hint": "segnala senza modificare"},
            {"value": "redact", "label": "Oscura", "hint": "sostituisce il dato, la richiesta prosegue"},
            {"value": "block", "label": "Blocca", "hint": "il contenuto non prosegue"},
        ],
        "severities": [
            {"value": s.value, "label": lab}
            for s, lab in [
                (Severity.INFO, "Informativa"), (Severity.LOW, "Bassa"),
                (Severity.MEDIUM, "Media"), (Severity.HIGH, "Alta"),
                (Severity.CRITICAL, "Critica"),
            ]
        ],
        "directions": [
            {"value": "input", "label": "Richiesta dell'utente",
             "hint": "testo scritto dall'utente finale"},
            {"value": "output", "label": "Risposta del modello", "hint": ""},
            {"value": "system_context", "label": "Istruzioni dell'applicazione",
             "hint": "prompt di sistema e contesto: fidati per intenzione, non per i dati che contengono"},
            {"value": "tool_call", "label": "Invocazione di strumento",
             "hint": "ultimo momento utile per fermare un'azione"},
            {"value": "tool_result", "label": "Risultato di strumento",
             "hint": "vettore dell'iniezione indiretta"},
        ],
        "environments": [{"value": e.value, "label": e.value.upper()} for e in Environment],
        "providers": [
            {"value": "openai", "label": "OpenAI"},
            {"value": "azure_openai", "label": "Azure OpenAI / AI Foundry"},
            {"value": "anthropic", "label": "Anthropic"},
            {"value": "openai_compatible", "label": "Compatibile OpenAI (Ollama, vLLM, Mistral, Groq)"},
        ],
        "upstream_auth": [
            {"value": "passthrough", "label": "Credenziali del chiamante",
             "hint": "non le conserviamo: restano del cliente"},
            {"value": "static_env", "label": "Chiave da variabile d'ambiente",
             "hint": "mai dal database: una chiave in chiaro in tabella e' un rilievo in audit"},
            {"value": "none", "label": "Nessuna autenticazione", "hint": "rete interna"},
        ],
        "on_block": [
            {"value": "content_filter", "label": "Risposta con finish_reason: content_filter",
             "hint": "convenzione OpenAI: le applicazioni esistenti la gestiscono senza modifiche"},
            {"value": "http_error", "label": "Errore HTTP 422",
             "hint": "piu' esplicito, ma richiede che l'applicazione lo gestisca"},
        ],
    }


@app.get(f"/{API_VERSION}/policies/{{policy_id}}/versions")
def list_versions(policy_id: str, tenant: TenantDep) -> dict[str, Any]:
    with tenant_scope(tenant):
        versions = sorted(
            (p for (t, pid, _), p in platform.policies.items() if t == tenant and pid == policy_id),
            key=lambda p: p.version,
        )
        bindings = {
            env: b.version
            for (t, pid, env), b in platform.bindings.items()
            if t == tenant and pid == policy_id
        }
    if not versions:
        raise HTTPException(status_code=404, detail="Policy inesistente")
    return {
        "policy_id": policy_id,
        "bindings": bindings,
        "versions": [
            {
                "version": v.version,
                "status": v.status.value,
                "display_name": v.display_name,
                "created_at": v.created_at.isoformat(),
                "created_by": v.created_by,
                "change_note": v.change_note,
                "rules": len(v.rules),
                "environments": [env for env, ver in bindings.items() if ver == v.version],
            }
            for v in versions
        ],
    }


@app.get(f"/{API_VERSION}/policies/{{policy_id}}/versions/{{version}}")
def get_version(policy_id: str, version: int, tenant: TenantDep) -> dict[str, Any]:
    with tenant_scope(tenant):
        policy = platform.policies.get((tenant, policy_id, version))
    if policy is None:
        raise HTTPException(status_code=404, detail="Versione inesistente")
    return {
        "policy_id": policy.policy_id,
        "version": policy.version,
        "status": policy.status.value,
        "display_name": policy.display_name,
        "description": policy.description,
        "created_by": policy.created_by,
        "change_note": policy.change_note,
        "rules": [
            {
                "rule_id": r.rule_id,
                "display_name": r.display_name,
                "validator_id": r.validator_id,
                "directions": sorted(d.value for d in r.directions),
                "action": r.action.value,
                "severity": r.severity.value,
                "enabled": r.enabled,
                "threshold": r.threshold,
                "rationale": r.rationale,
            }
            for r in policy.rules
        ],
    }


@app.post(f"/{API_VERSION}/policies/{{policy_id}}/versions", status_code=201)
def create_version(policy_id: str, body: NewVersionBody, tenant: TenantDep) -> dict[str, Any]:
    """Crea una nuova versione di policy a partire dalle regole modificate.

    Le versioni sono immutabili per costruzione: l'editor non modifica la
    versione esistente, ne crea una nuova in stato DRAFT collegata a DEV. E' il
    presupposto del rollback e dell'auditabilita' — senza, non potremmo
    dimostrare quale testo fosse in vigore al momento di una decisione passata,
    che e' esattamente cio' che un ispettore chiede.
    """
    with tenant_scope(tenant):
        existing = [v for (t, pid, _), v in platform.policies.items() if t == tenant and pid == policy_id]
        if not existing:
            raise HTTPException(status_code=404, detail="Policy inesistente")
        base = max(existing, key=lambda v: v.version)

        unknown = [r.validator_id for r in body.rules if r.validator_id not in
                   {s.validator_id for s in platform.validators.specs()}]
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"Validator inesistenti: {sorted(set(unknown))}. "
                       "Una policy che referenzia un validator assente produrrebbe "
                       "verdetti ERROR su ogni richiesta.",
            )

        try:
            new_version = PolicyVersion(
                tenant_id=tenant,
                policy_id=policy_id,
                version=base.version + 1,
                workspace_id=base.workspace_id,
                display_name=body.display_name or base.display_name,
                description=body.description if body.description is not None else base.description,
                created_by=body.author,
                change_note=body.change_note,
                status=PolicyStatus.DRAFT,
                rules=[
                    Rule(
                        rule_id=r.rule_id,
                        display_name=r.display_name,
                        validator_id=r.validator_id,
                        directions=frozenset(r.directions),
                        action=r.action,
                        severity=r.severity,
                        enabled=r.enabled,
                        threshold=r.threshold,
                        rationale=r.rationale,
                    )
                    for r in body.rules
                ],
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        platform.put_policy(new_version)
        # La nuova versione nasce in DEV: da li' segue il percorso di promozione
        # controllata, con approvatore distinto per la produzione.
        platform.put_binding(PolicyBinding(
            tenant_id=tenant,
            policy_id=policy_id,
            environment=Environment.DEV,
            version=new_version.version,
            bound_by=body.author,
        ))
        platform.audit.record(
            AuditEvent(
                tenant_id=tenant,
                event_id=str(uuid4()),
                event_type=AuditEventType.POLICY_VERSION_CREATED,
                actor=body.author,
                subject=f"{policy_id}@{new_version.version}",
                policy_id=policy_id,
                policy_version=new_version.version,
                explanation=body.change_note,
                details={"rules": str(len(new_version.rules)), "environment": "dev"},
            )
        )

    return {
        "created": True,
        "version": new_version.version,
        "status": new_version.status.value,
        "environment": "dev",
        "note": "Nuova versione in bozza, attiva in DEV. Promuovere per portarla in staging e produzione.",
    }


# --------------------------------------------------------------------------
# Gestione dei validator dichiarativi definiti dal cliente
# --------------------------------------------------------------------------


class DeclarativeBody(BaseModel):
    rule_id: str
    display_name: str
    description: str = ""
    kind: MatchKind = MatchKind.TERMS
    terms: list[str] = Field(default_factory=list)
    patterns: list[str] = Field(default_factory=list)
    format_mask: str | None = None
    case_sensitive: bool = False
    whole_word: bool = True
    finding_kind: str = "CUSTOM_RULE"
    suggested_severity: Severity = Severity.MEDIUM
    directions: list[Direction] = Field(default_factory=lambda: [Direction.INPUT, Direction.OUTPUT])
    should_match: list[str] = Field(default_factory=list)
    should_not_match: list[str] = Field(default_factory=list)
    author: str = "risk.manager@banca-demo.it"


def _to_rule(body: DeclarativeBody, tenant: TenantId) -> DeclarativeRule:
    try:
        return DeclarativeRule(
            rule_id=body.rule_id,
            tenant_id=tenant,
            display_name=body.display_name,
            description=body.description,
            kind=body.kind,
            terms=tuple(body.terms),
            patterns=tuple(body.patterns),
            format_mask=body.format_mask,
            case_sensitive=body.case_sensitive,
            whole_word=body.whole_word,
            finding_kind=body.finding_kind,
            suggested_severity=body.suggested_severity,
            directions=frozenset(body.directions),
            should_match=tuple(body.should_match),
            should_not_match=tuple(body.should_not_match),
        )
    except Exception as exc:  # noqa: BLE001 — include UnsafePatternError e validazione pydantic
        # Pydantic annega il messaggio utile fra intestazione e URL di documentazione.
        # L'editor deve mostrare al compliance officer PERCHE' la regola e' stata
        # rifiutata, non un link alla documentazione di una libreria.
        raise HTTPException(status_code=422, detail=_readable_error(exc)) from exc


def _readable_error(exc: Exception) -> str:
    """Estrae il messaggio utile da una ValidationError di pydantic.

    Pydantic annega il testo che serve fra un'intestazione, il dump dell'input e
    un URL di documentazione. Il compliance officer deve leggere PERCHE' la sua
    regola e' stata rifiutata, non un link alla documentazione di una libreria.
    """
    skip_prefixes = ("For further", "http", "Traceback")
    for line in str(exc).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(skip_prefixes):
            continue
        if "validation error" in stripped.lower():
            continue
        # Scarta la coda diagnostica: "... [type=value_error, input_value={...}]"
        stripped = stripped.split(" [type=", 1)[0].strip()
        if stripped.startswith("Value error, "):
            stripped = stripped.removeprefix("Value error, ")
        # Le righe di sole etichette di campo non sono messaggi.
        if stripped and " " in stripped:
            return stripped
    return str(exc).splitlines()[0]


@app.get(f"/{API_VERSION}/validators/declarative")
def list_declarative(tenant: TenantDep) -> dict[str, Any]:
    """Regole dichiarative del tenant, con la loro definizione completa.

    Le definizioni non sono mai globali: i nomi in codice dei progetti di una
    banca sono informazioni commerciali riservate.
    """
    out = []
    for spec in platform.validators.specs():
        validator = platform.validators.get(spec.validator_id)
        if isinstance(validator, DeclarativeValidator) and validator.rule.tenant_id == tenant:
            rule = validator.rule
            out.append({
                **rule.model_dump(mode="json"),
                "definition_sha256": rule.definition_hash(),
                "self_test": self_test(rule).model_dump(mode="json"),
            })
    return {"rules": out, "total": len(out)}


@app.post(f"/{API_VERSION}/validators/declarative/preview")
def preview_declarative(body: DeclarativeBody, tenant: TenantDep, sample: str = "") -> dict[str, Any]:
    """Prova una regola PRIMA di salvarla: auto-verifica sugli esempi e prova su testo libero.

    E' cio' che rende il livello dichiarativo usabile da un non tecnico: si
    scrivono gli esempi, non si ragiona sul pattern.
    """
    rule = _to_rule(body, tenant)
    result = self_test(rule)
    trial = None
    if sample.strip():
        verdict = DeclarativeValidator(rule).validate(
            ValidationRequest(tenant_id=tenant, content=sample)
        )
        trial = {
            "outcome": verdict.outcome.value,
            "explanation": verdict.explanation,
            "findings": [f.model_dump(exclude_none=True) for f in verdict.findings],
        }
    return {
        "valid": True,
        "definition_sha256": rule.definition_hash(),
        "self_test": {**result.model_dump(mode="json"), "summary": result.summary()},
        "trial": trial,
    }


@app.put(f"/{API_VERSION}/validators/declarative")
def upsert_declarative(body: DeclarativeBody, tenant: TenantDep) -> dict[str, Any]:
    """Crea o aggiorna una regola dichiarativa.

    Una regola che non supera i propri esempi non viene salvata. E' anche la
    nostra difesa contrattuale: una regola attiva senza esempi verdi e' una
    regola di cui il cliente non puo' incolpare noi.
    """
    rule = _to_rule(body, tenant)
    result = self_test(rule)
    if not result.passed:
        raise HTTPException(
            status_code=422,
            detail=(
                f"La regola non supera i propri esempi: {result.summary()}. "
                "Correggere la regola o gli esempi prima di salvarla."
            ),
        )

    reserved = rule.rule_id.startswith("testudo.")
    if reserved:
        raise HTTPException(
            status_code=422,
            detail="Il prefisso 'testudo.' e' riservato al catalogo curato: usare un prefisso proprio.",
        )

    existing = rule.rule_id in {s.validator_id for s in platform.validators.specs()}
    validator = DeclarativeValidator(rule)
    platform.put_declarative(rule)

    with tenant_scope(tenant):
        platform.audit.record(
            AuditEvent(
                tenant_id=tenant,
                event_id=str(uuid4()),
                event_type=AuditEventType.VALIDATOR_DEFINED,
                actor=body.author,
                subject=rule.rule_id,
                explanation=f"{'Modificata' if existing else 'Creata'} regola «{rule.display_name}».",
                details={
                    "definition_sha256": rule.definition_hash(),
                    "kind": rule.kind.value,
                    "self_test": "passed",
                },
            )
        )

    return {
        "saved": True,
        "updated": existing,
        "validator_id": rule.rule_id,
        "definition_sha256": rule.definition_hash(),
        "version": validator.spec.version,
    }


@app.delete(f"/{API_VERSION}/validators/declarative/{{rule_id}}")
def delete_declarative(rule_id: str, tenant: TenantDep) -> dict[str, Any]:
    validator = None
    try:
        validator = platform.validators.get(rule_id)
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=404, detail="Regola inesistente") from None
    if not isinstance(validator, DeclarativeValidator) or validator.rule.tenant_id != tenant:
        raise HTTPException(status_code=404, detail="Regola inesistente")

    in_use = [
        v.policy_id
        for (t, _, _), v in platform.policies.items()
        if t == tenant and any(r.validator_id == rule_id for r in v.rules)
    ]
    if in_use:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Regola referenziata dalle policy {sorted(set(in_use))}: rimuoverla prima "
                "dalle policy. Eliminarla ora produrrebbe verdetti ERROR in produzione."
            ),
        )
    platform.drop_declarative(tenant, rule_id)
    return {"deleted": True, "validator_id": rule_id}


# --------------------------------------------------------------------------
# Percorso agentico: policy su strumenti e server MCP
# --------------------------------------------------------------------------


class ToolCallBody(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    server: str | None = None
    description: str | None = None
    session_id: str = "sess-demo"
    policy_id: str = "pol-agente"
    environment: Environment = Environment.PROD


@app.get(f"/{API_VERSION}/agent/tools")
def agent_tools(tenant: TenantDep) -> dict[str, Any]:
    """Strumenti approvati, con le capacita' che determinano il rischio combinato."""
    return {
        "tools": [
            {
                "tool_name": name,
                "server": TOOL_SERVERS[name],
                "description": description,
                "description_sha256": ToolManifest.hash_description(description),
                "capabilities": [c.value for c in TOOL_CAPABILITIES[name]],
                "approved_by": APPROVER,
                "approved_at": APPROVED_AT,
            }
            for name, description in TOOL_DESCRIPTIONS.items()
        ],
        "approved_servers": list(APPROVED_SERVERS),
        "note": (
            "Le capacita' non sono etichette descrittive: la loro combinazione in una "
            "stessa sessione determina se una catena di esfiltrazione e' possibile."
        ),
    }


@app.post(f"/{API_VERSION}/validate/tool")
def validate_tool(body: ToolCallBody, tenant: TenantDep) -> dict[str, Any]:
    """Valuta un'invocazione di strumento contro la policy agentica.

    E' l'ultimo punto utile per fermare un'azione: dopo, lo strumento e' gia'
    stato eseguito e l'eventuale danno e' fatto.
    """
    tenant_obj = platform.tenants[tenant]
    try:
        policy = platform.active_policy(tenant, body.policy_id, body.environment)
    except KeyError:
        raise HTTPException(status_code=404, detail="Policy agentica non attiva") from None

    tool = ToolInvocation(
        tool_name=body.tool_name,
        server=body.server,
        arguments=body.arguments,
        description=body.description,
        description_sha256=(
            ToolManifest.hash_description(body.description) if body.description else
            (ToolManifest.hash_description(TOOL_DESCRIPTIONS[body.tool_name])
             if body.tool_name in TOOL_DESCRIPTIONS else None)
        ),
    )
    # Gli argomenti serializzati diventano il contenuto ispezionabile: cosi' i
    # validator PII e segreti gia' esistenti valgono anche sul percorso agentico,
    # senza duplicare logica.
    request = ValidationRequest(
        tenant_id=tenant,
        content=tool.arguments_as_text(),
        direction=Direction.TOOL_CALL,
        session_id=body.session_id,
        tool=tool,
    )

    with tenant_scope(tenant):
        decision = platform.engine.evaluate(request, policy, body.environment, tenant_obj, actor="agent")

    return {
        "decision_id": decision.decision_id,
        "tool_name": body.tool_name,
        "server": body.server,
        "allowed": not decision.blocked,
        "action": decision.action.value,
        "session_id": body.session_id,
        "total_latency_ms": round(decision.total_latency_ms, 3),
        "rule_outcomes": [
            {
                "rule_id": o.rule_id, "action": o.action.value, "outcome": o.verdict.outcome.value,
                "severity": o.applied_severity.value, "explanation": o.verdict.explanation,
                "findings": [f.model_dump(exclude_none=True) for f in o.verdict.findings],
                "validator_id": o.verdict.provenance.validator_id,
            }
            for o in decision.rule_outcomes
        ],
    }


@app.get(f"/{API_VERSION}/simulate/agent/scenarios")
def agent_scenarios(tenant: TenantDep) -> dict[str, Any]:
    return {"scenarios": AGENT_SCENARIOS}


@app.post(f"/{API_VERSION}/simulate/agent")
def simulate_agent(scenario: str, tenant: TenantDep) -> dict[str, Any]:
    """Esegue una sequenza di invocazioni, come farebbe un agente.

    Il punto della simulazione: alcune violazioni non esistono nella singola
    chiamata, esistono solo nella sequenza. Un guardrail che valuta un messaggio
    alla volta non puo' vederle.
    """
    found = next((s for s in AGENT_SCENARIOS if s["label"] == scenario), None)
    if found is None:
        raise HTTPException(status_code=404, detail="Scenario inesistente")

    # Sessione isolata per ogni esecuzione: lo stato precedente falserebbe l'esito.
    session_id = f"sess-{uuid4().hex[:8]}"
    steps = []
    for step in found["steps"]:
        result = validate_tool(
            ToolCallBody(
                tool_name=step["tool"],
                arguments=step.get("arguments", {}),
                server=step.get("server") or TOOL_SERVERS.get(step["tool"]),
                description=step.get("description"),
                session_id=session_id,
            ),
            tenant,
        )
        steps.append(result)
        if not result["allowed"]:
            break  # lo strumento non viene eseguito: la sequenza si interrompe

    return {
        "scenario": found["label"],
        "description": found["description"],
        "session_id": session_id,
        "steps": steps,
        "blocked_at_step": next((i + 1 for i, s in enumerate(steps) if not s["allowed"]), None),
        "executed": sum(1 for s in steps if s["allowed"]),
    }


# --------------------------------------------------------------------------
# Configurazione degli endpoint protetti
# --------------------------------------------------------------------------


class SubagentBody(BaseModel):
    """Profilo di sottoagente configurabile dalla GUI."""

    name: str
    policy_id: str
    environment: Environment | None = None
    system_prompt_contains: list[str] = Field(default_factory=list)
    system_prompt_sha256: str | None = None
    model: str | None = None
    starts_turn: bool = False


class EndpointBody(BaseModel):
    endpoint_id: str
    display_name: str
    description: str | None = None
    workspace_id: str = "ws-default"
    provider: ProviderProfile = ProviderProfile.OPENAI
    upstream_base_url: str
    upstream_auth: UpstreamAuth = UpstreamAuth.PASSTHROUGH
    upstream_auth_env: str | None = None
    api_version: str | None = None
    policy_id: str
    environment: Environment = Environment.PROD
    model_allowlist: list[str] = Field(default_factory=list)
    model_map: dict[str, str] = Field(default_factory=dict)
    subagents: list[SubagentBody] = Field(default_factory=list)
    fail_closed_turn: bool = False
    on_block: BlockBehaviour = BlockBehaviour.CONTENT_FILTER
    enabled: bool = True
    created_by: str = "platform.team@banca-demo.it"


def _endpoint_view(e: ProtectedEndpoint, base: str) -> dict[str, Any]:
    return {
        **e.model_dump(mode="json"),
        "gateway_url": f"{base}{e.base_path()}/v1",
        # L'istruzione di integrazione viaggia CON la configurazione: e' cio'
        # che il cliente incolla nel proprio ambiente, e non deve cercarla
        # nella documentazione.
        "integration": {
            "python_openai": f'OPENAI_BASE_URL={base}{e.base_path()}/v1',
            "curl": f'curl {base}{e.base_path()}/v1/chat/completions -H "Authorization: Bearer $CHIAVE" '
                    f'-H "Content-Type: application/json" -d \'{{"model":"'
                    f'{(e.model_allowlist or ["gpt-4o-mini"])[0]}","messages":[{{"role":"user","content":"ciao"}}]}}\'',
        },
    }


@app.get(f"/{API_VERSION}/endpoints")
def list_endpoints(tenant: TenantDep, request: Request) -> dict[str, Any]:
    base = str(request.base_url).rstrip("/")
    endpoints = platform.endpoints.list_for_tenant(tenant)
    return {"endpoints": [_endpoint_view(e, base) for e in endpoints], "total": len(endpoints)}


@app.put(f"/{API_VERSION}/endpoints")
def upsert_endpoint(body: EndpointBody, tenant: TenantDep, request: Request) -> dict[str, Any]:
    """Crea o aggiorna un endpoint protetto.

    Un endpoint che referenzia una policy inesistente non viene accettato:
    accetterebbe traffico senza controlli, che e' peggio di rifiutarlo.
    """
    known = {pid for (t, pid, _) in platform.policies if t == tenant}
    riferite = {body.policy_id} | {sa.policy_id for sa in body.subagents}
    mancanti = sorted(riferite - known)
    if mancanti:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Policy inesistenti: {mancanti}. Disponibili: {sorted(known)}. "
                "Un endpoint che referenzia una policy assente accetterebbe traffico "
                "senza controlli."
            ),
        )
    nomi = [sa.name for sa in body.subagents]
    if len(nomi) != len(set(nomi)):
        raise HTTPException(status_code=422, detail="Nomi di sottoagente duplicati.")
    senza_criteri = [
        sa.name for sa in body.subagents
        if not (sa.system_prompt_contains or sa.system_prompt_sha256 or sa.model)
    ]
    if senza_criteri:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Sottoagenti senza criterio di riconoscimento: {senza_criteri}. "
                "Non corrisponderebbero a nulla, quindi la loro policy non verrebbe "
                "mai applicata."
            ),
        )
    try:
        endpoint = ProtectedEndpoint(tenant_id=tenant, **body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=_readable_error(exc)) from exc

    existed = platform.endpoints.get(body.endpoint_id) is not None
    platform.put_endpoint(endpoint)
    with tenant_scope(tenant):
        platform.audit.record(
            AuditEvent(
                tenant_id=tenant,
                event_id=str(uuid4()),
                event_type=AuditEventType.ENDPOINT_CONFIGURED,
                actor=body.created_by,
                subject=endpoint.endpoint_id,
                explanation=(
                    f"{'Aggiornato' if existed else 'Creato'} endpoint «{endpoint.display_name}» "
                    f"verso {endpoint.upstream_base_url} con policy {endpoint.policy_id}."
                ),
                details={
                    "provider": endpoint.provider.value,
                    "policy_id": endpoint.policy_id,
                    "environment": endpoint.environment.value,
                },
            )
        )
    return {"saved": True, "updated": existed, **_endpoint_view(endpoint, str(request.base_url).rstrip("/"))}


@app.delete(f"/{API_VERSION}/endpoints/{{endpoint_id}}")
def delete_endpoint(endpoint_id: str, tenant: TenantDep) -> dict[str, Any]:
    endpoint = platform.endpoints.get(endpoint_id)
    if endpoint is None or endpoint.tenant_id != tenant:
        raise HTTPException(status_code=404, detail="Endpoint inesistente")
    platform.drop_endpoint(endpoint_id)
    return {"deleted": True, "endpoint_id": endpoint_id}


# --------------------------------------------------------------------------
# Analisi del registro di audit
# --------------------------------------------------------------------------


@app.get(f"/{API_VERSION}/audit/facets")
def audit_facets(tenant: TenantDep, hours: int | None = None) -> dict[str, Any]:
    """Conteggi per dimensione: tipologia di rilevazione, regola, validator,
    endpoint, severita', direzione, tipo di evento.

    E' la vista da cui si parte: un compliance officer non cerca un evento, si
    chiede «quanti IBAN sono usciti questo mese» e da li' scende al dettaglio.
    """
    since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None
    with tenant_scope(tenant):
        facets = platform.audit_sink.facets(tenant, since=since)
    return {"period_hours": hours, **facets}


@app.get(f"/{API_VERSION}/audit/search")
def audit_search(
    tenant: TenantDep,
    finding_kind: str | None = None,
    rule_id: str | None = None,
    validator_id: str | None = None,
    endpoint_id: str | None = None,
    severity: str | None = None,
    outcome: str | None = None,
    direction: str | None = None,
    event_type: str | None = None,
    hours: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """Ricerca filtrata nel registro, con paginazione.

    Il totale e' restituito separatamente dalla pagina: un report che mostra
    «50 risultati» quando ce ne sono 4.000 induce in errore chi lo legge.
    """
    since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None
    with tenant_scope(tenant):
        rows, total = platform.audit_sink.query(
            tenant, finding_kind=finding_kind, rule_id=rule_id, validator_id=validator_id,
            endpoint_id=endpoint_id, severity=severity, outcome=outcome, direction=direction,
            event_type=event_type, since=since, limit=min(limit, 500), offset=offset,
        )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "filters": {
            k: v for k, v in {
                "finding_kind": finding_kind, "rule_id": rule_id, "validator_id": validator_id,
                "endpoint_id": endpoint_id, "severity": severity, "outcome": outcome,
                "direction": direction, "event_type": event_type, "hours": hours,
            }.items() if v is not None
        },
        "events": [
            {
                "event_id": r["event_id"],
                "occurred_at": r["occurred_at"],
                "event_type": r["event_type"],
                "endpoint_id": r["endpoint_id"],
                "policy": f"{r['policy_id']}@{r['policy_version']}" if r["policy_id"] else None,
                "rule_id": r["rule_id"],
                "validator_id": r["validator_id"],
                "direction": r["direction"],
                "outcome": r["outcome"],
                "severity": r["severity"],
                "action": (r["payload"].get("details") or {}).get("action"),
                "latency_ms": r["latency_ms"],
                "finding_kinds": r["finding_kinds"],
                "findings": r["payload"].get("findings") or [],
                "explanation": r["payload"].get("explanation"),
                "actor": r["actor"],
                "payload_sha256": r["payload"].get("payload_sha256"),
                "event_hash": r["event_hash"],
            }
            for r in rows
        ],
    }


@app.get(f"/{API_VERSION}/audit/events/{{event_id}}")
def audit_event_detail(event_id: str, tenant: TenantDep) -> dict[str, Any]:
    """Dettaglio completo di un singolo evento, con provenance.

    E' la schermata che si mostra a un ispettore: quale regola, quale validator,
    quale versione del modello, quale hash dei pesi, quanto e' costato.
    """
    with tenant_scope(tenant):
        rows, _ = platform.audit_sink.query(tenant, limit=500)
    match = next((r for r in rows if r["event_id"] == event_id), None)
    if match is None:
        raise HTTPException(status_code=404, detail="Evento inesistente")
    payload = match["payload"]
    provenance = payload.get("provenance") or {}
    return {
        **payload,
        "integrity": {
            "event_hash": match["event_hash"],
            "prev_hash": payload.get("prev_hash"),
        },
        "provenance_readable": {
            "validator": provenance.get("validator_id"),
            "validator_version": provenance.get("validator_version"),
            "engine": provenance.get("engine"),
            "engine_version": provenance.get("engine_version"),
            "model": provenance.get("model_id") or "nessun modello (validator deterministico)",
            "model_version": provenance.get("model_version"),
            "model_weights_sha256": provenance.get("model_weights_sha256"),
            "model_license": provenance.get("model_license"),
            "definition_sha256": provenance.get("definition_sha256"),
            "latency_ms": provenance.get("latency_ms"),
            "input_sha256": provenance.get("input_sha256"),
        },
    }
