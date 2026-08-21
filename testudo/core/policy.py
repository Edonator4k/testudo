# SPDX-License-Identifier: Apache-2.0
"""Modello di dominio delle policy — punto di vendita #1.

Perche' e' COSTRUISCI e non ADOTTA (docs/component-analysis.md §3.4): OPA/Rego
e i DSL upstream esistono e sono Apache-2.0, ma parlano a sviluppatori. Il
nostro utente e' un risk manager o un compliance officer. La distanza fra i due
E' il prodotto: non e' un dettaglio di presentazione sopra un motore esistente.

Zero import upstream (verificato in CI da tools/import_gate.py).
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Sequence

from pydantic import BaseModel, ConfigDict, Field, model_validator

from testudo.core.tenancy import TenantId, TenantScoped, WorkspaceId
from testudo.spi.contract import Direction, Severity


class Environment(str, Enum):
    """Ambienti con promozione controllata: dev -> staging -> prod."""

    DEV = "dev"
    STAGING = "staging"
    PROD = "prod"


PROMOTION_PATH: dict[Environment, Environment | None] = {
    Environment.DEV: Environment.STAGING,
    Environment.STAGING: Environment.PROD,
    Environment.PROD: None,
}


class RuleAction(str, Enum):
    """Cosa fare quando la regola scatta."""

    BLOCK = "block"
    REDACT = "redact"
    WARN = "warn"
    LOG_ONLY = "log_only"
    """Modalita' shadow: la regola valuta e registra ma non interviene.

    Indispensabile in vendita — nessun cliente attiva un blocco in produzione
    senza aver prima misurato i falsi positivi sul proprio traffico. E' anche
    il modo in cui alimentiamo i benchmark del catalogo con dati reali.
    """


class RuleKind(str, Enum):
    VALIDATOR = "validator"
    COMPOSITE = "composite"
    """TODO(V1): combinazione booleana di regole. Il contratto e' previsto qui
    per non doverlo introdurre dopo con una migrazione dei dati."""


class Rule(BaseModel):
    """Singola regola. Riferisce un validator per id, mai un'implementazione."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    display_name: str = Field(description="Scritto dal risk manager, mostrato nei report")
    kind: RuleKind = RuleKind.VALIDATOR

    validator_id: str
    directions: frozenset[Direction] = frozenset({Direction.INPUT})

    action: RuleAction = RuleAction.WARN
    severity: Severity = Severity.MEDIUM
    """La severita' e' decisa QUI, dal cliente, non dal validator.

    E' la ragione per cui Outcome e Severity sono assi separati nell'SPI: lo
    stesso rilevamento di IBAN e' CRITICAL per un'assicurazione e INFO per un
    help desk. Fonderli renderebbe il catalogo non riutilizzabile."""

    enabled: bool = True
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    rationale: str | None = Field(
        default=None,
        description=(
            "Perche' questa regola esiste — es. 'Art. 9 GDPR, categorie "
            "particolari'. Compilato dal compliance officer e riportato "
            "nell'export di audit: e' cio' che rende il report difendibile "
            "davanti a un ispettore, invece di un elenco di identificatori."
        ),
    )


class PolicyStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    ARCHIVED = "archived"


class PolicyVersion(TenantScoped):
    """Versione immutabile di una policy.

    Immutabile per costruzione: una modifica crea una nuova versione. E' il
    presupposto del rollback e dell'auditabilita' — se le versioni fossero
    modificabili non potremmo dimostrare quale testo fosse in vigore al momento
    di una decisione passata, che e' precisamente cio' che un ispettore chiede.
    """

    model_config = ConfigDict(frozen=True)

    policy_id: str
    version: int = Field(ge=1)
    workspace_id: WorkspaceId

    display_name: str
    description: str | None = None
    rules: Sequence[Rule]

    status: PolicyStatus = PolicyStatus.DRAFT
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    created_by: str
    change_note: str | None = Field(
        default=None, description="Cosa e' cambiato rispetto alla versione precedente"
    )

    @model_validator(mode="after")
    def _rule_ids_unique(self) -> "PolicyVersion":
        ids = [r.rule_id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule_id duplicati nella stessa versione di policy")
        return self

    def enabled_rules(self, direction: Direction) -> list[Rule]:
        return [r for r in self.rules if r.enabled and direction in r.directions]


class PolicyBinding(TenantScoped):
    """Quale versione di policy e' in vigore in quale ambiente.

    La separazione fra PolicyVersion (immutabile) e PolicyBinding (mutabile) e'
    cio' che rende promozione e rollback operazioni atomiche e reversibili:
    il rollback e' un cambio di puntatore, non una modifica di contenuto.
    """

    model_config = ConfigDict(frozen=True)

    policy_id: str
    environment: Environment
    version: int
    bound_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    bound_by: str
    approved_by: str | None = Field(
        default=None,
        description=(
            "Obbligatorio per PROD: separazione dei compiti (ISO 27001 A.5.3). "
            "Chi promuove non puo' essere chi approva."
        ),
    )


class PromotionError(RuntimeError):
    pass


class PolicyPromotionService:
    """Promozione controllata fra ambienti.

    Regole di dominio applicate qui, non nei controller: sono requisiti di
    audit del cliente, e un controller non e' un posto difendibile dove
    tenerli.
    """

    def promote(
        self,
        binding: PolicyBinding,
        target: Environment,
        actor: str,
        approver: str | None = None,
        air_gapped_validator_ids: frozenset[str] | None = None,
        policy: PolicyVersion | None = None,
    ) -> PolicyBinding:
        expected = PROMOTION_PATH[binding.environment]
        if expected != target:
            raise PromotionError(
                f"Promozione non consentita da {binding.environment.value} a {target.value}. "
                f"Percorso ammesso: {binding.environment.value} -> "
                f"{expected.value if expected else 'nessuno'}. "
                "Saltare staging e' il modo tipico in cui un falso positivo arriva "
                "in produzione da un cliente."
            )

        if target is Environment.PROD:
            if approver is None:
                raise PromotionError("La promozione in PROD richiede un approvatore distinto (ISO 27001 A.5.3).")
            if approver == actor:
                raise PromotionError("Separazione dei compiti: chi promuove non puo' approvare.")

        # Un tenant air-gapped non puo' promuovere validator che chiamano la rete.
        if air_gapped_validator_ids is not None and policy is not None:
            offending = [
                r.validator_id
                for r in policy.rules
                if r.enabled and r.validator_id not in air_gapped_validator_ids
            ]
            if offending:
                raise PromotionError(
                    "Validator con dipendenze di rete non promuovibili in ambiente "
                    f"air-gapped: {sorted(set(offending))}"
                )

        return PolicyBinding(
            tenant_id=binding.tenant_id,
            policy_id=binding.policy_id,
            environment=target,
            version=binding.version,
            bound_by=actor,
            approved_by=approver,
        )

    def rollback(self, binding: PolicyBinding, to_version: int, actor: str) -> PolicyBinding:
        """Rollback a una versione precedente.

        Non richiede approvatore: in un incidente, imporre una seconda firma
        allunga il tempo di ripristino. Il rollback e' comunque registrato
        nell'audit trail e resta contestabile a posteriori — la scelta e'
        deliberata e va dichiarata al cliente nel dossier di sicurezza.
        """
        if to_version >= binding.version:
            raise PromotionError(f"Rollback richiede una versione precedente a {binding.version}")
        return PolicyBinding(
            tenant_id=binding.tenant_id,
            policy_id=binding.policy_id,
            environment=binding.environment,
            version=to_version,
            bound_by=actor,
            approved_by=binding.approved_by,
        )
