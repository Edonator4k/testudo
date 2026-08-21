# SPDX-License-Identifier: Apache-2.0
"""Core di dominio di Testudo.

REGOLA VINCOLANTE: nessun import di librerie upstream di validazione
(presidio, llm_guard, guardrails, transformers, torch). Verificato in CI da
tools/import_gate.py. Motivazione in docs/architecture.md §1 e §4.
"""
