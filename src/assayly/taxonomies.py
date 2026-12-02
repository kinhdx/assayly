"""External taxonomies that findings are mapped to, with the list versions the checks emit.

The names and versions here must match the taxonomy files the reports load
(``assayly/reporting/data/taxonomies``), so a finding's classification finds its register row.
"""

from __future__ import annotations

from assayly.models import Classification

LLM_TOP10 = ("OWASP LLM Top 10", "2025")
AGENTIC_TOP10 = ("OWASP Agentic Top 10", "2026 (2025-12-09)")


def llm(number: int) -> Classification:
    return Classification(
        taxonomy=LLM_TOP10[0], taxonomy_version=LLM_TOP10[1], id=f"LLM{number:02d}:2025"
    )


def asi(number: int) -> Classification:
    return Classification(
        taxonomy=AGENTIC_TOP10[0], taxonomy_version=AGENTIC_TOP10[1], id=f"ASI{number:02d}"
    )
