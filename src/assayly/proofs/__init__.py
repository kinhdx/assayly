"""Proof tests: generated tests that fail while a confirmed finding is present.

A check attaches a :class:`ProofSpec` to a confirmed finding: a template name and the facts the
template needs (a table name, a server name, a file path). :func:`render` turns it into a
self-contained ``unittest`` file: the template's fixed code plus the facts, base64-encoded JSON, so
names read from the audited target can never become code.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from typing import Any

FRAMEWORK = "unittest"
MAX_FACTS_BYTES = 10_000

# The checks' own reading code (standard library only) is embedded in the tests that need it, so
# a proof test reads files exactly as the check that reported the finding.
_MCP_PARTS = ("assayly.packs.ai:_jsonc", "assayly.packs.ai:_mcp_reading", "_mcp")
# Template name -> shared parts it uses, in order, after the prelude.
TEMPLATES: dict[str, tuple[str, ...]] = {
    "supabase_rls_enabled": ("assayly.packs.app:_sql_replay",),
    "mcp_credential_reference": _MCP_PARTS,
    "mcp_package_pinned": _MCP_PARTS,
    "mcp_url_https": _MCP_PARTS,
    "mcp_trust_removed": _MCP_PARTS,
    "agent_setting_removed": (
        "assayly.packs.ai:_jsonc",
        "assayly.packs.ai:_agent_reading",
        "_agent",
    ),
    "agent_flag_removed": ("assayly.packs.ai:_agent_reading",),
    "agent_input_removed": ("assayly.packs.ai:_agent_reading",),
    "model_id_removed": ("assayly.packs.ai:_model_reading",),
    "dependency_removed": ("assayly.packs.app:_walk", "assayly.packs.app:_deps_reading"),
    "vulnerable_version_removed": ("assayly.packs.app:_lockfiles",),
}
_PRELUDE = "_proof_prelude"
_PLACEHOLDER = '"__FACTS__"'
# Imports of the shared parts (by module name in templates, by full name between parts), which
# exist only while the code is linted and tested in this repository; rendering inlines the parts.
_PART_IMPORT = re.compile(
    r"^from (?:_\w+|__future__|assayly\.packs\.\w+\._\w+) import (?:\([^)]*\)|[^\n]*)\n",
    re.MULTILINE,
)


@dataclass(frozen=True)
class ProofSpec:
    finding_id: str
    template: str
    facts: Mapping[str, Any]


def spec_problem(spec: ProofSpec) -> str | None:
    """Why a spec cannot be rendered, or None when it can."""
    if spec.template not in TEMPLATES:
        return f"unknown proof template {spec.template!r}"
    return facts_problem(spec)


def facts_problem(spec: ProofSpec) -> str | None:
    """Why the facts cannot be embedded (they come from the target), or None."""
    try:
        encoded = json.dumps(dict(spec.facts), sort_keys=True).encode("utf-8")
    except (TypeError, ValueError):
        return "proof facts are not JSON"
    if len(encoded) > MAX_FACTS_BYTES:
        return "proof facts are too large"
    return None


def render(spec: ProofSpec) -> str:
    """The test file's source. Raises ValueError for a spec that :func:`spec_problem` rejects."""
    problem = spec_problem(spec)
    if problem:
        raise ValueError(problem)
    facts = json.dumps(dict(spec.facts), sort_keys=True).encode("utf-8")
    prelude = _source(_PRELUDE).replace(
        _PLACEHOLDER, '"' + base64.b64encode(facts).decode("ascii") + '"', 1
    )
    parts = [_PART_IMPORT.sub("", _source(name)) for name in TEMPLATES[spec.template]]
    body = _PART_IMPORT.sub("", _source(spec.template))
    return "\n\n".join([prelude.rstrip(), *(p.strip() for p in parts), body.strip()]) + "\n"


def parse(source: str, name: str) -> ProofSpec | None:
    """The spec a test file was rendered from, when it is exactly what :func:`render` gives.

    ``name`` is the file name, ``proof-NNN-<template>.py``. Anything else (an edited file, an
    unknown template) is None: a test that does not come from assayly proves nothing.
    """
    found = _FILE_NAME.fullmatch(name)
    facts = _FACTS_LITERAL.search(source)
    if not found or not facts:
        return None
    template = found.group("template").replace("-", "_")
    try:
        spec = ProofSpec("", template, json.loads(base64.b64decode(facts.group(1), validate=True)))
        return spec if spec_problem(spec) is None and render(spec) == source else None
    except (ValueError, TypeError):
        return None


def file_name(index: int, template: str) -> str:
    return f"proof-{index:03d}-{template.replace('_', '-')}.py"


_FILE_NAME = re.compile(r"proof-\d{3}-(?P<template>[a-z]+(?:-[a-z]+)*)\.py")
_FACTS_LITERAL = re.compile(r'b64decode\("([A-Za-z0-9+/=]*)"\)')


def _source(name: str) -> str:
    """A template, or ``package:module`` for a module shared with a check (stdlib only)."""
    package, _, module = name.rpartition(":")
    base = files(package) if package else files("assayly.proofs") / "templates"
    return (base / f"{module}.py").read_text(encoding="utf-8")
