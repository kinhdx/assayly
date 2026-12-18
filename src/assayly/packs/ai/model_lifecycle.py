"""Models that code or jobs call after the provider deprecated, redirected or shut them down.

Reads the code and configuration files listed in the ``lifecycle.scope`` block of
``data/models.yaml`` (tests, docs and examples are left out) and reports, once per file and id:

- a model the provider has shut down: calls to it fail;
- a model id the provider now serves with another model: behaviour changed without a code change;
- a deprecated model, with its shutdown date;
- a floating alias (``-latest``): the model behind it changes with each release.

Status comes from the provider pages listed in the catalog, as of the date they were read, so the
same code gives the same findings until the catalog is updated. Nothing is executed.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Any, ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.ai._model_reading import family_pattern, id_pattern, model_hits
from assayly.packs.app._tools import cwe, iter_files
from assayly.taxonomies import llm

TOOL = ToolInfo(name="assayly", version=__version__)
MAX_BYTES = 1_000_000
_PROVIDERS = {"anthropic": "Anthropic", "openai": "OpenAI", "google": "Google"}


@dataclass(frozen=True)
class Entry:
    provider: str
    status: str  # retired | redirected | deprecated
    shutdown: str | None
    replacement: str | None
    served_by: str | None


@dataclass(frozen=True)
class Lifecycle:
    read: str
    sources: dict[str, str]
    alias_sources: dict[str, str]  # id prefix -> page
    entries: dict[str, Entry]  # lower-case id
    keyed: frozenset[str]  # ids that count only after a model key
    pattern: re.Pattern[str]
    families: re.Pattern[str]  # any id of a known model family, current or not
    named: re.Pattern[str]  # any id this catalog names
    scope: dict[str, list[str]]

    def successor(self, entry: Entry) -> tuple[str | None, str | None]:
        """The page's replacement and, when that one is shut down too, the first in its chain
        that is not."""
        named = current = entry.replacement
        seen: set[str] = set()
        while current and current not in seen:
            seen.add(current)
            following = self.entries.get(current.lower())
            if following is None or following.status != "retired":
                break
            current = following.replacement
        return named, current


@cache
def load_lifecycle() -> Lifecycle:
    text = (files("assayly.packs.ai") / "data" / "models.yaml").read_text(encoding="utf-8")
    catalog: dict[str, Any] = yaml.safe_load(text)
    data: dict[str, Any] = catalog["lifecycle"]
    entries: dict[str, Entry] = {}
    for item in data["models"]:
        entry = Entry(
            provider=item["provider"],
            status=item["status"],
            shutdown=item.get("shutdown"),
            replacement=item.get("replacement"),
            served_by=item.get("served_by"),
        )
        for model_id in item["ids"]:
            entries[str(model_id).lower()] = entry
    # Every id this file names (priced models, shut-down ones and their successors) also makes a
    # file one the check applies to, beside the family prefixes.
    named = {str(m["id"]) for m in catalog["models"]} | set(entries)
    named |= {e.replacement or "" for e in entries.values()}
    named |= {e.served_by or "" for e in entries.values()}
    named.discard("")
    return Lifecycle(
        read=str(data["read"]),
        sources=dict(data["sources"]),
        alias_sources=dict(data["aliases"]["sources"]),
        entries=entries,
        keyed=frozenset(k.lower() for k in data["keyed"]),
        pattern=id_pattern(entries, data["aliases"]["pattern"], data["keyed"]),
        families=family_pattern(data["families"]),
        named=id_pattern(named, None, data["keyed"]),
        scope=dict(data["scope"]),
    )


def in_scope(rel: str, scope: dict[str, list[str]]) -> bool:
    path = PurePosixPath(rel)
    name = path.name.lower()
    if any(part.lower() in scope["skip_dirs"] for part in path.parts[:-1]):
        return False
    if name in scope["skip_names"] or any(
        fnmatch.fnmatchcase(name, p.lower()) for p in scope["skip_name_patterns"]
    ):
        return False
    return (
        path.suffix.lower() in scope["extensions"]
        or name in {n.lower() for n in scope["names"]}
        or any(fnmatch.fnmatchcase(name, p.lower()) for p in scope["name_patterns"])
    )


class ModelLifecycleCheck(Check):
    id = "ai.model-lifecycle"
    report_rules, report_covers = declared_rules("assayly.packs.ai", id)
    title = "Deprecated, retired and floating model ids"
    description: ClassVar[str] = (
        "Reports model ids in code and configuration that the provider has shut down, serves "
        "with another model or has deprecated, and floating '-latest' aliases."
    )
    reports_inputs: ClassVar[bool] = True

    def __init__(self, lifecycle: Lifecycle | None = None) -> None:
        self._lifecycle = lifecycle

    def run(self, ctx: CheckContext) -> list[Finding]:
        lifecycle = self._lifecycle or load_lifecycle()
        findings: list[Finding] = []
        skipped: list[str] = []
        for path in iter_files(ctx.target):
            rel = path.relative_to(ctx.target).as_posix()
            if not in_scope(rel, lifecycle.scope):
                continue
            try:
                Location(path=rel)
            except ValidationError:  # a name the report cannot hold
                continue
            text = _read(path)
            if text is None:
                skipped.append(rel)
                continue
            found = _file_findings(ctx, lifecycle, rel, text)
            # Only a file that names a model, current or not, had something to check.
            if found or _names_model(lifecycle, text):
                ctx.note_input(rel)
            findings.extend(found)
        if skipped:
            findings.append(_incomplete(ctx, skipped))
        return findings


def _names_model(lifecycle: Lifecycle, text: str) -> bool:
    """Whether the text names a model: an id the catalog lists, or one of a known family. A
    family match that is a keyed id (``gpt-image-1``) counts only through the catalog pattern,
    which wants a model key before it."""
    if lifecycle.named.search(text):
        return True
    return any(m.group(0).lower() not in lifecycle.keyed for m in lifecycle.families.finditer(text))


def _read(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None


def _file_findings(ctx: CheckContext, lifecycle: Lifecycle, rel: str, text: str) -> list[Finding]:
    lines: dict[str, list[int]] = {}
    for line, model_id in model_hits(text, lifecycle.pattern):
        lines.setdefault(model_id, []).append(line)
    found: list[Finding] = []
    for model_id, at in lines.items():
        entry = lifecycle.entries.get(model_id)
        finding = (
            _alias(ctx, lifecycle, rel, model_id, at)
            if entry is None
            else _lifecycle(ctx, lifecycle, entry, rel, model_id, at)
        )
        keyed = model_id in lifecycle.keyed
        found.append(ctx.add_proof(finding, "model_id_removed", file=rel, id=model_id, keyed=keyed))
    return found


def _also(at: list[int]) -> str:
    more = len(at) - 1
    return "" if more == 0 else f" It appears on {more} more line{'s' if more > 1 else ''}."


def _lifecycle(
    ctx: CheckContext,
    lifecycle: Lifecycle,
    entry: Entry,
    rel: str,
    model_id: str,
    at: list[int],
) -> Finding:
    provider = _PROVIDERS[entry.provider]
    source = lifecycle.sources[entry.provider]
    here = Location(path=rel, start_line=at[0])
    replacement = _replacement(lifecycle, entry, provider)
    if entry.status == "retired":
        when = f"on {entry.shutdown}" if entry.shutdown else "(listed among previous models)"
        rule, severity = "model-retired", Severity.HIGH
        title = "Model that the provider has shut down"
        said = f"which {provider} shut down {when}: calls to it fail.{replacement}"
        fix = "Move to a current model and run your evaluations against it before release."
    elif entry.status == "redirected":
        rule, severity = "model-redirected", Severity.MEDIUM
        title = "Model id that the provider now serves with another model"
        said = (
            f"which {provider} now serves with {entry.served_by}: the model behind these calls "
            "changed without a code change."
        )
        fix = f"Name {entry.served_by} (or another current model) and re-run your evaluations."
    else:
        rule, severity = "model-deprecated", Severity.MEDIUM
        title = "Deprecated model"
        if entry.shutdown is None:
            when = "no shutdown date is announced yet"
        elif entry.provider == "google":
            when = f"Google gives {entry.shutdown} as the earliest shutdown date"
        else:
            when = f"it shuts down on {entry.shutdown}"
        said = f"which {provider} has deprecated; {when}.{replacement}"
        fix = "Plan the move to a current model and run your evaluations against it."
    return ctx.finding(
        rule_id=rule,
        title=title,
        message=f"{rel} calls model {model_id!r}, {said}{_also(at)}",
        severity=severity,
        tool=TOOL,
        locations=[here],
        evidence=[
            ctx.evidence(
                f"Model id; status per {source} (read {lifecycle.read})",
                location=here,
                snippet=model_id,
            )
        ],
        classifications=[cwe(1104), llm(3)],
        remediation=fix,
    )


def _replacement(lifecycle: Lifecycle, entry: Entry, provider: str) -> str:
    named, current = lifecycle.successor(entry)
    if not named:
        return ""
    if current == named:
        state = lifecycle.entries.get(named.lower())
        deprecated = " (itself deprecated)" if state and state.status == "deprecated" else ""
        return f" {provider} recommends {named}{deprecated}."
    if current:
        return f" {provider} recommended {named}, since shut down too; its successor is {current}."
    return f" {provider} recommended {named}, since shut down too."


def _alias(
    ctx: CheckContext, lifecycle: Lifecycle, rel: str, model_id: str, at: list[int]
) -> Finding:
    here = Location(path=rel, start_line=at[0])
    source = next((url for p, url in lifecycle.alias_sources.items() if model_id.startswith(p)), "")
    return ctx.finding(
        rule_id="model-floating-alias",
        title="Floating model alias",
        message=f"{rel} calls {model_id!r}, an alias the provider moves to each new release: "
        f"output, cost and limits can change without a code change.{_also(at)}",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[here],
        evidence=[
            ctx.evidence(
                "Floating alias ('-latest')" + (f"; see {source}" if source else ""),
                location=here,
                snippet=model_id,
            )
        ],
        classifications=[llm(3)],
        remediation="Pin a stable model id and change it on purpose, after an evaluation run.",
    )


def _incomplete(ctx: CheckContext, skipped: list[str]) -> Finding:
    shown = ", ".join(skipped[:5]) + (f" and {len(skipped) - 5} more" if len(skipped) > 5 else "")
    return ctx.finding(
        rule_id="model-lifecycle-incomplete",
        title="Files not read for model ids",
        message=f"{len(skipped)} file(s) were not read (over 1 MB or not UTF-8): {shown}.",
        severity=Severity.INFO,
        tool=TOOL,
        locations=[Location(path=rel) for rel in skipped[:20]],
    )
