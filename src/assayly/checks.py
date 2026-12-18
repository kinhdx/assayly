"""Check plugin interface and registry.

A check is a class that subclasses :class:`Check` and is registered under the ``assayly.checks``
entry-point group of any installed distribution, so adding a check needs no change to the core::

    [project.entry-points."assayly.checks"]
    my-check = "my_package.checks:MyCheck"
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib.metadata import EntryPoint, entry_points
from importlib.resources import files
from pathlib import Path
from typing import Any, ClassVar

import yaml

from assayly.config import RunConfig
from assayly.models import (
    Classification,
    Evidence,
    Finding,
    FindingStatus,
    Inventory,
    Location,
    RuleInfo,
    Severity,
    ToolInfo,
)
from assayly.proofs import ProofSpec
from assayly.runner import ProcessResult, Runner

ENTRY_POINT_GROUP = "assayly.checks"

_CHECK_ID = re.compile(r"^[a-z0-9][a-z0-9.-]*$")


class CheckSkipped(Exception):
    """Raised by a check that cannot run in this environment. The message is shown to the user."""


@dataclass
class CheckContext:
    """Everything a check may use. Checks must not read the environment or the current directory."""

    config: RunConfig
    runner: Runner
    tenant_id: str
    run_id: str
    check_id: str
    tools: Mapping[str, ToolInfo] = field(default_factory=dict)
    inventories: list[Inventory] = field(default_factory=list)
    proofs: list[ProofSpec] = field(default_factory=list)
    inputs: set[str] = field(default_factory=set)
    """Target-relative POSIX paths of the files the check found it applies to."""
    _counter: int = 0

    def note_input(self, rel: str) -> None:
        """Record a file the check applies to (where it decides that, not where it walks), so
        the report can tell "nothing found" from "nothing to check". Checks that call this set
        :attr:`Check.reports_inputs`."""
        self.inputs.add(rel)

    @property
    def target(self) -> Path:
        return self.config.target

    def run(self, args: Sequence[str], *, env: Mapping[str, str] | None = None) -> ProcessResult:
        """Run an external tool in the target directory with the configured tool timeout."""
        return self.runner.run(
            args, cwd=self.target, timeout=self.config.tool_timeout_seconds, env=env
        )

    def tool(self, name: str) -> ToolInfo:
        """Version info of a required tool, resolved by the orchestrator before the check runs."""
        return self.tools[name]

    def evidence(
        self,
        description: str,
        *,
        location: Location | None = None,
        snippet: str | None = None,
        artifact: str | None = None,
    ) -> Evidence:
        return Evidence(
            tenant_id=self.tenant_id,
            run_id=self.run_id,
            description=description,
            location=location,
            snippet=snippet,
            artifact=artifact,
        )

    def add_inventory(self, inventory: Inventory) -> None:
        """Attach a structured inventory to the report (kept only if the check succeeds)."""
        self.inventories.append(inventory)

    def add_proof(self, finding: Finding, template: str, **facts: object) -> Finding:
        """Ask for a proof test of a confirmed finding; returns the finding for chaining.

        ``template`` names a test in ``assayly.proofs``; ``facts`` are the JSON values it reads.
        Ignored for findings that are not confirmed (there is nothing to prove).
        """
        if finding.status is FindingStatus.CONFIRMED:
            self.proofs.append(ProofSpec(finding.id, template, dict(facts)))
        return finding

    def finding(
        self,
        *,
        rule_id: str,
        title: str,
        message: str,
        severity: Severity,
        tool: ToolInfo,
        evidence: Sequence[Evidence] = (),
        locations: Sequence[Location] = (),
        classifications: Sequence[Classification] = (),
        remediation: str | None = None,
    ) -> Finding:
        """Build a finding: ``confirmed`` when evidence is attached, otherwise ``needs_review``."""
        self._counter += 1
        return Finding(
            tenant_id=self.tenant_id,
            run_id=self.run_id,
            id=f"{self.check_id}/{self._counter}",
            check_id=self.check_id,
            rule_id=rule_id,
            title=title,
            message=message,
            severity=severity,
            status=FindingStatus.CONFIRMED if evidence else FindingStatus.NEEDS_REVIEW,
            tool=tool,
            locations=list(locations),
            evidence=list(evidence),
            classifications=list(classifications),
            remediation=remediation,
        )


class Check(ABC):
    """Base class for checks.

    Class attributes describe the check; ``run`` returns findings or raises :class:`CheckSkipped`.
    """

    id: ClassVar[str]
    title: ClassVar[str]
    description: ClassVar[str] = ""
    required_tools: ClassVar[tuple[str, ...]] = ()
    needs_network: ClassVar[bool] = False
    report_rules: ClassVar[tuple[RuleInfo, ...]] = ()
    """How reports read this check's findings; see :func:`declared_rules` to load it from data."""
    report_covers: ClassVar[tuple[Classification, ...]] = ()
    """Taxonomy items this check looks for, so a report can tell "no finding" from "not looked"."""
    reports_inputs: ClassVar[bool] = False
    """The check calls :meth:`CheckContext.note_input` for every file it applies to."""
    reads_all_types: ClassVar[bool] = False
    """The check reads files of any type, with exclusions of its own (a secrets scan, say), and
    records no count: reports name it apart from the checks that select files by kind."""

    @abstractmethod
    def run(self, ctx: CheckContext) -> list[Finding]: ...


RULES_FILE = "report-rules.yaml"


def declared_rules(
    package: str, check_id: str
) -> tuple[tuple[RuleInfo, ...], tuple[Classification, ...]]:
    """``report_rules`` and ``report_covers`` of one check, from the package's report-rules.yaml.

    The file maps check ids to ``rules`` (a list of :class:`RuleInfo` fields) and ``covers`` (a
    list of ``{taxonomy, version, ids}``), so a pack's report metadata is data, not code.
    """
    entry = _rules_file(package).get(check_id) or {}
    rules = tuple(RuleInfo.model_validate(item) for item in entry.get("rules") or ())
    covers = tuple(
        Classification(taxonomy=group["taxonomy"], taxonomy_version=group["version"], id=item_id)
        for group in entry.get("covers") or ()
        for item_id in group["ids"]
    )
    return rules, covers


@cache
def _rules_file(package: str) -> dict[str, Any]:
    data = yaml.safe_load(files(package).joinpath(RULES_FILE).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{package}/{RULES_FILE} must be a mapping of check ids")
    return data


def check_attribute_problem(check: Check) -> str | None:
    """Describe what is wrong with a check's class attributes, or None when they are valid."""
    check_id = getattr(check, "id", "")
    if not isinstance(check_id, str) or not _CHECK_ID.fullmatch(check_id):
        return f"invalid check id {check_id!r}"
    tools = getattr(check, "required_tools", None)
    if not isinstance(tools, tuple) or not all(isinstance(t, str) for t in tools):
        return f"check {check_id!r}: required_tools must be a tuple of str"
    for flag in ("needs_network", "reports_inputs", "reads_all_types"):
        if not isinstance(getattr(check, flag, None), bool):
            return f"check {check_id!r}: {flag} must be a bool"
    if check.reports_inputs and check.reads_all_types:
        return f"check {check_id!r}: set reports_inputs or reads_all_types, not both"
    rules = getattr(check, "report_rules", ())
    if not isinstance(rules, tuple) or not all(isinstance(r, RuleInfo) for r in rules):
        return f"check {check_id!r}: report_rules must be a tuple of RuleInfo"
    covers = getattr(check, "report_covers", ())
    if not isinstance(covers, tuple) or not all(isinstance(c, Classification) for c in covers):
        return f"check {check_id!r}: report_covers must be a tuple of Classification"
    return None


@dataclass(frozen=True)
class Discovery:
    checks: dict[str, Check]
    errors: list[str]


def discover_checks(eps: Iterable[EntryPoint] | None = None) -> Discovery:
    """Load checks from entry points. Broken plugins are reported, not fatal."""
    if eps is None:
        eps = entry_points(group=ENTRY_POINT_GROUP)
    checks: dict[str, Check] = {}
    errors: list[str] = []
    for ep in eps:
        try:
            loaded = ep.load()
            check = loaded() if isinstance(loaded, type) else loaded
        except Exception as exc:  # a broken plugin must not stop the run
            errors.append(f"cannot load check entry point {ep.name!r}: {exc}")
            continue
        if not isinstance(check, Check):
            errors.append(f"entry point {ep.name!r} is not an assayly Check")
            continue
        problem = check_attribute_problem(check)
        if problem:
            errors.append(f"entry point {ep.name!r}: {problem}")
            continue
        check_id = check.id
        if check_id in checks:
            errors.append(f"duplicate check id {check_id!r} from entry point {ep.name!r}")
            continue
        checks[check_id] = check
    return Discovery(checks=dict(sorted(checks.items())), errors=errors)
