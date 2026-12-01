"""Run orchestrator: selects checks, runs them, and writes the run documents via reporters."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence, Set
from dataclasses import dataclass
from datetime import UTC, datetime

from assayly import __version__
from assayly.checks import Check, CheckContext, CheckSkipped, check_attribute_problem
from assayly.config import RunConfig
from assayly.models import (
    INVENTORY_TYPES,
    AuditRun,
    CheckOutcome,
    CheckResult,
    Finding,
    Inventory,
    Project,
    Report,
    Target,
    ToolInfo,
)
from assayly.reporters import JsonReporter, Reporter, SarifReporter
from assayly.runner import Runner
from assayly.storage import Storage

NO_CHECKS_NOTE = "No checks ran. An empty result is not evidence that the target has no issues."
OUTPUT_IN_TARGET_NOTE = (
    "The output directory is inside the target; later runs may analyse earlier audit outputs."
)

Clock = Callable[[], datetime]
_Outcome = tuple[CheckResult, list[Finding], list[Inventory]]
RunIdFactory = Callable[[], str]


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_run_id() -> str:
    return f"{utc_now():%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"


@dataclass(frozen=True)
class RunOutcome:
    report: Report
    artifacts: list[str]


def default_reporters() -> list[Reporter]:
    return [JsonReporter(), SarifReporter()]


def run_audit(
    config: RunConfig,
    *,
    checks: Mapping[str, Check],
    runner: Runner,
    storage: Storage,
    reporters: Sequence[Reporter] | None = None,
    notes: Sequence[str] = (),
    clock: Clock = utc_now,
    run_id_factory: RunIdFactory = new_run_id,
) -> RunOutcome:
    run_id = run_id_factory()
    started_at = clock()
    run_notes = list(notes)
    selected = _select(config, checks, run_notes)
    if not selected:
        run_notes.append(NO_CHECKS_NOTE)
    if config.output_dir.is_relative_to(config.target):
        run_notes.append(OUTPUT_IN_TARGET_NOTE)

    results: list[CheckResult] = []
    findings: list[Finding] = []
    inventories: list[Inventory] = []
    for check in selected:
        result, produced, listed = _run_check(
            check, config, runner, run_id, {f.id for f in findings}
        )
        results.append(result)
        findings.extend(produced)
        inventories.extend(listed)

    run = AuditRun(
        tenant_id=config.tenant_id,
        run_id=run_id,
        project=Project(tenant_id=config.tenant_id, name=config.project),
        target=Target(
            tenant_id=config.tenant_id,
            name=config.resolved_target_name,
            kind=config.target_kind,
        ),
        assayly_version=__version__,
        started_at=started_at,
        finished_at=clock(),
        allow_network=config.allow_network,
        checks=results,
        notes=run_notes,
    )
    report = Report(
        tenant_id=config.tenant_id,
        run_id=run_id,
        run=run,
        findings=findings,
        inventories=inventories,
    )
    artifacts = [
        storage.write_artifact(config.tenant_id, run_id, reporter.filename, reporter.render(report))
        for reporter in (default_reporters() if reporters is None else reporters)
    ]
    return RunOutcome(report=report, artifacts=artifacts)


def _select(config: RunConfig, checks: Mapping[str, Check], notes: list[str]) -> list[Check]:
    wanted = set(checks) if config.enabled_checks is None else set(config.enabled_checks)
    for unknown in sorted(wanted - set(checks)):
        notes.append(f"Requested check {unknown!r} is not installed.")
    disabled = set(config.disabled_checks)
    return [check for check_id, check in sorted(checks.items()) if check_id in wanted - disabled]


def _run_check(
    check: Check, config: RunConfig, runner: Runner, run_id: str, taken_ids: Set[str]
) -> _Outcome:
    def skipped(message: str, tools: list[ToolInfo] | None = None) -> _Outcome:
        result = CheckResult(
            check_id=check.id, outcome=CheckOutcome.SKIPPED, message=message, tools=tools or []
        )
        return result, [], []

    if check.needs_network and not config.allow_network:
        return skipped("Needs network access; enable allow_network to run it.")

    tool_list: list[ToolInfo] = []
    try:
        problem = check_attribute_problem(check)
        if problem:
            raise TypeError(problem)
        missing = [tool for tool in check.required_tools if runner.which(tool) is None]
        if missing:
            return skipped(f"Required tool not installed: {', '.join(missing)}.")
        tools = {
            tool: ToolInfo(name=tool, version=runner.tool_version(tool) or "unknown")
            for tool in check.required_tools
        }
        tool_list = list(tools.values())
        ctx = CheckContext(
            config=config,
            runner=runner,
            tenant_id=config.tenant_id,
            run_id=run_id,
            check_id=check.id,
            tools=tools,
        )
        produced = list(check.run(ctx))
        _validate(produced, check.id, config.tenant_id, run_id, taken_ids)
        listed = _validate_inventories(ctx.inventories, check.id, config.tenant_id, run_id)
    except CheckSkipped as exc:
        return skipped(str(exc) or "Skipped by the check.", tool_list)
    except Exception as exc:  # one broken check must not abort the audit
        return (
            CheckResult(
                check_id=check.id,
                outcome=CheckOutcome.ERROR,
                message=f"{type(exc).__name__}: {exc}",
                tools=tool_list,
            ),
            [],
            [],
        )
    outcome = CheckOutcome.FAILED if produced else CheckOutcome.PASSED
    return (
        CheckResult(
            check_id=check.id, outcome=outcome, finding_count=len(produced), tools=tool_list
        ),
        produced,
        listed,
    )


def _validate_inventories(
    inventories: list[Inventory], check_id: str, tenant_id: str, run_id: str
) -> list[Inventory]:
    """Re-validate inventories (in-place edits bypass validators) and check their ownership."""
    validated: list[Inventory] = []
    for inventory in inventories:
        if not isinstance(inventory, INVENTORY_TYPES):
            raise TypeError(f"check added {type(inventory).__name__}, expected an inventory")
        inventory = type(inventory).model_validate(inventory.model_dump())
        if (inventory.check_id, inventory.tenant_id, inventory.run_id) != (
            check_id,
            tenant_id,
            run_id,
        ):
            raise ValueError(f"an inventory of kind {inventory.kind!r} belongs to another run")
        validated.append(inventory)
    return validated


def _validate(
    findings: list[Finding], check_id: str, tenant_id: str, run_id: str, taken_ids: Set[str]
) -> None:
    """Re-check every finding: ``model_copy`` and in-place list edits bypass model validators.

    ``taken_ids`` holds the ids of findings already accepted from earlier checks in this run.
    """
    seen: set[str] = set(taken_ids)
    for index, finding in enumerate(findings):
        if not isinstance(finding, Finding):
            raise TypeError(f"check returned {type(finding).__name__}, expected Finding")
        finding = Finding.model_validate(finding.model_dump())
        findings[index] = finding
        for evidence in finding.evidence:
            if (evidence.tenant_id, evidence.run_id) != (tenant_id, run_id):
                raise ValueError(f"evidence of finding {finding.id!r} belongs to another run")
        if (finding.check_id, finding.tenant_id, finding.run_id) != (check_id, tenant_id, run_id):
            raise ValueError(f"finding {finding.id!r} does not belong to this check and run")
        if finding.id in seen:
            raise ValueError(f"duplicate finding id {finding.id!r}")
        seen.add(finding.id)
