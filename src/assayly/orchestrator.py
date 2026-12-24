"""Run orchestrator: selects checks, runs them, and writes the run documents via reporters."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence, Set
from dataclasses import dataclass, field
from datetime import UTC, datetime

from assayly import __version__
from assayly.checks import Check, CheckContext, CheckSkipped, check_attribute_problem
from assayly.config import RunConfig
from assayly.coverage import census
from assayly.models import (
    INVENTORY_TYPES,
    AuditRun,
    CheckOutcome,
    CheckResult,
    Finding,
    FindingStatus,
    Inventory,
    Project,
    ProofTest,
    Report,
    Severity,
    Target,
    ToolInfo,
)
from assayly.proofs import FRAMEWORK, TEMPLATES, ProofSpec, facts_problem, file_name, render
from assayly.proofs.run import Outcome, digest, run_proofs
from assayly.reporters import JsonReporter, Reporter, SarifReporter, write_reports
from assayly.reporting import Profile, ProfileRecorder, human_reporters, load_profile
from assayly.runner import Runner
from assayly.storage import Storage
from assayly.worker import CheckStopped, CheckWorker, WorkerUnavailable
from assayly.worker import Outcome as _Outcome

NO_CHECKS_NOTE = "No checks ran. An empty result is not evidence that the target has no issues."
OUTPUT_IN_TARGET_NOTE = (
    "The output directory is inside the target; later runs may analyse earlier audit outputs."
)

MAX_PROOF_TESTS = 200  # per run, the most severe findings first; the rest get none
_SEVERITY_RANK = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

Clock = Callable[[], datetime]
RunIdFactory = Callable[[], str]


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_run_id() -> str:
    return f"{utc_now():%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"


@dataclass(frozen=True)
class RunOutcome:
    report: Report
    artifacts: list[str]
    report_errors: list[str] = field(default_factory=list)
    """Reporters that failed; the artifacts written before and after them stand."""


def default_reporters(profile: Profile | None = None) -> list[Reporter]:
    """findings.json first, so the findings are kept whatever a later reporter does; the
    profile is recorded last, so `assayly report` can render the same reports again."""
    profile = profile or load_profile()
    return [JsonReporter(), SarifReporter(), *human_reporters(profile), ProfileRecorder(profile)]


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
    worker: CheckWorker | None = None,
) -> RunOutcome:
    """Run the selected checks and write the run documents.

    With a ``worker``, installed checks that start no external tool run in its process, each for
    at most ``check_timeout_seconds``. Other checks, and all without a worker, run in this process,
    with no limit. The caller closes the worker.
    """
    # The profile is read and its templates compiled before any check: an invalid profile
    # must not cost the run's findings.
    if reporters is None:
        reporters = default_reporters(load_profile(config.report_profile))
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
    proofs: list[ProofSpec] = []
    read: dict[str, set[str]] = {}
    for check in selected:
        result, produced, listed, proved, applied = _run_limited(
            check, config, runner, run_id, {f.id for f in findings}, worker, run_notes
        )
        results.append(result)
        findings.extend(produced)
        inventories.extend(listed)
        proofs.extend(proved)
        if applied:
            read[check.id] = applied
    all_types = [c.id for c, r in zip(selected, results, strict=True) if _reads_all(c, r)]
    coverage = census(config.target, read, all_types)
    severity = {f.id: f.severity for f in findings}
    proofs.sort(key=lambda spec: _SEVERITY_RANK.index(severity[spec.finding_id]))
    proof_tests, proof_artifacts = _proof_tests(config, runner, storage, run_id, proofs, run_notes)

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
        coverage=coverage,
        notes=run_notes,
    )
    report = Report(
        tenant_id=config.tenant_id,
        run_id=run_id,
        run=run,
        findings=findings,
        inventories=inventories,
        proof_tests=proof_tests,
    )
    # A custom template error must not lose the other outputs.
    written, errors = write_reports(report, reporters, storage)
    return RunOutcome(report=report, artifacts=proof_artifacts + written, report_errors=errors)


def _select(config: RunConfig, checks: Mapping[str, Check], notes: list[str]) -> list[Check]:
    wanted = set(checks) if config.enabled_checks is None else set(config.enabled_checks)
    for unknown in sorted(wanted - set(checks)):
        notes.append(f"Requested check {unknown!r} is not installed.")
    disabled = set(config.disabled_checks)
    return [check for check_id, check in sorted(checks.items()) if check_id in wanted - disabled]


def _run_limited(
    check: Check,
    config: RunConfig,
    runner: Runner,
    run_id: str,
    taken_ids: Set[str],
    worker: CheckWorker | None,
    notes: list[str],
) -> _Outcome:
    """Run a check in the worker when there is one and the check suits it, else here."""
    here = (
        check_attribute_problem(check) is not None
        or check.required_tools  # the runner's timeout stops these, together with their tool
        or (check.needs_network and not config.allow_network)  # skipped, nothing to limit
    )
    if worker is None or here:
        return run_check(check, config, runner, run_id, taken_ids)
    try:
        outcome = worker.run(check, config, run_id, taken_ids)
        _validate(outcome[1], check.id, config.tenant_id, run_id, taken_ids)
        return outcome
    except WorkerUnavailable as exc:
        notes.append(f"Check {check.id} ran without a time limit: {exc}.")
        return run_check(check, config, runner, run_id, taken_ids)
    except CheckStopped as exc:
        return _errored(check, str(exc))
    except ValueError as exc:  # an answer that does not hold valid results
        return _errored(check, f"{type(exc).__name__}: {exc}")


def _errored(check: Check, message: str, tools: list[ToolInfo] | None = None) -> _Outcome:
    valid = check_attribute_problem(check) is None
    result = CheckResult(
        check_id=check.id,
        outcome=CheckOutcome.ERROR,
        message=message,
        tools=tools or [],
        rules=list(check.report_rules) if valid else [],
        covers=list(check.report_covers) if valid else [],
    )
    return result, [], [], [], set()


def run_check(
    check: Check, config: RunConfig, runner: Runner, run_id: str, taken_ids: Set[str]
) -> _Outcome:
    """Run one check in this process; whatever it raises becomes part of the outcome."""
    # Declared even when the check does not run, so a report can tell which dimensions it misses.
    valid = check_attribute_problem(check) is None
    rules = list(check.report_rules) if valid else []
    covers = list(check.report_covers) if valid else []

    def skipped(message: str, tools: list[ToolInfo] | None = None) -> _Outcome:
        result = CheckResult(
            check_id=check.id,
            outcome=CheckOutcome.SKIPPED,
            message=message,
            tools=tools or [],
            rules=rules,
            covers=covers,
        )
        return result, [], [], [], set()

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
        proved = _validate_proofs(ctx.proofs, produced)
    except CheckSkipped as exc:
        return skipped(str(exc) or "Skipped by the check.", tool_list)
    except Exception as exc:  # one broken check must not abort the audit
        return _errored(check, f"{type(exc).__name__}: {exc}", tool_list)
    outcome = CheckOutcome.FAILED if produced else CheckOutcome.PASSED
    # Kept only when the check says it reports them all; a partial record would claim "nothing".
    read = set(ctx.inputs) if check.reports_inputs else set()
    return (
        CheckResult(
            check_id=check.id,
            outcome=outcome,
            finding_count=len(produced),
            tools=tool_list,
            rules=rules,
            covers=covers,
            inputs=len(read) if check.reports_inputs else None,
        ),
        produced,
        listed,
        proved,
        read,
    )


def _reads_all(check: Check, result: CheckResult) -> bool:
    ran = result.outcome in (CheckOutcome.PASSED, CheckOutcome.FAILED)
    return ran and check.reads_all_types


def _validate_proofs(proofs: list[ProofSpec], findings: list[Finding]) -> list[ProofSpec]:
    """Proofs must name a confirmed finding of this check and a known template (else a bug)."""
    confirmed = {f.id for f in findings if f.status is FindingStatus.CONFIRMED}
    for spec in proofs:
        if not isinstance(spec, ProofSpec) or spec.finding_id not in confirmed:
            raise ValueError("a proof test must belong to a confirmed finding of this check")
        if spec.template not in TEMPLATES:
            raise ValueError(f"unknown proof template {spec.template!r}")
    return list(proofs)


def _proof_tests(
    config: RunConfig,
    runner: Runner,
    storage: Storage,
    run_id: str,
    specs: list[ProofSpec],
    notes: list[str],
) -> tuple[list[ProofTest], list[str]]:
    """Write a test per proof spec, run them once against the target, record the outcomes.

    A failure here (a full disk, a broken interpreter) costs the proof tests, never the audit.
    """
    try:
        return _write_and_run_proofs(config, runner, storage, run_id, specs, notes)
    except OSError as exc:  # the findings stand without their proof tests
        notes.append(
            f"Proof tests could not be written or run: {exc.strerror or type(exc).__name__}."
        )
        return [], []


def _write_and_run_proofs(
    config: RunConfig,
    runner: Runner,
    storage: Storage,
    run_id: str,
    specs: list[ProofSpec],
    notes: list[str],
) -> tuple[list[ProofTest], list[str]]:
    # Facts come from the target (a very long table name, say): a spec that cannot hold them is
    # dropped, and its finding stands without a proof test.
    unusable = [spec for spec in specs if facts_problem(spec)]
    if unusable:
        notes.append(
            f"{len(unusable)} finding(s) have no proof test: their details are too large or not "
            f"JSON ({', '.join(spec.finding_id for spec in unusable[:10])})."
        )
        specs = [spec for spec in specs if not facts_problem(spec)]
    if len(specs) > MAX_PROOF_TESTS:
        notes.append(
            f"{len(specs)} findings have proof tests; only the first {MAX_PROOF_TESTS} were "
            f"written, the other {len(specs) - MAX_PROOF_TESTS} findings have none."
        )
        specs = specs[:MAX_PROOF_TESTS]
    names = [file_name(n, spec.template) for n, spec in enumerate(specs, 1)]
    sources = {name: render(spec) for name, spec in zip(names, specs, strict=True)}
    budget = config.tool_timeout_seconds
    outcomes = run_proofs(sources, config.target, runner, budget, total=budget)
    artifacts = [
        storage.write_artifact(config.tenant_id, run_id, name, source.encode("utf-8"))
        for name, source in sources.items()
    ]
    tests: list[ProofTest] = []
    errors: list[str] = []
    for name, spec in zip(names, specs, strict=True):
        outcome = outcomes[name]
        if outcome is Outcome.PASSED:
            notes.append(
                f"Proof test {name} passes on the audited target, so it does not prove finding "
                f"{spec.finding_id}; the finding stands, the test is wrong."
            )
        elif outcome is Outcome.ERROR:
            errors.append(name)
        tests.append(
            ProofTest(
                tenant_id=config.tenant_id,
                run_id=run_id,
                finding_id=spec.finding_id,
                framework=FRAMEWORK,
                path=name,
                fails_before_fix={Outcome.FAILED: True, Outcome.PASSED: False}.get(outcome),
                sha256=digest(sources[name]),
            )
        )
    if errors:
        notes.append(
            f"{len(errors)} proof test(s) could not be run or ended in an error, so they were not "
            f"confirmed to fail: {', '.join(errors[:10])}{' ...' if len(errors) > 10 else ''}."
        )
    return tests, artifacts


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
