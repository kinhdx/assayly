"""Command-line entry point.

The CLI stays a thin layer over the library API so that a future HTTP service,
CI action or worker can call the same functions without going through a shell.
"""

import os
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from assayly import __version__
from assayly.models import Finding, Report, Severity

app = typer.Typer(
    name="assayly",
    help="Evidence-first audits for AI systems and AI-built software.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"assayly {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_print_version,
        is_eager=True,
        help="Show the version and exit.",
    ),
) -> None:
    """Assayly command group."""


@app.command()
def doctor() -> None:
    """Report which optional external analysers are available on this machine."""
    from assayly.runner import find_executable

    env = dict(os.environ)
    tools = ["semgrep", "gitleaks", "osv-scanner", "promptfoo"]
    for tool in tools:
        status = (
            "found" if find_executable(tool, env) else "missing (checks using it will be skipped)"
        )
        typer.echo(f"{tool:12} {status}")

    from assayly.checks import discover_checks

    discovery = discover_checks()
    typer.echo("checks:")
    for check_id, check in discovery.checks.items():
        needs = [*check.required_tools, *(["network opt-in"] if check.needs_network else [])]
        typer.echo(f"  {check_id:20} {', '.join(needs) or 'no external tools'}")
    for error in discovery.errors:
        typer.echo(f"note: {error}")


@app.command()
def run(
    target: Annotated[
        Path,
        typer.Argument(exists=True, file_okay=False, dir_okay=True, help="Directory to audit."),
    ],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", exists=True, dir_okay=False, help="YAML run configuration."),
    ] = None,
    out: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output directory [default: ./runs].")
    ] = None,
    tenant: Annotated[
        str | None, typer.Option("--tenant", help="Tenant id recorded on every object.")
    ] = None,
    project: Annotated[str | None, typer.Option("--project", help="Project name.")] = None,
    check: Annotated[
        list[str] | None, typer.Option("--check", help="Run only this check id (repeatable).")
    ] = None,
    skip_check: Annotated[
        list[str] | None,
        typer.Option("--skip-check", help="Do not run this check id (repeatable)."),
    ] = None,
    allow_network: Annotated[
        bool | None,
        typer.Option(
            "--allow-network/--no-network",
            help="Opt in to checks that send data to third-party services. Off by default.",
        ),
    ] = None,
    report_profile: Annotated[
        Path | None,
        typer.Option(
            "--report-profile",
            exists=True,
            dir_okay=False,
            help="Report profile YAML merged over the shipped one.",
        ),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if a confirmed finding has this severity or higher, or a check "
            "errors. Findings that need review never fail the run.",
            case_sensitive=False,
        ),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            exists=True,
            dir_okay=False,
            help="findings.json of an earlier run: --fail-on counts only findings not in it.",
        ),
    ] = None,
) -> None:
    """Audit TARGET and write findings.json, findings.sarif, report.md and report.html to a new
    run directory."""
    from assayly.checks import discover_checks
    from assayly.config import ConfigError, build_config, load_config_file
    from assayly.orchestrator import default_reporters, run_audit
    from assayly.reporting import ProfileError, load_profile
    from assayly.runner import LocalRunner
    from assayly.storage import LocalStorage
    from assayly.worker import CheckWorker

    # The CLI is the only layer that reads the current directory and the environment.
    try:
        file_values = load_config_file(config) if config else {}
        if "target" in file_values:
            raise ConfigError("'target' is given on the command line, not in the config file")
        run_config = build_config(
            file_values,
            {
                "target": target.resolve(),
                "output_dir": _output_dir(out, file_values.get("output_dir", _MISSING), config),
                "tenant_id": tenant,
                "project": project,
                "enabled_checks": check or None,
                "disabled_checks": skip_check or None,
                "allow_network": allow_network,
                "report_profile": _config_path(
                    report_profile, file_values.get("report_profile", _MISSING), config
                ),
            },
        )
        # Before any check runs, so a broken profile costs nothing.
        reporters = default_reporters(load_profile(run_config.report_profile))
    except (ConfigError, ProfileError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    known = _baseline(baseline, fail_on) if baseline else None

    discovery = discover_checks()
    storage = LocalStorage(run_config.output_dir)
    env = dict(os.environ)
    with CheckWorker(env, discovery) as worker:
        outcome = run_audit(
            run_config,
            checks=discovery.checks,
            runner=LocalRunner(env=env),
            storage=storage,
            reporters=reporters,
            notes=discovery.errors,
            worker=worker,
        )

    report = outcome.report
    run_dir = storage.run_dir(report.tenant_id, report.run_id)
    typer.echo(f"run {report.run_id}")
    for result in report.run.checks:
        detail = f" ({result.message})" if result.message else ""
        typer.echo(f"  {result.check_id:30} {result.outcome.value}{detail}")
    for note in report.run.notes:
        typer.echo(f"note: {note}")
    typer.echo(f"findings: {len(report.findings)}")
    for name in outcome.artifacts:
        typer.echo(f"wrote {run_dir / name}")
    for problem in outcome.report_errors:
        typer.echo(f"error: {problem}", err=True)
    if fail_on is not None:
        missing = sorted(set(run_config.enabled_checks or ()) - set(discovery.checks))
        problems = [*discovery.errors, *(f"requested check {c} is not installed" for c in missing)]
        reasons = gate_failures(report, fail_on, problems, known)
        for reason in reasons:
            typer.echo(f"fail: {reason}", err=True)
        if reasons:
            raise typer.Exit(1)
    if outcome.report_errors:
        raise typer.Exit(1)


def gate_failures(
    report: Report,
    threshold: Severity,
    problems: Sequence[str] = (),
    known: AbstractSet[str] | None = None,
) -> list[str]:
    """Why a run fails ``--fail-on``: confirmed findings at or above the threshold, check errors.

    With a baseline (``known``, its fingerprints, possibly none), findings in it do not count and
    the others are listed as new; check errors always count.

    A check that errored, failed to load, or was requested but is not installed may have missed
    findings (``problems`` carries the last two), so a gate that ignored it would pass blind.
    Skipped checks (tool missing, network not allowed) are reported in the run but do not fail it.
    """
    from assayly.fingerprints import fingerprints
    from assayly.models import CheckOutcome, FindingStatus

    prints = fingerprints(report.findings)
    at_or_above = [
        f
        for f in report.findings
        if f.status is FindingStatus.CONFIRMED and f.severity.rank >= threshold.rank
    ]
    blocking = [f for f in at_or_above if known is None or prints[f.id] not in known]
    reasons = []
    if blocking:
        in_baseline = len(at_or_above) - len(blocking)
        reasons.append(
            f"{len(blocking)} confirmed finding(s) at severity {threshold.value} or above"
            + (f", not counting {in_baseline} in the baseline" if in_baseline else "")
        )
        if known is not None:  # a baseline, even an empty one: say which findings are new
            reasons += [f"new: {_where(f)} {f.title}" for f in blocking[:10]]
            if len(blocking) > 10:
                reasons.append(f"new: and {len(blocking) - 10} more")
    reasons.extend(
        f"check {c.check_id} errored" for c in report.run.checks if c.outcome is CheckOutcome.ERROR
    )
    reasons.extend(problems)
    return reasons


_MISSING = object()


def _config_path(option: Path | None, from_file: object, config: Path | None) -> Path | None:
    """--report-profile wins; a relative path in the config file is relative to that file."""
    from assayly.config import ConfigError

    if option is not None:
        return option.resolve()
    if from_file is _MISSING or from_file is None:
        return None
    if not isinstance(from_file, str) or not from_file:
        raise ConfigError("report_profile in the config file must be a non-empty string")
    base = config.resolve().parent if config else Path.cwd()
    return (base / from_file).resolve()


def _output_dir(out: Path | None, from_file: object, config: Path | None) -> Path:
    """--out wins; a relative output_dir in the config file is relative to that file."""
    from assayly.config import ConfigError

    if out is not None:
        return out.resolve()
    if from_file is _MISSING:
        return Path("runs").resolve()
    if not isinstance(from_file, str) or not from_file:
        raise ConfigError("output_dir in the config file must be a non-empty string")
    base = config.resolve().parent if config else Path.cwd()
    return (base / from_file).resolve()


@app.command()
def verify(
    run_dir: Annotated[Path, typer.Argument(help="Run directory holding findings.json.")],
    target: Annotated[Path, typer.Option("--target", "-t", help="The fixed project.")],
    timeout: Annotated[
        float, typer.Option(help="Seconds allowed per proof test (60 at most).")
    ] = 60.0,
) -> None:
    """Re-run a run's proof tests against the fixed project and write proof-results.json.

    Only proof tests that failed on the audited target count. Exit code 0 when all of them pass
    (fixed, or fixed because the file they read was removed), 1 when one still fails or cannot
    run, 2 when the run or target cannot be used.
    """
    import json

    from assayly.proofs.run import Verdict, VerifyError, verify_run
    from assayly.runner import LocalRunner

    # The CLI is the only layer that reads the current directory and the environment.
    run_path, target_path = run_dir.resolve(), target.resolve()
    try:
        results = verify_run(run_path, target_path, LocalRunner(env=dict(os.environ)), timeout)
    except VerifyError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from None
    for item in results:
        typer.echo(f"{item.verdict.value:14} {item.finding_id}  {item.path}")
    document = {
        "target": str(target_path),
        "results": [
            {"finding_id": r.finding_id, "path": r.path, "verdict": r.verdict.value}
            for r in results
        ],
    }
    out = run_path / "proof-results.json"
    try:
        out.write_text(json.dumps(document, indent=2), encoding="utf-8")
    except OSError as exc:
        typer.echo(f"error: cannot write {out} ({exc.strerror or type(exc).__name__})", err=True)
        raise typer.Exit(2) from None
    proofs = [r for r in results if r.verdict is not Verdict.NOT_A_PROOF]
    fixed = sum(r.verdict in (Verdict.FIXED, Verdict.REMOVED) for r in proofs)
    removed = sum(r.verdict is Verdict.REMOVED for r in proofs)
    note = f" ({removed} because the file was removed: check those by hand)" if removed else ""
    typer.echo(f"{fixed} of {len(proofs)} findings fixed{note}; wrote {out}")
    if fixed != len(proofs):
        raise typer.Exit(1)


class ReportFormat(StrEnum):
    MD = "md"
    HTML = "html"


@app.command()
def report(
    run_dir: Annotated[Path, typer.Argument(help="Run directory holding findings.json.")],
    report_profile: Annotated[
        Path | None,
        typer.Option(
            "--report-profile",
            exists=True,
            dir_okay=False,
            help="Report profile YAML merged over the shipped one.",
        ),
    ] = None,
    overrides: Annotated[
        Path | None,
        typer.Option(
            "--overrides",
            exists=True,
            dir_okay=False,
            help="YAML of assessor scores per dimension, each with its reason.",
        ),
    ] = None,
    formats: Annotated[
        list[ReportFormat] | None,
        typer.Option("--format", help="Report to write (repeatable) [default: md and html]."),
    ] = None,
) -> None:
    """Render report.md and report.html again from a run's findings.json.

    Use it to apply another report profile or assessor score overrides without re-running the
    checks. Without --report-profile, the profile recorded with the run (report-profile.json) is
    used, else the shipped one; with it, the new profile is recorded. Exit code 0 when every
    report was written, 1 when one failed to render (the others are still written), 2 when the
    run, profile or overrides cannot be used or a report cannot be stored.
    """
    from pydantic import ValidationError

    from assayly.reporters import Reporter, write_reports
    from assayly.reporting import (
        PROFILE_RECORD,
        HtmlReporter,
        MarkdownReporter,
        ProfileError,
        ProfileRecorder,
        load_overrides,
        load_profile,
        load_profile_record,
        ownership_problem,
    )
    from assayly.storage import LocalStorage

    # The CLI is the only layer that reads the current directory.
    run_path = run_dir.resolve()
    source = run_path / "findings.json"
    try:
        document = Report.model_validate_json(source.read_bytes())
    except (OSError, ValidationError) as exc:
        typer.echo(f"error: cannot read {source} ({type(exc).__name__})", err=True)
        raise typer.Exit(2) from None
    # Reports go through Storage, like those of `assayly run` (owner-only files on POSIX).
    storage = LocalStorage(run_path.parent.parent)
    try:
        if storage.run_dir(document.tenant_id, document.run_id) != run_path:
            raise ValueError("run directory")
    except ValueError:
        typer.echo(
            f"error: {source} belongs to run {document.run_id!r} of tenant "
            f"{document.tenant_id!r}, not to this directory",
            err=True,
        )
        raise typer.Exit(2) from None
    if problem := ownership_problem(document):
        typer.echo(f"error: {source} does not hold together: {problem}", err=True)
        raise typer.Exit(2) from None
    if document.run.assayly_version != __version__:
        typer.echo(
            f"note: the run was made with Assayly {document.run.assayly_version}; checks that "
            "recorded no report metadata are listed as such in the report",
            err=True,
        )
    try:
        record = run_path / PROFILE_RECORD
        if report_profile is not None:
            profile = load_profile(report_profile.resolve())
            used = str(report_profile.resolve())
        elif record.exists() or record.is_symlink():  # a damaged record is reported
            profile, used = load_profile_record(record), f"recorded with the run ({PROFILE_RECORD})"
        else:
            profile, used = load_profile(), "shipped default"
        adjusted = load_overrides(overrides.resolve(), profile) if overrides else None
        builders = {ReportFormat.MD: MarkdownReporter, ReportFormat.HTML: HtmlReporter}
        wanted = formats or list(ReportFormat)
        reporters: list[Reporter] = [builders[f](profile, adjusted) for f in dict.fromkeys(wanted)]
    except ProfileError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from None
    typer.echo(f"profile: {used}")
    try:
        written, errors = write_reports(document, reporters, storage)
        # The record must describe the reports on disk: a new profile is recorded only when
        # both reports were rendered with it.
        if report_profile is not None and not errors and set(wanted) == set(ReportFormat):
            written += write_reports(document, [ProfileRecorder(profile)], storage)[0]
    except OSError as exc:
        typer.echo(f"error: cannot write a report ({exc.strerror or type(exc).__name__})", err=True)
        raise typer.Exit(2) from None
    for name in written:
        typer.echo(f"wrote {run_path / name}")
    for problem in errors:
        typer.echo(f"error: {problem}", err=True)
    if errors:
        raise typer.Exit(1)


@app.command()
def schema(
    out: Annotated[Path, typer.Option("--out", "-o", help="Directory to write schemas to.")] = Path(
        "schemas"
    ),
) -> None:
    """Export the JSON Schema of the findings document."""
    from assayly.schema import write_schemas

    for path in write_schemas(out):
        typer.echo(f"wrote {path}")


def _baseline(path: Path, fail_on: Severity | None) -> frozenset[str]:
    """Fingerprints of the findings in a baseline findings.json, read before any check runs."""
    from pydantic import ValidationError

    from assayly.fingerprints import fingerprints

    if fail_on is None:
        typer.echo("error: --baseline only applies with --fail-on", err=True)
        raise typer.Exit(2)
    try:
        document = Report.model_validate_json(path.resolve().read_bytes())
    except (OSError, ValidationError) as exc:
        typer.echo(f"error: cannot read baseline {path} ({type(exc).__name__})", err=True)
        raise typer.Exit(2) from None
    return frozenset(fingerprints(document.findings).values())


def _where(finding: Finding) -> str:
    located = finding.locations or [e.location for e in finding.evidence if e.location]
    if not located:
        return "(no location)"
    first = located[0]
    return first.path + (f":{first.start_line}" if first.start_line else "")
