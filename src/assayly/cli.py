"""Command-line entry point.

The CLI stays a thin layer over the library API so that a future HTTP service,
CI action or worker can call the same functions without going through a shell.
"""

import os
from pathlib import Path
from typing import Annotated

import typer

from assayly import __version__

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
) -> None:
    """Audit TARGET and write findings.json and findings.sarif to a new run directory."""
    from assayly.checks import discover_checks
    from assayly.config import ConfigError, build_config, load_config_file
    from assayly.orchestrator import run_audit
    from assayly.runner import LocalRunner
    from assayly.storage import LocalStorage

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
            },
        )
    except ConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc

    discovery = discover_checks()
    storage = LocalStorage(run_config.output_dir)
    outcome = run_audit(
        run_config,
        checks=discovery.checks,
        runner=LocalRunner(env=dict(os.environ)),
        storage=storage,
        notes=discovery.errors,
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


_MISSING = object()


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
def schema(
    out: Annotated[Path, typer.Option("--out", "-o", help="Directory to write schemas to.")] = Path(
        "schemas"
    ),
) -> None:
    """Export the JSON Schema of the findings document."""
    from assayly.schema import write_schemas

    for path in write_schemas(out):
        typer.echo(f"wrote {path}")
