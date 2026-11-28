"""Command-line entry point.

The CLI stays a thin layer over the library API so that a future HTTP service,
CI action or worker can call the same functions without going through a shell.
"""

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
    import shutil

    tools = ["semgrep", "gitleaks", "osv-scanner", "promptfoo"]
    for tool in tools:
        status = "found" if shutil.which(tool) else "missing (checks using it will be skipped)"
        typer.echo(f"{tool:12} {status}")
