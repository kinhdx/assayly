from typer.testing import CliRunner

from assayly import __version__
from assayly.cli import app

runner = CliRunner()


def test_version_flag_prints_package_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"assayly {__version__}"


def test_doctor_lists_every_external_tool() -> None:
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    for tool in ("semgrep", "gitleaks", "osv-scanner", "promptfoo"):
        assert tool in result.stdout


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in result.output
