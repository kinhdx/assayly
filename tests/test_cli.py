import json
from importlib.metadata import EntryPoint
from pathlib import Path

import pytest
from typer.testing import CliRunner

import assayly.checks as checks_module
from assayly import __version__
from assayly.checks import ENTRY_POINT_GROUP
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


def _use_checks(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    eps = [EntryPoint(name=n, value=f"fake_checks:{n}", group=ENTRY_POINT_GROUP) for n in names]
    real = checks_module.discover_checks
    monkeypatch.setattr(checks_module, "discover_checks", lambda: real(eps))


def test_run_writes_findings_and_sarif(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    out = tmp_path / "out"

    result = runner.invoke(app, ["run", str(target), "--out", str(out), "--tenant", "acme"])

    assert result.exit_code == 0, result.output
    [run_dir] = list((out / "acme").iterdir())
    report = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    assert report["tenant_id"] == "acme"
    assert len(report["findings"]) == 1
    assert (run_dir / "findings.sarif").is_file()
    assert "test.marker" in result.output
    assert "failed" in result.output


def test_run_reads_yaml_config(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck", "HunchCheck")
    out = tmp_path / "out"
    config = tmp_path / "assayly.yaml"
    config.write_text("output_dir: out\ndisabled_checks: [test.hunch]\n", encoding="utf-8")

    result = runner.invoke(app, ["run", str(target), "--config", str(config)])

    assert result.exit_code == 0, result.output
    [run_dir] = list((out / "local").iterdir())  # output_dir is relative to the config file
    report = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    assert [c["check_id"] for c in report["run"]["checks"]] == ["test.marker"]


def test_run_without_checks_says_so(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch)

    result = runner.invoke(app, ["run", str(target), "--out", str(tmp_path / "out")])

    assert result.exit_code == 0
    assert "No checks ran" in result.output


def test_run_rejects_invalid_config(target: Path, tmp_path: Path) -> None:
    config = tmp_path / "bad.yaml"
    config.write_text("unknown_key: 1\n", encoding="utf-8")

    result = runner.invoke(app, ["run", str(target), "--config", str(config)])

    assert result.exit_code == 2
    assert "error" in result.output


def test_schema_command_writes_schema(tmp_path: Path) -> None:
    result = runner.invoke(app, ["schema", "--out", str(tmp_path)])

    assert result.exit_code == 0
    assert (tmp_path / "report.schema.json").is_file()


@pytest.mark.parametrize("text", ["output_dir: 5\n", "output_dir: [a]\n", "target: elsewhere\n"])
def test_run_reports_bad_config_values_cleanly(target: Path, tmp_path: Path, text: str) -> None:
    config = tmp_path / "bad.yaml"
    config.write_text(text, encoding="utf-8")

    result = runner.invoke(app, ["run", str(target), "--config", str(config)])

    assert result.exit_code == 2
    assert "error" in result.output


def test_run_rejects_unsafe_tenant_before_running_checks(target: Path, tmp_path: Path) -> None:
    result = runner.invoke(app, ["run", str(target), "--out", str(tmp_path), "--tenant", "../x"])

    assert result.exit_code == 2
    assert "tenant_id" in result.output


def test_run_rejects_explicit_null_output_dir(target: Path, tmp_path: Path) -> None:
    config = tmp_path / "assayly.yaml"
    config.write_text("output_dir: null\n", encoding="utf-8")

    result = runner.invoke(app, ["run", str(target), "--config", str(config)])

    assert result.exit_code == 2
    assert "output_dir" in result.output


@pytest.mark.parametrize(
    ("checks", "threshold", "code"),
    [
        (["MarkerCheck"], "high", 1),  # confirmed high finding
        (["MarkerCheck"], "HIGH", 1),  # case-insensitive
        (["MarkerCheck"], "critical", 0),  # below the threshold
        (["HunchCheck"], "info", 0),  # needs review never fails the run
        (["CrashingCheck"], "critical", 1),  # an errored check may have missed findings
        (["NeedsToolCheck"], "info", 0),  # skipped checks are reported, not failed
    ],
)
def test_fail_on_sets_the_exit_code(
    target: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    checks: list[str],
    threshold: str,
    code: int,
) -> None:
    _use_checks(monkeypatch, *checks)

    result = runner.invoke(
        app, ["run", str(target), "--out", str(tmp_path / "out"), "--fail-on", threshold]
    )

    assert result.exit_code == code, result.output
    assert (tmp_path / "out").is_dir()  # outputs are written before the gate decides


def test_without_fail_on_findings_do_not_change_the_exit_code(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck", "CrashingCheck")

    result = runner.invoke(app, ["run", str(target), "--out", str(tmp_path / "out")])

    assert result.exit_code == 0


def test_doctor_lists_installed_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_checks(monkeypatch, "MarkerCheck", "NetworkCheck")

    result = runner.invoke(app, ["doctor"])

    assert "test.marker" in result.stdout
    assert "network opt-in" in result.stdout


def test_fail_on_fails_when_a_requested_check_is_not_installed(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")

    args = ["run", str(target), "--out", str(tmp_path / "out"), "--check", "app.missing"]
    result = runner.invoke(app, [*args, "--fail-on", "critical"])

    assert result.exit_code == 1
    assert "app.missing" in result.output


def test_fail_on_fails_when_a_check_plugin_cannot_load(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "NotACheck")

    result = runner.invoke(
        app, ["run", str(target), "--out", str(tmp_path / "out"), "--fail-on", "critical"]
    )

    assert result.exit_code == 1


def _profile(path: Path) -> Path:
    path.write_text(
        "dimensions: [{id: privacy, title: Privacy}]\n"
        "rules: [{check: test.marker, match: '*', dimension: privacy, effort: S}]\n",
        encoding="utf-8",
    )
    return path


def test_run_applies_a_report_profile_from_the_command_line(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    out = tmp_path / "out"
    profile = _profile(tmp_path / "profile.yaml")

    result = runner.invoke(
        app, ["run", str(target), "--out", str(out), "--report-profile", str(profile)]
    )

    assert result.exit_code == 0, result.output
    [run_dir] = list((out / "local").iterdir())
    text = (run_dir / "report.md").read_text(encoding="utf-8")
    assert "| Privacy |" in text and "| Security |" not in text


def test_run_reads_the_report_profile_relative_to_the_config_file(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    (tmp_path / "cfg").mkdir()
    _profile(tmp_path / "cfg" / "profile.yaml")
    config = tmp_path / "cfg" / "assayly.yaml"
    config.write_text("output_dir: out\nreport_profile: profile.yaml\n", encoding="utf-8")

    result = runner.invoke(app, ["run", str(target), "--config", str(config)])

    assert result.exit_code == 0, result.output
    [run_dir] = list((tmp_path / "cfg" / "out" / "local").iterdir())
    assert "| Privacy |" in (run_dir / "report.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("taxonomies: [no-such-list]\n", "unknown taxonomy"),
        ("templates: layouts\n", "invalid report template"),
        ("taxonomies: [bad.yaml]\n", "cannot read taxonomy"),
    ],
)
def test_run_rejects_a_broken_report_profile_before_running_checks(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, message: str
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    import assayly.orchestrator

    def no_run(*args: object, **kwargs: object) -> None:
        raise AssertionError("checks ran before the profile was validated")

    monkeypatch.setattr(assayly.orchestrator, "run_audit", no_run)
    profile = tmp_path / "profile.yaml"
    profile.write_text(content, encoding="utf-8")
    if "layouts" in content:
        (tmp_path / "layouts").mkdir()
        (tmp_path / "layouts" / "report.md.j2").write_text("{% if %}\n", encoding="utf-8")
    (tmp_path / "bad.yaml").write_bytes(b"id: \xff\xfe\n")
    out = tmp_path / "out"

    result = runner.invoke(
        app, ["run", str(target), "--out", str(out), "--report-profile", str(profile)]
    )

    assert result.exit_code == 2, result.output
    assert message in result.output
    assert not out.exists()


def test_run_keeps_findings_when_a_custom_template_fails(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    (tmp_path / "layouts").mkdir()
    (tmp_path / "layouts" / "report.md.j2").write_text("{{ view.no_such_field }}\n", "utf-8")
    profile = tmp_path / "profile.yaml"
    profile.write_text("templates: layouts\n", encoding="utf-8")
    out = tmp_path / "out"

    result = runner.invoke(
        app, ["run", str(target), "--out", str(out), "--report-profile", str(profile)]
    )

    assert result.exit_code == 1
    assert "report.md was not written" in result.output
    [run_dir] = list((out / "local").iterdir())
    assert (run_dir / "findings.json").is_file() and (run_dir / "findings.sarif").is_file()
    assert not (run_dir / "report.md").exists()
