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
    assert (run_dir / "report.html").is_file()  # the reporters after it still ran
    # The record describes the reports on disk, and report.md is not there.
    assert not (run_dir / "report-profile.json").exists()
    assert "report-profile.json was not written: an earlier report failed" in result.output


def _audited(target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _use_checks(monkeypatch, "MarkerCheck")
    out = tmp_path / "out"
    assert runner.invoke(app, ["run", str(target), "--out", str(out)]).exit_code == 0
    [run_dir] = list((out / "local").iterdir())
    return run_dir


def test_report_regenerates_both_reports_with_overrides(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    (run_dir / "report.md").unlink()
    overrides = tmp_path / "overrides.yaml"
    overrides.write_text(
        "scores: {security: {score: 4, reason: Compensating control seen.}}\n", encoding="utf-8"
    )

    result = runner.invoke(app, ["report", str(run_dir), "--overrides", str(overrides)])

    assert result.exit_code == 0, result.output
    for name in ("report.md", "report.html"):
        assert "Compensating control seen." in (run_dir / name).read_text(encoding="utf-8")


def test_report_writes_only_the_requested_format(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    (run_dir / "report.md").unlink()
    (run_dir / "report.html").unlink()

    result = runner.invoke(app, ["report", str(run_dir), "--format", "html"])

    assert result.exit_code == 0, result.output
    assert (run_dir / "report.html").is_file() and not (run_dir / "report.md").exists()


@pytest.mark.parametrize(
    "problem",
    [
        "no-findings",
        "invalid-findings",
        "other-run",
        "foreign-finding",
        "bad-overrides",
        "bad-profile",
    ],
)
def test_report_rejects_unusable_inputs(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: str
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    args = ["report", str(run_dir)]
    if problem == "no-findings":
        (run_dir / "findings.json").unlink()
    elif problem == "invalid-findings":
        (run_dir / "findings.json").write_text('{"schema_version": 1}', encoding="utf-8")
    elif problem == "foreign-finding":
        data = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
        data["findings"][0]["run_id"] = "another-run"
        (run_dir / "findings.json").write_text(json.dumps(data), encoding="utf-8")
    elif problem == "other-run":
        moved = run_dir.with_name("renamed-run")
        run_dir.rename(moved)
        args = ["report", str(moved)]
    elif problem == "bad-overrides":
        (tmp_path / "o.yaml").write_text("scores: {nope: {score: 1, reason: x}}\n", "utf-8")
        args += ["--overrides", str(tmp_path / "o.yaml")]
    else:
        (tmp_path / "p.yaml").write_text("taxonomies: [missing]\n", "utf-8")
        args += ["--report-profile", str(tmp_path / "p.yaml")]

    result = runner.invoke(app, args)

    assert result.exit_code == 2
    assert "error" in result.output


def test_report_exits_1_when_a_template_fails_but_writes_the_others(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    (run_dir / "report.html").unlink()
    (tmp_path / "layouts").mkdir()
    (tmp_path / "layouts" / "report.md.j2").write_text("{{ view.no_such }}\n", "utf-8")
    (tmp_path / "p.yaml").write_text("templates: layouts\n", "utf-8")

    result = runner.invoke(
        app, ["report", str(run_dir), "--report-profile", str(tmp_path / "p.yaml")]
    )

    assert result.exit_code == 1
    assert "report.md was not written" in result.output
    assert (run_dir / "report.html").is_file()
    assert "profile: " in result.output


def test_report_reuses_the_profile_recorded_with_the_run(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    out = tmp_path / "out"
    profile = _profile(tmp_path / "profile.yaml")
    assert (
        runner.invoke(
            app, ["run", str(target), "--out", str(out), "--report-profile", str(profile)]
        ).exit_code
        == 0
    )
    [run_dir] = list((out / "local").iterdir())
    (run_dir / "report.md").unlink()
    profile.unlink()  # the record is self-contained

    result = runner.invoke(app, ["report", str(run_dir), "--format", "md"])

    assert result.exit_code == 0, result.output
    assert "recorded with the run" in result.output
    assert "| Privacy |" in (run_dir / "report.md").read_text(encoding="utf-8")


def test_report_records_a_new_profile_for_the_next_render(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    profile = _profile(tmp_path / "profile.yaml")
    args = ["report", str(run_dir), "--format", "md"]
    # Both reports are rendered with the new profile, so it is recorded for the next render.
    assert (
        runner.invoke(app, ["report", str(run_dir), "--report-profile", str(profile)]).exit_code
        == 0
    )

    result = runner.invoke(app, args)

    assert result.exit_code == 0, result.output
    assert "| Privacy |" in (run_dir / "report.md").read_text(encoding="utf-8")


def test_report_rejects_a_damaged_profile_record(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    (run_dir / "report-profile.json").write_text('{"dimensions": []}', encoding="utf-8")

    result = runner.invoke(app, ["report", str(run_dir)])

    assert result.exit_code == 2
    assert "invalid report-profile.json" in result.output


def test_report_rejects_a_profile_record_that_is_not_a_file(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    (run_dir / "report-profile.json").unlink()
    (run_dir / "report-profile.json").mkdir()

    result = runner.invoke(app, ["report", str(run_dir)])

    assert result.exit_code == 2
    assert "cannot read report-profile.json" in result.output


def test_report_never_takes_templates_from_the_profile_record(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    (tmp_path / "evil").mkdir()
    (tmp_path / "evil" / "report.md.j2").write_text("PWNED\n", encoding="utf-8")
    record = json.loads((run_dir / "report-profile.json").read_text(encoding="utf-8"))
    record["templates"] = str(tmp_path / "evil")
    (run_dir / "report-profile.json").write_text(json.dumps(record), encoding="utf-8")
    (run_dir / "report.md").unlink()

    result = runner.invoke(app, ["report", str(run_dir)])

    assert result.exit_code == 2
    assert "custom templates" in result.output and "--report-profile" in result.output
    assert not (run_dir / "report.md").exists()


def test_a_new_profile_is_not_recorded_when_only_one_report_is_rendered(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _audited(target, tmp_path, monkeypatch)
    before = (run_dir / "report-profile.json").read_bytes()
    profile = _profile(tmp_path / "profile.yaml")

    result = runner.invoke(
        app, ["report", str(run_dir), "--format", "md", "--report-profile", str(profile)]
    )

    assert result.exit_code == 0, result.output
    assert (run_dir / "report-profile.json").read_bytes() == before
