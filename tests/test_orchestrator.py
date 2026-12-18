from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import fake_checks
from assayly.checks import Check, CheckContext
from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Report
from assayly.orchestrator import NO_CHECKS_NOTE, OUTPUT_IN_TARGET_NOTE, RunOutcome, run_audit
from assayly.storage import LocalStorage
from conftest import FakeRunner


def _run(
    config: RunConfig,
    clock: Iterator[datetime],
    *checks: Check,
    runner: FakeRunner | None = None,
) -> RunOutcome:
    return run_audit(
        config,
        checks={check.id: check for check in checks},
        runner=runner or FakeRunner(),
        storage=LocalStorage(config.output_dir),
        clock=lambda: next(clock),
        run_id_factory=lambda: "run-1",
    )


def test_triggering_check_produces_confirmed_finding(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(config, clock, fake_checks.MarkerCheck())

    [finding] = outcome.report.findings
    assert finding.status is FindingStatus.CONFIRMED
    assert finding.locations[0].path == "src/app.txt"
    assert (finding.tenant_id, finding.run_id) == ("t1", "run-1")
    assert outcome.report.run.checks[0].outcome is CheckOutcome.FAILED
    assert outcome.report.run.checks[0].finding_count == 1


def test_clean_target_passes(config: RunConfig, clock: Iterator[datetime], target: Path) -> None:
    (target / "src" / "app.txt").write_text("fine\n", encoding="utf-8")

    outcome = _run(config, clock, fake_checks.MarkerCheck())

    assert outcome.report.findings == []
    assert outcome.report.run.checks[0].outcome is CheckOutcome.PASSED


def test_finding_without_evidence_is_needs_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(config, clock, fake_checks.HunchCheck())

    assert outcome.report.findings[0].status is FindingStatus.NEEDS_REVIEW


def test_missing_tool_skips_check_with_message(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(config, clock, fake_checks.NeedsToolCheck())

    [result] = outcome.report.run.checks
    assert result.outcome is CheckOutcome.SKIPPED
    assert "definitely-not-installed-tool" in (result.message or "")


def test_installed_tool_version_is_recorded(config: RunConfig, clock: Iterator[datetime]) -> None:
    runner = FakeRunner(installed={"definitely-not-installed-tool": "tool 1.2.3"})

    outcome = _run(config, clock, fake_checks.NeedsToolCheck(), runner=runner)

    [result] = outcome.report.run.checks
    assert result.outcome is CheckOutcome.ERROR  # the synthetic check asserts when it runs
    assert result.tools[0].version == "tool 1.2.3"


def test_network_check_skipped_unless_opted_in(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    skipped = _run(config, clock, fake_checks.NetworkCheck())
    allowed = _run(
        config.model_copy(update={"allow_network": True}), clock, fake_checks.NetworkCheck()
    )

    assert skipped.report.run.checks[0].outcome is CheckOutcome.SKIPPED
    assert allowed.report.run.checks[0].outcome is CheckOutcome.PASSED
    assert allowed.report.run.allow_network is True


def test_crash_and_self_skip_do_not_abort_the_run(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(
        config,
        clock,
        fake_checks.CrashingCheck(),
        fake_checks.SkippingCheck(),
        fake_checks.MarkerCheck(),
    )

    by_id = {r.check_id: r for r in outcome.report.run.checks}
    assert by_id["test.crashing"].outcome is CheckOutcome.ERROR
    assert "boom" in (by_id["test.crashing"].message or "")
    assert by_id["test.skipping"].outcome is CheckOutcome.SKIPPED
    assert by_id["test.skipping"].message == "nothing to analyse"
    assert by_id["test.marker"].outcome is CheckOutcome.FAILED


def test_enabled_and_disabled_checks_filter_selection(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    config = config.model_copy(
        update={
            "enabled_checks": ["test.marker", "test.hunch", "nope"],
            "disabled_checks": ["test.hunch"],
        }
    )

    outcome = _run(config, clock, fake_checks.MarkerCheck(), fake_checks.HunchCheck())

    assert [r.check_id for r in outcome.report.run.checks] == ["test.marker"]
    assert any("'nope'" in note for note in outcome.report.run.notes)


def test_no_checks_is_never_reported_as_clean(config: RunConfig, clock: Iterator[datetime]) -> None:
    outcome = _run(config, clock)

    assert outcome.report.run.checks == []
    assert NO_CHECKS_NOTE in outcome.report.run.notes


def test_run_writes_json_sarif_and_human_reports(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(config, clock, fake_checks.MarkerCheck())

    run_dir = config.output_dir / "t1" / "run-1"
    assert outcome.artifacts == [
        "findings.json",
        "findings.sarif",
        "report.md",
        "report.html",
        "report-profile.json",
    ]
    assert (run_dir / "report.md").read_text(encoding="utf-8").startswith("# Audit report: ")
    assert (run_dir / "report.html").read_text(encoding="utf-8").startswith("<!doctype html>")
    stored = Report.model_validate_json((run_dir / "findings.json").read_text(encoding="utf-8"))
    assert stored == outcome.report
    assert (
        json.loads((run_dir / "findings.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"
    )
    assert stored.run.started_at < stored.run.finished_at


def test_check_bypassing_evidence_rule_errors_without_aborting_the_run(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(config, clock, fake_checks.EvidenceStrippingCheck(), fake_checks.MarkerCheck())

    by_id = {r.check_id: r for r in outcome.report.run.checks}
    assert by_id["test.evidence-stripping"].outcome is CheckOutcome.ERROR
    assert by_id["test.marker"].outcome is CheckOutcome.FAILED
    assert [f.check_id for f in outcome.report.findings] == ["test.marker"]


def test_output_inside_target_is_noted(config: RunConfig, clock: Iterator[datetime]) -> None:
    inside = config.model_copy(update={"output_dir": config.target / "runs"})

    assert OUTPUT_IN_TARGET_NOTE in _run(inside, clock).report.run.notes
    assert OUTPUT_IN_TARGET_NOTE not in _run(config, clock).report.run.notes


def test_check_with_invalid_attributes_errors_when_passed_directly(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(config, clock, fake_checks.BadToolsCheck())

    [result] = outcome.report.run.checks
    assert result.outcome is CheckOutcome.ERROR
    assert "required_tools" in (result.message or "")


def test_finding_ids_must_be_unique_across_checks(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    first_check = fake_checks.FixedIdCheck("test.first")
    outcome = _run(config, clock, first_check, fake_checks.FixedIdCheck("test.second"))

    first, second = outcome.report.run.checks
    assert first.outcome is CheckOutcome.FAILED
    assert second.outcome is CheckOutcome.ERROR
    assert "duplicate finding id" in (second.message or "")
    assert [f.check_id for f in outcome.report.findings] == ["test.first"]


def test_check_context_runs_tools_with_the_configured_timeout(config: RunConfig) -> None:
    runner = FakeRunner()
    ctx = CheckContext(
        config=config.model_copy(update={"tool_timeout_seconds": 7.0}),
        runner=runner,
        tenant_id=config.tenant_id,
        run_id="run-1",
        check_id="test.x",
    )

    ctx.run(["tool", "--flag"])

    assert runner.calls[-1] == (("tool", "--flag"), config.target, 7.0)


def test_inventories_reach_the_report_only_from_successful_checks(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outcome = _run(
        config,
        clock,
        fake_checks.InventoryCheck(),
        fake_checks.InventoryThenCrashCheck(),
        fake_checks.ForeignInventoryCheck(),
    )

    [inventory] = outcome.report.inventories
    assert inventory.check_id == "test.inventory"
    assert inventory.connectors[0].env_keys == ["TOKEN"]
    results = {r.check_id: r for r in outcome.report.run.checks}
    assert results["test.inventory"].outcome is CheckOutcome.PASSED
    assert results["test.inventory-crash"].outcome is CheckOutcome.ERROR
    assert results["test.inventory-foreign"].outcome is CheckOutcome.ERROR
    assert "another run" in (results["test.inventory-foreign"].message or "")
    written = json.loads((config.output_dir / "t1" / "run-1" / "findings.json").read_text("utf-8"))
    assert written["inventories"][0]["kind"] == "connectors"


class _ReadsText(Check):
    id = "test.reads-text"
    title = "Reads .txt files"
    reports_inputs = True

    def run(self, ctx: CheckContext) -> list:  # type: ignore[type-arg]
        for path in sorted(ctx.target.rglob("*.txt")):
            ctx.note_input(path.relative_to(ctx.target).as_posix())
        return []


class _ReadsNothing(_ReadsText):
    id = "test.reads-nothing"

    def run(self, ctx: CheckContext) -> list:  # type: ignore[type-arg]
        return []


class _ReadsAll(_ReadsNothing):
    id = "test.reads-all"
    reports_inputs = False
    reads_all_types = True


class _Silent(_ReadsNothing):
    id = "test.silent"
    reports_inputs = False

    def run(self, ctx: CheckContext) -> list:  # type: ignore[type-arg]
        ctx.note_input("src/app.txt")  # not kept: the check does not say it reports inputs
        return []


def test_runs_record_what_each_check_read_and_the_files_by_type(
    config: RunConfig, clock: Iterator[datetime], target: Path
) -> None:
    (target / "src" / "app.txt").write_text("fine\n", encoding="utf-8")
    (target / "db").mkdir()
    for name in ("a.sql", "b.SQL"):
        (target / "db" / name).write_text("select 1;\n", encoding="utf-8")
    (target / "node_modules").mkdir()
    (target / "node_modules" / "dep.txt").write_text("vendored\n", encoding="utf-8")

    outcome = _run(config, clock, _ReadsText(), _ReadsNothing(), _ReadsAll(), _Silent())

    results = {r.check_id: r.inputs for r in outcome.report.run.checks}
    assert results == {
        "test.reads-text": 3,  # rglob also finds the vendored file: what the check says counts
        "test.reads-nothing": 0,
        "test.reads-all": None,  # reads any type with its own exclusions: no count
        "test.silent": None,
    }
    coverage = outcome.report.run.coverage
    assert coverage is not None and coverage.files == 4  # outside vendored folders
    types = {t.type: (t.files, t.read, t.read_by) for t in coverage.file_types}
    assert types == {".sql": (2, 0, []), ".txt": (2, 2, ["test.reads-text"])}
    assert coverage.read_all_types == ["test.reads-all"]


def test_an_invalid_report_profile_stops_the_run_before_any_check(
    config: RunConfig, clock: Iterator[datetime], tmp_path: Path
) -> None:
    import pytest

    from assayly.reporting import ProfileError

    ran: list[str] = []

    class Watched(fake_checks.MarkerCheck):
        def run(self, ctx: CheckContext) -> list:  # type: ignore[type-arg]
            ran.append(ctx.check_id)
            return super().run(ctx)

    bad = tmp_path / "bad-profile.yaml"
    bad.write_text("dimensions: 3\n", encoding="utf-8")
    with pytest.raises(ProfileError):
        _run(config.model_copy(update={"report_profile": bad}), clock, Watched())
    assert ran == []
