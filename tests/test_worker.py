"""Checks that hang, crash or misbehave, run in the worker process."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from assayly.checks import Check, CheckContext, Discovery, discover_checks
from assayly.config import RunConfig
from assayly.models import CheckOutcome, Finding, Report
from assayly.orchestrator import run_audit
from assayly.packs.app.deps import DependencyExistenceCheck
from assayly.runner import LocalRunner
from assayly.storage import LocalStorage
from assayly.worker import CheckWorker
from conftest import FakeRunner

DEMO = Path(__file__).resolve().parents[1] / "demo" / "app"

PLUGIN = """
import os
import re
import sys
import time

from assayly.checks import Check, CheckSkipped
from assayly.models import Location, Severity, ToolInfo

TOOL = ToolInfo(name="trial", version="1")


class Trial(Check):
    title = "A trial check"
    reports_inputs = True

    def found(self, ctx, name="\\u00fcber \\u65e5.txt"):
        ctx.note_input(name)
        place = Location(path=name, start_line=1)
        seen = ctx.evidence("seen", location=place, snippet="\\u201cquoted\\u201d \\u2603")
        return ctx.finding(
            rule_id="r", title="T", message="M", severity=Severity.LOW, tool=TOOL, evidence=[seen]
        )


class Good(Trial):
    id = "trial.a-good"

    def run(self, ctx):
        return [self.found(ctx)]


class Loop(Trial):
    id = "trial.b-loop"

    def run(self, ctx):
        while True:
            with open(ctx.target / "beat", "a") as beat:
                beat.write("w" if "serve()" in " ".join(sys.orig_argv) else "p")
            time.sleep(0.05)


class Regex(Trial):
    id = "trial.c-regex"

    def run(self, ctx):
        re.match(r"(a|a)*$", "a" * 60 + "b")
        return []


class Exits(Trial):
    id = "trial.d-exits"

    def run(self, ctx):
        os._exit(7)


class Prints(Trial):
    id = "trial.e-prints"

    def run(self, ctx):
        print("x" * 300_000)
        os.write(1, b"straight to the descriptor\\n")
        return [self.found(ctx)]


class Facts(Trial):
    id = "trial.f-facts"

    def run(self, ctx):
        return [ctx.add_proof(self.found(ctx), "model_id_removed", files={1, 2})]


class Raises(Trial):
    id = "trial.g-raises"

    def run(self, ctx):
        raise KeyError("broken")


class Skips(Trial):
    id = "trial.h-skips"

    def run(self, ctx):
        raise CheckSkipped("not here")


class Last(Trial):
    id = "trial.z-last"

    def run(self, ctx):
        return [self.found(ctx)]
"""
NAMES = ["Good", "Loop", "Regex", "Exits", "Prints", "Facts", "Raises", "Skips", "Last"]


@pytest.fixture
def plugin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """The trial checks, installed as a distribution on the import path."""
    root = tmp_path / "plugin"
    info = root / "trial_checks-1.dist-info"
    info.mkdir(parents=True)
    (root / "trial_checks.py").write_text(PLUGIN, encoding="utf-8")
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: trial-checks\nVersion: 1\n")
    points = "".join(f"{name.lower()} = trial_checks:{name}\n" for name in NAMES)
    (info / "entry_points.txt").write_text(f"[assayly.checks]\n{points}")
    monkeypatch.syspath_prepend(str(root))
    yield root
    sys.modules.pop("trial_checks", None)


@pytest.fixture
def worker(request: pytest.FixtureRequest) -> Iterator[CheckWorker]:
    if "plugin" in request.fixturenames:
        request.getfixturevalue("plugin")  # installed before the checks are discovered
    with CheckWorker(dict(os.environ), discover_checks()) as started:
        yield started


def audit(
    config: RunConfig, worker: CheckWorker | None, checks: dict[str, Check] | None = None
) -> Report:
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    if checks is None:
        checks = (worker.discovery if worker else discover_checks()).checks
    return run_audit(
        config,
        checks=checks,
        runner=FakeRunner(),
        storage=LocalStorage(config.output_dir),
        clock=lambda: moment,
        run_id_factory=lambda: "run-1",
        worker=worker,
    ).report


def only(config: RunConfig, *ids: str, limit: float = 60) -> RunConfig:
    names = [f"trial.{name}" for name in ids]
    return config.model_copy(update={"enabled_checks": names, "check_timeout_seconds": limit})


def test_checks_that_do_not_end_are_stopped_and_the_others_report(
    plugin: Path, config: RunConfig, worker: CheckWorker
) -> None:
    report = audit(
        only(config, "a-good", "b-loop", "c-regex", "d-exits", "z-last", limit=2), worker
    )

    results = {check.check_id: check for check in report.run.checks}
    stopped = "Stopped after 2 s (check_timeout_seconds); its findings are lost."
    assert {name: result.outcome for name, result in results.items()} == {
        "trial.a-good": CheckOutcome.FAILED,
        "trial.b-loop": CheckOutcome.ERROR,
        "trial.c-regex": CheckOutcome.ERROR,
        "trial.d-exits": CheckOutcome.ERROR,
        "trial.z-last": CheckOutcome.FAILED,
    }
    assert results["trial.b-loop"].message == results["trial.c-regex"].message == stopped
    assert results["trial.d-exits"].message == (
        "The process running this check ended (exit code 7)."
    )
    assert [f.check_id for f in report.findings] == ["trial.a-good", "trial.z-last"]
    assert report.run.notes == []
    assert not _grows(config.target / "beat")


def test_the_worker_gives_the_same_report_as_this_process(
    plugin: Path, config: RunConfig, worker: CheckWorker
) -> None:
    chosen = only(config, "a-good", "e-prints", "f-facts", "g-raises", "h-skips", "z-last")

    here, there = audit(chosen, None), audit(chosen, worker)

    assert there == here
    assert [c.outcome.value for c in there.run.checks] == [
        "failed",
        "failed",
        "failed",
        "error",
        "skipped",
        "failed",
    ]
    assert any("have no proof test" in note for note in there.run.notes)


def test_the_demo_audit_is_the_same_in_the_worker(tmp_path: Path, worker: CheckWorker) -> None:
    config = RunConfig(target=DEMO, output_dir=tmp_path / "out", project="demo")

    here, there = audit(config, None), audit(config, worker)

    assert len(here.findings) > 20 and here.inventories and here.proof_tests
    assert there == here


def test_a_check_the_worker_cannot_find_runs_here_with_a_note(
    config: RunConfig, worker: CheckWorker
) -> None:
    class Local(Check):
        id = "local.check"
        title = "Defined in a test"

        def run(self, ctx: CheckContext) -> list[Finding]:
            return []

    report = audit(config, worker, {"local.check": Local()})

    assert report.run.checks[0].outcome is CheckOutcome.PASSED
    assert report.run.notes == [
        "Check local.check ran without a time limit: "
        "it is not an installed check with its default settings."
    ]


def test_a_check_with_its_own_settings_keeps_them(
    config: RunConfig, target: Path, worker: CheckWorker
) -> None:
    (target / "package.json").write_text('{"dependencies": {"made-up-name": "1.0.0"}}')
    asked: list[str] = []

    class Offline:
        def status(self, url: str) -> int:
            asked.append(url)
            return 404

    custom = DependencyExistenceCheck(http=Offline())
    networked = config.model_copy(update={"allow_network": True})
    report = audit(networked, worker, {custom.id: custom})

    assert asked and len(report.findings) == 1
    assert "app.deps-exist ran without a time limit" in report.run.notes[0]


def test_an_audit_goes_on_without_a_worker_that_does_not_start(
    plugin: Path, config: RunConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("assayly.worker._BOOTSTRAP", "raise SystemExit(3)")
    with CheckWorker(dict(os.environ), discover_checks()) as broken:
        report = audit(only(config, "a-good", "z-last"), broken)

    assert [c.outcome for c in report.run.checks] == [CheckOutcome.FAILED] * 2
    assert len(report.run.notes) == 2
    assert all("the check worker did not start" in note for note in report.run.notes)


def test_checks_with_tools_stay_in_this_process(config: RunConfig) -> None:
    class Tooled(Check):
        id = "local.tooled"
        title = "Uses a tool"
        required_tools = ("missing-tool",)

        def run(self, ctx: CheckContext) -> list[Finding]:
            raise AssertionError("not reached")

    report = audit(config, CheckWorker({}, Discovery({}, [])), {"local.tooled": Tooled()})

    assert report.run.checks[0].outcome is CheckOutcome.SKIPPED
    assert report.run.notes == []


def test_a_stuck_check_does_not_outlive_a_parent_that_is_killed(
    plugin: Path, target: Path, tmp_path: Path
) -> None:
    code = (
        f"import sys; sys.path.insert(0, {str(plugin)!r}); from assayly.cli import app; "
        f"app(['run', {str(target)!r}, '--out', {str(tmp_path / 'out')!r}, "
        "'--check', 'trial.b-loop'])"
    )
    parent = subprocess.Popen(  # noqa: S603 - this interpreter, code above
        [sys.executable, "-c", code], stdout=subprocess.DEVNULL
    )
    beat = target / "beat"
    try:
        deadline = time.monotonic() + 60
        while not beat.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert beat.exists()
    finally:
        parent.kill()
        parent.wait(timeout=10)

    deadline = time.monotonic() + 20
    while _grows(beat) and time.monotonic() < deadline:
        pass
    assert not _grows(beat)
    assert set(beat.read_text()) == {"w"}  # it ran in the worker, not in the killed parent


def test_the_environment_is_not_shown_in_logs() -> None:
    env = {"TOKEN_NAME": "placeholder-value"}

    assert "placeholder-value" not in repr(CheckWorker(env, Discovery({}, []))) + repr(
        LocalRunner(env=env)
    )


def _grows(path: Path) -> bool:
    before = path.stat().st_size
    time.sleep(0.5)
    return path.stat().st_size > before
