from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from hypothesis import settings

from assayly.checks import Check
from assayly.config import RunConfig
from assayly.models import Report
from assayly.orchestrator import run_audit
from assayly.runner import ProcessResult, find_executable
from assayly.storage import LocalStorage

# Generated inputs: the same ones on every run, no time limit per input (a slow machine is not a
# defect) and no example database in the working folder. `--hypothesis-profile=thorough` draws new
# inputs, and many more of them, and prints how to run a failing one again.
settings.register_profile(
    "default", max_examples=30, derandomize=True, deadline=None, database=None
)
# Every setting is spelled out: one left out would be taken from whichever profile is active when
# this line runs, and on CI that is one which draws the same inputs every time.
settings.register_profile(
    "thorough",
    max_examples=1_000,
    derandomize=False,
    deadline=None,
    database=None,
    print_blob=True,
)
settings.load_profile("default")


@dataclass
class FakeRunner:
    """Runner double with a fixed set of installed tools."""

    installed: dict[str, str] = field(default_factory=dict)
    calls: list[tuple[tuple[str, ...], Path, float]] = field(default_factory=list)
    outputs: dict[str, ProcessResult] = field(default_factory=dict)
    """Canned result per executable name; tools without one exit 0 with no output."""

    def which(self, tool: str) -> str | None:
        return f"/usr/bin/{tool}" if tool in self.installed else None

    def run(
        self, args: Sequence[str], *, cwd: Path, timeout: float, env: object = None
    ) -> ProcessResult:
        self.calls.append((tuple(args), cwd, timeout))
        return self.outputs.get(args[0], ProcessResult(tuple(args), 0, "", ""))

    def tool_version(
        self, tool: str, args: Sequence[str] = ("--version",), *, cwd: Path | None = None
    ) -> str | None:
        return self.installed.get(tool)


@pytest.fixture
def target(tmp_path: Path) -> Path:
    root = tmp_path / "audited"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.txt").write_text("ok\nTODO-INSECURE here\n", encoding="utf-8")
    (root / "clean.txt").write_text("nothing\n", encoding="utf-8")
    return root


@pytest.fixture
def config(target: Path, tmp_path: Path) -> RunConfig:
    return RunConfig(target=target, output_dir=tmp_path / "out", tenant_id="t1", project="demo")


@pytest.fixture
def clock() -> Iterator[datetime]:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    return (start + timedelta(seconds=i) for i in range(1000))


def run_checks(
    config: RunConfig, clock: Iterator[datetime], runner: FakeRunner | Any, *checks: Check
) -> Report:
    """Run checks through the real orchestrator, which re-validates findings; writes no files."""
    return run_audit(
        config,
        checks={c.id: c for c in checks},
        runner=runner,
        storage=LocalStorage(config.output_dir),
        reporters=[],
        clock=lambda: next(clock),
        run_id_factory=lambda: "run-1",
    ).report


def tool_path(name: str) -> str | None:
    """A real analyser from PATH for integration tests (tests may read the environment)."""
    return find_executable(name, dict(os.environ))


def needs_tool(name: str) -> pytest.MarkDecorator:
    """Skip a real-tool test when the tool is missing, unless ASSAYLY_REQUIRE_TOOLS is set (CI)."""
    missing = tool_path(name) is None and not os.environ.get("ASSAYLY_REQUIRE_TOOLS")
    return pytest.mark.skipif(missing, reason=f"{name} is not installed")
