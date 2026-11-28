from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from assayly.config import RunConfig
from assayly.runner import ProcessResult


@dataclass
class FakeRunner:
    """Runner double with a fixed set of installed tools."""

    installed: dict[str, str] = field(default_factory=dict)
    calls: list[tuple[tuple[str, ...], Path, float]] = field(default_factory=list)

    def which(self, tool: str) -> str | None:
        return f"/usr/bin/{tool}" if tool in self.installed else None

    def run(
        self, args: Sequence[str], *, cwd: Path, timeout: float, env: object = None
    ) -> ProcessResult:
        self.calls.append((tuple(args), cwd, timeout))
        return ProcessResult(tuple(args), 0, "", "")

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
