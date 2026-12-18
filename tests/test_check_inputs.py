"""Each built-in check that reports inputs counts the files it applies to, and none elsewhere."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from assayly.checks import Check
from assayly.config import RunConfig
from assayly.coverage import MAX_TYPES, OTHER_TYPES, census, file_type
from assayly.packs.ai.agent_config import AgentConfigCheck
from assayly.packs.ai.automations import AutomationsCheck
from assayly.packs.ai.eval_gaps import EvalGapsCheck
from assayly.packs.ai.mcp_config import McpConfigCheck
from assayly.packs.ai.model_lifecycle import ModelLifecycleCheck
from assayly.packs.app.ci_workflows import CiWorkflowsCheck
from assayly.packs.app.project_hygiene import ProjectHygieneCheck
from assayly.packs.app.supabase_rls import SupabaseRlsCheck
from conftest import FakeRunner, run_checks

WORKFLOW = "on:\n  schedule:\n    - cron: '0 3 * * *'\njobs: {}\n"

# A file each check applies to; every file here is invented.
APPLIES = [
    (AgentConfigCheck, ".claude/settings.json", "{}\n"),
    (AutomationsCheck, ".github/workflows/nightly.yml", WORKFLOW),
    (EvalGapsCheck, "app/chat.py", "from openai import OpenAI\nclient = OpenAI()\n"),
    (McpConfigCheck, ".mcp.json", '{"mcpServers": {}}\n'),
    (ModelLifecycleCheck, "app/chat.py", "MODEL = 'some-model'\n"),
    (CiWorkflowsCheck, ".github/workflows/ci.yml", "on: push\njobs: {}\n"),
    (ProjectHygieneCheck, "Dockerfile", "FROM python:3.12-slim\n"),
    (SupabaseRlsCheck, "supabase/migrations/0001_init.sql", "create table notes (id int);\n"),
]


def _config(tmp_path: Path, files: dict[str, str]) -> RunConfig:
    target = tmp_path / "audited"
    target.mkdir()
    for rel, text in files.items():
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return RunConfig(target=target, output_dir=tmp_path / "out", tenant_id="t1", project="demo")


@pytest.mark.parametrize(("check", "rel", "text"), APPLIES, ids=[a[0].__name__ for a in APPLIES])
def test_a_check_counts_the_file_it_applies_to(
    tmp_path: Path, clock: Iterator[datetime], check: type[Check], rel: str, text: str
) -> None:
    report = run_checks(_config(tmp_path, {rel: text}), clock, FakeRunner(), check())
    [result] = report.run.checks
    assert result.inputs is not None and result.inputs >= 1, result
    assert report.run.coverage is not None
    [row] = [t for t in report.run.coverage.file_types if t.type == file_type(rel)]
    assert (row.read, row.read_by) == (1, [check.id])


@pytest.mark.parametrize("check", [a[0] for a in APPLIES], ids=[a[0].__name__ for a in APPLIES])
def test_a_check_has_nothing_to_check_in_a_target_without_such_files(
    tmp_path: Path, clock: Iterator[datetime], check: type[Check]
) -> None:
    config = _config(tmp_path, {"docs/diagram.png": "not an image\n", "data/raw.parquet": "x\n"})
    report = run_checks(config, clock, FakeRunner(), check())
    [result] = report.run.checks
    assert (result.inputs, result.finding_count) == (0, 0), result


def test_file_types_are_lower_case_suffixes_or_names() -> None:
    assert file_type("models/orders.SQL") == ".sql"
    assert file_type("Dockerfile") == "dockerfile"
    assert file_type("app/.env") == ".env"


def test_the_census_folds_rare_types_into_one_row(tmp_path: Path) -> None:
    for i in range(MAX_TYPES + 5):
        (tmp_path / f"f{i}.t{i}").write_text("x\n", encoding="utf-8")
    (tmp_path / "a.sql").write_text("x\n", encoding="utf-8")
    (tmp_path / "b.sql").write_text("x\n", encoding="utf-8")
    last = f"f{MAX_TYPES + 4}.t{MAX_TYPES + 4}"
    coverage = census(tmp_path, {"x.a": {"a.sql"}, "x.b": {last}}, ["app.gitleaks"])
    assert coverage.files == MAX_TYPES + 7
    first = coverage.file_types[0]
    assert (first.type, first.read, first.read_by) == (".sql", 1, ["x.a"])
    assert len(coverage.file_types) == MAX_TYPES + 1
    other = coverage.file_types[-1]
    assert (other.type, other.read, other.read_by) == (OTHER_TYPES, 1, ["x.b"])
    assert sum(t.files for t in coverage.file_types) == coverage.files
    assert coverage.read_all_types == ["app.gitleaks"]
