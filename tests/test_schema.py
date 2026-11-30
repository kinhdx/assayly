from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator

import fake_checks
from assayly.config import RunConfig
from assayly.models import SCHEMA_VERSION
from assayly.orchestrator import run_audit
from assayly.schema import REPORT_SCHEMA_FILENAME, report_schema, write_schemas
from assayly.storage import LocalStorage
from conftest import FakeRunner

COMMITTED = Path(__file__).resolve().parents[1] / "schemas" / REPORT_SCHEMA_FILENAME


def test_committed_schema_matches_models() -> None:
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))

    assert committed == report_schema(), "run `uv run assayly schema --out schemas`"


def test_schema_is_valid_and_versioned() -> None:
    schema = report_schema()

    Draft202012Validator.check_schema(schema)
    assert schema["x-assayly-schema-version"] == SCHEMA_VERSION
    assert SCHEMA_VERSION in schema["$id"]


def test_written_findings_document_validates_against_schema(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    run_audit(
        config,
        checks={
            c.id: c
            for c in (
                fake_checks.MarkerCheck(),
                fake_checks.HunchCheck(),
                fake_checks.InventoryCheck(),
            )
        },
        runner=FakeRunner(),
        storage=LocalStorage(config.output_dir),
        clock=lambda: next(clock),
        run_id_factory=lambda: "run-1",
    )
    document = json.loads((config.output_dir / "t1" / "run-1" / "findings.json").read_text("utf-8"))

    errors = list(Draft202012Validator(report_schema()).iter_errors(document))
    assert errors == []
    assert document["schema_version"] == SCHEMA_VERSION
    assert document["inventories"][0]["connectors"][0]["capabilities"] == ["reads_private"]


def test_write_schemas_uses_lf_and_trailing_newline(tmp_path: Path) -> None:
    [path] = write_schemas(tmp_path)

    data = path.read_bytes()
    assert data.endswith(b"}\n")
    assert b"\r\n" not in data


def test_schema_rejects_confirmed_findings_without_evidence_and_bad_paths(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    report = run_audit(
        config,
        checks={"test.marker": fake_checks.MarkerCheck()},
        runner=FakeRunner(),
        storage=LocalStorage(config.output_dir),
        reporters=[],
        clock=lambda: next(clock),
        run_id_factory=lambda: "run-1",
    ).report.model_dump(mode="json")
    validator = Draft202012Validator(report_schema())
    assert list(validator.iter_errors(report)) == []

    no_evidence = copy.deepcopy(report)
    no_evidence["findings"][0]["evidence"] = []
    assert list(validator.iter_errors(no_evidence))

    bad_path = copy.deepcopy(report)
    bad_path["findings"][0]["locations"][0]["path"] = "../outside.txt"
    assert list(validator.iter_errors(bad_path))
