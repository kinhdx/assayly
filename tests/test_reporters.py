from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft4Validator

import fake_checks
from assayly.checks import Check
from assayly.config import RunConfig
from assayly.models import Evidence, Finding, FindingStatus, Location, Report, Severity, ToolInfo
from assayly.orchestrator import run_audit
from assayly.reporters import SarifReporter
from assayly.storage import LocalStorage
from conftest import FakeRunner

SARIF_SCHEMA = json.loads(
    (Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)


def _report(config: RunConfig, clock: Iterator[datetime], *checks: Check) -> Report:
    return run_audit(
        config,
        checks={c.id: c for c in checks},
        runner=FakeRunner(),
        storage=LocalStorage(config.output_dir),
        reporters=[],
        clock=lambda: next(clock),
        run_id_factory=lambda: "run-1",
    ).report


def _sarif(report: Report) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(SarifReporter().render(report))
    return data


@pytest.mark.parametrize("with_findings", [True, False])
def test_sarif_validates_against_official_schema(
    config: RunConfig, clock: Iterator[datetime], with_findings: bool
) -> None:
    checks = (fake_checks.MarkerCheck(), fake_checks.HunchCheck()) if with_findings else ()
    sarif = _sarif(_report(config, clock, *checks))

    validator = Draft4Validator(SARIF_SCHEMA, format_checker=Draft4Validator.FORMAT_CHECKER)
    errors = sorted(validator.iter_errors(sarif), key=str)
    assert errors == []


def test_confirmed_finding_is_a_failing_result_with_location(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    sarif = _sarif(_report(config, clock, fake_checks.MarkerCheck()))

    [run] = sarif["runs"]
    [result] = run["results"]
    assert run["tool"]["driver"]["name"] == "assayly"
    assert run["tool"]["driver"]["version"] == "test"
    assert (result["kind"], result["level"]) == ("fail", "error")
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {"uri": "src/app.txt", "uriBaseId": "TARGETROOT"}
    assert location["region"] == {"startLine": 2, "endLine": 2}
    rule = run["tool"]["driver"]["rules"][result["ruleIndex"]]
    assert rule["id"] == "marker"
    assert rule["properties"]["tags"] == ["external/cwe/cwe-1"]
    assert rule["properties"]["security-severity"] == "8.0"
    assert "snippet" not in result["properties"]["evidence"][0]


def test_needs_review_finding_is_never_rendered_as_an_error(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    sarif = _sarif(_report(config, clock, fake_checks.HunchCheck()))

    [result] = sarif["runs"][0]["results"]
    assert (result["kind"], result["level"]) == ("review", "none")
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][result["ruleIndex"]]
    assert result["ruleId"] == rule["id"] == "hunch/needs-review"
    assert "security-severity" not in rule["properties"]
    assert result["properties"]["severity"] == "critical"
    assert result["properties"]["status"] == "needs_review"


def test_location_uris_are_percent_encoded(config: RunConfig, clock: Iterator[datetime]) -> None:
    (config.target / "src" / "a b#c%.txt").write_text("TODO-INSECURE\n", encoding="utf-8")

    sarif = _sarif(_report(config, clock, fake_checks.MarkerCheck()))

    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in sarif["runs"][0]["results"]
    ]
    assert "src/a%20b%23c%25.txt" in uris


@pytest.mark.parametrize("item_id", ["CWE-79", "cwe-79", "79"])
def test_cwe_tags_use_the_code_scanning_convention(item_id: str) -> None:
    from assayly.reporters import _tag

    assert _tag("CWE", item_id) == "external/cwe/cwe-79"


def _confirmed(rule_id: str, severity: Severity, path: str | None = "src/app.txt") -> Finding:
    location = Location(path=path) if path else None
    return Finding(
        tenant_id="t1",
        run_id="run-1",
        id=f"{rule_id}-{severity.value}",
        check_id="test.x",
        rule_id=rule_id,
        title="t",
        message="m",
        severity=severity,
        status=FindingStatus.CONFIRMED,
        tool=ToolInfo(name="tool", version="1"),
        evidence=[Evidence(tenant_id="t1", run_id="run-1", description="e", location=location)],
    )


def test_rule_security_severity_is_the_highest_of_its_results(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    base = _report(config, clock)
    for order in ([Severity.LOW, Severity.CRITICAL], [Severity.CRITICAL, Severity.LOW]):
        report = base.model_copy(update={"findings": [_confirmed("r", s) for s in order]})
        [rule] = _sarif(report)["runs"][0]["tool"]["driver"]["rules"]
        assert rule["properties"]["security-severity"] == "9.5"


def test_results_fall_back_to_evidence_locations(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    report = _report(config, clock).model_copy(
        update={"findings": [_confirmed("r", Severity.HIGH)]}
    )

    [result] = _sarif(report)["runs"][0]["results"]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "src/app.txt"
