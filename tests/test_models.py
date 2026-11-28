from __future__ import annotations

import pytest
from pydantic import ValidationError

from assayly.models import Evidence, Finding, FindingStatus, Location, Severity, ToolInfo

TOOL = ToolInfo(name="semgrep", version="1.0.0")


def _finding(status: FindingStatus, evidence: list[Evidence]) -> Finding:
    return Finding(
        tenant_id="t",
        run_id="r",
        id="c/1",
        check_id="c",
        rule_id="rule",
        title="t",
        message="m",
        severity=Severity.HIGH,
        status=status,
        tool=TOOL,
        evidence=evidence,
    )


def test_confirmed_finding_requires_evidence() -> None:
    with pytest.raises(ValidationError, match="evidence"):
        _finding(FindingStatus.CONFIRMED, [])


def test_needs_review_finding_may_lack_evidence() -> None:
    assert _finding(FindingStatus.NEEDS_REVIEW, []).evidence == []


@pytest.mark.parametrize("path", ["src/app.py", "a", "dir/sub/file.ts"])
def test_relative_posix_locations_are_accepted(path: str) -> None:
    assert Location(path=path).path == path


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "C:/Users/x/app.py",
        "src\\app.py",
        "../outside.py",
        "a/../../b",
        "",
        ".",
        "./a",
        "a//b",
        "a/",
        "file:///etc/passwd",
        "https://example.invalid/x",
    ],
)
def test_absolute_windows_or_escaping_paths_are_rejected(path: str) -> None:
    with pytest.raises(ValidationError):
        Location(path=path)


def test_models_round_trip_through_json() -> None:
    evidence = Evidence(tenant_id="t", run_id="r", description="d", location=Location(path="x.py"))
    finding = _finding(FindingStatus.CONFIRMED, [evidence])

    assert Finding.model_validate_json(finding.model_dump_json()) == finding


def test_unknown_fields_are_rejected() -> None:
    with pytest.raises(ValidationError):
        ToolInfo.model_validate({"name": "x", "version": "1", "extra": True})
