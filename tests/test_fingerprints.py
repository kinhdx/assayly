from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from assayly.cli import app
from assayly.fingerprints import FINGERPRINT_KEY, fingerprints
from assayly.models import (
    Evidence,
    Finding,
    FindingStatus,
    Location,
    Report,
    Severity,
    ToolInfo,
)
from assayly.reporters import to_sarif
from test_cli import _use_checks

runner = CliRunner()
TOOL = ToolInfo(name="assayly", version="0")


def _finding(
    n: int,
    *,
    line: int = 1,
    path: str = "a.py",
    snippet: str | None = "x = 1",
    status: FindingStatus = FindingStatus.CONFIRMED,
    run: str = "r",
    severity: Severity = Severity.HIGH,
    message: str = "Found it",
) -> Finding:
    location = Location(path=path, start_line=line, end_line=line)
    return Finding(
        tenant_id="t",
        run_id=run,
        id=f"c/{n}",
        check_id="c",
        rule_id="rule",
        title="Title",
        message=message,
        severity=severity,
        status=status,
        tool=TOOL,
        locations=[location],
        evidence=[
            Evidence(
                tenant_id="t",
                run_id=run,
                description=f"matched at {path}:{line}",
                location=location,
                snippet=snippet,
            )
        ],
    )


def _one(finding: Finding) -> str:
    return fingerprints([finding])[finding.id]


def test_a_finding_keeps_its_fingerprint_when_its_lines_move_or_the_run_changes() -> None:
    assert _one(_finding(1, line=3)) == _one(_finding(7, line=40, run="other"))
    assert _one(_finding(1, snippet="x  =\n 1")) == _one(_finding(1))  # whitespace only


@pytest.mark.parametrize(
    "changed",
    [
        {"snippet": "x = 2"},
        {"path": "b.py"},
        {"status": FindingStatus.NEEDS_REVIEW},
        {"severity": Severity.CRITICAL},
        {"message": "Table public.other has no row level security"},
    ],
)
def test_what_was_found_and_where_changes_the_fingerprint(changed: dict[str, object]) -> None:
    assert _one(_finding(1, **changed)) != _one(_finding(1))  # type: ignore[arg-type]


def test_findings_without_a_snippet_also_keep_their_line() -> None:
    # A secret's value is never kept: the same text in another place is another finding.
    assert _one(_finding(1, snippet=None)) == _one(_finding(2, snippet=None, run="other"))
    assert _one(_finding(1, snippet=None)) != _one(_finding(1, snippet=None, line=2))


def test_a_new_finding_never_takes_the_fingerprint_of_a_known_one_below_the_threshold() -> None:
    from assayly.cli import gate_failures

    known = _finding(1, severity=Severity.MEDIUM, snippet=None)
    new = _finding(2, severity=Severity.CRITICAL, snippet=None)
    report = _report([new, known])

    reasons = gate_failures(report, Severity.HIGH, known=frozenset(fingerprints([known]).values()))

    assert reasons[0].startswith("1 confirmed finding(s) at severity high or above")


@pytest.mark.parametrize(("known", "listed"), [(frozenset(), True), (None, False)])
def test_new_findings_are_listed_with_any_baseline_even_an_empty_one(
    known: frozenset[str] | None, listed: bool
) -> None:
    from assayly.cli import gate_failures

    reasons = gate_failures(_report([_finding(1)]), Severity.LOW, known=known)

    assert reasons[0].startswith("1 confirmed finding(s)")
    assert any(reason.startswith("new: ") for reason in reasons) is listed


def test_a_long_list_of_new_findings_says_how_many_are_left_out() -> None:
    from assayly.cli import gate_failures

    findings = [_finding(i, line=i) for i in range(1, 13)]

    reasons = gate_failures(_report(findings), Severity.LOW, known=frozenset())

    assert len([r for r in reasons if r.startswith("new: a.py:")]) == 10
    assert reasons[-1] == "new: and 2 more"


def test_identical_findings_in_one_file_are_numbered_by_line() -> None:
    first, second = _finding(1, line=5), _finding(2, line=9)
    prints = fingerprints([second, first])
    assert len(set(prints.values())) == 2
    # The first of the two keeps its fingerprint when the second goes away.
    assert prints[first.id] == fingerprints([first])[first.id]


def _report(findings: list[Finding]) -> Report:
    return Report.model_validate(
        {
            "tenant_id": "t",
            "run_id": "r",
            "run": {
                "tenant_id": "t",
                "run_id": "r",
                "project": {"tenant_id": "t", "name": "p"},
                "target": {"tenant_id": "t", "name": "x", "kind": "app"},
                "assayly_version": "0",
                "started_at": "2026-01-01T00:00:00Z",
                "finished_at": "2026-01-01T00:00:01Z",
                "allow_network": False,
            },
            "findings": [finding.model_dump() for finding in findings],
        }
    )


def test_sarif_results_carry_the_fingerprint() -> None:
    finding = _finding(1)
    report = _report([finding])

    [result] = to_sarif(report)["runs"][0]["results"]

    assert result["partialFingerprints"] == {FINGERPRINT_KEY: _one(finding)}


def _run(target: Path, out: Path, *extra: str) -> tuple[int, str]:
    result = runner.invoke(app, ["run", str(target), "--out", str(out), *extra])
    return result.exit_code, result.output


def test_a_baseline_gates_only_new_findings(
    target: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    code, output = _run(target, tmp_path / "first")
    assert code == 0, output
    [baseline] = (tmp_path / "first").rglob("findings.json")

    # The known marker moves down a line: still known, so the gate passes.
    app_txt = target / "src" / "app.txt"
    app_txt.write_text("moved\n" + app_txt.read_text(encoding="utf-8"), encoding="utf-8")
    code, output = _run(
        target, tmp_path / "second", "--fail-on", "low", "--baseline", str(baseline)
    )
    assert code == 0, output

    # The same marker added above the known one: one new finding, the known one counted apart.
    app_txt.write_text("TODO-INSECURE here\n" + app_txt.read_text(encoding="utf-8"), "utf-8")
    code, output = _run(target, tmp_path / "third", "--fail-on", "low", "--baseline", str(baseline))
    assert code == 1
    assert "1 confirmed finding(s) at severity low or above, not counting 1 in the baseline" in (
        output
    )
    assert "new: src/app.txt:" in output


@pytest.mark.parametrize(
    ("content", "args", "message"),
    [
        ("{}", ["--fail-on", "low"], "cannot read baseline"),
        (None, [], "--baseline only applies with --fail-on"),
    ],
)
def test_a_baseline_is_checked_before_any_check_runs(
    target: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: str | None,
    args: list[str],
    message: str,
) -> None:
    _use_checks(monkeypatch, "MarkerCheck")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(content or "{}", encoding="utf-8")

    code, output = _run(target, tmp_path / "out", *args, "--baseline", str(baseline))

    assert code == 2
    assert message in output
    assert not (tmp_path / "out").exists()


def test_numbers_after_a_colon_in_the_code_itself_are_kept() -> None:
    # Only "path:N" and "line N" in the texts go with the line; code like "redis:7" stays.
    assert _one(_finding(1, snippet="image: redis:7")) != _one(
        _finding(1, snippet="image: redis:8")
    )
    assert _one(_finding(1, message="Found at a.py:3 and line 3")) == _one(
        _finding(1, message="Found at a.py:9 and line 9", line=9)
    )
