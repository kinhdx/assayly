from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Severity
from assayly.packs.app.osv import OsvScannerCheck, severity_from_cvss
from assayly.runner import LocalRunner, ProcessResult
from conftest import FakeRunner, needs_tool, run_checks

OSV = {"osv-scanner": "osv-scanner version: 2.7.1"}


@pytest.fixture
def online(config: RunConfig) -> RunConfig:
    return config.model_copy(update={"allow_network": True})


def _report(target: Path, max_severity: str | None = "8.6") -> dict[str, Any]:
    """Shape of a real `osv-scanner scan source --format json` report (v2.7.1), trimmed.

    The tool prints absolute source paths with forward slashes, also on Windows.
    """
    lockfile = target / "api" / "requirements.txt"
    lockfile.parent.mkdir(exist_ok=True)
    lockfile.write_text("flask==3.0.0\njinja2==2.10\n", encoding="utf-8")
    group: dict[str, Any] = {
        "ids": ["PYSEC-0000-1", "GHSA-xxxx-yyyy-zzzz"],
        "aliases": ["CVE-0000-0001", "GHSA-xxxx-yyyy-zzzz", "PYSEC-0000-1"],
    }
    if max_severity is not None:
        group["max_severity"] = max_severity
    return {
        "results": [
            {
                "source": {"path": lockfile.as_posix(), "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "jinja2", "version": "2.10.0", "ecosystem": "PyPI"},
                        "groups": [group],
                        "vulnerabilities": [
                            {
                                "id": "PYSEC-0000-1",
                                "details": "Synthetic advisory.",
                                "affected": [
                                    {
                                        "package": {"ecosystem": "PyPI", "name": "jinja2"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "2.10.1"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _runner(returncode: int, payload: object | str) -> FakeRunner:
    stdout = payload if isinstance(payload, str) else json.dumps(payload)
    result = ProcessResult(("osv-scanner",), returncode, stdout, "")
    return FakeRunner(installed=OSV, outputs={"osv-scanner": result})


def test_vulnerable_package_is_a_confirmed_finding(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = _runner(1, _report(online.target))

    [finding] = run_checks(online, clock, runner, OsvScannerCheck()).findings

    assert finding.status is FindingStatus.CONFIRMED
    assert finding.severity is Severity.HIGH
    assert finding.title == "Vulnerable dependency jinja2 2.10.0"
    assert "PYSEC-0000-1" in finding.message
    assert "CVE-0000-0001" in finding.message
    assert (finding.locations[0].path, finding.locations[0].start_line) == (
        "api/requirements.txt",
        2,
    )
    assert (finding.remediation or "").startswith(
        "Upgrade jinja2 to 2.10.1, the lowest release listed as fixing PYSEC-0000-1."
    )
    assert finding.classifications[0].id == "CWE-1395"


def test_unscored_advisory_is_rated_medium_and_says_so(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = _runner(1, _report(online.target, max_severity=""))

    [finding] = run_checks(online, clock, runner, OsvScannerCheck()).findings

    assert finding.severity is Severity.MEDIUM
    assert "no CVSS score" in finding.message


def test_clean_scan_passes(online: RunConfig, clock: Iterator[datetime]) -> None:
    report = run_checks(online, clock, _runner(0, {"results": []}), OsvScannerCheck())

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED


def test_scan_uses_our_config_not_the_targets(online: RunConfig, clock: Iterator[datetime]) -> None:
    runner = _runner(0, {"results": []})

    run_checks(online, clock, runner, OsvScannerCheck())

    [(args, _, _)] = runner.calls
    config_file = Path(args[args.index("--config") + 1])
    assert config_file.name == "osv-scanner.toml"
    assert not config_file.is_relative_to(online.target)
    assert "--allow-no-lockfiles" in args


def test_without_network_opt_in_the_check_is_skipped(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = _runner(1, {"results": []})

    [result] = run_checks(config, clock, runner, OsvScannerCheck()).run.checks

    assert result.outcome is CheckOutcome.SKIPPED
    assert runner.calls == []


@pytest.mark.parametrize(
    ("returncode", "payload", "message"),
    [
        (127, "", "exited with code 127"),
        (128, "", "exited with code 128"),
        (0, "", "no JSON output"),
        (0, {"no": "results"}, "no results list"),
        (1, {"results": []}, "none could be parsed"),
    ],
)
def test_unusable_tool_output_is_an_error_not_a_pass(
    online: RunConfig,
    clock: Iterator[datetime],
    returncode: int,
    payload: object,
    message: str,
) -> None:
    [result] = run_checks(online, clock, _runner(returncode, payload), OsvScannerCheck()).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert message in (result.message or "")


def test_source_outside_the_target_is_an_error(
    online: RunConfig, clock: Iterator[datetime], tmp_path: Path
) -> None:
    report = _report(online.target)
    report["results"][0]["source"]["path"] = (tmp_path / "elsewhere.txt").as_posix()

    [result] = run_checks(online, clock, _runner(1, report), OsvScannerCheck()).run.checks

    assert result.outcome is CheckOutcome.ERROR


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        ("9.8", Severity.CRITICAL),
        ("7.0", Severity.HIGH),
        ("6.9", Severity.MEDIUM),
        ("3.1", Severity.LOW),
        ("0", Severity.INFO),
        ("", None),
        (None, None),
        ("n/a", None),
    ],
)
def test_cvss_bands(score: str | None, severity: Severity | None) -> None:
    assert severity_from_cvss(score) is severity


@pytest.mark.tools
@needs_tool("osv-scanner")
def test_real_osv_scanner_reports_a_known_vulnerable_pin(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    (online.target / "requirements.txt").write_text("jinja2==2.10\n", encoding="utf-8")

    report = run_checks(online, clock, LocalRunner(env=dict(os.environ)), OsvScannerCheck())

    assert report.run.checks[0].outcome is CheckOutcome.FAILED, report.run.checks[0].message
    assert {f.locations[0].path for f in report.findings} == {"requirements.txt"}
    assert all(f.status is FindingStatus.CONFIRMED for f in report.findings)
    # The proof reader sees the versions osv-scanner reports, so each finding gets a failing proof.
    assert len(report.proof_tests) == len(report.findings)
    assert {t.fails_before_fix for t in report.proof_tests} == {True}


@pytest.mark.tools
@needs_tool("osv-scanner")
def test_real_osv_scanner_without_lockfiles_passes(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    report = run_checks(online, clock, LocalRunner(env=dict(os.environ)), OsvScannerCheck())

    assert report.run.checks[0].outcome is CheckOutcome.PASSED, report.run.checks[0].message


def test_scan_does_not_honour_the_targets_gitignore(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = _runner(0, {"results": []})

    run_checks(online, clock, runner, OsvScannerCheck())

    [(args, _, _)] = runner.calls
    assert "--no-ignore" in args


@pytest.mark.tools
@needs_tool("osv-scanner")
def test_real_osv_scanner_finds_lockfiles_listed_in_gitignore(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    (online.target / "requirements.txt").write_text("jinja2==2.10\n", encoding="utf-8")
    (online.target / ".gitignore").write_text("requirements.txt\n", encoding="utf-8")

    report = run_checks(online, clock, LocalRunner(env=dict(os.environ)), OsvScannerCheck())

    assert report.run.checks[0].outcome is CheckOutcome.FAILED, report.run.checks[0].message


@pytest.mark.parametrize("score", ["nan", "inf", "-1", "11"])
def test_out_of_range_cvss_scores_fall_back(score: str) -> None:
    assert severity_from_cvss(score) is None


def test_every_finding_of_a_package_names_the_release_that_fixes_them_all(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    report = _report(online.target)
    [package] = report["results"][0]["packages"]
    package["groups"].append({"ids": ["PYSEC-0000-2"], "max_severity": "5.0"})
    second = json.loads(json.dumps(package["vulnerabilities"][0]).replace("0000-1", "0000-2"))
    second["affected"][0]["ranges"][0]["events"][1]["fixed"] = "3.1.6"
    package["vulnerabilities"].append(second)
    # The same version in a second lockfile, where only the first advisory is reported.
    other = json.loads(json.dumps(report["results"][0]))
    (online.target / "requirements.txt").write_text("jinja2==2.10\n", encoding="utf-8")
    other["source"]["path"] = (online.target / "requirements.txt").as_posix()
    other["packages"][0]["groups"].pop()
    report["results"].append(other)

    findings = run_checks(online, clock, _runner(1, report), OsvScannerCheck()).findings

    assert len(findings) == 3
    [advice] = {f.remediation for f in findings}
    assert advice is not None
    assert advice.startswith(
        "Upgrade jinja2 to 3.1.6, the lowest release listed as fixing all 2 advisories found "
        "for 2.10.0. It is a new major version"
    )
