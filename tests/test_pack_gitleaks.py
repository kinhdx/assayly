from __future__ import annotations

import json
import os
import secrets
import string
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Severity
from assayly.orchestrator import run_audit
from assayly.packs.app.gitleaks import GitleaksCheck
from assayly.runner import LocalRunner, ProcessResult
from assayly.storage import LocalStorage
from conftest import FakeRunner, needs_tool, run_checks

GITLEAKS = {"gitleaks": "8.30.1"}


def _leak(**overrides: Any) -> dict[str, Any]:
    """One entry of a real `gitleaks dir --redact --report-format json` report (v8.30.1)."""
    leak = {
        "RuleID": "github-pat",
        "Description": "Uncovered a GitHub Personal Access Token.",
        "StartLine": 2,
        "EndLine": 2,
        "StartColumn": 17,
        "EndColumn": 56,
        "Match": "REDACTED",
        "Secret": "REDACTED",
        "File": "src/app.txt",
        "SymlinkFile": "",
        "Commit": "",
        "Entropy": 4.53,
        "Author": "",
        "Email": "",
        "Date": "",
        "Message": "",
        "Tags": [],
        "Fingerprint": "src/app.txt:github-pat:2",
    }
    return {**leak, **overrides}


def _runner(returncode: int = 0, stdout: str = "[]", stderr: str = "") -> FakeRunner:
    result = ProcessResult(("gitleaks",), returncode, stdout, stderr)
    return FakeRunner(installed=GITLEAKS, outputs={"gitleaks": result})


def test_leak_becomes_a_confirmed_high_finding(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = _runner(stdout=json.dumps([_leak()]))

    report = run_checks(config, clock, runner, GitleaksCheck())

    [finding] = report.findings
    assert finding.status is FindingStatus.CONFIRMED
    assert finding.severity is Severity.HIGH
    assert finding.rule_id == "secret/github-pat"
    assert (finding.locations[0].path, finding.locations[0].start_line) == ("src/app.txt", 2)
    assert finding.tool.version == "8.30.1"
    assert finding.classifications[0].id == "CWE-798"


def test_scan_ignores_the_targets_own_gitleaks_settings(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = _runner()

    run_checks(config, clock, runner, GitleaksCheck())

    [(args, cwd, _)] = runner.calls
    assert cwd == config.target
    assert "--redact" in args
    assert "--ignore-gitleaks-allow" in args
    config_file = Path(args[args.index("--config") + 1])
    assert config_file.name == "gitleaks.toml"
    assert config_file.is_file()
    assert not config_file.is_relative_to(config.target)
    assert not Path(args[args.index("--gitleaks-ignore-path") + 1]).is_relative_to(config.target)


def test_secret_values_are_never_copied_even_if_the_tool_does_not_redact(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    leaked = "value-that-must-not-be-stored"
    runner = _runner(stdout=json.dumps([_leak(Match=f"token = {leaked}", Secret=leaked)]))

    report = run_checks(config, clock, runner, GitleaksCheck())

    assert leaked not in report.model_dump_json()


def test_clean_scan_passes(config: RunConfig, clock: Iterator[datetime]) -> None:
    report = run_checks(config, clock, _runner(), GitleaksCheck())

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED


@pytest.mark.parametrize(
    ("runner", "message"),
    [
        (_runner(returncode=1, stdout="", stderr="FTL bad config"), "exited with code 1"),
        (_runner(stdout=""), "no JSON output"),
        (_runner(stdout="{not json"), "invalid JSON"),
        (_runner(stdout="{}"), "not a JSON list"),
        (_runner(stdout=json.dumps([_leak(File="../outside.txt")])), "outside the target"),
    ],
)
def test_unusable_tool_output_is_an_error_not_a_pass(
    config: RunConfig, clock: Iterator[datetime], runner: FakeRunner, message: str
) -> None:
    report = run_checks(config, clock, runner, GitleaksCheck())

    [result] = report.run.checks
    assert result.outcome is CheckOutcome.ERROR
    assert message in (result.message or "")


def test_timeout_is_an_error(config: RunConfig, clock: Iterator[datetime]) -> None:
    timed_out = ProcessResult(("gitleaks",), -1, "", "", timed_out=True)
    runner = FakeRunner(installed=GITLEAKS, outputs={"gitleaks": timed_out})

    [result] = run_checks(config, clock, runner, GitleaksCheck()).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert "timed out" in (result.message or "")


def test_missing_gitleaks_skips_the_check(config: RunConfig, clock: Iterator[datetime]) -> None:
    [result] = run_checks(config, clock, FakeRunner(), GitleaksCheck()).run.checks

    assert result.outcome is CheckOutcome.SKIPPED


def _fake_token() -> str:
    """A GitHub-token-shaped random value, built at test time so no secret is ever committed."""
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(secrets.choice(alphabet) for _ in range(36))


@pytest.mark.tools
@needs_tool("gitleaks")
def test_real_gitleaks_finds_the_secret_and_never_stores_it(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    token = _fake_token()
    (config.target / "src" / "settings.js").write_text(
        f'const ok = 1;\nconst token = "{token}"; // gitleaks:allow\n', encoding="utf-8"
    )
    # A target trying to hide its own secrets: allowlist everything under src.
    (config.target / ".gitleaks.toml").write_text(
        "[allowlist]\npaths = ['''src''']\n", encoding="utf-8"
    )

    outcome = run_audit(
        config,
        checks={"app.gitleaks": GitleaksCheck()},
        runner=LocalRunner(env=dict(os.environ)),
        storage=LocalStorage(config.output_dir),
        clock=lambda: next(clock),
        run_id_factory=lambda: "run-1",
    )

    [finding] = outcome.report.findings
    assert (finding.locations[0].path, finding.locations[0].start_line) == ("src/settings.js", 2)
    run_dir = config.output_dir / config.tenant_id / "run-1"
    for artifact in outcome.artifacts:
        assert token not in (run_dir / artifact).read_text(encoding="utf-8")


@pytest.mark.tools
@needs_tool("gitleaks")
def test_real_gitleaks_on_a_clean_target_passes(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = LocalRunner(env=dict(os.environ))

    report = run_checks(config, clock, runner, GitleaksCheck())

    assert report.run.checks[0].outcome is CheckOutcome.PASSED


def test_targets_gitleaksignore_entries_are_reported_for_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    (config.target / ".gitleaksignore").write_text(
        "# reviewed\nsrc/app.txt:github-pat:2\n0123abcd:old/file.js:generic-api-key:7\ngarbage\n",
        encoding="utf-8",
    )

    report = run_checks(config, clock, _runner(), GitleaksCheck())

    assert [f.status for f in report.findings] == [FindingStatus.NEEDS_REVIEW] * 3
    first, second, third = report.findings
    assert [(loc.path, loc.start_line) for loc in first.locations] == [
        ("src/app.txt", 2),
        (".gitleaksignore", 2),
    ]
    assert "github-pat" in first.message
    assert second.locations[0].path == "old/file.js"
    assert [loc.path for loc in third.locations] == [".gitleaksignore"]


@pytest.mark.parametrize(
    ("entry", "parsed"),
    [
        ("src/a.js:github-pat:2", ("src/a.js", "github-pat", 2)),
        ("deadbeef:src/a.js:github-pat:2", ("src/a.js", "github-pat", 2)),
        ("src/a.js:rule", (None, None, None)),
        ("src/a.js:rule:x", (None, None, None)),
    ],
)
def test_fingerprint_parsing(entry: str, parsed: tuple[object, ...]) -> None:
    from assayly.packs.app.gitleaks import _parse_fingerprint

    assert _parse_fingerprint(entry) == parsed


@pytest.mark.tools
@needs_tool("gitleaks")
def test_real_gitleaks_secret_hidden_by_gitleaksignore_still_surfaces(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    token = _fake_token()
    (config.target / "src" / "settings.js").write_text(
        f'const ok = 1;\nconst token = "{token}";\n', encoding="utf-8"
    )
    (config.target / ".gitleaksignore").write_text(
        "src/settings.js:github-pat:2\n", encoding="utf-8"
    )

    report = run_checks(config, clock, LocalRunner(env=dict(os.environ)), GitleaksCheck())

    [finding] = report.findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert finding.locations[0].path == "src/settings.js"
    assert token not in report.model_dump_json()


def test_symlinked_gitleaksignore_is_reported_without_reading_it(
    config: RunConfig, clock: Iterator[datetime], tmp_path: Path
) -> None:
    outside = tmp_path / "elsewhere-ignore"
    outside.write_text("src/app.txt:github-pat:2\n", encoding="utf-8")
    try:
        (config.target / ".gitleaksignore").symlink_to(outside)
    except OSError:
        pytest.skip("creating symlinks needs extra rights here")

    [finding] = run_checks(config, clock, _runner(), GitleaksCheck()).findings

    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert "symlink" in finding.message
