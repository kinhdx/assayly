from __future__ import annotations

import json
import os
import secrets
import string
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from assayly.config import RunConfig
from assayly.models import CheckOutcome, Finding, FindingStatus, Severity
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


def test_generic_rule_hit_is_for_review_with_its_lines_and_name(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    leak = _leak(
        RuleID="generic-api-key",
        Description="Detected a Generic API Key, potentially exposing access to various services.",
        StartLine=3,
        EndLine=4,
        StartColumn=5,
        EndColumn=20,
        Match="api_key = REDACTED",
    )
    runner = _runner(stdout=json.dumps([leak]))

    [finding] = run_checks(config, clock, runner, GitleaksCheck()).findings

    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert finding.evidence == []
    assert finding.rule_id == "secret/generic-api-key"
    assert finding.title == "Possible hard-coded secret"
    assert (finding.locations[0].start_line, finding.locations[0].end_line) == (3, 4)
    assert " api_key at src/app.txt:3 " in finding.message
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
    assert " token at " in finding.evidence[0].description
    run_dir = config.output_dir / config.tenant_id / "run-1"
    for artifact in outcome.artifacts:
        assert token not in (run_dir / artifact).read_text(encoding="utf-8")


@pytest.mark.tools
@needs_tool("gitleaks")
def test_real_gitleaks_match_on_a_dbt_option_name_is_not_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # A model config: "key" inside one value, a comma, and the next setting's name read as a
    # high-entropy "secret" on the following line. Nothing here is a credential.
    (config.target / "models").mkdir()
    (config.target / "models" / "orders.sql").write_text(
        "{{ config(\n"
        "    materialized='incremental',\n"
        "    incremental_strategy='merge_by_key',\n"
        "    partition_by_expr='date_trunc(order_date)',\n"
        "    on_schema_change='append_new_columns'\n"
        ") }}\n"
        "select * from {{ ref('stg_orders') }}\n",
        encoding="utf-8",
        newline="\n",  # the match needs LF: with CRLF the gap after the comma is too long
    )
    runner = LocalRunner(env=dict(os.environ))

    report = run_checks(config, clock, runner, GitleaksCheck())

    assert report.run.checks[0].outcome is CheckOutcome.PASSED
    assert report.findings == []


@pytest.mark.tools
@needs_tool("gitleaks")
def test_real_gitleaks_hit_on_an_option_name_stays_when_its_value_could_be_a_secret(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # gitleaks reads "unique_row_key=" as the secret and never looks at the value after it.
    (config.target / "model.sql").write_text(
        "{{ config(\n    strategy='merge_by_key',\n"
        f"    unique_row_key='{secrets.token_hex(16)}'\n) }}}}\n",
        encoding="utf-8",
        newline="\n",
    )

    report = run_checks(config, clock, LocalRunner(env=dict(os.environ)), GitleaksCheck())

    [finding] = report.findings
    assert finding.rule_id == "secret/generic-api-key"
    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_dbt_options_are_located_in_linear_time_and_on_the_right_line() -> None:
    from assayly.packs.app._dbt_config import harmless_option_ends

    assert harmless_option_ends(b"\n\n{{ config(\n\n a='x', b='y',\n c='z') }}\n", 100) == {
        (5, 3),
        (5, 10),
        (6, 3),
    }
    # One line with many options, and many short lines: both took minutes or gigabytes if each
    # option or line were handled on its own.
    options = b", ".join(b"a='x'" for _ in range(200_000))
    start = time.perf_counter()
    assert len(harmless_option_ends(b"{{ config(" + options + b") }}", 10_000_000)) == 200_000
    assert harmless_option_ends(b"\n" * 9_000_000 + b"{{ config(a='x') }}", 100) == {
        (9_000_001, 12)
    }
    assert time.perf_counter() - start < 20


def _config_hit(
    config: RunConfig, clock: Iterator[datetime], text: str, name: str, **leak: Any
) -> list[Finding]:
    """Findings for a generic hit that ends at the quote after ``name=`` in ``model.sql``."""
    path = str(leak.pop("File", "model.sql"))
    (config.target / path).write_bytes(text.encode())
    before = text[: text.index(f"{name}=") + len(name) + 2].encode()
    line = before.count(b"\n") + 1
    column = len(before) - (before.rfind(b"\n") + 1) + (1 if line > 1 else 0)
    hit = _leak(
        RuleID="generic-api-key",
        File=path,
        StartLine=1,
        EndLine=line,
        StartColumn=1,
        EndColumn=column,
        Match="key', REDACTED'",
    )
    runner = _runner(stdout=json.dumps([{**hit, **leak}]))
    return run_checks(config, clock, runner, GitleaksCheck()).findings


@pytest.mark.parametrize(
    "text",
    [
        "{{ config(a='by_key', partition_expr='date_trunc(day, order_date)') }}",
        "-- é\n{{ config(\n  a='by_key',\n  partition_expr='x'\n) }}",
        "{{- config(a='é by_key', partition_expr='x', tags=['a', 'b']) -}}",
        "{{ config(\r\n  a='by_key',\r\n  partition_expr='x'\r\n) }}",
        "{{ config(b=1) }}\n{{ config(a='it\\'s a, key', partition_expr='f(a, \"b\")') }}",
        "{{ config(a='by_key', partition_expr='customer_order_reference_id') }}",
    ],
)
def test_the_name_of_a_dbt_option_is_not_a_secret(
    config: RunConfig, clock: Iterator[datetime], text: str
) -> None:
    assert _config_hit(config, clock, text, "partition_expr") == []


@pytest.mark.parametrize(
    ("text", "name", "leak"),
    [
        # The option's name suggests a credential.
        ("{{ config(a='by_key', service_token='x') }}", "service_token", {}),
        ("{{ config(a='by_key', db_password='x') }}", "db_password", {}),
        ("{{ config(a='by_key', license_key='x') }}", "license_key", {}),
        ("{{ config(a='by_key', master_key='x') }}", "master_key", {}),
        ("{{ config(a='by_key', client_key='x') }}", "client_key", {}),
        ("{{ config(a='by_key', keyfile_json='x') }}", "keyfile_json", {}),
        # The name itself looks like a token.
        ("{{ config(a='by_key', Zx9Qm4Lp7Rt2Vb8Nc3Ws='') }}", "Zx9Qm4Lp7Rt2Vb8Nc3Ws", {}),
        ("{{ config(a='by_key', qwertyuiopasdfghjklzxc='') }}", "qwertyuiopasdfghjklzxc", {}),
        # The value could be one.
        ("{{ config(a='by_key', row_key='ab12cd34ef56') }}", "row_key", {}),
        ("{{ config(a='by_key', row_key='abcdefghijklmnopqrstuvwx') }}", "row_key", {}),
        ("{{ config(a='by_key', row_key=['x', 'ab12cd34ef56']) }}", "row_key", {}),
        ("{{ config(a='by_key', row_key='pa!ss@w0rd') }}", "row_key", {}),
        # Not an option name: inside a string, another call, no call, or one that never closes.
        ("{{ config(a=\"by_key, row_key='x'\") }}", "row_key", {}),
        ("{{ config(a=f(b='by_key', row_key='x')) }}", "row_key", {}),
        ("{{ other(a='by_key', row_key='x') }}", "row_key", {}),
        ("select 1 where a='by_key', row_key='x'", "row_key", {}),
        ("{{ config(a='by_key', row_key='x'", "row_key", {}),
        # A line longer than a gitleaks chunk: its columns are not reliable.
        ("{{ config(a='by_key', row_key='x') }}" + " " * 100_001, "row_key", {}),
        # Another file type, a provider's rule, or a hit that ends elsewhere.
        ("{{ config(a='by_key', row_key='x') }}", "row_key", {"File": "model.txt"}),
        ("{{ config(a='by_key', row_key='x') }}", "row_key", {"RuleID": "github-pat"}),
        ("{{ config(a='by_key', row_key='x') }}", "row_key", {"EndColumn": 36}),
        ("{{ config(a='by_key', row_key='x') }}", "row_key", {"EndColumn": None}),
    ],
)
def test_other_generic_hits_in_and_around_dbt_configs_are_still_reported(
    config: RunConfig, clock: Iterator[datetime], text: str, name: str, leak: dict[str, Any]
) -> None:
    assert len(_config_hit(config, clock, text, name, **leak)) == 1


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


@pytest.mark.parametrize(
    ("before", "name"),
    [
        ("token = ", "token"),
        ('  "apiKey": "', "apiKey"),
        ("password => '", "password"),
        ("export DB_PASSWORD=", "DB_PASSWORD"),
        ('{"apiKey":"', "apiKey"),
        ("db_password: ", "db_password"),
        ("x" * 300 + " token = ", "token"),  # only the end of a long line is read
        ("", None),  # the token alone
        ("Bearer ", None),  # not an assignment
        ("BASIC_AUTH=client_name:", None),  # an id:secret pair: the id is not a name
        ('auth = "client_name:', None),  # the same, quoted
        ("curl -u admin:", None),  # the same, on a command line
        ("https://admin:", None),  # the user of a URL with credentials
        ("Ab12Cd34Ef56Gh78Ij90: ", None),  # a token used as a key
        ("tok_Ab12Cd34Ef56Gh78Ij90: ", None),  # the same, with a prefix
        ("a=" + " " * 50_000 + "b ", None),  # long runs of blanks stay linear
    ],
)
def test_only_the_name_before_a_value_is_read(before: str, name: str | None) -> None:
    from assayly.packs.app._tools import assigned_name

    found = assigned_name(before)
    assert (found[0] if found else None) == name
    if found:
        assert before[found[1] :].startswith(found[0])


def _scan_app(
    config: RunConfig, clock: Iterator[datetime], content: bytes, *leaks: dict[str, Any]
) -> list[Finding]:
    app = config.target / "src" / "app.txt"
    app.parent.mkdir(exist_ok=True)
    app.write_bytes(content)
    runner = _runner(stdout=json.dumps(list(leaks)))
    return run_checks(config, clock, runner, GitleaksCheck()).findings


def _at(
    line: bytes, start: int, end: int, number: int = 2, shift: int | None = None
) -> dict[str, int]:
    """gitleaks' position of line[start:end]: 1-based byte columns, inclusive.

    gitleaks 8.30 reports columns one more than the real ones on every line but the first.
    """
    shift = (1 if number > 1 else 0) if shift is None else shift
    return {
        "StartLine": number,
        "EndLine": number,
        "StartColumn": start + 1 + shift,
        "EndColumn": end + shift,
    }


@pytest.mark.parametrize("shift", [None, 0])  # as gitleaks reports them, and exact
def test_the_name_comes_from_the_match_or_the_text_before_the_token(
    config: RunConfig, clock: Iterator[datetime], shift: int | None
) -> None:
    # A non-ASCII prefix (columns count bytes) and a lone carriage return (not a line break for
    # gitleaks) before the line.
    line = 'const é = 1; const githubToken = "TOKENVALUE";'.encode()
    value = line.index(b"TOKENVALUE")
    content = b"x = 1\r y = 2\n" + line + b"\n"
    by_match = _leak(
        Match='githubToken = "REDACTED"',
        **_at(line, line.index(b"githubToken"), value + 11, shift=shift),
    )
    # Another rule matching the token alone.
    alone = _leak(**_at(line, value, value + 10, shift=shift))

    findings = _scan_app(config, clock, content, by_match, alone)

    assert [" githubToken at src/app.txt:2 " in f.evidence[0].description for f in findings] == [
        True,
        True,
    ]


def test_a_name_that_may_be_part_of_a_secret_is_never_kept(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # Two secrets on one line, the first in the position of a name.
    pair = b"client_secret_one: client_secret_two"
    first = _leak(**{**_at(pair, 0, 17, number=1), "EndLine": 0})  # an end of 0 reads as line 1
    second = _leak(**_at(pair, 19, 36, number=1))
    # A tool that did not redact, with the value inside the name before it.
    unredacted = b"abc123secret_x = abc123secret"
    value = unredacted.rindex(b"abc123secret")
    leaked = "abc123secret"
    own = _leak(Match=leaked, Secret=leaked, **_at(unredacted, value, value + 12))

    findings = _scan_app(config, clock, pair + b"\n" + unredacted + b"\n", first, second, own)

    assert [f.evidence[0].description.split(" matched ")[1] for f in findings] == [
        "at src/app.txt:1 (value redacted)",
        "at src/app.txt:1 (value redacted)",
        "at src/app.txt:2 (value redacted)",
    ]


@pytest.mark.parametrize(
    ("prefix", "name"),
    [
        ("é" * 600 + " token = ", "token"),  # over 1024 bytes before the value: cut, still read
        ("x" * 100_001 + " token = ", None),  # longer than a gitleaks chunk: columns unreliable
        ("KEY: ", "KEY"),  # the value starts with "=": the column one off never names it
    ],
)
def test_names_from_long_lines_and_off_columns(
    config: RunConfig, clock: Iterator[datetime], prefix: str, name: str | None
) -> None:
    value = "=TOKENVALUE" if prefix == "KEY: " else "TOKENVALUE"
    line = (prefix + value).encode()
    start = len(prefix.encode())
    leak = _leak(**_at(line, start, start + len(value)))

    [finding] = _scan_app(config, clock, b"x = 1\n" + line + b"\n", leak)

    shown = finding.evidence[0].description.split(" matched ")[1]
    assert shown.startswith(f"{name} at " if name else "at "), shown


@pytest.mark.parametrize(
    "other",
    [
        {"StartLine": 1, "EndLine": 3, "StartColumn": 1, "EndColumn": 4},  # over several lines
        {"StartLine": 2, "EndLine": 2, "StartColumn": None, "EndColumn": None},  # no extent
        {"StartLine": None, "EndLine": None},  # somewhere in the file
    ],
)
def test_a_secret_of_unknown_extent_on_the_line_drops_the_name(
    config: RunConfig, clock: Iterator[datetime], other: dict[str, Any]
) -> None:
    line = b'token = "TOKENVALUE"'
    value = line.index(b"TOKENVALUE")
    leak = _leak(**_at(line, value, value + 10))

    findings = _scan_app(config, clock, b"x = 1\n" + line + b"\n", leak, _leak(**other))

    assert findings[0].evidence[0].description.split(" matched ")[1].startswith("at ")


@pytest.mark.parametrize("match", ['x\ntoken = "REDACTED', '\ufffd token = "REDACTED'])
def test_a_match_without_reliable_columns_names_nothing(
    config: RunConfig, clock: Iterator[datetime], match: str
) -> None:
    line = b'token = "TOKENVALUE"'
    leak = _leak(Match=match, **_at(line, 0, len(line) - 1))

    [finding] = _scan_app(config, clock, b"x = 1\n" + line + b"\n", leak)

    assert finding.evidence[0].description.split(" matched ")[1].startswith("at ")


def test_a_match_with_undecodable_bytes_covers_all_of_it(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # gitleaks writes each undecodable byte as U+FFFD (three bytes in Python, one in the file),
    # so the secret's start cannot be counted from the match: the whole match covers names.
    line = b"\xff\xff\xff=sk k=TOKENVALUE"
    other = _leak(Match="���=REDACTED", **_at(line, 0, 8))
    value = line.index(b"TOKENVALUE")
    leak = _leak(**_at(line, value, value + 10))

    findings = _scan_app(config, clock, b"x = 1\n" + line + b"\n", other, leak)

    assert all(" k at " not in f.evidence[0].description for f in findings)


def test_a_redacted_literal_before_the_secret_never_names_it(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    line = b'mode = "REDACTED"; token = "TOKENVALUE"'
    value = line.index(b"TOKENVALUE")
    # The match holds the word before the redacted secret: neither may name it wrongly.
    leak = _leak(
        Match='REDACTED"; token = "REDACTED', **_at(line, line.index(b"REDACTED"), value + 10)
    )

    [finding] = _scan_app(config, clock, b"x = 1\n" + line + b"\n", leak)

    assert " mode at " not in finding.evidence[0].description


def test_two_secrets_in_one_file_are_told_apart_by_their_names(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    from assayly.fingerprints import fingerprints

    def scan(line: bytes) -> tuple[str, str]:
        value = line.index(b"TOKENVALUE")
        other = _leak(Match="api_key = REDACTED", StartLine=5, EndLine=5)
        leak = _leak(**_at(line, value, value + 10))
        findings = _scan_app(config, clock, b"x = 1\n" + line + b"\n", leak, other)
        return findings[0].evidence[0].description, fingerprints(findings)[findings[0].id]

    old, old_print = scan(b'const apiKey = "TOKENVALUE";')
    new, new_print = scan(b'const githubToken = "TOKENVALUE";')

    assert " apiKey at src/app.txt:2 " in old
    assert " githubToken at src/app.txt:2 " in new
    # A new secret on the line of a removed one reads as new when its name differs.
    assert new_print != old_print


def _hit_at(
    config: RunConfig, clock: Iterator[datetime], path: str, text: str, value: str, rule: str
) -> list[Finding]:
    """Findings for a hit of ``rule`` on ``value`` in the last line of ``text``."""
    (config.target / path).write_bytes(text.encode())
    lines = text.encode().split(b"\n")
    start = lines[-1].index(value.encode()) + (2 if len(lines) > 1 else 1)
    leak = _leak(
        RuleID=rule,
        File=path,
        StartLine=len(lines),
        EndLine=len(lines),
        StartColumn=start,
        EndColumn=start + len(value.encode()) - 1,
    )
    runner = _runner(stdout=json.dumps([leak]))
    return run_checks(config, clock, runner, GitleaksCheck()).findings


@pytest.mark.parametrize(
    ("path", "text", "reported"),
    [
        ("A.cbl", "000100     IF  ORDER-KEY = @WS-ORDER-KEY-01@", False),
        (
            "A.cbl",
            "000100 IDENTIFICATION DIVISION.\n000200     WHEN  A-KEY > @TB-A-KEY-02X@",
            False,
        ),
        ("A.cbl", "000100     IF  ( A-KEY = @WS-ORDER-KEY-01@ )", False),
        ("A.cbl", "000100     IF  (A-KEY = @WS-ORDER-KEY-01@).", False),
        ("A.cbl", '000100     CALL "X" USING (KEY "@k7Qz-91xT-44bW@").', True),
        ("A.CPY", '000100     STRING ", KEY=" @ITEM-KEY-7@', False),
        # Text is in quotes, a comment may hold anything, and other files are not COBOL.
        ("A.cbl", '000100     MOVE "@k7Qz-91xT-44bW@" TO API-KEY.', True),
        ("A.cbl", "000100     MOVE '@k7Qz-91xT-44bW@' TO API-KEY.", True),
        ("A.cbl", "000100* API-KEY = @k7Qz-91xT-44bW@", True),
        ("A.cbl", "000100     CONTINUE. *> API-KEY = @k7Qz-91xT-44bW@", True),
        ("A.cbl", "000100     API-KEY = @k7Qz+91xT/44bW@", True),  # no name has these characters
        ("A.txt", "000100     IF  ORDER-KEY = @WS-ORDER-KEY-01@", True),
    ],
)
def test_a_cobol_data_name_is_not_a_secret(
    config: RunConfig, clock: Iterator[datetime], path: str, text: str, reported: bool
) -> None:
    value = text.split("@")[1]

    found = _hit_at(config, clock, path, text.replace("@", ""), value, "generic-api-key")

    assert bool(found) is reported


@pytest.mark.parametrize(
    ("last", "reported"), [("WS-ORDER-KEY-01", False), ('"k7Qz-91xT-44bW"', True)]
)
def test_a_cobol_match_over_two_lines_is_judged_by_its_value(
    config: RunConfig, clock: Iterator[datetime], last: str, reported: bool
) -> None:
    text = f"000100     IF  ORDER-KEY =\n000200         {last}"
    (config.target / "A.cbl").write_text(text, encoding="utf-8", newline="\n")
    end = len(text.split("\n")[1]) + 1
    leak = _leak(
        RuleID="generic-api-key", File="A.cbl", StartLine=1, EndLine=2, EndColumn=end, Match="x"
    )

    findings = run_checks(
        config, clock, _runner(stdout=json.dumps([leak])), GitleaksCheck()
    ).findings

    assert bool(findings) is reported


def test_a_provider_token_in_cobol_is_reported_whatever_surrounds_it(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = "000100     IF  ORDER-KEY = WS-ORDER-KEY-01"

    assert _hit_at(config, clock, "A.cbl", text, "WS-ORDER-KEY-01", "github-pat")


@pytest.mark.parametrize(
    ("rule", "body", "status"),
    [
        ("aws-access-token", "ABCDEFGHIJKLMNOP", FindingStatus.NEEDS_REVIEW),
        ("aws-access-token", "Q7Z12345678XK2WM", FindingStatus.NEEDS_REVIEW),
        ("aws-access-token", "Q7ZABCDEFGXK2WMR", FindingStatus.CONFIRMED),  # seven in a row
        ("aws-access-token", "Q7ZT4PLN9VXK2WMR", FindingStatus.CONFIRMED),
        # A person may have chosen this one, and use it.
        ("curl-auth-user", "abcdefgh12345678", FindingStatus.CONFIRMED),
    ],
)
def test_a_token_that_counts_through_the_alphabet_is_for_review(
    config: RunConfig, clock: Iterator[datetime], rule: str, body: str, status: FindingStatus
) -> None:
    value = "AKIA" + body

    [finding] = _hit_at(config, clock, "a.py", f'x = 1\nkey = "{value}"', value, rule)

    assert finding.status is status
    assert finding.severity is Severity.HIGH
    assert value not in finding.model_dump_json()


@pytest.mark.tools
@needs_tool("gitleaks")
def test_real_gitleaks_on_cobol_reports_the_literal_and_not_the_names(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    literal = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(30))
    (config.target / "ORDERS.cbl").write_text(
        "000100     EVALUATE TRUE\n"
        "000200       WHEN  ORD-KEY-1 = TBX-ORD4-KEY-92\n"
        "000300       WHEN  ORD-KEY-1 > WS7-ITEM3-CD-81\n"
        f'000400     MOVE "{literal}" TO X. API-KEY = "{literal}"\n',
        encoding="utf-8",
        newline="\n",
    )

    report = run_checks(config, clock, LocalRunner(env=dict(os.environ)), GitleaksCheck())

    assert [f.locations[0].start_line for f in report.findings] == [4]
