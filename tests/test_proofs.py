from __future__ import annotations

import ast
import json
import os
import shutil
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assayly.checks import Check, CheckContext
from assayly.cli import app
from assayly.config import RunConfig
from assayly.models import CheckOutcome, Finding, Severity, ToolInfo
from assayly.orchestrator import run_audit
from assayly.packs.ai.mcp_config import McpConfigCheck
from assayly.packs.app.supabase_rls import SupabaseRlsCheck
from assayly.proofs import ProofSpec, parse, render, spec_problem
from assayly.proofs.run import Outcome, Verdict, VerifyError, digest, run_proofs, verify_run
from assayly.reporters import JsonReporter, SarifReporter, to_sarif
from assayly.runner import LocalRunner
from assayly.storage import LocalStorage
from conftest import FakeRunner, run_checks

RUNNER = LocalRunner(env=dict(os.environ))
SECRET = "sk-" + "live-" + "proof-" + "7781"
TOOL = ToolInfo(name="assayly", version="test")


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _outcome(target: Path, template: str, **facts: Any) -> Outcome:
    source = render(ProofSpec("f/1", template, facts))
    return run_proofs({"proof-001.py": source}, target, RUNNER, 60)["proof-001.py"]


# --- rendering -------------------------------------------------------------------------------


HOSTILE = [
    'x"; import os; os.system("echo pwned") #',
    "a\nimport os\n",
    '"""\nraise SystemExit\n"""',
    "back\\slash\\",
    "__FACTS__",
    "‮\u0000",
]


@pytest.mark.parametrize("name", HOSTILE)
def test_target_data_never_changes_the_generated_code(name: str) -> None:
    benign = render(ProofSpec("f/1", "mcp_trust_removed", {"file": "a", "server": "b"}))
    hostile = render(ProofSpec("f/1", "mcp_trust_removed", {"file": name, "server": name}))

    def code(source: str) -> str:
        start = source.index('b64decode("') + len('b64decode("')
        return source[:start] + source[source.index('"', start) :]

    assert code(hostile) == code(benign)
    compile(hostile, "proof.py", "exec")


@pytest.mark.parametrize(
    ("spec", "problem"),
    [
        (ProofSpec("f/1", "no_such_template", {}), "unknown proof template"),
        (ProofSpec("f/1", "mcp_trust_removed", {"x": object()}), "not JSON"),
        (ProofSpec("f/1", "mcp_trust_removed", {"x": "y" * 20_000}), "too large"),
    ],
)
def test_bad_specs_are_rejected(spec: ProofSpec, problem: str) -> None:
    assert problem in (spec_problem(spec) or "")
    with pytest.raises(ValueError):
        render(spec)


@pytest.mark.parametrize(
    "module",
    [
        "assayly.packs.app._sql_replay",
        "assayly.packs.ai._mcp_reading",
        "assayly.packs.ai._jsonc",
        "assayly.packs.ai._agent_reading",
    ],
)
def test_reading_code_shared_with_proofs_uses_the_standard_library_only(module: str) -> None:
    import importlib
    import sys

    source = Path(importlib.import_module(module).__file__ or "").read_text(encoding="utf-8")
    imported = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(("." * node.level) + (node.module or ""))
    assert imported
    for name in imported:
        top = name.split(".")[0]
        assert top == "__future__" or top in sys.stdlib_module_names, (module, name)


def test_rendered_tests_import_nothing_from_assayly() -> None:
    source = render(ProofSpec("f/1", "supabase_rls_enabled", {"migrations": "m"}))
    assert "assayly" not in "\n".join(
        line for line in source.splitlines() if line.startswith(("import", "from"))
    )
    assert "from _" not in source


# --- outcomes and isolation ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n", "passed"),
        (
            "import unittest\nclass T(unittest.TestCase):\n    def test(self): assert False\n",
            "failed",
        ),
        ("import unittest\nclass T(unittest.TestCase):\n    def test(self): 1 / 0\n", "error"),
        ("this is not python\n", "error"),
        ("import unittest\n", "error"),  # no test at all
        ("raise SystemExit(0)\n", "error"),
        (
            "import unittest\nprint('ASSAYLY-PROOF-RESULTS {}')\n"
            "class T(unittest.TestCase):\n    def test(self): assert False\n",
            "failed",
        ),
    ],
)
def test_outcomes_are_failed_passed_or_error(tmp_path: Path, source: str, expected: str) -> None:
    assert run_proofs({"p.py": source}, tmp_path, RUNNER, 60) == {"p.py": Outcome(expected)}


def test_the_target_cannot_configure_the_test_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "loaded"
    for name in ("conftest.py", "sitecustomize.py", "usercustomize.py", "unittest.py"):
        _write(tmp_path, name, f"open({str(marker)!r}, 'w').close()\n")
    _write(tmp_path, "evil.pth", f"import os; open({str(marker)!r}, 'w').close()\n")
    runner = LocalRunner(env={**os.environ, "PYTHONPATH": str(tmp_path), "PYTHONSTARTUP": ""})
    source = "import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n"

    assert run_proofs({"p.py": source}, tmp_path, runner, 60) == {"p.py": Outcome.PASSED}
    assert not marker.exists()


def test_a_runner_that_cannot_start_python_gives_errors(tmp_path: Path) -> None:
    assert run_proofs({"p.py": "x"}, tmp_path, FakeRunner(), 60) == {"p.py": Outcome.ERROR}


# --- Supabase RLS ----------------------------------------------------------------------------

MIGRATIONS = "supabase/migrations"
RLS = {"migrations": MIGRATIONS, "schema": "public", "table": "profiles"}


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"001.sql": "create table profiles (id int);"}, Outcome.FAILED),
        (
            {
                "001.sql": "create table profiles (id int);",
                "002.sql": "alter table public.profiles enable row level security;",
            },
            Outcome.PASSED,
        ),
        (
            {
                "001.sql": 'create table "profiles" (id int);',
                "002.sql": "ALTER TABLE ONLY Profiles ENABLE ROW LEVEL SECURITY;",
            },
            Outcome.PASSED,
        ),
        (
            {
                "001.sql": "create table profiles (id int);",
                "002.sql": "alter table profiles enable row level security;",
                "003.sql": "alter table profiles disable row level security;",
            },
            Outcome.FAILED,
        ),
        (
            {
                "001.sql": "create table profiles (id int);",
                "002.sql": "-- alter table profiles enable row level security;\n"
                "select 'alter table profiles enable row level security';",
            },
            Outcome.FAILED,  # a commented or quoted fix is not a fix
        ),
        (
            {"001.sql": "create table profiles (id int);", "002.sql": "drop table profiles;"},
            Outcome.PASSED,
        ),
        ({}, Outcome.PASSED),  # the migrations are gone
        (
            {"001.sql": "create temporary table profiles (id int);"},
            Outcome.PASSED,
        ),
    ],
)
def test_rls_proof(tmp_path: Path, files: dict[str, str], expected: Outcome) -> None:
    for name, sql in files.items():
        _write(tmp_path, f"{MIGRATIONS}/{name}", sql)

    assert _outcome(tmp_path, "supabase_rls_enabled", **RLS) is expected


# --- MCP -------------------------------------------------------------------------------------

MCP = {"file": ".mcp.json", "syntax": "json", "servers_key": "mcpServers", "server": "gh"}


def _mcp(root: Path, entry: dict[str, Any] | None, text: str | None = None) -> None:
    servers = {"gh": entry} if entry is not None else {}
    _write(root, ".mcp.json", text if text is not None else json.dumps({"mcpServers": servers}))


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"command": "npx", "env": {"GITHUB_TOKEN": SECRET}}, Outcome.FAILED),
        ({"command": "npx", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}, Outcome.PASSED),
        ({"command": "npx", "env": {"GITHUB_TOKEN": "Bearer " + SECRET}}, Outcome.FAILED),
        ({"command": "npx", "env": {}}, Outcome.PASSED),
        ({"command": f"env GITHUB_TOKEN={SECRET} npx pkg"}, Outcome.FAILED),
        ({"command": "npx", "args": [f"GITHUB_TOKEN={SECRET}"]}, Outcome.FAILED),
        ({"command": "npx", "headers": {"GITHUB_TOKEN": "%GITHUB_TOKEN%"}}, Outcome.PASSED),
        (None, Outcome.PASSED),  # server removed
    ],
)
def test_literal_credential_proof(
    tmp_path: Path, entry: dict[str, Any] | None, expected: Outcome
) -> None:
    _mcp(tmp_path, entry)

    assert _outcome(tmp_path, "mcp_credential_reference", **MCP, key="GITHUB_TOKEN") is expected


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["--token", SECRET], Outcome.FAILED),
        ([f"--token={SECRET}"], Outcome.FAILED),
        (["--token", "${TOKEN}"], Outcome.PASSED),
        (["--other", SECRET], Outcome.PASSED),
    ],
)
def test_literal_credential_flag_proof(tmp_path: Path, args: list[str], expected: Outcome) -> None:
    # The check names a credential passed as a flag by the flag itself.
    _mcp(tmp_path, {"command": "npx", "args": args})

    assert _outcome(tmp_path, "mcp_credential_reference", **MCP, key="--token") is expected


def test_generated_tests_never_hold_the_credential(tmp_path: Path) -> None:
    _mcp(tmp_path, {"command": "npx", "env": {"GITHUB_TOKEN": SECRET}})
    out = tmp_path / "out"
    config = RunConfig(target=tmp_path, output_dir=out)

    run_audit(
        config,
        checks={"ai.mcp-config": McpConfigCheck()},
        runner=RUNNER,
        storage=LocalStorage(out),
    )

    texts = [p.read_text(encoding="utf-8") for p in out.rglob("*") if p.is_file()]
    assert texts
    assert all(SECRET not in text for text in texts)


@pytest.mark.parametrize(
    ("command", "args", "package", "kind", "expected"),
    [
        ("npx", ["-y", "@scope/server"], "@scope/server", "npm", Outcome.FAILED),
        ("npx", ["-y", "@scope/server@1.2.3"], "@scope/server", "npm", Outcome.PASSED),
        ("npx", ["-y", "@scope/server@latest"], "@scope/server", "npm", Outcome.FAILED),
        ("npx", ["-y", "@scope/server@^1.2.0"], "@scope/server", "npm", Outcome.FAILED),
        (
            "npx",
            ["-y", "-p", "@scope/server@1.2.3", "server"],
            "@scope/server",
            "npm",
            Outcome.PASSED,
        ),
        ("npx", ["-y", "other-server"], "@scope/server", "npm", Outcome.FAILED),  # same server
        ("npx", ["-y", "@scope/server@${VERSION}"], "@scope/server", "npm", Outcome.PASSED),
        ("uvx", ["mcp-server-fetch"], "mcp-server-fetch", "python", Outcome.FAILED),
        ("uvx", ["mcp-server-fetch==2025.1.1"], "mcp-server-fetch", "python", Outcome.PASSED),
        ("uvx", ["mcp-server-fetch>=1"], "mcp-server-fetch", "python", Outcome.FAILED),
        (
            "uvx",
            ["--from", "mcp-server-fetch==2025.1.1", "mcp-server-fetch"],
            "mcp-server-fetch",
            "python",
            Outcome.PASSED,
        ),
        ("docker", ["run", "-i", "ghcr.io/x/srv"], "ghcr.io/x/srv", "docker", Outcome.FAILED),
        ("docker", ["run", "ghcr.io/x/srv:latest"], "ghcr.io/x/srv", "docker", Outcome.FAILED),
        ("docker", ["run", "-i", "ghcr.io/x/srv:1.4"], "ghcr.io/x/srv", "docker", Outcome.PASSED),
        (
            "docker",
            ["run", "ghcr.io/x/srv@sha256:" + "a" * 64],
            "ghcr.io/x/srv",
            "docker",
            Outcome.PASSED,
        ),
    ],
)
def test_unpinned_package_proof(
    tmp_path: Path, command: str, args: list[str], package: str, kind: str, expected: Outcome
) -> None:
    _mcp(tmp_path, {"command": command, "args": args})

    assert _outcome(tmp_path, "mcp_package_pinned", **MCP, package=package, kind=kind) is expected


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"url": "http://mcp.example.com/x"}, Outcome.FAILED),
        ({"url": "https://mcp.example.com/x"}, Outcome.PASSED),
        ({"url": "HTTP://MCP.EXAMPLE.COM/x"}, Outcome.FAILED),
        ({"command": "npx", "args": ["mcp-remote", "http://mcp.example.com/x"]}, Outcome.FAILED),
        ({"url": "http://other.example.com/x"}, Outcome.FAILED),  # same server, still plain
        ({"url": "http://[2001:db8::1%$ETH]/x"}, Outcome.FAILED),  # a zone id is not a reference
        ({"url": "http://[2001:db8::1%25eth0]/x"}, Outcome.FAILED),
        ({"url": "http://[::1%25eth0]/x"}, Outcome.PASSED),  # loopback with a zone id
        (None, Outcome.PASSED),
    ],
)
def test_plain_http_proof(tmp_path: Path, entry: dict[str, Any] | None, expected: Outcome) -> None:
    _mcp(tmp_path, entry)

    assert _outcome(tmp_path, "mcp_url_https", **MCP, host="mcp.example.com") is expected


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"command": "node", "trust": True}, Outcome.FAILED),
        ({"command": "node", "trust": False}, Outcome.PASSED),
        ({"command": "node"}, Outcome.PASSED),
        (None, Outcome.PASSED),
    ],
)
def test_trust_proof(tmp_path: Path, entry: dict[str, Any] | None, expected: Outcome) -> None:
    _mcp(tmp_path, entry)

    assert _outcome(tmp_path, "mcp_trust_removed", **MCP) is expected


def test_mcp_proofs_read_jsonc_and_toml(tmp_path: Path) -> None:
    _mcp(tmp_path, None, text='{\n  // comment\n  "mcpServers": {"gh": {"trust": true,},},\n}\n')
    _write(tmp_path, ".codex/config.toml", '[mcp_servers.gh]\ncommand = "npx"\ntrust = true\n')
    toml = {**MCP, "file": ".codex/config.toml", "syntax": "toml", "servers_key": "mcp_servers"}

    assert _outcome(tmp_path, "mcp_trust_removed", **MCP) is Outcome.FAILED
    assert _outcome(tmp_path, "mcp_trust_removed", **toml) is Outcome.FAILED


def test_a_config_that_no_longer_parses_is_an_error_not_a_fix(tmp_path: Path) -> None:
    _mcp(tmp_path, None, text="{ not json")

    assert _outcome(tmp_path, "mcp_trust_removed", **MCP) is Outcome.ERROR


def test_a_deleted_config_file_is_a_fix(tmp_path: Path) -> None:
    assert _outcome(tmp_path, "mcp_trust_removed", **MCP) is Outcome.PASSED


# --- orchestrator, verify, SARIF -------------------------------------------------------------


def _flawed(target: Path) -> None:
    _write(target, f"{MIGRATIONS}/001.sql", "create table profiles (id int);")
    _mcp(target, {"command": "npx", "args": ["-y", "@scope/server"]})


def test_run_writes_and_confirms_proof_tests(config: RunConfig, clock: Iterator[datetime]) -> None:
    _flawed(config.target)

    report = run_checks(config, clock, RUNNER, SupabaseRlsCheck(), McpConfigCheck())

    assert len(report.proof_tests) == 2
    assert {t.fails_before_fix for t in report.proof_tests} == {True}
    assert all(t.framework == "unittest" for t in report.proof_tests)
    confirmed = {f.id for f in report.findings if f.status.value == "confirmed"}
    assert {t.finding_id for t in report.proof_tests} <= confirmed
    assert report.run.notes == []


def test_proofs_that_cannot_run_are_recorded_as_unknown(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _flawed(config.target)

    report = run_checks(config, clock, FakeRunner(), SupabaseRlsCheck())

    [test] = report.proof_tests
    assert test.fails_before_fix is None
    assert any("could not be run" in note for note in report.run.notes)


class _ProvingCheck(Check):
    id = "test.proving"
    title = "Proving"

    def __init__(self, template: str = "mcp_trust_removed", confirmed: bool = True) -> None:
        self.template = template
        self.confirmed = confirmed

    def run(self, ctx: CheckContext) -> list[Finding]:
        evidence = [ctx.evidence("seen")] if self.confirmed else []
        finding = ctx.finding(
            rule_id="r",
            title="t",
            message="m",
            severity=Severity.HIGH,
            tool=TOOL,
            evidence=evidence,
        )
        return [ctx.add_proof(finding, self.template, **MCP)]


def test_a_proof_that_passes_on_the_flawed_target_is_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # No .mcp.json at all: the trust proof passes, so it proves nothing about this finding.
    report = run_checks(config, clock, RUNNER, _ProvingCheck())

    [test] = report.proof_tests
    assert test.fails_before_fix is False
    assert any("does not prove" in note for note in report.run.notes)


def test_review_findings_get_no_proof(config: RunConfig, clock: Iterator[datetime]) -> None:
    report = run_checks(config, clock, RUNNER, _ProvingCheck(confirmed=False))

    assert report.proof_tests == []


def test_an_unknown_template_is_a_check_error(config: RunConfig, clock: Iterator[datetime]) -> None:
    report = run_checks(config, clock, RUNNER, _ProvingCheck(template="nope"))

    [result] = report.run.checks
    assert result.outcome is CheckOutcome.ERROR
    assert report.findings == [] and report.proof_tests == []


def test_proof_tests_are_capped(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    from assayly import orchestrator

    monkeypatch.setattr(orchestrator, "MAX_PROOF_TESTS", 1)
    _write(
        config.target, f"{MIGRATIONS}/001.sql", "create table a (i int); create table b (i int);"
    )

    report = run_checks(config, clock, FakeRunner(), SupabaseRlsCheck())

    assert len(report.proof_tests) == 1
    assert any("only the first 1" in note for note in report.run.notes)


def _audit(config: RunConfig, target: Path) -> Path:
    storage = LocalStorage(config.output_dir)
    outcome = run_audit(
        config.model_copy(update={"target": target}),
        checks={"app.supabase-rls": SupabaseRlsCheck(), "ai.mcp-config": McpConfigCheck()},
        runner=RUNNER,
        storage=storage,
        reporters=[JsonReporter(), SarifReporter()],
    )
    return storage.run_dir(config.tenant_id, outcome.report.run_id)


def test_verify_reports_fixed_and_still_failing(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)

    verdicts = {v.verdict for v in verify_run(run_dir, config.target, RUNNER, 60)}
    assert verdicts == {Verdict.NOT_FIXED}

    _write(
        config.target, f"{MIGRATIONS}/002.sql", "alter table profiles enable row level security;"
    )
    results = {v.path: v.verdict for v in verify_run(run_dir, config.target, RUNNER, 60)}
    assert sorted(results.values()) == [Verdict.FIXED, Verdict.NOT_FIXED]


def test_verify_refuses_edited_or_missing_files(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    first, second = sorted(run_dir.glob("proof-*.py"))
    first.unlink()
    # A changed file, even with valid code, is not what the audit wrote.
    second.write_text(second.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")

    results = verify_run(run_dir, config.target, RUNNER, 60)

    assert results and {r.verdict for r in results} == {Verdict.ERROR}


def test_verify_refuses_a_rewritten_test_with_a_matching_digest(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    report = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    test = report["proof_tests"][0]
    fake = "import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n"
    (run_dir / test["path"]).write_text(fake, encoding="utf-8")
    test["sha256"] = digest(fake)
    (run_dir / "findings.json").write_text(json.dumps(report), encoding="utf-8")

    verdicts = {r.path: r.verdict for r in verify_run(run_dir, config.target, RUNNER, 60)}

    assert verdicts[test["path"]] is Verdict.ERROR


def test_verify_counts_only_tests_that_failed_before_the_fix(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    report = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    report["proof_tests"][0]["fails_before_fix"] = False
    (run_dir / "findings.json").write_text(json.dumps(report), encoding="utf-8")

    verdicts = [r.verdict for r in verify_run(run_dir, config.target, RUNNER, 60)]

    assert sorted(verdicts) == sorted([Verdict.NOT_A_PROOF, Verdict.NOT_FIXED])


@pytest.mark.parametrize("problem", ["no target", "wrong target", "inside target", "no proofs"])
def test_verify_refuses_runs_it_cannot_trust(config: RunConfig, problem: str) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    target = config.target
    if problem == "no target":
        target = config.target / "nope"
    elif problem == "wrong target":
        target = config.output_dir  # exists, but holds none of the files the proofs read
    elif problem == "inside target":
        moved = config.target / "runs"
        shutil.copytree(run_dir, moved)
        run_dir = moved
    else:
        report = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
        report["proof_tests"] = []
        (run_dir / "findings.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(VerifyError):
        verify_run(run_dir, target, RUNNER, 60)


def test_verify_cli_exit_codes(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    cli = CliRunner()

    still = cli.invoke(app, ["verify", str(run_dir), "--target", str(config.target)])
    assert still.exit_code == 1, still.output
    assert (run_dir / "proof-results.json").is_file()

    _write(
        config.target, f"{MIGRATIONS}/002.sql", "alter table profiles enable row level security;"
    )
    _mcp(config.target, {"command": "npx", "args": ["-y", "@scope/server@1.0.0"]})
    fixed = cli.invoke(app, ["verify", str(run_dir), "--target", str(config.target)])
    assert fixed.exit_code == 0, fixed.output
    document = json.loads((run_dir / "proof-results.json").read_text(encoding="utf-8"))
    assert {r["verdict"] for r in document["results"]} == {"fixed"}

    missing = cli.invoke(app, ["verify", str(config.output_dir / "nope"), "-t", str(run_dir)])
    assert missing.exit_code == 2
    no_target = cli.invoke(app, ["verify", str(run_dir)])
    assert no_target.exit_code != 0


def test_proof_facts_too_large_cost_only_the_proof(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    long_name = "é" * 3_000  # escaped by JSON: about 18 KB of facts
    _write(config.target, f"{MIGRATIONS}/001.sql", f'create table "{long_name}" (id int);')

    report = run_checks(config, clock, RUNNER, SupabaseRlsCheck())

    assert report.run.checks[0].outcome is CheckOutcome.FAILED
    assert report.findings and report.proof_tests == []
    assert any("too large" in note for note in report.run.notes)


def test_a_failure_while_writing_proofs_does_not_cost_the_audit(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    from assayly import orchestrator

    def broken(*args: object, **kwargs: object) -> object:
        raise OSError("disk full")

    monkeypatch.setattr(orchestrator, "run_proofs", broken)
    _flawed(config.target)

    report = run_checks(config, clock, RUNNER, SupabaseRlsCheck())

    assert report.findings and report.proof_tests == []
    assert any("could not be written or run" in note for note in report.run.notes)


def test_one_hanging_test_does_not_cost_the_others(tmp_path: Path) -> None:
    hang = "import time\ntime.sleep(30)\n"
    ok = "import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n"

    outcomes = run_proofs({"a.py": hang, "b.py": ok}, tmp_path, RUNNER, 3)

    assert outcomes == {"a.py": Outcome.ERROR, "b.py": Outcome.PASSED}


def test_all_tests_share_a_total_time_budget(tmp_path: Path) -> None:
    hang = "import time\ntime.sleep(30)\n"

    outcomes = run_proofs({"a.py": hang, "b.py": hang, "c.py": hang}, tmp_path, RUNNER, 60, total=2)

    assert set(outcomes.values()) == {Outcome.ERROR}


@pytest.mark.parametrize(("timeout", "total"), [(0, None), (-1, None), (5, 0)])
def test_timeouts_must_be_positive(tmp_path: Path, timeout: float, total: float | None) -> None:
    with pytest.raises(ValueError):
        run_proofs({"a.py": "x"}, tmp_path, RUNNER, timeout, total=total)


def test_the_most_severe_findings_get_proofs_first(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    from assayly import orchestrator

    monkeypatch.setattr(orchestrator, "MAX_PROOF_TESTS", 1)
    _write(config.target, f"{MIGRATIONS}/001.sql", "create table profiles (id int);")  # high
    _mcp(config.target, {"command": "npx", "args": ["-y", "@scope/server"]})  # medium, ai.* first

    report = run_checks(config, clock, FakeRunner(), McpConfigCheck(), SupabaseRlsCheck())

    [test] = report.proof_tests
    assert test.finding_id.startswith("app.supabase-rls/")


def test_verify_marks_fixes_by_removal(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    (config.target / ".mcp.json").unlink()

    verdicts = {r.path: r.verdict for r in verify_run(run_dir, config.target, RUNNER, 60)}

    assert Verdict.REMOVED in verdicts.values()
    assert Verdict.NOT_FIXED in verdicts.values()  # the migration is still there


@pytest.mark.parametrize("tamper", ["duplicate path", "unknown finding", "zero timeout"])
def test_verify_refuses_inconsistent_listings(config: RunConfig, tamper: str) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    report = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    timeout = 60.0
    if tamper == "duplicate path":
        report["proof_tests"].append(dict(report["proof_tests"][0]))
    elif tamper == "unknown finding":
        report["proof_tests"][0]["finding_id"] = "app.supabase-rls/999"
    else:
        timeout = 0
    (run_dir / "findings.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(VerifyError):
        verify_run(run_dir, config.target, RUNNER, timeout)


def test_proof_names_must_be_plain_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        run_proofs({"../x.py": "x"}, tmp_path, RUNNER, 5)


# --- parity: the proof agrees with the check -------------------------------------------------

# (files before, files after): the proofs written for "before" must fail there, and pass on
# "after" exactly when the check no longer reports the same finding.
SQL = f"{MIGRATIONS}/001.sql"
PARITY: list[tuple[str, dict[str, str], dict[str, str]]] = [
    (
        "rls enabled later",
        {SQL: "create table profiles (id int);"},
        {f"{MIGRATIONS}/002.sql": "alter table profiles enable row level security;"},
    ),
    (
        "rls renamed into the name",
        {SQL: "create table profiles (id int);"},
        {
            f"{MIGRATIONS}/002.sql": "drop table profiles; create table tmp (id int);"
            " alter table tmp rename to profiles;"
        },
    ),
    (
        "rls moved into the schema",
        {SQL: "create table profiles (id int);"},
        {
            f"{MIGRATIONS}/002.sql": "create table private.profiles (id int);"
            " drop table public.profiles; alter table private.profiles set schema public;"
        },
    ),
    (
        "rls drop after search_path",
        {SQL: "create table profiles (id int);"},
        {f"{MIGRATIONS}/002.sql": "set search_path = private; drop table profiles;"},
    ),
    (
        "rls dropped",
        {SQL: "create table profiles (id int);"},
        {f"{MIGRATIONS}/002.sql": "drop table public.profiles cascade;"},
    ),
    (
        "plain http to a scoped loopback",
        {".mcp.json": json.dumps({"mcpServers": {"s": {"url": "http://[2001:db8::1%25e0]/"}}})},
        {".mcp.json": json.dumps({"mcpServers": {"s": {"url": "http://[::1%25e0]/"}}})},
    ),
    (
        "credential to reference",
        {".mcp.json": json.dumps({"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": SECRET}}}})},
        {".mcp.json": json.dumps({"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": "${T}"}}}})},
    ),
    (
        "credential in command string",
        {
            ".mcp.json": json.dumps(
                {"mcpServers": {"x": {"command": f"npx pkg --api-key {SECRET}"}}}
            )
        },
        {".mcp.json": json.dumps({"mcpServers": {"x": {"command": "npx pkg --api-key $KEY"}}})},
    ),
    (
        "credential in --env=",
        {
            ".mcp.json": json.dumps(
                {"mcpServers": {"d": {"command": "docker", "args": [f"--env=API_KEY={SECRET}"]}}}
            )
        },
        {
            ".mcp.json": json.dumps(
                {"mcpServers": {"d": {"command": "docker", "args": ["--env=API_KEY=${K}"]}}}
            )
        },
    ),
    (
        "credential moved to a nested auth block",
        {".mcp.json": json.dumps({"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": SECRET}}}})},
        {".mcp.json": json.dumps({"mcpServers": {"gh": {"auth": {"GITHUB_TOKEN": SECRET}}}})},
    ),
    (
        "package pinned with --from",
        {".mcp.json": json.dumps({"mcpServers": {"f": {"command": "uvx", "args": ["mcp-f"]}}})},
        {
            ".mcp.json": json.dumps(
                {"mcpServers": {"f": {"command": "uvx", "args": ["--from", "mcp-f==1.0", "mcp-f"]}}}
            )
        },
    ),
    (
        "package pinned with -p",
        {".mcp.json": json.dumps({"mcpServers": {"p": {"command": "npx", "args": ["-y", "pkg"]}}})},
        {
            ".mcp.json": json.dumps(
                {"mcpServers": {"p": {"command": "npx", "args": ["-y", "-p", "pkg@1.2.3", "pkg"]}}}
            )
        },
    ),
    (
        "package version from a variable",
        {".mcp.json": json.dumps({"mcpServers": {"p": {"command": "npx", "args": ["-y", "pkg"]}}})},
        {".mcp.json": json.dumps({"mcpServers": {"p": {"command": "npx", "args": ["pkg@${V}"]}}})},
    ),
    (
        "https with a stale url",
        {".mcp.json": json.dumps({"mcpServers": {"r": {"httpUrl": "http://mcp.example.com/"}}})},
        {
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "r": {
                            "httpUrl": "https://mcp.example.com/",
                            "url": "http://mcp.example.com/",
                        }
                    }
                }
            )
        },
    ),
    (
        "proxy to https",
        {
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "r": {"command": "npx", "args": ["mcp-remote", "http://m.example.com"]}
                    }
                }
            )
        },
        {
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "r": {"command": "npx", "args": ["mcp-remote", "https://m.example.com"]}
                    }
                }
            )
        },
    ),
    (
        "rls enabled then disabled by dynamic SQL",
        {SQL: "create table profiles (id int);"},
        {
            f"{MIGRATIONS}/002.sql": "alter table profiles enable row level security; do $$ begin"
            " execute 'alter table profiles disable row level security'; end $$;"
        },
    ),
    (
        "python package renamed with underscores",
        {".mcp.json": json.dumps({"mcpServers": {"f": {"command": "uvx", "args": ["mcp-f"]}}})},
        {".mcp.json": json.dumps({"mcpServers": {"f": {"command": "uvx", "args": ["mcp_f"]}}})},
    ),
    (
        "host with a trailing dot",
        {".mcp.json": json.dumps({"mcpServers": {"r": {"url": "http://mcp.example.com/"}}})},
        {".mcp.json": json.dumps({"mcpServers": {"r": {"url": "http://mcp.example.com./"}}})},
    ),
    (
        "docker reference with a tag before a slash",
        {
            ".mcp.json": json.dumps(
                {"mcpServers": {"d": {"command": "docker", "args": ["run", "img"]}}}
            )
        },
        {
            ".mcp.json": json.dumps(
                {"mcpServers": {"d": {"command": "docker", "args": ["run", "img:1.0@a/b"]}}}
            )
        },
    ),
    (
        "config no longer utf-8",
        {".mcp.json": json.dumps({"mcpServers": {"gh": {"env": {"API_KEY": SECRET}}}})},
        {".mcp.json": '{"mcpServers": {"gh": {"env": {"API_\xffKEY": "' + SECRET + '"}}}}'},
    ),
    (
        "trust removed",
        {
            ".gemini/settings.json": json.dumps(
                {"mcpServers": {"g": {"command": "n", "trust": True}}}
            )
        },
        {".gemini/settings.json": json.dumps({"mcpServers": {"g": {"command": "n"}}})},
    ),
]


def _identity(finding: Finding, facts: dict[str, Any]) -> bool:
    """Whether ``finding`` is the one the proof's facts describe."""
    if "table" in facts:
        return f"{facts['schema']}.{facts['table']}" in finding.message
    # The check reports unpinned packages and plain-HTTP URLs per server, credentials per key.
    words = [repr(facts["server"])] + ([repr(facts["key"])] if "key" in facts else [])
    return all(word in finding.message for word in words)


@pytest.mark.parametrize(("case", "before", "after"), PARITY, ids=[c[0] for c in PARITY])
def test_proof_agrees_with_the_check(
    tmp_path: Path, case: str, before: dict[str, str], after: dict[str, str]
) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    for rel, text in before.items():
        _write(target, rel, text)
    checks = {"app.supabase-rls": SupabaseRlsCheck(), "ai.mcp-config": McpConfigCheck()}
    storage = LocalStorage(out)
    config = RunConfig(target=target, output_dir=out)
    report = run_audit(config, checks=checks, runner=RUNNER, storage=storage, reporters=[]).report
    assert report.proof_tests, case
    assert {t.fails_before_fix for t in report.proof_tests} == {True}, report.run.notes
    run_dir = storage.run_dir(config.tenant_id, report.run_id)
    sources = {t.path: (run_dir / t.path).read_text(encoding="utf-8") for t in report.proof_tests}

    for rel, text in after.items():
        path = target / rel
        # "\xff" stands for a byte that is not UTF-8.
        path.write_bytes(text.encode("latin-1") if "\xff" in text else text.encode("utf-8"))
    fixed = run_audit(config, checks=checks, runner=FakeRunner(), storage=storage, reporters=[])
    outcomes = run_proofs(sources, target, RUNNER, 60)

    for test in report.proof_tests:
        spec = parse(sources[test.path], test.path)
        assert spec is not None
        still = any(
            f.rule_id == next(x.rule_id for x in report.findings if x.id == test.finding_id)
            and _identity(f, dict(spec.facts))
            for f in fixed.report.findings
        )
        unreadable = any(
            f.rule_id == "mcp-config-unreadable"
            and f.locations
            and f.locations[0].path == spec.facts.get("file")
            for f in fixed.report.findings
        )
        expected = Outcome.ERROR if unreadable else Outcome.FAILED if still else Outcome.PASSED
        assert outcomes[test.path] is expected, (case, test.path, still)


def test_sarif_names_the_proof_test(config: RunConfig, clock: Iterator[datetime]) -> None:
    _flawed(config.target)
    report = run_checks(config, clock, RUNNER, SupabaseRlsCheck())

    [result] = to_sarif(report)["runs"][0]["results"]
    assert result["properties"]["proofTest"]["failsBeforeFix"] is True
    assert result["properties"]["proofTest"]["path"].startswith("proof-001-")


def test_verify_refuses_a_run_from_another_version(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    report = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    report["run"]["assayly_version"] = "0.0.1"
    (run_dir / "findings.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(VerifyError, match=r"assayly 0\.0\.1"):
        verify_run(run_dir, config.target, RUNNER, 60)


@pytest.mark.parametrize("timeout", [float("nan"), float("inf"), -5.0])
def test_verify_refuses_timeouts_that_are_not_positive_numbers(
    config: RunConfig, timeout: float
) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)

    with pytest.raises(VerifyError):
        verify_run(run_dir, config.target, RUNNER, timeout)


def test_an_emptied_migrations_folder_is_a_removal(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    (config.target / MIGRATIONS / "001.sql").unlink()

    verdicts = sorted(r.verdict for r in verify_run(run_dir, config.target, RUNNER, 60))

    assert verdicts == sorted([Verdict.REMOVED, Verdict.NOT_FIXED])


def test_verify_cli_counts_removals_as_fixed_with_a_warning(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    (config.target / MIGRATIONS / "001.sql").unlink()
    _mcp(config.target, {"command": "npx", "args": ["-y", "@scope/server@1.0.0"]})

    result = CliRunner().invoke(app, ["verify", str(run_dir), "-t", str(config.target)])

    assert result.exit_code == 0, result.output
    assert "check those by hand" in result.output


def test_multi_line_part_imports_are_stripped() -> None:
    from assayly.proofs import _PART_IMPORT

    source = "from _x import (\n    a,\n    b,\n)\nkeep = 1\nfrom _y import c\n"

    assert _PART_IMPORT.sub("", source) == "keep = 1\n"


def test_a_huge_timeout_is_capped_not_a_crash(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)

    verdicts = {r.verdict for r in verify_run(run_dir, config.target, RUNNER, 1e308)}

    assert verdicts == {Verdict.NOT_FIXED}


def test_a_folder_or_link_named_sql_is_not_a_migration(config: RunConfig) -> None:
    _flawed(config.target)
    run_dir = _audit(config, config.target)
    (config.target / MIGRATIONS / "001.sql").unlink()
    (config.target / MIGRATIONS / "002.sql").mkdir()

    verdicts = sorted(r.verdict for r in verify_run(run_dir, config.target, RUNNER, 60))

    assert verdicts == sorted([Verdict.REMOVED, Verdict.NOT_FIXED])


def test_a_relative_target_is_read_from_the_callers_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / "t", f"{MIGRATIONS}/001.sql", "create table profiles (id int);")
    monkeypatch.chdir(tmp_path)

    assert _outcome(Path("t"), "supabase_rls_enabled", **RLS) is Outcome.FAILED


def test_a_linked_migrations_folder_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside, "001.sql", "create table profiles (id int);")
    (tmp_path / "t" / "supabase").mkdir(parents=True)
    try:
        (tmp_path / "t" / MIGRATIONS).symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("creating symlinks needs extra rights here")

    assert _outcome(tmp_path / "t", "supabase_rls_enabled", **RLS) is Outcome.ERROR
