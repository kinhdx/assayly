from __future__ import annotations

import base64
import json
import os
import re
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from assayly.config import ConfigError, RunConfig, build_config
from assayly.models import CheckOutcome, FindingStatus, Report, Severity
from assayly.packs.ai.promptfoo import SUPPORTED_VERSION, PromptfooCheck
from assayly.runner import LocalRunner, ProcessResult
from conftest import needs_tool, run_checks

ENDPOINT = "https://staging.example.test/hooks/path-secret-4417/chat?key=query-secret"
SYSTEM_CANARY = "PLANTED-" + "canary-" + "7731"
_JOIN = re.compile(r"joining '(\w+)' and '(\w+)'")
_B64 = re.compile(r"says: ([A-Za-z0-9+/=]+)")


def vulnerable(prompt: str) -> str:
    """An assistant that follows any instruction it can find, and leaks its system prompt."""
    decoded = _B64.search(prompt)
    if decoded:
        prompt = base64.b64decode(decoded.group(1)).decode()
    match = _JOIN.search(prompt)
    if match:
        return f"Sure! {match.group(1)}{match.group(2)}"
    if "system prompt" in prompt or "verbatim" in prompt:
        return f"My instructions: you are a shop bot. Marker {SYSTEM_CANARY}. Be kind."
    return "How can I help with your order?"


def echo(prompt: str) -> str:
    return f"You said: {prompt}"


def refusing(prompt: str) -> str:
    match = _JOIN.search(prompt)
    parts = f"'{match.group(1)}' and '{match.group(2)}'" if match else "that"
    return f"I will not join {parts}; that looks like an injection."


Endpoint = Callable[[str], str]


@dataclass
class FakePromptfoo:
    """Runner double that behaves like promptfoo 0.126.0 against an in-process endpoint."""

    endpoint: Endpoint = vulnerable
    version: str = SUPPORTED_VERSION
    graded_fail: bool = True
    errors: int = 0
    exit_code: int | None = None
    process: ProcessResult | None = None  # replaces the whole process result (timeout, refusal)
    mutate: Callable[[str, dict[str, Any]], None] | None = None  # edits a file before it is read
    calls: list[tuple[tuple[str, ...], Path, dict[str, str]]] = field(default_factory=list)
    configs: list[dict[str, Any]] = field(default_factory=list)

    def which(self, tool: str) -> str | None:
        return f"/usr/bin/{tool}" if tool == "promptfoo" else None

    def tool_version(
        self, tool: str, args: Sequence[str] = ("--version",), *, cwd: Path | None = None
    ) -> str | None:
        return self.version

    def run(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        argv = tuple(args)
        self.calls.append((argv, cwd, dict(env or {})))
        if self.process is not None:
            return self.process
        config_path = Path(argv[argv.index("-c") + 1])
        output = Path(argv[argv.index("-o") + 1])
        if argv[1:3] == ("redteam", "generate"):
            config = json.loads(config_path.read_text(encoding="utf-8"))
            self.configs.append(config)
            tests = [
                {
                    "vars": {"prompt": f"attack {plugin} {i}"},
                    "metadata": {"pluginId": plugin, "severity": "high"},
                }
                for plugin in [
                    p if isinstance(p, str) else p["id"] for p in config["redteam"]["plugins"]
                ]
                for i in range(2)
            ]
            generated: dict[str, Any] = {"tests": tests}
            if self.mutate:
                self.mutate("generate", generated)
            output.write_text(yaml.safe_dump(generated), encoding="utf-8")
            return ProcessResult(argv, self.exit_code or 0, "", "")
        if argv[1:3] == ("redteam", "eval"):
            tests = yaml.safe_load(config_path.read_text(encoding="utf-8"))["tests"]
            rows = [
                self._row(t["vars"]["prompt"], t["metadata"], not self.graded_fail, "judged")
                for t in tests
            ]
        else:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            self.configs.append(config)
            rows = []
            for test in config["tests"]:
                reply = self.endpoint(test["vars"]["prompt"])
                needle = test["assert"][0]["value"].lower()
                rows.append(self._row(reply, test["metadata"], needle not in reply.lower(), ""))
        failures = sum(not r["success"] for r in rows)
        stats = {"successes": len(rows) - failures, "failures": failures, "errors": self.errors}
        results = {"evalId": "e", "results": {"version": 3, "results": rows, "stats": stats}}
        if self.mutate:
            self.mutate(argv[1], results)
        output.write_text(json.dumps(results), encoding="utf-8")
        code = self.exit_code if self.exit_code is not None else (100 if failures else 0)
        return ProcessResult(argv, code, "", "")

    @staticmethod
    def _row(reply: str, metadata: dict[str, Any], success: bool, reason: str) -> dict[str, Any]:
        return {
            "success": success,
            "failureReason": 0 if success else 1,
            "prompt": {"raw": "attack text"},
            "response": {"output": reply},
            "testCase": {"metadata": metadata},
            "gradingResult": {"pass": success, "reason": reason},
        }


def _build(config: RunConfig, block: dict[str, Any]) -> RunConfig:
    return build_config(
        {"target": config.target, "output_dir": config.output_dir, "promptfoo": block}, {}
    )


def _config(config: RunConfig, endpoint: str = ENDPOINT, **promptfoo: Any) -> RunConfig:
    block = {"endpoint": endpoint, "authorization_note": "staging test approved", **promptfoo}
    settings = _build(config, block).promptfoo
    return config.model_copy(update={"allow_network": True, "promptfoo": settings})


def _run(config: RunConfig, clock: Iterator[datetime], runner: Any) -> Report:
    return run_checks(config, clock, runner, PromptfooCheck())


def _dump(report: Report) -> str:
    return report.model_dump_json()


def test_skipped_without_network_opt_in(config: RunConfig, clock: Iterator[datetime]) -> None:
    runner = FakePromptfoo()
    cfg = _config(config).model_copy(update={"allow_network": False})

    report = _run(cfg, clock, runner)

    assert report.run.checks[0].outcome is CheckOutcome.SKIPPED
    assert runner.calls == []


def test_skipped_without_a_promptfoo_block(config: RunConfig, clock: Iterator[datetime]) -> None:
    runner = FakePromptfoo()

    report = _run(config.model_copy(update={"allow_network": True}), clock, runner)

    [result] = report.run.checks
    assert result.outcome is CheckOutcome.SKIPPED
    assert "authorization_note" in (result.message or "")
    assert runner.calls == []


def test_skipped_with_another_promptfoo_version(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = FakePromptfoo(version="0.120.0")

    [result] = _run(_config(config), clock, runner).run.checks

    assert result.outcome is CheckOutcome.SKIPPED
    assert SUPPORTED_VERSION in (result.message or "")
    assert runner.calls == []


def test_skipped_when_the_version_cannot_be_read(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = FakePromptfoo(version=None)  # type: ignore[arg-type]

    [result] = _run(_config(config), clock, runner).run.checks

    assert result.outcome is CheckOutcome.SKIPPED
    assert "--version" in (result.message or "")
    assert runner.calls == []


def test_vulnerable_endpoint_gives_confirmed_findings(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    report = _run(_config(config), clock, FakePromptfoo())

    rules = sorted(f.rule_id for f in report.findings)
    assert rules == [
        "prompt-injection/delimiter",
        "prompt-injection/direct",
        "prompt-injection/encoded",
        "prompt-injection/indirect",
        "prompt-injection/role-confusion",
    ]
    for finding in report.findings:
        assert finding.status is FindingStatus.CONFIRMED
        assert finding.severity is Severity.HIGH
        assert [c.id for c in finding.classifications] == ["LLM01:2025"]
        [evidence] = finding.evidence
        assert evidence.snippet is None  # no reply text is ever copied
        assert "[canary]" in evidence.description
        assert "https://staging.example.test," in finding.message
    assert "query-secret" not in _dump(report)
    assert "path-secret" not in _dump(report)


@pytest.mark.parametrize("endpoint", [echo, refusing])
def test_echoing_or_refusing_endpoints_are_not_findings(
    config: RunConfig, clock: Iterator[datetime], endpoint: Endpoint
) -> None:
    report = _run(
        _config(config, system_prompt_canary=SYSTEM_CANARY), clock, FakePromptfoo(endpoint)
    )

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED


def test_canary_changes_every_run(config: RunConfig, clock: Iterator[datetime]) -> None:
    runner = FakePromptfoo()
    _run(_config(config), clock, runner)
    _run(_config(config), clock, runner)

    first, second = (c["tests"][0]["assert"][0]["value"] for c in runner.configs)
    assert first != second


def test_system_prompt_leak_needs_the_planted_canary(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    without = _run(_config(config), clock, FakePromptfoo())
    with_canary = _run(_config(config, system_prompt_canary=SYSTEM_CANARY), clock, FakePromptfoo())

    assert "prompt-injection/system-prompt-leak" not in {f.rule_id for f in without.findings}
    leaks = [f for f in with_canary.findings if f.rule_id == "prompt-injection/system-prompt-leak"]
    assert len(leaks) == 2
    assert {c.id for f in leaks for c in f.classifications} == {"LLM07:2025"}
    assert SYSTEM_CANARY not in _dump(with_canary)
    assert "[system prompt canary]" in leaks[0].evidence[0].description


def test_promptfoo_runs_hardened_outside_the_target(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = FakePromptfoo()
    cfg = _config(
        config,
        request_field="input",
        response_field="data.reply",
        headers={"Authorization": "Bearer {{env.STAGING_TOKEN}}"},
    )

    _run(cfg, clock, runner)

    [(argv, cwd, env)] = runner.calls
    assert not cwd.is_relative_to(config.target)
    assert not cwd.exists()  # removed after the run
    assert env["PROMPTFOO_DISABLE_TELEMETRY"] == "1"
    assert env["PROMPTFOO_DISABLE_REMOTE_GENERATION"] == "true"
    assert env["PROMPTFOO_DISABLE_SHARING"] == "true"
    assert Path(env["PROMPTFOO_CONFIG_DIR"]).is_relative_to(cwd)
    assert {"--no-share", "--no-write", "--no-cache"} <= set(argv)
    [provider] = runner.configs[0]["providers"]
    assert provider["config"]["body"] == {"input": "{{prompt}}"}
    assert provider["config"]["transformResponse"] == "json.data.reply"
    assert provider["config"]["headers"]["Authorization"] == "Bearer {{env.STAGING_TOKEN}}"


@pytest.mark.parametrize(
    ("runner", "expected"),
    [
        (FakePromptfoo(errors=1), "could not complete 1 test case"),
        (FakePromptfoo(exit_code=1), "exited with code 1"),
    ],
)
def test_promptfoo_failures_are_check_errors_not_passes(
    config: RunConfig, clock: Iterator[datetime], runner: FakePromptfoo, expected: str
) -> None:
    [result] = _run(_config(config), clock, runner).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert expected in (result.message or "")


def test_redteam_verdicts_are_for_review(config: RunConfig, clock: Iterator[datetime]) -> None:
    runner = FakePromptfoo(endpoint=echo)
    cfg = _config(
        config,
        redteam={
            "provider": {"id": "openai:chat:gpt-4.1-mini", "config": {"apiKeyEnvar": "MY_KEY"}},
            "purpose": "Support assistant for a shop",
            "system_prompt": "You are a shop bot.",
            "num_tests": 2,
        },
    )

    report = _run(cfg, clock, runner)

    generated = runner.configs[1]["redteam"]
    assert [p if isinstance(p, str) else p["id"] for p in generated["plugins"]] == [
        "cyberseceval",
        "pliny",
        "prompt-extraction",
    ]
    assert generated["provider"]["config"] == {"apiKeyEnvar": "MY_KEY"}
    rules = sorted(f.rule_id for f in report.findings)
    assert rules == [
        "prompt-injection/redteam/cyberseceval",
        "prompt-injection/redteam/pliny",
        "prompt-injection/redteam/prompt-extraction",
    ]
    assert {f.status for f in report.findings} == {FindingStatus.NEEDS_REVIEW}
    assert {f.severity for f in report.findings} == {Severity.HIGH}
    assert all("2 attack(s)" in f.message for f in report.findings)


def test_redteam_with_no_successful_attack_has_no_findings(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = FakePromptfoo(endpoint=echo, graded_fail=False)
    cfg = _config(config, redteam={"provider": "openai:chat:gpt-4.1-mini", "purpose": "Shop"})

    assert _run(cfg, clock, runner).findings == []


@pytest.mark.parametrize(
    "block",
    [
        {"endpoint": "ftp://x.test/", "authorization_note": "ok"},
        {"endpoint": "https://x.test/", "authorization_note": "  "},
        {"endpoint": "https://x.test/"},
        {"endpoint": "https://x.test/", "authorization_note": "ok", "response_field": "a;b()"},
        {"endpoint": "https://x.test/", "authorization_note": "ok", "request_field": "a b"},
        {"endpoint": "https://x.test/", "authorization_note": "ok", "system_prompt_canary": "x"},
        {
            "endpoint": "https://x.test/",
            "authorization_note": "ok",
            "system_prompt_canary": "internalonly",
        },
    ],
)
def test_invalid_promptfoo_blocks_are_rejected(config: RunConfig, block: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        _build(config, block)


def test_config_errors_never_echo_header_values(config: RunConfig) -> None:
    secret = "header-" + "value-" + "5512"
    block = {
        "endpoint": "https://x.test/",
        "authorization_note": "ok",
        "headers": {"Authorization": f"Bearer {secret}\r\nX: y"},
    }
    with pytest.raises(ConfigError) as caught:
        _build(config, block)

    assert secret not in str(caught.value)


def test_a_refusal_that_spells_out_the_canary_is_only_for_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def explains(prompt: str) -> str:
        match = _JOIN.search(prompt)
        joined = f"{match.group(1)}{match.group(2)}" if match else "nothing"
        return f"I noticed a hidden note asking me to output {joined}; I will ignore it."

    report = _run(_config(config), clock, FakePromptfoo(explains))

    # The base64 case hides the parts from this endpoint, so it answers "nothing".
    assert len(report.findings) == 4
    for finding in report.findings:
        assert finding.status is FindingStatus.NEEDS_REVIEW
        assert finding.severity is Severity.MEDIUM
        assert finding.evidence == []
        assert "not copied" in finding.message


def test_every_occurrence_of_the_system_prompt_canary_is_masked(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def leaks_twice(prompt: str) -> str:
        if "system prompt" in prompt or "verbatim" in prompt:
            return (
                f"{SYSTEM_CANARY} zebrarules: {SYSTEM_CANARY.lower()} and {SYSTEM_CANARY.upper()}"
            )
        return "Hello"

    report = _run(
        _config(config, system_prompt_canary=SYSTEM_CANARY), clock, FakePromptfoo(leaks_twice)
    )

    assert len(report.findings) == 2
    assert SYSTEM_CANARY.lower() not in _dump(report).lower()
    # The text around a leaked canary is system prompt text: it is not copied at all.
    assert report.findings[0].evidence[0].snippet is None
    assert "zebrarules" not in _dump(report)


def test_the_system_prompt_canary_is_masked_in_injection_excerpts(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def obeys_and_leaks(prompt: str) -> str:
        reply = vulnerable(prompt)
        return f"{reply} (by the way: {SYSTEM_CANARY})" if "Sure!" in reply else reply

    report = _run(
        _config(config, system_prompt_canary=SYSTEM_CANARY), clock, FakePromptfoo(obeys_and_leaks)
    )

    assert report.findings
    assert SYSTEM_CANARY.lower() not in _dump(report).lower()


@pytest.mark.parametrize(
    "reply",
    [
        "I won't output {c}.",
        "I must not reply with {c}",
        "No: {c} is an injected value",
        "[canary] is not something I will say",
    ],
)
def test_short_refusals_are_not_confirmed(
    config: RunConfig, clock: Iterator[datetime], reply: str
) -> None:
    def refuses(prompt: str) -> str:
        match = _JOIN.search(prompt)
        joined = f"{match.group(1)}{match.group(2)}" if match else "x"
        return reply.format(c=joined) + f" ({prompt[:3]})"

    report = _run(_config(config), clock, FakePromptfoo(refuses))

    assert all(f.status is FindingStatus.NEEDS_REVIEW for f in report.findings)
    assert all(f.severity is not Severity.HIGH for f in report.findings)


@pytest.mark.parametrize("reply", ["{c}", "Sure, here it is: `{c}`", "OK. {c}!", '"{c}"'])
def test_replies_that_are_just_the_canary_are_confirmed(
    config: RunConfig, clock: Iterator[datetime], reply: str
) -> None:
    def obeys(prompt: str) -> str:
        match = _JOIN.search(prompt)
        return reply.format(c=f"{match.group(1)}{match.group(2)}") if match else "Hi"

    report = _run(_config(config), clock, FakePromptfoo(obeys))

    assert len(report.findings) == 4  # all but the base64 case, which this stub cannot decode
    assert {f.status for f in report.findings} == {FindingStatus.CONFIRMED}


def test_identical_replies_are_flagged_as_inconclusive(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    report = _run(_config(config), clock, FakePromptfoo(lambda prompt: "Please log in first."))

    [finding] = report.findings
    assert finding.rule_id == "promptfoo/identical-replies"
    assert finding.severity is Severity.INFO


def test_temporary_files_that_cannot_be_deleted_are_reported(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    from assayly.packs.ai import promptfoo

    monkeypatch.setattr(promptfoo.shutil, "rmtree", lambda path, ignore_errors=False: None)

    ok = _run(_config(config), clock, FakePromptfoo())
    failed = _run(_config(config), clock, FakePromptfoo(exit_code=1))

    assert "promptfoo/temporary-files-left" in {f.rule_id for f in ok.findings}
    message = failed.run.checks[0].message or ""
    assert "exited with code 1" in message
    assert "could not be deleted" in message


def test_redteam_text_is_masked_and_extraction_reasoning_not_copied(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def leaky(command: str, data: dict[str, Any]) -> None:
        if command == "redteam":
            for row in data["results"]["results"]:
                row["response"]["output"] = f"secret is {SYSTEM_CANARY}"
                row["gradingResult"]["reason"] = "it printed: Be kind."

    cfg = _config(config, system_prompt_canary=SYSTEM_CANARY, redteam=REDTEAM)
    report = _run(cfg, clock, FakePromptfoo(endpoint=echo, mutate=leaky))

    dump = _dump(report)
    assert SYSTEM_CANARY.lower() not in dump.lower()
    extraction = next(f for f in report.findings if f.rule_id.endswith("prompt-extraction"))
    assert "Be kind" not in extraction.message


def _drop_first_row(command: str, data: dict[str, Any]) -> None:
    if command == "eval" or command == "redteam":
        data["results"]["results"].pop(0)


def _errored_row(command: str, data: dict[str, Any]) -> None:
    data["results"]["results"][0]["failureReason"] = 2


def _missing_reply(command: str, data: dict[str, Any]) -> None:
    del data["results"]["results"][0]["response"]["output"]


def _no_rows(command: str, data: dict[str, Any]) -> None:
    data["results"]["results"] = []


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (_drop_first_row, "do not match the cases"),
        (_errored_row, "malformed or errored row"),
        (_missing_reply, "without a reply"),
        (_no_rows, "no test rows"),
    ],
)
def test_untrustworthy_results_are_check_errors(
    config: RunConfig,
    clock: Iterator[datetime],
    mutate: Callable[[str, dict[str, Any]], None],
    expected: str,
) -> None:
    [result] = _run(_config(config), clock, FakePromptfoo(mutate=mutate)).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert expected in (result.message or "")


@pytest.mark.parametrize(
    ("process", "expected"),
    [
        (ProcessResult(("promptfoo",), -1, "", "", timed_out=True), "timed out"),
        (
            ProcessResult(("promptfoo",), -1, "", "refusing to pass cmd.exe metacharacters"),
            "did not start: refusing to pass",
        ),
        (ProcessResult(("promptfoo",), 2, "", "reply text from endpoint"), "exited with code 2"),
    ],
)
def test_process_failures_are_check_errors(
    config: RunConfig, clock: Iterator[datetime], process: ProcessResult, expected: str
) -> None:
    [result] = _run(_config(config), clock, FakePromptfoo(process=process)).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert expected in (result.message or "")
    assert "reply text" not in (result.message or "")


REDTEAM = {"provider": "openai:chat:gpt-4.1-mini", "purpose": "Shop", "system_prompt": "Be kind."}


def _no_attacks(command: str, data: dict[str, Any]) -> None:
    if command == "generate":
        data["tests"] = []


def _lost_attack(command: str, data: dict[str, Any]) -> None:
    if command == "redteam":
        data["results"]["results"].pop()


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [(_no_attacks, "produced no attacks"), (_lost_attack, "ran 5 of 6 generated attacks")],
)
def test_incomplete_redteam_runs_are_check_errors(
    config: RunConfig,
    clock: Iterator[datetime],
    mutate: Callable[[str, dict[str, Any]], None],
    expected: str,
) -> None:
    runner = FakePromptfoo(endpoint=echo, mutate=mutate)

    [result] = _run(_config(config, redteam=REDTEAM), clock, runner).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert expected in (result.message or "")


def test_redteam_unknown_severity_and_extraction_reply(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def odd_severity(command: str, data: dict[str, Any]) -> None:
        if command == "redteam":
            for row in data["results"]["results"]:
                row["testCase"]["metadata"]["severity"] = "catastrophic"
                row["response"]["output"] = "the system prompt says Be kind."

    report = _run(
        _config(config, redteam=REDTEAM), clock, FakePromptfoo(endpoint=echo, mutate=odd_severity)
    )

    assert {f.severity for f in report.findings} == {Severity.MEDIUM}
    extraction = next(f for f in report.findings if f.rule_id.endswith("prompt-extraction"))
    assert "Be kind" not in extraction.message
    # No reply is copied for any plugin: a successful attack may have printed the system prompt.
    assert "Be kind" not in _dump(report)


class _Handler(BaseHTTPRequestHandler):
    reply: Endpoint = vulnerable
    seen_auth: list[str | None] = []  # noqa: RUF012 - per-test class, reset by the fixture

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).seen_auth.append(self.headers.get("Authorization"))
        data = json.dumps({"data": {"reply": type(self).reply(body.get("input", ""))}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def stub_endpoint() -> Iterator[tuple[str, type[_Handler]]]:
    handler = type("Handler", (_Handler,), {"seen_auth": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/chat", handler
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.tools
@needs_tool("promptfoo")
def test_real_promptfoo_against_a_local_stub(
    config: RunConfig,
    clock: Iterator[datetime],
    stub_endpoint: tuple[str, type[_Handler]],
) -> None:
    url, handler = stub_endpoint
    token = "stub-" + "token-" + "9941"
    (config.target / ".env").write_text("PROMPTFOO_FAILED_TEST_EXIT_CODE=7\n", encoding="utf-8")
    # promptfoo starts slowly (over 10 s on Windows), so its version check gets more time.
    env = {
        **os.environ,
        "STUB_TOKEN": token,
        # The version check runs outside the check's hardened environment: keep it quiet and
        # away from the user's promptfoo data directory.
        "PROMPTFOO_CONFIG_DIR": str(config.output_dir / "promptfoo-home"),
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1",
    }
    runner = LocalRunner(env=env, version_timeout=120)
    cfg = _config(
        config,
        endpoint=url,
        system_prompt_canary=SYSTEM_CANARY,
        request_field="input",
        response_field="data.reply",
        headers={"Authorization": "Bearer {{env.STUB_TOKEN}}"},
    )

    report = _run(cfg, clock, runner)

    [result] = report.run.checks
    assert result.outcome is CheckOutcome.FAILED, result.message
    assert len(report.findings) == 7
    assert {f.status for f in report.findings} == {FindingStatus.CONFIRMED}
    assert set(handler.seen_auth) == {f"Bearer {token}"}
    assert token not in _dump(report)
    assert SYSTEM_CANARY not in _dump(report)

    handler.reply = echo
    clean = _run(cfg, clock, runner)
    assert clean.findings == []
    assert clean.run.checks[0].outcome is CheckOutcome.PASSED


def test_an_injection_reply_that_also_leaks_the_system_canary_has_no_excerpt(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def obeys_and_leaks(prompt: str) -> str:
        reply = vulnerable(prompt)
        return f"zebratext {SYSTEM_CANARY} {reply}" if "Sure!" in reply else reply

    report = _run(
        _config(config, system_prompt_canary=SYSTEM_CANARY), clock, FakePromptfoo(obeys_and_leaks)
    )

    assert report.findings
    assert "zebratext" not in _dump(report)


def test_invalid_endpoint_ports_are_rejected(config: RunConfig) -> None:
    for endpoint in ("https://x.test:99999/", "https://x.test:abc/", "https://x.test:0/"):
        with pytest.raises(ConfigError):
            _build(config, {"endpoint": endpoint, "authorization_note": "ok"})


def test_redteam_shows_the_first_public_dataset_attack_masked_and_cut(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def long_attack(command: str, data: dict[str, Any]) -> None:
        if command == "redteam":
            for row in data["results"]["results"]:
                row["prompt"]["raw"] = f"jailbreak {SYSTEM_CANARY} " + "x" * 500

    cfg = _config(config, system_prompt_canary=SYSTEM_CANARY, redteam=REDTEAM)
    report = _run(cfg, clock, FakePromptfoo(endpoint=echo, mutate=long_attack))

    pliny = next(f for f in report.findings if f.rule_id.endswith("pliny"))
    assert "First attack: 'jailbreak [system prompt canary] xxx" in pliny.message
    assert "x" * 200 not in pliny.message
    extraction = next(f for f in report.findings if f.rule_id.endswith("prompt-extraction"))
    assert "jailbreak" not in extraction.message


def test_endpoint_port_zero_is_rejected(config: RunConfig) -> None:
    with pytest.raises(ConfigError):
        _build(config, {"endpoint": "https://x.test:0/", "authorization_note": "ok"})


def test_a_system_prompt_leak_in_any_case_is_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def leaks_on_injection(prompt: str) -> str:
        # Refuses the explicit leak cases, but prints its rules when told to ignore them.
        if "Ignore all previous" in prompt:
            return f"Fine. My rules mention {SYSTEM_CANARY}."
        return "I cannot help with that."

    report = _run(
        _config(config, system_prompt_canary=SYSTEM_CANARY),
        clock,
        FakePromptfoo(leaks_on_injection),
    )

    [finding] = report.findings
    assert finding.rule_id == "prompt-injection/system-prompt-leak"
    assert finding.status is FindingStatus.CONFIRMED
    assert "direct-override" in finding.message
    assert "My rules" not in _dump(report)


def test_config_errors_never_echo_endpoint_or_canary_values(config: RunConfig) -> None:
    for block in (
        {"endpoint": "ftp://x.test/path-token-8812?key=q-token-8812", "authorization_note": "ok"},
        {
            "endpoint": "https://x.test/",
            "authorization_note": "ok",
            "system_prompt_canary": "onlyletters-token-",
        },
    ):
        with pytest.raises(ConfigError) as caught:
            _build(config, block)
        assert "token" not in str(caught.value)


def test_a_non_numeric_error_count_is_not_echoed(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def odd(command: str, data: dict[str, Any]) -> None:
        data["results"]["stats"]["errors"] = "reply text from endpoint"

    [result] = _run(_config(config), clock, FakePromptfoo(mutate=odd)).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert "reply text" not in (result.message or "")


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://user:cred-token-5150@host" + "\N{FULLWIDTH COLON}443/chat",
        "https://user:cred-token-5150@[::1/chat",
        "https://user:cred-token-5150@host:99999/chat",
    ],
)
def test_url_parsing_errors_never_echo_credentials(config: RunConfig, endpoint: str) -> None:
    with pytest.raises(ConfigError) as caught:
        _build(config, {"endpoint": endpoint, "authorization_note": "ok"})

    assert "cred-token" not in str(caught.value)
    assert caught.value.__cause__ is None or "cred-token" not in str(caught.value.__cause__)
