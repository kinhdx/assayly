from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Report, Severity
from assayly.packs.app._tools import rules_dir
from assayly.packs.app.semgrep import SemgrepCheck, without_comments
from assayly.runner import LocalRunner, ProcessResult
from conftest import FakeRunner, needs_tool, run_checks, tool_path

SEMGREP = {"semgrep": "1.190.0"}
RULE_TESTS = Path(__file__).parent / "semgrep"
# Rules limited by paths.include cannot match a tests/semgrep fixture; they are covered below.
PATH_LIMITED_RULES = {
    "dotenv-client-exposed-secret",
    "dotenv-template-public-secret",
    "dotenv-client-exposed-token",
    "js-next-config-env-secret",
}
CODE = b"const app = express();\nconst k = 'sk_live_placeholder'; app.use(cors());\n"


def _write_code(target: Path, rel: str = "src/server.js", data: bytes = CODE) -> Path:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _match(path: str = "src/server.js", **assayly: Any) -> dict[str, Any]:
    """One entry of a real `semgrep scan --json` report (1.187.0), trimmed: cors() on line 2."""
    start = CODE.index(b"cors()")
    rule = {
        "id": "cors-wildcard-origin",
        "title": "CORS allows any origin",
        "severity": "medium",
        "status": "confirmed",
        **assayly,
    }
    return {
        "check_id": "rules.js-cors-wildcard-origin",
        "path": path,
        "start": {"line": 2, "col": 44, "offset": start},
        "end": {"line": 2, "col": 50, "offset": start + 6},
        "extra": {
            "message": "CORS allows requests from any origin.",
            "metadata": {
                "assayly": rule,
                "cwe": ["CWE-942"],
                "owasp": ["A05:2021"],
                "remediation": "List the trusted origins.",
            },
            "severity": "WARNING",
            "fingerprint": "requires login",
            "lines": "requires login",
        },
    }


def _report(*matches: dict[str, Any], **extra: Any) -> dict[str, Any]:
    scanned = sorted({str(m.get("path")) for m in matches})
    return {
        "results": list(matches),
        "errors": [],
        "skipped_rules": [],
        "paths": {"scanned": scanned},
        **extra,
    }


def _runner(payload: object, returncode: int = 0) -> FakeRunner:
    stdout = payload if isinstance(payload, str) else json.dumps(payload)
    result = ProcessResult(("semgrep",), returncode, stdout, "")
    return FakeRunner(installed=SEMGREP, outputs={"semgrep": result})


def test_present_pattern_is_confirmed_with_only_the_matched_code(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write_code(config.target)

    [finding] = run_checks(config, clock, _runner(_report(_match())), SemgrepCheck()).findings

    assert finding.status is FindingStatus.CONFIRMED
    assert finding.severity is Severity.MEDIUM
    assert finding.rule_id == "cors-wildcard-origin"
    # The credential on the same line is not part of the match, so it is never stored.
    assert finding.evidence[0].snippet == "cors()"
    assert "sk_live" not in finding.model_dump_json()
    assert [(c.taxonomy, c.taxonomy_version, c.id) for c in finding.classifications] == [
        ("CWE", "5.0", "CWE-942"),
        ("OWASP Top 10", "2021", "A05:2021"),
    ]


def test_redacted_rules_never_store_a_snippet(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write_code(config.target)

    report = run_checks(config, clock, _runner(_report(_match(redact=True))), SemgrepCheck())

    [finding] = report.findings
    assert finding.evidence[0].snippet is None
    assert "cors()" not in finding.model_dump_json()


def test_confirmed_matches_in_test_code_need_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write_code(config.target, "tests/server.test.js")

    report = run_checks(
        config, clock, _runner(_report(_match("tests/server.test.js"))), SemgrepCheck()
    )

    [finding] = report.findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert "test code" in finding.message


@pytest.mark.parametrize(
    ("path", "severity"), [("tests/server.test.js", Severity.LOW), ("src/server.js", Severity.HIGH)]
)
def test_a_rule_can_lower_its_severity_in_test_code(
    config: RunConfig, clock: Iterator[datetime], path: str, severity: Severity
) -> None:
    _write_code(config.target, path)
    match = _match(path, status="needs_review", severity="high", test_severity="low")

    [finding] = run_checks(config, clock, _runner(_report(match)), SemgrepCheck()).findings

    assert finding.severity is severity
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert ("test code" in finding.message) is (severity is Severity.LOW)


@pytest.mark.parametrize(
    ("code", "reported"),
    [
        (b"app.post('/login', h);\n", True),
        (b"app.post('/login', h);\n// TODO: add a rate limiter\n", True),
        (b"app.post('/login', h);\n/* limiter later */\n", True),
        (b"const limiter = rateLimit({});\napp.post('/login', limiter, h);\n", False),
    ],
    ids=["absent", "line-comment", "block-comment", "present"],
)
def test_absence_rules_ignore_controls_mentioned_only_in_comments(
    config: RunConfig, clock: Iterator[datetime], code: bytes, reported: bool
) -> None:
    _write_code(config.target, "src/auth.js", code)
    match = _match(
        "src/auth.js",
        id="missing-rate-limit",
        status="needs_review",
        unless_file_matches="(?i)limiter",
    )

    findings = run_checks(config, clock, _runner(_report(match)), SemgrepCheck()).findings

    assert bool(findings) is reported
    assert all(f.status is FindingStatus.NEEDS_REVIEW and not f.evidence for f in findings)


@pytest.mark.parametrize(
    ("text", "suffix", "expected"),
    [
        (
            "const u = 'https://example.com'; // csrf\nx();",
            ".js",
            "const u = 'https://example.com'; \nx();",
        ),
        ("app.post('/login', h);// limiter later\n", ".js", "app.post('/login', h);\n"),
        ("/* helmet\n */ x();", ".js", "\n x();"),
        ("const s = `a // b`; y(); /* c */", ".js", "const s = `a // b`; y(); "),
        ('t = "# not a comment"  # limiter\n', ".py", 't = "# not a comment"  \n'),
        ("x = 1# limiter later\n", ".py", "x = 1\n"),
        ('s = """a # b"""\n', ".py", 's = """a # b"""\n'),
    ],
)
def test_comment_removal_respects_strings(text: str, suffix: str, expected: str) -> None:
    assert without_comments(text, suffix) == expected


def test_scan_ignores_the_targets_suppressions_and_stays_local(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    runner = _runner(_report())

    run_checks(config, clock, runner, SemgrepCheck())

    [(args, cwd, _)] = runner.calls
    assert cwd == config.target
    for flag in (
        "--disable-nosem",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        "--metrics=off",
        "--oss-only",
    ):
        assert flag in args
    assert args[args.index("--max-target-bytes") + 1] == "0"
    # A rule timeout fails the check, so the per-rule limit leaves room for large files.
    assert int(args[args.index("--timeout") + 1]) >= 30
    # One job: parallel jobs drop taint matches from run to run.
    assert args[args.index("--jobs") + 1] == "1"
    rules = Path(args[args.index("--config") + 1])
    assert rules.is_dir()
    assert not rules.is_relative_to(config.target)
    excluded = [args[i + 1] for i, arg in enumerate(args) if arg == "--exclude"]
    assert {"node_modules", "vendor", ".venv"} <= set(excluded)


@pytest.mark.skipif(sys.platform != "win32", reason="junctions exist only on Windows")
def test_junctions_are_excluded_from_the_scan(
    config: RunConfig, clock: Iterator[datetime], tmp_path: Path
) -> None:
    import _winapi  # type: ignore[import-not-found]

    outside = tmp_path / "outside"
    outside.mkdir()
    _winapi.CreateJunction(str(outside), str(config.target / "src" / "linked"))
    runner = _runner(_report())

    run_checks(config, clock, runner, SemgrepCheck())

    [(args, _, _)] = runner.calls
    assert "/src/linked" in [args[i + 1] for i, arg in enumerate(args) if arg == "--exclude"]


def test_files_semgrep_could_not_parse_are_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # Semgrep prints paths with the platform's separator.
    error = {
        "code": 3,
        "level": "warn",
        "type": "Syntax error",
        "path": os.path.join("src", "app.txt"),
        "message": "x",
    }

    report = run_checks(config, clock, _runner(_report(errors=[error])), SemgrepCheck())

    [finding] = report.findings
    assert finding.rule_id == "semgrep-files-not-analysed"
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert [loc.path for loc in finding.locations] == ["src/app.txt"]


@pytest.mark.parametrize(
    ("runner", "message"),
    [
        (_runner("", returncode=2), "exited with code 2"),
        (_runner("{not json"), "invalid JSON"),
        (_runner({"errors": []}), "no results list"),
        (_runner(_report(skipped_rules=[{"rule_id": "x"}])), "skipped rules"),
        (_runner(_report(errors=[{"message": "rule parse error"}])), "rule parse error"),
        (
            _runner(_report(errors=[{"type": "Syntax error", "path": "../x.js", "message": "e"}])),
            "error outside",
        ),
        # A rule that timed out on a file did not analyse it: the scan is incomplete.
        (
            _runner(_report(errors=[{"type": "Timeout", "path": "app.py", "message": "t"}])),
            "Timeout",
        ),
        (_runner(_report(errors=[{"path": "app.py", "message": "t"}])), "unknown"),
        (_runner(_report(_match(path="../outside.js"))), "outside the target"),
        (_runner(_report(paths={})), "no list of scanned paths"),
    ],
)
def test_unusable_tool_output_is_an_error_not_a_pass(
    config: RunConfig, clock: Iterator[datetime], runner: FakeRunner, message: str
) -> None:
    [result] = run_checks(config, clock, runner, SemgrepCheck()).run.checks

    assert result.outcome is CheckOutcome.ERROR
    assert message in (result.message or "")


def test_rules_without_assayly_metadata_are_rejected(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    foreign = _match()
    del foreign["extra"]["metadata"]["assayly"]

    [result] = run_checks(config, clock, _runner(_report(foreign)), SemgrepCheck()).run.checks

    assert result.outcome is CheckOutcome.ERROR


def test_clean_scan_passes(config: RunConfig, clock: Iterator[datetime]) -> None:
    report = run_checks(config, clock, _runner(_report()), SemgrepCheck())

    assert report.run.checks[0].outcome is CheckOutcome.PASSED
    assert report.run.checks[0].inputs == 0  # no file any rule applies to


def test_files_semgrep_scanned_are_the_check_inputs(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    scanned = {"scanned": ["src/app.txt", "./clean.txt", "../elsewhere.py"]}
    report = run_checks(config, clock, _runner(_report(paths=scanned)), SemgrepCheck())

    assert report.run.checks[0].inputs == 2  # a path outside the target is not counted
    assert report.run.coverage is not None
    assert [(t.type, t.read, t.read_by) for t in report.run.coverage.file_types] == [
        (".txt", 2, ["app.semgrep"])
    ]


def _shipped_rules() -> list[tuple[str, dict[str, Any]]]:
    with rules_dir() as rules:
        return [
            (path.stem, rule)
            for path in sorted(rules.glob("*.yaml"))
            for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
        ]


def test_every_shipped_rule_carries_assayly_metadata() -> None:
    rules = _shipped_rules()
    assert rules
    for stem, rule in rules:
        meta = rule["metadata"]["assayly"]
        assert rule["id"].startswith(f"{stem.split('-')[0]}-"), rule["id"]
        assert meta["status"] in {"confirmed", "needs_review"}
        Severity(meta["severity"])
        assert rule["metadata"]["cwe"], rule["id"]
        if "name" in meta:  # shown in the evidence only confirmed matches carry
            assert meta.get("redact") and meta["status"] == "confirmed", rule["id"]
            assert re.fullmatch(r"\$[A-Z_]+", meta["name"]), rule["id"]
            # Bound by the rule: a metavariable in its patterns or a named group in its regex.
            text = yaml.safe_dump({k: v for k, v in rule.items() if k != "metadata"})
            assert meta["name"] in text or f"(?P<{meta['name'][1:]}>" in text, rule["id"]
    # Semgrep merges results of rules that share an id, even across files, and silently loses
    # matches; every id must be unique.
    ids = [rule["id"] for _, rule in rules]
    assert len(ids) == len(set(ids))


def test_every_rule_has_triggering_and_clean_fixtures() -> None:
    text = "\n".join(p.read_text(encoding="utf-8") for p in RULE_TESTS.iterdir())
    annotated = re.findall(r"(ruleid|ok): ([\w, -]+)", text)
    seen = {(kind, rid.strip()) for kind, ids in annotated for rid in ids.split(",")}
    for _, rule in _shipped_rules():
        if rule["id"] in PATH_LIMITED_RULES:
            continue
        assert ("ruleid", rule["id"]) in seen, f"no triggering fixture for {rule['id']}"
        assert ("ok", rule["id"]) in seen, f"no clean fixture for {rule['id']}"


# Output of a semgrep --test run that a load spike or a settings-file race can cause.
_TRANSIENT = ("produced errors", "Found rule id mismatch")


@pytest.mark.tools
@needs_tool("semgrep")
def test_rule_fixtures_pass_semgrep_test() -> None:
    """Runs `semgrep --test`: every ruleid/ok annotation in tests/semgrep must hold."""
    semgrep = tool_path("semgrep") or "semgrep"
    with rules_dir() as rules:
        # Retried: semgrep --test can race on its settings file on Windows, and it scans with
        # Semgrep's 5 s default timeout whatever `--timeout` says (1.187 passes none to the scan).
        # On a busy machine the large generated CORS rules then report nothing, which semgrep
        # calls a rule id mismatch. A real mismatch or error comes back on every try.
        for _ in range(6):
            proc = subprocess.run(  # noqa: S603 - fixed tool and arguments
                [
                    semgrep,
                    "--test",
                    # As in the check, for a Semgrep that applies it in test mode.
                    "--timeout",
                    "30",
                    "--metrics=off",
                    "--disable-version-check",
                    "--config",
                    str(rules),
                    str(RULE_TESTS),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if not any(t in proc.stdout + proc.stderr for t in _TRANSIENT):
                break
    output = proc.stdout + proc.stderr
    assert proc.returncode == 0, output
    assert "All tests passed" in output, output
    assert "produced errors" not in output, output


def _real(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, LocalRunner(env=dict(os.environ)), SemgrepCheck())


@pytest.mark.tools
@needs_tool("semgrep")
def test_real_semgrep_cannot_be_silenced_by_the_target(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    web = config.target / "web"
    web.mkdir()
    (web / "server.js").write_text(
        'const app = express();\napp.use(cors({ origin: "*" })); // nosemgrep\n', encoding="utf-8"
    )
    (web / "secure.js").write_text("const app = express();\napp.use(helmet());\n", encoding="utf-8")
    (web / "big.js").write_text("// " + "x" * 1_100_000 + "\napp.use(cors());\n", encoding="utf-8")
    (config.target / ".semgrepignore").write_text("web/\n", encoding="utf-8")
    (config.target / ".gitignore").write_text("web/\n", encoding="utf-8")

    report = _real(config, clock)

    assert report.run.checks[0].outcome is CheckOutcome.FAILED, report.run.checks[0].message
    found = {(f.rule_id, f.locations[0].path, f.status) for f in report.findings}
    assert ("cors-wildcard-origin", "web/server.js", FindingStatus.CONFIRMED) in found
    assert ("cors-wildcard-origin", "web/big.js", FindingStatus.CONFIRMED) in found
    assert ("missing-security-headers", "web/server.js", FindingStatus.NEEDS_REVIEW) in found
    assert not any(f.locations[0].path == "web/secure.js" for f in report.findings)


@pytest.mark.tools
@needs_tool("semgrep")
def test_real_semgrep_scans_long_handler_bodies(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # About 50 KB of handler code, with strings, comments and templates, before the write.
    lines = [f'  const v{n} = "x" + req.body.f{n}; // step {n}' for n in range(1200)]
    lines += [f'  const t{n} = `${{req.body["f{n}"]}}`;' for n in range(100)]
    body = "\n".join(lines)
    handler = f"{{\n{body}\n  await Post.create(req.body);\n}}"
    (config.target / "routes.js").write_text(
        f'app.post("/import", async (req, res) => {handler});\n', encoding="utf-8"
    )

    report = _real(config, clock)

    assert [(f.rule_id, f.locations[0].start_line) for f in report.findings] == [
        ("missing-authorization", 1)
    ]


@pytest.mark.tools
@needs_tool("semgrep")
def test_real_semgrep_reports_dotenv_and_next_config_exposure_without_values(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    value = "placeholder-value-never-stored"
    (config.target / ".env.local").write_text(
        f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={value}\nNEXT_PUBLIC_ENABLE_PASSWORD_LOGIN=true\n"
        "NEXT_PUBLIC_SECRET= # supplied by the deployment\nNEXT_PUBLIC_MAPS_API_KEY=abc\n"
        'NEXT_PUBLIC_CLIENT_SECRET=""\nNEXT_PUBLIC_ADMIN_PASSWORD=\'\'\nNEXT_PUBLIC_API_TOKEN=""\n'
        'NEXT_PUBLIC_JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\nplaceholder\n'
        '-----END PRIVATE KEY-----"\n'
        # Only blanks, or empty backticks: still a template.
        'NEXT_PUBLIC_DB_PASSWORD="   "\nNEXT_PUBLIC_SESSION_SECRET=``\n'
        f"NEXT_PUBLIC_AWS_SECRET_ACCESS_KEY={value}\n"
        # A line inside another variable's multi-line value is not an assignment.
        'DESCRIPTION="example settings:\nNEXT_PUBLIC_ADMIN_PASSWORD=example\n"\n',
        encoding="utf-8",
    )
    (config.target / ".env.example").write_text(
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=x\nSTRIPE_SECRET_KEY=x\nNEXT_PUBLIC_DB_PASSWORD=changeme\n",
        encoding="utf-8",
    )
    # Other template spellings are templates too.
    (config.target / ".env.local.example").write_text(
        "NEXT_PUBLIC_JWT_SECRET=changeme\n", encoding="utf-8"
    )
    (config.target / "next.config.js").write_text(
        "module.exports = { env: { STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY, "
        "APP_NAME: 'demo', ADMIN_PASSWORD: '', JWT_SECRET: undefined, DB_PASSWORD: null } };\n"
        # Spreads may override the value, so it is unresolved.
        "const publicEnv = { ADMIN_PASSWORD: '' };\n"
        "module.exports = { env: { ADMIN_PASSWORD: 'server-only', ...publicEnv } };\n"
        "module.exports = { env: { JWT_SECRET: 'server-only' }, ...overrides };\n"
        # Objects that are not the exported configuration are not inlined.
        "const shared = { env: { SESSION_SECRET: 'x' } };\n"
        "module.exports = { serverRuntimeConfig: { env: { DB_PASSWORD: 'x' } } };\n"
        # Nested wrappers around a configuration declared first.
        "let wrapped = { env: { DB_PASSWORD: process.env.DB_PASSWORD } };\n"
        "export default withSentryConfig(withBundleAnalyzer(wrapped), {});\n"
        # A configuration reassigned before the export does not export these values.
        "let replaced = { env: { ADMIN_PASSWORD: 'server-only' } };\nreplaced = {};\n"
        "module.exports = replaced;\n"
        "const emptied = { env: { DB_PASSWORD: 'server-only' } };\n"
        "emptied.env.DB_PASSWORD = '';\nmodule.exports = emptied;\n"
        # A wrapper's own options are not the exported configuration; a curried wrapper's
        # configuration is.
        "module.exports = withOptions({}, { env: { ADMIN_PASSWORD: 'server-only' } });\n"
        "module.exports = withBundleAnalyzer({ enabled: true })({ env: { JWT_SECRET: 'x' } });\n",
        encoding="utf-8",
    )
    (config.target / "server.js").write_text(
        'const directive = "use client";\nconst key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n',
        encoding="utf-8",
    )

    report = _real(config, clock)

    exposed = sorted(
        (f.locations[0].path, f.locations[0].start_line, f.status)
        for f in report.findings
        if f.rule_id == "client-exposed-secret"
    )
    confirmed, review = FindingStatus.CONFIRMED, FindingStatus.NEEDS_REVIEW
    assert exposed == [
        (".env.example", 3, review),
        (".env.local", 1, confirmed),
        (".env.local", 8, confirmed),
        (".env.local", 13, confirmed),
        (".env.local.example", 1, review),
        ("next.config.js", 1, confirmed),
        ("next.config.js", 7, confirmed),
        ("next.config.js", 16, confirmed),
    ]
    tokens = [
        (f.locations[0].path, f.locations[0].start_line, f.status)
        for f in report.findings
        if f.rule_id == "client-exposed-token"
    ]
    assert tokens == [(".env.local", 4, FindingStatus.NEEDS_REVIEW)]
    assert not any(f.rule_id == "service-role-key-in-client-code" for f in report.findings)
    assert value not in report.model_dump_json()
    assert "assayly-name" not in report.model_dump_json()
    assert all(not e.snippet for f in report.findings for e in f.evidence)
    # The variable names, never the values, tell the matches in one file apart.
    described = {
        (f.locations[0].path, f.locations[0].start_line): f.evidence[0].description
        for f in report.findings
        if f.rule_id == "client-exposed-secret" and f.status is confirmed
    }
    assert " NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY at " in described[(".env.local", 1)]
    assert " STRIPE_SECRET_KEY at " in described[("next.config.js", 1)]


@pytest.mark.tools
@needs_tool("semgrep")
def test_real_semgrep_on_a_clean_target_passes(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    report = _real(config, clock)

    assert report.run.checks[0].outcome is CheckOutcome.PASSED, report.run.checks[0].message


def test_generated_python_cors_rules_are_up_to_date() -> None:
    import importlib.util

    script = Path(__file__).parents[1] / "scripts" / "generate_py_cors_rules.py"
    spec = importlib.util.spec_from_file_location("generate_py_cors_rules", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.OUT.read_text(encoding="utf-8") == module.render(), (
        "run: uv run python scripts/generate_py_cors_rules.py"
    )


def test_generated_js_authorization_regex_is_up_to_date() -> None:
    import importlib.util

    script = Path(__file__).parents[1] / "scripts" / "generate_js_auth_regex.py"
    spec = importlib.util.spec_from_file_location("generate_js_auth_regex", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    current = module.OUT.read_text(encoding="utf-8")
    assert current == module.render(current), "run: uv run python scripts/generate_js_auth_regex.py"


@pytest.mark.parametrize(
    ("tail", "name"),
    [
        ("NEXT_PUBLIC_DB_PASSWORD]", "NEXT_PUBLIC_DB_PASSWORD"),
        ("'STRIPE_SECRET_KEY']", "STRIPE_SECRET_KEY"),  # a quoted key, as Semgrep binds it
        ("a = 'x']", None),  # not a name
        ("Ab12Cd34Ef56Gh78Ij90]", None),  # a token
        ("$NAME]", None),  # the metavariable is not bound: Semgrep leaves it as written
        ("NAME_SECRET", None),  # no closing bracket
        ("a]\nb]", None),  # several lines
    ],
)
def test_redacted_matches_keep_only_the_name_their_rule_points_to(
    config: RunConfig, clock: Iterator[datetime], tail: str, name: str | None
) -> None:
    # Semgrep's JSON has no metavariable bindings: they are interpolated into the message only.
    _write_code(config.target)
    match = _match(redact=True, name="$NAME")
    match["extra"]["message"] = f"Exposed. [assayly-name: {tail}"

    [finding] = run_checks(config, clock, _runner(_report(match)), SemgrepCheck()).findings

    shown = finding.evidence[0].description.split(" matched ")[1]
    assert shown.startswith(f"{name} at " if name else "at "), shown
    assert finding.evidence[0].snippet is None
    # The marker and whatever Semgrep bound in it never reach the message.
    assert finding.message == "Exposed. (src/server.js)"


def test_the_name_marker_is_cut_from_every_message(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # Unconfirmed, or without `name` in the rule: no name is shown, and the bound text is dropped.
    _write_code(config.target)
    review = _match(redact=True, name="$NAME", status="needs_review")
    unnamed = _match(redact=True)
    for match in (review, unnamed):
        match["extra"]["message"] = "Exposed. [assayly-name: NEXT_PUBLIC_DB_PASSWORD]"

    findings = run_checks(config, clock, _runner(_report(review, unnamed)), SemgrepCheck()).findings

    assert [f.message for f in findings] == ["Exposed. (src/server.js)"] * 2
    assert all("NEXT_PUBLIC" not in e.description for f in findings for e in f.evidence)


def test_rules_with_a_name_end_their_message_with_its_marker() -> None:
    import yaml

    rules_dir = Path(__file__).parents[1] / "src" / "assayly" / "packs" / "app" / "rules"
    named = [
        rule
        for path in sorted(rules_dir.glob("*.yaml"))
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
        if rule["metadata"]["assayly"].get("name")
    ]
    assert named
    for rule in named:
        wanted = rule["metadata"]["assayly"]["name"]
        assert rule["metadata"]["assayly"].get("redact"), rule["id"]
        assert rule["message"].endswith(f" [assayly-name: {wanted}]"), rule["id"]
        assert rule["message"].count("[assayly-name: ") == 1, rule["id"]
