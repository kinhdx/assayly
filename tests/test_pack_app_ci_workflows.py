from __future__ import annotations

import time
import tracemalloc
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from assayly.checks import declared_rules
from assayly.config import RunConfig
from assayly.models import FindingStatus, Report, Severity
from assayly.packs.app.ci_workflows import CiWorkflowsCheck, is_workflow, load_rules
from conftest import FakeRunner, run_checks

CONFIRMED, REVIEW = FindingStatus.CONFIRMED, FindingStatus.NEEDS_REVIEW
WF = ".github/workflows/ci.yml"
SHA = "0123456789abcdef0123456789abcdef01234567"

# A hardened workflow: read-only token, timeouts, GitHub's own actions by tag, others by SHA.
CLEAN = f"""\
on: [push, pull_request]
permissions:
  contents: read
env:
  TOKEN: ${{{{ secrets.NPM_TOKEN }}}}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: ${{{{ inputs.minutes }}}}
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/init@v3
      - uses: astral-sh/setup-uv@{SHA}  # v6
        with:
          token: ${{{{ secrets.NPM_TOKEN }}}}
      - uses: ./local-action
      - uses: docker://alpine:3.20
      - run: make test
  call-local:
    uses: ./.github/workflows/reusable.yml
    secrets: inherit
  call-pinned:
    uses: acme/shared/.github/workflows/deploy.yml@{SHA}
    secrets: inherit
"""


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), CiWorkflowsCheck())


def _found(report: Report) -> list[tuple[str, int | None, FindingStatus]]:
    return sorted((f.rule_id, f.locations[0].start_line, f.status) for f in report.findings)


def _rules(text: str, config: RunConfig, clock: Iterator[datetime]) -> list[str]:
    _write(config.target, WF, text)
    return sorted(f.rule_id for f in _run(config, clock).findings)


def test_a_hardened_workflow_gives_nothing(config: RunConfig, clock: Iterator[datetime]) -> None:
    assert _rules(CLEAN, config, clock) == []


# --- pinning and secrets ------------------------------------------------------------------------


UNPINNED = """\
on: push
permissions: {}
env:
  SHARED: ${{ secrets.SHARED_KEY }}
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    env:
      JOB: ${{ secrets["JOB_KEY"] }}
    steps:
      - uses: acme/deploy@v1
        with:
          key: ${{ secrets.DEPLOY_KEY }}
      - uses: acme/deploy@v1
      - uses: acme/lint/sub/path@main
  b:
    uses: acme/shared/.github/workflows/release.yml@v2
    secrets: inherit
  c:
    uses: acme/shared/.github/workflows/build.yml@v2
    with:
      payload: ${{ toJSON(secrets) }}
"""


def test_unpinned_actions_and_secrets_given_to_them(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, WF, UNPINNED)
    report = _run(config, clock)
    assert _found(report) == [
        ("ci-action-unpinned", 12, CONFIRMED),
        ("ci-action-unpinned", 16, CONFIRMED),
        ("ci-action-unpinned", 18, CONFIRMED),
        ("ci-action-unpinned", 21, CONFIRMED),
        ("ci-secret-to-unpinned-action", 12, CONFIRMED),
        ("ci-secret-to-unpinned-action", 15, CONFIRMED),  # job and workflow env reach it
        ("ci-secret-to-unpinned-action", 16, CONFIRMED),
        ("ci-secret-to-unpinned-action", 18, CONFIRMED),
        ("ci-secret-to-unpinned-action", 21, CONFIRMED),
    ]
    by_line = {(f.rule_id, f.locations[0].start_line): f for f in report.findings}
    first = by_line[("ci-action-unpinned", 12)]
    assert "'acme/deploy@v1'" in first.message and "1 more line" in first.message
    assert first.severity is Severity.MEDIUM
    assert {c.id for c in first.classifications} == {"CWE-829"}
    assert "reusable workflow" in by_line[("ci-action-unpinned", 18)].message
    secret = by_line[("ci-secret-to-unpinned-action", 12)]
    assert secret.severity is Severity.HIGH
    assert "DEPLOY_KEY, JOB_KEY, SHARED_KEY" in secret.message
    assert "all secrets" in by_line[("ci-secret-to-unpinned-action", 18)].message
    assert "all secrets" in by_line[("ci-secret-to-unpinned-action", 21)].message
    # Names only, never a value.
    assert all("${{" not in f.message for f in report.findings)


def test_a_lockfile_turns_step_actions_to_review_but_not_reusable_workflows(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, WF, UNPINNED)
    _write(config.target, ".github/workflows/actions.lock", "workflows: {}\n")
    found = _found(_run(config, clock))
    statuses = {(rule, line): status for rule, line, status in found}
    assert statuses[("ci-action-unpinned", 12)] is REVIEW
    assert statuses[("ci-action-unpinned", 16)] is REVIEW
    assert statuses[("ci-action-unpinned", 18)] is CONFIRMED  # a reusable workflow call
    assert statuses[("ci-secret-to-unpinned-action", 12)] is REVIEW
    assert statuses[("ci-secret-to-unpinned-action", 18)] is CONFIRMED


@pytest.mark.parametrize(
    ("uses", "unpinned"),
    [
        ("acme/deploy@v1", True),
        ("acme/deploy@main", True),
        ("acme/deploy@1a2b3c4", True),  # a short SHA is a ref name, not a pin
        (f"acme/deploy@{SHA}", False),
        (f"acme/deploy@{SHA.upper()}", True),  # not how GitHub writes a SHA: a ref name
        ("Actions/checkout@v4", False),
        ("actions/checkout@v4", False),
        ("github/codeql-action/analyze@v3", False),
        ("./.github/actions/setup", False),
        ("docker://ghcr.io/acme/tool:1", False),
        ("docker://ghcr.io/acme/tool@sha256:" + "a" * 64, False),
        ("docker://ghcr.io/acme/tool:1@sha256:abc", False),
        ("acme/deploy", False),  # no ref: not a valid remote action
    ],
)
def test_what_counts_as_unpinned(
    uses: str, unpinned: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = f"""\
on: push
permissions: read-all
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: {uses}
"""
    assert _rules(text, config, clock) == (["ci-action-unpinned"] if unpinned else [])


# --- permissions --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("top", "jobs", "expected"),
    [
        ("permissions: write-all", ["", ""], ["ci-permissions-write-all"]),
        # Every job sets its own: the top-level value is not used.
        (
            "permissions: write-all",
            ["permissions: {}", "permissions:\n      contents: read"],
            [],
        ),
        ("", ["permissions: write-all", "permissions: read-all"], ["ci-permissions-write-all"]),
        ("", ["permissions: {}", ""], ["ci-permissions-default"]),
        ("", ["", ""], ["ci-permissions-default"]),
        ("permissions: {}", ["", ""], []),
        ("permissions: read-all", ["", ""], []),
        ("permissions:\n  contents: write", ["", ""], []),
    ],
)
def test_token_permissions(
    top: str, jobs: list[str], expected: list[str], config: RunConfig, clock: Iterator[datetime]
) -> None:
    body = "".join(
        f"  j{i}:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n"
        + (f"    {perms}\n" if perms else "")
        + "    steps:\n      - run: make\n"
        for i, perms in enumerate(jobs)
    )
    text = f"on: push\n{top}\njobs:\n{body}"
    assert _rules(text, config, clock) == expected


def test_permission_messages(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = """\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps: [{run: make}]
  release:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: write-all
    steps: [{run: make release}]
"""
    _write(config.target, WF, text)
    report = _run(config, clock)
    assert _found(report) == [
        ("ci-permissions-default", 3, REVIEW),
        ("ci-permissions-write-all", 10, CONFIRMED),
    ]
    default = next(f for f in report.findings if f.rule_id == "ci-permissions-default")
    assert "job(s) build get the default" in default.message
    write_all = next(f for f in report.findings if f.rule_id == "ci-permissions-write-all")
    assert "job(s) release" in write_all.message
    assert {c.id for c in write_all.classifications} == {"CWE-250"}


# --- pull request code under privileged triggers ------------------------------------------------


def _checkout_workflow(trigger: str, uses: str, inputs: str) -> str:
    return f"""\
on:
  {trigger}:
    types: [opened]
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: {uses}
        with:
{inputs}
      - run: npm test
"""


HEAD_SHA = "          ref: ${{ github.event.pull_request.head.sha }}"
MERGE_REF = "          ref: refs/pull/${{ github.event.pull_request.number }}/merge"
FORK_REPO = "          repository: ${{ github.event.pull_request.head.repo.full_name }}"
HEAD_REF = "          ref: ${{ github.head_ref }}"
ALLOW = "          allow-unsafe-pr-checkout: true"


@pytest.mark.parametrize(
    ("trigger", "uses", "inputs", "expected"),
    [
        ("pull_request_target", "actions/checkout@v4", HEAD_SHA, CONFIRMED),
        ("pull_request_target", "actions/checkout@v6.0.2", MERGE_REF, CONFIRMED),
        ("pull_request_target", "actions/checkout@v5", FORK_REPO, CONFIRMED),
        # A pattern the page does not name, a version that cannot be read: review.
        ("pull_request_target", "actions/checkout@v4", HEAD_REF, REVIEW),
        ("pull_request_target", f"actions/checkout@{SHA}", HEAD_SHA, REVIEW),
        ("pull_request_target", "actions/checkout@main", HEAD_SHA, REVIEW),
        # Too many digits to be a version, and too many to turn into an int.
        ("pull_request_target", "actions/checkout@v" + "9" * 5000, HEAD_SHA, REVIEW),
        (
            "workflow_run",
            "actions/checkout@v4",
            "          ref: ${{ github.event.workflow_run.head_sha }}",
            REVIEW,
        ),
        # checkout v7 refuses fork code on these triggers unless the input allows it.
        ("pull_request_target", "actions/checkout@v7", HEAD_SHA, None),
        ("pull_request_target", "actions/checkout@v7.0.1", HEAD_SHA, None),
        ("pull_request_target", "actions/checkout@v7", f"{HEAD_SHA}\n{ALLOW}", CONFIRMED),
        ("pull_request_target", f"actions/checkout@{SHA}", f"{HEAD_SHA}\n{ALLOW}", CONFIRMED),
        ("pull_request_target", "actions/checkout@v7", f"{HEAD_REF}\n{ALLOW}", REVIEW),
        # The base branch, or another trigger: nothing.
        ("pull_request_target", "actions/checkout@v4", "          fetch-depth: 0", None),
        ("pull_request", "actions/checkout@v4", HEAD_SHA, None),
    ],
)
def test_untrusted_checkout(
    trigger: str,
    uses: str,
    inputs: str,
    expected: FindingStatus | None,
    config: RunConfig,
    clock: Iterator[datetime],
) -> None:
    _write(config.target, WF, _checkout_workflow(trigger, uses, inputs))
    found = [f for f in _run(config, clock).findings if f.rule_id == "ci-untrusted-checkout"]
    assert [f.status for f in found] == ([] if expected is None else [expected])
    if found:
        assert found[0].locations[0].start_line == 11
        assert found[0].severity is Severity.HIGH


@pytest.mark.parametrize(
    ("on", "run", "expected"),
    [
        ("pull_request_target", "gh pr checkout ${{ github.event.number }}", 1),
        ("[push, pull_request_target]", "git fetch origin pull/1/head && make", 1),
        ("pull_request_target", "git fetch origin main", 0),
        ("pull_request", "gh pr checkout 1", 0),
    ],
)
def test_pull_request_code_fetched_by_commands_is_for_review(
    on: str, run: str, expected: int, config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = f"""\
on: {on}
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: {run}
"""
    _write(config.target, WF, text)
    found = [f for f in _run(config, clock).findings if f.rule_id == "ci-untrusted-checkout"]
    assert len(found) == expected
    assert all(f.status is REVIEW for f in found)


# --- timeouts -----------------------------------------------------------------------------------


def test_jobs_without_timeout_are_reported_once_per_file(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = """\
on: push
permissions: {}
jobs:
  one:
    runs-on: ubuntu-latest
    steps: [{run: a}]
  two:
    runs-on: ubuntu-latest
    steps: [{run: b}]
  timed:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps: [{run: c}]
  call:
    uses: ./.github/workflows/reusable.yml
"""
    _write(config.target, WF, text)
    report = _run(config, clock)
    assert _found(report) == [("ci-job-no-timeout", 4, CONFIRMED)]
    finding = report.findings[0]
    assert "job(s) one, two set no" in finding.message
    assert "360 minutes" in finding.message
    assert finding.severity is Severity.LOW


# --- files --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rel", "expected"),
    [
        (".github/workflows/ci.yml", True),
        (".github/workflows/release.yaml", True),
        ("services/api/.github/workflows/ci.yml", True),
        (".github/workflows/actions.lock", False),
        (".github/workflows/sub/ci.yml", False),
        (".github/ci.yml", False),
        ("workflows/ci.yml", False),
    ],
)
def test_workflow_files(rel: str, expected: bool) -> None:
    assert is_workflow(rel, load_rules()["files"]) is expected


@pytest.mark.parametrize(
    "text",
    [
        "on: [push\n",  # not YAML
        "- a\n- b\n",  # not a mapping
        "",
        "a: &a [*a, *a]\n",  # an anchor that refers to itself
        "on: push\n---\non: pull_request\n",  # two documents
    ],
)
def test_unreadable_files_are_a_coverage_gap(
    text: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    assert _rules(text, config, clock) == ["ci-workflow-unreadable"]


def test_alias_fan_out_is_rejected_quickly(config: RunConfig, clock: Iterator[datetime]) -> None:
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]" for i in range(1, 9)]
    lines += ["jobs:", "  j:", "    steps: *a8"]
    started = time.perf_counter()
    assert _rules("\n".join(lines) + "\n", config, clock) == ["ci-workflow-unreadable"]
    assert time.perf_counter() - started < 2


def test_large_workflows_read_in_linear_time(config: RunConfig, clock: Iterator[datetime]) -> None:
    steps = "".join(f"      - uses: acme/a{i}@v1\n" for i in range(5000))
    head = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 5\n"
    text = f"{head}    steps:\n{steps}"
    started = time.perf_counter()
    assert len(_rules(text, config, clock)) == 5000
    assert time.perf_counter() - started < 10


def test_rules_are_mapped() -> None:
    mapped = {r.match for r in declared_rules("assayly.packs.app", "app.ci-workflows")[0]}
    assert mapped == {
        "ci-workflow-unreadable",
        "ci-action-unpinned",
        "ci-secret-to-unpinned-action",
        "ci-untrusted-checkout",
        "ci-permissions-write-all",
        "ci-permissions-default",
        "ci-job-no-timeout",
    }
    rules = load_rules()
    assert set(rules["sources"]) >= {"secure-use", "workflow-syntax", "pull-request-target"}


# --- hostile and odd inputs ---------------------------------------------------------------------


def test_deep_nesting_is_unreadable_not_a_crash(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target, ".github/workflows/deep.yml", "on: push\njobs: " + "[" * 3000 + "]" * 3000
    )
    _write(config.target, WF, "on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n")
    assert sorted(f.rule_id for f in _run(config, clock).findings) == [
        "ci-job-no-timeout",
        "ci-permissions-default",
        "ci-workflow-unreadable",
    ]


def test_long_run_lines_are_read_in_linear_time(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for command in ("git fetch ", "git checkout "):
        line = command * 30_000
        text = (
            "on: pull_request_target\npermissions: {}\njobs:\n  a:\n    runs-on: x\n"
            f"    timeout-minutes: 5\n    steps:\n      - run: {line}\n"
        )
        started = time.perf_counter()
        assert _rules(text, config, clock) == []
        assert time.perf_counter() - started < 3


def test_a_large_env_shared_by_many_steps_is_read_once(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    env = "".join(f"  K{i}: ${{{{ secrets.S{i} }}}}\n" for i in range(3000))
    steps = "      - uses: acme/a@v1\n" * 3000
    head = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 5\n"
    text = f"env:\n{env}{head}    steps:\n{steps}"
    started = time.perf_counter()
    found = _rules(text, config, clock)
    assert found.count("ci-secret-to-unpinned-action") == 3000
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    "own",
    ["        with: {a: b}\n", "        env: {Z: x}\n", "        with: {t: '${{ secrets.S7 }}'}\n"],
    ids=["plain input", "plain env", "an input naming a secret the env names"],
)
def test_steps_adding_no_secret_reuse_the_jobs_sorted_names(
    own: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    env = "".join(f"  K{i}: ${{{{ secrets.S{i} }}}}\n" for i in range(3000))
    steps = f"      - uses: acme/a@v1\n{own}" * 3000
    head = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 5\n"
    started = time.perf_counter()
    found = _rules(f"env:\n{env}{head}    steps:\n{steps}", config, clock)
    assert found.count("ci-secret-to-unpinned-action") == 3000
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    "step",
    [
        "      - uses: acme/a@v1\n",
        "      - uses: acme/a@v1\n        with: {t: '${{ secrets.EXTRA }}'}\n",
    ],
    ids=["shared env only", "shared env and own input"],
)
def test_many_steps_sharing_a_large_env_do_not_each_hold_its_secret_names(
    step: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    env = "".join(f"  K{i}: ${{{{ secrets.S{i} }}}}\n" for i in range(3000))
    steps = step * 3000
    head = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 5\n"
    text = f"env:\n{env}{head}    steps:\n{steps}"
    tracemalloc.start()
    try:
        found = _rules(text, config, clock)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert found.count("ci-secret-to-unpinned-action") == 3000
    # One copy of 3000 names per step would hold 3000 * 3000 references, over 70 MB.
    assert peak < 50_000_000


@pytest.mark.parametrize(
    "value",
    [
        "deploy/secrets.yaml",
        "rotate the secrets.Then deploy",
        "https://hooks.example/my-secrets.Zq8vLx2KpT9wRb7",
        "${{ github.sha }} secrets.NOT_AN_EXPRESSION",
        "${{ unclosed secrets.X",
        "${{ inputs.secrets.path }}",
        "${{ 'secrets.TOKEN' }}",
        "${{ format('read secrets.TOKEN from the vault, it''s {0}', github.sha) }}",
    ],
)
def test_secrets_are_read_from_expressions_only(
    value: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    quoted = value.replace("'", "''")  # a YAML single-quoted scalar
    text = f"""\
on: push
permissions: {{}}
jobs:
  a:
    runs-on: x
    timeout-minutes: 5
    steps:
      - uses: acme/deploy@v1
        with:
          config: '{quoted}'
"""
    assert _rules(text, config, clock) == ["ci-action-unpinned"]


@pytest.mark.parametrize(
    "expression",
    ["secrets.TOKEN", "SECRETS.TOKEN", "secrets['TOKEN']", 'secrets["TOKEN"]', "secrets . TOKEN"],
)
def test_secret_expression_forms(
    expression: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = f"""\
on: push
permissions: {{}}
jobs:
  a:
    runs-on: x
    timeout-minutes: 5
    steps:
      - uses: acme/deploy@v1
        with:
          token: ${{{{ {expression} }}}}
"""
    _write(config.target, WF, text)
    found = [f for f in _run(config, clock).findings if f.rule_id == "ci-secret-to-unpinned-action"]
    assert len(found) == 1 and "gives TOKEN to" in found[0].message


@pytest.mark.parametrize(
    ("uses", "inputs", "expected"),
    [
        (
            "actions/checkout@v7",
            f"{HEAD_SHA}\n          allow-unsafe-pr-checkout: ${{{{ vars.ALLOW }}}}",
            REVIEW,
        ),
        (
            "actions/checkout@v4",
            "          ref: ${{ GitHub.Event.Pull_Request.Head.SHA }}",
            CONFIRMED,
        ),
        (
            "actions/checkout@v4",
            "          ref: ${{ github.event.pull_request['head']['sha'] }}",
            CONFIRMED,
        ),
        ("Actions/Checkout@v4", HEAD_SHA, CONFIRMED),
    ],
)
def test_checkout_input_forms(
    uses: str,
    inputs: str,
    expected: FindingStatus,
    config: RunConfig,
    clock: Iterator[datetime],
) -> None:
    _write(config.target, WF, _checkout_workflow("pull_request_target", uses, inputs))
    found = [f for f in _run(config, clock).findings if f.rule_id == "ci-untrusted-checkout"]
    assert [f.status for f in found] == [expected]


@pytest.mark.parametrize(
    ("job_if", "step_if", "expected"),
    [
        ("github.event.pull_request.head.repo.full_name == github.repository", "", REVIEW),
        ("", "${{ !github.event.pull_request.head.repo.fork }}", REVIEW),
        ("github.actor != 'bot'", "", CONFIRMED),
    ],
)
def test_a_same_repository_guard_leaves_the_checkout_for_review(
    job_if: str,
    step_if: str,
    expected: FindingStatus,
    config: RunConfig,
    clock: Iterator[datetime],
) -> None:
    text = f"""\
on: pull_request_target
permissions: {{}}
jobs:
  a:
    runs-on: x
    timeout-minutes: 5
    {f"if: {job_if}" if job_if else ""}
    steps:
      - uses: actions/checkout@v4
        {f"if: {step_if}" if step_if else ""}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
"""
    _write(config.target, WF, text)
    found = [f for f in _run(config, clock).findings if f.rule_id == "ci-untrusted-checkout"]
    assert [f.status for f in found] == [expected]


@pytest.mark.parametrize(
    "run",
    [
        "|\n          git fetch origin \\\n            pull/1/head",
        "git checkout ${{ github.event.pull_request.head.sha }}",
        "git checkout ${{ github.head_ref }}",
    ],
)
def test_more_commands_that_fetch_pull_request_code(
    run: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = f"""\
on: pull_request_target
permissions: {{}}
jobs:
  a:
    runs-on: x
    timeout-minutes: 5
    steps:
      - run: {run}
"""
    assert _rules(text, config, clock) == ["ci-untrusted-checkout"]


def test_aliased_steps_and_permissions_are_reported_once(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = """\
on: push
jobs:
  a:
    runs-on: x
    timeout-minutes: 5
    permissions: &p write-all
    steps: &s
      - uses: acme/deploy@v1
  b:
    runs-on: x
    timeout-minutes: 5
    permissions: *p
    steps: *s
"""
    _write(config.target, WF, text)
    report = _run(config, clock)
    assert sorted(f.rule_id for f in report.findings) == [
        "ci-action-unpinned",
        "ci-permissions-write-all",
    ]
    assert all("more line" not in f.message for f in report.findings)
    assert "job(s) a, b" in next(
        f.message for f in report.findings if f.rule_id == "ci-permissions-write-all"
    )


@pytest.mark.parametrize("value", ["", "~", "null"])
def test_an_empty_timeout_is_no_timeout(
    value: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    head = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n"
    text = f"{head}    timeout-minutes: {value}\n    steps: [{{run: make}}]\n"
    assert _rules(text, config, clock) == ["ci-job-no-timeout"]


def test_vendored_workflows_and_non_mapping_jobs_are_skipped(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    bare = "on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n"
    _write(config.target, "vendor/lib/.github/workflows/ci.yml", bare)
    _write(config.target, "third_party/x/.github/workflows/ci.yml", bare)
    _write(config.target, WF, "on: push\npermissions: {}\njobs:\n  a:\n  b: [1]\n")
    assert _run(config, clock).findings == []


def test_long_values_are_shortened_in_messages(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    ref = "acme/" + "a" * 5000 + "@v1"
    job = "j" * 1000  # YAML keys are at most 1024 characters
    text = f"on: push\npermissions: {{}}\njobs:\n  {job}:\n    runs-on: x\n    steps:\n"
    _write(config.target, WF, f"{text}      - uses: {ref}\n")
    findings = _run(config, clock).findings
    assert sorted(f.rule_id for f in findings) == ["ci-action-unpinned", "ci-job-no-timeout"]
    assert all(len(f.message) < 1000 for f in findings)


def test_aliased_steps_keep_the_secrets_each_job_passes(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = """\
on: push
permissions: {}
jobs:
  a:
    runs-on: x
    timeout-minutes: 1
    steps: &s
      - uses: acme/x@v1
  b:
    runs-on: x
    timeout-minutes: 1
    env: {T: '${{ secrets.T }}'}
    steps: *s
  c:
    runs-on: x
    timeout-minutes: 1
    env: {T: '${{ secrets.T }}'}
    steps: *s
"""
    assert _rules(text, config, clock) == ["ci-action-unpinned", "ci-secret-to-unpinned-action"]


@pytest.mark.parametrize(
    "job_env",
    ["{{L{i}: plain}}", "{{L{i}: '${{{{ secrets.J{i} }}}}'}}"],
    ids=["jobs add no secret", "each job adds a secret"],
)
def test_many_jobs_with_their_own_env_do_not_each_hold_the_workflow_env(
    job_env: str, config: RunConfig, clock: Iterator[datetime]
) -> None:
    env = "".join(f"  K{i}: ${{{{ secrets.S{i} }}}}\n" for i in range(2000))
    jobs = "".join(
        f"  j{i}:\n    runs-on: x\n    timeout-minutes: 5\n    env: {job_env.format(i=i)}\n"
        "    steps:\n      - uses: acme/a@v1\n"
        for i in range(2000)
    )
    text = f"on: push\npermissions: {{}}\nenv:\n{env}jobs:\n{jobs}"
    tracemalloc.start()
    try:
        found = _rules(text, config, clock)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert found.count("ci-secret-to-unpinned-action") == 2000
    # A merged copy of the 2000 workflow variables kept per job would pass 100 MB.
    assert peak < 60_000_000


@pytest.mark.parametrize(
    ("job_env", "step_env", "expected"),
    [
        ("", "", ["SHARED_KEY", "TOKEN_KEY"]),
        ("", "env: {TOKEN: ''}", ["SHARED_KEY"]),
        ("env: {TOKEN: plain}", "", ["SHARED_KEY"]),
        (
            "env: {TOKEN: plain}",
            "env: {TOKEN: '${{ secrets.STEP_KEY }}'}",
            ["SHARED_KEY", "STEP_KEY"],
        ),
        ("", "env: {SHARED: x, TOKEN: y}", []),
        ("", "env: ${{ fromJSON(vars.E) }}", ["SHARED_KEY", "TOKEN_KEY"]),
    ],
)
def test_job_and_step_env_override_the_workflow_env(
    job_env: str, step_env: str, expected: list[str], config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = f"""\
on: push
permissions: {{}}
env:
  TOKEN: ${{{{ secrets.TOKEN_KEY }}}}
  SHARED: ${{{{ secrets.SHARED_KEY }}}}
jobs:
  a:
    runs-on: x
    timeout-minutes: 5
    {job_env}
    steps:
      - uses: acme/deploy@v1
        {step_env}
"""
    _write(config.target, WF, text)
    found = [f for f in _run(config, clock).findings if f.rule_id == "ci-secret-to-unpinned-action"]
    if not expected:
        assert found == []
    else:
        assert len(found) == 1 and f"gives {', '.join(expected)} to" in found[0].message
