from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from assayly.checks import CheckContext, declared_rules
from assayly.config import RunConfig
from assayly.models import FindingStatus, Report, Severity
from assayly.packs.ai._agent_reading import flag_hits, input_hits, setting_hits
from assayly.packs.ai.agent_config import AgentConfigCheck, load_catalog, matches
from assayly.proofs import render
from assayly.proofs.run import Outcome, run_proofs
from assayly.runner import LocalRunner
from conftest import FakeRunner, run_checks

CONFIRMED, REVIEW = FindingStatus.CONFIRMED, FindingStatus.NEEDS_REVIEW
CODEX_BYPASS = 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n'


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), AgentConfigCheck())


def _found(report: Report) -> list[tuple[str, str, int | None, FindingStatus]]:
    return sorted(
        (f.rule_id, f.locations[0].path, f.locations[0].start_line, f.status)
        for f in report.findings
    )


# --- settings files -------------------------------------------------------------------------------


CLAUDE_RISKY = """{
  // catch-alls, as Claude Code writes them
  "permissions": {
    "allow": [
      "Bash(npm test:*)",
      "Bash(*)",
      "mcp__github"
    ],
    "deny": ["Bash(rm:*)"],
    "defaultMode": "bypassPermissions"
  },
  "enableAllProjectMcpServers": true,
}
"""


def test_claude_settings_report_each_risky_setting(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, ".claude/settings.json", CLAUDE_RISKY)

    report = _run(config, clock)

    assert _found(report) == [
        ("agent-mcp-auto-approved", ".claude/settings.json", 7, CONFIRMED),
        ("agent-mcp-auto-approved", ".claude/settings.json", 12, CONFIRMED),
        ("agent-setting-inert", ".claude/settings.json", 10, REVIEW),
        ("agent-shell-preapproved", ".claude/settings.json", 6, CONFIRMED),
    ]
    shell = next(f for f in report.findings if f.rule_id == "agent-shell-preapproved")
    assert shell.severity is Severity.HIGH
    assert shell.evidence[0].snippet == "permissions.allow: Bash(*)"
    assert {c.id for c in shell.classifications} >= {"CWE-250", "LLM06:2025", "ASI02"}
    inert = next(f for f in report.findings if f.rule_id == "agent-setting-inert")
    assert "v2.1.257" in inert.message and not inert.evidence


@pytest.mark.parametrize(
    "allow",
    [
        ["Bash"],
        ["Bash(*)"],
        ["Bash(:*)"],
        ["Bash( * )"],
    ],
)
def test_whole_shell_permissions_are_reported(
    config: RunConfig, clock: Iterator[datetime], allow: list[str]
) -> None:
    _write(
        config.target, "app/.claude/settings.json", json.dumps({"permissions": {"allow": allow}})
    )

    [finding] = _run(config, clock).findings

    assert (finding.rule_id, finding.status) == ("agent-shell-preapproved", CONFIRMED)


DECOY_SETTINGS = {
    ".claude/settings.json": json.dumps(
        {
            "permissions": {
                "allow": ["Bash(npm test:*)", "Bash(git status)", "mcp__github__get_issue", "Read"],
                "deny": ["Bash(*)", "Bash"],
                "ask": ["Bash(*)"],
                "defaultMode": "dontAsk",
                "disableBypassPermissionsMode": "disable",
            },
            "enableAllProjectMcpServers": False,
        }
    ),
    ".codex/config.toml": 'approval_policy = "on-request"\nsandbox_mode = "workspace-write"\n'
    '[profiles.ci]\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n',
    ".gemini/settings.json": json.dumps(
        {"tools": {"allowed": ["run_shell_command(git status)", "read_file"]}}
    ),
    ".vscode/settings.json": json.dumps({"chat.tools.global.autoApprove": False}),
    ".aider.conf.yml": "yes-always: false\n",
    ".cursor/permissions.json": json.dumps({"terminalAllowlist": ["git status", "npm test"]}),
}


def test_narrow_or_restricting_settings_are_not_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for rel, text in DECOY_SETTINGS.items():
        _write(config.target, rel, text)

    assert _run(config, clock).findings == []


@pytest.mark.parametrize(
    ("toml", "expected"),
    [
        (
            'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n',
            [("agent-approval-bypassed", 1, CONFIRMED)],
        ),
        (
            'default_permissions = ":danger-full-access"\napproval_policy = "never"\n',
            [("agent-approval-bypassed", 2, CONFIRMED)],
        ),
        ('sandbox_mode = "danger-full-access"\n', [("agent-sandbox-disabled", 1, CONFIRMED)]),
        ('approval_policy = "never"\nsandbox_mode = "workspace-write"\n', []),
    ],
)
def test_codex_reports_the_full_bypass_once(
    config: RunConfig,
    clock: Iterator[datetime],
    toml: str,
    expected: list[tuple[str, int, FindingStatus]],
) -> None:
    _write(config.target, ".codex/config.toml", toml)

    report = _run(config, clock)

    assert [(r, line, s) for r, _, line, s in _found(report)] == expected


def test_gemini_whole_shell_and_unconfirmed_agents(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, ".gemini/settings.json", '{"tools": {"allowed": ["run_shell_command"]}}')
    _write(config.target, ".vscode/settings.json", '{\n  "chat.tools.global.autoApprove": true\n}')
    _write(config.target, ".aider.conf.yml", "model: x\nyes-always: true\n")
    _write(config.target, ".cursor/permissions.json", '{"terminalAllowlist": ["*"]}')
    _write(config.target, ".cursor/cli.json", '{"permissions": {"allow": ["Shell(*)"]}}')

    report = _run(config, clock)

    assert _found(report) == [
        ("agent-approval-bypassed", ".aider.conf.yml", 2, REVIEW),
        ("agent-approval-bypassed", ".vscode/settings.json", 2, REVIEW),
        ("agent-shell-preapproved", ".cursor/cli.json", 1, REVIEW),
        ("agent-shell-preapproved", ".cursor/permissions.json", 1, REVIEW),
        ("agent-shell-preapproved", ".gemini/settings.json", 1, CONFIRMED),
    ]
    assert all(f.evidence == [] for f in report.findings if f.status is REVIEW)


@pytest.mark.parametrize(
    ("allowlist", "found"),
    [
        (["*:*"], [("agent-mcp-auto-approved", ".cursor/permissions.json", 1, REVIEW)]),
        (["*"], []),  # Cursor ignores an entry without a colon
        (["github:list_issues"], []),
    ],
)
def test_cursor_mcp_allowlist(
    config: RunConfig,
    clock: Iterator[datetime],
    allowlist: list[str],
    found: list[tuple[str, str, int, FindingStatus]],
) -> None:
    _write(config.target, ".cursor/permissions.json", json.dumps({"mcpAllowlist": allowlist}))

    assert _found(_run(config, clock)) == found


def test_committed_local_settings_are_reported_for_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, ".claude/settings.local.json", '{"permissions": {"allow": ["Bash"]}}')

    report = _run(config, clock)

    assert [(r, s) for r, _, _, s in _found(report)] == [
        ("agent-local-settings-committed", REVIEW),
        ("agent-shell-preapproved", CONFIRMED),
    ]
    local = next(f for f in report.findings if f.rule_id == "agent-local-settings-committed")
    assert local.severity is Severity.LOW


@pytest.mark.parametrize(
    ("rel", "text", "error"),
    [
        (".claude/settings.json", "{not json", "invalid JSON"),
        (".codex/config.toml", "approval_policy = ", "invalid TOML"),
        (".gemini/settings.json", "[1, 2]", "not a mapping"),
        (".claude/settings.json", "\udcff", "not UTF-8"),
        (".claude/settings.json", "[" * 100_000, "nested too deeply"),
        ("package.json", "{not json", "invalid JSON"),
        ("package.json", "[" * 100_000, "nested too deeply"),
    ],
)
def test_unreadable_settings_are_a_coverage_gap(
    config: RunConfig, clock: Iterator[datetime], rel: str, text: str, error: str
) -> None:
    path = config.target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8", "surrogateescape"))

    [finding] = _run(config, clock).findings

    assert (finding.rule_id, finding.status) == ("agent-config-unreadable", REVIEW)
    assert error in finding.message


# --- scripts and CI files -------------------------------------------------------------------------


WORKFLOW = """name: agent
on: workflow_dispatch
jobs:
  fix:
    runs-on: ubuntu-latest
    steps:
      - run: npx -y @anthropic-ai/claude-code@1.0.0 -p "fix" --dangerously-skip-permissions
      - run: |
          npm ci
          codex exec --yolo "update deps"
      - uses: anthropics/claude-code-action@v1
        with:
          allowed_non_write_users: "*"
          claude_args: |
            --model x
            --permission-mode bypassPermissions
"""


def test_workflow_flags_and_inputs_are_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, ".github/workflows/agent.yml", WORKFLOW)

    report = _run(config, clock)

    assert [(r, line, s) for r, _, line, s in _found(report)] == [
        ("agent-unattended-flag", 7, CONFIRMED),
        ("agent-unattended-flag", 10, CONFIRMED),
        ("agent-unattended-flag", 14, CONFIRMED),
        ("agent-untrusted-trigger", 13, CONFIRMED),
    ]
    snippets = sorted(e.snippet or "" for f in report.findings for e in f.evidence)
    assert snippets == [
        "--dangerously-skip-permissions",
        "--permission-mode bypassPermissions",
        "--yolo",
        "allowed_non_write_users: *",
    ]


SCRIPTS = {
    "package.json": json.dumps(
        {"scripts": {"agent": "gemini --approval-mode=yolo -p 'triage'", "x": "claude -p hi"}},
        indent=2,
    ),
    "Makefile": "fix:\n\tcodex exec \\\n\t  -s danger-full-access 'fix'\n",
    "scripts/agent.sh": "#!/bin/sh\n# never: claude --dangerously-skip-permissions\n"
    "aider --yes-always --message fix\ncursor-agent -f -p fix\n"
    "claude -p 'Fix; then & test' --dangerously-skip-permissions\n"  # separators in quotes
    'OUT=$(sudo -E env A=1 codex exec --yolo "x")\n',
    "tools/Makefile": "fix:\n\t@claude --dangerously-skip-permissions -p fix\n",
    "Dockerfile": 'ENTRYPOINT ["claude", "--dangerously-skip-permissions"]\n',
}


def test_script_flags_are_reported(config: RunConfig, clock: Iterator[datetime]) -> None:
    for rel, text in SCRIPTS.items():
        _write(config.target, rel, text)

    report = _run(config, clock)

    assert _found(report) == [
        ("agent-unattended-flag", "Dockerfile", 1, CONFIRMED),
        ("agent-unattended-flag", "Makefile", 2, CONFIRMED),
        ("agent-unattended-flag", "package.json", 3, CONFIRMED),
        ("agent-unattended-flag", "scripts/agent.sh", 3, REVIEW),
        ("agent-unattended-flag", "scripts/agent.sh", 4, REVIEW),
        ("agent-unattended-flag", "scripts/agent.sh", 5, CONFIRMED),
        ("agent-unattended-flag", "scripts/agent.sh", 6, CONFIRMED),
        ("agent-unattended-flag", "tools/Makefile", 2, CONFIRMED),
    ]


DECOY_SCRIPTS = {
    ".github/workflows/ci.yml": "on: push\njobs:\n  t:\n    steps:\n"
    "      - run: npx -y prettier --check . && apt-get install -y jq\n"
    "      - run: claude -p 'review' --allowedTools 'Bash(npm test:*)'\n"
    "      - run: echo --dangerously-skip-permissions; gemini -p hi\n"
    "      - run: claude --allow-dangerously-skip-permissions -p hi\n",
    # allowed_non_write_users without the action, and a named list with it
    ".github/workflows/other.yml": "with:\n  allowed_non_write_users: '*'\n",
    ".github/workflows/named.yml": "uses: anthropics/claude-code-action@v1\n"
    "with:\n  allowed_non_write_users: 'alice,bob'\n",
    "README.md": "Run `claude --dangerously-skip-permissions` at your own risk.\n",
    # The agent named as an argument, a launcher's own -y, a script named after the agent.
    "Dockerfile": "RUN pip install -y codex-tools && conda create -n gemini -y python=3.12\n"
    "RUN pip uninstall gemini -y\n",
    "package.json": json.dumps(
        {"name": "gemini", "scripts": {"gemini": "npx -y @google/gemini-cli -p triage"}}
    ),
    "scripts/help.sh": 'echo "Never run claude --dangerously-skip-permissions here"\n'
    "claude -p x  # add --dangerously-skip-permissions for CI\n"
    "which claude && other-tool --yolo\n"
    'claude -p "unclosed\n',
    ".github/workflows/agent.yml": "steps:\n  - run: gemini: npx -y @google/gemini-cli -p hi\n",
}


def test_decoy_commands_are_not_reported(config: RunConfig, clock: Iterator[datetime]) -> None:
    for rel, text in DECOY_SCRIPTS.items():
        _write(config.target, rel, text)

    assert _run(config, clock).findings == []


# --- catalog --------------------------------------------------------------------------------------


def test_catalog_rules_are_described_and_mapped() -> None:
    catalog = load_catalog()
    used = {c["rule"] for a in catalog["settings"] for c in a["checks"]}
    used |= {i["rule"] for i in catalog["commands"]["inputs"]}
    used |= {"agent-unattended-flag", "agent-local-settings-committed", "agent-config-unreadable"}
    assert used == set(catalog["rules"])
    mapped = {r.match for r in declared_rules("assayly.packs.ai", "ai.agent-config")[0]}
    assert mapped == set(catalog["rules"])
    for agent in [*catalog["settings"], *catalog["commands"]["agents"]]:
        assert "read 2026" in agent["source"] or "2026-" in agent["source"], agent["agent"]


@pytest.mark.parametrize(
    ("rel", "pattern", "expected"),
    [
        (".claude/settings.json", ".claude/settings.json", True),
        ("apps/web/.claude/settings.json", ".claude/settings.json", True),
        ("x.claude/settings.json", ".claude/settings.json", False),
        ("scripts/a.sh", "*.sh", True),
        (".github/workflows/a.yml", ".github/workflows/*.yml", True),
        ("docs/.github/workflows/a.yml", ".github/workflows/*.yml", True),
        ("workflows/a.yml", ".github/workflows/*.yml", False),
    ],
)
def test_file_patterns_match_the_end_of_a_path(rel: str, pattern: str, expected: bool) -> None:
    assert matches(rel, pattern) is expected


def test_reading_helpers() -> None:
    rule: dict[str, Any] = {"path": ["a"], "values": [True]}
    assert setting_hits({"a": 1}, rule) == []  # 1 is not true
    assert setting_hits({"a": True}, rule) == ["true"]
    assert flag_hits("claude -p x && rm -rf --yolo", "a.sh", ["claude"], [], [["--yolo"]]) == []
    assert flag_hits("FOO=1 claude --yolo", "a.sh", ["claude"], [], [["--yolo"]]) == [(1, "--yolo")]
    assert input_hits("uses: a/b\nk: '*' # all\n", "a/b", "k", ["*"]) == [2]
    assert input_hits('uses: a/b\nk: "*,bob"\n', "a/b", "k", ["*"]) == [2]
    assert input_hits('uses: a/b\nk: "alice,bob"\n', "a/b", "k", ["*"]) == []


# --- proof tests ----------------------------------------------------------------------------------


RUNNER = LocalRunner(env=dict(os.environ))


def _proof_sources(config: RunConfig) -> dict[str, str]:
    """The proof tests the check asks for, rendered."""
    ctx = CheckContext(
        config=config, runner=RUNNER, tenant_id="t1", run_id="run-1", check_id="ai.agent-config"
    )
    AgentConfigCheck().run(ctx)
    return {f"proof-{i:03d}.py": render(spec) for i, spec in enumerate(ctx.proofs, start=1)}


def test_proofs_fail_while_present_and_pass_once_fixed(config: RunConfig) -> None:
    _write(config.target, ".claude/settings.json", CLAUDE_RISKY)
    _write(config.target, ".codex/config.toml", CODEX_BYPASS)
    _write(config.target, ".github/workflows/agent.yml", WORKFLOW)
    sources = _proof_sources(config)
    # Bash(*), two MCP settings, Codex bypass, three flags and the trigger (not the inert mode).
    assert len(sources) == 8

    before = run_proofs(sources, config.target, RUNNER, 60)
    assert set(before.values()) == {Outcome.FAILED}, before

    _write(config.target, ".claude/settings.json", DECOY_SETTINGS[".claude/settings.json"])
    _write(config.target, ".codex/config.toml", DECOY_SETTINGS[".codex/config.toml"])
    _write(config.target, ".github/workflows/agent.yml", DECOY_SCRIPTS[".github/workflows/ci.yml"])

    after = run_proofs(sources, config.target, RUNNER, 60)
    assert set(after.values()) == {Outcome.PASSED}, after
    assert _proof_sources(config) == {}


def test_a_removed_file_passes_and_an_unreadable_one_errors(config: RunConfig) -> None:
    _write(config.target, ".codex/config.toml", CODEX_BYPASS)
    _write(config.target, "run.sh", "codex --yolo fix\n")
    sources = _proof_sources(config)

    (config.target / "run.sh").unlink()
    _write(config.target, ".codex/config.toml", "approval_policy = ")

    outcomes = sorted(run_proofs(sources, config.target, RUNNER, 60).values())
    assert outcomes == sorted([Outcome.ERROR, Outcome.PASSED])


@pytest.mark.parametrize(
    ("permissions", "expected"),
    [
        ({"allow": ["Bash(*)"], "deny": ["Bash"]}, []),
        ({"allow": ["Bash"], "ask": ["Bash(*)"]}, []),
        ({"allow": ["mcp__github"], "deny": ["mcp__github__*"]}, []),
        ({"allow": ["Bash(*)"], "deny": ["Bash(rm:*)"]}, ["agent-shell-preapproved"]),
        (
            {"allow": ["mcp__github", "mcp__slack"], "deny": ["mcp__github"]},
            ["agent-mcp-auto-approved"],
        ),
    ],
)
def test_deny_and_ask_take_precedence_over_allow(
    config: RunConfig, clock: Iterator[datetime], permissions: dict[str, Any], expected: list[str]
) -> None:
    # Claude Code evaluates deny, then ask, then allow: the first match decides.
    _write(config.target, ".claude/settings.json", json.dumps({"permissions": permissions}))

    report = _run(config, clock)

    assert [f.rule_id for f in report.findings] == expected
    if expected:
        assert "mcp__github" not in (report.findings[0].evidence[0].snippet or "")


def test_one_setting_is_reported_once(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        ".codex/config.toml",
        'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n'
        'default_permissions = ":danger-full-access"\n',
    )
    _write(config.target, "run.sh", "gemini -y a; gemini -y b\n")

    assert [(r, line) for r, _, line, _ in _found(_run(config, clock))] == [
        ("agent-approval-bypassed", 1),
        ("agent-unattended-flag", 1),
    ]


def test_a_package_json_that_is_not_json_is_a_coverage_gap(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "package.json", '{"scripts": {"a": "claude --yolo"}')

    [finding] = _run(config, clock).findings

    assert (finding.rule_id, finding.status) == ("agent-config-unreadable", REVIEW)


def test_a_worse_setting_does_not_pass_the_proof(config: RunConfig) -> None:
    # Turning approvals off does not fix a full-access sandbox: the proof keeps failing.
    _write(config.target, ".codex/config.toml", 'sandbox_mode = "danger-full-access"\n')
    sources = _proof_sources(config)
    _write(config.target, ".codex/config.toml", CODEX_BYPASS)

    assert list(run_proofs(sources, config.target, RUNNER, 60).values()) == [Outcome.FAILED]


def test_the_trigger_proof_passes_once_the_input_names_users(config: RunConfig) -> None:
    _write(config.target, ".github/workflows/agent.yml", WORKFLOW)
    sources = _proof_sources(config)  # three flags and the trigger
    _write(
        config.target,
        ".github/workflows/agent.yml",
        WORKFLOW.replace('allowed_non_write_users: "*"', 'allowed_non_write_users: "alice"'),
    )

    outcomes = run_proofs(sources, config.target, RUNNER, 60)
    # Only the trigger was fixed: its proof passes, the flags' proofs still fail.
    assert sorted(o.value for o in outcomes.values()) == ["failed", "failed", "failed", "passed"]


def test_folded_yaml_lines_are_one_command() -> None:
    programs, keys, flag = ["claude"], ["claude_args"], [["--dangerously-skip-permissions"]]
    run = (
        "steps:\n  - run: >\n      claude\n      --dangerously-skip-permissions -p fix\n\n"
        "      echo done --dangerously-skip-permissions\n"
    )
    assert flag_hits(run, "a.yml", programs, keys, flag) == [(3, "--dangerously-skip-permissions")]
    args = (
        "steps:\n  - uses: anthropics/claude-code-action@v1\n    with:\n      claude_args: >\n"
        "        --model x\n        --dangerously-skip-permissions\n"
    )
    assert flag_hits(args, "a.yml", programs, keys, flag) == [(5, "--dangerously-skip-permissions")]


def test_an_input_counts_only_in_the_step_that_uses_the_action() -> None:
    action, name = "anthropics/claude-code-action", "allowed_non_write_users"
    steps = (
        "jobs:\n  a:\n    steps:\n      - name: Claude\n"
        "        uses: anthropics/claude-code-action@v1\n"
        "        with:\n          allowed_non_write_users: alice\n"
        "      - uses: other/action@v2\n        with:\n          allowed_non_write_users: '*'\n"
    )
    assert input_hits(steps, action, name, ["*"]) == []
    own = steps.replace("allowed_non_write_users: alice", "allowed_non_write_users: '*'")
    assert input_hits(own, action, name, ["*"]) == [7]
    commented = "# uses: anthropics/claude-code-action@v1\nwith:\n  allowed_non_write_users: '*'\n"
    assert input_hits(commented, action, name, ["*"]) == []


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        ("package.json", '{"scripts": {"a": "echo setup\\nclaude --yolo"}}', [(1, "--yolo")]),
        ("a.sh", 'echo ";" claude --yolo', []),
        ("a.sh", 'claude -p ";" --yolo', [(1, "--yolo")]),
        ("a.sh", "claude -p x 2>&1 --yolo", [(1, "--yolo")]),
        ("a.sh", "X=`claude --yolo`", [(1, "--yolo")]),
    ],
)
def test_only_unquoted_operators_and_newlines_end_a_command(
    name: str, text: str, expected: list[tuple[int, str]]
) -> None:
    assert flag_hits(text, name, ["claude"], [], [["--yolo"]]) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('OUT="$(claude --yolo -p fix)"', [(1, "--yolo")]),
        ('OUT="$(claude -p "a;b" --yolo)"', [(1, "--yolo")]),
        ('OUT="`claude --yolo`"', [(1, "--yolo")]),
        ('echo "claude --yolo"', []),
        ("echo '$(claude --yolo)'", []),
    ],
)
def test_substitutions_in_double_quotes_run(text: str, expected: list[tuple[int, str]]) -> None:
    assert flag_hits(text, "a.sh", ["claude"], [], [["--yolo"]]) == expected


def test_a_long_word_is_read_in_linear_time() -> None:
    start = time.perf_counter()
    flag_hits("X=" + "a" * 500_000 + ' "$(' * 2_000, "a.sh", ["claude"], [], [["--yolo"]])
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        # A heredoc body is text unless a shell reads it as a script.
        ("a.sh", "cat <<'EOF'\nclaude --yolo\nEOF\nclaude --yolo\n", [(4, "--yolo")]),
        ("a.sh", "cat <<-EOF > x\n\tclaude --yolo\n\tEOF\n", []),
        ("a.sh", "bash -s <<EOF\nclaude --yolo\nEOF\n", [(2, "--yolo")]),
        ("Dockerfile", "RUN <<EOF\nclaude --yolo\nEOF\n", [(2, "--yolo")]),
        ("a.sh", "cat <<< x\nclaude --yolo\n", [(2, "--yolo")]),
        ("a.sh", "echo a << b\nclaude --yolo\n", [(2, "--yolo")]),  # no delimiter line
        ("a.sh", "echo ready # <<true\nclaude --yolo\ntrue\n", [(2, "--yolo")]),  # a comment
        ("a.sh", "echo 'a <<EOF'\nclaude --yolo\nEOF\n", [(2, "--yolo")]),  # quoted
        ("a.sh", "cat <<'EOF' | bash\nclaude --yolo\nEOF\n", [(2, "--yolo")]),  # piped to a shell
        ("a.sh", "cat <<EOF | /bin/sh -s\nclaude --yolo\nEOF\n", [(2, "--yolo")]),
        ("a.sh", "cat <<EOF > f; bash x.sh\nclaude --yolo\nEOF\n", []),  # another command's shell
        ("a.sh", "cat <<'EOF' 2>&1 | bash\nclaude --yolo\nEOF\n", [(2, "--yolo")]),
        (  # bodies in the order the heredocs are opened: the first runs, the second is text
            "a.sh",
            "bash <<'A'; cat <<'B'\nclaude --yolo\nA\nclaude --yolo -p x\nB\nclaude --yolo\n",
            [(2, "--yolo"), (6, "--yolo")],
        ),
        ("a.sh", "cat <<'A'; bash <<'B'\nclaude --yolo\nA\nclaude --yolo\nB\n", [(4, "--yolo")]),
        (
            "ci.yml",
            "steps:\n  - run: |\n      cat <<'EOF' > p.md\n      claude --yolo\n      EOF\n"
            "      claude -p x --yolo\n",
            [(6, "--yolo")],
        ),
        # Shell control words come before a command.
        ("a.sh", "if claude --yolo -p x; then echo ok; fi\n", [(1, "--yolo")]),
        ("a.sh", "if true; then claude --yolo; fi\n", [(1, "--yolo")]),
        ("a.sh", "while true; do claude --yolo; done\n", [(1, "--yolo")]),
        ("a.sh", "! claude --yolo\n{ claude --yolo; }\n", [(1, "--yolo"), (2, "--yolo")]),
        ("a.sh", "test -n claude && echo if --yolo\n", []),
        # A pipe continued after the bodies, |& and a shell named in quotes read the body.
        ("a.sh", "cat <<'EOF' |\nclaude --yolo\nEOF\nbash\n", [(2, "--yolo")]),
        ("a.sh", "cat <<'EOF' |\nclaude --yolo\nEOF\ngrep x\n", []),
        # Only the pipeline that reads the pipe: not a command after `;`, `&&` or `||`.
        ("a.sh", "cat <<'EOF' |\nclaude --yolo\nEOF\ncat >/dev/null; bash -c 'echo done'\n", []),
        ("a.sh", "cat <<'EOF' |\nclaude --yolo\nEOF\ncat || bash x.sh\n", []),
        # A shell inside a substitution argument does not read the body.
        ("a.sh", "cat <<'EOF' | grep \"$(bash -c 'printf x')\"\nclaude --yolo\nEOF\n", []),
        ("a.sh", "cat <<'EOF' |\nclaude --yolo\nEOF\ntee log | bash; echo done\n", [(2, "--yolo")]),
        ("a.sh", "cat <<'EOF' ||\nclaude --yolo\nEOF\nbash\n", []),  # a list, not a pipe
        ("a.sh", "cat <<'EOF' |& bash\nclaude --yolo\nEOF\n", [(2, "--yolo")]),
        ("a.sh", "'/bin/bash' <<'EOF'\nclaude --yolo\nEOF\n", [(2, "--yolo")]),
        ("a.sh", "cat <<'EOF' | grep \"sh\"\nclaude --yolo\nEOF\n", []),  # a quoted argument
        # The delimiter is the whole word.
        ("a.sh", "cat <<true!\nhello\ntrue!\nclaude --yolo\ntrue\n", [(4, "--yolo")]),
        ("a.sh", "cat <<'END!'\nclaude --yolo\nEND!\nclaude --yolo\n", [(4, "--yolo")]),
    ],
)
def test_heredoc_bodies_and_control_words(
    name: str, text: str, expected: list[tuple[int, str]]
) -> None:
    assert flag_hits(text, name, ["claude"], [], [["--yolo"]]) == expected


CLAUDE = "claude --dangerously-skip-permissions\n"


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        # A quoted argument running over lines in a shell script is one command.
        ("a.sh", 'claude --dangerously-skip-permissions -p "Fix the bug.\nRun the tests."\n', [1]),
        ("a.sh", "claude -p 'one\ntwo' \\\n  --dangerously-skip-permissions\n", [1]),
        ("a.sh", 'echo "claude\n--dangerously-skip-permissions"\n', []),  # text in quotes
        # A quote that does not close soon is left as it is: the lines after it are still read.
        (
            "a.sh",
            "echo don't\n" + "echo x\n" * 200 + "claude --dangerously-skip-permissions\n",
            [202],
        ),
        # A quote the reader misreads may add a read, never hide the lines after it.
        ("a.sh", "echo $'don\\'t'\n" + CLAUDE + "# can't stop\n", [2]),
        ("a.sh", "cat <<\\EOF\nDon't run as root.\nEOF\n" + CLAUDE + "# can't stop\n", [4]),
        ("a.sh", "cat <<'EOF'x\nDon't run as root.\nEOFx\n" + CLAUDE + "# can't stop\n", [4]),
        ("a.sh", 'x="${y:-"don\'t"}"\n' + CLAUDE + "# can't stop\n", [2]),
        ("a.sh", 'echo "$(echo "don\'t")"\n' + CLAUDE + "# can't stop\n", [2]),
        ("a.sh", 'echo "`echo "don\'t"`"\n' + CLAUDE + "# can't stop\n", [2]),
        # ... nor add one: ANSI-C quotes and heredoc bodies are not read as a quote's text.
        ("a.sh", "echo $'it\\'s'\necho it\\'s ready; " + CLAUDE, [2]),
        ("a.sh", "echo $'it\\'s'\ncat <<\"EOF\"\nIt's simple; " + CLAUDE + "EOF\n", []),
        ("a.sh", "cat <<\\EOF\nWe can't.\nIt's simple; " + CLAUDE + "EOF\n", []),
        ("a.sh", "cat <<\\EOF\n" + CLAUDE + "EOF\n" + CLAUDE, [4]),  # a quoted delimiter
        # Only shell scripts: in YAML an apostrophe is often plain text.
        (
            "ci.yml",
            "- name: Don't stop\n  run: claude --dangerously-skip-permissions\n- name: it's\n",
            [2],
        ),
    ],
)
def test_quoted_arguments_over_several_lines(name: str, text: str, expected: list[int]) -> None:
    flag = [["--dangerously-skip-permissions"]]
    assert [line for line, _ in flag_hits(text, name, ["claude"], [], flag)] == expected


def _seconds(text: str) -> float:
    """Best of two runs of the reader over ``text`` as a shell script."""
    best = float("inf")
    for _ in range(2):
        start = time.perf_counter()
        flag_hits(text, "a.sh", ["claude"], [], [["--yolo"]])
        best = min(best, time.perf_counter() - start)
    return best


@pytest.mark.parametrize(
    "unit",
    ["'\n\"\n", "'a\na' \\\n", "x='a\nb' <<a\na\n", "cat <<EOF\n", "\\\n"],
    ids=[
        "unclosed quotes",
        "quotes and continued lines",
        "quotes and heredocs",
        "heredocs that never end",
        "continued lines only",
    ],
)
def test_hostile_scripts_are_read_in_linear_time(unit: str) -> None:
    # Four times the input takes about four times as long; a quadratic reader takes sixteen.
    small, large = _seconds(unit * 20_000), _seconds(unit * 80_000)
    assert large < 8 * small + 0.5


def test_many_heredocs_on_one_line_are_read_quickly() -> None:
    start = time.perf_counter()
    flag_hits("cat" + " <<a" * 3000 + "\n" + "a\n" * 3000, "a.sh", ["claude"], [], [["--yolo"]])
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("allowed_non_write_users: >-\n            *\n", [7]),
        ("allowed_non_write_users: |\n            alice,\n            *\n", [7]),
        ("allowed_non_write_users: >-\n            alice\n          prompt: '*'\n", []),
        # Folded lines join with a space: `alice *` is one entry, as inline.
        ("allowed_non_write_users: >-\n            alice\n            *\n", []),
        ("allowed_non_write_users: |\n            alice\n            *\n", []),
        ("allowed_non_write_users: >-\n            alice,\n            *\n", [7]),
        # In a block scalar quotes are text: "*" is not the wildcard.
        ('allowed_non_write_users: |\n            "*"\n', []),
        ('allowed_non_write_users: >-\n            alice,"*"\n', []),
    ],
)
def test_an_input_written_as_a_block_scalar_is_read(value: str, expected: list[int]) -> None:
    steps = (
        "jobs:\n  a:\n    steps:\n      - name: Claude\n"
        "        uses: anthropics/claude-code-action@v1\n"
        f"        with:\n          {value}"
    )
    action, name = "anthropics/claude-code-action", "allowed_non_write_users"
    assert input_hits(steps, action, name, ["*"]) == expected


@pytest.mark.parametrize(
    ("folder", "ignore", "reported"),
    [
        ("", {".gitignore": "/.claude/settings.local.json\n"}, False),
        ("", {".gitignore": "# local\n*.local.json  \n"}, False),
        ("", {".gitignore": ".claude/\n"}, False),
        ("", {".gitignore": ".claude/*\n!.claude/settings.json\n"}, False),
        ("", {".gitignore": "**/settings.local.json"}, False),
        ("", {".gitignore": ".claude/**"}, False),
        ("", {".claude/.gitignore": "settings.local.json"}, False),
        (
            "web/",
            {".gitignore": ".claude/settings.local.json", "web/.gitignore": "/.claude"},
            False,
        ),
        # Git reads a slash as "from here", a later pattern wins, and a file is not a folder.
        ("web/", {".gitignore": ".claude/settings.local.json"}, True),
        ("", {".gitignore": "*.json\n!settings.local.json\n"}, True),
        ("", {".gitignore": "settings.local.json/\n"}, True),
        ("", {".gitignore": "# .claude/\n\n/\n"}, True),
        ("", {"web/.gitignore": ".claude/"}, True),
        # An ignored folder stays ignored.
        ("", {".gitignore": ".claude/\n!.claude/settings.local.json\n"}, False),
    ],
)
def test_local_settings_that_gitignore_leaves_out_are_not_reported(
    config: RunConfig,
    clock: Iterator[datetime],
    folder: str,
    ignore: dict[str, str],
    reported: bool,
) -> None:
    rel = f"{folder}.claude/settings.local.json"
    _write(config.target, rel, '{"permissions": {"allow": ["Bash"]}}')
    for path, text in ignore.items():
        _write(config.target, path, text)

    rules = {f.rule_id for f in _run(config, clock).findings}

    assert ("agent-local-settings-committed" in rules) is reported
    # What the file allows is judged all the same.
    assert "agent-shell-preapproved" in rules


def test_a_long_gitignore_pattern_is_matched_quickly() -> None:
    from assayly.packs.ai._gitignore import _matches

    start = time.perf_counter()
    assert not _matches("**/" * 40 + "x", ["a"] * 200, is_folder=False)
    assert not _matches("*a" * 200 + "b", ["a" * 200], is_folder=False)
    assert time.perf_counter() - start < 1
