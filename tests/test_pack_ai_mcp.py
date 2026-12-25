from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from assayly.config import RunConfig
from assayly.models import (
    Capability,
    CheckOutcome,
    Connector,
    Finding,
    FindingStatus,
    Report,
    Severity,
)
from assayly.packs.ai._jsonc import load_jsonc
from assayly.packs.ai._mcp_entry import _RUNNERS, _package, secret_name
from assayly.packs.ai.mcp_config import McpConfigCheck, load_catalog, normalize_package
from conftest import FakeRunner, run_checks

# Built at test time so that no credential-like literal is committed.
SECRET = "synthetic-" + "value-" + "4821"


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), McpConfigCheck())


def _rules(report: Report) -> list[tuple[str, FindingStatus]]:
    return sorted((f.rule_id, f.status) for f in report.findings)


def test_github_server_alone_is_a_confirmed_toxic_flow(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "github": {"type": "http", "url": "https://api.githubcopilot.com/mcp/"}
                }
            },
            indent=2,
        ),
    )

    report = _run(config, clock)

    [finding] = report.findings
    assert (finding.rule_id, finding.status, finding.severity) == (
        "mcp-toxic-flow",
        FindingStatus.CONFIRMED,
        Severity.HIGH,
    )
    assert {c.id for c in finding.classifications} >= {"LLM01:2025", "ASI01"}
    [inventory] = report.inventories
    [connector] = inventory.connectors
    assert (connector.client, connector.transport, connector.url_host) == (
        "claude-code",
        "http",
        "api.githubcopilot.com",
    )
    assert connector.catalog_id == "github"
    assert connector.config.start_line == 3
    assert report.run.checks[0].outcome is CheckOutcome.FAILED


def test_flow_split_across_servers_and_disabled_servers(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    servers = {
        "files": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.1"],
        },
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch==2026.11.27"]},
    }
    _write(config.target, ".cursor/mcp.json", json.dumps({"mcpServers": servers}))
    disabled = {**servers, "fetch": {**servers["fetch"], "disabled": True}}
    _write(config.target, ".devin/mcp_config.json", json.dumps({"mcpServers": disabled}))

    report = _run(config, clock)

    [flow] = report.findings
    assert flow.locations[0].path == ".cursor/mcp.json"
    assert flow.status is FindingStatus.CONFIRMED
    assert "files" in flow.evidence[0].snippet and "fetch" in flow.evidence[0].snippet
    clients = sorted({c.client for c in report.inventories[0].connectors})
    assert clients == ["cursor", "windsurf"]


CONFIRMED, REVIEW = [FindingStatus.CONFIRMED], [FindingStatus.NEEDS_REVIEW]


def _fetch(
    config: RunConfig, clock: Iterator[datetime], server: dict[str, object]
) -> tuple[Connector, list[Finding]]:
    """The inventory entry and the toxic flows of a file with this one fetch server."""
    _write(config.target, ".mcp.json", json.dumps({"mcpServers": {"fetch": server}}))
    report = _run(config, clock)
    [connector] = report.inventories[0].connectors
    assert connector.catalog_id == "fetch"
    return connector, [f for f in report.findings if f.rule_id == "mcp-toxic-flow"]


@pytest.mark.parametrize(
    ("args", "flows"),
    [
        # Surely a release from 2026.10.10 on, which refuses internal addresses.
        (["mcp-server-fetch@latest"], []),
        (["mcp-server-fetch==2026.10.10"], []),
        (["mcp-server-fetch==2026.10.10.0"], []),
        (["mcp_server_fetch@2026.12.18", "--user-agent", "x"], []),
        (["--from", "mcp-server-fetch>=2026.10.10,<2027", "mcp-server-fetch"], []),
        (["mcp-server-fetch>=2026.10.10,!=2026.11.*"], []),
        (["mcp-server-fetch~=2026.11.4"], []),
        (["mcp-server-fetch~=2026.11"], []),
        # Surely an older release, or the guard turned off (argparse accepts a shortened flag).
        (["mcp-server-fetch==2026.8.18"], CONFIRMED),
        (["mcp-server-fetch@2025.4.7"], CONFIRMED),
        (["mcp-server-fetch<2026"], CONFIRMED),
        (["mcp-server-fetch<2026.10.10.0"], CONFIRMED),
        (["mcp-server-fetch<=2026.8.18"], CONFIRMED),
        (["mcp-server-fetch~=2026.8.18"], CONFIRMED),
        (["mcp-server-fetch~=2025.4"], CONFIRMED),
        (["mcp-server-fetch>=2025.1,<2026.10"], CONFIRMED),
        (["mcp-server-fetch", "--allow-private-ips"], CONFIRMED),
        (["mcp-server-fetch==2026.12.18", "--allow-private"], CONFIRMED),
        # Not settled: the runner may reuse an older release it has cached.
        (["mcp-server-fetch"], REVIEW),
        (["--from", "mcp-server-fetch>=2025.1", "mcp-server-fetch"], REVIEW),
        (["mcp-server-fetch<2027"], REVIEW),
        (["mcp-server-fetch<=2026.10.10"], REVIEW),
        (["mcp-server-fetch~=2026.8"], REVIEW),
        (["mcp-server-fetch!=2026.10.10"], REVIEW),
        # Versions this reading does not know.
        (["mcp-server-fetch==2026.10.10rc1"], REVIEW),
        (["mcp-server-fetch==2026.*"], REVIEW),
        (["mcp-server-fetch==${VERSION}"], REVIEW),
        (["mcp-server-fetch==" + "9" * 5000], REVIEW),
    ],
)
def test_fetch_alone_is_a_toxic_flow_unless_its_release_refuses_internal_addresses(
    config: RunConfig, clock: Iterator[datetime], args: list[str], flows: list[FindingStatus]
) -> None:
    connector, found = _fetch(config, clock, {"command": "uvx", "args": args})

    assert [f.status for f in found] == flows
    assert (Capability.READS_PRIVATE in connector.capabilities) is bool(flows)


@pytest.mark.parametrize(
    ("args", "env", "flows"),
    [
        (["--exclude-newer=2026-09-01", "mcp-server-fetch@latest"], {}, REVIEW),
        (["mcp-server-fetch@latest"], {"UV_EXCLUDE_NEWER": "2026-09-01"}, REVIEW),
        # An override replaces even an exact version.
        (["--overrides", "o.txt", "mcp-server-fetch==2026.12.18"], {}, REVIEW),
        (["mcp-server-fetch==2026.12.18"], {"UV_OVERRIDE": "o.txt"}, REVIEW),
        # The package spec itself leaves no older release.
        (["--resolution", "lowest", "mcp-server-fetch>=2026.10.10"], {}, []),
        # Settings that pick no release.
        (["--python", "3.12", "mcp-server-fetch@latest"], {"UV_CACHE_DIR": "/cache"}, []),
    ],
)
def test_runner_settings_that_pick_the_fetch_release(
    config: RunConfig,
    clock: Iterator[datetime],
    args: list[str],
    env: dict[str, str],
    flows: list[FindingStatus],
) -> None:
    _, found = _fetch(config, clock, {"command": "uvx", "args": args, "env": env})

    assert [f.status for f in found] == flows


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("env", ["UV_RESOLUTION=lowest", "uvx", "mcp-server-fetch@latest"]),
        ("UV_RESOLUTION=lowest uvx", ["mcp-server-fetch@latest"]),
    ],
)
def test_runner_variables_before_the_command_count_too(
    config: RunConfig, clock: Iterator[datetime], command: str, args: list[str]
) -> None:
    connector, found = _fetch(config, clock, {"command": command, "args": args})

    assert [f.status for f in found] == REVIEW
    assert connector.env_keys == []


def test_review_of_an_unsettled_release_says_how_to_settle_it(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _, [finding] = _fetch(config, clock, {"command": "uvx", "args": ["mcp-server-fetch"]})

    assert "require 2026.10.10 or later" in finding.message
    assert "read-only mode" not in finding.message


def test_an_unsettled_release_does_not_matter_when_another_server_reads_private_data(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    servers = {
        "files": {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@2.4.1"]},
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
    }
    _write(config.target, ".mcp.json", json.dumps({"mcpServers": servers}))

    flows = [f for f in _run(config, clock).findings if f.rule_id == "mcp-toxic-flow"]

    assert [f.status for f in flows] == CONFIRMED


def test_unknown_server_completing_a_partial_flow_needs_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".vscode/mcp.json",
        """{
  // editor-managed form with comments and trailing commas
  "servers": {
    "files": {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@2.4.1"]},
    "internal": {"type": "http", "url": "https://mcp.internal.example/mcp"},
  },
}
""",
    )

    report = _run(config, clock)

    assert _rules(report) == [("mcp-toxic-flow", FindingStatus.NEEDS_REVIEW)]
    unknown = next(c for c in report.inventories[0].connectors if c.name == "internal")
    assert unknown.catalog_id is None and unknown.capabilities == []


def test_known_servers_without_a_full_flow_are_clean(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "files": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.1", "."],
                    },
                    "time": {"command": "uvx", "args": ["mcp-server-time==2026.11.27"]},
                }
            }
        ),
    )

    report = _run(config, clock)

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED
    files = report.inventories[0].connectors[0]
    assert files.capabilities == [Capability.READS_PRIVATE, Capability.WRITES]
    assert files.pinned is True


@pytest.mark.parametrize(
    ("command", "args", "package", "pinned"),
    [
        ("npx", ["-y", "@scope/pkg"], "@scope/pkg", False),
        ("npx", ["-y", "@scope/pkg@1.2.3"], "@scope/pkg@1.2.3", True),
        ("npx", ["pkg@^1.2.0"], "pkg@^1.2.0", False),
        ("npx", ["pkg@latest"], "pkg@latest", False),
        ("npx", ["--package=pkg@1.0.0", "bin"], "pkg@1.0.0", True),
        ("npx", ["-p", "pkg", "bin"], "pkg", False),
        ("pnpm", ["dlx", "pkg@2.0.0"], "pkg@2.0.0", True),
        ("uvx", ["mcp-server-git"], "mcp-server-git", False),
        ("uvx", ["--python", "3.12", "tool==1.0.0"], "tool==1.0.0", True),
        ("uvx", ["--from", "pkg@1.0.0", "tool"], "pkg@1.0.0", True),
        ("pipx", ["run", "pkg>=1"], "pkg>=1", False),
        ("docker", ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/o/img"], "ghcr.io/o/img", False),
        ("docker", ["run", "ghcr.io/o/img:1.4"], "ghcr.io/o/img:1.4", True),
        ("docker", ["run", "img@sha256:" + "a" * 64], "img@sha256:" + "a" * 64, True),
        ("npx", ["github:org/repo"], "github:org/repo", None),
        ("npx", ["C:\\srv\\server.js"], "C:\\srv\\server.js", None),
        # PEP 440 exact versions are pins.
        ("uvx", ["pkg==1.0"], "pkg==1.0", True),
        ("uvx", ["pkg==1.0.0rc1"], "pkg==1.0.0rc1", True),
        ("uvx", ["pkg==1.0.0.post1"], "pkg==1.0.0.post1", True),
        ("uvx", ["pkg>=1.0"], "pkg>=1.0", False),
        # Flags with values are skipped; an unknown flag leaves the package undecided.
        ("uvx", ["--prerelease", "allow", "pkg==1.0.0"], "pkg==1.0.0", True),
        ("npx", ["--prefix", "dir", "pkg@1.0.0"], "pkg@1.0.0", True),
        ("npx", ["--some-new-flag", "value", "pkg"], None, None),
        ("docker", ["run", "--cap-drop", "ALL", "ghcr.io/o/img:1.0"], "ghcr.io/o/img:1.0", True),
        ("docker", ["run", "--unknown", "x", "ghcr.io/o/img"], None, None),
        ("docker", ["run", "-i", "--rm", "${IMAGE}"], "${IMAGE}", None),
    ],
)
def test_package_specs(
    command: str, args: list[str], package: str | None, pinned: bool | None
) -> None:
    assert _package(command, _RUNNERS[command], args) == (package, pinned)


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("OPENAI_API_KEY", True),
        ("apiKey", True),
        ("X-API-Key", True),
        ("Authorization", True),
        ("GITHUB_PERSONAL_ACCESS_TOKEN", True),
        ("DB_PASSWORD", True),
        ("MAX_TOKENS", False),
        ("AUTHOR", False),
        ("SESSION_TIMEOUT", False),
        ("AUTH_TYPE", False),
        ("TOKEN_FILE", False),
        ("CLIENT_ID", False),
    ],
)
def test_secret_names(name: str, secret: bool) -> None:
    assert secret_name(name) is secret


def test_unpinned_archived_and_code_execution(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "slack": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-slack"],
                    },
                    "browser": {"command": "npx", "args": ["@playwright/mcp@0.0.41"]},
                }
            }
        ),
    )

    report = _run(config, clock)

    assert _rules(report) == [
        ("mcp-archived-package", FindingStatus.CONFIRMED),
        ("mcp-code-execution", FindingStatus.NEEDS_REVIEW),
        ("mcp-toxic-flow", FindingStatus.CONFIRMED),
        ("mcp-unpinned-package", FindingStatus.CONFIRMED),
    ]


def test_literal_credentials_are_reported_without_their_values(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".cursor/mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "literal": {
                        "command": "node",
                        "args": ["server.js", "--api-key", SECRET],
                        "env": {"SERVICE_TOKEN": SECRET, "LOG_LEVEL": "debug"},
                    },
                    "remote": {
                        "url": f"https://mcp.example.com/mcp?api_key={SECRET}",
                        "headers": {"Authorization": f"Bearer {SECRET}"},
                    },
                    "referenced": {
                        "command": "node",
                        "env": {
                            "A_TOKEN": "${env:A_TOKEN}",
                            "B_SECRET": "${B_SECRET:-}",
                            "C_PASSWORD": "<your password>",
                            "D_API_KEY": "",
                        },
                        "headers": {"Authorization": "Bearer ${input:token}"},
                    },
                }
            },
            indent=2,
        ),
    )

    report = _run(config, clock)

    secrets = [f for f in report.findings if f.rule_id == "mcp-literal-credential"]
    assert sorted(f.evidence[0].snippet or "" for f in secrets) == [
        "--api-key: [redacted]",
        "Authorization: [redacted]",
        "SERVICE_TOKEN: [redacted]",
        "api_key (URL query): [redacted]",
    ]
    assert all(f.status is FindingStatus.CONFIRMED for f in secrets)
    assert SECRET not in report.model_dump_json()
    literal = next(c for c in report.inventories[0].connectors if c.name == "literal")
    assert literal.env_keys == ["LOG_LEVEL", "SERVICE_TOKEN"]


def test_plain_http_trust_and_header_helpers(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        ".gemini/settings.json",
        json.dumps(
            {
                "mcpServers": {
                    "plain": {"httpUrl": "http://mcp.example.com/mcp", "trust": True},
                    "local": {"url": "http://localhost:8080/sse"},
                }
            },
            indent=2,
        ),
    )
    _write(
        config.target,
        ".codex/config.toml",
        '[mcp_servers.remote]\nurl = "https://mcp.example.com/mcp"\n'
        'http_headers_helper = "./get-headers.sh"\n\n'
        '[mcp_servers.off]\ncommand = "npx"\nargs = ["-y", "some-server"]\nenabled = false\n',
    )

    report = _run(config, clock)

    assert _rules(report) == [
        ("mcp-command-on-load", FindingStatus.NEEDS_REVIEW),
        ("mcp-confirmations-skipped", FindingStatus.CONFIRMED),
        ("mcp-plain-http", FindingStatus.CONFIRMED),
        ("mcp-unpinned-package", FindingStatus.CONFIRMED),
    ]
    by_name = {c.name: c for c in report.inventories[0].connectors}
    assert by_name["plain"].transport == "http"
    assert by_name["local"].transport == "sse"
    assert by_name["off"].disabled is True
    assert by_name["remote"].config.start_line == 1
    helper = next(f for f in report.findings if f.rule_id == "mcp-command-on-load")
    assert helper.locations[0].start_line == 3


def test_continue_yaml_and_unreadable_files(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        ".continue/mcpServers/browser.yaml",
        "name: Browser\nversion: 0.0.1\nschema: v1\nmcpServers:\n"
        "  - name: playwright\n    type: stdio\n    command: npx\n"
        '    args: ["@playwright/mcp@0.0.41"]\n',
    )
    _write(config.target, ".cursor/mcp.json", '{"mcpServers": {')

    report = _run(config, clock)

    assert _rules(report) == [
        ("mcp-code-execution", FindingStatus.NEEDS_REVIEW),
        ("mcp-config-unreadable", FindingStatus.NEEDS_REVIEW),
    ]
    [connector] = report.inventories[0].connectors
    assert (connector.client, connector.name, connector.config.start_line) == (
        "continue",
        "playwright",
        5,
    )


def test_unrelated_files_and_vendored_dirs_are_ignored(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    github = json.dumps({"mcpServers": {"g": {"url": "https://api.githubcopilot.com/mcp/"}}})
    _write(config.target, "node_modules/pkg/.mcp.json", github)
    _write(config.target, "docs/mcp.json", github)
    _write(config.target, ".gemini/other.json", github)

    report = _run(config, clock)

    assert report.findings == []
    assert report.inventories[0].connectors == []


def test_catalog_entries_are_well_formed() -> None:
    catalog = load_catalog()

    assert catalog.version == "2026-12-25"
    npm = set(catalog.packages)
    names = npm | {normalize_package(n) for n in npm} | set(catalog.python_packages)
    for table in (catalog.packages, catalog.python_packages, catalog.hosts):
        assert all(entry.archived <= names for entry in table.values())
    assert not npm & set(catalog.python_packages)


@pytest.mark.parametrize("package", ["mcp-server-sqlite", "mcp_server_sentry"])
def test_archived_python_servers_are_reported(
    config: RunConfig, clock: Iterator[datetime], package: str
) -> None:
    servers = {
        "old": {"command": "uvx", "args": [f"{package}==2025.4.25"]},
        "kept": {"command": "uvx", "args": ["mcp-server-time==2026.12.18"]},
        # The same name on npm is another project.
        "npm": {"command": "npx", "args": ["-y", "mcp-server-sqlite@0.0.2"]},
        "vendor": {"command": "npx", "args": ["-y", "@sentry/mcp-server@4.9.0"]},
    }
    _write(config.target, ".mcp.json", json.dumps({"mcpServers": servers}))

    archived = [f for f in _run(config, clock).findings if f.rule_id == "mcp-archived-package"]

    assert len(archived) == 1
    assert "'old'" in archived[0].message


def test_jsonc_keeps_strings_and_line_numbers() -> None:
    text = '{\n  "a": "// not a comment, /* nor this */",\n  /* gone */ "b": [1, 2,],\n}\n'

    assert load_jsonc(text) == {"a": "// not a comment, /* nor this */", "b": [1, 2]}


def test_values_that_are_not_credentials_are_not_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".cursor/mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "s": {
                        "command": "node",
                        "args": ["server.js", "--max-tokens", "4096"],
                        "env": {
                            "MAX_TOKENS": "4096",
                            "AUTHOR": "someone",
                            "USE_AUTH": True,
                            "AUTH_TOKEN": "sk-...",
                            "API_KEY": "insert-key-here",
                            "GITHUB_TOKEN": "ghp_xxxxxxxxxxxx",
                            "GOOGLE_APPLICATION_CREDENTIALS": "./service-account.json",
                        },
                    }
                }
            }
        ),
    )

    report = _run(config, clock)

    assert report.findings == []


def test_credentials_in_commands_package_urls_and_docker_env_are_not_stored(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "inline": {"command": f"API_KEY={SECRET} npx -y pkg@1.0.0"},
                    "git": {
                        "command": "uvx",
                        "args": ["--from", f"git+https://user:{SECRET}@git.example/x.git", "tool"],
                    },
                    "docker": {
                        "command": "docker",
                        "args": ["run", "-i", "--rm", "-e", f"SERVICE_TOKEN={SECRET}", "img:1.0"],
                    },
                    "proxy": {
                        "command": "cmd",
                        "args": [
                            "/c",
                            "npx",
                            "mcp-remote@0.1.0",
                            "https://mcp.example.com",
                            "--header",
                            f"Authorization: Bearer {SECRET}",
                        ],
                    },
                }
            },
            indent=2,
        ),
    )

    report = _run(config, clock)

    labels = sorted(
        f.evidence[0].snippet or ""
        for f in report.findings
        if f.rule_id == "mcp-literal-credential"
    )
    assert labels == [
        "API_KEY: [redacted]",
        "Authorization (header argument): [redacted]",
        "SERVICE_TOKEN: [redacted]",
        "package URL credentials: [redacted]",
    ]
    assert SECRET not in report.model_dump_json()
    by_name = {c.name: c for c in report.inventories[0].connectors}
    assert by_name["inline"].command == "npx"
    assert by_name["git"].package == "git+https://git.example/x.git"
    assert by_name["proxy"].command == "npx"


def test_one_odd_entry_or_file_does_not_stop_the_check(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".cursor/mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "broken-url": {"url": "http://[::1/mcp"},
                    "odd": {"command": 5, "args": "not-a-list", "env": {"N": 1}},
                    "github": {"url": "https://api.githubcopilot.com/mcp/"},
                }
            }
        ),
    )
    _write(config.target, ".mcp.json", "[" * 100_000)
    _write(
        config.target,
        ".continue/mcpServers/bad.yaml",
        f'mcpServers:\n  - name: x\n    env:\n      API_KEY: "{SECRET}\n',
    )

    report = _run(config, clock)

    assert report.run.checks[0].outcome is CheckOutcome.FAILED
    unreadable = [f for f in report.findings if f.rule_id == "mcp-config-unreadable"]
    assert sorted(f.locations[0].path for f in unreadable) == [
        ".continue/mcpServers/bad.yaml",
        ".mcp.json",
    ]
    assert SECRET not in report.model_dump_json()
    assert len(report.inventories[0].connectors) == 3


def test_tool_restrictions_turn_a_toxic_flow_into_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"gh": {"url": "https://api.githubcopilot.com/mcp/readonly"}}}),
    )
    _write(
        config.target,
        ".gemini/settings.json",
        json.dumps(
            {
                "mcp": {"excluded": ["gh"]},
                "mcpServers": {"gh": {"httpUrl": "https://api.githubcopilot.com/mcp/"}},
            }
        ),
    )
    _write(
        config.target,
        ".codex/config.toml",
        '[mcp_servers.gh]\nurl = "https://api.githubcopilot.com/mcp/"\n'
        'enabled_tools = ["get_issue"]\n',
    )

    report = _run(config, clock)

    flows = sorted((f.locations[0].path, f.status) for f in report.findings)
    assert flows == [
        (".codex/config.toml", FindingStatus.NEEDS_REVIEW),
        (".mcp.json", FindingStatus.NEEDS_REVIEW),
    ]
    gemini = next(c for c in report.inventories[0].connectors if c.client == "gemini-cli")
    assert gemini.disabled is True


def test_read_only_proxy_urls_restrict_the_server(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "gh": {
                        "command": "npx",
                        "args": ["mcp-remote@0.1.0", "https://api.githubcopilot.com/mcp/readonly"],
                    }
                }
            }
        ),
    )

    report = _run(config, clock)

    [connector] = report.inventories[0].connectors
    assert (connector.catalog_id, connector.limited) == ("github", True)
    [flow] = report.findings
    assert (flow.rule_id, flow.status) == ("mcp-toxic-flow", FindingStatus.NEEDS_REVIEW)


@pytest.mark.parametrize(
    ("setting", "status"),
    [
        ("enabled_tools = []", FindingStatus.NEEDS_REVIEW),
        ("disabled_tools = []", FindingStatus.CONFIRMED),
        ('disabled_tools = ["create_issue"]', FindingStatus.NEEDS_REVIEW),
    ],
)
def test_empty_allowlists_restrict_and_empty_denylists_do_not(
    config: RunConfig, clock: Iterator[datetime], setting: str, status: FindingStatus
) -> None:
    _write(
        config.target,
        ".codex/config.toml",
        f'[mcp_servers.gh]\nurl = "https://api.githubcopilot.com/mcp/"\n{setting}\n',
    )

    report = _run(config, clock)

    [flow] = report.findings
    assert (flow.rule_id, flow.status) == ("mcp-toxic-flow", status)


def test_credential_lines_point_at_the_exact_key(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".cursor/mcp.json",
        '{\n  "mcpServers": {\n    "s": {\n      "command": "node",\n      "env": {\n'
        '        "GITHUB_TOKEN": "${env:GITHUB_TOKEN}",\n'
        f'        "TOKEN": "{SECRET}"\n      }}\n    }}\n  }}\n}}\n',
    )
    _write(
        config.target,
        ".continue/mcpServers/db.yaml",
        "name: sqlite\nversion: 0.0.1\nschema: v1\nmcpServers:\n  - name: sqlite\n"
        '    command: uvx\n    args: ["mcp-server-sqlite==2025.4.25"]\n',
    )

    report = _run(config, clock)

    [secret] = [f for f in report.findings if f.rule_id == "mcp-literal-credential"]
    assert secret.locations[0].start_line == 7
    sqlite = next(c for c in report.inventories[0].connectors if c.name == "sqlite")
    assert sqlite.config.start_line == 5
    assert sqlite.catalog_id == "sqlite"


@pytest.mark.parametrize("quote", ["'", '"'])
def test_direct_reference_passwords_with_quotes_are_redacted(
    config: RunConfig, clock: Iterator[datetime], quote: str
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "direct": {
                        "command": "uvx",
                        "args": [
                            "--from",
                            f"tool @ https://user:{quote}{SECRET}@files.example/tool-1.0.tar.gz",
                            "tool",
                        ],
                    }
                }
            }
        ),
    )

    report = _run(config, clock)

    assert SECRET not in report.model_dump_json()
    [connector] = report.inventories[0].connectors
    assert connector.package == "tool @ https://files.example/tool-1.0.tar.gz"
    assert "mcp-literal-credential" in {f.rule_id for f in report.findings}


def test_direct_references_paths_with_spaces_and_proxies(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".cursor/mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "direct": {
                        "command": "uvx",
                        "args": [
                            "--from",
                            f"tool @ https://user:{SECRET}@files.example/tool-1.0.tar.gz?sig=x",
                            "tool",
                        ],
                    },
                    "spaced": {
                        "command": "C:\\Program Files\\nodejs\\npx.cmd",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                    },
                    "proxy-plain": {
                        "command": "npx",
                        "args": [
                            "mcp-remote@0.1.0",
                            "http://${TOKEN}@mcp.example.com/sse",
                            f"--header=Authorization: Bearer {SECRET}",
                        ],
                    },
                    "proxy-known": {
                        "command": "npx",
                        "args": ["mcp-remote@0.1.0", "https://api.githubcopilot.com/mcp/"],
                    },
                    "odd-transport": {"type": "carrier-pigeon", "url": "https://mcp.example.com"},
                }
            },
            indent=2,
        ),
    )

    report = _run(config, clock)

    assert SECRET not in report.model_dump_json()
    by_name = {c.name: c for c in report.inventories[0].connectors}
    assert by_name["direct"].package == "tool @ https://files.example/tool-1.0.tar.gz"
    assert by_name["spaced"].command == "npx"
    assert by_name["spaced"].catalog_id == "github"
    assert by_name["proxy-plain"].url_host == "mcp.example.com"
    assert by_name["proxy-known"].catalog_id == "github"
    assert by_name["odd-transport"].transport == "unknown"
    rules = sorted(
        (f.rule_id, (f.evidence[0].snippet if f.evidence else "")) for f in report.findings
    )
    assert ("mcp-literal-credential", "package URL credentials: [redacted]") in rules
    assert ("mcp-literal-credential", "Authorization (header argument): [redacted]") in rules
    assert ("mcp-plain-http", "http://mcp.example.com") in rules
    assert ("mcp-archived-package", "@modelcontextprotocol/server-github") in rules


def test_fetch_alone_is_a_toxic_flow_and_names_match_per_ecosystem(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"web": {"command": "uvx", "args": ["mcp_server_fetch==1.0"]}}}),
    )
    _write(
        config.target,
        ".cursor/mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "lookalike": {
                        "command": "npx",
                        "args": ["@modelcontextprotocol/server_filesystem@1.0.0"],
                    }
                }
            }
        ),
    )

    report = _run(config, clock)

    [flow] = report.findings
    assert (flow.locations[0].path, flow.status) == (".mcp.json", FindingStatus.CONFIRMED)
    lookalike = next(c for c in report.inventories[0].connectors if c.name == "lookalike")
    assert lookalike.catalog_id is None


def test_continue_names_with_comments_keep_their_line(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".continue/mcpServers/db.yaml",
        "mcpServers:\n  - name: sqlite  # local database\n    command: uvx\n"
        '    args: ["mcp-server-sqlite==2025.4.25"]\n',
    )

    report = _run(config, clock)

    assert report.inventories[0].connectors[0].config.start_line == 2


@pytest.mark.parametrize("text", ["1/* unfinished", "1/*c*/2"])
def test_jsonc_rejects_malformed_comments(text: str) -> None:
    with pytest.raises(ValueError):
        load_jsonc(text)


@pytest.mark.parametrize(
    "document",
    [
        {"mcpServers": {"x": {"command": "npx", "args": ["a." * 100_000]}}},
        {"mcpServers": {f"s{i}": {"command": "node"} for i in range(20_000)}},
        {
            "mcpServers": {
                f"s{i}": {"command": "node", "env": {"API_TOKEN": "abcdef" + str(i)}}
                for i in range(10_000)
            }
        },
        {"mcpServers": {"x": {"command": " ".join(["A=1"] * 100_000) + " npx pkg"}}},
        {"mcpServers": {"x": {"command": "npx", "args": ["https://a/" + "[" * 200_000 + "@h"]}}},
        {
            "mcpServers": {
                "x": {
                    "command": "npx",
                    # 200k: quadratic reading takes minutes, while CI on 3.12 with coverage
                    # reads 500k in about 15 s.
                    "args": ["git+https://u:abcdef123456@" + "h" * 200_000 + "/r"],
                }
            }
        },
        {"mcpServers": {"x": {"command": "npx", "args": [",".join(["https://u:p@h/x"] * 50_000)]}}},
    ],
)
def test_hostile_configs_are_read_in_linear_time(
    config: RunConfig, clock: Iterator[datetime], document: dict[str, object]
) -> None:
    import time

    _write(config.target, ".mcp.json", json.dumps(document))

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 15


def test_package_url_credentials_never_reach_the_report_whatever_the_scheme(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for spec in (f"1git+https://u:{SECRET}@h.example/p", f"x-https://u:{SECRET}@h.example/p"):
        _write(
            config.target,
            ".mcp.json",
            json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", spec]}}}),
        )

        report = _run(config, clock)

        assert SECRET not in report.model_dump_json()


@pytest.mark.parametrize(
    "text",
    [
        '{"mcpServers":{"s":{"command":"' + '\\"' * 100_000 + '"}}}',
        "{\n" + "\n" * 500_000 + '"mcpServers":{"s":{"command":"node","trust":true}}}',
    ],
)
def test_hostile_json_text_is_read_in_linear_time(
    config: RunConfig, clock: Iterator[datetime], text: str
) -> None:
    import time

    _write(config.target, ".mcp.json", text)
    _write(config.target, ".gemini/settings.json", text)

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 15


@pytest.mark.parametrize(
    "spec",
    [
        "git+https://u:pa/" + SECRET + "@h.example/p",
        "https://u:p?" + SECRET + "@h.example/x",
        "https://u:p#" + SECRET + "@h.example/x",
        "https://u:p://" + SECRET + "@h.example/p",
    ],
)
def test_credentials_with_url_delimiters_never_reach_the_report(
    config: RunConfig, clock: Iterator[datetime], spec: str
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", spec]}}}),
    )

    assert SECRET not in _run(config, clock).model_dump_json()


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        (".codex/config.toml", "\n" * 300_000 + "[mcp_servers.s]\ncommand = 'npx'\n"),
        (".continue/mcpServers/a.yaml", "mcpServers:\n" + "\n" * 300_000 + "  - name: s\n"),
    ],
)
def test_blank_lines_do_not_make_line_lookups_quadratic(
    config: RunConfig, clock: Iterator[datetime], rel: str, text: str
) -> None:
    import time

    _write(config.target, rel, text)

    started = time.monotonic()
    report = _run(config, clock)
    assert time.monotonic() - started < 10
    [inventory] = report.inventories
    marker = "[mcp_servers" if rel.endswith(".toml") else "- name"
    expected = text.count("\n", 0, text.index(marker)) + 1
    assert inventory.connectors[0].config.start_line == expected


def test_yaml_server_lines_survive_trailing_comments_and_many_servers(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    servers = "".join(f"  - name: s{i}  # note\n\n    command: node\n" for i in range(150))
    _write(config.target, ".continue/mcpServers/a.yaml", "mcpServers:\n" + servers)

    [inventory] = _run(config, clock).inventories

    lines = [c.config.start_line for c in inventory.connectors]
    assert lines == [2 + 3 * i for i in range(150)]


@pytest.mark.parametrize(
    ("spec", "kept"),
    [
        ("git+https://github.com/org/repo@v1.0", "git+https://github.com/org/repo@v1.0"),
        # After a port, "u:2024/x@h" and "host:2024/repo@ref" look alike: the reference is dropped.
        ("git+https://host:8080/org/repo@v1.0", "git+https://v1.0"),
        ("git+https://u:2024/" + SECRET + "@github.com/o/r", "git+https://github.com/o/r"),
        ("https://[::1]/org/repo@v1", "https://[::1]/org/repo@v1"),
        (
            "git+https://u:" + SECRET + "@github.com/org/repo@v1.0",
            "git+https://github.com/org/repo@v1.0",
        ),
    ],
)
def test_git_references_are_kept_while_credentials_go(
    config: RunConfig, clock: Iterator[datetime], spec: str, kept: str
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"s": {"command": "uvx", "args": ["--from", spec, "tool"]}}}),
    )

    report = _run(config, clock)

    [inventory] = report.inventories
    assert inventory.connectors[0].package == kept
    assert SECRET not in report.model_dump_json()


_PORT_CASES = pytest.mark.parametrize(
    ("spec", "credential"),
    [
        ("git+https://host.example:8080/org/repo@v1.0", False),
        ("https://reg.example:8443/npm/@scope/pkg/-/pkg-1.0.0.tgz", False),
        ("https://[::1]:8080/o/r@v1", False),
        ("git+https://user:" + SECRET + "/b://c@host.example/r", True),
        ("git+https://user:" + SECRET + "@host.example/r", True),
        ("https://first.last:ab/" + SECRET + "@host.example/x", True),
        ("git+ssh://git@github.com/o/a.git,https://user:" + SECRET + "@h2.example/y", True),
    ],
)


def test_an_encoded_dot_after_localhost_is_not_a_local_host(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"s": {"url": "http://localhost%2eevil.example/mcp"}}}),
    )

    assert "mcp-plain-http" in {f.rule_id for f in _run(config, clock).findings}


@pytest.mark.parametrize(
    ("url", "plain"),
    [
        ("http://[2001:db8::1%$ETH]/mcp", True),
        ("http://[2001:db8::1%25eth0]/mcp", True),
        ("http://[::1%25eth0]/mcp", False),
    ],
)
def test_an_ipv6_zone_id_does_not_change_the_host(
    config: RunConfig, clock: Iterator[datetime], url: str, plain: bool
) -> None:
    _write(config.target, ".mcp.json", json.dumps({"mcpServers": {"s": {"url": url}}}))

    found = [f for f in _run(config, clock).findings if f.rule_id == "mcp-plain-http"]

    assert bool(found) is plain
    assert all("%" not in f.message for f in found)


@_PORT_CASES
def test_a_port_before_a_path_is_not_reported_as_a_credential(
    config: RunConfig, clock: Iterator[datetime], spec: str, credential: bool
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", spec]}}}),
    )

    report = _run(config, clock)

    assert ("mcp-literal-credential" in {f.rule_id for f in report.findings}) is credential
    assert SECRET not in report.model_dump_json()


def test_continue_yaml_with_many_unpinned_servers_is_linear(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    import time

    servers = "".join(
        f"  - name: s{i}\n    command: npx\n    args: [pkg{i}]\n" for i in range(6_000)
    )
    _write(config.target, ".continue/mcpServers/a.yaml", "mcpServers:\n" + servers)

    started = time.monotonic()
    report = _run(config, clock)
    assert time.monotonic() - started < 15
    assert sum(f.rule_id == "mcp-unpinned-package" for f in report.findings) == 6_000


def test_every_url_in_one_argument_loses_its_credentials(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    spec = f"git+https://h.example/x,https://u:{SECRET}@h2.example/y"
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", spec]}}}),
    )

    assert SECRET not in _run(config, clock).model_dump_json()


@pytest.mark.parametrize("command", ["env -i npx pkg", "env -u HOME --chdir=/x -- npx pkg"])
def test_env_options_do_not_hide_the_program(
    config: RunConfig, clock: Iterator[datetime], command: str
) -> None:
    _write(config.target, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command}}}))

    assert "mcp-unpinned-package" in {f.rule_id for f in _run(config, clock).findings}


@pytest.mark.parametrize(
    "spec",
    [
        "git+https://user:abc://" + SECRET + "@host.example/r",
        "https://user:p@ss://" + SECRET + "@host.example/x",
        "git+https://user:" + SECRET + "/b://c@host.example/r",
        "https://us/er:" + SECRET + "@host.example/x",
        "https://user://" + SECRET + "/x@host.example",
        "https://[user:" + SECRET + "]/x@host.example",
        "https://user:" + SECRET + "?x#y@host.example",
        "https://[:a]/" + SECRET + "#@host.example",
        "https://[::]" + SECRET + "/@host.example",
        "git+ssh://git@github.com/o/a.git,https://user:" + SECRET + "@h2.example/y",
        "https://[::1%" + SECRET + "]/x@host.example",
    ],
)
def test_credentials_holding_a_scheme_never_reach_the_report(
    config: RunConfig, clock: Iterator[datetime], spec: str
) -> None:
    _write(
        config.target,
        ".mcp.json",
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", spec]}}}),
    )

    report = _run(config, clock)

    assert SECRET not in report.model_dump_json()
    assert "user" not in (report.inventories[0].connectors[0].package or "")
