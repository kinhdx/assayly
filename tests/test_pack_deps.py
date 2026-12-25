from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Report, Severity
from assayly.packs.app.deps import (
    DependencyExistenceCheck,
    UrllibHttpClient,
    declarations,
    registry_url,
)
from conftest import FakeRunner, run_checks

NPM = "https://registry.npmjs.org/"
PYPI = "https://pypi.org/pypi/"


@dataclass
class FakeHttp:
    """Registry double: listed URLs return their status, everything else exists (200)."""

    statuses: dict[str, list[int] | int] = field(default_factory=dict)
    error: OSError | None = None
    requested: list[str] = field(default_factory=list)

    def status(self, url: str) -> int:
        self.requested.append(url)
        if self.error:
            raise self.error
        value = self.statuses.get(url, 200)
        if isinstance(value, list):
            return value.pop(0)
        return value


@pytest.fixture
def online(config: RunConfig) -> RunConfig:
    return config.model_copy(update={"allow_network": True})


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _package_json(target: Path, rel: str = "package.json", **sections: dict[str, str]) -> None:
    _write(target, rel, json.dumps({"name": "demo-app", **sections}, indent=2))


def _run(config: RunConfig, clock: Iterator[datetime], http: FakeHttp) -> Report:
    return run_checks(
        config, clock, FakeRunner(), DependencyExistenceCheck(http=http, workers=2, retry_delay=0)
    )


def test_unpublished_npm_package_is_confirmed(online: RunConfig, clock: Iterator[datetime]) -> None:
    _package_json(online.target, dependencies={"react": "^18.0.0", "react-magic-auth": "^1.2.0"})
    http = FakeHttp({f"{NPM}react-magic-auth": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.CONFIRMED
    assert finding.severity is Severity.HIGH
    assert "react-magic-auth" in finding.message
    assert (finding.locations[0].path, finding.locations[0].start_line) == ("package.json", 5)
    assert f"{NPM}react-magic-auth returned HTTP 404" in finding.evidence[0].description
    assert finding.classifications[0].id == "CWE-1357"


def test_unpublished_pypi_package_is_confirmed(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "requirements.txt", "requests>=2\n# comment\nfastapi-turbo-auth==0.1\n")
    http = FakeHttp({f"{PYPI}fastapi-turbo-auth/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.CONFIRMED
    assert (finding.locations[0].path, finding.locations[0].start_line) == ("requirements.txt", 3)


def test_all_published_packages_pass(online: RunConfig, clock: Iterator[datetime]) -> None:
    _package_json(online.target, dependencies={"react": "^18"}, devDependencies={"vitest": "1"})
    _write(online.target, "requirements.txt", "requests\n")

    report = _run(online, clock, FakeHttp())

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED
    # Each declaration file counts once as a file the check applies to.
    assert report.run.checks[0].inputs == 2


def test_no_dependency_file_means_nothing_to_check(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _package_json(online.target)  # no dependency to look up

    report = _run(online, clock, FakeHttp())

    assert (report.run.checks[0].inputs, report.run.checks[0].finding_count) == (0, 0)


@pytest.mark.parametrize(
    "setup",
    [
        lambda t: _package_json(t, dependencies={"@acme/ui": "1.0.0"}),
        lambda t: (
            _package_json(t, dependencies={"acme-ui": "1.0.0"}),
            _write(t, ".npmrc", "registry=https://npm.example.internal/\n"),
        ),
    ],
    ids=["npm-scope", "npmrc-registry"],
)
def test_possibly_private_npm_package_needs_review(
    online: RunConfig, clock: Iterator[datetime], setup: object
) -> None:
    setup(online.target)  # type: ignore[operator]
    http = FakeHttp({f"{NPM}@acme%2Fui": 404, f"{NPM}acme-ui": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert "private registry" in finding.message


def test_private_python_index_downgrades_to_review(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "requirements.txt",
        "--extra-index-url https://pypi.example.internal/simple\nacme-core==1\n",
    )
    http = FakeHttp({f"{PYPI}acme-core/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_non_registry_specs_and_local_packages_are_not_looked_up(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _package_json(
        online.target,
        dependencies={
            "local-lib": "file:../lib",
            "linked": "link:../linked",
            "ws-pkg": "workspace:*",
            "from-git": "git+https://example.com/x.git",
            "from-github": "someone/repo",
            "tarball": "https://example.com/x.tgz",
            "shared": "*",
            "aliased": "npm:real-name@^2.0.0",
        },
        workspaces=["packages/*"],  # type: ignore[arg-type]
    )
    _write(online.target, "packages/shared/package.json", json.dumps({"name": "shared"}))
    _write(
        online.target,
        "requirements.txt",
        "-r base.txt\n-e .\n./vendor/pkg\npkg @ https://example.com/p.whl\n"
        "https://example.com/q.whl\n",
    )
    http = FakeHttp()

    _run(online, clock, http)

    assert http.requested == [f"{NPM}real-name"]


def test_pyproject_dependencies_are_read(online: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        online.target,
        "pyproject.toml",
        """
[project]
name = "demo_app"
dependencies = ["httpx>=0.27", "Demo-App[extra]"]

[project.optional-dependencies]
dev = ["pytest"]

[dependency-groups]
lint = ["ruff", {include-group = "dev"}]

[tool.poetry.dependencies]
python = "^3.11"
Flask = "^3"
mylib = {path = "../mylib"}

[tool.poetry.group.test.dependencies]
hypothesis = "*"
""",
    )

    found = sorted(d.name for d in declarations(online.target))

    assert found == ["Flask", "httpx", "hypothesis", "pytest", "ruff"]


def test_registry_lookups_are_deduplicated_across_manifests(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "requirements.txt", "Ghost_Pkg==1\n")
    _write(online.target, "api/requirements-dev.txt", "ghost.pkg\n")
    http = FakeHttp({f"{PYPI}ghost-pkg/json": 404})

    [finding] = _run(online, clock, http).findings

    assert http.requested == [f"{PYPI}ghost-pkg/json"]
    assert sorted(loc.path for loc in finding.locations) == [
        "api/requirements-dev.txt",
        "requirements.txt",
    ]


def test_vendored_directories_are_skipped(online: RunConfig, clock: Iterator[datetime]) -> None:
    _package_json(online.target, "node_modules/x/package.json", dependencies={"ghost": "1"})
    http = FakeHttp()

    _run(online, clock, http)

    assert http.requested == []


@pytest.mark.parametrize(
    "http",
    [FakeHttp(error=OSError("no route to host")), FakeHttp({f"{NPM}react": [503, 500]})],
    ids=["unreachable", "server-error"],
)
def test_registry_failure_is_an_error_never_a_finding(
    online: RunConfig, clock: Iterator[datetime], http: FakeHttp
) -> None:
    _package_json(online.target, dependencies={"react": "^18"})

    report = _run(online, clock, http)

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.ERROR


def test_transient_server_error_is_retried(online: RunConfig, clock: Iterator[datetime]) -> None:
    _package_json(online.target, dependencies={"react": "^18"})
    http = FakeHttp({f"{NPM}react": [503, 200]})

    report = _run(online, clock, http)

    assert report.run.checks[0].outcome is CheckOutcome.PASSED


def test_without_network_opt_in_nothing_is_sent(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _package_json(config.target, dependencies={"react": "^18"})
    http = FakeHttp()

    [result] = _run(config, clock, http).run.checks

    assert result.outcome is CheckOutcome.SKIPPED
    assert http.requested == []


def test_registry_urls() -> None:
    assert registry_url("npm", "@types/node") == f"{NPM}@types%2Fnode"
    assert registry_url("PyPI", "Zope.Interface") == f"{PYPI}zope-interface/json"


class _Registry(BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:
        self.send_response(200 if self.path == "/exists" else 404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


def test_urllib_client_reports_status_codes_with_head_requests() -> None:
    server = HTTPServer(("127.0.0.1", 0), _Registry)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        client = UrllibHttpClient(timeout=5)
        assert client.status(f"{base}/exists") == 200
        assert client.status(f"{base}/missing") == 404
    finally:
        server.shutdown()


def test_uv_workspace_members_and_direct_references_are_not_looked_up(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        """
[project]
name = "root"
dependencies = ["member-a", "lib@ git+https://example.com/lib.git", "other[x] @https://e.x/o.whl"]

[tool.uv.sources]
member-a = { workspace = true }

[tool.uv.workspace]
members = ["packages/*"]
""",
    )
    _write(online.target, "packages/b/pyproject.toml", '[project]\nname = "member_b"\n')
    _write(online.target, "requirements.txt", "member-b\nlib@ git+https://example.com/lib.git\n")
    http = FakeHttp({f"{PYPI}member-b/json": 404})

    report = _run(online, clock, http)

    # pip installs a requirements file from the index, not from the uv workspace: the member's
    # name is looked up there, and a miss is for review since a project of that name exists.
    assert http.requested == [f"{PYPI}member-b/json"]
    assert [f.status for f in report.findings] == [FindingStatus.NEEDS_REVIEW]


def test_manifests_with_a_byte_order_mark_are_read(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    text = json.dumps({"name": "demo", "dependencies": {"ghost-lib": "1"}})
    (online.target / "package.json").write_text("﻿" + text, encoding="utf-8")
    http = FakeHttp({f"{NPM}ghost-lib": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.CONFIRMED


def test_unparseable_manifest_is_reported_not_passed(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "package.json", "{ broken")
    _write(online.target, "pyproject.toml", "[project\nname=")

    report = _run(online, clock, FakeHttp())

    assert sorted(f.locations[0].path for f in report.findings) == [
        "package.json",
        "pyproject.toml",
    ]
    assert {f.rule_id for f in report.findings} == {"manifest-not-readable"}
    assert all(f.status is FindingStatus.NEEDS_REVIEW for f in report.findings)


def test_a_manifest_nested_too_deeply_is_reported_not_an_error(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "package.json", "[" * 100_000)
    _write(online.target, "pyproject.toml", "a = " + "[" * 100_000)

    report = _run(online, clock, FakeHttp())

    assert report.run.checks[0].outcome is CheckOutcome.FAILED
    assert sorted((f.rule_id, f.locations[0].path) for f in report.findings) == [
        ("manifest-not-readable", "package.json"),
        ("manifest-not-readable", "pyproject.toml"),
    ]


def test_a_manifest_with_a_number_too_long_to_convert_is_reported_not_an_error(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    # Python refuses to convert a number of more than 4,300 digits: a ValueError, not a parse error.
    _write(online.target, "package.json", '{"version": ' + "1" * 5_000 + "}")
    _write(online.target, "pyproject.toml", "a = " + "1" * 5_000 + "\n")

    report = _run(online, clock, FakeHttp())

    assert report.run.checks[0].outcome is CheckOutcome.FAILED
    assert sorted((f.rule_id, f.locations[0].path) for f in report.findings) == [
        ("manifest-not-readable", "package.json"),
        ("manifest-not-readable", "pyproject.toml"),
    ]


def test_location_points_at_the_whole_package_name(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "pyproject.toml", '[project]\nname = "sixty"\ndependencies = ["six"]\n')
    http = FakeHttp({f"{PYPI}six/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.locations[0].start_line == 3


def test_included_requirement_files_are_followed(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "requirements.txt", "-r base.txt\n--requirement=deps/extra.txt\n")
    _write(online.target, "base.txt", "ghost-base==1\n")
    _write(online.target, "deps/extra.txt", "-r ../base.txt\nrequests\n")
    http = FakeHttp({f"{PYPI}ghost-base/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.locations[0].path == "base.txt"
    assert sorted(http.requested) == [f"{PYPI}ghost-base/json", f"{PYPI}requests/json"]


def test_an_include_that_cannot_be_a_file_name_is_not_followed(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    # A NUL character, and a name longer than a file system allows: the calls raise for both.
    text = f"-r base\x00.txt\n-r {'a' * 300}.txt\n-r {'b/' * 3000}c.txt\nghost-lib==1\n"
    _write(online.target, "requirements.txt", text)
    http = FakeHttp({f"{PYPI}ghost-lib/json": 404})

    report = _run(online, clock, http)

    assert report.run.checks[0].outcome is CheckOutcome.FAILED
    assert [f.rule_id for f in report.findings] == ["dependency-not-in-registry"]


def test_local_archives_and_paths_are_not_looked_up(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "requirements.txt",
        "vendor/acme_core-1.0-py3-none-any.whl\nacme_tool-2.0.tar.gz\nlibs\\pkg\n",
    )
    http = FakeHttp()

    _run(online, clock, http)

    assert http.requested == []


@pytest.mark.parametrize(
    ("npmrc", "private"),
    [
        ("registry=https://registry.npmjs.org/\n", False),
        ("# registry=https://npm.example.internal/\n", False),
        ("@acme:registry=https://npm.example.internal/\n", False),
        ("registry = https://npm.example.internal/\n", True),
    ],
)
def test_only_active_non_public_npm_registries_count_as_private(
    online: RunConfig, clock: Iterator[datetime], npmrc: str, private: bool
) -> None:
    _package_json(online.target, dependencies={"ghost-lib": "1"})
    _write(online.target, ".npmrc", npmrc)
    http = FakeHttp({f"{NPM}ghost-lib": 404})

    [finding] = _run(online, clock, http).findings

    expected = FindingStatus.NEEDS_REVIEW if private else FindingStatus.CONFIRMED
    assert finding.status is expected


@pytest.mark.parametrize(
    "index",
    [
        '[[tool.uv.index]]\nname = "internal"\nurl = "https://pypi.example.internal/simple"\n',
        '[[tool.poetry.source]]\nname = "internal"\nurl = "https://pypi.example.internal/simple"\n',
    ],
    ids=["uv", "poetry"],
)
def test_array_of_tables_index_declarations_count_as_private(
    online: RunConfig, clock: Iterator[datetime], index: str
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        f'[project]\nname = "app"\ndependencies = ["acme-core"]\n{index}',
    )
    http = FakeHttp({f"{PYPI}acme-core/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_hash_pinned_multiline_requirements_are_read(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "requirements.txt",
        "ghost-package==1.0 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb\nrequests==2 \\\n"
        "    --hash=sha256:cccc\n",
    )
    http = FakeHttp({f"{PYPI}ghost-package/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.locations[0].start_line == 1
    assert sorted(http.requested) == [f"{PYPI}ghost-package/json", f"{PYPI}requests/json"]


def test_private_index_applies_to_included_files(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "requirements.txt",
        "--index-url https://pypi.example.internal/simple\n-r base.txt\n",
    )
    _write(online.target, "base.txt", "acme-core==1\n")
    http = FakeHttp({f"{PYPI}acme-core/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_uv_sources_only_apply_to_the_declaring_project(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "examples/demo/pyproject.toml",
        '[project]\nname = "demo"\ndependencies = ["ghost"]\n'
        '[tool.uv.sources]\nghost = { path = "../ghost" }\n',
    )
    _write(online.target, "pyproject.toml", '[project]\nname = "root"\ndependencies = ["ghost"]\n')
    http = FakeHttp({f"{PYPI}ghost/json": 404})

    [finding] = _run(online, clock, http).findings

    assert [loc.path for loc in finding.locations] == ["pyproject.toml"]


@pytest.mark.parametrize(
    ("url", "private"),
    [
        ("https://registry.npmjs.org.proxy.example/", True),
        ("https://artifactory.example/repository/registry.npmjs.org/", True),
        ("registry.npmjs.org", False),
        ("https://REGISTRY.npmjs.org./", False),
    ],
)
def test_npm_registry_is_compared_by_exact_host(url: str, private: bool) -> None:
    from assayly.packs.app._deps_reading import _npm_private_registry

    assert _npm_private_registry(f"registry={url}\n") is private


def test_private_context_of_one_project_does_not_soften_another(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "requirements.txt", "ghost-package==1\n")
    _write(
        online.target,
        "service/requirements.txt",
        "--index-url https://pypi.example.internal/simple\nghost-package==1\n",
    )
    http = FakeHttp({f"{PYPI}ghost-package/json": 404})

    findings = _run(online, clock, http).findings

    assert http.requested == [f"{PYPI}ghost-package/json"]
    by_status = {f.status: [loc.path for loc in f.locations] for f in findings}
    assert by_status == {
        FindingStatus.CONFIRMED: ["requirements.txt"],
        FindingStatus.NEEDS_REVIEW: ["service/requirements.txt"],
    }


def test_npm_registry_config_only_governs_its_own_project(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _package_json(online.target, dependencies={"ghost-lib": "1"})
    _package_json(online.target, "service/package.json", dependencies={"ghost-lib": "1"})
    _write(online.target, "service/.npmrc", "registry=https://npm.example.internal/\n")
    http = FakeHttp({f"{NPM}ghost-lib": 404})

    findings = _run(online, clock, http).findings

    by_status = {f.status: [loc.path for loc in f.locations] for f in findings}
    assert by_status == {
        FindingStatus.CONFIRMED: ["package.json"],
        FindingStatus.NEEDS_REVIEW: ["service/package.json"],
    }


@pytest.mark.parametrize(
    ("option", "private"),
    [
        ("--index-url https://pypi.org/simple", False),
        ("-i https://pypi.org/simple/", False),
        ("--extra-index-url=https://pypi.example.internal/simple", True),
        ("--find-links ./wheels", True),
        ("-i [", True),  # not a URL: the parser raises, and it is not the public index
        ("--index-url https://[pypi.org/simple", True),
    ],
)
def test_explicit_public_pypi_index_is_not_private(
    online: RunConfig, clock: Iterator[datetime], option: str, private: bool
) -> None:
    _write(online.target, "requirements.txt", f"{option}\nghost-package==1\n")
    http = FakeHttp({f"{PYPI}ghost-package/json": 404})

    [finding] = _run(online, clock, http).findings

    expected = FindingStatus.NEEDS_REVIEW if private else FindingStatus.CONFIRMED
    assert finding.status is expected


def test_uv_index_pointing_at_public_pypi_is_not_private(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        '[project]\nname = "app"\ndependencies = ["ghost-package"]\n'
        '[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n',
    )
    http = FakeHttp({f"{PYPI}ghost-package/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.CONFIRMED


def test_index_set_in_an_included_file_applies_to_the_including_file(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "requirements.txt", "-r index.txt\nacme-internal-lib==1\n")
    _write(online.target, "index.txt", "--index-url https://pypi.example.internal/simple\n")
    http = FakeHttp({f"{PYPI}acme-internal-lib/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_same_named_project_outside_a_workspace_does_not_hide_a_dependency(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _package_json(online.target, dependencies={"ghost-package": "^1.0.0"})
    _write(online.target, "examples/package.json", json.dumps({"name": "ghost-package"}))
    _write(
        online.target, "pyproject.toml", '[project]\nname = "root"\ndependencies = ["ghost-py"]\n'
    )
    _write(online.target, "examples/py/pyproject.toml", '[project]\nname = "ghost-py"\n')
    http = FakeHttp({f"{NPM}ghost-package": 404, f"{PYPI}ghost-py/json": 404})

    findings = _run(online, clock, http).findings

    assert sorted(http.requested) == sorted([f"{NPM}ghost-package", f"{PYPI}ghost-py/json"])
    assert [f.status for f in findings] == [FindingStatus.NEEDS_REVIEW] * 2


def test_declared_workspaces_resolve_sibling_packages_locally(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "package.json",
        json.dumps({"name": "root", "workspaces": ["packages/*"], "dependencies": {"ui": "*"}}),
    )
    _write(online.target, "packages/ui/package.json", json.dumps({"name": "ui"}))
    _write(
        online.target,
        "pyproject.toml",
        '[project]\nname = "root"\ndependencies = ["core"]\n'
        '[tool.uv.workspace]\nmembers = ["libs/*"]\n',
    )
    _write(online.target, "libs/core/pyproject.toml", '[project]\nname = "core"\n')
    http = FakeHttp()

    _run(online, clock, http)

    assert http.requested == []


def test_build_system_requirements_are_looked_up(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        '[build-system]\nrequires = ["hatchling>=1.26", "ghost-build-plugin"]\n'
        '[project]\nname = "app"\n',
    )
    http = FakeHttp({f"{PYPI}ghost-build-plugin/json": 404})

    [finding] = _run(online, clock, http).findings

    assert "ghost-build-plugin" in finding.message
    assert finding.status is FindingStatus.CONFIRMED


@pytest.mark.parametrize(
    "spec",
    [
        "acme-core.tgz",
        "vendor/acme-core-1.0.0.tar.gz",
        "/opt/vendor/acme-core",
        "~/acme",
        r"C:\vendor\acme",
    ],
)
def test_npm_local_tarballs_and_folders_are_not_looked_up(spec: str) -> None:
    from assayly.packs.app._deps_reading import _npm_registry_name

    assert _npm_registry_name("acme-core", spec) is None
    assert _npm_registry_name("react", "^18.2.0") == "react"


def _status(report: Report, name: str) -> FindingStatus | None:
    found = [f for f in report.findings if f.title.split(" ")[1] == name]
    return found[0].status if found else None


@pytest.mark.parametrize("pnpm", [False, True])
def test_only_workspace_members_resolve_locally(
    online: RunConfig, clock: Iterator[datetime], pnpm: bool
) -> None:
    deps = {"lib-a": "1", "lib-b": "1", "lib-c": "1"}
    if pnpm:
        _write(
            online.target,
            "pnpm-workspace.yaml",
            "# workspace\npackages:\n  - 'packages/*'\n  - \"!packages/c\"\ncatalog:\n  - x\n",
        )
        _package_json(online.target, dependencies=deps)
    else:
        _write(
            online.target,
            "package.json",
            json.dumps(
                {"name": "root", "workspaces": {"packages": ["packages/*"]}, "dependencies": deps}
            ),
        )
        _write(online.target, "packages/c/package.json", json.dumps({"name": "lib-c"}))
    _write(online.target, "packages/a/package.json", json.dumps({"name": "lib-a"}))
    _write(online.target, "tools/b/package.json", json.dumps({"name": "lib-b"}))
    if pnpm:
        _write(online.target, "packages/c/package.json", json.dumps({"name": "lib-c"}))
    http = FakeHttp({f"{NPM}lib-a": 404, f"{NPM}lib-b": 404, f"{NPM}lib-c": 404})

    report = _run(online, clock, http)

    # npm links a member; pnpm 9 links only "workspace:" specs, so a plain range goes to the
    # registry and a miss is for review (a project of that name exists in the tree).
    assert _status(report, "lib-a") is (FindingStatus.NEEDS_REVIEW if pnpm else None)
    assert _status(report, "lib-b") is FindingStatus.NEEDS_REVIEW  # outside the workspace
    assert _status(report, "lib-c") is (FindingStatus.NEEDS_REVIEW if pnpm else None)


def test_only_uv_workspace_members_resolve_locally(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        '[project]\nname = "root"\ndependencies = ["lib-x", "lib-y", "lib-z"]\n'
        '[tool.uv.workspace]\nmembers = ["libs/*"]\nexclude = ["libs/z"]\n',
    )
    for rel, name in (("libs/x", "lib-x"), ("other/y", "lib-y"), ("libs/z", "lib-z")):
        _write(online.target, f"{rel}/pyproject.toml", f'[project]\nname = "{name}"\n')
    http = FakeHttp({f"{PYPI}{n}/json": 404 for n in ("lib-x", "lib-y", "lib-z")})

    report = _run(online, clock, http)

    assert _status(report, "lib-x") is None
    assert _status(report, "lib-y") is FindingStatus.NEEDS_REVIEW
    assert _status(report, "lib-z") is FindingStatus.NEEDS_REVIEW


def test_uv_source_with_workspace_false_is_looked_up(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        '[project]\nname = "app"\ndependencies = ["ghost-package"]\n'
        "[tool.uv.sources]\nghost-package = { workspace = false }\n",
    )
    http = FakeHttp({f"{PYPI}ghost-package/json": 404})

    assert _status(_run(online, clock, http), "ghost-package") is FindingStatus.CONFIRMED


def test_a_private_index_applies_only_to_the_installs_that_read_it(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "requirements-a.txt", "ghost-a==1\n-r common.txt\n")
    _write(
        online.target,
        "requirements-b.txt",
        "--index-url https://pypi.internal.example/simple\n-r common.txt\n",
    )
    _write(online.target, "common.txt", "ghost-c==1\n")
    http = FakeHttp({f"{PYPI}ghost-a/json": 404, f"{PYPI}ghost-c/json": 404})

    report = _run(online, clock, http)

    assert _status(report, "ghost-a") is FindingStatus.CONFIRMED
    assert _status(report, "ghost-c") is FindingStatus.NEEDS_REVIEW  # also read with the index


def test_included_requirement_files_of_any_name_are_read(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(online.target, "requirements.txt", "-r base.in\n")
    _write(online.target, "base.in", "ghost-package==1\n")
    http = FakeHttp({f"{PYPI}ghost-package/json": 404})

    assert _status(_run(online, clock, http), "ghost-package") is FindingStatus.CONFIRMED


@pytest.mark.parametrize(
    ("yarnrc", "status"),
    [
        (
            "npmScopes:\n  acme:\n    npmRegistryServer: 'https://npm.internal.example'\n",
            FindingStatus.CONFIRMED,
        ),
        ("npmRegistryServer: 'https://npm.internal.example'\n", FindingStatus.NEEDS_REVIEW),
        ('"npmRegistryServer": "https://npm.internal.example"\n', FindingStatus.NEEDS_REVIEW),
        ("'npmRegistryServer': 'https://npm.internal.example'\n", FindingStatus.NEEDS_REVIEW),
    ],
)
def test_a_scoped_yarn_registry_does_not_make_unscoped_packages_private(
    online: RunConfig, clock: Iterator[datetime], yarnrc: str, status: FindingStatus
) -> None:
    _write(online.target, ".yarnrc.yml", yarnrc)
    _package_json(online.target, dependencies={"ghost-lib": "1"})
    http = FakeHttp({f"{NPM}ghost-lib": 404})

    assert _status(_run(online, clock, http), "ghost-lib") is status


def test_unlisted_directories_are_reported_to_the_caller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from assayly.packs.app._deps_reading import declarations as read

    _write(tmp_path, "locked/package.json", json.dumps({"dependencies": {"x": "1"}}))
    real_scandir = os.scandir

    def scandir(path: Any = ".") -> Any:
        if str(path).endswith("locked"):
            raise PermissionError(13, "denied", str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    unwalked: list[str] = []

    assert list(read(tmp_path, unwalked=unwalked)) == []
    assert unwalked == ["locked"]


def test_registry_settings_and_workspace_globs_are_read_in_polynomial_time(tmp_path: Path) -> None:
    import time

    from assayly.packs.app._deps_reading import _glob, _npm_private_registry

    started = time.monotonic()
    _npm_private_registry("registry" + " " * 200_000 + "\n")
    _glob(["a"] * 300 + ["c"], ["**", "a"] * 300 + ["b"])
    assert time.monotonic() - started < 15  # quadratic or exponential: minutes


def test_a_workspace_member_name_is_looked_up_from_outside_the_workspace(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "ws/package.json",
        json.dumps({"name": "ws", "workspaces": ["packages/*", "packages/.tmp"]}),
    )
    _write(online.target, "ws/packages/u/package.json", json.dumps({"name": "acme-utils"}))
    _write(online.target, "ws/packages/.tmp/package.json", json.dumps({"name": "dot-lib"}))
    _write(
        online.target,
        "ws/packages/v/package.json",
        json.dumps({"name": "v", "dependencies": {"acme-utils": "1", "hidden-lib": "1"}}),
    )
    _write(online.target, "ws/packages/.hidden/package.json", json.dumps({"name": "hidden-lib"}))
    _package_json(online.target, "app/package.json", dependencies={"acme-utils": "^1"})
    http = FakeHttp({f"{NPM}acme-utils": 404, f"{NPM}hidden-lib": 404})

    report = _run(online, clock, http)

    [finding] = [f for f in report.findings if "acme-utils" in f.title]
    assert finding.locations[0].path == "app/package.json"  # not linked from inside ws/
    assert finding.status is FindingStatus.NEEDS_REVIEW
    # "packages/*" does not match a folder whose name starts with a dot.
    assert _status(report, "hidden-lib") is FindingStatus.NEEDS_REVIEW


def test_a_uv_member_name_in_a_requirements_file_is_looked_up(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        '[project]\nname = "root"\ndependencies = ["mylib"]\n'
        '[tool.uv.workspace]\nmembers = ["libs/*"]\n',
    )
    _write(online.target, "libs/mylib/pyproject.toml", '[project]\nname = "mylib"\n')
    _write(online.target, "requirements.txt", "mylib==1\n")
    http = FakeHttp({f"{PYPI}mylib/json": 404})

    [finding] = _run(online, clock, http).findings

    assert finding.locations[0].path == "requirements.txt"
    assert finding.status is FindingStatus.NEEDS_REVIEW


@pytest.mark.parametrize(
    "include", ["-rbase.txt", "-r sub/../base.txt", "--requirement = base.txt"]
)
def test_include_spellings_are_followed(
    online: RunConfig, clock: Iterator[datetime], include: str
) -> None:
    _write(online.target, "requirements.txt", include + "\n")
    _write(online.target, "sub/keep.txt", "")
    _write(online.target, "base.txt", "ghost-package==1\n")
    http = FakeHttp({f"{PYPI}ghost-package/json": 404})

    assert _status(_run(online, clock, http), "ghost-package") is FindingStatus.CONFIRMED


def test_an_include_outside_the_target_is_not_followed(tmp_path: Path) -> None:
    from assayly.packs.app._deps_reading import declarations as read

    _write(tmp_path, "outside.txt", "ghost-package==1\n")
    _write(tmp_path, "t/requirements.txt", "-r ../outside.txt\n-r .venv/pins.txt\n")
    # Installed trees are skipped by the walk, and an include does not bring them back.
    _write(tmp_path, "t/.venv/pins.txt", "ghost-package==1\n")

    assert list(read(tmp_path / "t")) == []


def test_npm_workspace_patterns_expand_braces(online: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        online.target,
        "package.json",
        json.dumps(
            {
                "name": "root",
                "workspaces": ["packages/{api,web}"],
                "dependencies": {"lib-api": "1", "lib-web": "1", "lib-cli": "1"},
            }
        ),
    )
    for folder in ("api", "web", "cli"):
        _write(
            online.target, f"packages/{folder}/package.json", json.dumps({"name": f"lib-{folder}"})
        )
    http = FakeHttp({f"{NPM}lib-{f}": 404 for f in ("api", "web", "cli")})

    report = _run(online, clock, http)

    assert _status(report, "lib-api") is None
    assert _status(report, "lib-web") is None
    assert _status(report, "lib-cli") is FindingStatus.NEEDS_REVIEW  # not matched by the braces


def test_brace_expansion_is_bounded() -> None:
    from assayly.packs.app._deps_reading import _braces

    assert sorted(_braces("x{a,b}{c,d}")) == ["xac", "xad", "xbc", "xbd"]
    assert sorted(_braces("@(api|web)")) == ["api", "web"]  # npm extglob "exactly one of"
    assert _braces("{a,b}" * 10) is None  # 1024 alternatives: not expanded at all


def test_folders_that_cannot_be_inspected_are_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from assayly.packs.app._walk import iter_files

    _write(tmp_path, "odd/package.json", "{}")
    real_lstat = os.lstat

    def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if str(path).endswith("odd"):
            raise PermissionError(13, "denied", str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    unreadable: list[str] = []

    assert list(iter_files(tmp_path, unreadable=unreadable)) == []
    assert [Path(p).name for p in unreadable] == ["odd"]


def test_npm_workspace_patterns_may_name_folders_beside_the_root(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "app/package.json",
        json.dumps(
            {
                "name": "root",
                "workspaces": ["../packages/*", "../tools/../x/*"],
                "dependencies": {"lib-api": "1", "lib-x": "1"},
            }
        ),
    )
    _write(online.target, "packages/api/package.json", json.dumps({"name": "lib-api"}))
    _write(online.target, "x/one/package.json", json.dumps({"name": "lib-x"}))
    http = FakeHttp({f"{NPM}lib-api": 404, f"{NPM}lib-x": 404})

    report = _run(online, clock, http)

    assert _status(report, "lib-api") is None  # a member through "../packages/*"
    # A ".." in the middle of a pattern is not followed: looked up, and missing.
    assert _status(report, "lib-x") is FindingStatus.NEEDS_REVIEW


@pytest.mark.parametrize(
    ("segment", "expected"),
    [
        ("+(api|web)", ["api", "web"]),
        ("?(api|web)", ["", "api", "web"]),
        ("*(api)", ["", "api"]),
        ("lib-@(a)", ["lib-a"]),
        ("!(api|web)", ["!(api|web)"]),  # not expanded: read as "*" it would add members
    ],
)
def test_npm_extglobs_are_read_as_alternatives(segment: str, expected: list[str]) -> None:
    from assayly.packs.app._deps_reading import _braces

    assert sorted(_braces(segment)) == expected


def test_an_include_in_another_case_is_read_once_under_its_own_name(tmp_path: Path) -> None:
    from assayly.packs.app._deps_reading import declarations as read

    _write(tmp_path, "probe", "")
    if not (tmp_path / "PROBE").exists():
        pytest.skip("the file system is case-sensitive: pip would not find Base.txt either")
    _write(
        tmp_path, "requirements.txt", "--index-url https://pkgs.example.test/simple\n-r Base.txt\n"
    )
    _write(tmp_path, "requirements/base.txt", "")
    _write(tmp_path, "base.txt", "ghost-package==1\n")
    _write(tmp_path, "requirements-dev.txt", "-r base.txt\n")

    found = [d for d in read(tmp_path) if d.name == "ghost-package"]

    assert [(d.path, d.private_registry) for d in found] == [("base.txt", True)]


def test_folders_that_cannot_be_listed_are_reported_by_the_audit(
    online: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    _package_json(online.target, dependencies={"react": "18"})
    _write(online.target, "locked/package.json", json.dumps({"dependencies": {"ghost": "1"}}))
    real_scandir = os.scandir

    def scandir(path: Any = ".") -> Any:
        if str(path).endswith("locked"):
            raise PermissionError(13, "denied", str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    report = _run(online, clock, FakeHttp())

    (finding,) = [f for f in report.findings if f.rule_id == "folder-not-readable"]
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert [loc.path for loc in finding.locations] == ["locked"]


def test_a_member_beside_the_root_looks_up_its_siblings_itself(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    # Installing in packages/api does not find app/ as its root, so lib-web comes from the registry.
    _write(online.target, "app/package.json", json.dumps({"workspaces": ["../packages/*"]}))
    _write(
        online.target,
        "packages/api/package.json",
        json.dumps({"name": "lib-api", "dependencies": {"lib-web": "1"}}),
    )
    _write(online.target, "packages/web/package.json", json.dumps({"name": "lib-web"}))
    http = FakeHttp({f"{NPM}lib-web": 404})

    assert _status(_run(online, clock, http), "lib-web") is FindingStatus.NEEDS_REVIEW


@pytest.mark.parametrize(
    "exclusion",
    [
        "!packages/!(keep)",
        "!packages/+(a|b)",
        "!packages/x/../y",
        "!packages/" + "{a,b}" * 10,
        "!packages/@(keep,other|keep)",  # kept as written
        "!packages/@(x|@(keep))",  # nested
        "!packages/{0..9}",  # a range
        "!packages/[^x]*",  # a class
        "!packages/k\\eep",  # an escape
    ],
)
def test_an_exclusion_that_cannot_be_read_exactly_makes_no_member(
    online: RunConfig, clock: Iterator[datetime], exclusion: str
) -> None:
    _write(
        online.target,
        "package.json",
        json.dumps({"workspaces": ["packages/*", exclusion], "dependencies": {"lib-keep": "1"}}),
    )
    _write(online.target, "packages/keep/package.json", json.dumps({"name": "lib-keep"}))
    http = FakeHttp({f"{NPM}lib-keep": 404})

    assert _status(_run(online, clock, http), "lib-keep") is FindingStatus.NEEDS_REVIEW


def test_extglob_alternatives_with_commas_are_kept_as_written() -> None:
    from assayly.packs.app._deps_reading import _braces

    assert _braces("@(a,b|c)") == ["@(a,b|c)"]


def test_uv_member_patterns_have_no_braces_or_extglobs(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        online.target,
        "pyproject.toml",
        '[project]\nname = "root"\ndependencies = ["member-a"]\n'
        '[tool.uv.workspace]\nmembers = ["pkgs/{a,b}", "pkgs/@(a|b)"]\n',
    )
    _write(online.target, "pkgs/a/pyproject.toml", '[project]\nname = "member-a"\n')
    http = FakeHttp({f"{PYPI}member-a/json": 404})

    # uv would not match these patterns, so member-a is not a workspace member: looked up.
    assert _status(_run(online, clock, http), "member-a") is FindingStatus.NEEDS_REVIEW


def test_an_include_is_mapped_to_its_spelling_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from assayly.packs.app import _deps_reading

    real_listdir = os.listdir
    monkeypatch.setattr(
        os,
        "listdir",
        lambda path: ["base.txt"] if Path(path) == tmp_path else real_listdir(path),
    )
    assert _deps_reading._on_disk(tmp_path, tmp_path / "Base.txt") == tmp_path / "base.txt"
    assert _deps_reading._on_disk(tmp_path, tmp_path / "base.txt") == tmp_path / "base.txt"


@pytest.mark.parametrize(
    "pattern", ["packages/+(keep|other)", "packages/*(keep)", "packages/?(keep)"]
)
def test_member_patterns_with_extglobs_find_their_members(
    online: RunConfig, clock: Iterator[datetime], pattern: str
) -> None:
    _write(
        online.target,
        "package.json",
        json.dumps({"workspaces": [pattern], "dependencies": {"lib-keep": "1"}}),
    )
    _write(online.target, "packages/keep/package.json", json.dumps({"name": "lib-keep"}))
    http = FakeHttp({f"{NPM}lib-keep": 404})

    assert _status(_run(online, clock, http), "lib-keep") is None


@pytest.mark.parametrize(
    ("member", "exclusion", "folder"),
    [
        ("packages/.keep", "!packages/{.keep,tmp}", "packages/.keep"),
        ("packages/*", "!Packages/Keep", "packages/keep"),
        ("packages/.keep", "!packages/*", "packages/.keep"),
        ("packages/.keep", "!**", "packages/.keep"),
        ("packages/*", "!packages/{keep,x/y}", "packages/keep"),
    ],
)
def test_exclusions_are_read_as_widely_as_npm_reads_them(
    online: RunConfig, clock: Iterator[datetime], member: str, exclusion: str, folder: str
) -> None:
    _write(
        online.target,
        "package.json",
        json.dumps({"workspaces": [member, exclusion], "dependencies": {"lib-keep": "1"}}),
    )
    _write(online.target, f"{folder}/package.json", json.dumps({"name": "lib-keep"}))
    http = FakeHttp({f"{NPM}lib-keep": 404})

    assert _status(_run(online, clock, http), "lib-keep") is FindingStatus.NEEDS_REVIEW


@pytest.mark.parametrize("pattern", ["packages/[^k]*", "/packages/*", "packages/*(a,b|c)"])
def test_member_patterns_npm_reads_otherwise_link_nothing(
    online: RunConfig, clock: Iterator[datetime], pattern: str
) -> None:
    _write(
        online.target,
        "package.json",
        json.dumps({"workspaces": [pattern], "dependencies": {"lib-keep": "1"}}),
    )
    _write(online.target, "packages/keep/package.json", json.dumps({"name": "lib-keep"}))
    http = FakeHttp({f"{NPM}lib-keep": 404})

    assert _status(_run(online, clock, http), "lib-keep") is FindingStatus.NEEDS_REVIEW


def test_uv_exclusions_with_wildcards_make_no_member(
    online: RunConfig, clock: Iterator[datetime]
) -> None:
    # uv's exclusion "libs/*" also covers libs/a/b: its "*" crosses "/" there.
    _write(
        online.target,
        "pyproject.toml",
        '[project]\nname = "root"\ndependencies = ["member-b"]\n'
        '[tool.uv.workspace]\nmembers = ["libs/*/*"]\nexclude = ["libs/*"]\n',
    )
    _write(online.target, "libs/a/b/pyproject.toml", '[project]\nname = "member-b"\n')
    http = FakeHttp({f"{PYPI}member-b/json": 404})

    assert _status(_run(online, clock, http), "member-b") is FindingStatus.NEEDS_REVIEW
