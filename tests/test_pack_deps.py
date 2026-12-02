from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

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
    http = FakeHttp()

    _run(online, clock, http)

    assert http.requested == []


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
