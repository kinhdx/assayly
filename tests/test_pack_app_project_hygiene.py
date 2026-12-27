from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from assayly.checks import declared_rules
from assayly.config import RunConfig
from assayly.models import FindingStatus, Report
from assayly.packs.app.project_hygiene import ProjectHygieneCheck, load_rules
from conftest import FakeRunner, run_checks

CONFIRMED, REVIEW = FindingStatus.CONFIRMED, FindingStatus.NEEDS_REVIEW


def _write(target: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _run(
    config: RunConfig, clock: Iterator[datetime], rules: dict[str, Any] | None = None
) -> Report:
    return run_checks(config, clock, FakeRunner(), ProjectHygieneCheck(rules))


def _found(report: Report) -> list[tuple[str, str | None, int | None, FindingStatus]]:
    return sorted(
        (
            f.rule_id,
            f.locations[0].path if f.locations else None,
            f.locations[0].start_line if f.locations else None,
            f.status,
        )
        for f in report.findings
    )


def _eol(files: dict[str, str], config: RunConfig, clock: Iterator[datetime]) -> list[str]:
    _write(config.target, files)
    return sorted(
        f.locations[0].path
        for f in _run(config, clock).findings
        if f.rule_id == "runtime-end-of-life"
    )


def _package(**fields: Any) -> str:
    return json.dumps({"name": "x", "version": "1.0.0", **fields})


# --- runtime pins -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "reported"),
    [
        ("18\n", True),
        ("v16.20.2\n", True),
        ("lts/hydrogen\n", True),  # the Node.js 18 LTS line
        ("0.10.48\n", True),
        ("# comment\n\n14\n", True),
        ("22\n", False),
        ("lts/jod\n", False),
        ("lts/*\n", False),  # floats with the releases
        ("node\n", False),
        ("27\n", False),  # newer than the table: not past its end of life
        ("banana\n", False),
    ],
)
def test_node_version_files(
    value: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    assert _eol({".nvmrc": value, "web/.node-version": value}, config, clock) == (
        [".nvmrc", "web/.node-version"] if reported else []
    )


@pytest.mark.parametrize(
    ("value", "reported"),
    [
        ("3.9.18\n", True),
        ("3.8\n", True),
        ("2.7.18\n", True),
        ("3.12\n", False),
        ("3\n", False),
        ("system\n", False),
        ("3.13t\n", False),  # free-threaded 3.13: supported
    ],
)
def test_python_version_files(
    value: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    assert _eol({".python-version": value}, config, clock) == (
        [".python-version"] if reported else []
    )


def test_tool_versions_report_each_runtime_line(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, {".tool-versions": "nodejs 18.19.0 22.1.0\npython 3.12.4\nruby 2.7.8\n"})
    assert _found(_run(config, clock)) == [("runtime-end-of-life", ".tool-versions", 1, CONFIRMED)]


@pytest.mark.parametrize(
    ("line", "reported"),
    [
        ("FROM node:18-alpine", True),
        ("FROM --platform=linux/amd64 docker.io/library/python:3.8-slim AS base", True),
        ("from python:3.9.18-bookworm", True),
        ("FROM node:18.20-alpine3.19@sha256:" + "a" * 64, True),
        ("FROM node:22-alpine", False),
        ("FROM node@sha256:" + "a" * 64, False),
        ("FROM python:3-slim", False),  # floats with the releases
        ("FROM node:lts", False),
        ("FROM node:${NODE_VERSION}-alpine", False),
        ("FROM mynode:18", False),  # not the official image
        ("FROM ghcr.io/acme/python:3.8", False),
        ("# FROM node:16", False),
    ],
)
def test_dockerfile_base_images(
    line: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    assert _eol({"api/Dockerfile": f"{line}\nRUN true\n"}, config, clock) == (
        ["api/Dockerfile"] if reported else []
    )


@pytest.mark.parametrize(
    "name", ["dockerfile", "Dockerfile-dev", "prod.dockerfile", "Containerfile"]
)
def test_dockerfile_names(name: str, config: RunConfig, clock: Iterator[datetime]) -> None:
    assert _eol({name: "FROM node:16\n"}, config, clock) == [name]


def test_engine_lines_are_named_once(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, {"package.json": _package(engines={"node": "1 - 3"})})
    (finding,) = [f for f in _run(config, clock).findings if f.rule_id == "runtime-end-of-life"]
    assert finding.message.count("0.12") == 1


def test_each_stage_of_a_dockerfile_is_read(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, {"web.Dockerfile": "FROM node:16 AS deps\nFROM node:22\nFROM node:14\n"})
    found = _found(_run(config, clock))
    assert [line for _, _, line, _ in found] == [1, 3]


@pytest.mark.parametrize(
    ("spec", "reported"),
    [
        ("18.x", True),
        ("^16.14.0", True),
        ("~18.2", True),
        ("<20", True),
        ("16 || 18", True),
        (">=14 <19", True),
        ("14 - 18", True),
        (">= 16 <= 18.20.4", True),
        (">=18", False),  # also allows supported lines
        (">16", False),
        ("16 || >=22", False),
        ("*", False),
        ("^22", False),
        ("latest", False),  # not a range the reader understands
        ("18 || 29", False),  # a line newer than the table is supported
        ("^18 || >=30", False),
        ("<30", False),
        (">=" + "1" * 5000, False),  # too long to read: not reported, no crash
    ],
)
def test_engines_node_range(
    spec: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {"package.json": _package(engines={"node": spec}), "package-lock.json": "{}"}
    assert _eol(files, config, clock) == (["package.json"] if reported else [])


@pytest.mark.parametrize(
    ("spec", "reported"),
    [
        ("<3.10", True),
        ("==3.9.*", True),
        ("~=3.9.0", True),
        (">=3.7,<3.10", True),
        (">=3.8", False),
        ("~=3.9", False),  # 3.9 and any later 3.x
        (">=3.9,!=3.9.*", False),
        ("3.9", False),  # not a valid specifier
        (">=3.9,!=3.11.0,<3.11.4", False),  # 3.11.1-3.11.3 are allowed
        (">=3.9,<3.11.0", True),
        (">=3." + "1" * 5000, False),
    ],
)
def test_requires_python(
    spec: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {"pyproject.toml": f'[project]\nname = "x"\nrequires-python = "{spec}"\n'}
    assert _eol(files, config, clock) == (["pyproject.toml"] if reported else [])


def test_end_of_life_is_judged_on_the_date_the_release_data_was_read(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, {".nvmrc": "22\n"})
    assert _found(_run(config, clock)) == []
    rules = copy.deepcopy(load_rules())
    ends = rules["runtimes"]["node"]["end_of_life"]["22"]
    rules["read"] = ends
    finding = _run(config, clock, rules).findings[0]
    assert finding.rule_id == "runtime-end-of-life"
    assert ends in finding.message
    assert finding.evidence[0].snippet == "22"


# --- lockfiles ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("files", "unlocked"),
    [
        ({"package.json": _package(dependencies={"react": "19.0.0"})}, ["package.json"]),
        ({"package.json": _package(devDependencies={"vitest": "3.0.0"})}, ["package.json"]),
        ({"package.json": _package(dependencies={"a": "1"}), "yarn.lock": ""}, []),
        ({"package.json": _package(dependencies={"a": "1"}), "pnpm-lock.yaml": ""}, []),
        # A workspace package locked by the root lockfile.
        ({"apps/web/package.json": _package(dependencies={"a": "1"}), "package-lock.json": ""}, []),
        # A lockfile in a sibling folder does not count.
        (
            {"apps/web/package.json": _package(dependencies={"a": "1"}), "apps/api/yarn.lock": ""},
            ["apps/web/package.json"],
        ),
        ({"package.json": _package(scripts={"dev": "next dev"})}, []),  # nothing to lock
        (
            {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n'},
            ["pyproject.toml"],
        ),
        (
            {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n', "uv.lock": ""},
            [],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "# pinned\nhttpx==0.28.1\nanyio[trio]==4.9.0  # via httpx\n",
            },
            [],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "httpx>=0.28\n",
            },
            ["pyproject.toml"],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "httpx==0.28.1\t# pinned\nanyio==4.9.0 --hash=sha256:ab\n",
            },
            [],
        ),
        (
            {
                "app/pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "app/requirements.txt": "-r ../base.txt\nhttpx==0.28.1\n",
                "base.txt": "anyio>=4\n",
            },
            ["app/pyproject.toml"],
        ),
        (
            {
                "app/pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "app/requirements.txt": "--requirement=../base.txt\n",
                "base.txt": "anyio==4.9.0\n",
            },
            [],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "-r base.txt\n-r dev.txt\n",
                "dev.txt": "-r base.txt\npytest==8.3.5\n",  # base.txt reached twice
                "base.txt": "httpx==0.28.1\n",
            },
            [],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "-r requirements.txt\nhttpx==0.28.1\n",  # a loop
            },
            ["pyproject.toml"],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "-r ../outside.txt\nhttpx==0.28.1\n",
            },
            ["pyproject.toml"],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "httpx==0.28.*\n",
            },
            ["pyproject.toml"],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": "-e git+https://example.com/a.git#egg=a\nhttpx==0.28.1\n",
            },
            ["pyproject.toml"],
        ),
        (
            {
                "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx"]\n',
                "requirements.txt": (
                    "--index-url https://pypi.org/simple\n"
                    'httpx==0.28.1 ; python_version >= "3.9" \\\n'
                    "    --hash=sha256:" + "a" * 64 + "\n"
                ),
            },
            [],
        ),
        (
            {"pyproject.toml": '[project]\nname = "x"\n[dependency-groups]\ndev = ["pytest"]\n'},
            ["pyproject.toml"],
        ),
        ({"pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\n'}, []),
        (
            {"pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\nhttpx = "*"\n'},
            ["pyproject.toml"],
        ),
        (
            {"pyproject.toml": '[tool.poetry.group.dev.dependencies]\npytest = "*"\n'},
            ["pyproject.toml"],
        ),
        ({"pyproject.toml": '[tool.poetry.dev-dependencies]\npytest = "*"\n'}, ["pyproject.toml"]),
        ({"Pipfile": '[packages]\nrequests = "*"\n'}, ["Pipfile"]),
        ({"Pipfile": '[packages]\nrequests = "*"\n', "Pipfile.lock": "{}"}, []),
        # Test inputs and sample projects are not the audited project.
        ({"tests/fixtures/app/package.json": _package(dependencies={"a": "1"})}, []),
        ({"examples/demo/pyproject.toml": '[project]\ndependencies = ["x"]\n'}, []),
        ({"Examples/demo/pyproject.toml": '[project]\ndependencies = ["x"]\n'}, []),
    ],
)
def test_manifests_without_a_lockfile_need_review(
    files: dict[str, str], unlocked: list[str], config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, files)
    found = [f for f in _run(config, clock).findings if f.rule_id == "manifest-without-lockfile"]
    assert sorted(f.locations[0].path for f in found) == unlocked
    assert all(f.status is REVIEW for f in found)


# --- tests --------------------------------------------------------------------------------------

CODE = {"app/main.py": "", "app/db.py": "", "web/index.ts": ""}


@pytest.mark.parametrize(
    ("extra", "reported"),
    [
        ({}, True),
        ({"tests/test_main.py": ""}, False),
        ({"web/index.test.ts": ""}, False),
        ({"web/__tests__/index.ts": ""}, False),
        ({"app/tests.py": ""}, False),
        ({"cypress/e2e/login.cy.ts": ""}, False),
        ({"docker-compose.test.yml": ""}, True),
        ({"web/a.test.mts": ""}, False),
        ({"web/App.spec.vue": ""}, False),
        ({"package.json": _package(scripts={"test": " "})}, True),
        ({"package.json": _package(scripts={"test": "vitest run"})}, False),
        (
            {
                "package.json": _package(
                    scripts={"test": 'echo "Error: no test specified" && exit 1'}
                )
            },
            True,
        ),
    ],
)
def test_code_without_tests_needs_review(
    extra: dict[str, str], reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, {**CODE, **extra})
    found = [f for f in _run(config, clock).findings if f.rule_id == "no-test-suite"]
    assert [f.status for f in found] == ([REVIEW] if reported else [])
    if reported:
        assert found[0].locations, "a finding the benchmark can match to a file"


def test_tests_found_for_the_test_suite_rule_are_its_inputs(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # No manifest or runtime pin: the test-suite rule is the only one that applies, and passes.
    _write(config.target, {**CODE, "tests/test_main.py": ""})
    report = _run(config, clock)
    assert report.findings == []
    assert report.run.checks[0].inputs == 1


def test_a_few_scripts_do_not_need_a_test_suite(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, {"scripts/a.py": "", "scripts/b.sh": ""})
    assert _found(_run(config, clock)) == []


# --- reading ------------------------------------------------------------------------------------


def test_unreadable_manifests_are_a_coverage_gap(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        {"package.json": "{not json", "pyproject.toml": "[project\n", "web/package.json": "[]"},
    )
    (config.target / ".nvmrc").write_bytes(b"\xff\xfe18")
    found = _run(config, clock).findings
    assert [f.rule_id for f in found] == ["project-files-unreadable"]
    assert ".nvmrc" in found[0].message and "web/package.json" in found[0].message


def test_unreadable_folders_are_named_inside_the_target(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    from assayly.packs.app import project_hygiene

    def walk(target: Path, unreadable: list[str]) -> Iterator[Path]:
        unreadable.append(str(target / "locked"))
        return iter(())

    monkeypatch.setattr(project_hygiene, "iter_files", walk)
    (finding,) = _run(config, clock).findings
    assert "locked" in finding.message and str(config.target) not in finding.message


def test_every_rule_is_mapped_for_reports() -> None:
    mapped = {rule.match for rule in declared_rules("assayly.packs.app", "app.project-hygiene")[0]}
    assert mapped == {
        "project-files-unreadable",
        "runtime-end-of-life",
        "manifest-without-lockfile",
        "no-test-suite",
    }


def test_release_data_names_its_sources_and_read_date() -> None:
    rules = load_rules()
    assert set(rules["sources"]) == set(rules["runtimes"]) == {"node", "python"}
    assert rules["read"] >= max(
        d for d in rules["runtimes"]["node"]["end_of_life"].values() if d <= rules["read"]
    )
    codenames = rules["runtimes"]["node"]["codenames"]
    assert codenames["hydrogen"] == "18" and codenames["jod"] == "22"


def test_test_files_are_not_counted_as_read(config: RunConfig, clock: Iterator[datetime]) -> None:
    # They are recognised by name only: a report must not say that anything read them.
    sources = {f"src/{n}.java": "class A {}" for n in "abc"}
    _write(config.target, {**sources, "tests/ATest.java": "", "tests/BTest.java": ""})
    assert _run(config, clock).run.checks[0].inputs == 1  # the rule had something to check

    _write(config.target, {"package.json": _package()})
    coverage = _run(config, clock).run.coverage
    assert coverage is not None
    read = {t.type: t.read for t in coverage.file_types}
    assert (read[".java"], read[".json"]) == (0, 1)
